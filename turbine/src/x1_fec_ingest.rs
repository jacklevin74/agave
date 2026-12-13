//! X1 gap 6 step 2, phase 4 (`enable_mldsa_fec_signatures`): every FEC set
//! of an anchored, signing leader is checked against the leader's ML-DSA
//! signature before its shreds are retransmitted or inserted.
//!
//! The leader signs the merkle root of **every** FEC set
//! (`x1_mldsa_pq::fec_signature`) and sends the signature on the shred path:
//! in [`shred_path`] packets of at most 1,232 bytes to the TVU port of the
//! roots of two turbine trees of the FEC set. Shred fetch passes them to
//! shred sigverify, which ([`FecSignatureIngest`]):
//!
//! * reassembles them per (slot, FEC set, root, chunk hashes, tree), checks
//!   every chunk against its hash, and verifies the signature once against
//!   the anchored key of the slot's leader (the committee the Votor
//!   checkpoint service publishes in `MlDsaFecRoots`); a verified root is
//!   recorded in `MlDsaFecRoots`;
//! * relays the packets of a verified signature to its children in that
//!   tree (through the retransmit stage, as for a shred), once per tree;
//! * holds the turbine shreds of a FEC set whose root is not verified yet,
//!   when the slot's leader signs (a verified signature for this slot, or
//!   one for a recent slot of that leader), until the signature for the
//!   set arrives: then the leader's shreds go on (retransmit and insertion)
//!   and every other shred of the set is dropped. A set past the leader's
//!   verified last FEC set is dropped too.
//!
//! Liveness: a held set is released unchecked after [`HOLD_TIMEOUT`] (a
//! signature lost, or a leader that stopped signing); after
//! [`MAX_TIMEOUTS_PER_SLOT`] timeouts the slot is no longer held, and a
//! leader with no verified signature in a slot that timed out is no longer
//! treated as signing. Shreds that block-id repair fetches into the
//! alternate column are never held nor filtered, and a slot released by
//! block-id repair (`MlDsaFecRoots::stop_filtering`, review 3 M2) lets its
//! held shreds go at once. Repaired shreds of the original column are
//! filtered, not held.

use {
    bytes::Bytes,
    solana_clock::Slot,
    solana_hash::Hash,
    solana_ledger::{
        blockstore_meta::BlockLocation,
        mldsa_fec_roots::{MlDsaFecRoots, Recorded, Verdict, shred_check},
        shred,
    },
    solana_pubkey::Pubkey,
    std::{
        collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
        sync::Arc,
        time::{Duration, Instant},
    },
    x1_mldsa_pq::{committee::Committee, fec_signature::shred_path},
};

/// How long a FEC set of a signing leader is held for its signature.
pub const HOLD_TIMEOUT: Duration = Duration::from_millis(100);
/// Timeouts after which a slot is no longer held.
pub const MAX_TIMEOUTS_PER_SLOT: u32 = 3;
/// Shreds held at most (past it, shreds pass unchecked).
pub const MAX_HELD_SHREDS: usize = 32_768;
/// Signatures being reassembled at most (the oldest is evicted).
pub const MAX_REASSEMBLIES: usize = 8_192;
/// A leader that signed one of its slots is held to signing its slots up to
/// this many slots later.
pub const SIGNING_LEADER_MEMORY_SLOTS: Slot = 100_000;
/// Verified signatures remembered (to verify each once).
const MAX_VERIFIED: usize = 65_536;

/// What the ingest looks up: the slot's leader, the epoch's committee and
/// the cluster.
pub trait FecIngestContext {
    fn leader(&self, slot: Slot) -> Option<Pubkey>;
    fn committee(&self, slot: Slot) -> Option<Arc<Committee>>;
    fn genesis_hash(&self) -> [u8; 32];
}

type ReassemblyKey = (Slot, u32, [u8; 32], [u8; 32], u8);

struct Reassembly {
    count: usize,
    packets: Vec<Option<Bytes>>,
}

#[derive(Default)]
struct SlotHold {
    timeouts: u32,
    verified_any: bool,
    hold_off: bool,
}

struct HeldSet {
    deadline: Instant,
    shreds: Vec<shred::Payload>,
}

/// Counters, reported with the shred sigverify datapoint.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FecIngestStats {
    pub num_packets: usize,
    pub num_bad_packets: usize,
    pub num_signatures_verified: usize,
    pub num_signatures_invalid: usize,
    pub num_relayed_packets: usize,
    pub num_held: usize,
    pub num_released_verified: usize,
    pub num_dropped: usize,
    pub num_hold_timeouts: usize,
    pub num_hold_full: usize,
}

impl FecIngestStats {
    pub fn accumulate(&mut self, other: &Self) {
        self.num_packets += other.num_packets;
        self.num_bad_packets += other.num_bad_packets;
        self.num_signatures_verified += other.num_signatures_verified;
        self.num_signatures_invalid += other.num_signatures_invalid;
        self.num_relayed_packets += other.num_relayed_packets;
        self.num_held += other.num_held;
        self.num_released_verified += other.num_released_verified;
        self.num_dropped += other.num_dropped;
        self.num_hold_timeouts += other.num_hold_timeouts;
        self.num_hold_full += other.num_hold_full;
    }
}

type VerifiedKey = (Slot, u32, [u8; 32], [u8; 32]);

/// See the module documentation.
#[derive(Default)]
pub struct FecSignatureIngest {
    reassemblies: HashMap<ReassemblyKey, Reassembly>,
    reassembly_order: VecDeque<ReassemblyKey>,
    /// Signatures already verified: (slot, FEC set index, root, digest of
    /// the signature's chunks). The second tree's copy of a signature
    /// (same digest) is not verified again; other bytes for the same root
    /// are.
    verified: HashSet<VerifiedKey>,
    verified_order: VecDeque<VerifiedKey>,
    relayed: HashSet<(Slot, u32, [u8; 32], u8)>,
    held: BTreeMap<(Slot, u32), HeldSet>,
    num_held: usize,
    slots: BTreeMap<Slot, SlotHold>,
    /// Slots whose held sets may have become decidable.
    dirty: BTreeSet<Slot>,
    signing_leaders: HashMap<Pubkey, Slot>,
    pub stats: FecIngestStats,
}

impl FecSignatureIngest {
    /// Signature packets from the shred path. Returns the packets to relay
    /// (those of signatures verified now or before, once per tree).
    pub fn on_packets(
        &mut self,
        packets: impl IntoIterator<Item = Bytes>,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> Vec<Bytes> {
        let mut relay = Vec::new();
        for bytes in packets {
            self.stats.num_packets += 1;
            let Some(packet) = shred_path::parse(&bytes) else {
                self.stats.num_bad_packets += 1;
                continue;
            };
            if !fec_roots.tracks(packet.slot) {
                continue;
            }
            let key = (
                packet.slot,
                packet.fec_set_index,
                packet.merkle_root,
                packet.digest,
                packet.tree,
            );
            let count = usize::from(packet.count);
            if !self.reassemblies.contains_key(&key) {
                if self.relayed.contains(&(
                    packet.slot,
                    packet.fec_set_index,
                    packet.merkle_root,
                    packet.tree,
                )) {
                    continue;
                }
                while self.reassemblies.len() >= MAX_REASSEMBLIES {
                    let Some(oldest) = self.reassembly_order.pop_front() else {
                        break;
                    };
                    self.reassemblies.remove(&oldest);
                }
                self.reassembly_order.push_back(key);
                self.reassemblies.insert(
                    key,
                    Reassembly {
                        count,
                        packets: vec![None; count],
                    },
                );
            }
            let reassembly = self.reassemblies.get_mut(&key).expect("inserted");
            if reassembly.count != count {
                continue;
            }
            reassembly.packets[usize::from(packet.index)].get_or_insert(bytes.clone());
            if reassembly.packets.iter().any(Option::is_none) {
                continue;
            }
            let Some(reassembly) = self.reassemblies.remove(&key) else {
                continue;
            };
            let packets: Vec<Bytes> = reassembly.packets.into_iter().flatten().collect();
            if self.verify(&packets, context, fec_roots) {
                self.relayed.insert((key.0, key.1, key.2, key.4));
                self.stats.num_relayed_packets += packets.len();
                relay.extend(packets);
            }
        }
        relay
    }

    /// Verify the whole signature in `packets` (once per slot, FEC set and
    /// root) and record its root.
    fn verify(
        &mut self,
        packets: &[Bytes],
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> bool {
        let parsed: Vec<_> = packets
            .iter()
            .filter_map(|p| shred_path::parse(p))
            .collect();
        let Some(first) = parsed.first() else {
            return false;
        };
        let id = (
            first.slot,
            first.fec_set_index,
            first.merkle_root,
            first.digest,
        );
        if self.verified.contains(&id) {
            return true;
        }
        let chunks: Vec<&[u8]> = parsed.iter().map(|p| p.chunk).collect();
        let valid = shred_path::assemble(first, &chunks).is_some_and(|signature| {
            context.leader(signature.slot) == Some(signature.leader)
                && context.committee(signature.slot).is_some_and(|committee| {
                    signature
                        .verify(&context.genesis_hash(), &committee)
                        .is_ok()
                })
        });
        if !valid {
            self.stats.num_signatures_invalid += 1;
            return false;
        }
        self.stats.num_signatures_verified += 1;
        if self.verified.insert(id) {
            self.verified_order.push_back(id);
            while self.verified.len() > MAX_VERIFIED {
                let Some(oldest) = self.verified_order.pop_front() else {
                    break;
                };
                self.verified.remove(&oldest);
            }
        }
        let (slot, fec_set_index, root, _) = id;
        let recorded = fec_roots.record_verified(slot, fec_set_index, Hash::new_from_array(root));
        if recorded != Recorded::Ignored {
            self.slots.entry(slot).or_default().verified_any = true;
            if let Some(leader) = context.leader(slot) {
                let last = self.signing_leaders.entry(leader).or_default();
                *last = (*last).max(slot);
            }
            self.dirty.insert(slot);
        }
        true
    }

    fn should_hold(
        &self,
        slot: Slot,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> bool {
        let state = self.slots.get(&slot);
        if state.is_some_and(|state| state.hold_off) || !fec_roots.filters(slot) {
            return false;
        }
        if state.is_some_and(|state| state.verified_any) {
            return true;
        }
        context
            .leader(slot)
            .and_then(|leader| self.signing_leaders.get(&leader))
            .is_some_and(|signed| slot <= signed.saturating_add(SIGNING_LEADER_MEMORY_SLOTS))
    }

    /// Shreds that passed their Ed25519 check, with their repair location
    /// (`None`: turbine). Returns those to pass on now; dropped and held
    /// ones are counted.
    pub fn admit(
        &mut self,
        shreds: Vec<(shred::Payload, Option<BlockLocation>)>,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<(shred::Payload, Option<BlockLocation>)> {
        // Shreds block-id repair fetches into the alternate column (the
        // certified block, review 3 M2) are never checked.
        let checked: Vec<usize> = shreds
            .iter()
            .enumerate()
            .filter(|(_, (_, location))| !matches!(location, Some(BlockLocation::Alternate { .. })))
            .map(|(index, _)| index)
            .collect();
        let mut verdicts = vec![Verdict::Unfiltered; shreds.len()];
        for (index, verdict) in checked
            .iter()
            .zip(fec_roots.classify_payloads(checked.iter().map(|&index| shreds[index].0.as_ref())))
        {
            verdicts[*index] = verdict;
        }
        let mut ready = Vec::with_capacity(shreds.len());
        for ((shred, location), verdict) in shreds.into_iter().zip(verdicts) {
            match verdict {
                Verdict::Drop => self.stats.num_dropped += 1,
                Verdict::Verified | Verdict::Unfiltered => ready.push((shred, location)),
                Verdict::Unverified => {
                    let Some(check) = shred_check(shred.as_ref()) else {
                        ready.push((shred, location));
                        continue;
                    };
                    if location.is_some() || !self.should_hold(check.slot, context, fec_roots) {
                        ready.push((shred, location));
                    } else if self.num_held >= MAX_HELD_SHREDS {
                        self.stats.num_hold_full += 1;
                        ready.push((shred, location));
                    } else {
                        self.held
                            .entry((check.slot, check.fec_set_index))
                            .or_insert_with(|| HeldSet {
                                deadline: now + HOLD_TIMEOUT,
                                shreds: Vec::new(),
                            })
                            .shreds
                            .push(shred);
                        self.num_held += 1;
                        self.stats.num_held += 1;
                    }
                }
            }
        }
        ready
    }

    /// Held turbine shreds that can go on now: their FEC set is verified
    /// (the leader's go, the others are dropped), their slot is no longer
    /// filtered, or they timed out.
    pub fn poll(
        &mut self,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<shred::Payload> {
        let mut candidates: Vec<(Slot, u32)> = Vec::new();
        for slot in std::mem::take(&mut self.dirty) {
            candidates.extend(
                self.held
                    .range((slot, 0)..=(slot, u32::MAX))
                    .map(|(key, _)| *key),
            );
        }
        candidates.extend(
            self.held
                .iter()
                .filter(|(_, held)| held.deadline <= now)
                .map(|(key, _)| *key),
        );
        candidates.extend(
            self.held
                .keys()
                .filter(|(slot, _)| !fec_roots.filters(*slot))
                .copied(),
        );
        candidates.sort_unstable();
        candidates.dedup();
        let mut ready = Vec::new();
        for key in candidates {
            let Some(held) = self.held.get(&key) else {
                continue;
            };
            let (slot, _) = key;
            if !fec_roots.filters(slot) {
                ready.extend(self.take_held(key));
                continue;
            }
            let verdicts =
                fec_roots.classify_payloads(held.shreds.iter().map(|shred| shred.as_ref()));
            if verdicts
                .iter()
                .all(|verdict| *verdict != Verdict::Unverified)
            {
                let shreds = self.take_held(key);
                for (shred, verdict) in shreds.into_iter().zip(verdicts) {
                    if verdict == Verdict::Drop {
                        self.stats.num_dropped += 1;
                    } else {
                        self.stats.num_released_verified += 1;
                        ready.push(shred);
                    }
                }
                continue;
            }
            if held.deadline > now {
                continue;
            }
            // Timed out: let the set go unchecked.
            self.stats.num_hold_timeouts += 1;
            ready.extend(self.take_held(key));
            let state = self.slots.entry(slot).or_default();
            state.timeouts = state.timeouts.saturating_add(1);
            let verified_any = state.verified_any;
            if state.timeouts >= MAX_TIMEOUTS_PER_SLOT {
                state.hold_off = true;
                let keys: Vec<_> = self
                    .held
                    .range((slot, 0)..=(slot, u32::MAX))
                    .map(|(key, _)| *key)
                    .collect();
                for key in keys {
                    ready.extend(self.take_held(key));
                }
            }
            // A leader that did not sign this slot is no longer held to it.
            if !verified_any
                && let Some(leader) = context.leader(slot)
                && self
                    .signing_leaders
                    .get(&leader)
                    .is_some_and(|signed| *signed < slot)
            {
                self.signing_leaders.remove(&leader);
            }
        }
        ready
    }

    fn take_held(&mut self, key: (Slot, u32)) -> Vec<shred::Payload> {
        let shreds = self
            .held
            .remove(&key)
            .map(|held| held.shreds)
            .unwrap_or_default();
        self.num_held = self.num_held.saturating_sub(shreds.len());
        shreds
    }

    /// Everything held (the gate went off).
    pub fn drain(&mut self) -> Vec<shred::Payload> {
        self.num_held = 0;
        std::mem::take(&mut self.held)
            .into_values()
            .flat_map(|held| held.shreds)
            .collect()
    }

    /// The earliest hold deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.held.values().map(|held| held.deadline).min()
    }

    pub fn num_held(&self) -> usize {
        self.num_held
    }

    /// Forget everything at or below `root` (held shreds there are dropped:
    /// the slot is rooted).
    pub fn prune(&mut self, root: Slot) {
        let keep = (root.saturating_add(1), 0);
        let held = self.held.split_off(&keep);
        let dropped: usize = self.held.values().map(|held| held.shreds.len()).sum();
        self.num_held = self.num_held.saturating_sub(dropped);
        self.held = held;
        self.slots = self.slots.split_off(&root.saturating_add(1));
        self.dirty = self.dirty.split_off(&root.saturating_add(1));
        self.relayed.retain(|(slot, ..)| *slot > root);
        self.reassemblies.retain(|(slot, ..), _| *slot > root);
        self.reassembly_order.retain(|(slot, ..)| *slot > root);
    }

    pub fn take_stats(&mut self) -> FecIngestStats {
        std::mem::take(&mut self.stats)
    }
}

/// Take the signature packets out of `batches` (marked discard, so the
/// Ed25519 workers skip them).
pub fn take_signature_packets(batches: &mut [solana_perf::packet::PacketBatch]) -> Vec<Bytes> {
    let mut packets = Vec::new();
    for batch in batches.iter_mut() {
        for packet in batch.iter_mut() {
            if packet.meta().discard() {
                continue;
            }
            let Some(data) = packet.data(..) else {
                continue;
            };
            if shred_path::is_packet(data) {
                packets.push(Bytes::copy_from_slice(data));
                packet.meta_mut().set_discard(true);
            }
        }
    }
    packets
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::broadcast_stage::x1_fec_signer::signature_packets,
        solana_entry::entry::create_ticks,
        solana_keypair::Keypair,
        solana_ledger::{
            mldsa_fec_roots::OwnFecRoot,
            shred::{ProcessShredsStats, Shred, ShredId, ShredType, Shredder},
        },
        solana_signer::Signer,
        std::net::SocketAddr,
        x1_mldsa_identity::{Level, MlDsaIdentityKeypair, anchor, cache::AnchoredKey},
        x1_mldsa_pq::fec_signature::{
            FecSetSignature,
            shred_path::{TREE_CODE, TREE_DATA},
        },
    };

    const GENESIS: [u8; 32] = [3; 32];
    const SLOT: Slot = 7;

    struct Leader {
        identity: Keypair,
        key: Arc<MlDsaIdentityKeypair>,
        committee: Arc<Committee>,
    }

    impl Leader {
        fn new() -> Self {
            let identity = Keypair::new();
            let key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[8; 32]).unwrap());
            let vote = Pubkey::new_unique();
            let mut committee = Committee::new(100);
            committee
                .insert_anchored(
                    identity.pubkey(),
                    100,
                    &AnchoredKey {
                        vote_account: vote,
                        level: key.level().as_u8(),
                        commitment: anchor::anchor_commitment(&key, &identity.pubkey(), &vote),
                    },
                    key.level(),
                    Arc::new(key.public_key().to_vec()),
                )
                .unwrap();
            Self {
                identity,
                key,
                committee: Arc::new(committee),
            }
        }

        /// The packets of this leader's signature over `set`'s root, both
        /// trees (data tree first).
        fn signature(&self, set: &[Shred]) -> Vec<Bytes> {
            let own = OwnFecRoot {
                slot: set[0].slot(),
                fec_set_index: set[0].fec_set_index(),
                merkle_root: set[0].merkle_root().unwrap(),
            };
            let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
            signature_packets(
                &own,
                &self.identity.pubkey(),
                std::slice::from_ref(&self.key),
                &self.committee,
                &GENESIS,
                |_| Some(addr),
                None,
            )
            .unwrap()
            .into_iter()
            .map(|(packet, _)| Bytes::from(packet))
            .collect()
        }
    }

    struct Context<'a>(&'a Leader);

    impl FecIngestContext for Context<'_> {
        fn leader(&self, _: Slot) -> Option<Pubkey> {
            Some(self.0.identity.pubkey())
        }
        fn committee(&self, _: Slot) -> Option<Arc<Committee>> {
            Some(self.0.committee.clone())
        }
        fn genesis_hash(&self) -> [u8; 32] {
            GENESIS
        }
    }

    /// `num_sets` chained FEC sets of real merkle shreds (data and coding)
    /// of `SLOT`, signed with the leader's Ed25519 key; the last is
    /// last-in-slot. Also a forged version of FEC set `forged` (other
    /// entries, the same chained root, signed with the same Ed25519 key:
    /// what a quantum attacker can produce).
    fn make_slot(
        leader: &Keypair,
        num_sets: usize,
        forged: usize,
    ) -> (Vec<Vec<Shred>>, Vec<Shred>) {
        let shredder = Shredder::new(SLOT, SLOT - 1, 0, 42).unwrap();
        let make = |seed: u32, last: bool, chained: Hash, next: (u32, u32)| -> Vec<Shred> {
            let mut hash = [0u8; 32];
            hash[..4].copy_from_slice(&seed.to_le_bytes());
            let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
                leader,
                &create_ticks(3, 1, Hash::new_from_array(hash)),
                last,
                chained,
                next.0,
                next.1,
                &mut ProcessShredsStats::default(),
            );
            data.into_iter().chain(code).collect()
        };
        let next = |shreds: &[Shred]| {
            let max = |code: bool| {
                shreds
                    .iter()
                    .filter(|s| s.is_code() == code)
                    .map(|s| s.index())
                    .max()
                    .unwrap()
                    + 1
            };
            (max(false), max(true))
        };
        let mut sets: Vec<Vec<Shred>> = Vec::with_capacity(num_sets);
        let mut forged_set = Vec::new();
        let (mut chained, mut at) = (Hash::new_from_array([0xcc; 32]), (0, 0));
        for i in 0..num_sets {
            let set = make(i as u32, i + 1 == num_sets, chained, at);
            if i == forged {
                forged_set = make(1_000_000, false, chained, at);
                assert_eq!(forged_set[0].fec_set_index(), set[0].fec_set_index());
                assert_ne!(
                    forged_set[0].merkle_root().unwrap(),
                    set[0].merkle_root().unwrap()
                );
            }
            assert!(
                set.iter()
                    .all(|s| s.fec_set_index() == set[0].fec_set_index())
            );
            chained = set[0].merkle_root().unwrap();
            at = next(&set);
            sets.push(set);
        }
        (sets, forged_set)
    }

    fn payloads(shreds: &[Shred]) -> Vec<(shred::Payload, Option<BlockLocation>)> {
        shreds.iter().map(|s| (s.payload().clone(), None)).collect()
    }

    fn active_roots() -> MlDsaFecRoots {
        let roots = MlDsaFecRoots::default();
        roots.set_root(SLOT - 1, true);
        roots
    }

    /// Phase 4: a 200-FEC-set slot at a 200 ms slot time (one FEC set every
    /// millisecond). Every FEC set's signature (3 packets per tree) is
    /// verified as it arrives and relayed down both trees; every honest
    /// shred goes on (retransmit and insertion) as soon as its set is
    /// verified, none held past it. A forged FEC set that arrives *before*
    /// its signature is held, and dropped once the signature arrives: it is
    /// never passed on. A forged set past the leader's last FEC set is
    /// dropped.
    #[test]
    fn two_hundred_fec_sets_verified_set_by_set() {
        const NUM_SETS: usize = 200;
        const FORGED: usize = 100;
        let leader = Leader::new();
        let context = Context(&leader);
        let (sets, forged) = make_slot(&leader.identity, NUM_SETS, FORGED);
        for shred in sets.iter().flatten().chain(&forged) {
            assert!(shred.payload().len() <= shred_path::MAX_CHUNK_LEN + shred_path::CHUNK_OFFSET);
        }
        let signatures: Vec<Vec<Bytes>> = sets.iter().map(|set| leader.signature(set)).collect();
        assert!(signatures.iter().all(|packets| packets.len() == 6));
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let start = Instant::now();
        let mut passed: Vec<shred::Payload> = Vec::new();
        let mut relayed = 0;
        let mut verify_time = Duration::ZERO;
        for (i, set) in sets.iter().enumerate() {
            let now = start + Duration::from_millis(i as u64);
            if i == FORGED {
                // The attacker's set first: held (the leader signs this
                // slot), not passed on.
                let ready = ingest.admit(payloads(&forged), &context, &roots, now);
                assert!(ready.is_empty());
                assert_eq!(ingest.num_held(), forged.len());
            }
            let timer = Instant::now();
            relayed += ingest
                .on_packets(signatures[i].clone(), &context, &roots)
                .len();
            verify_time += timer.elapsed();
            passed.extend(ingest.poll(&context, &roots, now));
            passed.extend(
                ingest
                    .admit(payloads(set), &context, &roots, now)
                    .into_iter()
                    .map(|(shred, _)| shred),
            );
            assert_eq!(ingest.num_held(), 0, "set {i}");
        }
        // Every FEC set verified, every signature relayed down both trees
        // once (a repeated packet is not relayed again).
        for set in &sets {
            assert_eq!(
                roots.verified_root(SLOT, set[0].fec_set_index()),
                set[0].merkle_root().ok()
            );
        }
        assert_eq!(relayed, NUM_SETS * 6);
        assert!(
            ingest
                .on_packets(signatures[0].clone(), &context, &roots)
                .is_empty()
        );
        // Exactly the honest shreds went on, each once; no forged one.
        let honest: Vec<shred::Payload> =
            sets.iter().flatten().map(|s| s.payload().clone()).collect();
        assert_eq!(passed, honest);
        let stats = ingest.take_stats();
        // One ML-DSA verification per FEC set: the second tree's copy of a
        // signature (same chunks) is not verified again.
        assert_eq!(stats.num_signatures_verified, NUM_SETS);
        assert_eq!(stats.num_dropped, forged.len());
        assert_eq!(stats.num_held, forged.len());
        assert_eq!(stats.num_hold_timeouts, 0);
        assert_eq!(stats.num_signatures_invalid, 0);
        // The leader's last FEC set is known: a set past it is dropped.
        let past_last = make_slot(&leader.identity, NUM_SETS + 1, NUM_SETS).0;
        let ready = ingest.admit(
            payloads(&past_last[NUM_SETS]),
            &context,
            &roots,
            start + Duration::from_millis(201),
        );
        assert!(ready.is_empty());
        assert_eq!(ingest.num_held(), 0);
        println!("verify time for {NUM_SETS} FEC sets: {verify_time:?}");
    }

    /// Liveness: a held set is released unchecked after `HOLD_TIMEOUT`;
    /// after `MAX_TIMEOUTS_PER_SLOT` timeouts the slot is no longer held,
    /// and a leader with no verified signature in that slot is no longer
    /// treated as signing.
    #[test]
    fn hold_times_out_and_unsigned_leaders_are_not_held() {
        let leader = Leader::new();
        let context = Context(&leader);
        let (sets, _) = make_slot(&leader.identity, 8, 0);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        // Set 0 signed: the slot is held from now on.
        ingest.on_packets(leader.signature(&sets[0]), &context, &roots);
        assert_eq!(
            ingest.admit(payloads(&sets[0]), &context, &roots, t0).len(),
            sets[0].len()
        );
        // Sets 1 to 3 without signatures: held until the deadline.
        for set in &sets[1..4] {
            assert!(ingest.admit(payloads(set), &context, &roots, t0).is_empty());
        }
        assert_eq!(ingest.next_deadline(), Some(t0 + HOLD_TIMEOUT));
        assert!(
            ingest
                .poll(&context, &roots, t0 + HOLD_TIMEOUT / 2)
                .is_empty()
        );
        let released = ingest.poll(&context, &roots, t0 + HOLD_TIMEOUT);
        assert_eq!(
            released.len(),
            sets[1..4].iter().map(Vec::len).sum::<usize>()
        );
        assert_eq!(ingest.take_stats().num_hold_timeouts, 3);
        // Three timeouts: the slot is no longer held.
        assert_eq!(
            ingest.admit(payloads(&sets[4]), &context, &roots, t0).len(),
            sets[4].len()
        );
        assert_eq!(ingest.num_held(), 0);

        // Another slot of the same leader without any signature: held (the
        // leader signed slot 7), times out once, and the leader is then not
        // held to signing any more.
        let shredder = Shredder::new(SLOT + 1, SLOT, 0, 42).unwrap();
        let (data, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader.identity,
            &create_ticks(3, 1, Hash::new_unique()),
            true,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );
        assert!(
            ingest
                .admit(payloads(&data[..1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.poll(&context, &roots, t0 + HOLD_TIMEOUT).len(), 1);
        assert_eq!(
            ingest
                .admit(payloads(&data[1..]), &context, &roots, t0)
                .len(),
            data.len() - 1
        );
    }

    /// Review 3 M2 under the hold: shreds that block-id repair fetches into
    /// the alternate column are never held or dropped; a slot released by
    /// block-id repair (`stop_filtering`) lets its held shreds go at once;
    /// repaired shreds of the original column are filtered, never held.
    #[test]
    fn certified_block_shreds_are_never_held() {
        let leader = Leader::new();
        let context = Context(&leader);
        let (sets, forged) = make_slot(&leader.identity, 3, 1);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let now = Instant::now();
        ingest.on_packets(leader.signature(&sets[0]), &context, &roots);
        // FEC set 1 (forged version) by repair into the alternate column:
        // passed on; into the original column: not held (unverified) .
        let alternate = Some(BlockLocation::Alternate {
            block_id: Hash::new_unique(),
        });
        let with = |location| -> Vec<_> {
            forged
                .iter()
                .map(|s| (s.payload().clone(), location))
                .collect()
        };
        assert_eq!(
            ingest.admit(with(alternate), &context, &roots, now).len(),
            forged.len()
        );
        assert_eq!(
            ingest
                .admit(with(Some(BlockLocation::Original)), &context, &roots, now)
                .len(),
            forged.len()
        );
        // By turbine: held.
        assert!(ingest.admit(with(None), &context, &roots, now).is_empty());
        assert_eq!(ingest.num_held(), forged.len());
        // Block-id repair wants the certified block: released at once.
        assert!(roots.stop_filtering(SLOT));
        assert_eq!(ingest.poll(&context, &roots, now).len(), forged.len());
        // And the slot is no longer held or filtered.
        ingest.on_packets(leader.signature(&sets[1]), &context, &roots);
        assert_eq!(
            ingest.admit(with(None), &context, &roots, now).len(),
            forged.len()
        );
    }

    /// Signature packets from a third party: a tampered chunk, a signature
    /// by another key, or one for a slot whose leader is another node, are
    /// refused, not relayed and record nothing. Once a FEC set is verified
    /// through one tree, other bytes for the same root down the other tree
    /// are still verified (and refused), not relayed on the cached result.
    #[test]
    fn bad_signatures_are_refused() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        // A signature by another ML-DSA key in the leader's name (the
        // signer refuses a key the committee does not anchor, so built by
        // hand).
        let impostor_key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let impostor_signature = FecSetSignature::sign(
            &impostor_key,
            &GENESIS,
            SLOT,
            sets[0][0].fec_set_index(),
            sets[0][0].merkle_root().unwrap().to_bytes(),
            leader.identity.pubkey(),
        );
        let impostor = [TREE_DATA, TREE_CODE]
            .into_iter()
            .flat_map(|tree| shred_path::packets(&impostor_signature, tree))
            .map(Bytes::from)
            .collect::<Vec<_>>();
        let data_tree = |packets: Vec<Bytes>| -> Vec<Bytes> { packets[..3].to_vec() };
        let code_tree = |packets: Vec<Bytes>| -> Vec<Bytes> { packets[3..].to_vec() };
        let mut packets = data_tree(leader.signature(&sets[0]));
        let mut tampered = packets[0].to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        packets[0] = Bytes::from(tampered);
        assert!(
            ingest
                .on_packets(packets, &Context(&leader), &roots)
                .is_empty()
        );
        let forged = data_tree(impostor.clone());
        assert!(
            ingest
                .on_packets(forged, &Context(&leader), &roots)
                .is_empty()
        );
        // The schedule names another leader.
        let other = Leader::new();
        assert!(
            ingest
                .on_packets(
                    data_tree(leader.signature(&sets[0])),
                    &Context(&other),
                    &roots
                )
                .is_empty()
        );
        assert_eq!(roots.verified_root(SLOT, 0), None);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_bad_packets, 1);
        assert_eq!(stats.num_signatures_invalid, 2);
        assert_eq!(stats.num_signatures_verified, 0);
        // The data tree's real signature verifies; the impostor's bytes for
        // the same root down the code tree do not ride on it.
        assert_eq!(
            ingest
                .on_packets(
                    data_tree(leader.signature(&sets[0])),
                    &Context(&leader),
                    &roots
                )
                .len(),
            3
        );
        assert!(
            ingest
                .on_packets(code_tree(impostor.clone()), &Context(&leader), &roots)
                .is_empty()
        );
        assert_eq!(
            ingest
                .on_packets(
                    code_tree(leader.signature(&sets[0])),
                    &Context(&leader),
                    &roots
                )
                .len(),
            3
        );
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_invalid, 1);
        assert_eq!(stats.num_signatures_verified, 1);
        // Gate off: nothing is tracked.
        let inactive = MlDsaFecRoots::default();
        assert!(
            FecSignatureIngest::default()
                .on_packets(leader.signature(&sets[0]), &Context(&leader), &inactive)
                .is_empty()
        );
    }

    /// The leader's signer: the data tree's packets to the data tree's
    /// root and to the next leader, the coding tree's to its root; nothing
    /// from a key the committee does not anchor.
    #[test]
    fn signer_targets_tree_roots_and_next_leader() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        let own = OwnFecRoot {
            slot: SLOT,
            fec_set_index: 0,
            merkle_root: sets[0][0].merkle_root().unwrap(),
        };
        let addr = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        let tree_root = |shred_id: &ShredId| {
            assert_eq!((shred_id.slot(), shred_id.index()), (SLOT, 0));
            Some(match shred_id.shred_type() {
                ShredType::Data => addr(1),
                ShredType::Code => addr(2),
            })
        };
        let packets = signature_packets(
            &own,
            &leader.identity.pubkey(),
            std::slice::from_ref(&leader.key),
            &leader.committee,
            &GENESIS,
            tree_root,
            Some(addr(3)),
        )
        .unwrap();
        let count = |port: u16, tree: u8| {
            packets
                .iter()
                .filter(|(packet, to)| *to == addr(port) && packet[5] == tree)
                .count()
        };
        assert_eq!(packets.len(), 9);
        assert_eq!(count(1, TREE_DATA), 3);
        assert_eq!(count(3, TREE_DATA), 3);
        assert_eq!(count(2, TREE_CODE), 3);
        // The next leader is the data tree's root: sent once.
        let packets = signature_packets(
            &own,
            &leader.identity.pubkey(),
            std::slice::from_ref(&leader.key),
            &leader.committee,
            &GENESIS,
            tree_root,
            Some(addr(1)),
        )
        .unwrap();
        assert_eq!(packets.len(), 6);
        let other = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        assert!(
            signature_packets(
                &own,
                &leader.identity.pubkey(),
                &[Arc::new(other)],
                &leader.committee,
                &GENESIS,
                tree_root,
                None,
            )
            .is_none()
        );
    }

    /// Real UDP: a leader's signer output for a 200-FEC-set slot, sent at the
    /// 200 ms slot time (one FEC set per millisecond, both trees) from one
    /// socket to another, arrives whole (every packet ≤ 1,232 bytes), and
    /// every FEC set is verified at the receiver.
    #[test]
    fn two_hundred_fec_set_signatures_over_udp() {
        const NUM_SETS: usize = 200;
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, NUM_SETS, 0);
        let receiver = solana_net_utils::sockets::bind_to_localhost_unique().unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let addr = receiver.local_addr().unwrap();
        let sender = solana_net_utils::sockets::bind_to_localhost_unique().unwrap();
        let packets: Vec<Vec<(Vec<u8>, SocketAddr)>> = sets
            .iter()
            .map(|set| {
                let own = OwnFecRoot {
                    slot: SLOT,
                    fec_set_index: set[0].fec_set_index(),
                    merkle_root: set[0].merkle_root().unwrap(),
                };
                signature_packets(
                    &own,
                    &leader.identity.pubkey(),
                    std::slice::from_ref(&leader.key),
                    &leader.committee,
                    &GENESIS,
                    |_| Some(addr),
                    None,
                )
                .unwrap()
            })
            .collect();
        let expected = packets.iter().map(Vec::len).sum::<usize>();
        assert_eq!(expected, NUM_SETS * 6);
        let reader = std::thread::spawn(move || {
            let mut received = Vec::new();
            let mut buf = [0u8; 2_048];
            while received.len() < expected {
                let Ok((len, _)) = receiver.recv_from(&mut buf) else {
                    break;
                };
                received.push(Bytes::copy_from_slice(&buf[..len]));
            }
            received
        });
        let start = Instant::now();
        for (i, set_packets) in packets.into_iter().enumerate() {
            for (packet, to) in set_packets {
                assert!(packet.len() <= shred_path::MAX_CHUNK_LEN + shred_path::CHUNK_OFFSET);
                sender.send_to(&packet, to).unwrap();
            }
            let due = start + Duration::from_millis(i as u64 + 1);
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
        }
        let received = reader.join().unwrap();
        assert_eq!(received.len(), expected);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        assert_eq!(
            ingest.on_packets(received, &Context(&leader), &roots).len(),
            expected
        );
        for set in &sets {
            assert_eq!(
                roots.verified_root(SLOT, set[0].fec_set_index()),
                set[0].merkle_root().ok()
            );
        }
    }
}
