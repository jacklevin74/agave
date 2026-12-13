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
//! * reassembles them per (slot, FEC set, root, chunk hashes, tree) (at
//!   most [`MAX_REASSEMBLIES_PER_SET`] per FEC set and [`MAX_REASSEMBLIES`]
//!   in all, evicting from the latest slot), checks every chunk
//!   against its hash, and verifies each signature once against the
//!   anchored key of the slot's leader (the committee the Votor checkpoint
//!   service publishes in `MlDsaFecRoots`), at most
//!   [`MAX_VERIFICATIONS_PER_CALL`] per call, those of FEC sets with held
//!   shreds first, and at most [`MAX_INVALID_PER_SET`] failures per FEC
//!   set; a verified root is recorded in `MlDsaFecRoots`;
//! * relays the packets of a verified signature to its children in that
//!   tree (through the retransmit stage, as for a shred), once per tree;
//!   nothing for a slot it no longer filters;
//! * holds the turbine shreds of a FEC set whose root is not verified yet,
//!   when the slot's leader signs (a verified signature for this slot, or
//!   one for a recent slot of that leader), until the set is decided: by
//!   its signature, or by the next set's verified shreds, whose chained
//!   root is its root. Then the leader's shreds go on (retransmit and
//!   insertion) and every other shred of the set is dropped. A set past
//!   the leader's verified last FEC set is dropped too.
//!
//! Review 4 M1, timing: a held set is never released unchecked before the
//! slot's expected end, taken from the arrival of the leader's verified
//! signatures (of this slot, else of the latest signed slot plus the slot
//! duration), which an Ed25519 forger cannot move; so sending a forged set
//! early gains nothing. Past that end a set the leader provably reached (at
//! most one set past its highest signed set) goes on unchecked after
//! [`HOLD_TIMEOUT`] (its signature was lost) and counts toward
//! [`MAX_TIMEOUTS_PER_SLOT`], after which the slot is no longer held; any
//! other set after [`UNREACHED_TIMEOUT`], counting toward nothing, and a
//! slot that got no verified signature by then demotes its leader (no
//! longer held to signing). The hold is capped per FEC set (four roots),
//! per slot and in all; over a cap shreds are dropped (latest slots first),
//! never passed unchecked; honest ones come back through repair.
//!
//! Shreds that block-id repair fetches into the alternate column are never
//! held nor filtered, and a slot released by block-id repair
//! (`MlDsaFecRoots::stop_filtering`, review 3 M2) lets its held shreds go
//! at once. Repaired shreds of the original column are filtered, not held.

use {
    bytes::Bytes,
    solana_clock::Slot,
    solana_hash::Hash,
    solana_ledger::{
        blockstore_meta::BlockLocation,
        mldsa_fec_roots::{MlDsaFecRoots, Recorded, ShredCheck, Verdict, shred_check},
        shred::{self, DATA_SHREDS_PER_FEC_BLOCK, MAX_DATA_SHREDS_PER_SLOT},
    },
    solana_pubkey::Pubkey,
    std::{
        collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
        sync::Arc,
        time::{Duration, Instant},
    },
    x1_mldsa_pq::{committee::Committee, fec_signature::shred_path},
};

/// How long a held FEC set the leader has provably reached (at most one set
/// past its highest ML-DSA-signed set in the slot) waits for its signature
/// past the later of its first shred and the slot's expected end.
pub const HOLD_TIMEOUT: Duration = Duration::from_millis(100);
/// The same for any other held FEC set (a slot with no verified signature
/// yet, or a set further ahead).
pub const UNREACHED_TIMEOUT: Duration = Duration::from_secs(1);
/// Timeouts of reached sets after which a slot is no longer held.
pub const MAX_TIMEOUTS_PER_SLOT: u32 = 3;
/// Shreds held at most. Past it the held set of the latest slot is dropped
/// (if later than the incoming shred's), else the incoming shred is:
/// nothing over a cap passes unchecked.
pub const MAX_HELD_SHREDS: usize = 32_768;
/// Shreds held per slot at most (over it, dropped).
pub const MAX_HELD_SHREDS_PER_SLOT: usize = 8_192;
/// Distinct merkle roots held per FEC set at most (over it, dropped).
pub const MAX_HELD_ROOTS_PER_SET: usize = 4;
/// A FEC set's data and coding shreds.
const SHREDS_PER_SET: usize = 2 * DATA_SHREDS_PER_FEC_BLOCK;
/// Signatures being reassembled at most (the oldest is evicted).
pub const MAX_REASSEMBLIES: usize = 8_192;
/// Signatures being reassembled per FEC set at most (the set's oldest is
/// evicted): two trees, two roots.
pub const MAX_REASSEMBLIES_PER_SET: usize = 4;
/// Reassembled signatures waiting for verification at most.
pub const MAX_PENDING_VERIFICATIONS: usize = 2_048;
/// ML-DSA verifications per call of [`FecSignatureIngest::on_packets`]
/// (the rest wait for the next call).
pub const MAX_VERIFICATIONS_PER_CALL: usize = 32;
/// Failed verifications per FEC set after which no more are tried for it.
pub const MAX_INVALID_PER_SET: u32 = 4;
/// A leader that signed one of its slots is held to signing its slots up to
/// this many slots later.
pub const SIGNING_LEADER_MEMORY_SLOTS: Slot = 100_000;
/// Verified signatures remembered (to verify each once).
const MAX_VERIFIED: usize = 65_536;
const SET: u32 = DATA_SHREDS_PER_FEC_BLOCK as u32;

/// What the ingest looks up: the slot's leader, the epoch's committee, the
/// cluster and the slot duration.
pub trait FecIngestContext {
    fn leader(&self, slot: Slot) -> Option<Pubkey>;
    fn committee(&self, slot: Slot) -> Option<Arc<Committee>>;
    fn genesis_hash(&self) -> [u8; 32];
    fn slot_duration(&self) -> Duration;
}

type ReassemblyKey = (Slot, u32, [u8; 32], [u8; 32], u8);

struct Reassembly {
    count: usize,
    packets: Vec<Option<Bytes>>,
}

struct Candidate {
    key: ReassemblyKey,
    packets: Vec<Bytes>,
}

#[derive(Default)]
struct SlotHold {
    /// Timeouts of reached sets.
    timeouts: u32,
    hold_off: bool,
    /// When the slot's first ML-DSA-verified signature arrived: the slot's
    /// clock (attackers cannot move it).
    first_signed_at: Option<Instant>,
    /// The highest FEC set index with an ML-DSA-verified signature.
    highest_signed: Option<u32>,
    held_shreds: usize,
    /// The slot's leader, looked up once.
    leader: Option<Option<Pubkey>>,
    /// Failed verifications per FEC set index.
    invalid: HashMap<u32, u32>,
}

struct HeldSet {
    first_arrival: Instant,
    roots: Vec<Hash>,
    shreds: Vec<shred::Payload>,
}

/// Counters, reported with the shred sigverify datapoint.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FecIngestStats {
    pub num_packets: usize,
    pub num_bad_packets: usize,
    pub num_signatures_verified: usize,
    pub num_signatures_invalid: usize,
    /// Signatures not verified: the FEC set's failure cap, or a full queue.
    pub num_signatures_refused: usize,
    pub num_relayed_packets: usize,
    pub num_held: usize,
    pub num_released_verified: usize,
    pub num_dropped: usize,
    /// Reached sets released unchecked (counted toward the slot's cap).
    pub num_hold_timeouts: usize,
    /// Other sets released unchecked, a second past the slot's expected end.
    pub num_hold_expired: usize,
    /// Shreds dropped over a hold cap.
    pub num_hold_full: usize,
}

impl FecIngestStats {
    pub fn accumulate(&mut self, other: &Self) {
        self.num_packets += other.num_packets;
        self.num_bad_packets += other.num_bad_packets;
        self.num_signatures_verified += other.num_signatures_verified;
        self.num_signatures_invalid += other.num_signatures_invalid;
        self.num_signatures_refused += other.num_signatures_refused;
        self.num_relayed_packets += other.num_relayed_packets;
        self.num_held += other.num_held;
        self.num_released_verified += other.num_released_verified;
        self.num_dropped += other.num_dropped;
        self.num_hold_timeouts += other.num_hold_timeouts;
        self.num_hold_expired += other.num_hold_expired;
        self.num_hold_full += other.num_hold_full;
    }
}

type VerifiedKey = (Slot, u32, [u8; 32], [u8; 32]);

/// See the module documentation.
pub struct FecSignatureIngest {
    reassemblies: HashMap<ReassemblyKey, Reassembly>,
    set_reassemblies: BTreeMap<(Slot, u32), Vec<ReassemblyKey>>,
    /// Reassembled signatures to verify, by (priority, arrival).
    pending: BTreeMap<(u8, u64), Candidate>,
    pending_seq: u64,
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
    /// The highest slot with a verified signature and when its first one
    /// arrived: the clock for later slots.
    clock: Option<(Slot, Instant)>,
    slot_duration: Duration,
    pub stats: FecIngestStats,
}

impl Default for FecSignatureIngest {
    fn default() -> Self {
        Self {
            reassemblies: HashMap::new(),
            set_reassemblies: BTreeMap::new(),
            pending: BTreeMap::new(),
            pending_seq: 0,
            verified: HashSet::new(),
            verified_order: VecDeque::new(),
            relayed: HashSet::new(),
            held: BTreeMap::new(),
            num_held: 0,
            slots: BTreeMap::new(),
            dirty: BTreeSet::new(),
            signing_leaders: HashMap::new(),
            clock: None,
            slot_duration: Duration::from_millis(400),
            stats: FecIngestStats::default(),
        }
    }
}

impl FecSignatureIngest {
    /// Signature packets from the shred path. Returns the packets to relay
    /// (those of signatures verified now or before, once per tree). Verifies
    /// at most [`MAX_VERIFICATIONS_PER_CALL`] signatures, those of FEC sets
    /// with held shreds of that root or the next set of a signed slot
    /// first; call again (with no packets) while [`Self::has_work`].
    pub fn on_packets(
        &mut self,
        packets: impl IntoIterator<Item = Bytes>,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> Vec<Bytes> {
        self.slot_duration = context.slot_duration();
        let mut relay = Vec::new();
        for bytes in packets {
            self.stats.num_packets += 1;
            let Some(packet) = shred_path::parse(&bytes) else {
                self.stats.num_bad_packets += 1;
                continue;
            };
            // Only the index of a FEC set a slot can have (review 4 S4).
            if !packet.fec_set_index.is_multiple_of(SET)
                || packet.fec_set_index as usize >= MAX_DATA_SHREDS_PER_SLOT
            {
                self.stats.num_bad_packets += 1;
                continue;
            }
            // Not for a slot this node no longer filters (released, or the
            // leader equivocated), nor for a gate that is off.
            if !fec_roots.filters(packet.slot) {
                continue;
            }
            let (slot, fec_set_index, root) =
                (packet.slot, packet.fec_set_index, packet.merkle_root);
            if self
                .relayed
                .contains(&(slot, fec_set_index, root, packet.tree))
            {
                continue;
            }
            let key = (slot, fec_set_index, root, packet.digest, packet.tree);
            let count = usize::from(packet.count);
            if !self.reassemblies.contains_key(&key) && !self.start_reassembly(key, count) {
                self.stats.num_signatures_refused =
                    self.stats.num_signatures_refused.saturating_add(1);
                continue;
            }
            let Some(reassembly) = self.reassemblies.get_mut(&key) else {
                continue;
            };
            if reassembly.count != count {
                continue;
            }
            reassembly.packets[usize::from(packet.index)].get_or_insert(bytes.clone());
            if reassembly.packets.iter().any(Option::is_none) {
                continue;
            }
            let Some(reassembly) = self.end_reassembly(&key) else {
                continue;
            };
            let packets: Vec<Bytes> = reassembly.packets.into_iter().flatten().collect();
            self.queue_candidate(Candidate { key, packets });
        }
        relay.extend(self.verify_pending(context, fec_roots));
        relay
    }

    /// Starts reassembling `key`: at most [`MAX_REASSEMBLIES_PER_SET`] per FEC
    /// set (the oldest of the set evicted) and [`MAX_REASSEMBLIES`] in all,
    /// evicting from the latest slot (review 4 S4: a flood for far slots
    /// evicts itself, not the partial signatures of the slot being
    /// received). Returns false if `key` is for that latest slot itself and
    /// all is full.
    fn start_reassembly(&mut self, key: ReassemblyKey, count: usize) -> bool {
        let set = (key.0, key.1);
        let set_keys = self.set_reassemblies.entry(set).or_default();
        if set_keys.len() >= MAX_REASSEMBLIES_PER_SET {
            let oldest = set_keys.remove(0);
            self.reassemblies.remove(&oldest);
        }
        if set_keys.is_empty() {
            self.set_reassemblies.remove(&set);
        }
        while self.reassemblies.len() >= MAX_REASSEMBLIES {
            let Some(mut latest) = self.set_reassemblies.last_entry() else {
                break;
            };
            if latest.key().0 <= key.0 {
                return false;
            }
            let evicted = latest.get_mut().remove(0);
            if latest.get().is_empty() {
                latest.remove();
            }
            self.reassemblies.remove(&evicted);
        }
        self.set_reassemblies.entry(set).or_default().push(key);
        self.reassemblies.insert(
            key,
            Reassembly {
                count,
                packets: vec![None; count],
            },
        );
        true
    }

    fn end_reassembly(&mut self, key: &ReassemblyKey) -> Option<Reassembly> {
        let set = (key.0, key.1);
        if let Some(keys) = self.set_reassemblies.get_mut(&set) {
            keys.retain(|k| k != key);
            if keys.is_empty() {
                self.set_reassemblies.remove(&set);
            }
        }
        self.reassemblies.remove(key)
    }

    fn queue_candidate(&mut self, candidate: Candidate) {
        let (slot, fec_set_index, root, _, _) = candidate.key;
        let state = self.slots.get(&slot);
        let root_hash = Hash::new_from_array(root);
        let held_root = self
            .held
            .get(&(slot, fec_set_index))
            .is_some_and(|held| held.roots.contains(&root_hash));
        let next_expected = state
            .and_then(|state| state.highest_signed)
            .map_or(0, |highest| highest.saturating_add(SET));
        let priority = u8::from(!(held_root || fec_set_index == next_expected));
        let entry = (priority, self.pending_seq);
        self.pending_seq = self.pending_seq.wrapping_add(1);
        if self.pending.len() >= MAX_PENDING_VERIFICATIONS {
            match self.pending.last_key_value() {
                Some((last, _)) if *last > entry => {
                    let last = *last;
                    self.pending.remove(&last);
                }
                _ => {
                    self.stats.num_signatures_refused += 1;
                    return;
                }
            }
            self.stats.num_signatures_refused += 1;
        }
        self.pending.insert(entry, candidate);
    }

    fn verify_pending(
        &mut self,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> Vec<Bytes> {
        let mut relay = Vec::new();
        let mut verifications = 0;
        while verifications < MAX_VERIFICATIONS_PER_CALL {
            let Some((_, Candidate { key, packets })) = self.pending.pop_first() else {
                break;
            };
            let (slot, fec_set_index, root, digest, tree) = key;
            if !fec_roots.filters(slot) || self.relayed.contains(&(slot, fec_set_index, root, tree))
            {
                continue;
            }
            if !self.verified.contains(&(slot, fec_set_index, root, digest)) {
                let invalid = self
                    .slots
                    .get(&slot)
                    .and_then(|state| state.invalid.get(&fec_set_index))
                    .copied()
                    .unwrap_or_default();
                if invalid >= MAX_INVALID_PER_SET {
                    self.stats.num_signatures_refused += 1;
                    continue;
                }
                verifications += 1;
                match self.verify(&packets, context, fec_roots) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        *self
                            .slots
                            .entry(slot)
                            .or_default()
                            .invalid
                            .entry(fec_set_index)
                            .or_default() += 1;
                        continue;
                    }
                }
            }
            self.relayed.insert((slot, fec_set_index, root, tree));
            self.stats.num_relayed_packets += packets.len();
            relay.extend(packets);
        }
        relay
    }

    /// Verify a reassembled signature: `None` if invalid, else whether to
    /// relay it (its root was recorded or known).
    fn verify(
        &mut self,
        packets: &[Bytes],
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> Option<bool> {
        let parsed: Vec<_> = packets
            .iter()
            .filter_map(|p| shred_path::parse(p))
            .collect();
        let first = parsed.first()?;
        let id = (
            first.slot,
            first.fec_set_index,
            first.merkle_root,
            first.digest,
        );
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
            return None;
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
        if recorded == Recorded::Ignored {
            return Some(false);
        }
        let now = Instant::now();
        let state = self.slots.entry(slot).or_default();
        let first_signed_at = *state.first_signed_at.get_or_insert(now);
        state.highest_signed = Some(
            state
                .highest_signed
                .map_or(fec_set_index, |highest| highest.max(fec_set_index)),
        );
        if self.clock.is_none_or(|(clock_slot, _)| slot > clock_slot) {
            self.clock = Some((slot, first_signed_at));
        }
        if let Some(leader) = context.leader(slot) {
            let last = self.signing_leaders.entry(leader).or_default();
            *last = (*last).max(slot);
        }
        self.dirty.insert(slot);
        Some(true)
    }

    /// The slot's expected end, from its first verified signature, else
    /// from the clock (the latest slot with one): never from anything an
    /// Ed25519 forger controls.
    fn expected_end(&self, slot: Slot) -> Option<Instant> {
        let duration = self.slot_duration;
        if let Some(at) = self
            .slots
            .get(&slot)
            .and_then(|state| state.first_signed_at)
        {
            return at.checked_add(duration);
        }
        let (clock_slot, at) = self.clock?;
        if slot <= clock_slot {
            return Some(at);
        }
        let slots = u32::try_from(slot - clock_slot + 1).unwrap_or(u32::MAX);
        at.checked_add(duration.checked_mul(slots)?)
    }

    /// Whether the leader has provably reached FEC set `fec_set_index` of
    /// `slot`: at most one set past its highest verified signature there.
    fn reached(&self, slot: Slot, fec_set_index: u32) -> bool {
        self.slots
            .get(&slot)
            .and_then(|state| state.highest_signed)
            .is_some_and(|highest| fec_set_index <= highest.saturating_add(SET))
    }

    fn deadline(&self, (slot, fec_set_index): (Slot, u32), held: &HeldSet) -> Instant {
        let start = match self.expected_end(slot) {
            Some(end) => end.max(held.first_arrival),
            // The clock overflowed: as far as it goes.
            None if self.clock.is_some() => return held.first_arrival + UNREACHED_TIMEOUT * 60,
            None => held.first_arrival,
        };
        let wait = if self.reached(slot, fec_set_index) {
            HOLD_TIMEOUT
        } else {
            UNREACHED_TIMEOUT
        };
        start + wait
    }

    fn should_hold(
        &mut self,
        slot: Slot,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> bool {
        if !fec_roots.filters(slot) {
            return false;
        }
        let state = self.slots.entry(slot).or_default();
        if state.hold_off {
            return false;
        }
        if state.first_signed_at.is_some() {
            return true;
        }
        let leader = *state.leader.get_or_insert_with(|| context.leader(slot));
        leader
            .and_then(|leader| self.signing_leaders.get(&leader))
            .is_some_and(|signed| slot <= signed.saturating_add(SIGNING_LEADER_MEMORY_SLOTS))
    }

    /// Classify the shreds that passed their Ed25519 check: returns those
    /// to go on (retransmit and insertion) now; holds a signing leader's
    /// unverified turbine shreds, drops contradicted ones.
    pub fn admit(
        &mut self,
        shreds: Vec<(shred::Payload, Option<BlockLocation>)>,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<(shred::Payload, Option<BlockLocation>)> {
        self.slot_duration = context.slot_duration();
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
                Verdict::Unfiltered => ready.push((shred, location)),
                Verdict::Verified => {
                    // A verified shred may decide held sets of its slot
                    // through its chained root (review 4 S2).
                    if let Some(slot) = shred::layout::get_slot(shred.as_ref())
                        && self
                            .held
                            .range((slot, 0)..=(slot, u32::MAX))
                            .next()
                            .is_some()
                    {
                        self.dirty.insert(slot);
                    }
                    ready.push((shred, location));
                }
                Verdict::Unverified => {
                    let Some(check) = shred_check(shred.as_ref()) else {
                        ready.push((shred, location));
                        continue;
                    };
                    if location.is_some() || !self.should_hold(check.slot, context, fec_roots) {
                        ready.push((shred, location));
                    } else {
                        self.hold(check, shred, now);
                    }
                }
            }
        }
        ready
    }

    /// Hold `shred`, within the caps; over a cap it is dropped.
    fn hold(&mut self, check: ShredCheck, shred: shred::Payload, now: Instant) {
        let key = (check.slot, check.fec_set_index);
        if let Some(held) = self.held.get(&key) {
            let new_root = !held.roots.contains(&check.root);
            if (new_root && held.roots.len() >= MAX_HELD_ROOTS_PER_SET)
                || held.shreds.len() >= MAX_HELD_ROOTS_PER_SET * SHREDS_PER_SET
            {
                self.stats.num_hold_full += 1;
                return;
            }
        }
        if self
            .slots
            .get(&check.slot)
            .is_some_and(|state| state.held_shreds >= MAX_HELD_SHREDS_PER_SLOT)
        {
            self.stats.num_hold_full += 1;
            return;
        }
        while self.num_held >= MAX_HELD_SHREDS {
            // Earlier slots first: drop the latest slot's last held set.
            let Some(last) = self.held.last_key_value().map(|(key, _)| *key) else {
                break;
            };
            if last.0 <= check.slot {
                self.stats.num_hold_full += 1;
                return;
            }
            self.stats.num_hold_full += self.take_held(last).len();
        }
        let held = self.held.entry(key).or_insert_with(|| HeldSet {
            first_arrival: now,
            roots: Vec::new(),
            shreds: Vec::new(),
        });
        if !held.roots.contains(&check.root) {
            held.roots.push(check.root);
        }
        held.shreds.push(shred);
        self.num_held += 1;
        self.slots.entry(check.slot).or_default().held_shreds += 1;
        self.stats.num_held += 1;
    }

    /// Held shreds that can go on now: those of sets verified since (the
    /// others of those sets are dropped), of released slots, and of sets
    /// past their deadline.
    pub fn poll(
        &mut self,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<shred::Payload> {
        self.slot_duration = context.slot_duration();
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
                .filter(|(key, held)| self.deadline(**key, held) <= now)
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
            let (slot, fec_set_index) = key;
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
            if self.deadline(key, held) > now {
                continue;
            }
            // Past the deadline: let the set go unchecked.
            let reached = self.reached(slot, fec_set_index);
            ready.extend(self.take_held(key));
            let state = self.slots.entry(slot).or_default();
            if reached {
                // Only a set the leader provably reached counts toward the
                // slot's cap (review 4 M1).
                self.stats.num_hold_timeouts += 1;
                state.timeouts = state.timeouts.saturating_add(1);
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
                continue;
            }
            self.stats.num_hold_expired += 1;
            // No verified signature in this slot a second past its expected
            // end: the leader is no longer held to signing (a leader that
            // signs this slot is not demoted, however early forged shreds
            // came).
            if state.first_signed_at.is_none()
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
        let Some(held) = self.held.remove(&key) else {
            return Vec::new();
        };
        self.num_held = self.num_held.saturating_sub(held.shreds.len());
        if let Some(state) = self.slots.get_mut(&key.0) {
            state.held_shreds = state.held_shreds.saturating_sub(held.shreds.len());
        }
        held.shreds
    }

    /// Everything held (the gate went off).
    pub fn drain(&mut self) -> Vec<shred::Payload> {
        self.num_held = 0;
        for state in self.slots.values_mut() {
            state.held_shreds = 0;
        }
        std::mem::take(&mut self.held)
            .into_values()
            .flat_map(|held| held.shreds)
            .collect()
    }

    /// When to call again: now if signatures wait for verification, else
    /// the earliest hold deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        if !self.pending.is_empty() {
            return Some(Instant::now());
        }
        self.held
            .iter()
            .map(|(key, held)| self.deadline(*key, held))
            .min()
    }

    /// Whether shreds are held or signatures wait for verification.
    pub fn has_work(&self) -> bool {
        self.num_held > 0 || !self.pending.is_empty()
    }

    pub fn num_held(&self) -> usize {
        self.num_held
    }

    /// Forget everything at or below the root.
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
        self.set_reassemblies.retain(|(slot, _), _| *slot > root);
        self.pending.retain(|_, candidate| candidate.key.0 > root);
    }

    pub fn take_stats(&mut self) -> FecIngestStats {
        std::mem::take(&mut self.stats)
    }
}

/// Take the signature packets out of `batches` (marked discard, so the
/// Ed25519 workers skip them). Copied only while `active` (the gate); the
/// count is of all of them.
pub fn take_signature_packets(
    batches: &mut [solana_perf::packet::PacketBatch],
    active: bool,
) -> (Vec<Bytes>, usize) {
    let mut packets = Vec::new();
    let mut count = 0;
    for batch in batches.iter_mut() {
        for packet in batch.iter_mut() {
            if packet.meta().discard() {
                continue;
            }
            let Some(data) = packet.data(..) else {
                continue;
            };
            if shred_path::is_packet(data) {
                count += 1;
                if active {
                    packets.push(Bytes::copy_from_slice(data));
                }
                packet.meta_mut().set_discard(true);
            }
        }
    }
    (packets, count)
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
            shred_path::{TREE_CODE, TREE_CODE_NEXT, TREE_DATA, TREE_DATA_NEXT},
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
                last_in_slot: false,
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
        fn slot_duration(&self) -> Duration {
            Duration::from_millis(200)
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
        make_slot_at(SLOT, leader, num_sets, forged, 1_000_000)
    }

    /// [`make_slot`] for `slot`, the forged set from `forged_seed`.
    fn make_slot_at(
        slot: Slot,
        leader: &Keypair,
        num_sets: usize,
        forged: usize,
        forged_seed: u32,
    ) -> (Vec<Vec<Shred>>, Vec<Shred>) {
        let shredder = Shredder::new(slot, slot - 1, 0, 42).unwrap();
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
                forged_set = make(forged_seed, false, chained, at);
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

    /// Verify `packets`, as many calls as the verification budget needs.
    fn deliver(
        ingest: &mut FecSignatureIngest,
        packets: Vec<Bytes>,
        context: &impl FecIngestContext,
        roots: &MlDsaFecRoots,
    ) -> usize {
        let mut relayed = ingest.on_packets(packets, context, roots).len();
        while !ingest.pending.is_empty() {
            relayed += ingest.on_packets([], context, roots).len();
        }
        relayed
    }

    /// Review 4 M1: a forged FEC set sent well before its signature (by more
    /// than the old 100 ms) is held, never released unchecked before the
    /// slot's expected end (from the leader's verified signatures, which
    /// the forger cannot move), and dropped when the signature comes; the
    /// same for the first FEC set of a later slot.
    #[test]
    fn early_forgery_is_never_released_unchecked() {
        let leader = Leader::new();
        let context = Context(&leader);
        let (sets, forged) = make_slot(&leader.identity, 3, 1);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        assert_eq!(
            ingest.admit(payloads(&sets[0]), &context, &roots, t0).len(),
            sets[0].len()
        );
        // FEC set 1, forged, 250 ms ahead of its signature.
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert!(ingest.next_deadline().unwrap() >= t0 + Duration::from_millis(300));
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(250))
                .is_empty()
        );
        assert_eq!(ingest.num_held(), forged.len());
        deliver(&mut ingest, leader.signature(&sets[1]), &context, &roots);
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(251))
                .is_empty()
        );
        assert_eq!(ingest.num_held(), 0);
        assert_eq!(ingest.take_stats().num_dropped, forged.len());
        assert_eq!(
            ingest.admit(payloads(&sets[1]), &context, &roots, t0).len(),
            sets[1].len()
        );

        // The next slot's first FEC set, forged and sent now: its slot ends
        // about 400 ms from now by the clock, so it is held past 1.3 s.
        let (next, next_forged) = make_slot_at(SLOT + 1, &leader.identity, 1, 0, 77);
        assert!(
            ingest
                .admit(payloads(&next_forged), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_300))
                .is_empty()
        );
        deliver(&mut ingest, leader.signature(&next[0]), &context, &roots);
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_301))
                .is_empty()
        );
        assert_eq!(ingest.num_held(), 0);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_dropped, next_forged.len());
        assert_eq!((stats.num_hold_timeouts, stats.num_hold_expired), (0, 0));
    }

    /// Review 4 M1: forged sets past the leader's signed ones (that it has
    /// not provably reached) never count toward the slot's timeout cap, so
    /// they cannot end holding for the slot; and a set past the leader's
    /// verified last set is dropped at once.
    #[test]
    fn forged_sets_past_the_signed_ones_do_not_end_holding() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, _) = make_slot(&leader.identity, 8, 0);
        let t0 = Instant::now();
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        // Forged versions of FEC sets 3, 4 and 5 (indices 96 to 160).
        let mut num_forged = 0;
        for (i, seed) in [(3, 31), (4, 41), (5, 51)] {
            let (_, forged) = make_slot_at(SLOT, &leader.identity, i + 1, i, seed);
            num_forged += forged.len();
            assert!(
                ingest
                    .admit(payloads(&forged), &context, &roots, t0)
                    .is_empty()
            );
        }
        // Released only a second past the slot's expected end, and not
        // counted as timeouts.
        let late = t0 + Duration::from_millis(1_250);
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_100))
                .is_empty()
        );
        assert_eq!(ingest.poll(&context, &roots, late).len(), num_forged);
        let stats = ingest.take_stats();
        assert_eq!((stats.num_hold_timeouts, stats.num_hold_expired), (0, 3));
        assert!(!ingest.slots[&SLOT].hold_off);
        // FEC set 1, forged: still held.
        let (_, forged) = make_slot_at(SLOT, &leader.identity, 2, 1, 61);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, late)
                .is_empty()
        );

        // The leader's last set verified: a set past it is dropped.
        let (short, _) = make_slot_at(SLOT + 1, &leader.identity, 1, 0, 9_999);
        assert!(short[0].iter().any(|shred| shred.last_in_slot()));
        deliver(&mut ingest, leader.signature(&short[0]), &context, &roots);
        assert_eq!(
            ingest
                .admit(payloads(&short[0]), &context, &roots, late)
                .len(),
            short[0].len()
        );
        let (long, _) = make_slot_at(SLOT + 1, &leader.identity, 2, 0, 9_999);
        ingest.take_stats();
        assert!(
            ingest
                .admit(payloads(&long[1]), &context, &roots, late)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped, long[1].len());
    }

    /// Review 4 M1: a forged shred for a later slot of the leader does not
    /// demote it while that slot can still be signed, and not at all when
    /// the leader signs it.
    #[test]
    fn forged_shred_for_a_later_slot_does_not_demote_the_leader() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        let t0 = Instant::now();
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        let later = SLOT + 4;
        let (real, forged) = make_slot_at(later, &leader.identity, 1, 0, 88);
        assert!(
            ingest
                .admit(payloads(&forged[..1]), &context, &roots, t0)
                .is_empty()
        );
        // Its slot ends about a second from now (5 slots of 200 ms).
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_500))
                .is_empty()
        );
        assert!(
            ingest
                .signing_leaders
                .contains_key(&leader.identity.pubkey())
        );
        deliver(&mut ingest, leader.signature(&real[0]), &context, &roots);
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_secs(10))
                .is_empty()
        );
        assert_eq!(ingest.signing_leaders[&leader.identity.pubkey()], later);
        assert_eq!(ingest.take_stats().num_dropped, 1);
    }

    /// Liveness. A signature lost for a set the leader reached: released
    /// 100 ms past the slot's expected end, and three such end holding for
    /// the slot. A leader that stops signing: its unsigned slot is released
    /// a second past its expected end, and the leader is no longer held to
    /// signing.
    #[test]
    fn lost_signatures_and_unsigned_leaders_are_released() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, _) = make_slot(&leader.identity, 8, 0);
        let t0 = Instant::now();
        // Sets 0, 1 and 2 signed; the signatures of sets 3, 5 and 7 lost
        // (each reached: one past a signed set).
        for set in &sets[..3] {
            deliver(&mut ingest, leader.signature(set), &context, &roots);
            ingest.admit(payloads(set), &context, &roots, t0);
        }
        assert!(
            ingest
                .admit(payloads(&sets[3]), &context, &roots, t0)
                .is_empty()
        );
        let end = t0 + Duration::from_millis(200);
        assert!(ingest.poll(&context, &roots, end).is_empty());
        let released = ingest.poll(&context, &roots, end + Duration::from_millis(150));
        assert_eq!(released.len(), sets[3].len());
        for i in [4, 6] {
            deliver(&mut ingest, leader.signature(&sets[i]), &context, &roots);
            ingest.admit(payloads(&sets[i]), &context, &roots, t0);
            assert!(
                ingest
                    .admit(payloads(&sets[i + 1]), &context, &roots, t0)
                    .is_empty()
            );
            assert_eq!(
                ingest
                    .poll(&context, &roots, end + Duration::from_millis(150))
                    .len(),
                sets[i + 1].len()
            );
        }
        assert_eq!(ingest.take_stats().num_hold_timeouts, 3);
        assert!(ingest.slots[&SLOT].hold_off);

        // The leader's next slot, unsigned: held, then released a second
        // past its expected end, and the leader is demoted.
        let (next, _) = make_slot_at(SLOT + 1, &leader.identity, 2, 0, 9_999);
        assert!(
            ingest
                .admit(payloads(&next[0]), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_300))
                .is_empty()
        );
        assert_eq!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_450))
                .len(),
            next[0].len()
        );
        assert_eq!(ingest.take_stats().num_hold_expired, 1);
        assert!(
            !ingest
                .signing_leaders
                .contains_key(&leader.identity.pubkey())
        );
        // Its later slots pass at once.
        let (after, _) = make_slot_at(SLOT + 2, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            ingest
                .admit(payloads(&after[0]), &context, &roots, t0)
                .len(),
            after[0].len()
        );
    }

    /// Review 4 M1: over a hold cap shreds are dropped, never passed: a FEC
    /// set holds at most four roots.
    #[test]
    fn hold_caps_drop_never_pass() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        let t0 = Instant::now();
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        let mut held = 0;
        for seed in 0..5u32 {
            let (_, forged) = make_slot_at(SLOT, &leader.identity, 2, 1, 500 + seed);
            assert!(
                ingest
                    .admit(payloads(&forged), &context, &roots, t0)
                    .is_empty()
            );
            if seed < 4 {
                held += forged.len();
            } else {
                assert_eq!(ingest.take_stats().num_hold_full, forged.len());
            }
            assert_eq!(ingest.num_held(), held);
        }
    }

    /// Review 4 S2: a set whose signature was lost is decided as soon as the
    /// next set's shreds are verified (their chained root is its root): the
    /// leader's shreds go on and the forged ones are dropped at once.
    #[test]
    fn chain_verified_set_released_at_once() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, forged) = make_slot(&leader.identity, 3, 1);
        let t0 = Instant::now();
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        ingest.admit(payloads(&sets[0]), &context, &roots, t0);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        ingest.take_stats();
        // Set 1's signature is lost; set 2's arrives, then its shreds.
        deliver(&mut ingest, leader.signature(&sets[2]), &context, &roots);
        let ready = ingest.admit(payloads(&sets[2]), &context, &roots, t0);
        assert_eq!(ready.len(), sets[2].len());
        let released = ingest.poll(&context, &roots, t0);
        let honest: Vec<_> = sets[1].iter().map(|s| s.payload().clone()).collect();
        assert_eq!(released, honest);
        assert_eq!(ingest.num_held(), 0);
        assert_eq!(ingest.take_stats().num_dropped, forged.len());
    }

    /// Review 4 S4: a flood of invalid signatures does not delay an honest
    /// one for a held set (verified in the same call); at most
    /// `MAX_VERIFICATIONS_PER_CALL` verifications per call; at most
    /// `MAX_INVALID_PER_SET` failures per FEC set; FEC set indices a slot
    /// cannot have are refused unverified.
    #[test]
    fn signature_flood_does_not_delay_an_honest_signature() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let t0 = Instant::now();
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        ingest.admit(payloads(&sets[0]), &context, &roots, t0);
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        ingest.take_stats();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let invalid = |fec_set_index: u32, root: u8| -> Vec<Bytes> {
            let signature = FecSetSignature::sign(
                &impostor,
                &GENESIS,
                SLOT,
                fec_set_index,
                [root; 32],
                leader.identity.pubkey(),
            );
            shred_path::packets(&signature, TREE_DATA)
                .into_iter()
                .map(Bytes::from)
                .collect()
        };
        // 200 invalid signatures for other sets, then the honest one.
        let mut packets: Vec<Bytes> = (0..200u32).flat_map(|i| invalid(64 + 32 * i, 1)).collect();
        packets.extend(leader.signature(&sets[1]));
        let relayed = ingest.on_packets(packets, &context, &roots);
        assert_eq!(relayed.len(), 6);
        assert_eq!(
            roots.verified_root(SLOT, sets[1][0].fec_set_index()),
            sets[1][0].merkle_root().ok()
        );
        let stats = ingest.take_stats();
        assert!(
            stats.num_signatures_invalid + stats.num_signatures_verified
                <= MAX_VERIFICATIONS_PER_CALL
        );
        assert_eq!(ingest.poll(&context, &roots, t0).len(), sets[1].len());
        // The rest are worked off over later calls.
        while ingest.has_work() {
            ingest.on_packets([], &context, &roots);
        }
        assert_eq!(
            stats.num_signatures_invalid + ingest.take_stats().num_signatures_invalid,
            200
        );
        // Six invalid signatures for one set: four are tried.
        let flood: Vec<Bytes> = (0..6u8).flat_map(|r| invalid(9_600, r + 10)).collect();
        deliver(&mut ingest, flood, &context, &roots);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_invalid, stats.num_signatures_refused),
            (4, 2)
        );
        // Review 4 S4: partial signatures for later slots fill the
        // reassembly table; they are evicted, latest slot first, for this
        // slot's honest signature, and a new partial for the latest slot is
        // refused while it is full.
        let first = invalid(0, 1).swap_remove(0);
        let partial = |slot: Slot, fec_set_index: u32| -> Bytes {
            let mut packet = first.to_vec();
            packet[8..16].copy_from_slice(&slot.to_le_bytes());
            packet[16..20].copy_from_slice(&fec_set_index.to_le_bytes());
            Bytes::from(packet)
        };
        let flood: Vec<Bytes> = (1..=8)
            .flat_map(|ahead| (0..1_024u32).map(move |k| partial(SLOT + ahead, 32 * k)))
            .collect();
        assert!(ingest.on_packets(flood, &context, &roots).is_empty());
        assert_eq!(ingest.reassemblies.len(), MAX_REASSEMBLIES);
        let mut new_root = partial(SLOT + 8, 0).to_vec();
        new_root[20] ^= 1;
        assert!(
            ingest
                .on_packets([Bytes::from(new_root)], &context, &roots)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_signatures_refused, 1);
        let (next, _) = make_slot_at(SLOT + 1, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            deliver(&mut ingest, leader.signature(&next[0]), &context, &roots),
            6
        );
        assert_eq!(
            roots.verified_root(SLOT + 1, 0),
            next[0][0].merkle_root().ok()
        );
        assert!(ingest.reassemblies.keys().all(|key| key.0 > SLOT));
        assert!(
            !ingest
                .set_reassemblies
                .contains_key(&(SLOT + 8, 32 * 1_023))
        );
        assert!(ingest.set_reassemblies.contains_key(&(SLOT + 8, 0)));
        // A FEC set index no slot has: refused before reassembly.
        assert!(
            ingest
                .on_packets(invalid(33, 1), &context, &roots)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_bad_packets, 3);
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
            last_in_slot: false,
        };
        let addr = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        let tree_root = |shred_id: &ShredId| {
            assert_eq!(shred_id.slot(), SLOT);
            Some(match (shred_id.index(), shred_id.shred_type()) {
                (0, ShredType::Data) => addr(1),
                (0, ShredType::Code) => addr(2),
                (1, ShredType::Data) => addr(4),
                (1, ShredType::Code) => addr(5),
                _ => panic!("{shred_id:?}"),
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
        let count_in = |packets: &[(Vec<u8>, SocketAddr)], port: u16, tree: u8| {
            packets
                .iter()
                .filter(|(packet, to)| *to == addr(port) && packet[5] == tree)
                .count()
        };
        let count = |port: u16, tree: u8| count_in(&packets, port, tree);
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
        // The slot's last FEC set also goes down the trees of the shred ids
        // at the FEC set index + 1 (review 4 S1).
        let last = OwnFecRoot {
            last_in_slot: true,
            ..own
        };
        let packets = signature_packets(
            &last,
            &leader.identity.pubkey(),
            std::slice::from_ref(&leader.key),
            &leader.committee,
            &GENESIS,
            tree_root,
            Some(addr(3)),
        )
        .unwrap();
        assert_eq!(packets.len(), 15);
        assert_eq!(count_in(&packets, 4, TREE_DATA_NEXT), 3);
        assert_eq!(count_in(&packets, 5, TREE_CODE_NEXT), 3);
        assert_eq!(count_in(&packets, 3, TREE_DATA), 3);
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
                    last_in_slot: false,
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
            deliver(&mut ingest, received, &Context(&leader), &roots),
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
