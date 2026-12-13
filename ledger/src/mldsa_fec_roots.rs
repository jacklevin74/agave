//! X1 gap 6 step 2 (`enable_mldsa_fec_signatures`): FEC set merkle roots
//! verified with the leader's ML-DSA signature, checked at shred ingest.
//!
//! The Votor checkpoint service verifies each leader's ML-DSA FEC set
//! signature (`x1_mldsa_pq::fec_signature`) against the leader's anchored
//! key and records the root here ([`MlDsaFecRoots::record_verified`]).
//! Shred sigverify then asks [`MlDsaFecRoots::keep`] for every shred that
//! passed its Ed25519 check, before retransmit and before insertion:
//!
//! * a shred of a FEC set whose verified root differs is **dropped** (a
//!   forged FEC set of a signing leader is neither retransmitted nor
//!   stored);
//! * a shred whose root is verified extends the verified roots back through
//!   its chained merkle root (covered by the merkle proof), so the earlier
//!   FEC sets of the slot become known too, including those whose shreds
//!   arrived before any signature (recorded, bounded, as candidates);
//! * any other shred passes, as before.
//!
//! Rollout and liveness: nothing is dropped for a FEC set without a
//! verified root, so a leader that does not sign yet, an unanchored leader
//! or a node that missed the signature behaves exactly as upstream. A
//! leader that signs two roots for one FEC set (its own equivocation, or a
//! restart that re-broadcasts the slot) stops the filtering for that slot.
//!
//! The filter must never keep a node from the block the cluster certified
//! (review 3 M2): a leader can sign root A for a FEC set, send that
//! signature to chosen validators only, and broadcast block B. So the
//! filter stops for a slot as soon as the block-id repair service is asked
//! for a certified block of that slot the node does not hold
//! ([`MlDsaFecRoots::stop_filtering`]), and it never applies to shreds that
//! block-id repair fetches into the alternate column (shred sigverify).
//!
//! The leader's own node queues the roots it broadcasts for signing
//! ([`MlDsaFecRoots::queue_own`]): one per slot, the last data FEC set's,
//! whose chained roots cover every earlier FEC set (review 3 M3).

use {
    crossbeam_channel::{Receiver, Sender, TrySendError},
    solana_clock::Slot,
    solana_hash::Hash,
    std::{
        collections::{BTreeMap, HashMap, HashSet},
        sync::{
            Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    },
};

/// Slots tracked past the root.
pub const MAX_SLOTS: usize = 1_024;
/// Roots per slot (verified, or seen as candidates). A full slot has at
/// most 1,024 data FEC sets.
pub const MAX_ROOTS_PER_SLOT: usize = 4_096;
/// Slots ahead of the root a signature or shred is tracked for.
pub const MAX_SLOTS_AHEAD: Slot = 4_096;
/// Own roots waiting to be signed.
pub const SIGN_QUEUE_SIZE: usize = 8_192;

/// A FEC set root this node broadcast as leader, to sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnFecRoot {
    pub slot: Slot,
    pub fec_set_index: u32,
    pub merkle_root: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    New,
    Known,
    /// The leader signed another root for this FEC set: filtering stops for
    /// the slot.
    Equivocation,
    /// Not tracked (gate off, at or below the root, or too far ahead).
    Ignored,
}

#[derive(Default)]
struct SlotRoots {
    /// FEC set index -> the leader's root.
    verified: HashMap<u32, Hash>,
    /// Roots known to be the leader's (signed, or chained from one).
    genuine: HashSet<Hash>,
    /// Root -> (FEC set index, chained root) of shreds seen before their
    /// root was known.
    seen: HashMap<Hash, (u32, Hash)>,
    equivocated: bool,
}

impl SlotRoots {
    fn len(&self) -> usize {
        self.verified
            .len()
            .saturating_add(self.genuine.len())
            .saturating_add(self.seen.len())
    }

    /// `root` is the leader's: mark it and every candidate it chains to.
    fn extend_genuine(&mut self, mut root: Hash) {
        loop {
            if self.genuine.len() >= MAX_ROOTS_PER_SLOT {
                return;
            }
            self.genuine.insert(root);
            let Some((index, chained)) = self.seen.remove(&root) else {
                return;
            };
            if self.verified.get(&index).is_some_and(|v| *v != root) {
                self.equivocated = true;
                return;
            }
            self.verified.insert(index, root);
            if self.genuine.contains(&chained) {
                return;
            }
            root = chained;
        }
    }
}

/// See the module documentation.
pub struct MlDsaFecRoots {
    active: AtomicBool,
    /// Root slot + 1 (0: none yet).
    root: AtomicU64,
    slots: Mutex<BTreeMap<Slot, SlotRoots>>,
    sign_queue: (Sender<OwnFecRoot>, Receiver<OwnFecRoot>),
    num_dropped: AtomicU64,
    num_verified: AtomicU64,
    num_equivocations: AtomicU64,
    num_sign_queue_full: AtomicU64,
    num_released: AtomicU64,
    num_sign_skipped: AtomicU64,
}

impl Default for MlDsaFecRoots {
    fn default() -> Self {
        Self {
            active: AtomicBool::default(),
            root: AtomicU64::default(),
            slots: Mutex::default(),
            sign_queue: crossbeam_channel::bounded(SIGN_QUEUE_SIZE),
            num_dropped: AtomicU64::default(),
            num_verified: AtomicU64::default(),
            num_equivocations: AtomicU64::default(),
            num_sign_queue_full: AtomicU64::default(),
            num_released: AtomicU64::default(),
            num_sign_skipped: AtomicU64::default(),
        }
    }
}

impl MlDsaFecRoots {
    /// Follow the root bank: the gate, and pruning at the root.
    pub fn set_root(&self, root: Slot, active: bool) {
        self.active.store(active, Ordering::Release);
        self.root.store(root.saturating_add(1), Ordering::Release);
        let mut slots = self.slots.lock().unwrap();
        if active {
            *slots = slots.split_off(&root.saturating_add(1));
        } else {
            slots.clear();
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Whether `slot` is tracked (gate on, past the root, not too far ahead).
    pub fn tracks(&self, slot: Slot) -> bool {
        let root_plus_one = self.root.load(Ordering::Acquire);
        self.is_active()
            && slot >= root_plus_one
            && slot <= root_plus_one.saturating_add(MAX_SLOTS_AHEAD)
    }

    fn slot_entry(slots: &mut BTreeMap<Slot, SlotRoots>, slot: Slot) -> Option<&mut SlotRoots> {
        if !slots.contains_key(&slot) && slots.len() >= MAX_SLOTS {
            // Keep the oldest (closest to the root); forget the newest.
            let (&last, _) = slots.last_key_value()?;
            if last < slot {
                return None;
            }
            slots.remove(&last);
        }
        Some(slots.entry(slot).or_default())
    }

    /// Stop filtering `slot` (review 3 M2): a certified block of that slot is
    /// wanted that this node does not hold, so a verified root must not keep
    /// its shreds out. Returns whether filtering stopped now.
    pub fn stop_filtering(&self, slot: Slot) -> bool {
        if !self.tracks(slot) {
            return false;
        }
        let mut slots = self.slots.lock().unwrap();
        let Some(roots) = Self::slot_entry(&mut slots, slot) else {
            return false;
        };
        if roots.equivocated {
            return false;
        }
        roots.equivocated = true;
        self.num_released.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// The signer skipped an own root (Votor send budget, review 3 M3).
    pub fn note_sign_skipped(&self) {
        self.num_sign_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// Own roots the signer skipped since the last call.
    pub fn take_num_sign_skipped(&self) -> u64 {
        self.num_sign_skipped.swap(0, Ordering::Relaxed)
    }

    /// Slots released by [`Self::stop_filtering`] since the last call.
    pub fn take_num_released(&self) -> u64 {
        self.num_released.swap(0, Ordering::Relaxed)
    }

    /// A root verified against the leader's ML-DSA signature.
    pub fn record_verified(&self, slot: Slot, fec_set_index: u32, root: Hash) -> Recorded {
        if !self.tracks(slot) {
            return Recorded::Ignored;
        }
        let mut slots = self.slots.lock().unwrap();
        let Some(roots) = Self::slot_entry(&mut slots, slot) else {
            return Recorded::Ignored;
        };
        match roots.verified.get(&fec_set_index) {
            Some(known) if *known == root => Recorded::Known,
            Some(_) => {
                roots.equivocated = true;
                self.num_equivocations.fetch_add(1, Ordering::Relaxed);
                Recorded::Equivocation
            }
            None if roots.verified.len() >= MAX_ROOTS_PER_SLOT => Recorded::Ignored,
            None => {
                roots.verified.insert(fec_set_index, root);
                roots.extend_genuine(root);
                self.num_verified.fetch_add(1, Ordering::Relaxed);
                Recorded::New
            }
        }
    }

    /// Whether to keep a shred (Ed25519-verified) of `slot`, FEC set
    /// `fec_set_index`, with `root` and `chained_root`: false only when the
    /// leader's ML-DSA-verified root for that FEC set is another one.
    pub fn keep(&self, slot: Slot, fec_set_index: u32, root: Hash, chained_root: Hash) -> bool {
        if !self.tracks(slot) {
            return true;
        }
        let mut slots = self.slots.lock().unwrap();
        self.keep_locked(&mut slots, slot, fec_set_index, root, chained_root)
    }

    /// [`Self::keep`] for a batch of shreds `(slot, fec set index, root,
    /// chained root)`, under one lock.
    pub fn keep_batch(&self, shreds: &[(Slot, u32, Hash, Hash)]) -> Vec<bool> {
        if !self.is_active() {
            return vec![true; shreds.len()];
        }
        let mut slots = self.slots.lock().unwrap();
        shreds
            .iter()
            .map(|(slot, fec_set_index, root, chained_root)| {
                !self.tracks(*slot)
                    || self.keep_locked(&mut slots, *slot, *fec_set_index, *root, *chained_root)
            })
            .collect()
    }

    fn keep_locked(
        &self,
        slots: &mut BTreeMap<Slot, SlotRoots>,
        slot: Slot,
        fec_set_index: u32,
        root: Hash,
        chained_root: Hash,
    ) -> bool {
        let Some(roots) = Self::slot_entry(slots, slot) else {
            return true;
        };
        if roots.equivocated {
            return true;
        }
        match roots.verified.get(&fec_set_index) {
            Some(verified) if *verified != root => {
                self.num_dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
            Some(_) => {
                if !roots.genuine.contains(&chained_root) {
                    roots.extend_genuine(chained_root);
                }
                true
            }
            None if roots.genuine.contains(&root) => {
                roots.verified.insert(fec_set_index, root);
                roots.extend_genuine(chained_root);
                true
            }
            None => {
                if roots.len() < MAX_ROOTS_PER_SLOT {
                    roots
                        .seen
                        .entry(root)
                        .or_insert((fec_set_index, chained_root));
                }
                true
            }
        }
    }

    /// [`Self::keep_batch`] for shred payloads: `true` for a payload that
    /// is not a merkle shred (nothing to check here).
    pub fn keep_payloads<'a>(&self, shreds: impl IntoIterator<Item = &'a [u8]>) -> Vec<bool> {
        let keys: Vec<_> = shreds.into_iter().map(shred_key).collect();
        if !self.is_active() {
            return vec![true; keys.len()];
        }
        let known: Vec<_> = keys.iter().flatten().copied().collect();
        let mut kept = self.keep_batch(&known).into_iter();
        keys.iter()
            .map(|key| key.is_none() || kept.next().unwrap_or(true))
            .collect()
    }

    /// The leader's root of a FEC set, once verified.
    pub fn verified_root(&self, slot: Slot, fec_set_index: u32) -> Option<Hash> {
        self.slots
            .lock()
            .unwrap()
            .get(&slot)?
            .verified
            .get(&fec_set_index)
            .copied()
    }

    /// Leader side: a FEC set root this node broadcast, to sign.
    pub fn queue_own(&self, own: OwnFecRoot) {
        if let Err(TrySendError::Full(_)) = self.sign_queue.0.try_send(own) {
            self.num_sign_queue_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The signer's end of [`Self::queue_own`].
    pub fn sign_receiver(&self) -> Receiver<OwnFecRoot> {
        self.sign_queue.1.clone()
    }

    /// (dropped, verified, equivocations, sign queue full) since the last
    /// call.
    pub fn take_counters(&self) -> (u64, u64, u64, u64) {
        (
            self.num_dropped.swap(0, Ordering::Relaxed),
            self.num_verified.swap(0, Ordering::Relaxed),
            self.num_equivocations.swap(0, Ordering::Relaxed),
            self.num_sign_queue_full.swap(0, Ordering::Relaxed),
        )
    }
}

/// The gate: `enable_mldsa_fec_signatures`.
pub fn gate_id() -> solana_pubkey::Pubkey {
    agave_feature_set::enable_mldsa_fec_signatures::id()
}

/// Whether `enable_mldsa_fec_signatures` is active on `bank`.
pub fn is_gate_active(bank: &solana_runtime::bank::Bank) -> bool {
    bank.feature_set
        .is_active(&agave_feature_set::enable_mldsa_fec_signatures::id())
}

/// A shred's (slot, FEC set index, merkle root, chained merkle root).
pub fn shred_key(shred: &[u8]) -> Option<(Slot, u32, Hash, Hash)> {
    use crate::shred::wire;
    Some((
        wire::get_slot(shred)?,
        wire::get_fec_set_index(shred)?,
        wire::get_merkle_root(shred)?,
        wire::get_chained_merkle_root(shred)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> Hash {
        Hash::new_from_array([n; 32])
    }

    /// A slot of FEC sets 0, 32, 64, 96 with roots 1..=4 chained in order
    /// (FEC set 0 chains to the parent's root 0).
    const CHAIN: [(u32, u8, u8); 4] = [(0, 1, 0), (32, 2, 1), (64, 3, 2), (96, 4, 3)];

    #[test]
    fn inert_without_the_gate_or_outside_the_window() {
        let roots = MlDsaFecRoots::default();
        assert_eq!(roots.record_verified(5, 0, h(1)), Recorded::Ignored);
        assert!(roots.keep(5, 0, h(9), h(0)));
        roots.set_root(10, true);
        assert_eq!(roots.record_verified(10, 0, h(1)), Recorded::Ignored);
        assert_eq!(
            roots.record_verified(12 + MAX_SLOTS_AHEAD, 0, h(1)),
            Recorded::Ignored
        );
        assert_eq!(roots.record_verified(11, 0, h(1)), Recorded::New);
        assert!(!roots.keep(11, 0, h(9), h(0)));
        // Gate off again: everything passes.
        roots.set_root(10, false);
        assert!(roots.keep(11, 0, h(9), h(0)));
        assert_eq!(roots.verified_root(11, 0), None);
    }

    #[test]
    fn verified_roots_drop_conflicting_shreds() {
        let roots = MlDsaFecRoots::default();
        roots.set_root(0, true);
        // Before any signature everything passes (rollout: a leader that
        // does not sign is never filtered).
        assert!(roots.keep(1, 32, h(9), h(8)));
        assert_eq!(roots.record_verified(1, 32, h(2)), Recorded::New);
        assert_eq!(roots.record_verified(1, 32, h(2)), Recorded::Known);
        // The forged FEC set is dropped from now on; the leader's passes.
        assert!(!roots.keep(1, 32, h(9), h(8)));
        assert!(roots.keep(1, 32, h(2), h(1)));
        // Its chained root makes FEC set 0's root known when a shred of
        // FEC set 0 with that root arrives; a forged one is then dropped.
        assert!(roots.keep(1, 0, h(1), h(0)));
        assert_eq!(roots.verified_root(1, 0), Some(h(1)));
        assert!(!roots.keep(1, 0, h(7), h(0)));
        // Other slots are unaffected.
        assert!(roots.keep(2, 32, h(9), h(8)));
        let (dropped, verified, equivocations, _) = roots.take_counters();
        assert_eq!((dropped, verified, equivocations), (2, 1, 0));
    }

    /// Shreds that arrived before the signature become known through the
    /// chain once a later FEC set is signed.
    #[test]
    fn signature_extends_back_through_seen_shreds() {
        let roots = MlDsaFecRoots::default();
        roots.set_root(0, true);
        for (index, root, chained) in CHAIN {
            assert!(roots.keep(3, index, h(root), h(chained)));
        }
        assert_eq!(roots.verified_root(3, 0), None);
        assert_eq!(roots.record_verified(3, 96, h(4)), Recorded::New);
        for (index, root, _) in CHAIN {
            assert_eq!(roots.verified_root(3, index), Some(h(root)), "{index}");
        }
        assert_eq!(
            roots.keep_batch(&[
                (3, 0, h(1), h(0)),
                (3, 0, h(9), h(0)),
                (3, 64, h(3), h(2)),
                (3, 64, h(9), h(2)),
                (4, 64, h(9), h(2)),
            ]),
            vec![true, false, true, false, true]
        );
    }

    /// A forged shred seen first does not poison the chain: its root is
    /// never the leader's, and the leader's FEC set still becomes known.
    #[test]
    fn forged_candidates_are_not_chained() {
        let roots = MlDsaFecRoots::default();
        roots.set_root(0, true);
        // Forged FEC set 64 (root 9) chaining to the genuine root 2.
        assert!(roots.keep(5, 64, h(9), h(2)));
        assert!(roots.keep(5, 32, h(2), h(1)));
        assert_eq!(roots.record_verified(5, 96, h(4)), Recorded::New);
        // Only once the leader's FEC set 96 shreds name root 3 does FEC set
        // 64 become known.
        assert!(roots.keep(5, 96, h(4), h(3)));
        assert!(roots.keep(5, 64, h(3), h(2)));
        assert_eq!(roots.verified_root(5, 64), Some(h(3)));
        assert_eq!(roots.verified_root(5, 32), Some(h(2)));
        assert!(!roots.keep(5, 64, h(9), h(2)));
    }

    /// Review 3 M2: a certified block wanted for the slot stops filtering
    /// it, even with the leader's verified root for another block.
    #[test]
    fn stop_filtering_releases_the_slot() {
        let roots = MlDsaFecRoots::default();
        assert!(!roots.stop_filtering(7));
        roots.set_root(0, true);
        assert_eq!(roots.record_verified(7, 0, h(1)), Recorded::New);
        assert!(!roots.keep(7, 0, h(2), h(0)));
        assert!(roots.stop_filtering(7));
        assert!(!roots.stop_filtering(7));
        assert!(roots.keep(7, 0, h(2), h(0)));
        // A later signature does not resume it.
        assert_eq!(roots.record_verified(7, 32, h(3)), Recorded::New);
        assert!(roots.keep(7, 32, h(9), h(2)));
        assert_eq!(roots.take_num_released(), 1);
        // Other slots still filter.
        assert_eq!(roots.record_verified(8, 0, h(1)), Recorded::New);
        assert!(!roots.keep(8, 0, h(2), h(0)));
    }

    /// The leader signing two roots for one FEC set stops filtering for
    /// that slot (no liveness hole from the leader's own mistake).
    #[test]
    fn leader_equivocation_stops_filtering() {
        let roots = MlDsaFecRoots::default();
        roots.set_root(0, true);
        assert_eq!(roots.record_verified(6, 0, h(1)), Recorded::New);
        assert!(!roots.keep(6, 0, h(2), h(0)));
        assert_eq!(roots.record_verified(6, 0, h(2)), Recorded::Equivocation);
        assert!(roots.keep(6, 0, h(2), h(0)));
        assert!(roots.keep(6, 0, h(1), h(0)));
        assert_eq!(roots.take_counters().2, 1);
    }

    /// Real merkle shreds: a slot of 3 chained FEC sets (data and coding),
    /// and a forged version of FEC set 1 signed with the leader's Ed25519
    /// key (what a quantum attacker can produce). Once the leader's ML-DSA
    /// signature over the honest FEC set 2 is recorded, every forged shred is
    /// dropped and every honest one kept, coding shreds included, through
    /// the chained roots. Every shred fits the 1,232-byte packet.
    #[test]
    fn real_shreds_forged_fec_set_dropped() {
        use {
            crate::shred::{ProcessShredsStats, Shred, Shredder},
            solana_entry::entry::Entry,
            solana_keypair::Keypair,
            solana_pubkey::Pubkey,
        };
        let leader = Keypair::new();
        let slot = 7;
        let shredder = Shredder::new(slot, slot - 1, 0, 42).unwrap();
        let entries = |seed: u8| -> Vec<Entry> {
            (0..5)
                .map(|i| {
                    let tx = solana_system_transaction::transfer(
                        &Keypair::new(),
                        &Pubkey::new_from_array([seed.wrapping_add(i); 32]),
                        1,
                        Hash::default(),
                    );
                    Entry::new(&Hash::default(), 1, vec![tx])
                })
                .collect()
        };
        let make = |seed: u8, last: bool, chained: Hash, next: (u32, u32)| -> Vec<Shred> {
            let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
                &leader,
                &entries(seed),
                last,
                chained,
                next.0,
                next.1,
                &mut ProcessShredsStats::default(),
            );
            data.into_iter().chain(code).collect()
        };
        let next = |shreds: &[Shred]| {
            (
                shreds
                    .iter()
                    .filter(|s| s.is_data())
                    .map(|s| s.index())
                    .max()
                    .unwrap()
                    + 1,
                shreds
                    .iter()
                    .filter(|s| s.is_code())
                    .map(|s| s.index())
                    .max()
                    .unwrap()
                    + 1,
            )
        };
        let set0 = make(0, false, h(0xcc), (0, 0));
        let set1 = make(1, false, set0[0].merkle_root().unwrap(), next(&set0));
        let forged1 = make(9, false, set0[0].merkle_root().unwrap(), next(&set0));
        let set2 = make(2, true, set1[0].merkle_root().unwrap(), next(&set1));
        assert_eq!(set1[0].fec_set_index(), forged1[0].fec_set_index());
        assert_ne!(
            set1[0].merkle_root().unwrap(),
            forged1[0].merkle_root().unwrap()
        );
        for shred in set0.iter().chain(&set1).chain(&forged1).chain(&set2) {
            assert!(shred.payload().len() <= 1_232);
        }
        let payloads = |shreds: &[Shred]| -> Vec<Vec<u8>> {
            shreds.iter().map(|s| s.payload().to_vec()).collect()
        };
        let keep = |roots: &MlDsaFecRoots, shreds: &[Shred]| -> Vec<bool> {
            let payloads = payloads(shreds);
            roots.keep_payloads(payloads.iter().map(Vec::as_slice))
        };

        let roots = MlDsaFecRoots::default();
        // Gate off: everything passes.
        assert!(keep(&roots, &forged1).into_iter().all(|k| k));
        roots.set_root(slot - 1, true);
        // Shreds seen before the signature (the forged set first) pass.
        for shreds in [&set0, &forged1, &set1] {
            assert!(keep(&roots, shreds).into_iter().all(|k| k));
        }
        // The leader signs FEC set 2's root.
        let (_, index2, root2, _) = shred_key(set2[0].payload()).unwrap();
        assert_eq!(roots.record_verified(slot, index2, root2), Recorded::New);
        assert!(keep(&roots, &set2).into_iter().all(|k| k));
        // FEC sets 1 and 0 are known through the chain: the forged set is
        // dropped, the honest ones kept.
        assert_eq!(
            roots.verified_root(slot, set1[0].fec_set_index()),
            Some(set1[0].merkle_root().unwrap())
        );
        assert_eq!(
            roots.verified_root(slot, 0),
            Some(set0[0].merkle_root().unwrap())
        );
        assert!(keep(&roots, &forged1).into_iter().all(|k| !k));
        assert!(keep(&roots, &set1).into_iter().all(|k| k));
        assert!(keep(&roots, &set0).into_iter().all(|k| k));
        // Not a shred: nothing to check.
        assert_eq!(roots.keep_payloads([&[1u8, 2, 3][..]]), vec![true]);
    }

    #[test]
    fn bounded_and_pruned_at_the_root() {
        let roots = MlDsaFecRoots::default();
        roots.set_root(0, true);
        for slot in 1..=(MAX_SLOTS as Slot + 10) {
            roots.record_verified(slot, 0, h(1));
        }
        assert_eq!(roots.slots.lock().unwrap().len(), MAX_SLOTS);
        // The oldest are kept, the newest refused.
        assert_eq!(roots.verified_root(1, 0), Some(h(1)));
        assert_eq!(roots.verified_root(MAX_SLOTS as Slot + 10, 0), None);
        for i in 0..(MAX_ROOTS_PER_SLOT as u32 + 10) {
            let mut root = [0u8; 32];
            root[..4].copy_from_slice(&i.to_le_bytes());
            roots.keep(2, i, Hash::new_from_array(root), h(0));
        }
        assert!(roots.slots.lock().unwrap()[&2].len() <= MAX_ROOTS_PER_SLOT);
        roots.set_root(500, true);
        assert!(roots.slots.lock().unwrap().keys().all(|slot| *slot > 500));
        // The sign queue is bounded.
        for i in 0..(SIGN_QUEUE_SIZE as u32 + 5) {
            roots.queue_own(OwnFecRoot {
                slot: 501,
                fec_set_index: i,
                merkle_root: h(1),
            });
        }
        assert_eq!(roots.sign_receiver().len(), SIGN_QUEUE_SIZE);
        assert_eq!(roots.take_counters().3, 5);
    }
}
