//! X1 gap 6 step 2 (`enable_mldsa_fec_signatures`): FEC set merkle roots
//! verified with the leader's ML-DSA signature, checked at shred ingest.
//!
//! Shred sigverify (`solana_turbine::x1_fec_ingest`, phase 4) verifies
//! each leader's ML-DSA FEC set signature (`x1_mldsa_pq::fec_signature`,
//! received on the shred path) against the leader's anchored key, in the
//! committee the Votor checkpoint service publishes here
//! ([`MlDsaFecRoots::set_committee`]), and records the root
//! ([`MlDsaFecRoots::record_verified`]). It then classifies
//! ([`MlDsaFecRoots::classify`]) every shred that passed its Ed25519 check,
//! before retransmit and before insertion:
//!
//! * a shred of a FEC set whose verified root differs is **dropped** (a
//!   forged FEC set of a signing leader is neither retransmitted nor
//!   stored);
//! * a shred whose root is verified extends the verified roots back through
//!   its chained merkle root (covered by the merkle proof), so the earlier
//!   FEC sets of the slot become known too, including those whose shreds
//!   arrived before any signature (recorded, bounded, as candidates); and
//!   it pins the previous FEC set's root even if none of that set's shreds
//!   or its signature was seen (review 4), a contradicting signed root being
//!   the leader's equivocation;
//! * a shred of a FEC set past the leader's verified last FEC set (the set
//!   of its LAST_SHRED_IN_SLOT data shred) is dropped;
//! * any other shred is [`Verdict::Unverified`]: the ingest holds a
//!   signing leader's turbine shreds until the set is decided (or a
//!   timeout past the slot's expected end), and lets everything else pass,
//!   as before;
//! * a shred of a slot past the root that is not tracked (more than
//!   [`MAX_SLOTS_AHEAD`] ahead, or no room among the [`MAX_SLOTS`] kept) is
//!   [`Verdict::Untracked`]: the ingest drops a signing leader's turbine
//!   shreds for it while its root is fresh (reviews 9 M1, 10 M1 and M2).
//!
//! Rollout and liveness: nothing is dropped for a FEC set without a
//! verified root (shreds of a signing leader are only held, or dropped over
//! the ingest's hold caps and repaired), so a leader that does not sign yet, an unanchored leader
//! or a node that missed the signature behaves exactly as upstream. A
//! leader that signs two roots for one FEC set (its own equivocation, or a
//! restart that re-broadcasts the slot) stops the filtering for that slot.
//!
//! The filter must never keep a node from the block the cluster certified
//! (review 3 M2): a leader can sign root A for a FEC set, send that
//! signature to chosen validators only, and broadcast block B. So the
//! filter stops for a slot as soon as the block-id repair service is asked
//! with `FetchBlock` for a block of that slot the node does not hold
//! ([`MlDsaFecRoots::stop_filtering`]), and it never applies to shreds that
//! block-id repair fetches into the alternate column (shred sigverify).
//! `FetchBlock` is sent for a certified block, but also (pre-existing, PR4
//! first-slot review r2 S3) for a pending intrawindow SafeToNotar block and
//! for the parent of either, so the filter can stop before a block of the
//! slot is certified. A held SafeToNotar block's `FetchHeldBlock` never
//! stops it.
//!
//! The leader's own node queues the roots it broadcasts for signing
//! ([`MlDsaFecRoots::queue_own`]): every data FEC set's (phase 4; the
//! broadcast stage's FEC signer signs them and sends them on the shred
//! path, outside the Votor budget).

use {
    crossbeam_channel::{Receiver, RecvTimeoutError, Sender, TrySendError},
    solana_clock::Slot,
    solana_hash::Hash,
    std::{
        collections::{BTreeMap, HashMap, HashSet},
        sync::{
            Arc, Mutex, RwLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    },
    x1_mldsa_pq::committee::Committee,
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
/// Review 16 S10: the queue of slots' last FEC set roots, which the signer
/// takes first (one per slot: a few hundred cover a long backlog).
pub const LAST_SIGN_QUEUE_SIZE: usize = 512;

/// A FEC set root this node broadcast as leader, to sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnFecRoot {
    pub slot: Slot,
    pub fec_set_index: u32,
    pub merkle_root: Hash,
    /// The slot's last data FEC set (its signature goes down two more
    /// trees: no later set's chained root can stand in for it).
    pub last_in_slot: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    New,
    Known,
    /// The leader signed another root for this FEC set: filtering stops for
    /// the slot.
    Equivocation,
    /// Not tracked (gate off, at or below the root, too far ahead, or no
    /// room among the [`MAX_SLOTS`] kept).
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
    /// Phase 4: the FEC set of the leader's last-in-slot data shred, once
    /// its root is verified: every later FEC set is forged.
    last_fec_set: Option<u32>,
}

impl SlotRoots {
    fn len(&self) -> usize {
        self.verified
            .len()
            .saturating_add(self.genuine.len())
            .saturating_add(self.seen.len())
    }

    /// Review 4 M1: a shred of FEC set `fec_set_index` whose root is the
    /// leader's chains (under its merkle proof) to the leader's root of the
    /// previous FEC set, `fec_set_index - 32` (every FEC set has
    /// `DATA_SHREDS_PER_FEC_BLOCK` data shreds; the shred filter and
    /// blockstore rely on it). Pin it, so the previous set's other versions
    /// are dropped even if its own signature never arrives; a contradiction
    /// with a signed root there is the leader's own equivocation.
    fn pin_previous(&mut self, fec_set_index: u32, chained_root: Hash) {
        const SET: u32 = crate::shred::DATA_SHREDS_PER_FEC_BLOCK as u32;
        if fec_set_index < SET || !fec_set_index.is_multiple_of(SET) {
            return;
        }
        let previous = fec_set_index - SET;
        match self.verified.get(&previous) {
            Some(root) if *root != chained_root => self.equivocated = true,
            Some(_) => {}
            None => {
                self.verified.insert(previous, chained_root);
            }
        }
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
    /// Review 16 S10: last-in-slot roots, signed before the others.
    last_sign_queue: (Sender<OwnFecRoot>, Receiver<OwnFecRoot>),
    /// Review 16 S10: stale last-in-slot roots signed anyway (required).
    num_sign_stale_last_kept: AtomicU64,
    /// Artifact T5: own roots a lagging signer left unsigned under GD6,
    /// a later root of their slot being signed instead.
    num_sign_coalesced: AtomicU64,
    num_dropped: AtomicU64,
    num_verified: AtomicU64,
    num_equivocations: AtomicU64,
    num_sign_queue_full: AtomicU64,
    num_released: AtomicU64,
    num_sign_skipped: AtomicU64,
    num_sign_stale: AtomicU64,
    num_sign_send_failed: AtomicU64,
    /// Phase 4: the committee (anchored ML-DSA keys) per epoch, published by
    /// the Votor checkpoint service, against which shred sigverify checks
    /// the leaders' FEC set signatures.
    committees: RwLock<BTreeMap<u64, Arc<Committee>>>,
    /// SIGAUDIT GD6 (`require_mldsa_fec_signatures` on the root bank, with
    /// this gate): every anchored leader must sign.
    required: AtomicBool,
}

/// What [`MlDsaFecRoots::classify`] knows about a shred's FEC set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The leader's ML-DSA-verified root for the FEC set is another one,
    /// or the FEC set lies past the slot's verified last FEC set.
    Drop,
    /// The FEC set's root is the leader's.
    Verified,
    /// Nothing is known yet for this FEC set.
    Unverified,
    /// The slot is not filtered (gate off, at or below the root, released
    /// by block-id repair, or the leader equivocated).
    Unfiltered,
    /// The slot is past the root but not tracked: more than
    /// [`MAX_SLOTS_AHEAD`] past it, or no room among the [`MAX_SLOTS`]
    /// tracked slots (the lowest are kept). Nothing can be verified for it
    /// here; the shred ingest drops a signing leader's turbine shreds for
    /// such a slot while its root is fresh (reviews 9 M1, 10 M1 and M2),
    /// and everything else passes as [`Self::Unfiltered`].
    Untracked,
}

impl Verdict {
    pub fn keeps(self) -> bool {
        self != Self::Drop
    }
}

/// The fields of a shred the filter reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShredCheck {
    pub slot: Slot,
    pub fec_set_index: u32,
    pub root: Hash,
    pub chained_root: Hash,
    /// A data shred with `LAST_SHRED_IN_SLOT`.
    pub last_in_slot: bool,
}

/// How many epochs of committees are kept.
const MAX_COMMITTEE_EPOCHS: usize = 4;

impl Default for MlDsaFecRoots {
    fn default() -> Self {
        Self {
            active: AtomicBool::default(),
            root: AtomicU64::default(),
            slots: Mutex::default(),
            sign_queue: crossbeam_channel::bounded(SIGN_QUEUE_SIZE),
            last_sign_queue: crossbeam_channel::bounded(LAST_SIGN_QUEUE_SIZE),
            num_sign_stale_last_kept: AtomicU64::default(),
            num_sign_coalesced: AtomicU64::default(),
            num_dropped: AtomicU64::default(),
            num_verified: AtomicU64::default(),
            num_equivocations: AtomicU64::default(),
            num_sign_queue_full: AtomicU64::default(),
            num_released: AtomicU64::default(),
            num_sign_skipped: AtomicU64::default(),
            num_sign_stale: AtomicU64::default(),
            num_sign_send_failed: AtomicU64::default(),
            committees: RwLock::default(),
            required: AtomicBool::default(),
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

    /// SIGAUDIT GD6: set `require_mldsa_fec_signatures` (read from the root
    /// bank by [`crate::mldsa_shred_guard::MlDsaShredGuard::set_root`]).
    pub fn set_required(&self, required: bool) {
        self.required.store(required, Ordering::Release);
    }

    /// SIGAUDIT GD6: whether every anchored leader must sign (the gate is
    /// active too).
    pub fn is_required(&self) -> bool {
        self.is_active() && self.required.load(Ordering::Acquire)
    }

    /// Whether `slot` is tracked (gate on, past the root, not too far ahead).
    pub fn tracks(&self, slot: Slot) -> bool {
        let root_plus_one = self.root.load(Ordering::Acquire);
        self.is_active()
            && slot >= root_plus_one
            && slot <= root_plus_one.saturating_add(MAX_SLOTS_AHEAD)
    }

    /// Whether `slot` has, or would get, an entry in the table: false when
    /// the [`MAX_SLOTS`] kept are all below it (review 11 nit: a signature
    /// for such a slot would be verified and then ignored).
    pub fn has_room(&self, slot: Slot) -> bool {
        Self::room(&self.slots.lock().unwrap(), slot)
    }

    /// [`Self::filters`] and [`Self::has_room`] under one lock (review 12
    /// nit): `None` if `slot` is not filtered, else whether it has room.
    pub fn signature_room(&self, slot: Slot) -> Option<bool> {
        if !self.tracks(slot) {
            return None;
        }
        let slots = self.slots.lock().unwrap();
        if slots.get(&slot).is_some_and(|roots| roots.equivocated) {
            return None;
        }
        Some(Self::room(&slots, slot))
    }

    fn room(slots: &BTreeMap<Slot, SlotRoots>, slot: Slot) -> bool {
        slots.len() < MAX_SLOTS
            || slots.contains_key(&slot)
            || slots.last_key_value().is_some_and(|(last, _)| slot < *last)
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

    /// Stop filtering `slot` (review 3 M2): a block of that slot is wanted
    /// with `FetchBlock` (certified, a pending intrawindow SafeToNotar block,
    /// or the parent of either) that this node does not hold, so a verified
    /// root must not keep its shreds out. Returns whether filtering stopped
    /// now.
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

    /// Whether shreds of `slot` are filtered: tracked, and not released by
    /// block-id repair nor stopped by a leader equivocation.
    pub fn filters(&self, slot: Slot) -> bool {
        self.tracks(slot)
            && !self
                .slots
                .lock()
                .unwrap()
                .get(&slot)
                .is_some_and(|roots| roots.equivocated)
    }

    /// Phase 4: publish the committee of `epoch` (the Votor checkpoint
    /// service, from the gossip bindings and the on-chain anchors).
    pub fn set_committee(&self, epoch: u64, committee: Arc<Committee>) {
        let mut committees = self.committees.write().unwrap();
        committees.insert(epoch, committee);
        while committees.len() > MAX_COMMITTEE_EPOCHS {
            committees.pop_first();
        }
    }

    /// Phase 4: the committee of `epoch`, if published.
    pub fn committee(&self, epoch: u64) -> Option<Arc<Committee>> {
        self.committees.read().unwrap().get(&epoch).cloned()
    }

    /// The signer skipped an own root: no published committee or no
    /// anchored key, or the gate is not active on the root bank yet (a full
    /// queue is `num_sign_queue_full`).
    pub fn note_sign_skipped(&self) {
        self.num_sign_skipped.fetch_add(1, Ordering::Relaxed);
    }

    /// The signer dropped an own root whose slot was already behind the
    /// working bank (review 4 S3: a backlog is not signed late).
    pub fn note_sign_stale(&self) {
        self.num_sign_stale.fetch_add(1, Ordering::Relaxed);
    }

    /// Review 16 S10: the signer signed a stale last-in-slot root anyway
    /// (`require_mldsa_fec_signatures`: without it no gated node completes
    /// the slot).
    pub fn note_sign_stale_last_kept(&self) {
        self.num_sign_stale_last_kept
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Artifact T5: the signer, behind under `require_mldsa_fec_signatures`,
    /// left `count` own roots unsigned because it signs a later root of the
    /// same slot (whose chained roots vouch for them).
    pub fn note_sign_coalesced(&self, count: u64) {
        self.num_sign_coalesced.fetch_add(count, Ordering::Relaxed);
    }

    /// Own roots left unsigned for a later root of their slot since the
    /// last call.
    pub fn take_num_sign_coalesced(&self) -> u64 {
        self.num_sign_coalesced.swap(0, Ordering::Relaxed)
    }

    /// Stale last-in-slot roots signed anyway since the last call.
    pub fn take_num_sign_stale_last_kept(&self) -> u64 {
        self.num_sign_stale_last_kept.swap(0, Ordering::Relaxed)
    }

    /// A signature packet the signer could not send.
    pub fn note_sign_send_failed(&self) {
        self.num_sign_send_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// (stale roots dropped, packets not sent) since the last call.
    pub fn take_sign_failures(&self) -> (u64, u64) {
        (
            self.num_sign_stale.swap(0, Ordering::Relaxed),
            self.num_sign_send_failed.swap(0, Ordering::Relaxed),
        )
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
            // A signed FEC set past the leader's own last one: the leader
            // contradicts itself; stop filtering the slot.
            None if roots.last_fec_set.is_some_and(|last| fec_set_index > last) => {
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
        self.classify(&ShredCheck {
            slot,
            fec_set_index,
            root,
            chained_root,
            last_in_slot: false,
        })
        .keeps()
    }

    /// What is known of a shred's FEC set (see [`Verdict`]).
    pub fn classify(&self, shred: &ShredCheck) -> Verdict {
        self.classify_batch(std::slice::from_ref(shred))[0]
    }

    /// [`Self::keep`] for a batch of shreds `(slot, fec set index, root,
    /// chained root)`, under one lock.
    pub fn keep_batch(&self, shreds: &[(Slot, u32, Hash, Hash)]) -> Vec<bool> {
        let checks: Vec<_> = shreds
            .iter()
            .map(|(slot, fec_set_index, root, chained_root)| ShredCheck {
                slot: *slot,
                fec_set_index: *fec_set_index,
                root: *root,
                chained_root: *chained_root,
                last_in_slot: false,
            })
            .collect();
        self.classify_batch(&checks)
            .into_iter()
            .map(Verdict::keeps)
            .collect()
    }

    /// [`Self::classify`] for a batch, under one lock.
    pub fn classify_batch(&self, shreds: &[ShredCheck]) -> Vec<Verdict> {
        if !self.is_active() {
            return vec![Verdict::Unfiltered; shreds.len()];
        }
        let mut slots = self.slots.lock().unwrap();
        let root_plus_one = self.root.load(Ordering::Acquire);
        shreds
            .iter()
            .map(|shred| {
                if shred.slot < root_plus_one {
                    Verdict::Unfiltered
                } else if shred.slot > root_plus_one.saturating_add(MAX_SLOTS_AHEAD) {
                    Verdict::Untracked
                } else {
                    self.classify_locked(&mut slots, shred)
                }
            })
            .collect()
    }

    fn classify_locked(
        &self,
        slots: &mut BTreeMap<Slot, SlotRoots>,
        shred: &ShredCheck,
    ) -> Verdict {
        let ShredCheck {
            slot,
            fec_set_index,
            root,
            chained_root,
            last_in_slot,
        } = *shred;
        let Some(roots) = Self::slot_entry(slots, slot) else {
            // No room (review 10 M1): as untracked as a slot past the window.
            return Verdict::Untracked;
        };
        if roots.equivocated {
            return Verdict::Unfiltered;
        }
        if roots.last_fec_set.is_some_and(|last| fec_set_index > last) {
            self.num_dropped.fetch_add(1, Ordering::Relaxed);
            return Verdict::Drop;
        }
        let verdict = match roots.verified.get(&fec_set_index) {
            Some(verified) if *verified != root => {
                self.num_dropped.fetch_add(1, Ordering::Relaxed);
                return Verdict::Drop;
            }
            Some(_) => {
                if !roots.genuine.contains(&chained_root) {
                    roots.extend_genuine(chained_root);
                }
                roots.pin_previous(fec_set_index, chained_root);
                Verdict::Verified
            }
            None if roots.genuine.contains(&root) => {
                roots.verified.insert(fec_set_index, root);
                roots.extend_genuine(chained_root);
                roots.pin_previous(fec_set_index, chained_root);
                Verdict::Verified
            }
            None => {
                if roots.len() < MAX_ROOTS_PER_SLOT {
                    roots
                        .seen
                        .entry(root)
                        .or_insert((fec_set_index, chained_root));
                }
                Verdict::Unverified
            }
        };
        // The leader's own last-in-slot data shred (its root is verified):
        // no FEC set after it is the leader's.
        if last_in_slot && verdict == Verdict::Verified && roots.last_fec_set.is_none() {
            if roots.verified.keys().any(|index| *index > fec_set_index) {
                roots.equivocated = true;
                self.num_equivocations.fetch_add(1, Ordering::Relaxed);
                return Verdict::Unfiltered;
            }
            roots.last_fec_set = Some(fec_set_index);
        }
        verdict
    }

    /// [`Self::keep_batch`] for shred payloads: `true` for a payload that
    /// is not a merkle shred (nothing to check here).
    pub fn keep_payloads<'a>(&self, shreds: impl IntoIterator<Item = &'a [u8]>) -> Vec<bool> {
        self.classify_payloads(shreds)
            .into_iter()
            .map(Verdict::keeps)
            .collect()
    }

    /// [`Self::classify_batch`] for shred payloads: [`Verdict::Unfiltered`]
    /// for a payload that is not a merkle shred.
    pub fn classify_payloads<'a>(
        &self,
        shreds: impl IntoIterator<Item = &'a [u8]>,
    ) -> Vec<Verdict> {
        let checks: Vec<_> = shreds.into_iter().map(shred_check).collect();
        if !self.is_active() {
            return vec![Verdict::Unfiltered; checks.len()];
        }
        let known: Vec<_> = checks.iter().flatten().copied().collect();
        let mut verdicts = self.classify_batch(&known).into_iter();
        checks
            .iter()
            .map(|check| {
                if check.is_some() {
                    verdicts.next().unwrap_or(Verdict::Unfiltered)
                } else {
                    Verdict::Unfiltered
                }
            })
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

    /// Leader side: a FEC set root this node broadcast, to sign. A slot's
    /// last root goes to a queue of its own (Review 16 S10).
    pub fn queue_own(&self, own: OwnFecRoot) {
        let queue = if own.last_in_slot {
            &self.last_sign_queue.0
        } else {
            &self.sign_queue.0
        };
        if let Err(TrySendError::Full(_)) = queue.try_send(own) {
            self.num_sign_queue_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Own roots waiting to be signed (both queues): review r1 S4, whether
    /// the signer is behind.
    pub fn num_own_queued(&self) -> usize {
        self.sign_queue
            .1
            .len()
            .saturating_add(self.last_sign_queue.1.len())
    }

    /// The signer's end of [`Self::queue_own`].
    pub fn sign_receiver(&self) -> Receiver<OwnFecRoot> {
        self.sign_queue.1.clone()
    }

    /// The signer's next root: a queued last-in-slot root first (Review 16
    /// S10: it vouches for the whole slot), else the next one, waiting at
    /// most `timeout`.
    pub fn next_own(&self, timeout: std::time::Duration) -> Result<OwnFecRoot, RecvTimeoutError> {
        if let Ok(own) = self.last_sign_queue.1.try_recv() {
            return Ok(own);
        }
        crossbeam_channel::select! {
            recv(self.last_sign_queue.1) -> own => own.map_err(|_| RecvTimeoutError::Disconnected),
            recv(self.sign_queue.1) -> own => own.map_err(|_| RecvTimeoutError::Disconnected),
            default(timeout) => Err(RecvTimeoutError::Timeout),
        }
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

/// SIGAUDIT GD6: whether `require_mldsa_fec_signatures` is active on `bank`.
pub fn is_required_on(bank: &solana_runtime::bank::Bank) -> bool {
    bank.feature_set
        .is_active(&agave_feature_set::require_mldsa_fec_signatures::id())
}

/// Phase 4: whether `bytes` is a FEC set signature packet of the shred path
/// (`x1_mldsa_pq::fec_signature::shred_path`), not a shred.
pub fn is_signature_packet(bytes: &[u8]) -> bool {
    x1_mldsa_pq::fec_signature::shred_path::is_packet(bytes)
}

/// Phase 4: the turbine tree a FEC set signature packet goes down: that of
/// the data or of the coding shred id at the FEC set index (or, for a
/// slot's last FEC set, also at the FEC set index + 1).
pub fn signature_packet_tree(bytes: &[u8]) -> Option<crate::shred::ShredId> {
    use {
        crate::shred::{ShredId, ShredType},
        x1_mldsa_pq::fec_signature::shred_path::{route, tree_shred},
    };
    let (slot, fec_set_index, tree) = route(bytes)?;
    let (offset, coding) = tree_shred(tree)?;
    let shred_type = if coding {
        ShredType::Code
    } else {
        ShredType::Data
    };
    Some(ShredId::new(
        slot,
        fec_set_index.checked_add(offset)?,
        shred_type,
    ))
}

/// The fields of a shred the filter reads (see [`ShredCheck`]).
pub fn shred_check(shred: &[u8]) -> Option<ShredCheck> {
    use crate::shred::{ShredFlags, wire};
    let (slot, fec_set_index, root, chained_root) = shred_key(shred)?;
    Some(ShredCheck {
        slot,
        fec_set_index,
        root,
        chained_root,
        last_in_slot: wire::get_flags(shred)
            .is_ok_and(|flags| flags.contains(ShredFlags::LAST_SHRED_IN_SLOT)),
    })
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

    fn untracked_check(slot: Slot) -> ShredCheck {
        ShredCheck {
            slot,
            fec_set_index: 0,
            root: h(1),
            chained_root: h(0),
            last_in_slot: false,
        }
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
        assert_ne!(
            roots.classify(&untracked_check(11 + MAX_SLOTS_AHEAD)),
            Verdict::Untracked
        );
        assert_eq!(
            roots.classify(&untracked_check(12 + MAX_SLOTS_AHEAD)),
            Verdict::Untracked
        );
        assert_eq!(roots.classify(&untracked_check(10)), Verdict::Unfiltered);
        assert_eq!(roots.record_verified(11, 0, h(1)), Recorded::New);
        assert!(!roots.keep(11, 0, h(9), h(0)));
        // Gate off again: everything passes.
        roots.set_root(10, false);
        assert!(roots.keep(11, 0, h(9), h(0)));
        assert_eq!(
            roots.classify(&untracked_check(12 + MAX_SLOTS_AHEAD)),
            Verdict::Unfiltered
        );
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

    /// Phase 4: the three-way verdict, and the leader's verified last FEC
    /// set: every later FEC set is dropped; a signature past it stops the
    /// filtering (the leader contradicts itself).
    #[test]
    fn verdicts_and_last_fec_set() {
        let check = |slot, fec_set_index, root: u8, chained: u8, last| ShredCheck {
            slot,
            fec_set_index,
            root: h(root),
            chained_root: h(chained),
            last_in_slot: last,
        };
        let roots = MlDsaFecRoots::default();
        assert_eq!(
            roots.classify(&check(9, 0, 1, 0, false)),
            Verdict::Unfiltered
        );
        roots.set_root(0, true);
        assert!(roots.filters(9));
        assert_eq!(
            roots.classify(&check(9, 0, 1, 0, false)),
            Verdict::Unverified
        );
        assert_eq!(roots.record_verified(9, 32, h(2)), Recorded::New);
        assert_eq!(roots.classify(&check(9, 32, 9, 1, true)), Verdict::Drop);
        // The leader's last-in-slot shred of FEC set 32: verified, and FEC
        // set 32 is the last one.
        assert_eq!(roots.classify(&check(9, 32, 2, 1, true)), Verdict::Verified);
        assert_eq!(roots.classify(&check(9, 0, 1, 0, false)), Verdict::Verified);
        assert_eq!(roots.classify(&check(9, 64, 7, 2, false)), Verdict::Drop);
        assert_eq!(roots.classify(&check(9, 96, 8, 7, true)), Verdict::Drop);
        // A signature past the last FEC set: the slot is no longer filtered.
        assert_eq!(roots.record_verified(9, 64, h(7)), Recorded::Equivocation);
        assert!(!roots.filters(9));
        assert_eq!(
            roots.classify(&check(9, 96, 8, 7, true)),
            Verdict::Unfiltered
        );
        // Committees per epoch, the oldest dropped.
        for epoch in 0..6 {
            roots.set_committee(epoch, Arc::new(Committee::new(epoch)));
        }
        assert!(roots.committee(1).is_none());
        assert!(roots.committee(5).is_some());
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

        // Review 4 M1: FEC set 1 never seen at all. Set 2's verified shreds
        // pin set 1's root (their chained root, under the merkle proof), so
        // a forged set 1 arriving afterwards is dropped and the honest one
        // kept; a signed root contradicting the pin is the leader's
        // equivocation.
        let roots = MlDsaFecRoots::default();
        roots.set_root(slot - 1, true);
        assert_eq!(roots.record_verified(slot, index2, root2), Recorded::New);
        assert!(keep(&roots, &set2).into_iter().all(|k| k));
        assert_eq!(
            roots.verified_root(slot, set1[0].fec_set_index()),
            Some(set1[0].merkle_root().unwrap())
        );
        assert!(keep(&roots, &forged1).into_iter().all(|k| !k));
        assert!(keep(&roots, &set1).into_iter().all(|k| k));
        let roots = MlDsaFecRoots::default();
        roots.set_root(slot - 1, true);
        let index1 = set1[0].fec_set_index();
        roots.record_verified(slot, index1, forged1[0].merkle_root().unwrap());
        roots.record_verified(slot, index2, root2);
        keep(&roots, &set2);
        assert!(!roots.filters(slot));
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
        // A slot with no room is untracked (review 10 M1), a tracked one is
        // still classified.
        assert_eq!(
            roots.classify(&untracked_check(MAX_SLOTS as Slot + 10)),
            Verdict::Untracked
        );
        assert!(!roots.has_room(MAX_SLOTS as Slot + 10));
        assert!(roots.has_room(MAX_SLOTS as Slot));
        assert!(roots.has_room(5));
        assert_eq!(roots.signature_room(MAX_SLOTS as Slot + 10), Some(false));
        assert_eq!(roots.signature_room(5), Some(true));
        assert_eq!(roots.signature_room(0), None);
        assert_eq!(roots.signature_room(MAX_SLOTS_AHEAD + 2), None);
        assert_eq!(roots.classify(&untracked_check(1)), Verdict::Verified);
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
                last_in_slot: false,
            });
        }
        assert_eq!(roots.sign_receiver().len(), SIGN_QUEUE_SIZE);
        assert_eq!(roots.take_counters().3, 5);
        // Review 16 S10: a slot's last root is taken first, even behind a
        // full queue.
        let last = OwnFecRoot {
            slot: 501,
            fec_set_index: 9_999,
            merkle_root: h(2),
            last_in_slot: true,
        };
        roots.queue_own(last);
        assert_eq!(roots.take_counters().3, 0);
        let timeout = std::time::Duration::from_millis(10);
        assert_eq!(roots.next_own(timeout).unwrap(), last);
        assert!(!roots.next_own(timeout).unwrap().last_in_slot);
    }
}
