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
//!   most [`MAX_REASSEMBLIES_PER_SET`] per FEC set,
//!   [`MAX_REASSEMBLIES_PER_SLOT`] per slot and [`MAX_REASSEMBLIES`] in all,
//!   evicting the oldest in the table when it is full, never refusing),
//!   refuses slots more than [`MAX_SIGNATURE_LEAD`] past the lead clock,
//!   checks every chunk
//!   against its hash, and verifies each signature once against the
//!   anchored key of the slot's leader (the committee the Votor checkpoint
//!   service publishes in `MlDsaFecRoots`), at most
//!   [`MAX_VERIFICATIONS_PER_CALL`] per call, those of FEC sets with held
//!   shreds first; a verified root is recorded in `MlDsaFecRoots`;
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
//! Timing (reviews 4 M1 and 5 M2): a held set is never released unchecked
//! before the slot's expected end: a slot duration after the slot's first
//! verified signature, else the latest projection, at the nominal slot
//! duration, from the signed slots below it and the root clock (a signature
//! for a later slot says nothing about it, and one that arrives early only
//! gives an earlier projection, which loses). Past that end a set the leader
//! provably reached (at most one set past its highest signed set) goes on
//! unchecked after [`HOLD_TIMEOUT`] (its signature was lost) and counts
//! toward [`MAX_TIMEOUTS_PER_SLOT`], after which the slot is no longer held;
//! any other set after [`UNREACHED_TIMEOUT`] if its slot or a later one is
//! signed, else after [`STALE_TIMEOUT`] (the projection may be early after
//! skipped leader windows), counting toward nothing; a slot that got no
//! verified signature by then demotes its leader (no longer held to
//! signing). The hold is capped per FEC set (four roots, 64 shreds each),
//! per slot and in all; over a cap shreds are dropped (latest slots first),
//! never passed unchecked; honest ones come back through repair.
//! Verification is not refused for a FEC set because others failed: past
//! [`MAX_INVALID_PER_SET`] failures its signatures are verified last
//! (review 5 M1); a full queue still evicts or refuses the lowest class.
//! Failures are counted per sender tier (section 3 review r2 M1b), so
//! unstaked senders' junk demotes only unstaked senders' signatures.
//! Section 3 items 3 and 18 (review r1 M1): before the roots past their
//! failure cap, signatures from staked nodes' addresses (of the packet that
//! completed them) go first, whatever their class; within a tier and class
//! senders take turns (one round per queued signature of a sender,
//! [`MAX_QUEUE_SOURCES`] senders kept), so one sender's flood cannot hold
//! back another sender's signature; signatures that cannot verify (no key,
//! or another level, for their leader) are dropped at intake, and invalid
//! ones are counted per reason. The reassembly stage before the queue is not
//! fair per sender (doc 06).
//! A slot past the lead limit is not verified, and a signing leader's
//! turbine shreds for it are dropped (review 7 M1), as are those for a
//! slot `MlDsaFecRoots` does not track (past its 4,096-slot window, or no
//! room among the 1,024 slots it keeps) while this node's root is fresh
//! (reviews 9 M1, 10 M1 and M2): no signature could decide them in time,
//! and an honest leader never broadcasts that far ahead. The lead-limit
//! drop is safe only while
//! the lead clock is not behind the tip: it follows wall time from the
//! newest root plus the root bank's age, so a restarted node starts at the
//! tip (review 8 M1) and a node replaying behind stays there (review 6
//! M1); it comes back by the median of how far it is ahead of recent signed
//! slots (review 7 M2), never below the projection of the highest signed
//! slot or of the root plus its age (review 8 M2; a late signature for a
//! higher slot lowers the first, review 9 S1). A clock ahead of the tip (a
//! chain clock behind wall time after a halt, a fast local clock) only
//! widens the limit, and the tracked-range drop bounds that: a node about
//! 1,024 or more slots behind drops a signing leader's current turbine
//! shreds and repairs them. Once the root has not moved for
//! [`FRESH_ROOT_SLOTS`] nominal slots (no finalization, so every node is
//! behind and repair could not recover them), untracked slots pass
//! unfiltered until it moves (review 10 M2).
//!
//! Shreds that block-id repair fetches into the alternate column are never
//! held nor filtered, and a slot released by block-id repair
//! (`MlDsaFecRoots::stop_filtering`, review 3 M2) lets its held shreds go
//! at once. Repaired shreds of the original column are filtered; they are
//! held only for a leader that must sign under `require_mldsa_fec_signatures`
//! (SIGAUDIT GD6), and otherwise go on unless a verified root contradicts
//! them.
//!
//! Under GD6 (artifact T4-T6; nothing here changes without it) a held set is
//! dropped, never released unchecked, so this node does more to get the
//! leader's signature through:
//!
//! * a signature that cannot be verified for lack of the leader's key (no
//!   committee or leader known yet, or an anchored leader whose binding has
//!   not arrived) is not counted as a failure: it is parked when it
//!   arrives, without a place in the queue or the verification budget, and
//!   queued again once the key is known ([`KEY_RECHECK_INTERVAL`]). One
//!   naming a leader that is not anchored fails, as before: that leader
//!   never gets a key;
//! * a signature refused or evicted by a full queue is parked too, and
//!   queued again when shreds of its root are held or the queue has room;
//! * when shreds of a new root of a FEC set are held, the signatures of
//!   that root already queued move up to the class they now have (a root
//!   that took the shared failure count before its shreds came, review T7);
//! * parked signatures are bounded ([`MAX_PARKED`]; per root
//!   [`MAX_PARKED_PER_ROOT`], or [`MAX_PARKED_PER_HELD_ROOT`] for a root
//!   whose shreds are or were held, a random sample past it): the largest
//!   root never held gives up its oldest first, and all go at the root;
//! * a set the leader reached waits [`REQUIRED_HOLD_TIMEOUT`], not
//!   [`HOLD_TIMEOUT`], past the slot's end for a lagging signer;
//! * repaired shreds are held within caps of their own
//!   ([`MAX_HELD_REPAIRED_SHREDS`], lowest slots kept), so a turbine backlog
//!   does not keep the repair of a slot out, nor repair evict the tip, and
//!   each cap evicts only its own kind; a copy of a shred the set already
//!   holds is not held twice;
//! * a relayed signature whose packets the retransmit queue refused may be
//!   relayed again ([`FecSignatureIngest::unrelay`]).
//!
//! A signature that never reaches this node is still a lost set: signatures
//! are not repaired. Ordinary repair passes a set only once its root is
//! known (its signature, late, or a later set's chained root); otherwise
//! only block-id repair of the certified block brings it back.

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
        net::IpAddr,
        sync::Arc,
        time::{Duration, Instant},
    },
    x1_mldsa_pq::{
        committee::Committee,
        fec_signature::{
            FecSetSignature, FecSignatureError,
            shred_path::{self, AssembleError},
        },
    },
};

/// How long a held FEC set the leader has provably reached (at most one set
/// past its highest ML-DSA-signed set in the slot) waits for its signature
/// past the later of its first shred and the slot's expected end.
pub const HOLD_TIMEOUT: Duration = Duration::from_millis(100);
/// The same for any other held FEC set of a slot with a verified signature,
/// or of a slot without one once a later slot has one (the cluster is past
/// it).
pub const UNREACHED_TIMEOUT: Duration = Duration::from_secs(1);
/// The same for a held FEC set of a slot without a verified signature while
/// no later slot has one either: the slot estimate may be behind (skipped
/// leader windows), so wait for a later signature to re-anchor it (review 5
/// M2); this long only if the whole cluster stopped signing.
pub const STALE_TIMEOUT: Duration = Duration::from_secs(10);
/// SIGAUDIT GD6 (artifact T5): what [`HOLD_TIMEOUT`] is for a leader that
/// must sign. Such a set is dropped at its deadline, never released
/// unchecked, so waiting longer for a lagging signer costs memory (within
/// the hold caps) and no safety; dropping early costs a repair round trip
/// on every node the set reached.
pub const REQUIRED_HOLD_TIMEOUT: Duration = Duration::from_secs(1);
/// A signature for a slot more than this many slots past the lead clock (a
/// root plus its age, plus the slots elapsed since this node saw it at the
/// nominal slot duration, moved back by recent signed slots; see
/// [`FecSignatureIngest::set_root_aged`] and `track_lead_offset`) is
/// refused unverified (review 5 M2), and a signing leader's turbine shreds
/// for the slot are dropped (review 7 M1).
pub const MAX_SIGNATURE_LEAD: Slot = 64;
/// A root's age counts for at most this many slots (the shred filter's
/// window, `MAX_SHRED_SLOT_DISTANCE_FROM_ROOT`): a root bank timestamp far in
/// the past cannot put the lead clock further ahead than the shred filter
/// accepts (review 8 M1).
pub const MAX_ROOT_AGE_SLOTS: Slot =
    solana_ledger::shred::filter::MAX_SHRED_SLOT_DISTANCE_FROM_ROOT;
/// A signing leader's turbine shreds for a slot `MlDsaFecRoots` does not
/// track ([`Verdict::Untracked`]: past its window or no room) are dropped
/// only while this node's newest root was first seen less than this many
/// nominal slot durations ago (review 10 M2). A current slot is untracked
/// only above root + 1,024 (it needs the 1,024 kept entries below it; a
/// forger can fill the table at once, but not move that bound), and the tip
/// gets there at least 1,024 slot durations after the root; past this the
/// cluster has not finalized for that long, every node's root is behind,
/// and repair could not recover the shreds: they pass unfiltered until the
/// root moves.
pub const FRESH_ROOT_SLOTS: u32 = 512;
/// Lead clock offsets kept (review 7 M2).
const LEAD_OFFSET_SAMPLES: usize = 16;
/// Offsets needed before the lead clock is moved back.
const LEAD_OFFSET_MIN_SAMPLES: usize = 8;
/// Slots the lead clock may run ahead of the signed slots before it is
/// moved back.
const LEAD_OFFSET_SLACK: i128 = 2;
/// Timeouts of reached sets after which a slot is no longer held.
pub const MAX_TIMEOUTS_PER_SLOT: u32 = 3;
/// Shreds held at most. Past it the held set of the latest slot is dropped
/// (if later than the incoming shred's), else the incoming shred is:
/// nothing over a cap passes unchecked.
pub const MAX_HELD_SHREDS: usize = 32_768;
/// Shreds held per slot at most (over it, dropped).
pub const MAX_HELD_SHREDS_PER_SLOT: usize = 8_192;
/// SIGAUDIT GD6 (artifact T6): repaired shreds held at most, outside
/// [`MAX_HELD_SHREDS`] and [`MAX_HELD_SHREDS_PER_SLOT`] (which then count
/// turbine shreds only); two large slots. Over it the repaired shreds of
/// the highest slot above the incoming one go (a node catching up needs
/// the lowest first), else the incoming one is dropped (repair asks again);
/// it never evicts held turbine shreds (review r1 S6).
pub const MAX_HELD_REPAIRED_SHREDS: usize = 16_384;
/// Distinct merkle roots held per FEC set at most (over it, dropped).
pub const MAX_HELD_ROOTS_PER_SET: usize = 4;
/// A FEC set's data and coding shreds.
const SHREDS_PER_SET: usize = 2 * DATA_SHREDS_PER_FEC_BLOCK;
/// Signatures being reassembled at most. Past it the oldest in the table
/// goes, and a newcomer is never refused (review 7 M2).
pub const MAX_REASSEMBLIES: usize = 8_192;
/// Signatures being reassembled per slot at most (the slot's oldest is
/// evicted).
pub const MAX_REASSEMBLIES_PER_SLOT: usize = 1_024;
/// Signatures being reassembled per FEC set at most (the set's oldest is
/// evicted): four trees for a slot's last set, two roots.
pub const MAX_REASSEMBLIES_PER_SET: usize = 8;
/// Reassembled signatures waiting for verification at most.
pub const MAX_PENDING_VERIFICATIONS: usize = 2_048;
/// ML-DSA verifications per call of [`FecSignatureIngest::on_packets`]
/// (the rest wait for the next call).
pub const MAX_VERIFICATIONS_PER_CALL: usize = 32;
/// Failed verifications per FEC set and root after which further signatures
/// for that root are verified last (not refused for them: review 5 M1).
/// Only ML-DSA verifications that ran and failed count (external audit M7,
/// R2-M5): bytes that do not decode or name another leader are dropped
/// before the queue and cost no verify. Reset when one of the set verifies.
pub const MAX_INVALID_PER_SET: u32 = 4;
/// Queued signatures of one FEC set past which, once the queue is full, the
/// set gives up its worst first (external audit M7, R2-M5; review r1 MF1:
/// never a refusal while the queue has room, so junk queued ahead of the
/// leader's signature only delays it, review 5 M1).
pub const MAX_PENDING_PER_SET: usize = 8;
/// Roots per FEC set whose failures are counted on their own (review r1
/// SF1); failures of further roots without held shreds share one count.
pub const MAX_INVALID_ROOTS_PER_SET: usize = 8;
/// SIGAUDIT GD6 (artifact T4): signatures parked at most (refused by a full
/// queue, or not verifiable yet for lack of the leader's key). Over it the
/// root never held (see [`MAX_PARKED_PER_HELD_ROOT`]) with the most parked
/// gives up its oldest (ties: the root parked first, review r1 S1); a
/// newcomer whose root was never held is refused rather than evict one of a
/// root that was.
pub const MAX_PARKED: usize = 1_024;
/// Parked signatures per (slot, FEC set, root) at most for a root whose
/// shreds were not held while it had parked entries.
/// Over it a newcomer replaces a random entry of that root with the
/// probability that keeps every arrival equally likely to stay (reservoir
/// sampling, review r1 S1): the root is readable in the set's shreds, which
/// normally come before the signature, so junk for it can come first.
pub const MAX_PARKED_PER_ROOT: usize = 4;
/// The same for a root whose shreds are held, or were held while it had
/// parked entries (sticky: the hold usually ends before a late key arrives,
/// review r2 S1), one call's verification budget:
/// junk for the root of a held set must outnumber this many times over to
/// make the leader's signature unlikely to stay (review r1 S1).
pub const MAX_PARKED_PER_HELD_ROOT: usize = MAX_VERIFICATIONS_PER_CALL;
/// How often parked signatures waiting for the leader's key look for it.
pub const KEY_RECHECK_INTERVAL: Duration = Duration::from_millis(200);
/// A leader that signed one of its slots is held to signing its slots up to
/// this many slots later.
pub const SIGNING_LEADER_MEMORY_SLOTS: Slot = 100_000;
/// Verified signatures remembered (to verify each once).
const MAX_VERIFIED: usize = 65_536;
/// Section 3 items 3 and 18: senders whose queue round is kept (fair
/// queueing per sender address). Past it, a new sender shares one round
/// with every other sender not kept (the entries behind the served round
/// are dropped first).
pub const MAX_QUEUE_SOURCES: usize = 1_024;
const SET: u32 = DATA_SHREDS_PER_FEC_BLOCK as u32;

/// What the ingest looks up: the slot's leader, the epoch's committee, the
/// cluster and the slot duration.
pub trait FecIngestContext {
    fn leader(&self, slot: Slot) -> Option<Pubkey>;
    fn committee(&self, slot: Slot) -> Option<Arc<Committee>>;
    fn genesis_hash(&self) -> [u8; 32];
    fn slot_duration(&self) -> Duration;
    /// SIGAUDIT GD6 (`require_mldsa_fec_signatures`): whether the slot's
    /// leader must sign (it is anchored: in the slot's committee), whatever
    /// this node has seen of its signatures.
    fn leader_required(&self, _slot: Slot) -> bool {
        false
    }
    /// Section 3 items 3 and 18: whether `ip` is the address of a node
    /// staked in the root bank's epoch (its signature packets are queued
    /// ahead of those of other senders of the same class). Unauthenticated
    /// (UDP): a sender who spoofs a staked node's address shares that
    /// node's place, nothing more.
    fn source_staked(&self, _ip: &IpAddr) -> bool {
        false
    }
}

type ReassemblyKey = (Slot, u32, [u8; 32], [u8; 32], u8);

/// A sender's turns are counted per (sender, class, tier).
type SourceRoundKey = (Option<IpAddr>, u8, u8);

/// Failed verifications are counted per (FEC set index, sender tier, root).
type InvalidKey = (u32, u8, Option<[u8; 32]>);

struct Reassembly {
    count: usize,
    packets: Vec<Option<Bytes>>,
    /// Its place in the arrival order.
    seq: u64,
}

struct Candidate {
    key: ReassemblyKey,
    packets: Vec<Bytes>,
    /// The decoded signature (external audit M7: decoded, and its leader
    /// field checked, before it is queued).
    signature: FecSetSignature,
    /// Section 3 items 3 and 18: the address of the packet that completed
    /// it (`None`: not known), and 0 if that is a staked node's address
    /// ([`FecIngestContext::source_staked`]), else 1.
    source: Option<IpAddr>,
    tier: u8,
}

/// A queue entry: its priority class (see `FecSignatureIngest::priority`),
/// its sender's tier (section 3 items 3 and 18: 0 for a staked node's
/// address), its sender's round (fair queueing: a sender's `n`-th queued
/// signature gets round `n` past the round being served in its class and
/// tier, so one sender's flood cannot keep another sender's signature
/// behind it), and its arrival. Ordered by [`PendingEntry::rank`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PendingEntry {
    class: u8,
    tier: u8,
    round: u64,
    seq: u64,
}

impl PendingEntry {
    /// The queue order (section 3 review r1 M1): roots past their failure
    /// cap (classes 2 and 3) last; before them, the tier first, so a staked
    /// node's class 0 or 1 signature goes before any unstaked sender's
    /// (class 0 is open to anyone: the next expected set of a slot); then
    /// the class, the round and the arrival.
    fn rank(&self) -> (bool, u8, u8, u64, u64) {
        (self.class >= 2, self.tier, self.class, self.round, self.seq)
    }

    /// The rank's prefix before the round: entries of one band take turns.
    fn band(&self) -> (bool, u8, u8) {
        (self.class >= 2, self.tier, self.class)
    }
}

impl Ord for PendingEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for PendingEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Section 3 (per-reason counters): why a signature was counted invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvalidReason {
    /// Its reassembled chunks do not decode into a signature.
    Malformed,
    /// They decode, but name another slot, FEC set or root than their
    /// packets' headers.
    Mismatch,
    /// It names another leader than the slot's (at intake, or at dequeue
    /// once the slot's leader is known).
    WrongLeader,
    /// The slot's committee has no key for the leader: it is not anchored
    /// and staked in the slot's epoch, or (without GD6, which parks these)
    /// its gossip binding has not reached this node yet.
    UnknownLeader,
    /// The leader's anchored key is of another ML-DSA level.
    LevelMismatch,
    /// The ML-DSA verification ran and failed (the only reason counted
    /// against the FEC set, [`MAX_INVALID_PER_SET`]).
    BadSignature,
}

/// A parked signature's place: (whether shreds of its root were held when
/// it was parked, arrival). The last in order is queued again first
/// (artifact T4).
type ParkedEntry = (bool, u64);

/// (slot, FEC set index, root) of parked signatures.
type ParkedId = (Slot, u32, [u8; 32]);

/// The parked signatures of one root (review r1 S1).
#[derive(Default)]
struct ParkedRoot {
    entries: Vec<ParkedEntry>,
    /// Signatures for the root offered to the store while it had entries
    /// (the reservoir's count).
    arrivals: u64,
    /// Shreds of the root were held while it had entries (review r2 S1):
    /// it keeps [`MAX_PARKED_PER_HELD_ROOT`] and its place ahead of
    /// eviction after the hold ends (the set dropped at its deadline,
    /// usually before a late key arrives). Only shreds that passed the
    /// leader's Ed25519 check set it, for at most four roots of a set at a
    /// time.
    was_held: bool,
}

/// A root's place in [`FecSignatureIngest::parked_sizes`]: (never held,
/// entries, oldest reversed, root). The last is evicted first: a root never
/// held before any held one, then the most entries, then the oldest.
type ParkedSize = (bool, usize, std::cmp::Reverse<u64>, ParkedId);

impl ParkedRoot {
    /// Its place in [`FecSignatureIngest::parked_sizes`].
    fn size_key(&self, id: ParkedId) -> Option<ParkedSize> {
        let oldest = self.entries.iter().map(|entry| entry.1).min()?;
        Some((
            !self.was_held,
            self.entries.len(),
            std::cmp::Reverse(oldest),
            id,
        ))
    }
}

/// SIGAUDIT GD6 (artifact T4): a signature put aside, and why.
struct Parked {
    candidate: Candidate,
    /// Not verifiable yet: no committee or leader known for the slot, or
    /// no key for the leader in the committee. Otherwise refused or evicted
    /// by a full queue.
    keyless: bool,
}

#[derive(Default)]
struct SlotHold {
    /// Timeouts of reached sets.
    timeouts: u32,
    hold_off: bool,
    /// When the slot's first ML-DSA-verified signature arrived.
    first_signed_at: Option<Instant>,
    /// The highest FEC set index with an ML-DSA-verified signature.
    highest_signed: Option<u32>,
    held_shreds: usize,
    /// Of `held_shreds`, the repaired ones (SIGAUDIT GD6, artifact T6).
    held_repaired: usize,
    /// The slot's leader, looked up once.
    leader: Option<Option<Pubkey>>,
    /// SIGAUDIT GD6: whether the leader must sign, looked up once.
    required: Option<bool>,
    /// Failed ML-DSA verifications per (FEC set index, sender tier, root)
    /// (external audit M7, R2-M5); `None`: the roots past
    /// [`MAX_INVALID_ROOTS_PER_SET`] of the set and tier, together (review
    /// r1 SF1). Section 3 review r2 M1b: per tier, so unstaked senders'
    /// failures demote only unstaked senders' signatures, never a staked
    /// node's. Ordered, so a set's (and a set and tier's) entries are a
    /// range (review r2 N1).
    invalid: BTreeMap<InvalidKey, u32>,
    /// The slot was untracked (no room) while this node had state for it
    /// (review 12 S1): a signature for it may have been skipped, so at a
    /// held set's deadline, with no recorded signature, the slot gets the
    /// untracked rule, not a timeout. (The flag only;
    /// `FecSignatureIngest::seen_untracked` also checks the range.)
    was_untracked: bool,
}

/// A held shred, and where it goes (`None`: turbine; SIGAUDIT GD6: the
/// original column for a repaired shred of a leader that must sign).
type HeldShred = (shred::Payload, Option<BlockLocation>);

struct HeldSet {
    first_arrival: Instant,
    roots: Vec<Hash>,
    shreds: Vec<HeldShred>,
    /// (index, coding, root) of each held shred (SIGAUDIT GD6, artifact T6:
    /// a repaired copy of a held turbine shred is not held twice).
    ids: HashSet<(u32, bool, Hash)>,
    /// Of `shreds`, the repaired ones (review r2 N1: what kind a set holds
    /// is a check, not a walk).
    repaired: usize,
}

/// Counters, reported with the shred sigverify datapoint.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FecIngestStats {
    pub num_packets: usize,
    pub num_bad_packets: usize,
    pub num_signatures_verified: usize,
    /// Signatures counted invalid, for any of the reasons below (their
    /// sum).
    pub num_signatures_invalid: usize,
    /// Section 3: of `num_signatures_invalid`, chunks that do not decode.
    pub num_invalid_malformed: usize,
    /// Section 3: a signature of another slot, FEC set or root than its
    /// packets name.
    pub num_invalid_mismatch: usize,
    /// Section 3: a signature naming another leader than the slot's.
    pub num_invalid_wrong_leader: usize,
    /// Section 3: no key for the leader in the slot's committee here.
    pub num_invalid_unknown_leader: usize,
    /// Section 3: the leader's anchored key has another level.
    pub num_invalid_level_mismatch: usize,
    /// Section 3: the ML-DSA verification failed.
    pub num_invalid_bad_signature: usize,
    /// Section 3 items 3 and 18: signatures queued from a staked node's
    /// address.
    pub num_signatures_staked_source: usize,
    /// Signatures not verified: a full queue (refused or evicted), a slot
    /// too far ahead, or no committee or leader known for the slot.
    pub num_signatures_refused: usize,
    pub num_relayed_packets: usize,
    pub num_held: usize,
    pub num_released_verified: usize,
    pub num_dropped: usize,
    /// Reached sets released unchecked (counted toward the slot's cap).
    pub num_hold_timeouts: usize,
    /// Other sets released unchecked, a second past the slot's expected end.
    pub num_hold_expired: usize,
    /// Sets of an unsigned slot released unchecked after [`STALE_TIMEOUT`]
    /// (no later slot signed either).
    pub num_hold_stale: usize,
    /// Shreds dropped over a hold cap.
    pub num_hold_full: usize,
    /// A signing leader's turbine shreds dropped for a slot past the lead
    /// limit or not tracked while the root is fresh (reviews 7 M1, 9 M1,
    /// 10 M1 and M2).
    pub num_dropped_ahead: usize,
    /// Signature packets skipped for a slot the tracker has no room for (a
    /// node about 1,024 or more slots behind; review 12 nit).
    pub num_signature_packets_no_room: usize,
    /// Held shreds of slots a new root passed (pruned, not released).
    pub num_hold_pruned: usize,
    /// SIGAUDIT GD6: held shreds of a leader that must sign, dropped
    /// unverified past their deadline (not released).
    pub num_dropped_required: usize,
    /// SIGAUDIT GD6: repaired shreds held (a leader that must sign).
    pub num_held_repaired: usize,
    /// SIGAUDIT GD6 (artifact T6): repaired shreds dropped over
    /// [`MAX_HELD_REPAIRED_SHREDS`].
    pub num_hold_full_repaired: usize,
    /// SIGAUDIT GD6 (artifact T6): copies of a shred already held, not held
    /// again.
    pub num_hold_duplicates: usize,
    /// SIGAUDIT GD6 (artifact T4): signatures parked for lack of the
    /// leader's key.
    pub num_signatures_parked_keyless: usize,
    /// SIGAUDIT GD6 (artifact T4): signatures parked after a full queue
    /// refused or evicted them.
    pub num_signatures_parked_refused: usize,
    /// SIGAUDIT GD6 (artifact T4): signatures not parked (their root's
    /// bound, or a full store and nothing it would evict) or evicted from it.
    pub num_parked_dropped: usize,
    /// SIGAUDIT GD6 (artifact T4): signatures queued again from the parked
    /// store, or moved up in the queue when shreds of their root were held.
    pub num_signatures_promoted: usize,
    /// SIGAUDIT GD6 (artifact T6): relayed signatures marked unrelayed after
    /// the retransmit queue refused their packets.
    pub num_relay_unsent: usize,
    /// The most shreds held at once (a gauge: the maximum over the
    /// period).
    pub max_held_shreds: usize,
    /// The most signatures parked at once (a gauge).
    pub max_parked: usize,
}

impl FecIngestStats {
    pub fn accumulate(&mut self, other: &Self) {
        self.num_packets += other.num_packets;
        self.num_bad_packets += other.num_bad_packets;
        self.num_signatures_verified += other.num_signatures_verified;
        self.num_signatures_invalid += other.num_signatures_invalid;
        self.num_invalid_malformed += other.num_invalid_malformed;
        self.num_invalid_mismatch += other.num_invalid_mismatch;
        self.num_invalid_wrong_leader += other.num_invalid_wrong_leader;
        self.num_invalid_unknown_leader += other.num_invalid_unknown_leader;
        self.num_invalid_level_mismatch += other.num_invalid_level_mismatch;
        self.num_invalid_bad_signature += other.num_invalid_bad_signature;
        self.num_signatures_staked_source += other.num_signatures_staked_source;
        self.num_signatures_refused += other.num_signatures_refused;
        self.num_relayed_packets += other.num_relayed_packets;
        self.num_held += other.num_held;
        self.num_released_verified += other.num_released_verified;
        self.num_dropped += other.num_dropped;
        self.num_hold_timeouts += other.num_hold_timeouts;
        self.num_hold_expired += other.num_hold_expired;
        self.num_hold_stale += other.num_hold_stale;
        self.num_hold_full += other.num_hold_full;
        self.num_dropped_ahead += other.num_dropped_ahead;
        self.num_signature_packets_no_room += other.num_signature_packets_no_room;
        self.num_hold_pruned += other.num_hold_pruned;
        self.num_dropped_required += other.num_dropped_required;
        self.num_held_repaired += other.num_held_repaired;
        self.num_hold_full_repaired += other.num_hold_full_repaired;
        self.num_hold_duplicates += other.num_hold_duplicates;
        self.num_signatures_parked_keyless += other.num_signatures_parked_keyless;
        self.num_signatures_parked_refused += other.num_signatures_parked_refused;
        self.num_parked_dropped += other.num_parked_dropped;
        self.num_signatures_promoted += other.num_signatures_promoted;
        self.num_relay_unsent += other.num_relay_unsent;
        self.max_held_shreds = self.max_held_shreds.max(other.max_held_shreds);
        self.max_parked = self.max_parked.max(other.max_parked);
    }
}

type VerifiedKey = (Slot, u32, [u8; 32], [u8; 32]);

enum Outcome {
    /// Verified, root recorded: relay it.
    Relay,
    /// Verified, but the record was ignored (the slot is not filtered).
    Ignored,
}

/// The signature in `packets` (one reassembled `key`, each packet parsed and
/// its chunk checked when it arrived: section 3 item 18, nothing is hashed
/// twice), if it decodes and names the slot, FEC set and root of its
/// packets. No ML-DSA verification.
fn decode_signature(
    key: &ReassemblyKey,
    packets: &[Bytes],
) -> Result<FecSetSignature, AssembleError> {
    let chunks: Vec<&[u8]> = packets
        .iter()
        .map(|packet| shred_path::chunk(packet))
        .collect::<Option<_>>()
        .ok_or(AssembleError::Malformed)?;
    let (slot, fec_set_index, root, ..) = key;
    shred_path::assemble_chunks(*slot, *fec_set_index, root, &chunks)
}

/// (index, coding, root) of a held shred: what makes a copy a duplicate
/// (SIGAUDIT GD6, artifact T6).
fn held_id(payload: &[u8], root: Hash) -> (u32, bool, Hash) {
    (
        shred::layout::get_index(payload).unwrap_or(u32::MAX),
        matches!(
            shred::layout::get_shred_type(payload),
            Ok(shred::ShredType::Code)
        ),
        root,
    )
}

/// SIGAUDIT GD6 (artifact T4, review r1 S2): whether a signature naming
/// `leader`, for a slot whose leader is `slot_leader` and committee
/// `committee` here, waits for a key: the slot's leader or committee is not
/// known yet, or `leader` is anchored in it without a key (its binding has
/// not arrived). A leader that is not anchored never gets a key (its signer
/// sends nothing), so signatures naming it are junk and fail as before.
fn awaits_key(slot_leader: Option<Pubkey>, committee: Option<&Committee>, leader: &Pubkey) -> bool {
    slot_leader.is_none()
        || committee.is_none_or(|committee| {
            committee.get(leader).is_none() && committee.is_anchored(leader)
        })
}

/// Section 3: why `signature` cannot verify against `committee` without an
/// ML-DSA verification (no key for its leader, or a key of another level).
fn unverifiable(committee: &Committee, signature: &FecSetSignature) -> Option<InvalidReason> {
    match committee.get(&signature.leader) {
        None => Some(InvalidReason::UnknownLeader),
        Some(member) if member.level != signature.level => Some(InvalidReason::LevelMismatch),
        Some(_) => None,
    }
}

/// `anchor`'s slot plus the slots elapsed since at `duration`.
fn project_slot((slot, seen): (Slot, Instant), now: Instant, duration: Duration) -> Slot {
    let elapsed = now.saturating_duration_since(seen).as_nanos();
    let slots = elapsed / duration.as_nanos().max(1);
    slot.saturating_add(Slot::try_from(slots).unwrap_or(Slot::MAX))
}

fn remember(set: &mut HashSet<VerifiedKey>, order: &mut VecDeque<VerifiedKey>, id: VerifiedKey) {
    if set.insert(id) {
        order.push_back(id);
        while set.len() > MAX_VERIFIED {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            set.remove(&oldest);
        }
    }
}

/// See the module documentation.
pub struct FecSignatureIngest {
    reassemblies: HashMap<ReassemblyKey, Reassembly>,
    /// Reassemblies per slot, oldest first.
    slot_reassemblies: BTreeMap<Slot, VecDeque<ReassemblyKey>>,
    /// Reassembled signatures to verify, by (priority, arrival).
    pending: BTreeMap<PendingEntry, Candidate>,
    /// The entries of `pending` per (slot, FEC set index), for
    /// [`MAX_PENDING_PER_SET`].
    pending_per_set: HashMap<(Slot, u32), BTreeSet<PendingEntry>>,
    /// (number of queued signatures, set) of every set in `pending_per_set`.
    pending_set_sizes: BTreeSet<(usize, (Slot, u32))>,
    pending_seq: u64,
    /// Section 3 items 3 and 18: the round of each sender's last queued
    /// signature per (class, tier) (at most [`MAX_QUEUE_SOURCES`] entries;
    /// `None`: senders not known or not kept).
    source_rounds: HashMap<SourceRoundKey, u64>,
    /// Whether `source_rounds` was pruned in this call (review r1 N3).
    source_rounds_pruned: bool,
    /// The highest round taken from the queue, per (class, tier).
    served_rounds: [[u64; 2]; 4],
    /// External audit L11: where the ML-DSA verifications of a call run in
    /// parallel (the caller waits for them: review r1 SF6); inline without
    /// one.
    verify_pool: Option<Arc<rayon::ThreadPool>>,
    /// Signatures already verified: (slot, FEC set index, root, digest of
    /// the signature's chunks). The second tree's copy of a signature
    /// (same digest) is not verified again; other bytes for the same root
    /// are.
    verified: HashSet<VerifiedKey>,
    verified_order: VecDeque<VerifiedKey>,
    relayed: HashSet<(Slot, u32, [u8; 32], u8)>,
    held: BTreeMap<(Slot, u32), HeldSet>,
    num_held: usize,
    /// Of `num_held`, the repaired shreds (SIGAUDIT GD6, artifact T6).
    num_held_repaired: usize,
    /// SIGAUDIT GD6 (artifact T4): parked signatures, see [`Parked`].
    parked: BTreeMap<ParkedEntry, Parked>,
    /// The entries of `parked` per (slot, FEC set index, root).
    parked_index: HashMap<ParkedId, ParkedRoot>,
    /// [`ParkedRoot::size_key`] of every root in `parked_index`.
    parked_sizes: BTreeSet<ParkedSize>,
    /// Of `parked`, those waiting for the leader's key.
    num_parked_keyless: usize,
    parked_seq: u64,
    /// When parked signatures last looked for their leader's key.
    last_key_check: Option<Instant>,
    /// Whether signatures are required (`require_mldsa_fec_signatures`,
    /// SIGAUDIT GD6), as of the last call.
    required: bool,
    slots: BTreeMap<Slot, SlotHold>,
    /// Slots whose held sets may have become decidable.
    dirty: BTreeSet<Slot>,
    signing_leaders: HashMap<Pubkey, Slot>,
    /// When each slot's first verified signature arrived (above the root).
    /// A slot's expected end is taken from these, for slots at or below it
    /// only (review 5 M2).
    anchors: BTreeMap<Slot, Instant>,
    /// The root and when this node first saw it (no earlier than the slot
    /// itself, so it only ever makes estimates later).
    root_anchor: Option<(Slot, Instant)>,
    /// The lead clock: a slot and when. Moved ahead by a root (plus its
    /// age) at or past the slot it projects for now (reviews 6 M1, 8 M1),
    /// so it does not fall behind wall time while the node replays behind
    /// the tip; moved back only by [`Self::track_lead_offset`], never below
    /// its floors (reviews 7 M2, 8 M2).
    lead_anchor: Option<(Slot, Instant)>,
    /// The newest root plus its age in slots, and when it was set: a floor
    /// for the lead clock (review 8 M2).
    root_time_anchor: Option<(Slot, Instant)>,
    /// The lowest and highest slots seen untracked (no room, or past the
    /// window), at or below the lead limit when seen (review 13 S1), which
    /// is the present only while the lead clock is at the tip. When the
    /// tracker has no room for a slot it has none for any slot above it, so
    /// with the clock at the tip every slot in this range was untracked at
    /// some moment its signature could have been arriving and skipped.
    /// Kept as a range, so unauthenticated packets create no per-slot
    /// state; cleared once the root reaches its top. A node near the tip
    /// has one only if its lead clock is more than about 960 slots ahead of
    /// the tip (after a halt) and someone sends it a shred for a slot above
    /// what it tracks: then a known signing leader that stops signing is not
    /// demoted there, and its held sets of slots in the range are dropped at
    /// their deadline (review 14 S1, liveness only).
    untracked_slots: Option<(Slot, Slot)>,
    /// How far the lead clock was ahead of recent signed slots (review 7 M2).
    lead_offsets: VecDeque<i128>,
    /// Reassemblies in arrival order, with their `seq` (stale entries are
    /// skipped).
    reassembly_order: VecDeque<(ReassemblyKey, u64)>,
    reassembly_seq: u64,
    slot_duration: Duration,
    pub stats: FecIngestStats,
}

impl Default for FecSignatureIngest {
    fn default() -> Self {
        Self {
            reassemblies: HashMap::new(),
            slot_reassemblies: BTreeMap::new(),
            pending: BTreeMap::new(),
            pending_per_set: HashMap::new(),
            pending_set_sizes: BTreeSet::new(),
            pending_seq: 0,
            source_rounds: HashMap::new(),
            served_rounds: [[0; 2]; 4],
            source_rounds_pruned: false,
            verify_pool: None,
            verified: HashSet::new(),
            verified_order: VecDeque::new(),
            relayed: HashSet::new(),
            held: BTreeMap::new(),
            num_held: 0,
            num_held_repaired: 0,
            parked: BTreeMap::new(),
            parked_index: HashMap::new(),
            parked_sizes: BTreeSet::new(),
            num_parked_keyless: 0,
            parked_seq: 0,
            last_key_check: None,
            required: false,
            slots: BTreeMap::new(),
            dirty: BTreeSet::new(),
            signing_leaders: HashMap::new(),
            anchors: BTreeMap::new(),
            root_anchor: None,
            lead_anchor: None,
            root_time_anchor: None,
            untracked_slots: None,
            lead_offsets: VecDeque::new(),
            reassembly_order: VecDeque::new(),
            reassembly_seq: 0,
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
    /// Every packet from one unknown sender (see [`Self::on_packets_from`]).
    pub fn on_packets(
        &mut self,
        packets: impl IntoIterator<Item = Bytes>,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<Bytes> {
        self.on_packets_from(
            packets.into_iter().map(|packet| (packet, None)),
            context,
            fec_roots,
            now,
        )
    }

    /// [`Self::on_packets`], each packet with its sender's address (section
    /// 3 items 3 and 18): within a priority class, signatures from staked
    /// nodes' addresses are verified first, and senders take turns (fair
    /// queueing), so a flood from unknown or unstaked senders cannot keep a
    /// staked leader's set unverified. Every cheap check (header, room,
    /// lead limit, relayed; then, after reassembly, decoding, the slot's
    /// leader and its key in the slot's committee) comes before the queue,
    /// and the header checks before any hashing.
    pub fn on_packets_from(
        &mut self,
        packets: impl IntoIterator<Item = (Bytes, Option<IpAddr>)>,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<Bytes> {
        self.slot_duration = context.slot_duration();
        self.required = fec_roots.is_required();
        self.source_rounds_pruned = false;
        // Review r2 N2: GD6 went off with the FEC gate still on: nothing
        // looks at parked signatures any more (and the key check would stay
        // overdue, waking the loop).
        if !self.required && !self.parked.is_empty() {
            self.clear_parked();
        }
        let lead_limit = self.lead_limit(now);
        let mut relay = Vec::new();
        // The committee per slot, looked up once per call.
        let mut committees: HashMap<Slot, Option<Arc<Committee>>> = HashMap::new();
        for (bytes, source) in packets {
            self.stats.num_packets += 1;
            // External audit L11: the cheap checks read the header only;
            // the chunk and hash-list hashes come after them.
            let Some((slot, fec_set_index, root, tree)) = shred_path::peek(&bytes) else {
                self.stats.num_bad_packets += 1;
                continue;
            };
            // Only the index of a FEC set a slot can have (review 4 S4).
            if !fec_set_index.is_multiple_of(SET)
                || fec_set_index as usize >= MAX_DATA_SHREDS_PER_SLOT
            {
                self.stats.num_bad_packets += 1;
                continue;
            }
            // Not for a slot this node no longer filters (released, or the
            // leader equivocated), nor for a gate that is off, nor for one
            // the tracker has no room for (review 11 nit: it would be
            // verified and then ignored). The skip is per packet: a
            // signature whose packets straddle the moment the slot gets room
            // is lost in that tree (a node that far behind; the other
            // tree's copy may still land).
            match fec_roots.signature_room(slot) {
                None => continue,
                Some(false) => {
                    self.stats.num_signature_packets_no_room += 1;
                    self.mark_untracked(slot, now);
                    continue;
                }
                Some(true) => {}
            }
            // Not for a slot far past the present (review 5 M2).
            if lead_limit.is_some_and(|limit| slot > limit) {
                self.stats.num_signatures_refused += 1;
                continue;
            }
            if self.relayed.contains(&(slot, fec_set_index, root, tree)) {
                continue;
            }
            let Some(packet) = shred_path::parse(&bytes) else {
                self.stats.num_bad_packets += 1;
                continue;
            };
            let key = (slot, fec_set_index, root, packet.digest, tree);
            let count = usize::from(packet.count);
            if !self.reassemblies.contains_key(&key) {
                self.start_reassembly(key, count);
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
            // External audit M7, R2-M5: bytes that do not decode into a
            // signature of this slot, set and root, or that name another
            // leader than the slot's, are dropped here: no ML-DSA verify, no
            // place in the queue, and no failure counted against the set.
            let signature = match decode_signature(&key, &packets) {
                Ok(signature) => signature,
                Err(AssembleError::Malformed) => {
                    self.count_invalid(InvalidReason::Malformed);
                    continue;
                }
                Err(AssembleError::Mismatch) => {
                    self.count_invalid(InvalidReason::Mismatch);
                    continue;
                }
            };
            let slot_leader = context.leader(slot);
            if slot_leader.is_some_and(|leader| leader != signature.leader) {
                self.count_invalid(InvalidReason::WrongLeader);
                continue;
            }
            let tier = u8::from(!source.is_some_and(|ip| context.source_staked(&ip)));
            let candidate = Candidate {
                key,
                packets,
                signature,
                source,
                tier,
            };
            let committee = committees
                .entry(slot)
                .or_insert_with(|| slot_leader.and_then(|_| context.committee(slot)))
                .clone();
            // SIGAUDIT GD6 (artifact T4, review r1 S3): no key to verify it
            // against yet: parked at once, so it takes no place in the queue
            // nor in the verification budget.
            if self.required
                && awaits_key(
                    slot_leader,
                    committee.as_deref(),
                    &candidate.signature.leader,
                )
            {
                self.park(candidate, true);
                continue;
            }
            // Section 3 items 3 and 18: a leader the slot's committee has
            // no key for, or a key of another level, cannot verify: dropped
            // before the queue (no verification budget, no failure counted).
            if let Some(reason) = committee
                .as_deref()
                .and_then(|committee| unverifiable(committee, &candidate.signature))
            {
                self.count_invalid(reason);
                continue;
            }
            if tier == 0 {
                self.stats.num_signatures_staked_source += 1;
            }
            self.queue_candidate(candidate);
        }
        if self.required {
            self.recheck_keyless(context, now);
        }
        relay.extend(self.verify_pending(context, fec_roots, now));
        if self.required {
            self.refill_from_parked();
        }
        relay
    }

    /// Counts a signature invalid for `reason` (section 3: the total and the
    /// reason's counter).
    fn count_invalid(&mut self, reason: InvalidReason) {
        let stats = &mut self.stats;
        stats.num_signatures_invalid += 1;
        *match reason {
            InvalidReason::Malformed => &mut stats.num_invalid_malformed,
            InvalidReason::Mismatch => &mut stats.num_invalid_mismatch,
            InvalidReason::WrongLeader => &mut stats.num_invalid_wrong_leader,
            InvalidReason::UnknownLeader => &mut stats.num_invalid_unknown_leader,
            InvalidReason::LevelMismatch => &mut stats.num_invalid_level_mismatch,
            InvalidReason::BadSignature => &mut stats.num_invalid_bad_signature,
        } += 1;
    }

    /// The round being served in `class` and `tier` (the highest taken
    /// from the queue there).
    fn served_round(&self, class: u8, tier: u8) -> u64 {
        self.served_rounds
            .get(usize::from(class))
            .and_then(|tiers| tiers.get(usize::from(tier)))
            .copied()
            .unwrap_or_default()
    }

    /// Section 3 items 3 and 18: the round of `source`'s next signature
    /// queued in `class` and `tier`: one past its last, and never below the
    /// round being served there (a sender that sent nothing for a while
    /// gets no backlog of turns, and a busy honest sender, such as a
    /// turbine parent relaying every set, loses no place for the
    /// signatures already verified), with the key it is kept under. Not
    /// kept here: [`Self::record_round`] keeps it once the signature is
    /// queued (review r1 S2: a refused signature costs its sender no
    /// round; one that is queued and later evicted still does, review r2
    /// N2). At most [`MAX_QUEUE_SOURCES`] entries are kept; past it,
    /// those behind their served round are forgotten (they would get the
    /// served round anyway; at most once per call, review r1 N3), and a
    /// newcomer shares the `None` sender's round.
    fn next_round(&mut self, source: Option<IpAddr>, class: u8, tier: u8) -> (SourceRoundKey, u64) {
        let served = self.served_round(class, tier);
        let mut key = (source, class, tier);
        if !self.source_rounds.contains_key(&key) && self.source_rounds.len() >= MAX_QUEUE_SOURCES {
            if !self.source_rounds_pruned {
                self.source_rounds_pruned = true;
                let served_rounds = self.served_rounds;
                self.source_rounds.retain(|(_, class, tier), round| {
                    let served = served_rounds
                        .get(usize::from(*class))
                        .and_then(|tiers| tiers.get(usize::from(*tier)))
                        .copied()
                        .unwrap_or_default();
                    *round >= served
                });
            }
            if self.source_rounds.len() >= MAX_QUEUE_SOURCES {
                key.0 = None;
            }
        }
        let round = self
            .source_rounds
            .get(&key)
            .map_or(served, |last| last.saturating_add(1).max(served));
        (key, round)
    }

    /// Keep `round` as the last of `key` (a signature was queued in it).
    fn record_round(&mut self, key: SourceRoundKey, round: u64) {
        let last = self.source_rounds.entry(key).or_insert(round);
        *last = (*last).max(round);
    }

    /// `entry` of `candidate` moved to `class`: rounds are counted per
    /// class (review r1 S1), so it takes its sender's next round in the new
    /// class (review r2 S1b: the served round if the sender has nothing
    /// queued there, and one sender's reclassed signatures keep taking
    /// turns with other senders').
    fn reclassed(&mut self, entry: PendingEntry, candidate: &Candidate, class: u8) -> PendingEntry {
        let (key, round) = self.next_round(candidate.source, class, entry.tier);
        self.record_round(key, round);
        PendingEntry {
            class,
            round,
            ..entry
        }
    }

    /// Starts reassembling `key`: at most [`MAX_REASSEMBLIES_PER_SET`] per FEC
    /// set and [`MAX_REASSEMBLIES_PER_SLOT`] per slot (the oldest evicted),
    /// and [`MAX_REASSEMBLIES`] in all: then the oldest in the whole table
    /// goes (review 7 M2: no clock decides, and a newcomer is never refused;
    /// an honest signature's packets arrive within milliseconds, so evicting
    /// it takes 8 new entries for its FEC set, 1,024 for its slot or 8,192
    /// in all, in that time).
    fn start_reassembly(&mut self, key: ReassemblyKey, count: usize) {
        let slot = key.0;
        if let Some(keys) = self.slot_reassemblies.get_mut(&slot) {
            let in_set = keys.iter().filter(|k| k.1 == key.1).count();
            let evict = if in_set >= MAX_REASSEMBLIES_PER_SET {
                keys.iter().position(|k| k.1 == key.1)
            } else if keys.len() >= MAX_REASSEMBLIES_PER_SLOT {
                Some(0)
            } else {
                None
            };
            if let Some(oldest) = evict.and_then(|position| keys.remove(position)) {
                self.reassemblies.remove(&oldest);
            }
        }
        while self.reassemblies.len() >= MAX_REASSEMBLIES {
            let Some((oldest, seq)) = self.reassembly_order.pop_front() else {
                break;
            };
            // Entries of reassemblies that ended or were evicted are stale.
            if self
                .reassemblies
                .get(&oldest)
                .is_some_and(|reassembly| reassembly.seq == seq)
            {
                self.end_reassembly(&oldest);
            }
        }
        let seq = self.reassembly_seq;
        self.reassembly_seq = self.reassembly_seq.wrapping_add(1);
        self.reassembly_order.push_back((key, seq));
        if self.reassembly_order.len() > 4 * MAX_REASSEMBLIES {
            let reassemblies = &self.reassemblies;
            self.reassembly_order.retain(|(key, seq)| {
                reassemblies
                    .get(key)
                    .is_some_and(|reassembly| reassembly.seq == *seq)
            });
        }
        self.slot_reassemblies
            .entry(slot)
            .or_default()
            .push_back(key);
        self.reassemblies.insert(
            key,
            Reassembly {
                count,
                packets: vec![None; count],
                seq,
            },
        );
    }

    fn end_reassembly(&mut self, key: &ReassemblyKey) -> Option<Reassembly> {
        if let Some(keys) = self.slot_reassemblies.get_mut(&key.0) {
            if let Some(position) = keys.iter().position(|k| k == key) {
                keys.remove(position);
            }
            if keys.is_empty() {
                self.slot_reassemblies.remove(&key.0);
            }
        }
        self.reassemblies.remove(key)
    }

    /// The slot the lead clock projects for `now`: its root plus the slots
    /// elapsed since at the nominal duration (the fastest slots go, so never
    /// behind the tip for a node that was once near it). None before the
    /// first root.
    fn present_slot(&self, now: Instant) -> Option<Slot> {
        Some(project_slot(self.lead_anchor?, now, self.slot_duration))
    }

    /// Review 7 M2: the lead clock only moves ahead by itself (skipped
    /// windows and standstills are slower than nominal). Each slot's first
    /// verified signature records how far the clock is ahead of that slot;
    /// once [`LEAD_OFFSET_MIN_SAMPLES`] of the last [`LEAD_OFFSET_SAMPLES`]
    /// are in and their median is over [`LEAD_OFFSET_SLACK`], the clock goes
    /// back by the median, never below the projections of the newest root,
    /// of the root plus its age, and of the highest signed slot (review 8
    /// M2: a signature first seen late measures its lateness, and cannot
    /// lower these). The median: a leader signing ahead cannot hold the
    /// clock ahead without signing most slots; nothing here moves it ahead;
    /// a node cut off sees no signatures and keeps the wall-time clock
    /// (review 6 M1).
    fn track_lead_offset(&mut self, slot: Slot, now: Instant) {
        let Some(present) = self.present_slot(now) else {
            return;
        };
        let offset = i128::from(present) - i128::from(slot);
        self.lead_offsets.push_back(offset);
        while self.lead_offsets.len() > LEAD_OFFSET_SAMPLES {
            self.lead_offsets.pop_front();
        }
        if self.lead_offsets.len() < LEAD_OFFSET_MIN_SAMPLES {
            return;
        }
        let mut sorted: Vec<i128> = self.lead_offsets.iter().copied().collect();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        if median <= LEAD_OFFSET_SLACK {
            return;
        }
        let back = Slot::try_from(median).unwrap_or(Slot::MAX);
        // Floors (review 8 M2): the newest root's projection, the root-time
        // clock's, and that of the highest slot with a verified signature.
        // A signature first seen late (a replay, or a backlog after a stall)
        // measures its lateness, not the clock's lead; one for a slot at or
        // below the highest signed slot cannot lower these. One first seen
        // late for a higher slot (the slots a node missed in a cut) does
        // lower the last floor, and then only the root-time floor holds the
        // clock at the tip, which needs a local clock less than 64 slots'
        // time slow (review 9 S1). One signed anchor kept across roots and
        // replaced only by a higher projection (tried) would not have this
        // gap, but after slower-than-nominal slots it follows the oldest
        // signature and keeps the clock ahead for good, undoing review 7 M2;
        // the highest projection over `anchors` (pruned at every root) stops
        // helping once the root passes the last slot signed before a cut.
        // The node cannot tell a cut from slow slots.
        let floor = [
            self.root_anchor,
            self.root_time_anchor,
            self.anchors.last_key_value().map(|(slot, at)| (*slot, *at)),
        ]
        .into_iter()
        .flatten()
        .map(|anchor| project_slot(anchor, now, self.slot_duration))
        .max()
        .unwrap_or_default();
        let target = present.saturating_sub(back).max(floor);
        if target < present {
            self.lead_anchor = Some((target, now));
            self.lead_offsets.clear();
        }
    }

    /// The highest slot a signature may be for now: [`MAX_SIGNATURE_LEAD`]
    /// past the lead clock. None before the first root.
    fn lead_limit(&self, now: Instant) -> Option<Slot> {
        Some(self.present_slot(now)?.saturating_add(MAX_SIGNATURE_LEAD))
    }

    /// The queue class of a signature for `root` of FEC set `fec_set_index`
    /// of `slot`, from this node's current state (external audit M7: taken
    /// again when it leaves the queue). 0: a set with held shreds of that
    /// root, or the next set of a signed slot; 1: any other set; past
    /// [`MAX_INVALID_PER_SET`] failures for that root, verified last (review
    /// 5 M1): 2 with held shreds, 3 without (review 6 S1). Failures count
    /// only those of senders of the signature's `tier` (section 3 review r2
    /// M1b: an unstaked sender's junk cannot demote a staked node's
    /// signature).
    fn priority(&self, slot: Slot, fec_set_index: u32, root: &[u8; 32], tier: u8) -> u8 {
        let state = self.slots.get(&slot);
        let root_hash = Hash::new_from_array(*root);
        let held_root = self
            .held
            .get(&(slot, fec_set_index))
            .is_some_and(|held| held.roots.contains(&root_hash));
        let next_expected = state
            .and_then(|state| state.highest_signed)
            .map_or(0, |highest| highest.saturating_add(SET));
        let invalid = state
            .and_then(|state| {
                state
                    .invalid
                    .get(&(fec_set_index, tier, Some(*root)))
                    .or_else(|| {
                        // Review r1 SF1: a root not counted on its own takes
                        // the shared count, unless its shreds are held.
                        (!held_root)
                            .then(|| state.invalid.get(&(fec_set_index, tier, None)))
                            .flatten()
                    })
            })
            .copied()
            .unwrap_or_default();
        if invalid >= MAX_INVALID_PER_SET {
            if held_root { 2 } else { 3 }
        } else {
            u8::from(!(held_root || fec_set_index == next_expected))
        }
    }

    fn insert_pending(&mut self, entry: PendingEntry, candidate: Candidate) {
        let set = (candidate.key.0, candidate.key.1);
        let entries = self.pending_per_set.entry(set).or_default();
        let before = entries.len();
        entries.insert(entry);
        let after = entries.len();
        self.pending_set_sizes.remove(&(before, set));
        self.pending_set_sizes.insert((after, set));
        self.pending.insert(entry, candidate);
    }

    fn remove_pending(&mut self, entry: &PendingEntry) -> Option<Candidate> {
        let candidate = self.pending.remove(entry)?;
        let set = (candidate.key.0, candidate.key.1);
        if let Some(entries) = self.pending_per_set.get_mut(&set) {
            let before = entries.len();
            entries.remove(entry);
            let after = entries.len();
            self.pending_set_sizes.remove(&(before, set));
            if after == 0 {
                self.pending_per_set.remove(&set);
            } else {
                self.pending_set_sizes.insert((after, set));
            }
        }
        Some(candidate)
    }

    /// What a full queue gives up for a newcomer `entry` of FEC set `set`
    /// (external audit M7, R2-M5; review r1 MF1, review r2 SF1), if
    /// anything. First the queue's worst, if it ranks below the newcomer
    /// ([`PendingEntry::rank`]): a root past its failure cap (review 6 S1),
    /// an unstaked sender's entry for a staked sender's newcomer, a worse
    /// class of the newcomer's tier, or a later round of a sender with more
    /// queued (section 3 items 3 and 18). Otherwise, within the newcomer's
    /// band (failure cap, tier, class): a newcomer of a set with
    /// [`MAX_PENDING_PER_SET`] or more queued is refused; else the set with
    /// the most queued, past [`MAX_PENDING_PER_SET`], gives up its worst if
    /// that is not of a better band (one set's junk cannot keep other sets'
    /// signatures out). Else the newcomer is refused.
    fn eviction_victim(&self, set: (Slot, u32), entry: PendingEntry) -> Option<PendingEntry> {
        // The newcomer's sequence number is the newest, so an entry ranks
        // below it only if of a worse band or a later round.
        if let Some(worst) = self
            .pending
            .last_key_value()
            .map(|(last, _)| *last)
            .filter(|last| *last > entry)
        {
            return Some(worst);
        }
        // Nothing queued ranks below the newcomer now (review r2 follow-up
        // N2): a set at the bound does not grow.
        if self
            .pending_per_set
            .get(&set)
            .is_some_and(|entries| entries.len() >= MAX_PENDING_PER_SET)
        {
            return None;
        }
        self.pending_set_sizes
            .last()
            .filter(|(size, _)| *size > MAX_PENDING_PER_SET)
            .and_then(|(_, crowded)| self.pending_per_set.get(crowded))
            .and_then(|entries| entries.last().copied())
            .filter(|worst| worst.band() >= entry.band())
    }

    fn queue_candidate(&mut self, candidate: Candidate) {
        let (slot, fec_set_index, root, _, _) = candidate.key;
        // A set past its failure cap is verified last, not refused for its
        // failures (review 5 M1): the verification budget and the queue
        // bound the work. Nothing is refused while the queue has room
        // (review r1 MF1); a full queue gives up its lowest class, those of
        // sets without held shreds first (review 6 S1), or within the
        // newcomer's class a crowded set's worst (review r2 SF1), or refuses
        // the newcomer.
        let class = self.priority(slot, fec_set_index, &root, candidate.tier);
        let (round_key, round) = self.next_round(candidate.source, class, candidate.tier);
        let entry = PendingEntry {
            class,
            tier: candidate.tier,
            round,
            seq: self.pending_seq,
        };
        self.pending_seq = self.pending_seq.wrapping_add(1);
        if self.pending.len() >= MAX_PENDING_VERIFICATIONS {
            let Some(victim) = self.eviction_victim((slot, fec_set_index), entry) else {
                self.stats.num_signatures_refused += 1;
                // SIGAUDIT GD6 (artifact T4): kept aside, not lost.
                if self.required {
                    self.park(candidate, false);
                }
                return;
            };
            let victim = self.remove_pending(&victim);
            self.stats.num_signatures_refused += 1;
            if self.required
                && let Some(victim) = victim
            {
                self.park(victim, false);
            }
        }
        self.record_round(round_key, round);
        self.insert_pending(entry, candidate);
    }

    /// Drops every parked signature (the gate, or GD6, went off).
    fn clear_parked(&mut self) {
        self.parked.clear();
        self.parked_index.clear();
        self.parked_sizes.clear();
        self.num_parked_keyless = 0;
    }

    /// Whether shreds of `root` of FEC set `fec_set_index` of `slot` are
    /// held.
    fn held_root(&self, slot: Slot, fec_set_index: u32, root: &[u8; 32]) -> bool {
        self.held
            .get(&(slot, fec_set_index))
            .is_some_and(|held| held.roots.contains(&Hash::new_from_array(*root)))
    }

    /// SIGAUDIT GD6 (artifact T4): put `candidate` aside (see [`Parked`]).
    /// Per root at most [`MAX_PARKED_PER_ROOT`], or
    /// [`MAX_PARKED_PER_HELD_ROOT`] for a root whose shreds are or were held
    /// (sticky, review r2 S1); over it the newcomer replaces a random entry
    /// of the root with probability cap / arrivals (reservoir sampling), so
    /// junk sent first or after cannot keep the leader's out (review r1 S1).
    /// In all at most [`MAX_PARKED`]: over it the root never held with the
    /// most entries (ties: the oldest) gives up its oldest; if every root
    /// was held, so does the largest of them for a newcomer whose root was
    /// held too, and any other newcomer is refused.
    fn park(&mut self, candidate: Candidate, keyless: bool) {
        use rand::Rng;
        let (slot, fec_set_index, root, ..) = candidate.key;
        let id = (slot, fec_set_index, root);
        // Sticky (review r2 S1): held now, or while it had entries.
        let protected = self.held_root(slot, fec_set_index, &root)
            || self
                .parked_index
                .get(&id)
                .is_some_and(|parked| parked.was_held);
        let cap = if protected {
            MAX_PARKED_PER_HELD_ROOT
        } else {
            MAX_PARKED_PER_ROOT
        };
        let (len, arrivals) = self
            .parked_index
            .get(&id)
            .map_or((0, 0), |parked| (parked.entries.len(), parked.arrivals));
        let arrivals = arrivals.saturating_add(1);
        if len >= cap {
            let mut rng = rand::rng();
            self.stats.num_parked_dropped += 1;
            if rng.random_range(0..arrivals) >= cap as u64 {
                if let Some(parked) = self.parked_index.get_mut(&id) {
                    parked.arrivals = arrivals;
                }
                return;
            }
            let victim = self.parked_index[&id].entries[rng.random_range(0..len)];
            self.unpark(&victim);
        } else if self.parked.len() >= MAX_PARKED {
            // The last in `parked_sizes`: a root never held if there is one
            // (a root held now has `was_held`: `on_root_held`), else, for a
            // newcomer whose root was held too, the largest held one.
            let victim_root = self
                .parked_sizes
                .last()
                .filter(|(never_held, ..)| *never_held || protected)
                .map(|(.., id)| *id);
            self.stats.num_parked_dropped += 1;
            let Some(victim) = victim_root.and_then(|victim_root| {
                self.parked_index
                    .get(&victim_root)?
                    .entries
                    .iter()
                    .min_by_key(|entry| entry.1)
                    .copied()
            }) else {
                return;
            };
            self.unpark(&victim);
        }
        if keyless {
            self.stats.num_signatures_parked_keyless += 1;
        } else {
            self.stats.num_signatures_parked_refused += 1;
        }
        let entry = (protected, self.parked_seq);
        self.parked_seq = self.parked_seq.wrapping_add(1);
        self.insert_parked(entry, Parked { candidate, keyless }, protected);
        if let Some(parked) = self.parked_index.get_mut(&id) {
            parked.arrivals = parked.arrivals.max(arrivals);
        }
        self.stats.max_parked = self.stats.max_parked.max(self.parked.len());
    }

    /// Adds `parked` at `entry`; `was_held`: shreds of its root are, or
    /// were, held (sticky, review r2 S1).
    fn insert_parked(&mut self, entry: ParkedEntry, parked: Parked, was_held: bool) {
        let (slot, fec_set_index, root, ..) = parked.candidate.key;
        let id = (slot, fec_set_index, root);
        let parked_root = self.parked_index.entry(id).or_default();
        if let Some(key) = parked_root.size_key(id) {
            self.parked_sizes.remove(&key);
        }
        parked_root.was_held |= was_held;
        parked_root.entries.push(entry);
        if let Some(key) = parked_root.size_key(id) {
            self.parked_sizes.insert(key);
        }
        if parked.keyless {
            self.num_parked_keyless += 1;
        }
        self.parked.insert(entry, parked);
    }

    fn unpark(&mut self, entry: &ParkedEntry) -> Option<Parked> {
        let parked = self.parked.remove(entry)?;
        let (slot, fec_set_index, root, ..) = parked.candidate.key;
        let id = (slot, fec_set_index, root);
        if let Some(parked_root) = self.parked_index.get_mut(&id) {
            if let Some(key) = parked_root.size_key(id) {
                self.parked_sizes.remove(&key);
            }
            parked_root.entries.retain(|other| other != entry);
            match parked_root.size_key(id) {
                Some(key) => {
                    self.parked_sizes.insert(key);
                }
                None => {
                    self.parked_index.remove(&id);
                }
            }
        }
        if parked.keyless {
            self.num_parked_keyless = self.num_parked_keyless.saturating_sub(1);
        }
        Some(parked)
    }

    /// SIGAUDIT GD6 (artifact T4, review T7): shreds of a new `root` of FEC
    /// set `fec_set_index` of `slot` are held. Its queued signatures move up
    /// to the class they have now (a root that took the set's shared
    /// failure count before its shreds came was queued last; section 3
    /// review r1 M1: with or without GD6); its parked ones (GD6 only) are
    /// queued again if a full queue had refused them, and kept ahead of
    /// eviction if they wait for the leader's key.
    fn on_root_held(&mut self, slot: Slot, fec_set_index: u32, root: [u8; 32]) {
        let queued: Vec<PendingEntry> = self
            .pending_per_set
            .get(&(slot, fec_set_index))
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| {
                        self.pending
                            .get(entry)
                            .is_some_and(|candidate| candidate.key.2 == root)
                    })
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        for entry in queued {
            let priority = self.priority(slot, fec_set_index, &root, entry.tier);
            if priority < entry.class
                && let Some(candidate) = self.remove_pending(&entry)
            {
                let entry = self.reclassed(entry, &candidate, priority);
                self.insert_pending(entry, candidate);
                self.stats.num_signatures_promoted += 1;
            }
        }
        let id = (slot, fec_set_index, root);
        let (parked, arrivals) = self
            .parked_index
            .get(&id)
            .map(|parked| (parked.entries.clone(), parked.arrivals))
            .unwrap_or_default();
        for entry in parked {
            let Some(parked) = self.unpark(&entry) else {
                continue;
            };
            if parked.keyless {
                self.insert_parked((true, entry.1), parked, true);
            } else {
                self.stats.num_signatures_promoted += 1;
                self.queue_candidate(parked.candidate);
            }
        }
        if let Some(parked) = self.parked_index.get_mut(&id) {
            parked.arrivals = parked.arrivals.max(arrivals);
        }
    }

    /// SIGAUDIT GD6 (artifact T4): every [`KEY_RECHECK_INTERVAL`], the
    /// parked signatures of slots whose leader now has a key here (a
    /// committee rebuilt after its binding arrived, the leader schedule or
    /// the committee of a new epoch known) are queued again.
    fn recheck_keyless(&mut self, context: &impl FecIngestContext, now: Instant) {
        if self.num_parked_keyless == 0
            || self
                .last_key_check
                .is_some_and(|last| now.saturating_duration_since(last) < KEY_RECHECK_INTERVAL)
        {
            return;
        }
        self.last_key_check = Some(now);
        let slots: BTreeSet<Slot> = self
            .parked
            .values()
            .filter(|parked| parked.keyless)
            .map(|parked| parked.candidate.key.0)
            .collect();
        // Ready: the slot's leader and committee are known, and the leader
        // has a key or is not anchored (its signatures then fail, as junk).
        let keyed: HashSet<Slot> = slots
            .into_iter()
            .filter(|slot| {
                context.leader(*slot).is_some_and(|leader| {
                    let committee = context.committee(*slot);
                    !awaits_key(Some(leader), committee.as_deref(), &leader)
                })
            })
            .collect();
        if keyed.is_empty() {
            return;
        }
        let entries: Vec<ParkedEntry> = self
            .parked
            .iter()
            .filter(|(_, parked)| parked.keyless && keyed.contains(&parked.candidate.key.0))
            .map(|(entry, _)| *entry)
            .collect();
        for entry in entries {
            if let Some(parked) = self.unpark(&entry) {
                self.stats.num_signatures_promoted += 1;
                self.queue_candidate(parked.candidate);
            }
        }
    }

    /// SIGAUDIT GD6 (artifact T4): signatures a full queue refused go back
    /// to it while it is at most half full, those of roots with held
    /// shreds first, then the newest.
    fn refill_from_parked(&mut self) {
        let room = (MAX_PENDING_VERIFICATIONS / 2).saturating_sub(self.pending.len());
        if room == 0 || self.parked.len() == self.num_parked_keyless {
            return;
        }
        let entries: Vec<ParkedEntry> = self
            .parked
            .iter()
            .rev()
            .filter(|(_, parked)| !parked.keyless)
            .take(room)
            .map(|(entry, _)| *entry)
            .collect();
        for entry in entries {
            if let Some(parked) = self.unpark(&entry) {
                self.stats.num_signatures_promoted += 1;
                self.queue_candidate(parked.candidate);
            }
        }
    }

    /// Takes the next candidate to verify: the first in the queue once its
    /// class, taken again now (external audit M7, R2-M5: failures since it
    /// was queued move it down), is no lower than when it was queued.
    fn next_pending(&mut self) -> Option<Candidate> {
        loop {
            let entry = *self.pending.first_key_value()?.0;
            let candidate = self.remove_pending(&entry)?;
            let (slot, fec_set_index, root, ..) = candidate.key;
            let priority = self.priority(slot, fec_set_index, &root, entry.tier);
            if priority <= entry.class {
                if let Some(served) = self
                    .served_rounds
                    .get_mut(usize::from(entry.class))
                    .and_then(|tiers| tiers.get_mut(usize::from(entry.tier)))
                {
                    *served = (*served).max(entry.round);
                }
                return Some(candidate);
            }
            // Classes only go up (at most three times per candidate).
            let entry = self.reclassed(entry, &candidate, priority);
            self.insert_pending(entry, candidate);
        }
    }

    fn verify_pending(
        &mut self,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<Bytes> {
        let mut relay = Vec::new();
        let mut verifications = 0;
        while verifications < MAX_VERIFICATIONS_PER_CALL {
            // A batch of distinct signatures to verify; copies of one
            // already verified are relayed at once, copies of one in the
            // batch wait for its result.
            let mut batch: Vec<(Candidate, Arc<Committee>)> = Vec::new();
            let mut batch_ids = HashSet::new();
            let mut deferred = Vec::new();
            // S7: deferred copies count toward the bound too: otherwise a
            // queue full of copies of one junk signature was popped and
            // re-queued whole for every verification of it.
            while verifications
                .saturating_add(batch.len())
                .saturating_add(deferred.len())
                < MAX_VERIFICATIONS_PER_CALL
            {
                let Some(candidate) = self.next_pending() else {
                    break;
                };
                let (slot, fec_set_index, root, digest, tree) = candidate.key;
                match fec_roots.signature_room(slot) {
                    None => continue,
                    Some(false) => {
                        self.stats.num_signature_packets_no_room += candidate.packets.len();
                        self.mark_untracked(slot, now);
                        continue;
                    }
                    Some(true) => {}
                }
                if self.relayed.contains(&(slot, fec_set_index, root, tree)) {
                    continue;
                }
                let id = (slot, fec_set_index, root, digest);
                // A failure is not remembered: whether bytes verify depends
                // on the committee this node has, which changes.
                if self.verified.contains(&id) {
                    self.relay(candidate, &mut relay);
                    continue;
                }
                // The leader may have become known since it was queued.
                let leader = context.leader(slot);
                if leader.is_some_and(|leader| leader != candidate.signature.leader) {
                    self.count_invalid(InvalidReason::WrongLeader);
                    continue;
                }
                let committee = leader.and_then(|_| context.committee(slot));
                // SIGAUDIT GD6 (review r1 S3): one without a key (it was
                // queued before the key went, or by a full-queue refill) is
                // parked, and does not count toward the budget.
                if self.required
                    && awaits_key(leader, committee.as_deref(), &candidate.signature.leader)
                {
                    self.park(candidate, true);
                    continue;
                }
                // Section 3 items 3 and 18: nothing to verify against (the
                // node is behind: no committee or leader for the slot; not
                // the signature's fault, not counted), or no key or another
                // level for the leader: decided here, outside the
                // verification budget.
                let Some(committee) = committee else {
                    self.stats.num_signatures_refused += 1;
                    continue;
                };
                if let Some(reason) = unverifiable(&committee, &candidate.signature) {
                    self.count_invalid(reason);
                    continue;
                }
                if batch_ids.insert(id) {
                    batch.push((candidate, committee));
                } else {
                    deferred.push(candidate);
                }
            }
            if batch.is_empty() {
                break;
            }
            verifications = verifications.saturating_add(batch.len());
            let genesis_hash = context.genesis_hash();
            // Every candidate here has a committee with a key of its level
            // for its leader (the rest were decided above): each runs one
            // ML-DSA verification.
            let verify = |(candidate, committee): &(Candidate, Arc<Committee>)| {
                candidate.signature.verify(&genesis_hash, committee)
            };
            // External audit L11: in parallel on the pool when one is set
            // (this thread waits for the batch).
            let results: Vec<Result<(), FecSignatureError>> = match &self.verify_pool {
                Some(pool) if batch.len() > 1 => {
                    use rayon::prelude::*;
                    pool.install(|| batch.par_iter().map(verify).collect())
                }
                _ => batch.iter().map(verify).collect(),
            };
            for ((candidate, _), result) in batch.into_iter().zip(results) {
                let (slot, fec_set_index, root, ..) = candidate.key;
                match result {
                    // Not reached (checked before the batch); counted, not
                    // against the set.
                    Err(FecSignatureError::UnknownLeader(_)) => {
                        self.count_invalid(InvalidReason::UnknownLeader)
                    }
                    Err(FecSignatureError::LevelMismatch(_)) => {
                        self.count_invalid(InvalidReason::LevelMismatch)
                    }
                    Err(FecSignatureError::Malformed(_)) => {
                        self.count_invalid(InvalidReason::Malformed)
                    }
                    // The ML-DSA verification ran and failed: the only
                    // failure counted against the set (external audit M7,
                    // R2-M5).
                    Err(FecSignatureError::InvalidSignature(_)) => {
                        self.count_invalid(InvalidReason::BadSignature);
                        let held_root = self
                            .held
                            .get(&(slot, fec_set_index))
                            .is_some_and(|held| held.roots.contains(&Hash::new_from_array(root)));
                        let invalid = &mut self.slots.entry(slot).or_default().invalid;
                        // Review r1 SF1: a set's roots are counted on their
                        // own up to a bound (held roots always), the rest
                        // together, so fresh roots cannot grow the map.
                        // Section 3 review r2 M1b: per sender tier.
                        let tier = candidate.tier;
                        let counted_alone = held_root
                            || invalid.contains_key(&(fec_set_index, tier, Some(root)))
                            || invalid
                                .range(
                                    (fec_set_index, tier, Some([0; 32]))
                                        ..=(fec_set_index, tier, Some([u8::MAX; 32])),
                                )
                                .count()
                                < MAX_INVALID_ROOTS_PER_SET;
                        let key = (fec_set_index, tier, counted_alone.then_some(root));
                        *invalid.entry(key).or_default() += 1;
                    }
                    Ok(()) => match self.on_verified(&candidate, fec_roots, now) {
                        Outcome::Relay => self.relay(candidate, &mut relay),
                        Outcome::Ignored => {}
                    },
                }
            }
            // Copies of a batch member: relayed now if it verified, queued
            // again otherwise (verified on their own later).
            for candidate in deferred {
                let (slot, fec_set_index, root, digest, tree) = candidate.key;
                if self.relayed.contains(&(slot, fec_set_index, root, tree)) {
                    continue;
                }
                if self.verified.contains(&(slot, fec_set_index, root, digest)) {
                    self.relay(candidate, &mut relay);
                } else {
                    // At the front of its sender's turns (it was taken
                    // from the queue once).
                    let class = self.priority(slot, fec_set_index, &root, candidate.tier);
                    let entry = PendingEntry {
                        class,
                        tier: candidate.tier,
                        round: self.served_round(class, candidate.tier),
                        seq: self.pending_seq,
                    };
                    self.pending_seq = self.pending_seq.wrapping_add(1);
                    self.insert_pending(entry, candidate);
                }
            }
        }
        relay
    }

    fn relay(&mut self, candidate: Candidate, relay: &mut Vec<Bytes>) {
        let (slot, fec_set_index, root, _, tree) = candidate.key;
        self.relayed.insert((slot, fec_set_index, root, tree));
        self.stats.num_relayed_packets += candidate.packets.len();
        relay.extend(candidate.packets);
    }

    /// Records a verified signature's root.
    fn on_verified(
        &mut self,
        candidate: &Candidate,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Outcome {
        let (slot, fec_set_index, root, digest, _) = candidate.key;
        let leader = candidate.signature.leader;
        self.stats.num_signatures_verified += 1;
        let recorded = fec_roots.record_verified(slot, fec_set_index, Hash::new_from_array(root));
        if recorded == Recorded::Ignored {
            // External audit I8: not remembered, so a later copy is verified
            // and recorded again instead of being relayed unrecorded.
            return Outcome::Ignored;
        }
        remember(
            &mut self.verified,
            &mut self.verified_order,
            (slot, fec_set_index, root, digest),
        );
        let state = self.slots.entry(slot).or_default();
        let first_of_slot = state.first_signed_at.is_none();
        state.first_signed_at.get_or_insert(now);
        state
            .invalid
            .retain(|(index, ..), _| *index != fec_set_index);
        state.highest_signed = Some(
            state
                .highest_signed
                .map_or(fec_set_index, |highest| highest.max(fec_set_index)),
        );
        self.anchors.entry(slot).or_insert(now);
        if first_of_slot {
            self.track_lead_offset(slot, now);
        }
        let last = self.signing_leaders.entry(leader).or_default();
        *last = (*last).max(slot);
        self.dirty.insert(slot);
        Outcome::Relay
    }

    /// External audit L11: the pool the ML-DSA verifications run on.
    pub fn set_verify_pool(&mut self, pool: Arc<rayon::ThreadPool>) {
        self.verify_pool = Some(pool);
    }

    /// The expected end of each of `slots` (ascending). A slot with a
    /// verified signature ends a slot duration after its first one; any
    /// other slot is projected, at the nominal slot duration, from each
    /// signed slot **below** it and from the root clock, and the latest
    /// projection is taken (review 5 M2). A signature for a later slot says
    /// nothing about earlier ones, and one that arrives early (a leader
    /// signing ahead) only gives an earlier projection, which loses to the
    /// honest ones. None if nothing anchors it.
    fn expected_ends(
        &self,
        slots: impl IntoIterator<Item = Slot>,
    ) -> HashMap<Slot, Option<Instant>> {
        let duration = self.slot_duration;
        let project = |(from, at): (Slot, Instant), slot: Slot| -> Option<Instant> {
            let slots = u32::try_from(slot.saturating_sub(from).saturating_add(1)).ok()?;
            at.checked_add(duration.checked_mul(slots)?)
        };
        let mut anchors = self
            .anchors
            .iter()
            .map(|(slot, at)| (*slot, *at))
            .peekable();
        let mut best = self.root_anchor;
        let mut ends = HashMap::new();
        for slot in slots {
            while let Some(&(anchor, at)) = anchors.peek() {
                if anchor >= slot {
                    break;
                }
                anchors.next();
                best = match best {
                    Some(current)
                        if project(current, anchor).is_none_or(|end| end > at + duration) =>
                    {
                        Some(current)
                    }
                    _ => Some((anchor, at)),
                };
            }
            let end = match self.anchors.get(&slot) {
                Some(at) => at.checked_add(duration),
                None => best.and_then(|best| project(best, slot)),
            };
            ends.insert(slot, end);
        }
        ends
    }

    /// Whether a slot after `slot` has a verified signature: the cluster is
    /// past `slot`.
    fn later_signed(&self, slot: Slot) -> bool {
        self.anchors
            .range(slot.saturating_add(1)..)
            .next()
            .is_some()
    }

    /// Whether the leader has provably reached FEC set `fec_set_index` of
    /// `slot`: at most one set past its highest verified signature there.
    fn reached(&self, slot: Slot, fec_set_index: u32) -> bool {
        self.slots
            .get(&slot)
            .and_then(|state| state.highest_signed)
            .is_some_and(|highest| fec_set_index <= highest.saturating_add(SET))
    }

    fn deadline(
        &self,
        (slot, fec_set_index): (Slot, u32),
        held: &HeldSet,
        ends: &HashMap<Slot, Option<Instant>>,
    ) -> Instant {
        let start = match ends.get(&slot).copied().flatten() {
            Some(end) => end.max(held.first_arrival),
            None => held.first_arrival,
        };
        // SIGAUDIT GD6 (artifact T5): a leader that must sign (cached for
        // every slot held as such) gets longer from a lagging signer, since
        // its sets are dropped, not released, at the deadline.
        let required = self.required
            && self
                .slots
                .get(&slot)
                .is_some_and(|state| state.required == Some(true));
        let wait = if self.reached(slot, fec_set_index) {
            if required {
                REQUIRED_HOLD_TIMEOUT
            } else {
                HOLD_TIMEOUT
            }
        } else if self.anchors.contains_key(&slot) || self.later_signed(slot) {
            UNREACHED_TIMEOUT
        } else {
            STALE_TIMEOUT
        };
        start + wait
    }

    fn held_ends(&self) -> HashMap<Slot, Option<Instant>> {
        let mut slots: Vec<Slot> = self.held.keys().map(|(slot, _)| *slot).collect();
        slots.dedup();
        self.expected_ends(slots)
    }

    /// Whether `slot` is past the lead limit or past what is tracked ahead of
    /// the root, and its leader signs (the leader looked up without caching
    /// it in `slots`: the shred filter accepts 30,000 slots ahead). The
    /// tracked range (`untracked`: past `MlDsaFecRoots`' window, or no room
    /// in it, review 10 M1) does not depend on the lead clock, so a clock
    /// put far ahead of the tip (a chain clock behind wall time, a fast local
    /// clock) never lets a forged set for an untracked slot through (review
    /// 9 M1) while the root is fresh. A node about 1,024 slots or more
    /// behind drops these shreds and repairs them; once the root has not
    /// moved for [`FRESH_ROOT_SLOTS`] nominal slots (no finalization: every
    /// node is behind, and repair could not recover them) untracked slots
    /// are not dropped (review 10 M2).
    fn signing_leader_far_ahead(
        &self,
        slot: Slot,
        untracked: bool,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> bool {
        fec_roots.is_active()
            && (self.lead_limit(now).is_some_and(|limit| slot > limit)
                || (untracked && self.root_fresh(now)))
            && (context
                .leader(slot)
                .and_then(|leader| self.signing_leaders.get(&leader))
                .is_some_and(|signed| slot <= signed.saturating_add(SIGNING_LEADER_MEMORY_SLOTS))
                || context.leader_required(slot))
    }

    /// SIGAUDIT GD6: [`FecIngestContext::leader_required`]. Review 16 nits
    /// 8 and 9: nothing is looked up or created while signatures are not
    /// required. The answer is cached for the slot only once the slot's
    /// committee (Review 17 nit 2) and leader (Review 18 nit 2) are known;
    /// one given before that is asked again. PR4 e2e S8: that includes
    /// `true` for a known leader without a published committee (held fail
    /// closed until the committee is published, doc 06 §8), which must not
    /// stick to a leader the committee then does not anchor.
    fn leader_required(
        &mut self,
        slot: Slot,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
    ) -> bool {
        if !fec_roots.is_required() {
            return false;
        }
        if let Some(required) = self.slots.get(&slot).and_then(|state| state.required) {
            return required;
        }
        let required = context.leader_required(slot);
        if context.committee(slot).is_some() && context.leader(slot).is_some() {
            self.slots.entry(slot).or_default().required = Some(required);
        }
        required
    }

    /// Review 12 S1: `slot` is untracked; remember it if this node has state
    /// for the slot (no state is created: packets are unauthenticated), and
    /// (review 13 S1) widen the range of untracked slots with it if it is at
    /// or below the lead limit, so a forger cannot push the range past the
    /// lead limit (the present only while the lead clock is at the tip;
    /// review 14 S1).
    fn mark_untracked(&mut self, slot: Slot, now: Instant) {
        if let Some(state) = self.slots.get_mut(&slot) {
            state.was_untracked = true;
        }
        if self.lead_limit(now).is_some_and(|limit| slot <= limit) {
            self.untracked_slots = Some(match self.untracked_slots {
                Some((low, high)) => (low.min(slot), high.max(slot)),
                None => (slot, slot),
            });
        }
    }

    /// Whether `slot` was untracked while this node had state for it, or
    /// lies in the range of slots seen untracked (reviews 12 and 13 S1).
    fn seen_untracked(&self, slot: Slot) -> bool {
        self.slots
            .get(&slot)
            .is_some_and(|state| state.was_untracked)
            || self
                .untracked_slots
                .is_some_and(|(low, high)| (low..=high).contains(&slot))
    }

    /// Whether this node's newest root was first seen less than
    /// [`FRESH_ROOT_SLOTS`] nominal slot durations before `now` (review 10
    /// M2). Only a new root moves this: no clock, timestamp or signature.
    fn root_fresh(&self, now: Instant) -> bool {
        self.root_anchor.is_some_and(|(_, seen)| {
            now.saturating_duration_since(seen)
                < self.slot_duration.saturating_mul(FRESH_ROOT_SLOTS)
        })
    }

    fn should_hold(
        &mut self,
        slot: Slot,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> bool {
        if !fec_roots.filters(slot) {
            return false;
        }
        // Its signature would be refused (review 6 M1): nothing could decide
        // the set. (A signing leader's turbine shreds this far ahead were
        // already dropped in `admit`, review 7 M1.)
        if self.lead_limit(now).is_some_and(|limit| slot > limit) {
            return false;
        }
        // SIGAUDIT GD6: a leader that must sign is always held to it (no
        // hold-off after timeouts, no demotion).
        if self.leader_required(slot, context, fec_roots) {
            return true;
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
        self.required = fec_roots.is_required();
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
        let mut far_ahead = HashMap::new();
        for ((shred, location), verdict) in shreds.into_iter().zip(verdicts) {
            // Review 7 M1: a signing leader's turbine shred for a slot past
            // the lead limit, or one not tracked (reviews 9 M1, 10 M1), can
            // never be decided by its signature in time: dropped, not passed
            // (an honest leader never broadcasts that far ahead of wall
            // time, and the lead clock is not behind the tip for a node near
            // it, short of review 9 S1; the tracked range bounds what a lead
            // clock far ahead of the tip would let through, while the root
            // is fresh, review 10 M2).
            let untracked = verdict == Verdict::Untracked;
            let shred_slot = shred::layout::get_slot(shred.as_ref());
            if untracked && let Some(slot) = shred_slot {
                self.mark_untracked(slot, now);
            }
            if location.is_none()
                && matches!(
                    verdict,
                    Verdict::Unfiltered | Verdict::Unverified | Verdict::Untracked
                )
                && let Some(slot) = shred_slot
                && *far_ahead.entry((slot, untracked)).or_insert_with(|| {
                    self.signing_leader_far_ahead(slot, untracked, context, fec_roots, now)
                })
            {
                self.stats.num_dropped_ahead += 1;
                continue;
            }
            match verdict {
                Verdict::Drop => self.stats.num_dropped += 1,
                Verdict::Unfiltered | Verdict::Untracked => ready.push((shred, location)),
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
                    // Repaired shreds (the original column) are held only
                    // for a leader that must sign (SIGAUDIT GD6); the
                    // alternate column never gets here.
                    let repaired = location.is_some();
                    if (repaired && !self.leader_required(check.slot, context, fec_roots))
                        || !self.should_hold(check.slot, context, fec_roots, now)
                    {
                        ready.push((shred, location));
                    } else {
                        self.hold(check, (shred, location), now);
                    }
                }
            }
        }
        ready
    }

    /// Hold `shred`, within the caps; over a cap it is dropped. SIGAUDIT GD6
    /// (artifact T6): a repaired shred counts against
    /// [`MAX_HELD_REPAIRED_SHREDS`] only (the slot and global caps are then
    /// for turbine shreds), and a copy of a shred the set holds is not held
    /// again (a turbine copy makes the held one go to retransmit too).
    fn hold(&mut self, check: ShredCheck, shred: HeldShred, now: Instant) {
        let key = (check.slot, check.fec_set_index);
        let repaired = shred.1.is_some();
        let id = held_id(shred.0.as_ref(), check.root);
        if let Some(held) = self.held.get_mut(&key) {
            if self.required && held.ids.contains(&id) {
                // A turbine copy makes the held repaired one a turbine
                // shred without checking the turbine caps: they can be
                // exceeded by at most `MAX_HELD_REPAIRED_SHREDS` (accepted,
                // review r1 N2).
                if !repaired
                    && let Some(copy) = held.shreds.iter_mut().find(|(payload, location)| {
                        location.is_some() && payload.as_ref() == shred.0.as_ref()
                    })
                {
                    copy.1 = None;
                    held.repaired = held.repaired.saturating_sub(1);
                    self.num_held_repaired = self.num_held_repaired.saturating_sub(1);
                    if let Some(state) = self.slots.get_mut(&check.slot) {
                        state.held_repaired = state.held_repaired.saturating_sub(1);
                    }
                }
                self.stats.num_hold_duplicates += 1;
                return;
            }
            let new_root = !held.roots.contains(&check.root);
            if (new_root && held.roots.len() >= MAX_HELD_ROOTS_PER_SET)
                || held.shreds.len() >= MAX_HELD_ROOTS_PER_SET * SHREDS_PER_SET
            {
                self.stats.num_hold_full += 1;
                return;
            }
        }
        if repaired {
            // Only held under GD6 (`admit`). Lower slots first (review r1
            // S6): the repaired shreds of the highest held slot above this
            // one go.
            while self.num_held_repaired >= MAX_HELD_REPAIRED_SHREDS {
                let Some(last) = self.last_held_with(true) else {
                    break;
                };
                if last.0 <= check.slot {
                    self.stats.num_hold_full_repaired += 1;
                    return;
                }
                self.stats.num_hold_full_repaired += self.take_kind(last, true).len();
            }
        } else {
            if self.slots.get(&check.slot).is_some_and(|state| {
                state.held_shreds.saturating_sub(state.held_repaired) >= MAX_HELD_SHREDS_PER_SLOT
            }) {
                self.stats.num_hold_full += 1;
                return;
            }
            while self.num_held.saturating_sub(self.num_held_repaired) >= MAX_HELD_SHREDS {
                // Earlier slots first: drop the turbine shreds of the latest
                // held set that has any (its repaired ones stay, review r1
                // S5; without GD6 every held shred is a turbine one).
                let Some(last) = self.last_held_with(false) else {
                    break;
                };
                if last.0 <= check.slot {
                    self.stats.num_hold_full += 1;
                    return;
                }
                self.stats.num_hold_full += self.take_kind(last, false).len();
            }
        }
        let held = self.held.entry(key).or_insert_with(|| HeldSet {
            first_arrival: now,
            roots: Vec::new(),
            shreds: Vec::new(),
            ids: HashSet::new(),
            repaired: 0,
        });
        let new_root = !held.roots.contains(&check.root);
        if new_root {
            held.roots.push(check.root);
        }
        held.ids.insert(id);
        held.shreds.push(shred);
        if repaired {
            held.repaired += 1;
        }
        self.num_held += 1;
        let state = self.slots.entry(check.slot).or_default();
        state.held_shreds += 1;
        if repaired {
            self.num_held_repaired += 1;
            state.held_repaired += 1;
            // Counted once held (review r1 N1).
            self.stats.num_held_repaired += 1;
        }
        self.stats.num_held += 1;
        self.stats.max_held_shreds = self.stats.max_held_shreds.max(self.num_held);
        // Review r1 M1: also without GD6, queued signatures of the root
        // move up to its class now (nothing is parked then).
        if new_root {
            self.on_root_held(check.slot, check.fec_set_index, check.root.to_bytes());
        }
    }

    /// Held shreds that can go on now: those of sets verified since (the
    /// others of those sets are dropped), of released slots, and of sets
    /// past their deadline.
    /// [`Self::poll_located`] without the locations (tests).
    #[cfg(test)]
    pub fn poll(
        &mut self,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<shred::Payload> {
        self.poll_located(context, fec_roots, now)
            .into_iter()
            .map(|(shred, _)| shred)
            .collect()
    }

    /// Held shreds that can go on now, each with where it goes (`None`:
    /// turbine): see [`Self::poll`].
    pub fn poll_located(
        &mut self,
        context: &impl FecIngestContext,
        fec_roots: &MlDsaFecRoots,
        now: Instant,
    ) -> Vec<HeldShred> {
        self.slot_duration = context.slot_duration();
        self.required = fec_roots.is_required();
        let mut candidates: Vec<(Slot, u32)> = Vec::new();
        for slot in std::mem::take(&mut self.dirty) {
            candidates.extend(
                self.held
                    .range((slot, 0)..=(slot, u32::MAX))
                    .map(|(key, _)| *key),
            );
        }
        let ends = self.held_ends();
        candidates.extend(
            self.held
                .iter()
                .filter(|(key, held)| self.deadline(**key, held, &ends) <= now)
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
                fec_roots.classify_payloads(held.shreds.iter().map(|(shred, _)| shred.as_ref()));
            // A held set whose slot lost its tracker entry (review 10 M1: a
            // lower slot took the room) is not decided: it stays held until
            // its deadline (below).
            if verdicts
                .iter()
                .all(|verdict| !matches!(verdict, Verdict::Unverified | Verdict::Untracked))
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
            if self.deadline(key, held, &ends) > now {
                if verdicts.contains(&Verdict::Untracked) {
                    self.mark_untracked(slot, now);
                }
                continue;
            }
            // Past the deadline, the rule `admit` uses (dropped while the
            // root is fresh, else released; neither counts as a timeout nor
            // demotes the leader: its signatures were skipped or ignored,
            // not missing) for a set whose slot is untracked now (review 11
            // S1: it lost its entry, so no signature can be recorded), or
            // was untracked (reviews 12 and 13 S1: held before it lost its
            // entry, or arriving after it got room back) and has no
            // recorded signature. A slot with a recorded signature keeps the
            // timeout rules: a later set of it whose signature was skipped
            // is a signature lost at the node (exposure item 2), and no
            // demotion follows. (A slot with no recorded signature has a
            // deadline that follows the root clock, so it is normally held
            // until the root passes it and pruned.)
            let unsigned = self
                .slots
                .get(&slot)
                .is_none_or(|state| state.first_signed_at.is_none());
            if verdicts.contains(&Verdict::Untracked) || (unsigned && self.seen_untracked(slot)) {
                let shreds = self.take_held(key);
                if self.root_fresh(now) {
                    self.stats.num_dropped_ahead += shreds.len();
                } else {
                    ready.extend(shreds);
                }
                continue;
            }
            // SIGAUDIT GD6: a leader that must sign: dropped, never released
            // unchecked. Ordinary repair brings the set back only once its
            // root is known here (its signature arrives late, or a later
            // set's verified shreds chain to it): until then repaired shreds
            // are held and dropped again, since signatures are not repaired.
            // Otherwise only block-id repair of the certified block does.
            if self.leader_required(slot, context, fec_roots) {
                self.stats.num_dropped_required += self.take_held(key).len();
                continue;
            }
            // Past the deadline: let the set go unchecked.
            let reached = self.reached(slot, fec_set_index);
            let anchored = self.anchors.contains_key(&slot) || self.later_signed(slot);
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
            if anchored {
                self.stats.num_hold_expired += 1;
            } else {
                self.stats.num_hold_stale += 1;
            }
            // No verified signature in this slot well past its expected end:
            // the leader is no longer held to signing (a leader that signs
            // this slot is not demoted, however early forged shreds came).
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

    /// The latest held set with a repaired (`repaired`) or a turbine shred.
    fn last_held_with(&self, repaired: bool) -> Option<(Slot, u32)> {
        self.held
            .iter()
            .rev()
            .find(|(_, held)| {
                if repaired {
                    held.repaired > 0
                } else {
                    held.shreds.len() > held.repaired
                }
            })
            .map(|(key, _)| *key)
    }

    /// Takes the repaired (`repaired`) or the turbine shreds of held set
    /// `key` (review r1 S5, S6); the set goes once it holds nothing.
    fn take_kind(&mut self, key: (Slot, u32), repaired: bool) -> Vec<HeldShred> {
        let Some(held) = self.held.get_mut(&key) else {
            return Vec::new();
        };
        let (taken, kept): (Vec<HeldShred>, Vec<HeldShred>) = std::mem::take(&mut held.shreds)
            .into_iter()
            .partition(|(_, location)| location.is_some() == repaired);
        held.shreds = kept;
        held.repaired = if repaired { 0 } else { held.shreds.len() };
        for (payload, _) in &taken {
            if let Some(check) = shred_check(payload.as_ref()) {
                held.ids.remove(&held_id(payload.as_ref(), check.root));
            }
        }
        // Review r2 S2: only roots that still have a held shred (a stale one
        // would use up `MAX_HELD_ROOTS_PER_SET`, count as held for the queue
        // class and the parked store, and keep `on_root_held` from running
        // when its shreds come again).
        held.roots
            .retain(|root| held.ids.iter().any(|(.., id_root)| id_root == root));
        if held.shreds.is_empty() {
            self.held.remove(&key);
        }
        self.num_held = self.num_held.saturating_sub(taken.len());
        if repaired {
            self.num_held_repaired = self.num_held_repaired.saturating_sub(taken.len());
        }
        if let Some(state) = self.slots.get_mut(&key.0) {
            state.held_shreds = state.held_shreds.saturating_sub(taken.len());
            if repaired {
                state.held_repaired = state.held_repaired.saturating_sub(taken.len());
            }
        }
        taken
    }

    fn take_held(&mut self, key: (Slot, u32)) -> Vec<HeldShred> {
        let Some(held) = self.held.remove(&key) else {
            return Vec::new();
        };
        let repaired = held
            .shreds
            .iter()
            .filter(|(_, location)| location.is_some())
            .count();
        self.num_held = self.num_held.saturating_sub(held.shreds.len());
        self.num_held_repaired = self.num_held_repaired.saturating_sub(repaired);
        if let Some(state) = self.slots.get_mut(&key.0) {
            state.held_shreds = state.held_shreds.saturating_sub(held.shreds.len());
            state.held_repaired = state.held_repaired.saturating_sub(repaired);
        }
        held.shreds
    }

    /// [`Self::drain_located`] without the locations (tests).
    #[cfg(test)]
    pub fn drain(&mut self) -> Vec<shred::Payload> {
        self.drain_located()
            .into_iter()
            .map(|(shred, _)| shred)
            .collect()
    }

    /// Everything held (the gate went off), each with where it goes;
    /// signatures waiting are dropped.
    pub fn drain_located(&mut self) -> Vec<HeldShred> {
        self.pending.clear();
        self.pending_per_set.clear();
        self.pending_set_sizes.clear();
        self.reassemblies.clear();
        self.slot_reassemblies.clear();
        self.reassembly_order.clear();
        self.clear_parked();
        self.num_held = 0;
        self.num_held_repaired = 0;
        for state in self.slots.values_mut() {
            state.held_shreds = 0;
            state.held_repaired = 0;
        }
        std::mem::take(&mut self.held)
            .into_values()
            .flat_map(|held| held.shreds)
            .collect()
    }

    /// When to call again: now if signatures wait for verification, else
    /// the earliest hold deadline or, under GD6 with signatures parked for
    /// their leader's key, the next look for it (artifact T4).
    pub fn next_deadline(&self) -> Option<Instant> {
        if !self.pending.is_empty() {
            return Some(Instant::now());
        }
        let ends = self.held_ends();
        let key_check = (self.num_parked_keyless > 0).then(|| {
            self.last_key_check
                .and_then(|last| last.checked_add(KEY_RECHECK_INTERVAL))
                .unwrap_or_else(Instant::now)
        });
        self.held
            .iter()
            .map(|(key, held)| self.deadline(*key, held, &ends))
            .chain(key_check)
            .min()
    }

    /// Whether shreds are held, signatures wait for verification, or (GD6)
    /// signatures wait for their leader's key.
    pub fn has_work(&self) -> bool {
        self.num_held > 0 || !self.pending.is_empty() || self.num_parked_keyless > 0
    }

    /// SIGAUDIT GD6 (artifact T6): the retransmit queue refused relayed
    /// signature `packet`: its tree is no longer marked relayed, so a later
    /// copy in that tree is relayed (the mark is set before the send).
    pub fn unrelay(&mut self, packet: &[u8]) {
        if let Some((slot, fec_set_index, root, tree)) = shred_path::peek(packet)
            && self.relayed.remove(&(slot, fec_set_index, root, tree))
        {
            self.stats.num_relay_unsent += 1;
        }
    }

    /// Signatures parked (SIGAUDIT GD6, artifact T4).
    pub fn num_parked(&self) -> usize {
        self.parked.len()
    }

    pub fn num_held(&self) -> usize {
        self.num_held
    }

    /// [`Self::set_root_aged`] with a root of age zero.
    pub fn set_root(&mut self, root: Slot, now: Instant) {
        self.set_root_aged(root, now, Duration::ZERO, self.slot_duration);
    }

    /// A new root, `root_age` old (wall time now minus the root bank's
    /// timestamp): forget everything at or below it, and take it (with
    /// `now`) as the root clock for projections (the newest root: late is
    /// the safe side there). The root plus its age in slots (at most
    /// [`MAX_ROOT_AGE_SLOTS`]) is the root-time clock, and becomes the lead
    /// clock if it is at or past the slot the lead clock projects for `now`
    /// (review 6 M1: a node replaying behind the tip keeps accepting current
    /// signatures; review 8 M1: a restarted node's lead clock starts at the
    /// tip, not at its old root).
    pub fn set_root_aged(
        &mut self,
        root: Slot,
        now: Instant,
        root_age: Duration,
        slot_duration: Duration,
    ) {
        self.slot_duration = slot_duration;
        let age_slots = root_age.as_nanos() / slot_duration.as_nanos().max(1);
        let age_slots = Slot::try_from(age_slots)
            .unwrap_or(Slot::MAX)
            .min(MAX_ROOT_AGE_SLOTS);
        let clock_slot = root.saturating_add(age_slots);
        if self.root_anchor.is_none_or(|(current, _)| root > current) {
            self.root_anchor = Some((root, now));
            self.root_time_anchor = Some((clock_slot, now));
        }
        if self
            .present_slot(now)
            .is_none_or(|present| clock_slot >= present)
        {
            self.lead_anchor = Some((clock_slot, now));
        }
        self.prune(root);
    }

    /// Forget everything at or below the root.
    pub fn prune(&mut self, root: Slot) {
        let keep = (root.saturating_add(1), 0);
        let held = self.held.split_off(&keep);
        let dropped: usize = self.held.values().map(|held| held.shreds.len()).sum();
        let dropped_repaired = self
            .held
            .values()
            .flat_map(|held| &held.shreds)
            .filter(|(_, location)| location.is_some())
            .count();
        self.num_held = self.num_held.saturating_sub(dropped);
        self.num_held_repaired = self.num_held_repaired.saturating_sub(dropped_repaired);
        self.stats.num_hold_pruned += dropped;
        self.untracked_slots = self
            .untracked_slots
            .filter(|(_, high)| *high > root)
            .map(|(low, high)| (low.max(root.saturating_add(1)), high));
        self.held = held;
        self.slots = self.slots.split_off(&root.saturating_add(1));
        self.dirty = self.dirty.split_off(&root.saturating_add(1));
        self.relayed.retain(|(slot, ..)| *slot > root);
        self.reassemblies.retain(|(slot, ..), _| *slot > root);
        self.reassembly_order.retain(|((slot, ..), _)| *slot > root);
        self.slot_reassemblies = self.slot_reassemblies.split_off(&root.saturating_add(1));
        self.anchors = self.anchors.split_off(&root.saturating_add(1));
        self.pending.retain(|_, candidate| candidate.key.0 > root);
        self.pending_per_set.retain(|(slot, _), _| *slot > root);
        self.pending_set_sizes.retain(|(_, (slot, _))| *slot > root);
        self.parked
            .retain(|_, parked| parked.candidate.key.0 > root);
        self.parked_index.retain(|(slot, ..), _| *slot > root);
        self.parked_sizes.retain(|(.., (slot, _, _))| *slot > root);
        self.num_parked_keyless = self.parked.values().filter(|p| p.keyless).count();
    }

    pub fn take_stats(&mut self) -> FecIngestStats {
        self.stats.max_held_shreds = self.stats.max_held_shreds.max(self.num_held);
        self.stats.max_parked = self.stats.max_parked.max(self.parked.len());
        std::mem::take(&mut self.stats)
    }
}

/// Take the signature packets out of `batches` (marked discard, so the
/// Ed25519 workers skip them), each with its sender's address (section 3
/// items 3 and 18). Copied only while `active` (the gate); the count is of
/// all of them.
pub fn take_signature_packets(
    batches: &mut [solana_perf::packet::PacketBatch],
    active: bool,
) -> (Vec<(Bytes, Option<IpAddr>)>, usize) {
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
                    packets.push((
                        Bytes::copy_from_slice(data),
                        Some(packet.meta().socket_addr().ip()),
                    ));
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
                .on_packets(signatures[i].clone(), &context, &roots, Instant::now())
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
                .on_packets(signatures[0].clone(), &context, &roots, Instant::now())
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

    /// SIGAUDIT GD6: the context of a leader that must sign.
    struct RequiredContext<'a>(&'a Leader);

    impl FecIngestContext for RequiredContext<'_> {
        fn leader(&self, slot: Slot) -> Option<Pubkey> {
            Context(self.0).leader(slot)
        }
        fn committee(&self, slot: Slot) -> Option<Arc<Committee>> {
            Context(self.0).committee(slot)
        }
        fn genesis_hash(&self) -> [u8; 32] {
            GENESIS
        }
        fn slot_duration(&self) -> Duration {
            Duration::from_millis(200)
        }
        fn leader_required(&self, _: Slot) -> bool {
            true
        }
    }

    /// SIGAUDIT GD6 (`require_mldsa_fec_signatures`): a leader that must
    /// sign is held to it before any of its signatures was seen; its
    /// repaired shreds are held too and go on with their location once
    /// verified; a forged set (turbine or repair) is dropped when the
    /// signature comes; a set never signed is dropped past its deadline,
    /// not released. Without the gate, all of these pass at once.
    #[test]
    fn required_leader_turbine_and_repair_shreds_wait_for_signatures() {
        let leader = Leader::new();
        let (sets, forged) = make_slot(&leader.identity, 3, 1);
        let repaired = |shreds: &[Shred]| -> Vec<(shred::Payload, Option<BlockLocation>)> {
            shreds
                .iter()
                .map(|s| (s.payload().clone(), Some(BlockLocation::Original)))
                .collect()
        };
        let t0 = Instant::now();

        // Without the gate: no signature seen, nothing is held.
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let context = Context(&leader);
        assert_eq!(
            ingest.admit(payloads(&forged), &context, &roots, t0).len(),
            forged.len()
        );
        assert_eq!(
            ingest.admit(repaired(&forged), &context, &roots, t0).len(),
            forged.len()
        );
        assert_eq!(ingest.num_held(), 0);
        // Review 16 nit 8: a context that would require the leader changes
        // nothing while the roots do not require signatures (gate off).
        let mut ingest = FecSignatureIngest::default();
        let context = RequiredContext(&leader);
        assert_eq!(
            ingest.admit(repaired(&forged), &context, &roots, t0).len(),
            forged.len()
        );
        assert_eq!(ingest.num_held(), 0);
        assert!(ingest.slots.is_empty());

        // With it.
        let roots = active_roots();
        roots.set_required(true);
        let mut ingest = FecSignatureIngest::default();
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .admit(repaired(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .admit(repaired(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        // The repaired copies of the held forged shreds are not held twice
        // (artifact T6).
        assert_eq!(ingest.num_held(), forged.len() + sets[0].len());
        assert_eq!(ingest.stats.num_hold_duplicates, forged.len());
        // Set 0's signature: its repaired shreds go on, to the original
        // column.
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        let ready = ingest.poll_located(&context, &roots, t0);
        assert_eq!(ready.len(), sets[0].len());
        assert!(
            ready
                .iter()
                .all(|(_, location)| *location == Some(BlockLocation::Original))
        );
        // Set 1's signature: the forged set is dropped.
        deliver_at(
            &mut ingest,
            leader.signature(&sets[1]),
            &context,
            &roots,
            t0,
        );
        assert!(ingest.poll_located(&context, &roots, t0).is_empty());
        assert_eq!(ingest.num_held(), 0);
        // Set 2 is never signed: held, then dropped past its deadline (not
        // released unchecked).
        assert!(
            ingest
                .admit(payloads(&sets[2]), &context, &roots, t0)
                .is_empty()
        );
        let late = t0 + STALE_TIMEOUT + Duration::from_secs(60);
        assert!(ingest.poll_located(&context, &roots, late).is_empty());
        assert_eq!(ingest.num_held(), 0);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_dropped, forged.len());
        assert_eq!(stats.num_dropped_required, sets[2].len());
        // Review r1 N1: counted once held (the forged copies were duplicates).
        assert_eq!(stats.num_held_repaired, sets[0].len());
        assert_eq!(stats.num_hold_timeouts + stats.num_hold_expired, 0);
    }

    /// Verify `packets`, as many calls as the verification budget needs.
    fn deliver(
        ingest: &mut FecSignatureIngest,
        packets: Vec<Bytes>,
        context: &impl FecIngestContext,
        roots: &MlDsaFecRoots,
    ) -> usize {
        deliver_at(ingest, packets, context, roots, Instant::now())
    }

    /// [`deliver`] at `now`.
    fn deliver_at(
        ingest: &mut FecSignatureIngest,
        packets: Vec<Bytes>,
        context: &impl FecIngestContext,
        roots: &MlDsaFecRoots,
        now: Instant,
    ) -> usize {
        let mut relayed = ingest.on_packets(packets, context, roots, now).len();
        while !ingest.pending.is_empty() {
            relayed += ingest.on_packets([], context, roots, now).len();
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[1]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&next[0]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&short[0]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&real[0]),
            &context,
            &roots,
            t0,
        );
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
            deliver_at(&mut ingest, leader.signature(set), &context, &roots, t0);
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
            deliver_at(
                &mut ingest,
                leader.signature(&sets[i]),
                &context,
                &roots,
                t0,
            );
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
        // Nothing later signed: held for the stale timeout past the
        // slot's projected end (0.4 s), then released and the leader demoted
        // (review 5 M2).
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(1_450))
                .is_empty()
        );
        assert_eq!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(10_500))
                .len(),
            next[0].len()
        );
        assert_eq!(ingest.take_stats().num_hold_stale, 1);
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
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
        // Review 5 S1, as intended until the leader signs before it sends:
        // the honest set arriving after four forged roots is dropped too
        // (this node then gets it from repair); its signature drops the
        // forged ones.
        let (honest, _) = make_slot(&leader.identity, 2, 0);
        assert!(
            ingest
                .admit(payloads(&honest[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_hold_full, honest[1].len());
        deliver_at(
            &mut ingest,
            leader.signature(&honest[1]),
            &context,
            &roots,
            t0,
        );
        assert!(ingest.poll(&context, &roots, t0).is_empty());
        assert_eq!(ingest.num_held(), 0);
        assert_eq!(ingest.take_stats().num_dropped, held);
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[2]),
            &context,
            &roots,
            t0,
        );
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
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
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
        let relayed = ingest.on_packets(packets, &context, &roots, Instant::now());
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
            ingest.on_packets([], &context, &roots, Instant::now());
        }
        assert_eq!(
            stats.num_signatures_invalid + ingest.take_stats().num_signatures_invalid,
            200
        );
        // Six invalid signatures for one set: all six are tried (at the
        // lowest priority past the fourth), none refused (review 5 M1).
        let flood: Vec<Bytes> = (0..6u8).flat_map(|r| invalid(9_600, r + 10)).collect();
        deliver_at(&mut ingest, flood, &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_invalid, stats.num_signatures_refused),
            (6, 0)
        );
        // Partial signatures for later slots fill the reassembly table; each
        // newcomer, whatever its slot, evicts the oldest in the table and is
        // never refused (review 7 M2).
        let first = invalid(0, 1).swap_remove(0);
        let partial = |slot: Slot, fec_set_index: u32| -> Bytes {
            let mut packet = first.to_vec();
            packet[8..16].copy_from_slice(&slot.to_le_bytes());
            packet[16..20].copy_from_slice(&fec_set_index.to_le_bytes());
            Bytes::from(packet)
        };
        let flood: Vec<Bytes> = (2..=9)
            .flat_map(|ahead| (0..1_024u32).map(move |k| partial(SLOT + ahead, 32 * k)))
            .collect();
        assert!(
            ingest
                .on_packets(flood, &context, &roots, Instant::now())
                .is_empty()
        );
        assert_eq!(ingest.reassemblies.len(), MAX_REASSEMBLIES);
        assert!(
            ingest
                .on_packets([partial(SLOT + 10, 0)], &context, &roots, Instant::now())
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_signatures_refused, 0);
        let (next, _) = make_slot_at(SLOT + 1, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&next[0]),
                &context,
                &roots,
                t0
            ),
            6
        );
        assert_eq!(
            roots.verified_root(SLOT + 1, 0),
            next[0][0].merkle_root().ok()
        );
        // The oldest in the table went, one per newcomer (review 7 M2).
        for fec_set_index in [0, 32] {
            assert!(
                !ingest
                    .reassemblies
                    .keys()
                    .any(|key| (key.0, key.1) == (SLOT + 2, fec_set_index))
            );
        }
        assert_eq!(ingest.slot_reassemblies[&(SLOT + 2)].len(), 1_022);
        assert!(ingest.slot_reassemblies.contains_key(&(SLOT + 10)));
        // A FEC set index no slot has: refused before reassembly.
        assert!(
            ingest
                .on_packets(invalid(33, 1), &context, &roots, Instant::now())
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_bad_packets, 3);
    }

    /// Garbage signature packets: well-formed, for any slot, FEC set and root,
    /// a signature by another key. What anyone can send.
    fn garbage(slot: Slot, fec_set_index: u32, variant: u8) -> Vec<Bytes> {
        static BASE: std::sync::OnceLock<Vec<Vec<u8>>> = std::sync::OnceLock::new();
        let base = BASE.get_or_init(|| {
            let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
            let signature =
                FecSetSignature::sign(&impostor, &GENESIS, SLOT, 0, [0; 32], Pubkey::new_unique());
            shred_path::packets(&signature, TREE_DATA)
        });
        base.iter()
            .map(|packet| {
                let mut packet = packet.clone();
                packet[8..16].copy_from_slice(&slot.to_le_bytes());
                packet[16..20].copy_from_slice(&fec_set_index.to_le_bytes());
                packet[20] = variant;
                Bytes::from(packet)
            })
            .collect()
    }

    /// Junk signature packets naming `leader`, for any slot, FEC set and
    /// root: they decode and name the right leader, so they reach the queue
    /// and cost a verification that fails (review r1 SF2). `variant` makes
    /// the bytes distinct (a new digest). What anyone can send.
    fn junk(
        leader: Pubkey,
        slot: Slot,
        fec_set_index: u32,
        root: [u8; 32],
        variant: u16,
    ) -> Vec<Bytes> {
        static BASE: std::sync::OnceLock<FecSetSignature> = std::sync::OnceLock::new();
        let base = BASE.get_or_init(|| {
            let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
            FecSetSignature::sign(&impostor, &GENESIS, SLOT, 0, [0; 32], Pubkey::new_unique())
        });
        let mut signature = base.clone();
        signature.slot = slot;
        signature.fec_set_index = fec_set_index;
        signature.merkle_root = root;
        signature.leader = leader;
        signature.signature[..2].copy_from_slice(&variant.to_le_bytes());
        shred_path::packets(&signature, TREE_DATA)
            .into_iter()
            .map(Bytes::from)
            .collect()
    }

    /// Review 5 M1, review r1 MF1 and SF2: junk signatures naming the
    /// leader, more than `MAX_PENDING_PER_SET` and `MAX_INVALID_PER_SET` of
    /// them for a held FEC set (its real root and others) and for the next
    /// expected set, sent in the same call just before the leader's
    /// signature, never keep it from being verified: nothing is refused while
    /// the queue has room, past the failure cap a root's signatures are
    /// verified last, and the held set is released once its signature
    /// verifies. The same with junk for every FEC set index of the next slot
    /// sent before any signature of it.
    #[test]
    fn garbage_signatures_never_block_the_leaders() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let pubkey = leader.identity.pubkey();
        let (sets, _) = make_slot(&leader.identity, 3, 0);
        let t0 = Instant::now();
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        ingest.admit(payloads(&sets[0]), &context, &roots, t0);
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        ingest.take_stats();
        // Set 1 is held (class 0) and the next expected (class 0): twelve
        // junk signatures for its real root, twelve for other roots, then
        // the leader's signature, in one call.
        let real_root = sets[1][0].merkle_root().unwrap().to_bytes();
        let n = MAX_PENDING_PER_SET as u16 + 4;
        let mut packets: Vec<Bytes> = (0..n)
            .flat_map(|v| junk(pubkey, SLOT, 32, real_root, v))
            .collect();
        packets.extend((0..n).flat_map(|v| junk(pubkey, SLOT, 32, [v as u8 + 1; 32], v)));
        packets.extend(leader.signature(&sets[1]));
        assert_eq!(deliver_at(&mut ingest, packets, &context, &roots, t0), 6);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_invalid, 2 * usize::from(n));
        assert_eq!(stats.num_signatures_refused, 0);
        assert_eq!(roots.verified_root(SLOT, 32), sets[1][0].merkle_root().ok());
        assert_eq!(ingest.poll(&context, &roots, t0).len(), sets[1].len());
        assert_eq!(ingest.num_held(), 0);

        // Junk for every FEC set index of the next slot, four each, before
        // any signature of it; twelve more for its first set's real root.
        let (next, _) = make_slot_at(SLOT + 1, &leader.identity, 3, 0, 9_999);
        for index in (0..MAX_DATA_SHREDS_PER_SLOT as u32).step_by(SET as usize) {
            let packets: Vec<Bytes> = (0..4u16)
                .flat_map(|v| junk(pubkey, SLOT + 1, index, [v as u8 + 1; 32], v))
                .collect();
            deliver_at(&mut ingest, packets, &context, &roots, t0);
        }
        let first_root = next[0][0].merkle_root().unwrap().to_bytes();
        let packets: Vec<Bytes> = (0..n)
            .flat_map(|v| junk(pubkey, SLOT + 1, 0, first_root, v))
            .collect();
        deliver_at(&mut ingest, packets, &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_invalid, 4 * 1_024 + usize::from(n));
        assert_eq!(stats.num_signatures_refused, 0);
        for set in &next {
            assert!(ingest.admit(payloads(set), &context, &roots, t0).is_empty());
            assert_eq!(
                deliver_at(&mut ingest, leader.signature(set), &context, &roots, t0),
                6
            );
            assert_eq!(
                roots.verified_root(SLOT + 1, set[0].fec_set_index()),
                set[0].merkle_root().ok()
            );
            assert_eq!(ingest.poll(&context, &roots, t0).len(), set.len());
        }
        assert_eq!(ingest.num_held(), 0);
        assert_eq!(ingest.take_stats().num_dropped, 0);
    }

    /// Review 5 M1: partial signatures for earlier slots filling the
    /// reassembly table do not refuse the slot being received: the oldest in
    /// the table goes (review 7 M2).
    #[test]
    fn reassembly_flood_for_earlier_slots_does_not_refuse_the_current() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let current = SLOT + 9;
        let (sets, _) = make_slot_at(current, &leader.identity, 2, 0, 9_999);
        deliver(&mut ingest, leader.signature(&sets[0]), &context, &roots);
        let first = garbage(SLOT, 0, 0).swap_remove(0);
        let partial = |slot: Slot, fec_set_index: u32| -> Bytes {
            let mut packet = first.to_vec();
            packet[8..16].copy_from_slice(&slot.to_le_bytes());
            packet[16..20].copy_from_slice(&fec_set_index.to_le_bytes());
            Bytes::from(packet)
        };
        let flood: Vec<Bytes> = (0..8)
            .flat_map(|slot| (0..1_024u32).map(move |k| partial(SLOT + slot, 32 * k)))
            .collect();
        ingest.on_packets(flood, &context, &roots, Instant::now());
        assert_eq!(ingest.reassemblies.len(), MAX_REASSEMBLIES);
        assert_eq!(
            deliver(&mut ingest, leader.signature(&sets[1]), &context, &roots),
            6
        );
        assert_eq!(
            roots.verified_root(current, 32),
            sets[1][0].merkle_root().ok()
        );
        assert_eq!(ingest.take_stats().num_signatures_refused, 0);
        assert_eq!(ingest.slot_reassemblies[&SLOT].len(), 1_023);
        // A slot at its own cap loses its oldest.
        let oldest = ingest.slot_reassemblies[&(SLOT + 3)][0];
        ingest.on_packets(
            [garbage(SLOT + 3, 0, 7).swap_remove(0)],
            &context,
            &roots,
            Instant::now(),
        );
        assert_eq!(
            ingest.slot_reassemblies[&(SLOT + 3)].len(),
            MAX_REASSEMBLIES_PER_SLOT
        );
        assert!(!ingest.reassemblies.contains_key(&oldest));
    }

    /// Review 5 M2: a signature for a slot far ahead (past the lead clock's
    /// lead) is refused unverified; one a few dozen slots ahead is accepted
    /// but moves no estimate for the slots before it. A forged FEC set 0 for
    /// slot + 6 is held past its slot's projected end plus a second, dropped
    /// when that slot's signature arrives, and its leader is not demoted.
    #[test]
    fn future_signature_does_not_move_the_clock() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        ingest.set_root(SLOT - 1, t0);
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        ingest.take_stats();
        // Slot + 1,000, signed now: refused.
        let (far, _) = make_slot_at(SLOT + 1_000, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            deliver_at(&mut ingest, leader.signature(&far[0]), &context, &roots, t0),
            0
        );
        assert_eq!(roots.verified_root(SLOT + 1_000, 0), None);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_verified, stats.num_signatures_refused),
            (0, 6)
        );
        // Slot + 40, signed now: accepted.
        let (ahead, _) = make_slot_at(SLOT + 40, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&ahead[0]),
                &context,
                &roots,
                t0
            ),
            6
        );
        let (real, forged) = make_slot_at(SLOT + 6, &leader.identity, 1, 0, 77);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        // Projected from the root clock (the later projection): ends 1.6 s
        // from now; released no earlier than 2.6 s.
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(2_300))
                .is_empty()
        );
        deliver_at(
            &mut ingest,
            leader.signature(&real[0]),
            &context,
            &roots,
            t0,
        );
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(2_301))
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped, forged.len());
        assert!(
            ingest
                .signing_leaders
                .contains_key(&leader.identity.pubkey())
        );
    }

    /// Review 5 M2: after skipped leader windows the nominal projection is
    /// early; with no later slot signed, a forgery for the next signing
    /// leader's slot is held up to `STALE_TIMEOUT` past the projected end,
    /// so the slot's real signature (2 s late here) still decides it. A
    /// slot that stays unsigned (the cluster stopped signing) is released
    /// then, counted, and its leader demoted.
    #[test]
    fn skipped_windows_do_not_release_a_forgery_early() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        // Slots + 1 to + 10 skipped; slot + 11 projected to end at 2.4 s,
        // really starts at 4.2 s.
        let (real, forged) = make_slot_at(SLOT + 11, &leader.identity, 1, 0, 77);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(4_200))
                .is_empty()
        );
        deliver_at(
            &mut ingest,
            leader.signature(&real[0]),
            &context,
            &roots,
            t0,
        );
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(4_201))
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped, forged.len());
        assert!(
            ingest
                .signing_leaders
                .contains_key(&leader.identity.pubkey())
        );
        // An unsigned slot after it, with nothing later signed: released
        // after the stale timeout, the leader demoted.
        let (unsigned, _) = make_slot_at(SLOT + 12, &leader.identity, 1, 0, 9_999);
        assert!(
            ingest
                .admit(payloads(&unsigned[0]), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_millis(9_000))
                .is_empty()
        );
        assert_eq!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_secs(13))
                .len(),
            unsigned[0].len()
        );
        assert_eq!(ingest.take_stats().num_hold_stale, 1);
        assert!(
            !ingest
                .signing_leaders
                .contains_key(&leader.identity.pubkey())
        );
    }

    /// An unsigned slot (its signatures lost) is released a second past its
    /// projected end once a later slot is signed; its leader, which signed
    /// that later slot, is not demoted.
    #[test]
    fn unsigned_slot_released_once_a_later_slot_is_signed() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        let (lost, _) = make_slot_at(SLOT + 1, &leader.identity, 1, 0, 9_999);
        assert!(
            ingest
                .admit(payloads(&lost[0]), &context, &roots, t0)
                .is_empty()
        );
        let (later, _) = make_slot_at(SLOT + 2, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&later[0]),
            &context,
            &roots,
            t0,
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
            lost[0].len()
        );
        assert_eq!(ingest.take_stats().num_hold_expired, 1);
        assert!(
            ingest
                .signing_leaders
                .contains_key(&leader.identity.pubkey())
        );
    }

    /// Review 6 M1: a node whose root falls behind the tip (it stalled, then
    /// replays) keeps verifying current signatures: a new root replaces the
    /// lead clock only at or past the slot it projects. A signing leader's
    /// shreds for a slot past the lead limit are dropped (review 7 M1). A
    /// node whose root catches up takes it.
    #[test]
    fn lagging_root_keeps_current_signatures() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        // Root `SLOT - 1` seen at `t0`; 61 s later the lead clock is near
        // `SLOT + 304`.
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(61);
        ingest.set_root(SLOT - 1, t0);
        let (first, _) = make_slot_at(SLOT + 150, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&first[0]),
                &context,
                &roots,
                later
            ),
            6
        );
        // The node replays: its root moves to `SLOT`. The lead clock stays.
        ingest.set_root(SLOT, later);
        assert!(ingest.lead_limit(later).unwrap() >= SLOT + 300);
        let (current, _) = make_slot_at(SLOT + 152, &leader.identity, 2, 0, 9_999);
        assert!(
            ingest
                .admit(payloads(&current[1]), &context, &roots, later)
                .is_empty()
        );
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&current[1]),
                &context,
                &roots,
                later
            ),
            6
        );
        assert_eq!(ingest.poll(&context, &roots, later).len(), current[1].len());
        assert_eq!(ingest.take_stats().num_signatures_refused, 0);
        // Past the lead limit, the signing leader's shreds are dropped
        // (review 7 M1).
        let (beyond, _) = make_slot_at(SLOT + 400, &leader.identity, 1, 0, 9_999);
        assert!(
            ingest
                .admit(payloads(&beyond[0]), &context, &roots, later)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, beyond[0].len());
        assert_eq!(ingest.num_held(), 0);
        // A root at or past the lead clock's slot replaces it.
        ingest.set_root(SLOT + 1_000, later);
        assert!(ingest.lead_limit(later).unwrap() >= SLOT + 1_000 + MAX_SIGNATURE_LEAD);
    }

    /// Reviews 7 M1, 9 M1: a forged FEC set of a signing leader sent for a
    /// slot past the lead limit, or past what is tracked ahead of the root,
    /// is dropped by `admit` and never comes out of `poll`; a leader that
    /// does not sign is not affected; when the slot comes the leader's own
    /// shreds go through.
    #[test]
    fn far_ahead_forgeries_are_dropped() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        ingest.set_root(SLOT - 1, t0);
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        let limit = ingest.lead_limit(t0).unwrap();
        let ahead = limit + 65;
        let (real, forged) = make_slot_at(ahead, &leader.identity, 1, 0, 77);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        let (_, untracked) = make_slot_at(SLOT - 1 + 5_000, &leader.identity, 1, 0, 78);
        assert!(!roots.tracks(SLOT - 1 + 5_000));
        assert!(
            ingest
                .admit(payloads(&untracked), &context, &roots, t0)
                .is_empty()
        );
        let stats = ingest.take_stats();
        assert_eq!(stats.num_dropped_ahead, forged.len() + untracked.len());
        assert_eq!(ingest.num_held(), 0);
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_secs(60))
                .is_empty()
        );
        // Another leader, that does not sign: passes as before.
        let other = Leader::new();
        let (unsigned, _) = make_slot_at(ahead, &other.identity, 1, 0, 9_999);
        assert_eq!(
            ingest
                .admit(payloads(&unsigned[0]), &Context(&other), &roots, t0)
                .len(),
            unsigned[0].len()
        );
        // The slot comes (at the nominal duration): the leader's shreds are
        // held, then released by its signature; nothing forged stayed.
        let when = t0 + Duration::from_millis(200) * u32::try_from(ahead - SLOT).unwrap();
        assert!(
            ingest
                .admit(payloads(&real[0]), &context, &roots, when)
                .is_empty()
        );
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&real[0]),
                &context,
                &roots,
                when
            ),
            6
        );
        assert_eq!(ingest.poll(&context, &roots, when).len(), real[0].len());
        assert_eq!(ingest.take_stats().num_dropped, 0);
    }

    /// Review 7 M2: the lead clock moves only ahead by itself. With slots
    /// twice the nominal duration (and roots one slot behind), it would run
    /// ahead of the signed slots by one slot per slot; the median of how far
    /// it is ahead of each slot's first verified signature brings it back,
    /// never below the newest root's own projection.
    #[test]
    fn lead_clock_comes_back_after_slow_slots() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let slot_time = Duration::from_millis(400);
        ingest.set_root(SLOT - 1, t0);
        let mut at = t0;
        for j in 0..40u64 {
            at = t0 + slot_time * u32::try_from(j).unwrap();
            if j >= 2 {
                ingest.set_root(SLOT + j - 2, at);
            }
            let (sets, _) = make_slot_at(SLOT + j, &leader.identity, 1, 0, 9_999);
            deliver_at(
                &mut ingest,
                leader.signature(&sets[0]),
                &context,
                &roots,
                at,
            );
        }
        let present = ingest.present_slot(at).unwrap();
        // Without the correction it would be `SLOT + 77`.
        assert!(present <= SLOT + 39 + 8, "{present}");
        assert!(present >= SLOT + 37, "{present}");
    }

    /// Review 8 M1: a restarted node's lead clock starts at the tip (its
    /// root plus the root bank's age), so a replayed signature of an old
    /// slot does not make it drop a signing leader's current shreds: they
    /// are held and released by their own signature. Without the age they
    /// would be past the limit and dropped.
    #[test]
    fn restarted_node_keeps_current_shreds_of_signing_leaders() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root_age = nominal * 1_000;
        let current = SLOT - 1 + 1_000;
        let (old, _) = make_slot_at(SLOT + 10, &leader.identity, 1, 0, 9_999);
        let (sets, _) = make_slot_at(current, &leader.identity, 2, 0, 9_999);

        // Without the root's age: the replayed signature makes the leader a
        // signing leader, and its current shreds are past the limit.
        let mut ingest = FecSignatureIngest::default();
        ingest.set_root(SLOT - 1, t0);
        deliver_at(&mut ingest, leader.signature(&old[0]), &context, &roots, t0);
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, sets[1].len());

        let mut ingest = FecSignatureIngest::default();
        ingest.set_root_aged(SLOT - 1, t0, root_age, nominal);
        assert_eq!(ingest.present_slot(t0), Some(current));
        deliver_at(&mut ingest, leader.signature(&old[0]), &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_verified, stats.num_signatures_refused),
            (1, 0)
        );
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), sets[1].len());
        assert_eq!(ingest.take_stats().num_dropped_ahead, 0);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[1]),
            &context,
            &roots,
            t0,
        );
        let released = ingest.poll(&context, &roots, t0);
        assert_eq!(released.len(), sets[1].len());
        assert_eq!(ingest.num_held(), 0);

        // A root bank timestamp far in the past counts for at most the
        // shred filter's window.
        let mut ingest = FecSignatureIngest::default();
        ingest.set_root_aged(SLOT - 1, t0, Duration::from_secs(1 << 40), nominal);
        assert_eq!(ingest.present_slot(t0), Some(SLOT - 1 + MAX_ROOT_AGE_SLOTS));
    }

    /// Review 8 M2: signatures first seen late (replayed, or a backlog
    /// after a stall) measure their lateness, not the clock's lead. At a
    /// node whose root lags, they do not pull the lead clock below the
    /// projection of the highest signed slot: current signatures still
    /// verify.
    #[test]
    fn late_signatures_do_not_pull_the_lead_clock_back() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root(root, t0);
        let sign = |slot: Slot| {
            let (sets, _) = make_slot_at(slot, &leader.identity, 1, 0, 9_999);
            leader.signature(&sets[0])
        };
        deliver_at(&mut ingest, sign(root + 1), &context, &roots, t0);
        let now = t0 + nominal * 200;
        deliver_at(&mut ingest, sign(root + 200), &context, &roots, now);
        ingest.set_root(root + 1, now);
        for slot in root + 2..=root + 12 {
            deliver_at(&mut ingest, sign(slot), &context, &roots, now);
        }
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_verified, stats.num_signatures_refused),
            (13, 0)
        );
        let present = ingest.present_slot(now).unwrap();
        assert!(present >= root + 198, "{present}");
        deliver_at(&mut ingest, sign(root + 201), &context, &roots, now);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_verified, stats.num_signatures_refused),
            (1, 0)
        );
    }

    /// Review 9 M1: a lead clock 5,000 slots ahead of the root (a chain
    /// clock that far behind wall time, or a local clock that far ahead)
    /// puts slots past the 4,096 that `MlDsaFecRoots` tracks inside the
    /// lead limit. A signing leader's forged set for such a slot is dropped
    /// by `admit`, not passed; one for a tracked slot inside the limit is
    /// held, not passed.
    #[test]
    fn untracked_forgeries_are_dropped_under_a_clock_far_ahead() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root_aged(root, t0, nominal * 5_000, nominal);
        assert_eq!(ingest.present_slot(t0), Some(root + 5_000));
        let (signed, _) = make_slot_at(root + 10, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);

        let untracked_slot = root + 4_500;
        assert!(untracked_slot <= ingest.lead_limit(t0).unwrap());
        assert!(!roots.tracks(untracked_slot));
        let (_, untracked) = make_slot_at(untracked_slot, &leader.identity, 1, 0, 79);
        assert!(
            ingest
                .admit(payloads(&untracked), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, untracked.len());
        assert_eq!(ingest.num_held(), 0);
        // Seen untracked at or below the lead limit: the range holds it.
        let range = Some((untracked_slot, untracked_slot));
        assert_eq!(ingest.untracked_slots, range);

        // Review 14 nit: a shred and a signature for an untracked slot past
        // the lead limit leave the range as it was.
        let past_limit = ingest.lead_limit(t0).unwrap() + 10;
        let (past_sets, past_forged) = make_slot_at(past_limit, &leader.identity, 1, 0, 87);
        assert!(
            ingest
                .admit(payloads(&past_forged), &context, &roots, t0)
                .is_empty()
        );
        deliver_at(
            &mut ingest,
            leader.signature(&past_sets[0]),
            &context,
            &roots,
            t0,
        );
        ingest.take_stats();
        assert_eq!(ingest.untracked_slots, range);

        let tracked_slot = root + 4_000;
        assert!(roots.tracks(tracked_slot));
        let (_, tracked) = make_slot_at(tracked_slot, &leader.identity, 1, 0, 80);
        assert!(
            ingest
                .admit(payloads(&tracked), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, 0);
        assert_eq!(ingest.num_held(), tracked.len());
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_secs(60))
                .is_empty()
        );
    }

    /// Fills `roots`' table with one shred check for each of `slots` (what
    /// `admit` does for any shred that passed its Ed25519 check).
    fn fill_tracker(roots: &MlDsaFecRoots, slots: std::ops::RangeInclusive<Slot>) {
        for slot in slots {
            roots.classify(&ShredCheck {
                slot,
                fec_set_index: 0,
                root: Hash::new_from_array([7; 32]),
                chained_root: Hash::default(),
                last_in_slot: false,
            });
        }
    }

    /// Review 10 M1: under a lead clock 5,000 slots ahead of the root, a
    /// forger fills the tracker's 1,024 slots with one shred each, below its
    /// target. A signing leader's forged set for a slot with no room (2,000
    /// past the root, inside the window and the limit) is dropped by
    /// `admit`, never out of `poll`; another leader's shreds there pass. A
    /// held set whose slot loses its entry to lower slots stays held until
    /// its deadline, and is then dropped while the root is fresh, without
    /// demoting its leader (review 11 S1). To reach that deadline the
    /// ingest's root is moved alone (the tracker keeps the full table);
    /// `evicted_unsigned_slot_is_not_released_when_it_gets_room_back` moves
    /// both.
    #[test]
    fn full_tracker_does_not_pass_far_ahead_forgeries() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root_aged(root, t0, nominal * 5_000, nominal);
        let (signed, _) = make_slot_at(root + 10, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);

        // A forged set held for root + 1,100 while there is room.
        let (_, held) = make_slot_at(root + 1_100, &leader.identity, 1, 0, 81);
        assert!(
            ingest
                .admit(payloads(&held), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), held.len());

        // Lower slots take every entry; root + 1,100 loses its own.
        fill_tracker(&roots, root + 11..=root + 1_099);
        fill_tracker(&roots, root + 100..=root + 1_123);
        let target = root + 2_000;
        assert!(roots.tracks(target));
        assert!(target <= ingest.lead_limit(t0).unwrap());
        let (_, forged) = make_slot_at(target, &leader.identity, 1, 0, 82);
        assert_eq!(
            roots.classify_payloads(payloads(&forged).iter().map(|(p, _)| p.as_ref()))[0],
            Verdict::Untracked
        );
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, forged.len());
        // Re-examined (as after a verified shred of its slot), the held set
        // of root + 1,100 is untracked now, not decided: it stays held.
        ingest.dirty.insert(root + 1_100);
        assert!(ingest.poll(&context, &roots, t0).is_empty());
        assert_eq!(ingest.num_held(), held.len());
        assert!(
            ingest
                .poll(&context, &roots, t0 + Duration::from_secs(60))
                .is_empty()
        );
        // A signature for the slot with no room is not even reassembled.
        assert!(!roots.has_room(root + 1_100));

        // Past its deadline, with a root seen 355 slots earlier (fresh):
        // dropped, not released; the leader is not demoted, so its next
        // forged set for the target is still dropped.
        let seen = t0 + nominal * 1_100;
        ingest.set_root(root + 1_000, seen);
        let late = seen + nominal * 355;
        assert!(ingest.poll(&context, &roots, late).is_empty());
        assert_eq!(ingest.num_held(), 0);
        let stats = ingest.take_stats();
        assert_eq!(
            (
                stats.num_dropped_ahead,
                stats.num_hold_expired,
                stats.num_hold_stale
            ),
            (held.len(), 0, 0)
        );
        let (_, forged) = make_slot_at(target, &leader.identity, 1, 0, 83);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, late)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, forged.len());

        // A leader that does not sign: passes as before.
        let other = Leader::new();
        let (unsigned, _) = make_slot_at(target, &other.identity, 1, 0, 9_999);
        assert_eq!(
            ingest
                .admit(payloads(&unsigned[0]), &Context(&other), &roots, t0)
                .len(),
            unsigned[0].len()
        );
    }

    /// Review 12 S1 (a): a held forged set of a slot with no recorded
    /// signature, evicted, whose leader's signature is then skipped for no
    /// room; the node and the tracker move their root together to five
    /// slots below it, so the slot has room again at its deadline. The set
    /// is dropped (the root is fresh), not released, and its leader is still
    /// known to sign.
    #[test]
    fn evicted_unsigned_slot_is_not_released_when_it_gets_room_back() {
        let leader = Leader::new();
        let context = Context(&leader);
        let pubkey = context.leader(0).unwrap();
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root_aged(root, t0, nominal * 2_000, nominal);
        let (signed, _) = make_slot_at(root + 10, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);

        let slot = root + 1_100;
        let (real, forged) = make_slot_at(slot, &leader.identity, 1, 0, 84);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), forged.len());
        fill_tracker(&roots, root + 11..=root + 1_099);
        assert!(!roots.has_room(slot));
        // The leader's signature for the slot: skipped, not reassembled.
        deliver_at(
            &mut ingest,
            leader.signature(&real[0]),
            &context,
            &roots,
            t0,
        );
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_verified, 0);
        assert!(stats.num_signature_packets_no_room > 0);

        // Both roots move to five slots below it: the slot has room again.
        let seen = t0 + nominal * 1_095;
        roots.set_root(root + 1_095, true);
        ingest.set_root(root + 1_095, seen);
        assert!(roots.has_room(slot));
        let late = seen + nominal * 6 + STALE_TIMEOUT + nominal;
        assert!(ingest.poll(&context, &roots, late).is_empty());
        assert_eq!(ingest.num_held(), 0);
        let stats = ingest.take_stats();
        assert_eq!(
            (
                stats.num_dropped_ahead,
                stats.num_hold_expired,
                stats.num_hold_stale
            ),
            (forged.len(), 0, 0)
        );
        assert!(ingest.signing_leaders.contains_key(&pubkey));
    }

    /// Review 13 S1: the slot's signature is skipped for no room while this
    /// node has no state for it (nothing held yet); the node and the tracker
    /// then move their root to five slots below it, so the slot has room, and
    /// only then a forged set arrives and is held. At its deadline it is
    /// dropped (the slot is in the range seen untracked), not released, and
    /// its leader is still known to sign.
    #[test]
    fn forged_set_after_room_comes_back_is_not_released() {
        let leader = Leader::new();
        let context = Context(&leader);
        let pubkey = context.leader(0).unwrap();
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root_aged(root, t0, nominal * 2_000, nominal);
        let (signed, _) = make_slot_at(root + 10, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);

        let slot = root + 1_100;
        fill_tracker(&roots, root + 11..=root + 1_099);
        assert!(!roots.has_room(slot));
        let (real, forged) = make_slot_at(slot, &leader.identity, 1, 0, 86);
        deliver_at(
            &mut ingest,
            leader.signature(&real[0]),
            &context,
            &roots,
            t0,
        );
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_verified, 0);
        assert!(stats.num_signature_packets_no_room > 0);
        assert!(!ingest.slots.contains_key(&slot));

        let seen = t0 + nominal * 1_095;
        roots.set_root(root + 1_095, true);
        ingest.set_root(root + 1_095, seen);
        assert!(roots.has_room(slot));
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, seen)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), forged.len());
        let late = seen + nominal * 6 + STALE_TIMEOUT + nominal;
        assert!(ingest.poll(&context, &roots, late).is_empty());
        assert_eq!(ingest.num_held(), 0);
        let stats = ingest.take_stats();
        assert_eq!(
            (
                stats.num_dropped_ahead,
                stats.num_hold_expired,
                stats.num_hold_stale
            ),
            (forged.len(), 0, 0)
        );
        assert!(ingest.signing_leaders.contains_key(&pubkey));

        // A root past the range's top clears it.
        ingest.set_root(slot, late);
        assert_eq!(ingest.untracked_slots, None);
    }

    /// Review 14 nit: the untracked rule covers exactly the range. An
    /// unsigned slot of a known signing leader just above the range's top
    /// takes the timeout path at its deadline (released, the leader
    /// demoted); the same slot inside the range is dropped, the leader kept.
    #[test]
    fn untracked_range_bounds_the_rule() {
        let leader = Leader::new();
        let context = Context(&leader);
        let pubkey = context.leader(0).unwrap();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        let (signed, _) = make_slot_at(root + 1, &leader.identity, 1, 0, 9_999);
        let (_, forged) = make_slot_at(root + 3, &leader.identity, 1, 0, 88);
        for (range, released) in [((root + 2, root + 2), true), ((root + 2, root + 3), false)] {
            let roots = active_roots();
            let mut ingest = FecSignatureIngest::default();
            let t0 = Instant::now();
            ingest.set_root(root, t0);
            deliver_at(
                &mut ingest,
                leader.signature(&signed[0]),
                &context,
                &roots,
                t0,
            );
            assert!(
                ingest
                    .admit(payloads(&forged), &context, &roots, t0)
                    .is_empty()
            );
            assert_eq!(ingest.num_held(), forged.len());
            ingest.untracked_slots = Some(range);
            let late = t0 + nominal * 4 + STALE_TIMEOUT + nominal;
            let out = ingest.poll(&context, &roots, late);
            let stats = ingest.take_stats();
            if released {
                assert_eq!(out.len(), forged.len());
                assert_eq!(stats.num_dropped_ahead, 0);
                assert!(!ingest.signing_leaders.contains_key(&pubkey));
            } else {
                assert!(out.is_empty());
                assert_eq!(stats.num_dropped_ahead, forged.len());
                assert!(ingest.signing_leaders.contains_key(&pubkey));
            }
        }
    }

    /// Review 12 S1 (b): the case the review 11 rule serves. A slot with a
    /// recorded signature for its first set, a forged later set held, the
    /// slot evicted: past the set's deadline (the first signature, a slot
    /// and a second), with a fresh root, the set is dropped.
    #[test]
    fn evicted_signed_slot_drops_its_held_set_at_the_deadline() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root_aged(root, t0, nominal * 2_000, nominal);
        let slot = root + 1_100;
        let (sets, forged) = make_slot_at(slot, &leader.identity, 11, 10, 85);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);
        assert!(
            ingest
                .admit(payloads(&forged), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), forged.len());
        fill_tracker(&roots, root + 1..=root + 1_099);
        assert!(!roots.has_room(slot));
        let late = t0 + nominal + UNREACHED_TIMEOUT + nominal;
        assert!(ingest.poll(&context, &roots, late).is_empty());
        assert_eq!(ingest.num_held(), 0);
        assert_eq!(ingest.take_stats().num_dropped_ahead, forged.len());
    }

    /// Review 10 M2: after more than [`FRESH_ROOT_SLOTS`] nominal slots with
    /// no new root (no finalization: every node is that far behind, and
    /// nothing could repair the shreds), a signing leader's turbine shreds
    /// for a slot past the tracked window pass instead of being dropped, so
    /// its block can propagate and be notarized. A new root makes the drop
    /// apply again.
    #[test]
    fn stale_root_lets_untracked_slots_through() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let nominal = context.slot_duration();
        let root = SLOT - 1;
        ingest.set_root(root, t0);
        let (signed, _) = make_slot_at(root + 1, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);

        let now = t0 + nominal * 4_200;
        let current = root + 4_200;
        assert!(!roots.tracks(current));
        assert!(current <= ingest.lead_limit(now).unwrap());
        let (sets, _) = make_slot_at(current, &leader.identity, 1, 0, 9_999);
        assert_eq!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, now)
                .len(),
            sets[0].len()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, 0);

        // Fresh only up to FRESH_ROOT_SLOTS nominal slots after the root (a
        // lead clock 4,000 slots ahead keeps root + 4,100 inside the limit).
        let mut ingest = FecSignatureIngest::default();
        ingest.set_root_aged(root, t0, nominal * 4_000, nominal);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        let before = t0 + nominal * (FRESH_ROOT_SLOTS - 1);
        let (sets, _) = make_slot_at(root + 4_100, &leader.identity, 1, 0, 9_999);
        assert!(root + 4_100 <= ingest.lead_limit(before).unwrap());
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, before)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, sets[0].len());

        // A new root: fresh again, the drop applies.
        let mut ingest = FecSignatureIngest::default();
        ingest.set_root(root, t0);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        ingest.set_root(root + 1, now);
        let (sets, _) = make_slot_at(current + 1, &leader.identity, 1, 0, 9_999);
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, now)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, sets[0].len());

        // Review 11 nit: a slot with no room in a full table (the case a
        // stalled cluster reaches first), at the boundary: dropped one slot
        // before FRESH_ROOT_SLOTS, passed at it.
        let roots = active_roots();
        fill_tracker(&roots, root + 1..=root + 1_024);
        let mut ingest = FecSignatureIngest::default();
        ingest.set_root_aged(root, t0, nominal * 1_000, nominal);
        let (signed, _) = make_slot_at(root + 2, &leader.identity, 1, 0, 9_999);
        deliver_at(
            &mut ingest,
            leader.signature(&signed[0]),
            &context,
            &roots,
            t0,
        );
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);
        let no_room = root + 1_100;
        assert!(roots.tracks(no_room) && !roots.has_room(no_room));
        let (sets, _) = make_slot_at(no_room, &leader.identity, 1, 0, 9_999);
        let fresh = t0 + nominal * (FRESH_ROOT_SLOTS - 1);
        assert!(no_room <= ingest.lead_limit(fresh).unwrap());
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, fresh)
                .is_empty()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, sets[0].len());
        let stale = t0 + nominal * FRESH_ROOT_SLOTS;
        assert_eq!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, stale)
                .len(),
            sets[0].len()
        );
        assert_eq!(ingest.take_stats().num_dropped_ahead, 0);
    }

    /// Review 7 M2: with the lead clock 20 slots ahead of the slot being
    /// received, 8,192 partial signatures for slots near the clock do not
    /// keep the current slot's signature from verifying.
    #[test]
    fn reassembly_flood_near_a_drifted_clock() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        ingest.set_root(SLOT - 1, t0);
        let now = t0 + Duration::from_millis(200) * 21;
        let first = garbage(SLOT, 0, 0).swap_remove(0);
        let partial = |slot: Slot, fec_set_index: u32| -> Bytes {
            let mut packet = first.to_vec();
            packet[8..16].copy_from_slice(&slot.to_le_bytes());
            packet[16..20].copy_from_slice(&fec_set_index.to_le_bytes());
            Bytes::from(packet)
        };
        let flood: Vec<Bytes> = (20..28)
            .flat_map(|ahead| (0..1_024u32).map(move |k| partial(SLOT + ahead, 32 * k)))
            .collect();
        ingest.on_packets(flood, &context, &roots, now);
        assert_eq!(ingest.reassemblies.len(), MAX_REASSEMBLIES);
        assert_eq!(ingest.present_slot(now), Some(SLOT + 20));
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&sets[0]),
                &context,
                &roots,
                now
            ),
            6
        );
        assert_eq!(roots.verified_root(SLOT, 0), sets[0][0].merkle_root().ok());
        assert_eq!(ingest.take_stats().num_signatures_refused, 0);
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
        ingest.on_packets(leader.signature(&sets[0]), &context, &roots, Instant::now());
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
        ingest.on_packets(leader.signature(&sets[1]), &context, &roots, Instant::now());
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
                .on_packets(packets, &Context(&leader), &roots, Instant::now())
                .is_empty()
        );
        let forged = data_tree(impostor.clone());
        assert!(
            ingest
                .on_packets(forged, &Context(&leader), &roots, Instant::now())
                .is_empty()
        );
        // The schedule names another leader.
        let other = Leader::new();
        assert!(
            ingest
                .on_packets(
                    data_tree(leader.signature(&sets[0])),
                    &Context(&other),
                    &roots,
                    Instant::now()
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
                    &roots,
                    Instant::now()
                )
                .len(),
            3
        );
        assert!(
            ingest
                .on_packets(
                    code_tree(impostor.clone()),
                    &Context(&leader),
                    &roots,
                    Instant::now()
                )
                .is_empty()
        );
        assert_eq!(
            ingest
                .on_packets(
                    code_tree(leader.signature(&sets[0])),
                    &Context(&leader),
                    &roots,
                    Instant::now()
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
                .on_packets(
                    leader.signature(&sets[0]),
                    &Context(&leader),
                    &inactive,
                    Instant::now()
                )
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

    /// A signature by `signer` for `SLOT`, FEC set `fec_set_index`, root
    /// `[root; 32]`, naming `leader`, as a queue candidate (tree 0).
    fn candidate(
        signer: &MlDsaIdentityKeypair,
        leader: Pubkey,
        fec_set_index: u32,
        root: u8,
    ) -> Candidate {
        let signature =
            FecSetSignature::sign(signer, &GENESIS, SLOT, fec_set_index, [root; 32], leader);
        let packets: Vec<Bytes> = shred_path::packets(&signature, TREE_DATA)
            .into_iter()
            .map(Bytes::from)
            .collect();
        let digest = shred_path::parse(&packets[0]).unwrap().digest;
        Candidate {
            key: (SLOT, fec_set_index, [root; 32], digest, TREE_DATA),
            packets,
            signature,
            source: None,
            tier: 1,
        }
    }

    /// S7: copies of one junk signature (same bytes) fill the queue. Each
    /// verification of it no longer pops and re-queues every copy: the
    /// copies taken per batch count toward the per-call bound.
    #[test]
    fn s7_copies_of_one_junk_signature_are_bounded_per_call() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let copies = 400u64;
        let packets: Vec<Bytes> = (0..copies)
            .flat_map(|_| junk(leader.identity.pubkey(), SLOT, 32, [1; 32], 7))
            .collect();
        let seq = ingest.pending_seq;
        ingest.on_packets(packets, &context, &roots, t0);
        let queued = ingest.pending_seq.wrapping_sub(seq);
        let stats = ingest.take_stats();
        // At most the per-call budget of verifications ran.
        assert!(stats.num_signatures_invalid <= MAX_VERIFICATIONS_PER_CALL);
        assert!(stats.num_signatures_invalid > 0);
        // Each copy queued once, then at most the bounded re-queues (it was
        // one re-queue of every copy per verification).
        assert!(queued >= copies, "{queued}");
        let requeued = queued - copies;
        assert!(
            requeued <= (MAX_VERIFICATIONS_PER_CALL * MAX_VERIFICATIONS_PER_CALL) as u64,
            "{requeued}"
        );
    }

    /// External audit M7, R2-M5: only ML-DSA verifications that ran count as
    /// failures, per (set, root). Junk that does not decode, or names another
    /// leader, is dropped before the queue (no verify, no failure counted),
    /// so it cannot push the leader's signature for that set to the last
    /// class; failures for one root do not demote another root of the set.
    #[test]
    fn only_real_verify_failures_count_against_a_set() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let t0 = Instant::now();
        // Garbage that does not decode for its header, and impostor
        // signatures naming another leader: dropped, nothing counted.
        let mut dropped: Vec<Bytes> = (0..6u8).flat_map(|v| garbage(SLOT, 32, v)).collect();
        for root in 0..6u8 {
            dropped.extend(candidate(&impostor, Pubkey::new_unique(), 32, root).packets);
        }
        assert_eq!(deliver_at(&mut ingest, dropped, &context, &roots, t0), 0);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_invalid, 12);
        assert_eq!(stats.num_signatures_verified, 0);
        assert!(ingest.pending.is_empty());
        assert!(
            ingest
                .slots
                .get(&SLOT)
                .is_none_or(|state| state.invalid.is_empty())
        );
        assert_eq!(ingest.priority(SLOT, 32, &[1; 32], 1), 1);
        // Impostor signatures naming the right leader: verified, failed,
        // counted for their root only.
        // Distinct bytes per signature (another digest each), so each is
        // verified (review r1 SF2).
        let pubkey = leader.identity.pubkey();
        let real: Vec<Bytes> = (0..MAX_INVALID_PER_SET as u16)
            .flat_map(|v| junk(pubkey, SLOT, 32, [1; 32], v))
            .collect();
        assert_eq!(deliver_at(&mut ingest, real, &context, &roots, t0), 0);
        assert_eq!(
            ingest.take_stats().num_signatures_invalid,
            MAX_INVALID_PER_SET as usize
        );
        assert_eq!(
            ingest.slots[&SLOT].invalid.get(&(32, 1, Some([1; 32]))),
            Some(&MAX_INVALID_PER_SET)
        );
        // Root 1 is demoted (no held shreds: class 3), root 2 is not.
        assert_eq!(ingest.priority(SLOT, 32, &[1; 32], 1), 3);
        assert_eq!(
            ingest.slots[&SLOT].invalid.get(&(32, 1, Some([2; 32]))),
            None
        );
        assert_eq!(ingest.priority(SLOT, 32, &[2; 32], 1), 1);
        // Review r1 SF1: past `MAX_INVALID_ROOTS_PER_SET` roots of a set,
        // failures of further roots share one count.
        let extra = 4u16;
        let fresh: Vec<Bytes> = (0..MAX_INVALID_ROOTS_PER_SET as u16 + extra)
            .flat_map(|v| junk(pubkey, SLOT, 64, [v as u8 + 100; 32], v))
            .collect();
        assert_eq!(deliver_at(&mut ingest, fresh, &context, &roots, t0), 0);
        let state = &ingest.slots[&SLOT];
        assert_eq!(
            state
                .invalid
                .keys()
                .filter(|(index, _, root)| *index == 64 && root.is_some())
                .count(),
            MAX_INVALID_ROOTS_PER_SET
        );
        assert_eq!(state.invalid.get(&(64, 1, None)), Some(&u32::from(extra)));
    }

    /// Review r1 MF1 (external audit M7, R2-M5): while the queue has room
    /// nothing is refused, however many one FEC set has queued. A full queue
    /// gives up the worst of a set holding more than `MAX_PENDING_PER_SET`
    /// for another set's newcomer of no worse class; a set at the bound
    /// grows only by giving up its own worst, for a better newcomer.
    #[test]
    fn per_set_bound_applies_only_to_a_full_queue() {
        let leader = Leader::new();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let mut ingest = FecSignatureIngest::default();
        let pubkey = leader.identity.pubkey();
        let base = candidate(&impostor, pubkey, 64, 0);
        // Queue entries only (no verification): the same bytes under
        // another key.
        let fake = |fec_set_index: u32, n: u32| {
            let mut root = [0; 32];
            root[..4].copy_from_slice(&n.to_le_bytes());
            Candidate {
                key: (SLOT, fec_set_index, root, base.key.3, TREE_DATA),
                packets: base.packets.clone(),
                signature: base.signature.clone(),
                source: None,
                tier: 1,
            }
        };
        // Set 64 is not the next expected set (0): class 1. All queued.
        for n in 0..MAX_PENDING_PER_SET as u32 + 4 {
            ingest.queue_candidate(fake(64, n));
        }
        assert_eq!(ingest.pending.len(), MAX_PENDING_PER_SET + 4);
        assert_eq!(ingest.take_stats().num_signatures_refused, 0);
        // Fill the queue with set 64.
        for n in MAX_PENDING_PER_SET as u32 + 4..MAX_PENDING_VERIFICATIONS as u32 {
            ingest.queue_candidate(fake(64, n));
        }
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        // Another set's newcomer of the same class takes set 64's worst.
        ingest.queue_candidate(fake(96, 0));
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        assert_eq!(ingest.pending_per_set[&(SLOT, 96)].len(), 1);
        assert_eq!(
            ingest.pending_per_set[&(SLOT, 64)].len(),
            MAX_PENDING_VERIFICATIONS - 1
        );
        // A newcomer of set 64 itself (no better than its worst): refused.
        ingest.queue_candidate(fake(64, 99_999));
        assert_eq!(
            ingest.pending_per_set[&(SLOT, 64)].len(),
            MAX_PENDING_VERIFICATIONS - 1
        );
        // The next expected set (class 0) gets in too.
        ingest.queue_candidate(fake(0, 0));
        assert_eq!(ingest.pending_per_set[&(SLOT, 0)].len(), 1);
        assert_eq!(ingest.pending.first_key_value().unwrap().0.class, 0);
        assert_eq!(ingest.take_stats().num_signatures_refused, 3);
        // The indexes follow removals.
        let sizes: usize = ingest.pending_set_sizes.iter().map(|(n, _)| n).sum();
        assert_eq!(sizes, ingest.pending.len());
        while ingest.next_pending().is_some() {}
        assert!(ingest.pending_per_set.is_empty());
        assert!(ingest.pending_set_sizes.is_empty());
    }

    /// Review r2 SF1: a full queue gives up a worse class before any
    /// per-set rule: (A) a newcomer of a set with `MAX_PENDING_PER_SET`
    /// queued is not refused while a worse class is queued, and (B) a
    /// crowded set's latest signature is not evicted for another set's
    /// newcomer while a worse class is queued.
    #[test]
    fn full_queue_gives_up_a_worse_class_first() {
        let leader = Leader::new();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let pubkey = leader.identity.pubkey();
        let base = candidate(&impostor, pubkey, 64, 0);
        let fake = |slot: Slot, fec_set_index: u32, n: u32| {
            let mut root = [0; 32];
            root[..4].copy_from_slice(&n.to_le_bytes());
            Candidate {
                key: (slot, fec_set_index, root, base.key.3, TREE_DATA),
                packets: base.packets.clone(),
                signature: base.signature.clone(),
                source: None,
                tier: 1,
            }
        };
        let fill = |class_0_in_set_0: usize| {
            let mut ingest = FecSignatureIngest::default();
            let class_1 = MAX_PENDING_VERIFICATIONS - class_0_in_set_0;
            for n in 0..class_1 as u32 {
                // Sets other than the next expected (0): class 1, at most
                // `MAX_PENDING_PER_SET` per set, so set 0 below is the most
                // crowded once it has one more (review r2 follow-up N1).
                let fec_set_index = 1_000 + n / MAX_PENDING_PER_SET as u32;
                ingest.queue_candidate(fake(SLOT, fec_set_index, n));
            }
            for n in 0..class_0_in_set_0 as u32 {
                ingest.queue_candidate(fake(SLOT, 0, n));
            }
            assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
            assert_eq!(ingest.take_stats().num_signatures_refused, 0);
            ingest
        };
        // A: 8 class 0 entries of set 0, then the leader's (class 0).
        let mut ingest = fill(MAX_PENDING_PER_SET);
        let leaders = fake(SLOT, 0, 1_000);
        let leaders_root = leaders.key.2;
        ingest.queue_candidate(leaders);
        assert_eq!(
            ingest.pending_per_set[&(SLOT, 0)].len(),
            MAX_PENDING_PER_SET + 1
        );
        assert!(ingest.pending.values().any(|c| c.key.2 == leaders_root));
        let class_1 = |ingest: &FecSignatureIngest| {
            ingest
                .pending
                .keys()
                .filter(|entry| entry.class == 1)
                .count()
        };
        assert_eq!(
            class_1(&ingest),
            MAX_PENDING_VERIFICATIONS - MAX_PENDING_PER_SET - 1
        );
        assert_eq!(
            ingest.pending_set_sizes.last().unwrap(),
            &(MAX_PENDING_PER_SET + 1, (SLOT, 0))
        );
        // B: then a class 0 newcomer of another slot's set 0: set 0 of SLOT
        // (the most crowded, 9) keeps its latest, the leader's; a class 1
        // entry goes instead.
        ingest.queue_candidate(fake(SLOT + 1, 0, 0));
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        assert!(ingest.pending.values().any(|c| c.key.2 == leaders_root));
        assert_eq!(
            ingest.pending_per_set[&(SLOT, 0)].len(),
            MAX_PENDING_PER_SET + 1
        );
        assert_eq!(ingest.pending_per_set[&(SLOT + 1, 0)].len(), 1);
        assert_eq!(
            class_1(&ingest),
            MAX_PENDING_VERIFICATIONS - MAX_PENDING_PER_SET - 2
        );
        assert_eq!(ingest.take_stats().num_signatures_refused, 2);
        // With no worse class queued, the per-set rules apply: set 0 of
        // SLOT (the whole queue) gives up its worst for another set's
        // newcomer.
        let mut ingest = fill(MAX_PENDING_VERIFICATIONS);
        ingest.queue_candidate(fake(SLOT + 1, 0, 0));
        assert_eq!(
            ingest.pending_per_set[&(SLOT, 0)].len(),
            MAX_PENDING_VERIFICATIONS - 1
        );
        // ... and a newcomer of that set is refused.
        ingest.queue_candidate(fake(SLOT, 0, 99_999));
        assert_eq!(
            ingest.pending_per_set[&(SLOT, 0)].len(),
            MAX_PENDING_VERIFICATIONS - 1
        );
        assert_eq!(ingest.take_stats().num_signatures_refused, 2);
    }

    /// External audit M7, R2-M5: a queued signature's class is taken again
    /// when it leaves the queue: failures for its root since it was queued
    /// put it behind signatures of other sets.
    #[test]
    fn class_is_taken_again_at_dequeue() {
        let leader = Leader::new();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let mut ingest = FecSignatureIngest::default();
        let pubkey = leader.identity.pubkey();
        // Set 0, root 1: class 0 (next expected); set 64: class 1.
        ingest.queue_candidate(candidate(&impostor, pubkey, 0, 1));
        ingest.queue_candidate(candidate(&impostor, pubkey, 64, 2));
        ingest
            .slots
            .entry(SLOT)
            .or_default()
            .invalid
            .insert((0, 1, Some([1; 32])), MAX_INVALID_PER_SET);
        let first = ingest.next_pending().unwrap();
        assert_eq!((first.key.1, first.key.2), (64, [2; 32]));
        let second = ingest.next_pending().unwrap();
        assert_eq!((second.key.1, second.key.2), (0, [1; 32]));
        assert!(ingest.next_pending().is_none());
    }

    /// External audit I8: a verified signature whose root the tracker
    /// ignores is not remembered as verified, so a later copy is verified
    /// and recorded instead of relayed unrecorded.
    #[test]
    fn ignored_record_is_not_remembered() {
        let leader = Leader::new();
        let mut ingest = FecSignatureIngest::default();
        let c = candidate(&leader.key, leader.identity.pubkey(), 0, 1);
        let id = (SLOT, 0, [1; 32], c.key.3);
        // Not active: every record is ignored.
        let inactive = MlDsaFecRoots::default();
        assert!(matches!(
            ingest.on_verified(&c, &inactive, Instant::now()),
            Outcome::Ignored
        ));
        assert!(!ingest.verified.contains(&id));
        let roots = active_roots();
        assert!(matches!(
            ingest.on_verified(&c, &roots, Instant::now()),
            Outcome::Relay
        ));
        assert!(ingest.verified.contains(&id));
        assert_eq!(
            roots.verified_root(SLOT, 0),
            Some(Hash::new_from_array([1; 32]))
        );
    }

    /// External audit L11: with a verify pool the results are the same as
    /// inline: the honest signature of a held set and a flood of failing
    /// ones, verified in batches on the pool.
    #[test]
    fn verify_pool_gives_the_same_results() {
        let leader = Leader::new();
        let context = Context(&leader);
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let mut results = vec![];
        for pool in [false, true] {
            let roots = active_roots();
            let mut ingest = FecSignatureIngest::default();
            if pool {
                ingest.set_verify_pool(Arc::new(
                    rayon::ThreadPoolBuilder::new()
                        .num_threads(2)
                        .build()
                        .unwrap(),
                ));
            }
            let t0 = Instant::now();
            deliver_at(
                &mut ingest,
                leader.signature(&sets[0]),
                &context,
                &roots,
                t0,
            );
            ingest.admit(payloads(&sets[0]), &context, &roots, t0);
            assert!(
                ingest
                    .admit(payloads(&sets[1]), &context, &roots, t0)
                    .is_empty()
            );
            let mut packets: Vec<Bytes> = (0..40u32)
                .flat_map(|i| {
                    candidate(&impostor, leader.identity.pubkey(), 64 + 32 * i, 1).packets
                })
                .collect();
            packets.extend(leader.signature(&sets[1]));
            let relayed = ingest.on_packets(packets, &context, &roots, t0).len();
            while !ingest.pending.is_empty() {
                ingest.on_packets([], &context, &roots, t0);
            }
            let stats = ingest.take_stats();
            assert_eq!(
                roots.verified_root(SLOT, sets[1][0].fec_set_index()),
                sets[1][0].merkle_root().ok()
            );
            results.push((
                relayed,
                stats.num_signatures_invalid,
                ingest.poll(&context, &roots, t0).len(),
            ));
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0].1, 40);
    }

    /// The leader's signature over `set` as queue candidates, one per tree
    /// (no verification).
    fn honest_candidates(leader: &Leader, set: &[Shred]) -> Vec<Candidate> {
        let packets = leader.signature(set);
        packets
            .chunks(packets.len() / 2)
            .map(candidate_of)
            .collect()
    }

    /// The queue candidate of one signature's packets in one tree.
    fn candidate_of(packets: &[Bytes]) -> Candidate {
        let (slot, fec_set_index, root, tree) = shred_path::peek(&packets[0]).unwrap();
        let digest = shred_path::parse(&packets[0]).unwrap().digest;
        Candidate {
            key: (slot, fec_set_index, root, digest, tree),
            packets: packets.to_vec(),
            signature: decode_signature(&(slot, fec_set_index, root, digest, tree), packets)
                .unwrap(),
            source: None,
            tier: 1,
        }
    }

    /// Queue entries only: `base`'s bytes under the key of FEC set
    /// `fec_set_index` and a root made from `n`.
    fn fake_of(base: &Candidate, fec_set_index: u32, n: u32) -> Candidate {
        let mut root = [0; 32];
        root[..4].copy_from_slice(&n.to_le_bytes());
        Candidate {
            key: (SLOT, fec_set_index, root, base.key.3, TREE_DATA),
            packets: base.packets.clone(),
            signature: base.signature.clone(),
            source: None,
            tier: 1,
        }
    }

    /// A committee in which `leader` is anchored and staked but has no key
    /// (its binding has not arrived: review r1 S2).
    fn anchored_unkeyed(leader: &Leader) -> Committee {
        let id = leader.identity.pubkey();
        let vote = Pubkey::new_unique();
        let mut cache = x1_mldsa_identity::MlDsaIdentityCache::new();
        cache.set_onchain_anchors(HashMap::from([(
            id,
            vec![AnchoredKey {
                vote_account: vote,
                level: leader.key.level().as_u8(),
                commitment: anchor::anchor_commitment(&leader.key, &id, &vote),
            }],
        )]));
        let committee = Committee::from_identity_cache([(id, 100)], &cache);
        assert!(committee.is_anchored(&id) && committee.get(&id).is_none());
        committee
    }

    /// SIGAUDIT GD6: a leader that must sign, with its key here from slot
    /// `keyed_from` on, and before it anchored without a key (its binding
    /// has not arrived yet) or, `unanchored`, not anchored at all.
    struct KeylessContext<'a> {
        leader: &'a Leader,
        keyed_from: std::cell::Cell<Slot>,
        unkeyed: Arc<Committee>,
    }

    impl<'a> KeylessContext<'a> {
        fn new(leader: &'a Leader) -> Self {
            Self {
                leader,
                keyed_from: std::cell::Cell::new(Slot::MAX),
                unkeyed: Arc::new(anchored_unkeyed(leader)),
            }
        }

        fn unanchored(leader: &'a Leader) -> Self {
            Self {
                leader,
                keyed_from: std::cell::Cell::new(Slot::MAX),
                unkeyed: Arc::new(Committee::new(100)),
            }
        }
    }

    impl FecIngestContext for KeylessContext<'_> {
        fn leader(&self, _: Slot) -> Option<Pubkey> {
            Some(self.leader.identity.pubkey())
        }
        fn committee(&self, slot: Slot) -> Option<Arc<Committee>> {
            Some(if slot >= self.keyed_from.get() {
                self.leader.committee.clone()
            } else {
                self.unkeyed.clone()
            })
        }
        fn genesis_hash(&self) -> [u8; 32] {
            GENESIS
        }
        fn slot_duration(&self) -> Duration {
            Duration::from_millis(200)
        }
        fn leader_required(&self, _: Slot) -> bool {
            true
        }
    }

    /// Artifact T4 (GD6): the leader's signature that arrives before this
    /// node has its key is not counted as a failure nor lost: it is parked,
    /// and verified once the key is known (looked for every
    /// `KEY_RECHECK_INTERVAL`), which releases the held set and relays the
    /// signature. Without GD6 it is a failure, as before.
    #[test]
    fn keyless_signature_is_verified_once_the_key_arrives() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let context = KeylessContext::new(&leader);
        let t0 = Instant::now();

        // Without GD6: a failure, nothing parked.
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        let stats = ingest.take_stats();
        assert!(stats.num_signatures_invalid > 0);
        assert_eq!(stats.num_signatures_parked_keyless, 0);
        assert_eq!(ingest.num_parked(), 0);

        // Review r1 S2: under GD6, a leader that is not anchored never gets
        // a key: a signature naming it fails, as before, and is not parked.
        let roots = active_roots();
        roots.set_required(true);
        let unanchored = KeylessContext::unanchored(&leader);
        let mut ingest = FecSignatureIngest::default();
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &unanchored,
            &roots,
            t0,
        );
        let stats = ingest.take_stats();
        assert!(stats.num_signatures_invalid > 0);
        assert_eq!(stats.num_signatures_parked_keyless, 0);
        assert_eq!(ingest.num_parked(), 0);

        let mut ingest = FecSignatureIngest::default();
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&sets[0]),
                &context,
                &roots,
                t0
            ),
            0
        );
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_invalid, 0);
        assert_eq!(stats.num_signatures_parked_keyless, 2);
        assert_eq!(ingest.num_parked(), 2);
        assert!(ingest.has_work());
        assert!(
            ingest
                .slots
                .get(&SLOT)
                .is_none_or(|state| state.invalid.is_empty())
        );
        assert_eq!(roots.verified_root(SLOT, 0), None);
        // Still no key: nothing verified, the set stays held.
        assert!(ingest.on_packets([], &context, &roots, t0).is_empty());
        assert!(ingest.poll(&context, &roots, t0).is_empty());
        assert_eq!(ingest.num_held(), sets[0].len());
        // The key arrives (the committee is rebuilt with the binding): not
        // looked for again before the interval, then verified.
        context.keyed_from.set(0);
        let soon = t0 + KEY_RECHECK_INTERVAL / 2;
        assert!(ingest.on_packets([], &context, &roots, soon).is_empty());
        assert_eq!(ingest.num_parked(), 2);
        let later = t0 + KEY_RECHECK_INTERVAL;
        assert_eq!(
            ingest.next_deadline().map(|deadline| deadline <= later),
            Some(true)
        );
        let mut relayed = ingest.on_packets([], &context, &roots, later).len();
        while !ingest.pending.is_empty() {
            relayed += ingest.on_packets([], &context, &roots, later).len();
        }
        assert_eq!(relayed, 6);
        assert_eq!(ingest.num_parked(), 0);
        assert_eq!(roots.verified_root(SLOT, 0), sets[0][0].merkle_root().ok());
        assert_eq!(ingest.poll(&context, &roots, later).len(), sets[0].len());
        assert_eq!(ingest.num_held(), 0);
        assert!(!ingest.has_work());
        assert_eq!(ingest.take_stats().num_signatures_promoted, 2);
    }

    /// PR4 e2e S8: a context whose committee is published during the test,
    /// with the production GD6 rule (`x1_fec_leader_required`).
    struct PublishingContext<'a> {
        leader: &'a Leader,
        committee: std::cell::RefCell<Option<Arc<Committee>>>,
    }

    impl FecIngestContext for PublishingContext<'_> {
        fn leader(&self, _: Slot) -> Option<Pubkey> {
            Some(self.leader.identity.pubkey())
        }
        fn committee(&self, _: Slot) -> Option<Arc<Committee>> {
            self.committee.borrow().clone()
        }
        fn genesis_hash(&self) -> [u8; 32] {
            GENESIS
        }
        fn slot_duration(&self) -> Duration {
            Duration::from_millis(200)
        }
        fn leader_required(&self, slot: Slot) -> bool {
            crate::sigverify_shreds::x1_fec_leader_required(
                true,
                self.leader(slot),
                self.committee(slot).as_deref(),
            )
        }
    }

    /// PR4 e2e S8 (doc 06 §8): under GD6 a known leader is held while no
    /// committee of its epoch is published here (fail closed, not passed on
    /// Ed25519 alone); its signature is parked and verified once the
    /// committee is published, which releases the set. The answer is not
    /// cached: a leader the published committee does not anchor passes from
    /// then on.
    #[test]
    fn required_known_leader_is_held_until_a_committee_is_published() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let roots = active_roots();
        roots.set_required(true);
        let t0 = Instant::now();

        // The committee anchors the leader once published.
        let context = PublishingContext {
            leader: &leader,
            committee: std::cell::RefCell::new(None),
        };
        let mut ingest = FecSignatureIngest::default();
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), sets[0].len());
        assert_eq!(
            ingest.slots.get(&SLOT).and_then(|state| state.required),
            None
        );
        assert_eq!(
            deliver_at(
                &mut ingest,
                leader.signature(&sets[0]),
                &context,
                &roots,
                t0
            ),
            0
        );
        assert_eq!(ingest.take_stats().num_signatures_parked_keyless, 2);
        assert!(ingest.poll(&context, &roots, t0).is_empty());
        assert_eq!(ingest.num_held(), sets[0].len());
        *context.committee.borrow_mut() = Some(leader.committee.clone());
        let later = t0 + KEY_RECHECK_INTERVAL;
        ingest.on_packets([], &context, &roots, later);
        while !ingest.pending.is_empty() {
            ingest.on_packets([], &context, &roots, later);
        }
        assert_eq!(roots.verified_root(SLOT, 0), sets[0][0].merkle_root().ok());
        assert_eq!(ingest.poll(&context, &roots, later).len(), sets[0].len());
        assert_eq!(ingest.num_held(), 0);

        // The published committee does not anchor the leader: the earlier
        // "required" did not stick, its next set passes at once.
        let roots = active_roots();
        roots.set_required(true);
        let context = PublishingContext {
            leader: &leader,
            committee: std::cell::RefCell::new(None),
        };
        let mut ingest = FecSignatureIngest::default();
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(
            ingest.slots.get(&SLOT).and_then(|state| state.required),
            None
        );
        *context.committee.borrow_mut() = Some(Arc::new(Committee::new(100)));
        assert_eq!(
            ingest.admit(payloads(&sets[1]), &context, &roots, t0).len(),
            sets[1].len()
        );
        assert_eq!(
            ingest.slots.get(&SLOT).and_then(|state| state.required),
            Some(false)
        );
    }

    /// Review r1 S1: junk for the root of a held set (readable in its shreds)
    /// sent before the leader's signature, while the key is missing here,
    /// does not keep it out of the parked store (a root with held shreds
    /// keeps `MAX_PARKED_PER_HELD_ROOT`); once the key arrives the root is
    /// verified. Past that bound the root keeps a random sample of that
    /// size.
    #[test]
    fn junk_for_a_held_root_does_not_keep_the_leaders_signature_out() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let context = KeylessContext::new(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let pubkey = leader.identity.pubkey();
        let root = sets[0][0].merkle_root().unwrap().to_bytes();
        let junk_for = |variants: std::ops::Range<u16>| -> Vec<Bytes> {
            variants
                .flat_map(|v| junk(pubkey, SLOT, 0, root, v))
                .collect()
        };
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        ingest.on_packets(junk_for(0..8), &context, &roots, t0);
        ingest.on_packets(leader.signature(&sets[0]), &context, &roots, t0);
        assert!(ingest.pending.is_empty());
        assert_eq!(ingest.parked_index[&(SLOT, 0, root)].entries.len(), 10);
        // The key arrives: the junk fails, the leader's verifies.
        context.keyed_from.set(0);
        let later = t0 + KEY_RECHECK_INTERVAL;
        let mut relayed = ingest.on_packets([], &context, &roots, later).len();
        while !ingest.pending.is_empty() {
            relayed += ingest.on_packets([], &context, &roots, later).len();
        }
        assert_eq!(relayed, 6);
        assert_eq!(
            roots.verified_root(SLOT, 0),
            Some(Hash::new_from_array(root))
        );
        assert_eq!(ingest.poll(&context, &roots, later).len(), sets[0].len());
        assert_eq!(ingest.take_stats().num_signatures_invalid, 8);

        // Over the bound: a sample of `MAX_PARKED_PER_HELD_ROOT` stays.
        let roots = active_roots();
        roots.set_required(true);
        let context = KeylessContext::new(&leader);
        let mut ingest = FecSignatureIngest::default();
        ingest.admit(payloads(&sets[0]), &context, &roots, t0);
        let extra = 8;
        ingest.on_packets(
            junk_for(0..(MAX_PARKED_PER_HELD_ROOT + extra) as u16),
            &context,
            &roots,
            t0,
        );
        let parked = &ingest.parked_index[&(SLOT, 0, root)];
        assert_eq!(parked.entries.len(), MAX_PARKED_PER_HELD_ROOT);
        assert_eq!(parked.arrivals, (MAX_PARKED_PER_HELD_ROOT + extra) as u64);
        assert_eq!(ingest.num_parked(), MAX_PARKED_PER_HELD_ROOT);
        assert_eq!(ingest.take_stats().num_parked_dropped, extra);
    }

    /// Review r2 S1: a root keeps its place (bound and eviction order) in
    /// the parked store after its hold ends (the set dropped at its
    /// deadline, before the late key): more than `MAX_PARKED_PER_ROOT` junk
    /// for it and a store filled with other roots do not push the leader's
    /// signature out, and once the key arrives the root is verified.
    #[test]
    fn parked_root_stays_protected_after_its_hold_ends() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let context = KeylessContext::new(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let pubkey = leader.identity.pubkey();
        let root = sets[0][0].merkle_root().unwrap().to_bytes();
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        ingest.on_packets(leader.signature(&sets[0]), &context, &roots, t0);
        assert_eq!(ingest.num_parked(), 2);
        // The hold ends: the set is dropped, never released.
        let late = t0 + STALE_TIMEOUT + Duration::from_secs(1);
        assert!(ingest.poll(&context, &roots, late).is_empty());
        assert_eq!(ingest.num_held(), 0);
        assert!(!ingest.held_root(SLOT, 0, &root));
        assert!(ingest.parked_index[&(SLOT, 0, root)].was_held);
        // Junk for the root (within the held bound, so all are kept), then
        // a store full of other roots.
        let junk_count = 20u16;
        let packets: Vec<Bytes> = (0..junk_count)
            .flat_map(|v| junk(pubkey, SLOT, 0, root, v))
            .collect();
        ingest.on_packets(packets, &context, &roots, late);
        assert_eq!(
            ingest.parked_index[&(SLOT, 0, root)].entries.len(),
            2 + usize::from(junk_count)
        );
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let base = candidate(&impostor, pubkey, 128, 0);
        for n in 0..MAX_PARKED as u32 {
            ingest.park(fake_of(&base, 128, n), true);
        }
        assert_eq!(ingest.num_parked(), MAX_PARKED);
        assert_eq!(
            ingest.parked_index[&(SLOT, 0, root)].entries.len(),
            2 + usize::from(junk_count)
        );
        // The key arrives: the root is verified.
        context.keyed_from.set(0);
        let later = late + KEY_RECHECK_INTERVAL;
        let mut relayed = ingest.on_packets([], &context, &roots, later).len();
        while !ingest.pending.is_empty() {
            relayed += ingest.on_packets([], &context, &roots, later).len();
        }
        assert_eq!(relayed, 6);
        assert_eq!(
            roots.verified_root(SLOT, 0),
            Some(Hash::new_from_array(root))
        );
    }

    /// Review r1 N3, r2 N2 and N3: parked signatures are dropped when the
    /// gate goes off (`drain_located`) and when GD6 goes off with the gate
    /// still on (`on_packets`); nothing is left waiting.
    #[test]
    fn parked_signatures_are_dropped_when_gd6_goes_off() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        let context = KeylessContext::new(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let t0 = Instant::now();
        for gd6_off in [false, true] {
            let mut ingest = FecSignatureIngest::default();
            ingest.on_packets(leader.signature(&sets[0]), &context, &roots, t0);
            assert_eq!(ingest.num_parked(), 2);
            assert!(ingest.has_work());
            if gd6_off {
                roots.set_required(false);
                ingest.on_packets([], &context, &roots, t0);
                roots.set_required(true);
            } else {
                assert!(ingest.drain_located().is_empty());
            }
            assert_eq!(ingest.num_parked(), 0);
            assert!(ingest.parked_index.is_empty() && ingest.parked_sizes.is_empty());
            assert_eq!(ingest.num_parked_keyless, 0);
            assert!(!ingest.has_work());
            assert_eq!(ingest.next_deadline(), None);
        }
    }

    /// Review r1 S3 (GD6): a signature without a key here is parked when it
    /// arrives (no place in the queue), and one already queued is parked
    /// without taking a place in the verification budget: 40 of them queued
    /// ahead of the leader's signature for a keyed slot do not delay it.
    #[test]
    fn keyless_signatures_take_no_verification_budget() {
        let leader = Leader::new();
        let context = KeylessContext::new(&leader);
        context.keyed_from.set(SLOT + 1);
        let roots = active_roots();
        roots.set_required(true);
        let pubkey = leader.identity.pubkey();
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        let junk_packets: Vec<Bytes> = (0..40u16)
            .flat_map(|v| junk(pubkey, SLOT, 0, [v as u8; 32], v))
            .collect();
        ingest.on_packets(junk_packets.clone(), &context, &roots, t0);
        assert!(ingest.pending.is_empty());
        assert_eq!(ingest.num_parked(), 40);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_parked_keyless, 40);
        assert_eq!(stats.num_signatures_invalid, 0);
        // Queued directly (as before the key went), then the leader's
        // signature for the next slot, which is keyed.
        let mut ingest = FecSignatureIngest {
            required: true,
            ..Default::default()
        };
        for packets in junk_packets.chunks(junk_packets.len() / 40) {
            ingest.queue_candidate(candidate_of(packets));
        }
        let (next, _) = make_slot_at(SLOT + 1, &leader.identity, 1, 0, 9_999);
        for candidate in honest_candidates(&leader, &next[0]) {
            ingest.queue_candidate(candidate);
        }
        let relayed = ingest.on_packets([], &context, &roots, t0);
        assert_eq!(relayed.len(), 6);
        assert_eq!(
            roots.verified_root(SLOT + 1, 0),
            next[0][0].merkle_root().ok()
        );
        assert_eq!(ingest.num_parked(), 40);
        assert!(ingest.pending.is_empty());
        assert_eq!(ingest.take_stats().num_signatures_invalid, 0);
    }

    /// Review r1 S5 (GD6): a full turbine hold evicts the turbine shreds of
    /// the latest set that has any; repaired shreds held for a later slot
    /// stay.
    #[test]
    fn full_turbine_hold_keeps_held_repair() {
        let leader = Leader::new();
        let context = RequiredContext(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let set_at = |slot| {
            make_slot_at(slot, &leader.identity, 1, 0, 7_000)
                .0
                .remove(0)
        };
        let repaired = |shreds: &[Shred]| -> Vec<(shred::Payload, Option<BlockLocation>)> {
            shreds
                .iter()
                .map(|s| (s.payload().clone(), Some(BlockLocation::Original)))
                .collect()
        };
        let (low, high) = (set_at(SLOT + 1), set_at(SLOT + 3));
        // Slot SLOT + 2's set 0: turbine shreds of one root, repaired ones
        // of another (review r2 S2).
        let (mut mid, other) = make_slot_at(SLOT + 2, &leader.identity, 1, 0, 7_000);
        let mid = mid.remove(0);
        let mid_root = mid[0].merkle_root().unwrap();
        let other_root = other[0].merkle_root().unwrap();
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        ingest.admit(payloads(&mid), &context, &roots, t0);
        ingest.admit(repaired(&other), &context, &roots, t0);
        ingest.admit(repaired(&high), &context, &roots, t0);
        assert_eq!(ingest.num_held(), mid.len() + other.len() + high.len());
        assert_eq!(
            ingest.held[&(SLOT + 2, 0)].roots,
            vec![mid_root, other_root]
        );
        // The turbine hold is full (the rest of it stands in a counter).
        let pad = MAX_HELD_SHREDS - mid.len();
        ingest.num_held += pad;
        ingest.take_stats();
        assert!(
            ingest
                .admit(payloads(&low), &context, &roots, t0)
                .is_empty()
        );
        assert!(ingest.held.contains_key(&(SLOT + 1, 0)));
        // SLOT + 2 lost its turbine shreds, and their root with them; its
        // repaired ones stay, as do SLOT + 3's.
        let left = &ingest.held[&(SLOT + 2, 0)];
        assert_eq!(left.shreds.len(), other.len());
        assert!(left.shreds.iter().all(|(_, location)| location.is_some()));
        assert_eq!(left.roots, vec![other_root]);
        assert_eq!(left.repaired, other.len());
        assert!(!ingest.held_root(SLOT + 2, 0, &mid_root.to_bytes()));
        assert!(ingest.held_root(SLOT + 2, 0, &other_root.to_bytes()));
        assert_eq!(ingest.held[&(SLOT + 3, 0)].shreds.len(), high.len());
        assert_eq!(ingest.num_held_repaired, other.len() + high.len());
        assert_eq!(ingest.take_stats().num_hold_full, mid.len());
        ingest.num_held -= pad;
        assert_eq!(ingest.num_held(), low.len() + other.len() + high.len());
    }

    /// Review r1 S6 (GD6): at the repaired cap the repaired shreds of the
    /// highest slot above the incoming one go; a repaired shred for a slot
    /// above every held one is dropped.
    #[test]
    fn repaired_cap_evicts_the_highest_slot_first() {
        let leader = Leader::new();
        let context = RequiredContext(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let set_at = |slot| {
            make_slot_at(slot, &leader.identity, 1, 0, 7_000)
                .0
                .remove(0)
        };
        let repaired = |shreds: &[Shred]| -> Vec<(shred::Payload, Option<BlockLocation>)> {
            shreds
                .iter()
                .map(|s| (s.payload().clone(), Some(BlockLocation::Original)))
                .collect()
        };
        let (low, mid, high) = (set_at(SLOT + 1), set_at(SLOT + 2), set_at(SLOT + 3));
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        ingest.admit(repaired(&mid), &context, &roots, t0);
        // The repaired hold is full (the rest of it stands in counters).
        let pad = MAX_HELD_REPAIRED_SHREDS - mid.len();
        ingest.num_held += pad;
        ingest.num_held_repaired += pad;
        ingest.take_stats();
        assert!(
            ingest
                .admit(repaired(&low), &context, &roots, t0)
                .is_empty()
        );
        assert!(ingest.held.contains_key(&(SLOT + 1, 0)));
        assert!(!ingest.held.contains_key(&(SLOT + 2, 0)));
        assert_eq!(ingest.take_stats().num_hold_full_repaired, mid.len());
        assert!(
            ingest
                .admit(repaired(&high), &context, &roots, t0)
                .is_empty()
        );
        assert!(!ingest.held.contains_key(&(SLOT + 3, 0)));
        assert_eq!(ingest.take_stats().num_hold_full_repaired, high.len());
        ingest.num_held -= pad;
        ingest.num_held_repaired -= pad;
        assert_eq!(
            (ingest.num_held(), ingest.num_held_repaired),
            (low.len(), low.len())
        );
    }

    /// Artifact T4, review T7 (GD6): a signature for a root that took the
    /// set's shared failure count before its shreds came is queued last
    /// (class 3); when its shreds are held it moves up to class 0, ahead of
    /// the junk, and is verified first.
    #[test]
    fn held_root_moves_its_queued_signature_up() {
        let leader = Leader::new();
        let context = RequiredContext(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let mut ingest = FecSignatureIngest {
            required: true,
            ..Default::default()
        };
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let index = sets[1][0].fec_set_index();
        ingest
            .slots
            .entry(SLOT)
            .or_default()
            .invalid
            .insert((index, 1, None), MAX_INVALID_PER_SET);
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let pubkey = leader.identity.pubkey();
        for root in 0..40u8 {
            ingest.queue_candidate(candidate(&impostor, pubkey, 96 + 32 * u32::from(root), 1));
        }
        let honest = honest_candidates(&leader, &sets[1]);
        let root = honest[0].key.2;
        ingest.queue_candidate(honest.into_iter().next().unwrap());
        let class_of_root = |ingest: &FecSignatureIngest| {
            ingest
                .pending
                .iter()
                .find(|(_, candidate)| candidate.key.2 == root)
                .map(|(entry, _)| entry.class)
        };
        assert_eq!(class_of_root(&ingest), Some(3));
        // Its shreds are held: moved up, first in the queue.
        let t0 = Instant::now();
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(class_of_root(&ingest), Some(0));
        assert_eq!(ingest.pending.first_key_value().unwrap().1.key.2, root);
        assert_eq!(ingest.take_stats().num_signatures_promoted, 1);
        ingest.on_packets([], &context, &roots, t0);
        assert_eq!(
            roots.verified_root(SLOT, index),
            sets[1][0].merkle_root().ok()
        );
        assert_eq!(ingest.poll(&context, &roots, t0).len(), sets[1].len());
    }

    /// Artifact T4 (GD6): a full queue refuses the leader's signature before
    /// its shreds came (nothing queued is worse); it is parked, not lost,
    /// and queued again, ahead of the junk, once its shreds are held. The
    /// entry that makes room for it is parked in turn. Without GD6 a refusal
    /// parks nothing.
    #[test]
    fn refused_signature_is_queued_again_when_its_shreds_are_held() {
        let leader = Leader::new();
        let context = RequiredContext(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let pubkey = leader.identity.pubkey();
        let base = candidate(&impostor, pubkey, 96, 0);
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let fill = |ingest: &mut FecSignatureIngest| {
            // Class 1 entries, at most `MAX_PENDING_PER_SET` per set: no set
            // is crowded, nothing is worse than a class 1 newcomer.
            let sets = MAX_PENDING_VERIFICATIONS / MAX_PENDING_PER_SET;
            for k in 0..sets as u32 {
                for n in 0..MAX_PENDING_PER_SET as u32 {
                    ingest.queue_candidate(fake_of(&base, 96 + 32 * k, n));
                }
            }
            assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        };
        // Without GD6.
        let mut ingest = FecSignatureIngest::default();
        fill(&mut ingest);
        ingest.queue_candidate(honest_candidates(&leader, &sets[1]).remove(0));
        assert_eq!(ingest.take_stats().num_signatures_refused, 1);
        assert_eq!(ingest.num_parked(), 0);

        let mut ingest = FecSignatureIngest {
            required: true,
            ..Default::default()
        };
        fill(&mut ingest);
        let honest = honest_candidates(&leader, &sets[1]).remove(0);
        let root = honest.key.2;
        ingest.queue_candidate(honest);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_refused, 1);
        assert_eq!(stats.num_signatures_parked_refused, 1);
        assert_eq!(ingest.num_parked(), 1);
        assert!(ingest.parked_index.contains_key(&(SLOT, 32, root)));
        // Its shreds are held: queued at class 0, a class 1 entry parked.
        let t0 = Instant::now();
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        let (entry, first) = ingest.pending.first_key_value().unwrap();
        assert_eq!((entry.class, first.key.2), (0, root));
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        assert_eq!(ingest.num_parked(), 1);
        assert!(!ingest.parked_index.contains_key(&(SLOT, 32, root)));
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_promoted, 1);
        assert_eq!(stats.num_signatures_parked_refused, 1);
        ingest.on_packets([], &context, &roots, t0);
        assert_eq!(roots.verified_root(SLOT, 32), sets[1][0].merkle_root().ok());
        assert_eq!(ingest.poll(&context, &roots, t0).len(), sets[1].len());
        // Once the queue is at most half full, refused ones go back to it.
        ingest.refill_from_parked();
        assert_eq!(ingest.num_parked(), 1);
        while ingest.pending.len() >= MAX_PENDING_VERIFICATIONS / 2 {
            ingest.next_pending();
        }
        ingest.refill_from_parked();
        assert_eq!(ingest.num_parked(), 0);
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS / 2);
    }

    /// Artifact T4 (GD6): the parked store is bounded per root and in all
    /// (the largest root without held shreds gives up its oldest first;
    /// review r1 S1), a newcomer without held shreds never evicts one of a
    /// root with, and it is pruned at the root.
    #[test]
    fn parked_signatures_are_bounded() {
        let leader = Leader::new();
        let context = RequiredContext(&leader);
        let roots = active_roots();
        roots.set_required(true);
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let base = candidate(&impostor, leader.identity.pubkey(), 96, 0);
        let mut ingest = FecSignatureIngest {
            required: true,
            ..Default::default()
        };
        // Per root.
        for _ in 0..MAX_PARKED_PER_ROOT + 2 {
            ingest.park(fake_of(&base, 96, 7), true);
        }
        assert_eq!(ingest.num_parked(), MAX_PARKED_PER_ROOT);
        assert_eq!(ingest.take_stats().num_parked_dropped, 2);
        // In all: the largest root (7) goes first.
        for n in 0..MAX_PARKED as u32 {
            ingest.park(fake_of(&base, 128, n), true);
        }
        assert_eq!(ingest.num_parked(), MAX_PARKED);
        assert!(
            !ingest
                .parked_index
                .contains_key(&(SLOT, 96, fake_of(&base, 96, 7).key.2))
        );
        assert_eq!(ingest.take_stats().num_parked_dropped, MAX_PARKED_PER_ROOT);
        // A root with held shreds is kept ahead of all of them.
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let t0 = Instant::now();
        ingest.admit(payloads(&sets[1]), &context, &roots, t0);
        let honest = honest_candidates(&leader, &sets[1]).remove(0);
        let root = honest.key.2;
        ingest.park(honest, true);
        for n in 0..2 * MAX_PARKED as u32 {
            ingest.park(fake_of(&base, 160, n), true);
        }
        assert_eq!(ingest.num_parked(), MAX_PARKED);
        assert!(ingest.parked_index.contains_key(&(SLOT, 32, root)));
        // Full of roots with held shreds (32 roots of set 192, held
        // directly, 32 entries each): a newcomer without is refused, one
        // with takes the oldest entry of the largest (the oldest of the tie).
        let mut full = FecSignatureIngest {
            required: true,
            ..Default::default()
        };
        let held_roots: Vec<[u8; 32]> = (0..32u32).map(|n| fake_of(&base, 192, n).key.2).collect();
        full.held.insert(
            (SLOT, 192),
            HeldSet {
                first_arrival: t0,
                roots: held_roots
                    .iter()
                    .map(|r| Hash::new_from_array(*r))
                    .collect(),
                shreds: Vec::new(),
                ids: HashSet::new(),
                repaired: 0,
            },
        );
        for n in 0..MAX_PARKED as u32 {
            full.insert_parked(
                (true, u64::from(n)),
                Parked {
                    candidate: fake_of(&base, 192, n % 32),
                    keyless: true,
                },
                true,
            );
        }
        full.parked_seq = MAX_PARKED as u64;
        full.park(fake_of(&base, 224, 0), true);
        assert_eq!(full.num_parked(), MAX_PARKED);
        assert!(
            !full
                .parked_index
                .contains_key(&(SLOT, 224, fake_of(&base, 224, 0).key.2))
        );
        assert_eq!(full.take_stats().num_parked_dropped, 1);
        full.admit(payloads(&sets[1]), &context, &roots, t0);
        full.park(honest_candidates(&leader, &sets[1]).remove(0), true);
        assert_eq!(full.num_parked(), MAX_PARKED);
        assert!(full.parked_index.contains_key(&(SLOT, 32, root)));
        assert_eq!(
            full.parked_index[&(SLOT, 192, held_roots[0])].entries.len(),
            31
        );
        assert!(
            !full.parked_index[&(SLOT, 192, held_roots[0])]
                .entries
                .iter()
                .any(|entry| entry.1 == 0)
        );
        // Pruned at the root.
        ingest.prune(SLOT);
        assert_eq!(ingest.num_parked(), 0);
        assert!(ingest.parked_index.is_empty());
        assert!(ingest.parked_sizes.is_empty());
        assert_eq!(ingest.num_parked_keyless, 0);
        assert!(!ingest.has_work());
    }

    /// Artifact T5 (GD6): a set the leader reached waits
    /// `REQUIRED_HOLD_TIMEOUT` (not `HOLD_TIMEOUT`) past the slot's end for
    /// a lagging signer's signature, and is released when it comes; one
    /// never signed is dropped (never released) past that. Without GD6 the
    /// same set is released unchecked at `HOLD_TIMEOUT`.
    #[test]
    fn required_reached_set_waits_for_a_lagging_signer() {
        let leader = Leader::new();
        let (sets, _) = make_slot(&leader.identity, 3, 0);
        let t0 = Instant::now();
        let end = t0 + Duration::from_millis(200);
        let past_hold = end + HOLD_TIMEOUT + Duration::from_millis(50);

        // Without GD6: a signing leader's reached set times out.
        let roots = active_roots();
        let context = Context(&leader);
        let mut ingest = FecSignatureIngest::default();
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(
            ingest.poll(&context, &roots, past_hold).len(),
            sets[1].len()
        );
        assert_eq!(ingest.take_stats().num_hold_timeouts, 1);

        let roots = active_roots();
        roots.set_required(true);
        let context = RequiredContext(&leader);
        let mut ingest = FecSignatureIngest::default();
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        for set in &sets[1..] {
            assert!(ingest.admit(payloads(set), &context, &roots, t0).is_empty());
        }
        assert!(ingest.poll(&context, &roots, past_hold).is_empty());
        assert_eq!(ingest.num_held(), sets[1].len() + sets[2].len());
        // Set 1's signature, 500 ms late: released.
        let late = end + Duration::from_millis(500);
        deliver_at(
            &mut ingest,
            leader.signature(&sets[1]),
            &context,
            &roots,
            late,
        );
        assert_eq!(ingest.poll(&context, &roots, late).len(), sets[1].len());
        // Set 2's never comes: dropped past the longer wait, not released.
        let before = end + REQUIRED_HOLD_TIMEOUT - Duration::from_millis(1);
        assert!(ingest.poll(&context, &roots, before).is_empty());
        assert_eq!(ingest.num_held(), sets[2].len());
        let after = end + REQUIRED_HOLD_TIMEOUT + Duration::from_millis(1);
        assert!(ingest.poll(&context, &roots, after).is_empty());
        assert_eq!(ingest.num_held(), 0);
        let stats = ingest.take_stats();
        assert_eq!(stats.num_dropped_required, sets[2].len());
        assert_eq!(stats.num_hold_timeouts, 0);
    }

    /// Artifact T6 (GD6): a repaired copy of a held turbine shred is not
    /// held twice; a turbine copy of a held repaired shred sends it to
    /// retransmit too; repaired shreds are held outside the turbine caps
    /// (a slot full of held turbine shreds still takes its repaired ones),
    /// within a cap of their own.
    #[test]
    fn required_repaired_shreds_have_their_own_caps() {
        let leader = Leader::new();
        let context = RequiredContext(&leader);
        let roots = active_roots();
        roots.set_required(true);
        // Sets 0 and 1, then 128 that fill the slot's turbine cap, then two
        // over it.
        let num_sets = MAX_HELD_SHREDS_PER_SLOT / SHREDS_PER_SET + 4;
        let (sets, _) = make_slot(&leader.identity, num_sets, 0);
        assert!(sets.iter().all(|set| set.len() == SHREDS_PER_SET));
        let repaired = |shreds: &[Shred]| -> Vec<(shred::Payload, Option<BlockLocation>)> {
            shreds
                .iter()
                .map(|s| (s.payload().clone(), Some(BlockLocation::Original)))
                .collect()
        };
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        // Duplicates.
        assert!(
            ingest
                .admit(payloads(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        assert!(
            ingest
                .admit(repaired(&sets[0]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), sets[0].len());
        assert!(
            ingest
                .admit(repaired(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held_repaired, sets[1].len());
        assert!(
            ingest
                .admit(payloads(&sets[1]), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), sets[0].len() + sets[1].len());
        assert_eq!(ingest.num_held_repaired, 0);
        assert_eq!(
            ingest.take_stats().num_hold_duplicates,
            sets[0].len() + sets[1].len()
        );
        deliver_at(
            &mut ingest,
            leader.signature(&sets[1]),
            &context,
            &roots,
            t0,
        );
        // Set 1 is verified, and set 0 through set 1's chained root: both
        // go on as turbine shreds (retransmit and insertion).
        let ready = ingest.poll_located(&context, &roots, t0);
        assert_eq!(ready.len(), sets[0].len() + sets[1].len());
        assert!(ready.iter().all(|(_, location)| location.is_none()));
        assert_eq!(ingest.num_held(), 0);
        // Fill the slot's turbine cap.
        for set in &sets[2..] {
            ingest.admit(payloads(set), &context, &roots, t0);
        }
        let turbine_held = ingest.num_held();
        assert_eq!(turbine_held, MAX_HELD_SHREDS_PER_SLOT);
        assert!(ingest.take_stats().num_hold_full > 0);
        // Its repaired shreds are still held, not counted there.
        let last = &sets[num_sets - 1];
        let unheld = &sets[num_sets - 2];
        assert!(
            ingest
                .admit(repaired(last), &context, &roots, t0)
                .is_empty()
        );
        assert_eq!(ingest.num_held(), turbine_held + last.len());
        assert_eq!(ingest.num_held_repaired, last.len());
        // Their own cap.
        let real = ingest.num_held_repaired;
        ingest.num_held_repaired = MAX_HELD_REPAIRED_SHREDS;
        assert!(
            ingest
                .admit(repaired(unheld), &context, &roots, t0)
                .is_empty()
        );
        ingest.num_held_repaired = real;
        let stats = ingest.take_stats();
        assert_eq!(stats.num_hold_full_repaired, unheld.len());
        assert_eq!(stats.max_held_shreds, turbine_held + last.len());
        assert_eq!(ingest.num_held(), turbine_held + last.len());
        // Pruned with the slot.
        ingest.prune(SLOT);
        assert_eq!((ingest.num_held(), ingest.num_held_repaired), (0, 0));
    }

    /// Artifact T6: a relayed signature whose packets the retransmit queue
    /// refused is marked unrelayed in that tree, so a later copy there is
    /// relayed (from the verified cache, no second verification).
    #[test]
    fn unsent_relay_can_be_relayed_again() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let mut ingest = FecSignatureIngest::default();
        let (sets, _) = make_slot(&leader.identity, 1, 0);
        let packets = leader.signature(&sets[0]);
        let t0 = Instant::now();
        assert_eq!(
            deliver_at(&mut ingest, packets.clone(), &context, &roots, t0),
            6
        );
        assert_eq!(
            deliver_at(&mut ingest, packets.clone(), &context, &roots, t0),
            0
        );
        // The data tree's packets (the first three) were not sent.
        for packet in &packets[..3] {
            ingest.unrelay(packet);
        }
        assert_eq!(ingest.take_stats().num_relay_unsent, 1);
        assert_eq!(deliver_at(&mut ingest, packets, &context, &roots, t0), 3);
        assert_eq!(ingest.take_stats().num_signatures_verified, 0);
    }

    /// Signature packets of a signature by `key` naming `leader`, or (with
    /// `truncate`) whose encoding is cut short, so it does not decode.
    fn signed_packets(
        key: &MlDsaIdentityKeypair,
        leader: Pubkey,
        fec_set_index: u32,
        root: [u8; 32],
        truncate: bool,
    ) -> Vec<Bytes> {
        let mut signature = FecSetSignature::sign(key, &GENESIS, SLOT, fec_set_index, root, leader);
        if truncate {
            signature.signature.truncate(10);
        }
        shred_path::packets(&signature, TREE_DATA)
            .into_iter()
            .map(Bytes::from)
            .collect()
    }

    /// A context whose committee has no key for the slot's leader.
    struct NoKeyContext<'a>(&'a Leader, Arc<Committee>);

    impl FecIngestContext for NoKeyContext<'_> {
        fn leader(&self, _: Slot) -> Option<Pubkey> {
            Some(self.0.identity.pubkey())
        }
        fn committee(&self, _: Slot) -> Option<Arc<Committee>> {
            Some(self.1.clone())
        }
        fn genesis_hash(&self) -> [u8; 32] {
            GENESIS
        }
        fn slot_duration(&self) -> Duration {
            Duration::from_millis(200)
        }
    }

    /// Section 3 (per-reason counters): every way a signature is counted
    /// invalid has its own counter, the reasons sum to the old total, and
    /// only a failed ML-DSA verification counts against its FEC set.
    #[test]
    fn invalid_signatures_are_counted_per_reason() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let pubkey = leader.identity.pubkey();
        let t0 = Instant::now();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let impostor_87 = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[9; 32]).unwrap();
        let mut ingest = FecSignatureIngest::default();
        // Malformed: the chunks do not decode.
        let packets = signed_packets(&impostor, pubkey, 32, [1; 32], true);
        deliver_at(&mut ingest, packets, &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_invalid, stats.num_invalid_malformed),
            (1, 1)
        );
        // Mismatch: the header names another FEC set and root than the
        // signature.
        deliver_at(&mut ingest, garbage(SLOT, 32, 7), &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_invalid, stats.num_invalid_mismatch),
            (1, 1)
        );
        // Wrong leader: names another leader than the slot's.
        let packets = junk(Pubkey::new_unique(), SLOT, 32, [2; 32], 1);
        deliver_at(&mut ingest, packets, &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_signatures_invalid, stats.num_invalid_wrong_leader),
            (1, 1)
        );
        // Level mismatch: an ML-DSA-87 signature for an ML-DSA-44 leader.
        let packets = signed_packets(&impostor_87, pubkey, 32, [3; 32], false);
        deliver_at(&mut ingest, packets, &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (
                stats.num_signatures_invalid,
                stats.num_invalid_level_mismatch
            ),
            (1, 1)
        );
        // Bad signature: the verification ran and failed.
        deliver_at(
            &mut ingest,
            junk(pubkey, SLOT, 32, [4; 32], 2),
            &context,
            &roots,
            t0,
        );
        let stats = ingest.take_stats();
        assert_eq!(
            (
                stats.num_signatures_invalid,
                stats.num_invalid_bad_signature
            ),
            (1, 1)
        );
        // Unknown leader: this node's committee has no key for the leader
        // (its binding has not arrived).
        let no_key = NoKeyContext(&leader, Arc::new(Committee::new(100)));
        deliver_at(
            &mut ingest,
            junk(pubkey, SLOT, 32, [5; 32], 3),
            &no_key,
            &roots,
            t0,
        );
        let stats = ingest.take_stats();
        assert_eq!(
            (
                stats.num_signatures_invalid,
                stats.num_invalid_unknown_leader
            ),
            (1, 1)
        );
        // None of them took a place in the queue, and only the failed
        // verification counts against FEC set 32.
        assert!(ingest.pending.is_empty());
        let invalid = &ingest.slots[&SLOT].invalid;
        assert_eq!(invalid.len(), 1);
        assert_eq!(invalid.get(&(32, 1, Some([4; 32]))), Some(&1));
        // The total is the sum of the reasons.
        let mut all = FecSignatureIngest::default();
        let packets: Vec<Bytes> = [
            signed_packets(&impostor, pubkey, 32, [1; 32], true),
            garbage(SLOT, 32, 7),
            junk(Pubkey::new_unique(), SLOT, 32, [2; 32], 1),
            signed_packets(&impostor_87, pubkey, 32, [3; 32], false),
            junk(pubkey, SLOT, 32, [4; 32], 2),
        ]
        .concat();
        deliver_at(&mut all, packets, &context, &roots, t0);
        let stats = all.take_stats();
        assert_eq!(stats.num_signatures_invalid, 5);
        assert_eq!(
            stats.num_invalid_malformed
                + stats.num_invalid_mismatch
                + stats.num_invalid_wrong_leader
                + stats.num_invalid_unknown_leader
                + stats.num_invalid_level_mismatch
                + stats.num_invalid_bad_signature,
            stats.num_signatures_invalid
        );
        let mut accumulated = FecIngestStats::default();
        accumulated.accumulate(&stats);
        accumulated.accumulate(&stats);
        assert_eq!(accumulated.num_invalid_bad_signature, 2);
        assert_eq!(accumulated.num_invalid_malformed, 2);
    }

    /// A context whose `staked` address is a staked node's.
    struct StakedContext<'a>(&'a Leader, IpAddr);

    impl FecIngestContext for StakedContext<'_> {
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
        fn source_staked(&self, ip: &IpAddr) -> bool {
            *ip == self.1
        }
    }

    /// Section 3 items 3 and 18: a flood of unverifiable signatures naming
    /// the leader (1,500, each a verification that fails), queued before the
    /// leader's own from an unstaked sender, does not delay the leader's
    /// signature: from a staked node's address it is verified first, and
    /// from another unstaked sender it gets its turn in the first call (the
    /// flood's sender takes one turn per round). Unverifiable signatures
    /// (no key for their leader) never reach the queue. Before, the queue
    /// was served in arrival order: about 47 calls.
    #[test]
    fn flood_from_one_sender_does_not_delay_a_staked_leaders_set() {
        const FLOOD: u16 = 1_500;
        let leader = Leader::new();
        let roots = active_roots();
        let pubkey = leader.identity.pubkey();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let honest = leader.signature(&sets[1]);
        let flooder: IpAddr = [10, 0, 0, 66].into();
        let staked: IpAddr = [10, 0, 0, 1].into();
        let unstaked: IpAddr = [10, 0, 0, 2].into();
        let context = StakedContext(&leader, staked);
        let root = sets[1][0].merkle_root().unwrap().to_bytes();
        let flood: Vec<(Bytes, Option<IpAddr>)> = (0..FLOOD)
            .flat_map(|v| junk(pubkey, SLOT, 32, if v % 2 == 0 { root } else { [7; 32] }, v))
            .map(|packet| (packet, Some(flooder)))
            .collect();
        for sender in [staked, unstaked] {
            let mut ingest = FecSignatureIngest::default();
            let t0 = Instant::now();
            let packets = flood
                .iter()
                .cloned()
                .chain(honest.iter().cloned().map(|packet| (packet, Some(sender))));
            let relayed = ingest.on_packets_from(packets, &context, &roots, t0);
            let stats = ingest.take_stats();
            assert_eq!(stats.num_signatures_verified, 1, "{sender}");
            assert!(
                relayed.iter().any(|packet| honest.contains(packet)),
                "{sender}"
            );
            // One call's budget: the leader's and at most 31 of the flood.
            assert!(stats.num_signatures_invalid < MAX_VERIFICATIONS_PER_CALL);
            // Both trees' copies of the leader's signature.
            assert_eq!(
                stats.num_signatures_staked_source,
                if sender == staked { 2 } else { 0 }
            );
            assert!(ingest.pending.len() >= usize::from(FLOOD) - MAX_VERIFICATIONS_PER_CALL);
        }
        // A flood naming a leader the slot's committee has no key for is
        // dropped at intake: nothing queued, no verification spent.
        let mut ingest = FecSignatureIngest::default();
        let no_key = NoKeyContext(&leader, Arc::new(Committee::new(100)));
        let packets = flood.iter().take(300).cloned();
        ingest.on_packets_from(packets, &no_key, &roots, Instant::now());
        assert!(ingest.pending.is_empty());
        let stats = ingest.take_stats();
        assert_eq!(stats.num_invalid_unknown_leader, 100);
        assert_eq!(stats.num_invalid_bad_signature, 0);
    }

    /// Section 3 items 3 and 18: senders take turns within a class: each
    /// sender's `n`-th queued signature is in round `n` past the round
    /// being served, a sender back after a pause starts at the served
    /// round, and a full queue gives up the latest round of the busiest
    /// sender for another sender's newcomer. The senders kept are bounded.
    #[test]
    fn senders_take_turns_in_the_queue() {
        let leader = Leader::new();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let base = candidate(&impostor, leader.identity.pubkey(), 64, 0);
        let from = |n: u32, source: Option<IpAddr>| {
            let mut candidate = fake_of(&base, 64, n);
            candidate.source = source;
            candidate
        };
        let (a, b): (IpAddr, IpAddr) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        let mut ingest = FecSignatureIngest::default();
        for n in 0..10 {
            ingest.queue_candidate(from(n, Some(a)));
        }
        ingest.queue_candidate(from(100, Some(b)));
        // b's first is second in line (after a's first).
        let order: Vec<Option<IpAddr>> = ingest.pending.values().map(|c| c.source).collect();
        assert_eq!(&order[..3], &[Some(a), Some(b), Some(a)]);
        // Serving moves the round; a sender back later starts there.
        for _ in 0..5 {
            ingest.next_pending().unwrap();
        }
        let served = ingest.served_round(1, 1);
        assert_eq!(served, 3);
        ingest.queue_candidate(from(101, Some(b)));
        let rounds: Vec<u64> = ingest
            .pending
            .iter()
            .filter(|(_, c)| c.source == Some(b))
            .map(|(entry, _)| entry.round)
            .collect();
        assert_eq!(rounds, vec![served]);
        // A full queue of a's gives up a's latest round for b's newcomer.
        let mut ingest = FecSignatureIngest::default();
        for n in 0..MAX_PENDING_VERIFICATIONS as u32 {
            ingest.queue_candidate(from(n, Some(a)));
        }
        let last_round = ingest.pending.last_key_value().unwrap().0.round;
        ingest.queue_candidate(from(1_000_000, Some(b)));
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        assert!(ingest.pending.values().any(|c| c.source == Some(b)));
        assert!(ingest.pending.keys().all(|entry| entry.round < last_round));
        // Bounded: past MAX_QUEUE_SOURCES senders, newcomers share a round.
        let mut ingest = FecSignatureIngest::default();
        for n in 0..(MAX_QUEUE_SOURCES as u32 + 100) {
            let ip: IpAddr = std::net::Ipv4Addr::from(n.to_be_bytes()).into();
            ingest.queue_candidate(from(n, Some(ip)));
        }
        assert!(ingest.source_rounds.len() <= MAX_QUEUE_SOURCES + 1);
    }

    /// Section 3 item 18: the header checks (FEC set index, filtered slot,
    /// room, lead limit, relayed) come before any hashing: a packet whose
    /// chunk fails its hash is refused by them without being parsed (it is
    /// not counted as a bad packet, which `shred_path::parse` would make
    /// it).
    #[test]
    fn header_checks_come_before_hashing() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let t0 = Instant::now();
        let mut ingest = FecSignatureIngest::default();
        ingest.set_root(SLOT - 1, t0);
        let corrupt = |slot: Slot| -> Vec<Bytes> {
            junk(leader.identity.pubkey(), slot, 32, [1; 32], 1)
                .into_iter()
                .map(|packet| {
                    let mut packet = packet.to_vec();
                    *packet.last_mut().unwrap() ^= 1;
                    assert!(shred_path::parse(&packet).is_none());
                    Bytes::from(packet)
                })
                .collect()
        };
        // Past the lead limit: refused, not parsed.
        let far = SLOT + MAX_SIGNATURE_LEAD + 10;
        ingest.on_packets(corrupt(far), &context, &roots, t0);
        let stats = ingest.take_stats();
        assert_eq!(
            (stats.num_bad_packets, stats.num_signatures_refused),
            (0, 3)
        );
        // Within it: parsed, and the chunk fails its hash.
        ingest.on_packets(corrupt(SLOT), &context, &roots, t0);
        assert_eq!(ingest.take_stats().num_bad_packets, 3);
    }

    /// A queue full (`MAX_PENDING_VERIFICATIONS`) of class 0 junk from one
    /// unstaked address: signatures naming the leader for the first FEC set
    /// (the next expected set) of many slots after `SLOT`.
    fn full_of_unstaked_class_0_junk(leader: &Leader) -> FecSignatureIngest {
        let mut ingest = FecSignatureIngest::default();
        fill_with_unstaked_class_0_junk(&mut ingest, leader);
        ingest
    }

    /// Fills `ingest`'s queue as [`full_of_unstaked_class_0_junk`] does.
    fn fill_with_unstaked_class_0_junk(ingest: &mut FecSignatureIngest, leader: &Leader) {
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let base = candidate(&impostor, leader.identity.pubkey(), 0, 1);
        let junk_ip: IpAddr = [10, 0, 0, 66].into();
        for n in 0..MAX_PENDING_VERIFICATIONS as u64 {
            let mut root = [0; 32];
            root[..8].copy_from_slice(&n.to_le_bytes());
            let slot = SLOT + 1 + n / MAX_PENDING_PER_SET as u64;
            ingest.queue_candidate(Candidate {
                key: (slot, 0, root, base.key.3, TREE_DATA),
                packets: base.packets.clone(),
                signature: base.signature.clone(),
                source: Some(junk_ip),
                tier: 1,
            });
        }
        assert_eq!(ingest.pending.len(), MAX_PENDING_VERIFICATIONS);
        assert!(ingest.pending.keys().all(|entry| entry.class == 0));
    }

    /// Section 3 review r1 M1: class 0 is open to anyone (the next expected
    /// set of any slot), so a queue full of class 0 junk from one unstaked
    /// address must neither refuse nor delay a staked node's class 1
    /// signature: staked senders' class 0 and 1 go before unstaked ones'.
    #[test]
    fn unstaked_class_0_flood_does_not_refuse_a_staked_class_1_signature() {
        let leader = Leader::new();
        let roots = active_roots();
        let staked: IpAddr = [10, 0, 0, 1].into();
        let context = StakedContext(&leader, staked);
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let index = sets[1][0].fec_set_index();
        let mut ingest = full_of_unstaked_class_0_junk(&leader);
        assert_eq!(ingest.priority(SLOT, index, &[0; 32], 0), 1);
        let packets = leader
            .signature(&sets[1])
            .into_iter()
            .map(|packet| (packet, Some(staked)));
        ingest.on_packets_from(packets, &context, &roots, Instant::now());
        let stats = ingest.take_stats();
        assert_eq!(stats.num_signatures_verified, 1);
        assert_eq!(
            roots.verified_root(SLOT, index),
            sets[1][0].merkle_root().ok()
        );
        // Room was made by evicting the unstaked junk.
        assert!(stats.num_signatures_refused >= 1);
        assert_eq!(stats.num_signatures_staked_source, 2);
    }

    /// Section 3 review r1 M1 and S1: without GD6, a staked node's class 1
    /// signature queued behind a class 0 flood moves up to class 0 when its
    /// shreds are held, with the round being served in class 0 (not its
    /// class 1 round), and is verified first.
    #[test]
    fn held_shreds_promote_a_queued_signature_without_gd6() {
        let leader = Leader::new();
        let context = Context(&leader);
        let roots = active_roots();
        let t0 = Instant::now();
        let (sets, _) = make_slot(&leader.identity, 3, 0);
        let mut ingest = full_of_unstaked_class_0_junk(&leader);
        // Set 0 verified: the leader signs, set 32 is next expected (class
        // 0), set 64 is class 1.
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        assert!(roots.verified_root(SLOT, 0).is_some());
        let index = sets[2][0].fec_set_index();
        // Class 1 has served many more rounds than class 0 (S1).
        ingest.served_rounds[1][0] = 1_000;
        let staked: IpAddr = [10, 0, 0, 1].into();
        let other_staked: IpAddr = [10, 0, 0, 2].into();
        let mut honest = honest_candidates(&leader, &sets[2]).remove(0);
        honest.source = Some(staked);
        honest.tier = 0;
        let root = honest.key.2;
        ingest.queue_candidate(honest);
        let entry_of_root = |ingest: &FecSignatureIngest| {
            ingest
                .pending
                .iter()
                .find(|(_, candidate)| candidate.key.2 == root)
                .map(|(entry, _)| *entry)
        };
        let entry = entry_of_root(&ingest).unwrap();
        assert_eq!((entry.class, entry.round), (1, 1_000));
        // A class 0 flood from another staked address.
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        for n in 0..50u8 {
            let mut flood = candidate(&impostor, leader.identity.pubkey(), 32, n);
            flood.source = Some(other_staked);
            flood.tier = 0;
            ingest.queue_candidate(flood);
        }
        // Its shreds are held (GD6 off): class 0, at the round served
        // there, so at most the flood's first entry goes before it.
        assert!(!roots.is_required());
        ingest.admit(payloads(&sets[2]), &context, &roots, t0);
        let entry = entry_of_root(&ingest).unwrap();
        assert_eq!((entry.class, entry.round), (0, 0));
        let position = ingest
            .pending
            .values()
            .position(|candidate| candidate.key.2 == root)
            .unwrap();
        assert!(position <= 1, "{position}");
        assert_eq!(ingest.take_stats().num_signatures_promoted, 1);
        ingest.on_packets([], &context, &roots, t0);
        assert_eq!(
            roots.verified_root(SLOT, index),
            sets[2][0].merkle_root().ok()
        );
    }

    /// Section 3 review r1 S2: a refused signature costs its sender no
    /// round: after many refusals the sender's next signature still gets the
    /// round being served.
    #[test]
    fn refused_signatures_cost_their_sender_no_round() {
        let leader = Leader::new();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let pubkey = leader.identity.pubkey();
        let staked: IpAddr = [10, 0, 0, 1].into();
        let refused: IpAddr = [10, 0, 0, 2].into();
        // A full queue of staked class 0 entries.
        let mut ingest = FecSignatureIngest::default();
        let base = candidate(&impostor, pubkey, 0, 1);
        for n in 0..MAX_PENDING_VERIFICATIONS as u64 {
            let mut root = [0; 32];
            root[..8].copy_from_slice(&n.to_le_bytes());
            ingest.queue_candidate(Candidate {
                key: (SLOT + 1 + n / 4, 0, root, base.key.3, TREE_DATA),
                packets: base.packets.clone(),
                signature: base.signature.clone(),
                source: Some(staked),
                tier: 0,
            });
        }
        // 100 unstaked class 1 signatures: all refused.
        for n in 0..100u8 {
            let mut c = candidate(&impostor, pubkey, 32, n);
            c.source = Some(refused);
            ingest.queue_candidate(c);
        }
        assert_eq!(ingest.take_stats().num_signatures_refused, 100);
        assert!(
            ingest
                .source_rounds
                .keys()
                .all(|(source, ..)| *source != Some(refused))
        );
        assert_eq!(ingest.next_round(Some(refused), 1, 1).1, 0);
        // Once there is room, its next one is queued at the served round.
        ingest.next_pending().unwrap();
        let mut c = candidate(&impostor, pubkey, 32, 200);
        c.source = Some(refused);
        ingest.queue_candidate(c);
        let rounds: Vec<u64> = ingest
            .pending
            .iter()
            .filter(|(_, c)| c.source == Some(refused))
            .map(|(entry, _)| entry.round)
            .collect();
        assert_eq!(rounds, vec![0]);
    }

    /// Section 3 review r2 M1b, GD6 off: 12 unstaked failures over distinct
    /// forged roots of a FEC set (8 counted alone, 4 in the shared count)
    /// demote only unstaked senders' signatures of the set. Then, with the
    /// queue full of unstaked class 0 junk, a staked node's signature for
    /// the set (no held shreds) is still queued and verified in the first
    /// call.
    #[test]
    fn unstaked_failures_do_not_demote_a_staked_signature() {
        let leader = Leader::new();
        let roots = active_roots();
        let staked: IpAddr = [10, 0, 0, 1].into();
        let unstaked: IpAddr = [10, 0, 0, 66].into();
        let context = StakedContext(&leader, staked);
        let pubkey = leader.identity.pubkey();
        let (sets, _) = make_slot(&leader.identity, 2, 0);
        let index = sets[1][0].fec_set_index();
        let root = sets[1][0].merkle_root().unwrap().to_bytes();
        let mut ingest = FecSignatureIngest::default();
        let t0 = Instant::now();
        let failures = (0..MAX_INVALID_ROOTS_PER_SET as u16 + 4)
            .flat_map(|v| junk(pubkey, SLOT, index, [v as u8 + 100; 32], v))
            .map(|packet| (packet, Some(unstaked)));
        ingest.on_packets_from(failures, &context, &roots, t0);
        assert_eq!(ingest.take_stats().num_invalid_bad_signature, 12);
        assert_eq!(
            ingest.slots[&SLOT].invalid.get(&(index, 1, None)),
            Some(&(MAX_INVALID_PER_SET))
        );
        // An unstaked sender's signature of a fresh root is demoted; a staked
        // node's is not.
        assert_eq!(ingest.priority(SLOT, index, &root, 1), 3);
        assert_eq!(ingest.priority(SLOT, index, &root, 0), 1);
        fill_with_unstaked_class_0_junk(&mut ingest, &leader);
        let packets = leader
            .signature(&sets[1])
            .into_iter()
            .map(|packet| (packet, Some(staked)));
        ingest.on_packets_from(packets, &context, &roots, t0);
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);
        assert_eq!(
            roots.verified_root(SLOT, index),
            sets[1][0].merkle_root().ok()
        );
    }

    /// Section 3 review r2 M1b, GD6 off: 4 unstaked failures for the honest
    /// root itself (readable in its held shreds) demote only unstaked
    /// senders' signatures of it to class 2. A staked node's signature stays
    /// in class 0 and, with the queue full of unstaked class 0 junk, is
    /// queued and verified in the first call.
    #[test]
    fn unstaked_failures_for_a_held_root_do_not_demote_a_staked_signature() {
        let leader = Leader::new();
        let roots = active_roots();
        let staked: IpAddr = [10, 0, 0, 1].into();
        let unstaked: IpAddr = [10, 0, 0, 66].into();
        let context = StakedContext(&leader, staked);
        let pubkey = leader.identity.pubkey();
        let t0 = Instant::now();
        let (sets, _) = make_slot(&leader.identity, 3, 0);
        let mut ingest = FecSignatureIngest::default();
        // Set 0 verified: the leader signs, its shreds are held.
        deliver_at(
            &mut ingest,
            leader.signature(&sets[0]),
            &context,
            &roots,
            t0,
        );
        assert!(roots.verified_root(SLOT, 0).is_some());
        ingest.admit(payloads(&sets[2]), &context, &roots, t0);
        assert_eq!(ingest.num_held(), sets[2].len());
        let index = sets[2][0].fec_set_index();
        let root = sets[2][0].merkle_root().unwrap().to_bytes();
        let failures = (0..MAX_INVALID_PER_SET as u16)
            .flat_map(|v| junk(pubkey, SLOT, index, root, v))
            .map(|packet| (packet, Some(unstaked)));
        ingest.on_packets_from(failures, &context, &roots, t0);
        assert_eq!(
            ingest.slots[&SLOT].invalid.get(&(index, 1, Some(root))),
            Some(&MAX_INVALID_PER_SET)
        );
        assert_eq!(ingest.priority(SLOT, index, &root, 1), 2);
        assert_eq!(ingest.priority(SLOT, index, &root, 0), 0);
        ingest.take_stats();
        fill_with_unstaked_class_0_junk(&mut ingest, &leader);
        let packets = leader
            .signature(&sets[2])
            .into_iter()
            .map(|packet| (packet, Some(staked)));
        ingest.on_packets_from(packets, &context, &roots, t0);
        assert_eq!(ingest.take_stats().num_signatures_verified, 1);
        assert_eq!(
            roots.verified_root(SLOT, index),
            Some(Hash::new_from_array(root))
        );
    }

    /// Section 3 review r2 S1b: signatures demoted together keep their
    /// senders' turns in the new class: after 100 of one sender's
    /// signatures are demoted, another sender's signature demoted with them
    /// is among the first served there.
    #[test]
    fn demoted_signatures_keep_their_senders_turns() {
        let leader = Leader::new();
        let impostor = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        let pubkey = leader.identity.pubkey();
        let (a, b): (IpAddr, IpAddr) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        let mut ingest = FecSignatureIngest::default();
        for n in 0..100u8 {
            let mut c = candidate(&impostor, pubkey, 32, n);
            c.source = Some(a);
            ingest.queue_candidate(c);
        }
        let mut c = candidate(&impostor, pubkey, 64, 200);
        c.source = Some(b);
        ingest.queue_candidate(c);
        assert!(ingest.pending.keys().all(|entry| entry.class == 1));
        // Both sets past their failure cap (shared counts): every entry is
        // demoted to class 3 when it reaches the front.
        let invalid = &mut ingest.slots.entry(SLOT).or_default().invalid;
        invalid.insert((32, 1, None), MAX_INVALID_PER_SET);
        invalid.insert((64, 1, None), MAX_INVALID_PER_SET);
        let served: Vec<Option<IpAddr>> = std::iter::from_fn(|| ingest.next_pending())
            .map(|c| c.source)
            .collect();
        assert_eq!(served.len(), 101);
        let position = served.iter().position(|source| *source == Some(b)).unwrap();
        assert!(position <= 2, "{position}");
    }
}
