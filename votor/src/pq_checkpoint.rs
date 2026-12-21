//! X1 gap 1 (`enable_mldsa_finality_checkpoints`): ML-DSA finality
//! checkpoints in Votor.
//!
//! BLS keeps notarizing and finalizing every slot. Next to it, once the gate
//! is active on the root bank:
//!
//! 1. **Signing.** When Votor roots a block, [`rooted_checkpoints`] finds the
//!    checkpoints the new root finalizes: for every interval `k` crossed, the
//!    first block of the rooted chain at or after slot `k * interval`. The
//!    event handler sends them to the [`PqCheckpointService`], which signs
//!    each with this node's anchored ML-DSA identity key
//!    ([`CheckpointVote`]).
//! 2. **Transport.** A vote (2,535 bytes at ML-DSA-44, 4,742 at ML-DSA-87
//!    with its kind byte) does not fit one Votor datagram, so it travels as
//!    3 or 5 [`fragment`]s of at most [`VOTOR_FRAGMENT_MTU`] bytes, broadcast
//!    to every Votor peer on the same QUIC connections as BLS votes. The BLS
//!    sigverifier recognises fragments by their magic (a Votor message starts
//!    with its wire version byte) and routes them here; without the gate it
//!    drops them as malformed, as before.
//! 3. **Reassembly** is per sending peer ([`PqIngress`], one bounded
//!    [`Reassembler`] per authenticated QUIC identity), so a peer can only
//!    evict its own partial objects.
//! 4. **Verification** (SIMD-0772). Votes go through [`CheckpointAggregator`]
//!    (cheap checks before any ML-DSA verify), and certificates received
//!    whole, built by the aggregator, or left by a pinned bootstrap all go
//!    through [`CheckpointCertificate::verify`], against the two-epoch
//!    [`CheckpointCommittee`] of the checkpoint's epoch `E`: built only from
//!    the frozen records of `E` and `E + 1` ([`epoch_record`], from each
//!    epoch's stakes, never from the live anchors), tallied per vote
//!    account: signatures are checked against `E`'s keys, and an account
//!    counts if both epochs admit it under the same node identity, whether
//!    or not its key rotated in between. While `E + 1`'s record is not
//!    available here the object waits ([`FinalityError::AwaitingEpoch`]: not
//!    the peer's failure; a small buffer retries it). A peer whose objects
//!    keep failing is ignored until the next rooted checkpoint. Owner
//!    decision 4: a certificate that reaches 60 % of its own epoch's record
//!    but not both epochs counts at the consensus level only
//!    ([`CheckpointCertificate::verify_consensus`]): fork choice and the
//!    binding's rooting cap, not PQ finality.
//!    **Signing** (SIMD-0772 rule 3): never while halted, and only on the
//!    block of the identity's recorded last vote or a descendant of it (by
//!    committed parent block ids after a restart); the record is synced
//!    before the vote is sent.
//! 5. **PQ finality.** A checkpoint is PQ-final once a certificate (at least
//!    60 % of all the admitted stake of its epoch **and** of the next, by
//!    the signers' vote accounts admitted in both) certifies it, it is
//!    the checkpoint of this node's own rooted chain, **and** (epoch-gap
//!    rule) every epoch since the trusted start has a proof
//!    ([`PqFinalityStatus::on_own_certified`]: otherwise it waits for the
//!    gap). [`PqFinalityStatus`] then advances the
//!    PQ-finalized slot. A certified checkpoint that differs from the rooted
//!    one, or two certificates for one interval, mean BLS finality was
//!    forged on one side (or 20 % of the stake equivocated): the PQ-finalized
//!    slot stops for good and the node alerts. Rooting itself keeps
//!    following BLS (liveness); PQ finality is the later, stronger level.
//! 6. **Enforcement.** While the gate is active and Votor roots, the
//!    `finalized` commitment (RPC, subscriptions) and the SnapshotHashes a
//!    node advertises are capped at the bank of the latest PQ-final
//!    checkpoint, and stop for good when PQ finality halts (see
//!    [`solana_runtime::x1_pq_finality`]). The service keeps the bank of
//!    each recent rooted checkpoint, since `BankForks` prunes below the
//!    root.
//! 7. **Catch-up.** A node that restarted, or missed the votes of an
//!    interval (votes are re-sent only [`RESENDS`] times, and certificates
//!    of more than a handful of signers are not transported), asks its Votor
//!    peers for the newest rooted checkpoint it has no certificate for with a
//!    one-datagram request ([`PqObject::Request`]); each peer answers with its
//!    own signed vote for that interval, unicast. SIMD-0772: an older epoch
//!    without a proof is asked for first (its newest own checkpoint, kept
//!    with the epoch progress); peers keep their newest vote of each epoch
//!    and one certificate per proven epoch to answer it. Both sides are rate-limited
//!    ([`CATCH_UP_RETRY`], [`MAX_CATCH_UP_REQUESTS`],
//!    [`ANSWER_INTERVAL_PER_SOURCE`], [`MAX_ANSWERS_PER_SECOND`]).
//! 8. **FEC set signature committees** (gap 6 step 2,
//!    `enable_mldsa_fec_signatures`, its own gate). FEC set signatures travel
//!    on the shred path (phase 4), not on Votor; the service publishes the
//!    committee of the root's epoch and the next
//!    ([`MlDsaFecRoots::set_committee`]), against which shred sigverify
//!    verifies them and the broadcast stage's signer picks its key.
//!
//! See `docs/x1-pq/01-votor-certificates.md`.

use {
    agave_feature_set::{
        enable_mldsa_checkpoint_consensus, enable_mldsa_finality_checkpoints,
        enable_mldsa_identity_anchor,
    },
    agave_votor_transport::endpoint::{Datagram, EgressMessage},
    bytes::Bytes,
    crossbeam_channel::{Receiver, Sender},
    solana_clock::{Epoch, Slot},
    solana_epoch_schedule::EpochSchedule,
    solana_gossip::cluster_info::ClusterInfo,
    solana_hash::Hash,
    solana_ledger::mldsa_fec_roots::{self, MlDsaFecRoots},
    solana_metrics::{datapoint_error, datapoint_info},
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank,
        bank_forks::SharableBanks,
        x1_pq_finality::{LastPqVote, LastVote, MAX_EPOCH_CERTIFICATES, ProgressCheckpoint},
    },
    std::{
        cell::Cell,
        collections::{BTreeMap, HashMap, VecDeque},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
    tokio::sync::mpsc,
    x1_mldsa_identity::{Level, MlDsaIdentityCache, MlDsaIdentityKeypair},
    x1_mldsa_pq::{
        checkpoint_committee::{CheckpointCommittee, EpochRecord, MAX_KEYS_PER_SIGNER, SignerKey},
        committee::Committee,
        finality::{
            AggregatorEvent, Checkpoint, CheckpointAggregator, CheckpointCertificate,
            CheckpointDomain, CheckpointVote, DEFAULT_CHECKPOINT_INTERVAL, FinalityError,
            PqFinalityTracker,
        },
        fragment::{self, Reassembler, VOTOR_FRAGMENT_MTU},
    },
};

/// Slots between two checkpoints.
pub const CHECKPOINT_INTERVAL: u64 = DEFAULT_CHECKPOINT_INTERVAL;
/// SIGAUDIT GD1: slots between two checkpoints under the consensus binding
/// (`enable_mldsa_checkpoint_consensus`). One ML-DSA vote (3 Votor
/// datagrams at ML-DSA-44, 5 at ML-DSA-87) per validator every 64 slots
/// (25.6 s): about 0.1 datagram per validator per second, against BLS's
/// several votes per slot; the BLS vote budget and every packet limit are
/// unchanged. A cluster-wide constant (every node must cut the same
/// intervals; the interval is part of the signed message), selected by the
/// gate.
pub const CONSENSUS_CHECKPOINT_INTERVAL: u64 = 64;
/// External audit M5: checkpoints are produced and enforced only while at
/// least this share (basis points) of the epoch's stake has an anchored
/// ML-DSA key at the epoch boundary. The certificate threshold is 60 % of all
/// the stake, so below this margin a few offline anchored validators would
/// stall PQ finality (and, with the consensus binding, rooting).
pub const MIN_KEYED_STAKE_BPS: u64 = 8_000;
/// External audit M5: PQ finality trailing the root by more than this many
/// intervals raises an alert (error log and `x1-pq-finality-stalled`).
pub const STALL_ALERT_INTERVALS: u64 = 4;
/// SIGAUDIT NC3: how long the service retries a boot certificate (the
/// committee needs the gossip bindings) before it gives up with an alert.
pub const BOOT_CERTIFICATE_TIMEOUT: Duration = Duration::from_secs(600);
/// Review 15 M8: past this many slots beyond the boot checkpoint, a root that
/// cannot place it (SlotHashes no longer covers it) gives up comparing.
const MAX_BOOT_CHECK_DISTANCE: u64 = 2_048;
/// Intervals the aggregator accepts votes for, from one below the root's.
const AGGREGATOR_WINDOW: u64 = 4;
/// Sending peers with a reassembler (Votor admits staked peers only).
const MAX_SOURCES: usize = 4_096;
/// Incomplete objects per sending peer.
const MAX_PENDING_PER_SOURCE: usize = 4;
/// Failed objects a peer may send before it is ignored until the next
/// rooted checkpoint.
const MAX_FAILURES_PER_SOURCE: u32 = 8;
/// Times this node re-sends its own vote of an interval (datagrams are lossy).
const RESENDS: u8 = 3;
const RESEND_INTERVAL: Duration = Duration::from_secs(20);
/// How long a committee is reused before it is rebuilt from the root bank
/// and the identity cache (anchors and gossip bindings change).
const COMMITTEE_REFRESH: Duration = Duration::from_secs(30);
/// How long a committee is reused while an anchored, staked validator has
/// no key in it ([`Committee::num_unkeyed`]): its gossip binding may have
/// arrived since (PR4 combined review S1: under
/// `require_mldsa_fec_signatures` such a leader's FEC sets are dropped until
/// the shred path gets a committee with its key). A rate limit, not "every
/// iteration": some anchored validators stay unkeyed for good (gossip drops
/// the bindings of identities below its minimum stake, doc 08 §5.1).
const COMMITTEE_REFRESH_UNKEYED: Duration = Duration::from_secs(5);

/// Whether a committee built `age` ago is still reused
/// ([`COMMITTEE_REFRESH`], or [`COMMITTEE_REFRESH_UNKEYED`] while it has an
/// unkeyed anchored member).
fn committee_is_fresh(age: Duration, committee: &Committee) -> bool {
    let refresh = if committee.num_unkeyed() == 0 {
        COMMITTEE_REFRESH
    } else {
        COMMITTEE_REFRESH_UNKEYED
    };
    age < refresh
}

/// Capacity of the datagram channel from the BLS sigverifier.
pub const PQ_DATAGRAM_CHANNEL_SIZE: usize = 4_096;

/// SIMD-0772: objects kept while the record of their epoch or of the next
/// is not available here ([`FinalityError::AwaitingEpoch`]), the newest.
const MAX_AWAITING: usize = 64;
/// Review r1 S4: of which one source may hold at most this many.
const MAX_AWAITING_PER_SOURCE: usize = 8;
/// SIMD-0772: epochs whose newest own vote is kept to answer catch-up for
/// an epoch gap.
const MAX_SERVED_EPOCHS: usize = 64;
/// SIMD-0772: epoch records kept (the root's epoch and the next, and older
/// epochs still without a proof).
const MAX_RECORDS: usize = 16;

/// Own votes kept to answer catch-up requests, in slots (about 6.4 hours at
/// 400 ms slots):
/// Review 15 M5, so a node that restarts that far behind can still collect
/// the certificates that move its rooting cap, whatever the interval.
const RETAINED_VOTE_SLOTS: u64 = 57_600;
/// ... and at least this many intervals.
const MIN_RETAINED_VOTES: u64 = 64;

/// Own votes kept to answer catch-up requests at `interval`, in intervals.
fn retained_votes(interval: u64) -> u64 {
    RETAINED_VOTE_SLOTS
        .checked_div(interval)
        .unwrap_or_default()
        .max(MIN_RETAINED_VOTES)
}
/// A node asks for the votes of its newest uncertified rooted checkpoint
/// this long after rooting it (the live votes usually certify it before),
/// and again after the same delay while it stays uncertified.
pub const CATCH_UP_RETRY: Duration = Duration::from_secs(10);
/// Review r1 M3: the least time between two catch-up requests (more than
/// [`ANSWER_INTERVAL_PER_SOURCE`], so a peer answers both targets).
pub const CATCH_UP_SPACING: Duration = Duration::from_secs(3);
/// Requests per checkpoint.
pub const MAX_CATCH_UP_REQUESTS: u8 = 30;
/// A peer's requests are answered at most this often.
pub const ANSWER_INTERVAL_PER_SOURCE: Duration = Duration::from_secs(2);
/// Answers (own votes) sent per second, all peers together.
pub const MAX_ANSWERS_PER_SECOND: u32 = 64;

const KIND_VOTE: u8 = 1;
const KIND_CERTIFICATE: u8 = 2;
const KIND_REQUEST: u8 = 3;
/// Failures are forgotten this often even without a rooted checkpoint.
const FAILURE_RESET: Duration = Duration::from_secs(60);
/// Section 3 item 15: at most this many equivocation reports are logged
/// (and sent as datapoints) per [`EQUIVOCATION_LOG_WINDOW`]; the rest are
/// counted (the evidence count stays exact) and the number left out is in
/// the next report. One proof is reported once (the aggregator keeps the
/// voters who equivocated in its window), but a window of 4 intervals times
/// every voter could be a burst.
const MAX_EQUIVOCATION_LOGS: u32 = 16;
const EQUIVOCATION_LOG_WINDOW: Duration = Duration::from_secs(60);

pub use solana_runtime::x1_pq_finality::PqFinalityStatus;

/// Whether checkpoints may start on `bank` (read on the root bank by every
/// caller): [`gates_on`] with, external audit M5, at least
/// [`MIN_KEYED_STAKE_BPS`] of the epoch's stake anchored at the epoch
/// boundary. SIMD-0772 (owner decision 3): below the margin after PQ
/// finality has started, `finalized` falls back to BLS finality explicitly
/// ([`PqFinalityStatus::enter_bls_fallback`]: logged, `x1-pq-bls-fallback`,
/// reported by RPC) and PQ capping re-engages once the margin is back.
pub fn is_active(bank: &Bank) -> bool {
    gates_on(bank)
        && bank
            .x1_epoch_anchored_stake_bps(bank.epoch())
            .is_some_and(|bps| bps >= MIN_KEYED_STAKE_BPS)
}

/// `enable_mldsa_finality_checkpoints` and its prerequisite
/// `enable_mldsa_identity_anchor` are active on `bank`.
pub fn gates_on(bank: &Bank) -> bool {
    bank.feature_set
        .is_active(&enable_mldsa_finality_checkpoints::id())
        && bank
            .feature_set
            .is_active(&enable_mldsa_identity_anchor::id())
}

/// Review r1 M5: the root the stall alert counts from in this process: none
/// while not enforced; else the root enforcement started at (set by the
/// caller), or, for a status restored from the ledger directory (enforced
/// from the start), the first root seen.
fn track_enforced_at(enforced_at: &mut Option<Slot>, enforced: bool, root: Slot) {
    if !enforced {
        *enforced_at = None;
    } else if enforced_at.is_none() {
        *enforced_at = Some(root);
    }
}

/// NEXT-REVIEW C14: whether the stall alert may fire at `root`: once
/// enforcement (started at root `enforced_at` in this process) has run for a
/// whole checkpoint `interval`.
fn stall_alert_due(enforced_at: Option<Slot>, root: Slot, interval: u64) -> bool {
    enforced_at.is_some_and(|at| root >= at.saturating_add(interval))
}

/// Review 15 S5: [`is_active`] on root banks, computed once per epoch (it
/// reads every vote account of the epoch's stakes): the gates and the
/// epoch's stakes of a rooted bank change only at an epoch boundary.
#[derive(Default)]
struct ActiveCache(Option<(u64, bool)>);

impl ActiveCache {
    fn is_active(&mut self, root_bank: &Bank) -> bool {
        match self.0 {
            Some((epoch, active)) if epoch == root_bank.epoch() => active,
            _ => {
                let active = is_active(root_bank);
                self.0 = Some((root_bank.epoch(), active));
                active
            }
        }
    }
}

/// SIGAUDIT GD1: whether the checkpoints bind consensus on `bank`
/// (`enable_mldsa_checkpoint_consensus` with [`is_active`]).
pub fn is_consensus_active(bank: &Bank) -> bool {
    bank.feature_set
        .is_active(&enable_mldsa_checkpoint_consensus::id())
        && is_active(bank)
}

/// The checkpoint interval in force on `bank`, for a node configured with
/// `base` ([`CHECKPOINT_INTERVAL`]; tests use shorter ones): at most
/// [`CONSENSUS_CHECKPOINT_INTERVAL`] once `enable_mldsa_checkpoint_consensus`
/// is active, `base` otherwise. The event handler and the service both use
/// it, on the same root bank.
///
/// SIMD-0772 epoch-gap rule: every epoch needs a checkpoint, so in an epoch
/// shorter than four intervals (warmup epochs, test clusters with
/// `--slots-per-epoch`) it is at most a quarter of the epoch, at least 1
/// ([`short_epoch_interval`]). A default 432,000-slot epoch is not affected.
pub fn checkpoint_interval(bank: &Bank, base: u64) -> u64 {
    let base = if bank
        .feature_set
        .is_active(&enable_mldsa_checkpoint_consensus::id())
    {
        base.min(CONSENSUS_CHECKPOINT_INTERVAL)
    } else {
        base
    };
    short_epoch_interval(base, bank.epoch_schedule().get_slots_in_epoch(bank.epoch()))
}

/// `min(base, slots_in_epoch / 4)`, at least 1 (SIMD-0772: an epoch must be
/// able to hold a checkpoint).
pub fn short_epoch_interval(base: u64, slots_in_epoch: u64) -> u64 {
    base.min(slots_in_epoch / 4).max(1)
}

/// Every checkpoint interval a node of a cluster with `epoch_schedule` can
/// cut (the configured interval and the consensus one, each shortened for
/// every epoch length the schedule has: the warmup epochs and the normal
/// one): the intervals a bootstrapping node accepts a boot certificate for.
pub fn possible_checkpoint_intervals(epoch_schedule: &EpochSchedule) -> Vec<u64> {
    let mut lengths = vec![epoch_schedule.slots_per_epoch];
    for epoch in 0..epoch_schedule.first_normal_epoch {
        lengths.push(epoch_schedule.get_slots_in_epoch(epoch));
    }
    let mut intervals: Vec<u64> = [CHECKPOINT_INTERVAL, CONSENSUS_CHECKPOINT_INTERVAL]
        .into_iter()
        .flat_map(|base| {
            lengths
                .iter()
                .map(move |len| short_epoch_interval(base, *len))
        })
        .collect();
    intervals.sort_unstable();
    intervals.dedup();
    intervals
}

/// A root advance, and the checkpoints it finalized (ascending).
#[derive(Clone, Debug)]
pub struct PqRooted {
    pub root: Slot,
    pub checkpoints: Vec<Checkpoint>,
    /// The bank of each checkpoint, in the same order (empty where the
    /// sender has none, as in tests): `finalized` moves to it once the
    /// checkpoint is PQ-final.
    pub banks: Vec<Arc<Bank>>,
    /// The bank of `root` (`None` in tests): enforcement starts there, and
    /// the finalized state's accounts-cleaning hold is bounded against it.
    pub root_bank: Option<Arc<Bank>>,
}

impl PartialEq for PqRooted {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root
            && self.checkpoints == other.checkpoints
            && self
                .banks
                .iter()
                .map(|b| b.slot())
                .eq(other.banks.iter().map(|b| b.slot()))
            && self.root_bank.as_ref().map(|b| b.slot())
                == other.root_bank.as_ref().map(|b| b.slot())
    }
}

impl Eq for PqRooted {}

/// External audit I7: checkpoints a carried root advance keeps at most (the
/// newest; each holds its bank).
const MAX_CARRIED_CHECKPOINTS: usize = 64;

impl PqRooted {
    /// External audit I7: this root advance with the checkpoints of
    /// `older`, an earlier one the channel did not take, in front. Banks
    /// stay aligned with their checkpoints (dropped if either side has
    /// none, as in tests); at most [`MAX_CARRIED_CHECKPOINTS`], the newest.
    pub fn merged_after(self, older: PqRooted) -> PqRooted {
        // Review r1 N5: checkpoints cut with another interval (the consensus
        // gate turned on between the two root advances) are not carried
        // into this one: they would be signed under the new domain.
        // SIMD-0772: nor across a change of the short-epoch interval.
        let consensus_gate = |rooted: &PqRooted| {
            rooted.root_bank.as_ref().map(|bank| {
                (
                    bank.feature_set
                        .is_active(&enable_mldsa_checkpoint_consensus::id()),
                    checkpoint_interval(bank, CHECKPOINT_INTERVAL),
                )
            })
        };
        let older = if consensus_gate(&older) == consensus_gate(&self) {
            older
        } else {
            PqRooted {
                checkpoints: Vec::new(),
                banks: Vec::new(),
                ..older
            }
        };
        let aligned = older.banks.len() == older.checkpoints.len()
            && self.banks.len() == self.checkpoints.len();
        let mut checkpoints = older.checkpoints;
        checkpoints.extend(self.checkpoints);
        let mut banks = if aligned {
            let mut banks = older.banks;
            banks.extend(self.banks);
            banks
        } else {
            Vec::new()
        };
        let excess = checkpoints.len().saturating_sub(MAX_CARRIED_CHECKPOINTS);
        checkpoints.drain(..excess);
        if !banks.is_empty() {
            banks.drain(..excess);
        }
        PqRooted {
            root: self.root,
            checkpoints,
            banks,
            root_bank: self.root_bank,
        }
    }
}

/// The checkpoints that rooting `new_root` on top of `old_root` finalizes:
/// for every interval `k` with `old_root < k * interval <= new_root`, the
/// lowest slot of `new_root`'s chain at or after `k * interval`. Call it
/// before the root is set, while the banks between the two roots are still
/// linked to `new_root`.
pub fn rooted_checkpoints(old_root: Slot, new_root: &Arc<Bank>, interval: u64) -> Vec<Checkpoint> {
    rooted_checkpoint_banks(old_root, new_root, interval)
        .into_iter()
        .map(|(checkpoint, _)| checkpoint)
        .collect()
}

/// [`rooted_checkpoints`] with the bank of each checkpoint.
pub fn rooted_checkpoint_banks(
    old_root: Slot,
    new_root: &Arc<Bank>,
    interval: u64,
) -> Vec<(Checkpoint, Arc<Bank>)> {
    let (Some(first), Some(last)) = (
        old_root.checked_div(interval).map(|k| k.saturating_add(1)),
        new_root.slot().checked_div(interval),
    ) else {
        return Vec::new();
    };
    if first > last {
        return Vec::new();
    }
    let mut chain = Vec::new();
    let mut bank = Some(new_root.clone());
    while let Some(b) = bank {
        if b.slot() <= old_root {
            break;
        }
        bank = b.parent();
        chain.push(b);
    }
    chain.reverse();
    (first..=last)
        .filter_map(|k| {
            let start = k.checked_mul(interval)?;
            let bank = chain.iter().find(|b| b.slot() >= start)?;
            Some((
                Checkpoint {
                    interval_index: k,
                    slot: bank.slot(),
                    block_id: *bank.block_id()?.as_bytes(),
                    bank_hash: bank.hash().to_bytes(),
                },
                bank.clone(),
            ))
        })
        .collect()
}

/// What travels in fragments: a kind byte and the encoded object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqObject {
    Vote(CheckpointVote),
    Certificate(CheckpointCertificate),
    /// Catch-up: "send me your vote for this interval". Unsigned: its only
    /// effect is a rate-limited answer to the authenticated QUIC peer that
    /// sent it.
    Request {
        interval_index: u64,
    },
}

impl PqObject {
    pub fn encode(&self) -> Vec<u8> {
        let (kind, body) = match self {
            Self::Vote(vote) => (KIND_VOTE, vote.encode()),
            Self::Certificate(certificate) => (KIND_CERTIFICATE, certificate.encode()),
            Self::Request { interval_index } => {
                (KIND_REQUEST, interval_index.to_le_bytes().to_vec())
            }
        };
        let mut out = Vec::with_capacity(body.len().saturating_add(1));
        out.push(kind);
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FinalityError> {
        match bytes.split_first() {
            Some((&KIND_VOTE, rest)) => CheckpointVote::decode(rest).map(Self::Vote),
            Some((&KIND_CERTIFICATE, rest)) => {
                CheckpointCertificate::decode(rest).map(Self::Certificate)
            }
            Some((&KIND_REQUEST, rest)) => <[u8; 8]>::try_from(rest)
                .map(|k| Self::Request {
                    interval_index: u64::from_le_bytes(k),
                })
                .map_err(|_| FinalityError::Malformed("request length")),
            _ => Err(FinalityError::Malformed("object kind")),
        }
    }

    /// The Votor datagrams carrying this object, or `None` if it needs more
    /// than `fragment::MAX_FRAGMENTS` (a certificate of more than a handful
    /// of signers: every node builds its own from the votes instead).
    pub fn datagrams(&self) -> Option<Vec<Bytes>> {
        fragment::fragment(&self.encode(), VOTOR_FRAGMENT_MTU)
            .ok()
            .map(|packets| packets.into_iter().map(Bytes::from).collect())
    }
}

/// How often the FEC set signature committees are published (gap 6 step 2).
const COMMITTEE_PUBLISH_INTERVAL: Duration = Duration::from_secs(5);

/// Per-peer reassembly of fragments.
#[derive(Default)]
pub struct PqIngress {
    sources: HashMap<Pubkey, Reassembler>,
}

impl PqIngress {
    /// Add a fragment from `source` (the authenticated QUIC peer); returns a
    /// whole object once its last fragment is in.
    pub fn insert(&mut self, source: Pubkey, packet: &[u8]) -> Option<Vec<u8>> {
        if !self.sources.contains_key(&source) && self.sources.len() >= MAX_SOURCES {
            return None;
        }
        self.sources
            .entry(source)
            .or_insert_with(|| Reassembler::new(MAX_PENDING_PER_SOURCE))
            .insert(packet)
            .ok()
            .flatten()
    }

    /// External audit L12: forget the reassembly state of peers outside
    /// `staked` (the Votor transport admits stakers of the previous, the
    /// current and the next epoch only), so peers whose stake ended do not
    /// hold places up to [`MAX_SOURCES`] for good.
    pub fn retain_sources(&mut self, staked: impl Fn(&Pubkey) -> bool) {
        self.sources.retain(|source, _| staked(source));
    }

    pub fn num_sources(&self) -> usize {
        self.sources.len()
    }
}

/// External audit L12: whether `node` is staked in the epoch before, at or
/// after `bank`'s (the peers the Votor transport admits).
fn is_votor_staked(bank: &Bank, node: &Pubkey) -> bool {
    let epoch = bank.epoch();
    [epoch.saturating_sub(1), epoch, epoch.saturating_add(1)]
        .into_iter()
        .any(|epoch| {
            bank.epoch_stakes(epoch).is_some_and(|stakes| {
                stakes
                    .node_id_to_vote_accounts()
                    .get(node)
                    .is_some_and(|node| node.total_stake > 0)
            })
        })
}

/// Where an object goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqSend {
    /// To every Votor peer.
    All(PqObject),
    /// To one peer (a catch-up answer).
    To(Pubkey, PqObject),
}

/// A rooted checkpoint without a certificate catch-up asks for, and the
/// requests made for it.
struct CatchUp {
    interval_index: u64,
    next_request: Instant,
    requests: u8,
}

/// The checkpoint logic, without threads or I/O.
pub struct PqCheckpointState {
    interval: u64,
    /// External audit M4: genesis hash, shred version and interval.
    domain: CheckpointDomain,
    aggregator: CheckpointAggregator,
    tracker: PqFinalityTracker,
    /// This node's rooted checkpoint of each interval.
    own: BTreeMap<u64, Checkpoint>,
    /// The bank of each own checkpoint (when the root advance carried it).
    own_banks: BTreeMap<u64, Arc<Bank>>,
    /// Certified checkpoints, by interval.
    certified: BTreeMap<u64, Checkpoint>,
    /// SIGAUDIT NC3: their certificates (the PQ-final one is written for
    /// bootstrapping nodes).
    certificates: BTreeMap<u64, CheckpointCertificate>,
    /// Own votes still to be re-sent.
    my_votes: BTreeMap<u64, (PqObject, u8)>,
    /// Own votes kept to answer catch-up requests.
    served: BTreeMap<u64, PqObject>,
    catch_up: Option<CatchUp>,
    answered: HashMap<Pubkey, Instant>,
    answer_budget: (Instant, u32),
    /// Section 3 item 15: equivocation reports (window start, logged in
    /// it, left out since the last logged).
    equivocation_logs: (Instant, u32, u64),
    /// Per-peer failures of checkpoint votes, certificates and requests.
    failures: HashMap<Pubkey, u32>,
    status: Arc<PqFinalityStatus>,
    /// SIMD-0772: the epoch of a checkpoint is the epoch of its slot.
    epoch_schedule: EpochSchedule,
    /// SIMD-0772: objects waiting for the record of their epoch or of the
    /// next (source, encoded object), the newest [`MAX_AWAITING`].
    awaiting: VecDeque<(Pubkey, Vec<u8>)>,
    /// SIMD-0772: the newest own vote of each epoch (interval, vote), kept
    /// to answer catch-up for an epoch gap.
    served_epochs: BTreeMap<Epoch, (u64, PqObject)>,
    /// This node's identity at the last root advance (to find its own
    /// signature in a kept epoch certificate).
    me: Option<Pubkey>,
    /// PR4 e2e S3: this node's own vote in each epoch's certificate (epoch
    /// -> certificate slot and, if `me` signed it, interval and vote), so
    /// that a catch-up answer never decodes a certificate. Taken from the
    /// certificate in hand when an own checkpoint is certified, and once per
    /// identity (after a restart or set-identity, at the root advance)
    /// from the certificates the status keeps.
    certificate_votes: BTreeMap<Epoch, (Slot, Option<(u64, PqObject)>)>,
    /// The identity `certificate_votes` was loaded for.
    certificate_votes_for: Option<Pubkey>,
    /// Owner decision 4: checkpoints certified at the consensus level only
    /// (60 % of their epoch's own record; not PQ finality).
    consensus_certified: BTreeMap<u64, Checkpoint>,
    /// SIMD-0772 rule 3: the parent (slot, block id) a block (slot, block
    /// id) commits to, from the blockstore; `None` (tests): undecided.
    parent_of: Option<ParentOf>,
    /// SIMD-0772 rule 3: per identity, what this process knows about its
    /// recorded last vote against the rooted chain.
    vote_chain: HashMap<Pubkey, VoteChain>,
    /// Review r1 M3: catch-up for the oldest epoch gap, beside `catch_up`
    /// (the newest rooted checkpoint without a certificate), each with its
    /// own timer.
    gap_catch_up: Option<CatchUp>,
    /// Review r1 M3: when the last catch-up request went out (two requests
    /// are spaced by more than the answering side's per-peer limit).
    last_request: Option<Instant>,
    /// Review r1 S1: own rooted checkpoints not voted on yet because their
    /// committee was not available (tried again at the next root advance).
    unvoted: BTreeMap<u64, Checkpoint>,
    /// Review r1 S4: the newest root epoch seen, and the root epoch the
    /// awaiting objects were last tried at.
    root_epoch: Option<Epoch>,
    retried_at_epoch: Option<Epoch>,
}

/// SIMD-0772 rule 3: looks up the parent (slot, block id) a block commits to.
pub type ParentOf = Arc<dyn Fn(Slot, &[u8; 32]) -> Option<(Slot, [u8; 32])> + Send + Sync>;

/// SIMD-0772 rule 3: how many parent links the descendant check follows
/// (more than a 432,000-slot epoch of blocks: once per restart).
pub const MAX_VOTE_ANCESTRY_STEPS: usize = 500_000;

/// SIMD-0772 rule 3: an identity's recorded last vote against the rooted
/// chain, as this process found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VoteChain {
    /// The last vote (at this slot) is on this process's rooted chain: every
    /// later rooted checkpoint descends from it.
    OnChain(Slot),
    /// Could not be decided (the blockstore does not link the rooted chain
    /// back to it): no vote until a PQ-finalized checkpoint of the own chain.
    Undecided,
    /// The rooted chain does not descend from it: no vote until the
    /// operator resets the record.
    Conflict,
}

/// SIMD-0772 rule 3: the answer of the descendant check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Descent {
    Yes,
    No,
    Undecided,
}

impl PqCheckpointState {
    pub fn new(domain: CheckpointDomain) -> Self {
        Self::with_status(domain, Arc::default())
    }

    pub fn with_status(domain: CheckpointDomain, status: Arc<PqFinalityStatus>) -> Self {
        let interval = domain.interval;
        Self {
            interval,
            domain,
            aggregator: CheckpointAggregator::new(interval, AGGREGATOR_WINDOW),
            tracker: PqFinalityTracker::default(),
            own: BTreeMap::new(),
            own_banks: BTreeMap::new(),
            certified: BTreeMap::new(),
            certificates: BTreeMap::new(),
            my_votes: BTreeMap::new(),
            served: BTreeMap::new(),
            catch_up: None,
            answered: HashMap::new(),
            answer_budget: (Instant::now(), 0),
            equivocation_logs: (Instant::now(), 0, 0),
            failures: HashMap::new(),
            status,
            epoch_schedule: EpochSchedule::default(),
            awaiting: VecDeque::new(),
            served_epochs: BTreeMap::new(),
            me: None,
            certificate_votes: BTreeMap::new(),
            certificate_votes_for: None,
            consensus_certified: BTreeMap::new(),
            parent_of: None,
            vote_chain: HashMap::new(),
            gap_catch_up: None,
            last_request: None,
            unvoted: BTreeMap::new(),
            root_epoch: None,
            retried_at_epoch: None,
        }
    }

    /// Review r1 M1: the checkpoint domain changed (the interval switch, a
    /// warmup epoch): a new state of `domain`, which keeps what rule 3 needs
    /// across it (the parent lookup, the identity and what is known about
    /// its last vote; the record itself is in the status, not keyed by
    /// interval).
    pub fn switch_domain(&mut self, domain: CheckpointDomain, epoch_schedule: EpochSchedule) {
        let mut next =
            Self::with_status(domain, self.status.clone()).with_epoch_schedule(epoch_schedule);
        next.parent_of = self.parent_of.take();
        next.vote_chain = std::mem::take(&mut self.vote_chain);
        next.me = self.me;
        next.root_epoch = self.root_epoch;
        *self = next;
    }

    /// Review r1 S4: the root's epoch is `epoch` (kept at the newest seen).
    pub fn observe_root_epoch(&mut self, epoch: Epoch) {
        self.root_epoch = Some(self.root_epoch.map_or(epoch, |held| held.max(epoch)));
    }

    /// SIMD-0772 rule 3: how the descendant check finds a block's parent.
    pub fn with_parent_of(mut self, parent_of: ParentOf) -> Self {
        self.parent_of = Some(parent_of);
        self
    }

    /// SIMD-0772 rule 3: whether `descendant` is `ancestor` or descends from
    /// it, following committed parent links by block id.
    fn descends(&self, descendant: &Checkpoint, ancestor: &LastVote) -> Descent {
        if descendant.slot == ancestor.slot {
            return if descendant.block_id == ancestor.block_id {
                Descent::Yes
            } else {
                Descent::No
            };
        }
        if descendant.slot < ancestor.slot {
            return Descent::Undecided;
        }
        let Some(parent_of) = self.parent_of.as_ref() else {
            return Descent::Undecided;
        };
        let (mut slot, mut block_id) = (descendant.slot, descendant.block_id);
        for _ in 0..MAX_VOTE_ANCESTRY_STEPS {
            let Some((parent_slot, parent_id)) = parent_of(slot, &block_id) else {
                return Descent::Undecided;
            };
            if parent_slot >= slot {
                return Descent::Undecided;
            }
            if parent_slot < ancestor.slot {
                return Descent::No;
            }
            if parent_slot == ancestor.slot {
                return if parent_id == ancestor.block_id {
                    Descent::Yes
                } else {
                    Descent::No
                };
            }
            (slot, block_id) = (parent_slot, parent_id);
        }
        Descent::Undecided
    }

    /// SIMD-0772 rule 3: whether `identity` may vote on `checkpoint`: not
    /// while PQ finality is halted, and only on the block of its recorded
    /// last vote or a descendant of it (checked by block id once, then
    /// followed along the rooted chain). A lost record waits for a
    /// PQ-finalized checkpoint of the own chain.
    fn may_vote(&mut self, identity: &Pubkey, checkpoint: &Checkpoint) -> bool {
        if self.status.is_halted() {
            return false;
        }
        let last = match self.status.last_pq_vote(identity) {
            LastPqVote::NoVote => return true,
            LastPqVote::Lost => {
                debug!("X1 PQ finality: no last-vote record for {identity}: not voting yet");
                return false;
            }
            LastPqVote::Voted(last) => last,
        };
        match self.vote_chain.get(identity).copied() {
            Some(VoteChain::OnChain(slot)) if slot == last.slot => {
                return checkpoint.slot >= last.slot;
            }
            Some(VoteChain::Conflict) => return false,
            _ => {}
        }
        match self.descends(checkpoint, &last) {
            Descent::Yes => {
                self.vote_chain
                    .insert(*identity, VoteChain::OnChain(last.slot));
                true
            }
            Descent::No => {
                if self.vote_chain.insert(*identity, VoteChain::Conflict)
                    != Some(VoteChain::Conflict)
                {
                    error!(
                        "X1 PQ finality: rooted checkpoint {checkpoint:?} does not descend from \
                         the last checkpoint vote of {identity} (slot {}, block {}): no \
                         checkpoint vote until the operator resets the last-vote record \
                         (SIMD-0772 rule 3)",
                        last.slot,
                        Hash::new_from_array(last.block_id),
                    );
                    datapoint_error!(
                        "x1-pq-vote-off-record",
                        ("identity", identity.to_string(), String),
                        ("last_slot", last.slot, i64),
                        ("slot", checkpoint.slot, i64),
                    );
                }
                false
            }
            Descent::Undecided => {
                // Below the last vote the root may still reach it.
                if checkpoint.slot > last.slot
                    && self.vote_chain.insert(*identity, VoteChain::Undecided)
                        != Some(VoteChain::Undecided)
                {
                    warn!(
                        "X1 PQ finality: cannot link rooted checkpoint {checkpoint:?} to the last \
                         checkpoint vote of {identity} (slot {}): no checkpoint vote until a \
                         PQ-finalized checkpoint of this chain is seen",
                        last.slot
                    );
                }
                false
            }
        }
    }

    /// Review r2 S2: why `identity` cannot cast checkpoint votes now, if it
    /// cannot because of its last-vote record: `lost` (missing or unreadable),
    /// `undecided` (the rooted chain cannot be linked to its last vote) or
    /// `off-record` (another fork). `None` while halted (alerted on its own).
    /// Review r3 S2: `None` until a root was handled as `identity` (after a
    /// set-identity the record is read again only then). Review r3 S1: read
    /// only, an unused grant is left for the identity that votes first.
    pub fn vote_blocked(&self, identity: &Pubkey) -> Option<&'static str> {
        if self.status.is_halted() || self.me != Some(*identity) {
            return None;
        }
        match self.vote_chain.get(identity) {
            Some(VoteChain::Undecided) => return Some("undecided"),
            Some(VoteChain::Conflict) => return Some("off-record"),
            _ => {}
        }
        self.status.last_pq_vote_lost(identity).then_some("lost")
    }

    /// SIMD-0772 rule 3: a PQ-finalized checkpoint of the own rooted chain:
    /// an identity without a usable record (lost, or undecided) resumes from
    /// it.
    fn resume_vote_record(&mut self, certified: LastVote) {
        let Some(me) = self.me else {
            return;
        };
        let resume = match self.status.last_pq_vote(&me) {
            LastPqVote::Lost => true,
            LastPqVote::Voted(last) => {
                certified.slot > last.slot
                    && self.vote_chain.get(&me) == Some(&VoteChain::Undecided)
            }
            LastPqVote::NoVote => false,
        };
        if resume && self.status.save_last_pq_vote(&me, Some(certified)).is_ok() {
            info!(
                "X1 PQ finality: checkpoint votes of {me} resume from the PQ-finalized checkpoint \
                 at slot {}",
                certified.slot
            );
            self.vote_chain
                .insert(me, VoteChain::OnChain(certified.slot));
        }
    }

    /// SIMD-0772: the epoch schedule checkpoints are placed in epochs with
    /// (the cluster's; the default until set).
    pub fn with_epoch_schedule(mut self, epoch_schedule: EpochSchedule) -> Self {
        self.epoch_schedule = epoch_schedule;
        self
    }

    /// The epoch of `checkpoint` (of its slot).
    fn epoch_of(&self, checkpoint: &Checkpoint) -> Epoch {
        self.epoch_schedule.get_epoch(checkpoint.slot)
    }

    pub fn status(&self) -> &Arc<PqFinalityStatus> {
        &self.status
    }

    pub fn domain(&self) -> &CheckpointDomain {
        &self.domain
    }

    /// The root advanced. Records the rooted checkpoints, signs them with
    /// whichever of `keys` is `identity`'s anchored committee key, and
    /// returns what to send.
    pub fn on_rooted(
        &mut self,
        rooted: &PqRooted,
        identity: &Pubkey,
        keys: &[Arc<MlDsaIdentityKeypair>],
        mut committee_for: impl FnMut(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Vec<PqObject> {
        // Review r1 M6: another identity (set-identity): its record is read
        // again (an operator may have copied the newest one here), and what
        // this process knew about its last vote is dropped.
        if self.me.is_some_and(|me| me != *identity) {
            self.status.reload_last_votes();
            self.vote_chain.remove(identity);
        }
        self.me = Some(*identity);
        if self.certificate_votes_for != Some(*identity) {
            self.load_certificate_votes(*identity);
        }
        self.observe_root_epoch(self.epoch_schedule.get_epoch(rooted.root));
        let lowest = rooted
            .root
            .checked_div(self.interval)
            .unwrap_or_default()
            .saturating_sub(1)
            .max(1);
        // Review r1 S10: an interval leaving the window whose epoch has no
        // proof keeps its partial votes (listed as extra before the purge).
        self.aggregator
            .move_window(lowest, self.status.unproven_intervals(self.interval));
        self.tracker.purge_below(lowest);
        self.own.retain(|k, _| *k >= lowest);
        self.own_banks.retain(|k, _| *k >= lowest);
        self.my_votes.retain(|k, _| *k >= lowest);
        self.certified.retain(|k, _| *k >= lowest);
        self.certificates.retain(|k, _| *k >= lowest);
        self.consensus_certified.retain(|k, _| *k >= lowest);
        self.unvoted.retain(|k, _| *k >= lowest);
        let retained = retained_votes(self.interval);
        self.served
            .retain(|k, _| k.saturating_add(retained) >= lowest);
        let mut out = Vec::new();
        // Review r1 S1: own checkpoints whose committee was not ready at
        // their root advance, first (older than the new ones).
        for checkpoint in std::mem::take(&mut self.unvoted).into_values() {
            out.extend(self.vote_own(checkpoint, identity, keys, &mut committee_for));
        }
        for (i, checkpoint) in rooted.checkpoints.iter().enumerate() {
            self.reset_failures();
            let k = checkpoint.interval_index;
            self.own.insert(k, *checkpoint);
            if let Some(bank) = rooted.banks.get(i) {
                self.own_banks.insert(k, bank.clone());
            }
            // SIMD-0772: kept with the epoch progress while its epoch has no
            // proof.
            self.status.on_own_rooted(
                progress_checkpoint(checkpoint, self.interval),
                self.epoch_of(checkpoint),
            );
            if let Some(certified) = self.certified.get(&k).copied() {
                self.check_against_own(certified);
            } else if let Some(certified) = self.consensus_certified.get(&k).copied() {
                self.check_consensus_against_own(certified);
            }
            if !self.certified.contains_key(&k)
                && self.catch_up.as_ref().is_none_or(|c| c.interval_index < k)
            {
                self.catch_up = Some(CatchUp {
                    interval_index: k,
                    next_request: Instant::now()
                        .checked_add(CATCH_UP_RETRY)
                        .unwrap_or_else(Instant::now),
                    requests: 0,
                });
            }
            out.extend(self.vote_own(*checkpoint, identity, keys, &mut committee_for));
        }
        // SIMD-0772: votes for the own checkpoints of epochs without a proof
        // are still collected (an epoch gap), and objects that waited for an
        // epoch record are tried again.
        self.aggregator
            .set_extra_intervals(self.status.unproven_intervals(self.interval));
        out.extend(
            self.retry_awaiting_at_new_epoch(committee_for)
                .into_iter()
                .filter_map(|send| match send {
                    PqSend::All(object) => Some(object),
                    PqSend::To(..) => None,
                }),
        );
        out
    }

    /// Sign the own rooted `checkpoint` with whichever of `keys` is
    /// `identity`'s anchored committee key, if rule 3 allows it, and return
    /// what to send. Without a committee yet (review r1 S1: the record of
    /// the next epoch is not here) it is kept and tried again at the next
    /// root advance.
    fn vote_own(
        &mut self,
        checkpoint: Checkpoint,
        identity: &Pubkey,
        keys: &[Arc<MlDsaIdentityKeypair>],
        committee_for: &mut impl FnMut(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Vec<PqObject> {
        let k = checkpoint.interval_index;
        if self.my_votes.contains_key(&k) || !self.own.contains_key(&k) {
            return Vec::new();
        }
        let committee = match committee_for(checkpoint.slot) {
            Ok(committee) => committee,
            Err(FinalityError::AwaitingEpoch { .. }) => {
                self.unvoted.insert(k, checkpoint);
                return Vec::new();
            }
            Err(_) => return Vec::new(),
        };
        // SIMD-0772: the key anchored for this identity in the record of
        // the checkpoint's epoch (a rotation counts two epochs later). An
        // identity whose vote accounts anchor different keys has one vote
        // per checkpoint, so it signs with the held key that weighs most.
        let members = committee.signer_keys(identity);
        let Some((_, key)) = members
            .iter()
            .filter_map(|member| {
                keys.iter()
                    .find(|key| {
                        key.level() == member.level
                            && key.public_key() == member.public_key.as_slice()
                    })
                    .map(|key| (member, key))
            })
            .max_by_key(|(member, _)| signing_preference(member))
        else {
            // Review r2 N3: a member without its key here yet (just after a
            // set-identity): kept for the next root advance (within the
            // aggregator window).
            if !members.is_empty() {
                self.unvoted.insert(k, checkpoint);
            }
            return Vec::new();
        };
        // SIMD-0772 rule 3: not after a halt (this checkpoint may just have
        // halted it), and only on the last vote's block or a descendant; the
        // record is synced before the vote is sent.
        let key = key.clone();
        if !self.may_vote(identity, &checkpoint) {
            return Vec::new();
        }
        if self
            .status
            .save_last_pq_vote(identity, Some(last_vote(&checkpoint)))
            .is_err()
        {
            return Vec::new();
        }
        self.vote_chain
            .insert(*identity, VoteChain::OnChain(checkpoint.slot));
        let vote = CheckpointVote::sign(&key, &self.domain, checkpoint, *identity);
        self.my_votes
            .insert(k, (PqObject::Vote(vote.clone()), RESENDS));
        self.served.insert(k, PqObject::Vote(vote.clone()));
        let epoch = self.epoch_of(&checkpoint);
        if self
            .served_epochs
            .get(&epoch)
            .is_none_or(|(held, _)| *held < k)
        {
            self.served_epochs
                .insert(epoch, (k, PqObject::Vote(vote.clone())));
            while self.served_epochs.len() > MAX_SERVED_EPOCHS {
                self.served_epochs.pop_first();
            }
        }
        let mut out = vec![PqObject::Vote(vote.clone())];
        if let Ok(Some(certificate)) = self.add_vote(vote, &committee) {
            out.push(certificate);
        }
        out
    }

    /// SIMD-0772: try the objects that waited for an epoch record again;
    /// those still waiting stay. Returns what to send on.
    pub fn retry_awaiting(
        &mut self,
        mut committee_for: impl FnMut(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Vec<PqSend> {
        let waiting = std::mem::take(&mut self.awaiting);
        let mut out = Vec::new();
        for (source, bytes) in waiting {
            if let Ok(Some(send)) = self.on_object(source, &bytes, &mut committee_for) {
                out.push(send);
            }
        }
        out
    }

    /// Review r1 S4: [`Self::retry_awaiting`], once per root epoch (a
    /// missing record appears only when the root crosses into a new epoch).
    pub fn retry_awaiting_at_new_epoch(
        &mut self,
        committee_for: impl FnMut(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Vec<PqSend> {
        if self.awaiting.is_empty() || self.retried_at_epoch == self.root_epoch {
            return Vec::new();
        }
        self.retried_at_epoch = self.root_epoch;
        self.retry_awaiting(committee_for)
    }

    /// Review r1 S4: whether an object for `epoch` (waiting for a record)
    /// may be kept: its record can still appear (an epoch at most two past
    /// the root's; a past epoch's never does), a vote is for an interval
    /// the aggregator accepts, and `source` holds fewer than
    /// [`MAX_AWAITING_PER_SOURCE`].
    fn may_await(&self, source: &Pubkey, epoch: Epoch, vote_interval: Option<u64>) -> bool {
        let Some(root_epoch) = self.root_epoch else {
            return false;
        };
        if epoch <= root_epoch || epoch > root_epoch.saturating_add(2) {
            return false;
        }
        if vote_interval.is_some_and(|k| !self.aggregator.accepts(k)) {
            return false;
        }
        self.awaiting
            .iter()
            .filter(|(held, _)| held == source)
            .count()
            < MAX_AWAITING_PER_SOURCE
    }

    /// SIMD-0772: the number of objects waiting for an epoch record.
    pub fn num_awaiting(&self) -> usize {
        self.awaiting.len()
    }

    /// A whole object from `source`. Returns what to send on (a certificate
    /// this vote completed, or the answer to a catch-up request).
    pub fn on_object(
        &mut self,
        source: Pubkey,
        bytes: &[u8],
        mut committee_for: impl FnMut(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Result<Option<PqSend>, FinalityError> {
        if self
            .failures
            .get(&source)
            .is_some_and(|f| *f >= MAX_FAILURES_PER_SOURCE)
        {
            return Ok(None);
        }
        // No committee for the slot (this node is behind, or the slot is
        // beyond its epochs): not the peer's failure (review 3 S4).
        let mut no_committee = false;
        let decoded = PqObject::decode(bytes);
        let vote_interval = match &decoded {
            Ok(PqObject::Vote(vote)) => Some(vote.checkpoint.interval_index),
            _ => None,
        };
        let result = decoded.and_then(|object| match object {
            PqObject::Vote(vote) => {
                // S1: a vote the aggregator refuses whatever the committee
                // (malformed, or below its window: an old epoch's) is
                // refused before the committee lookup, which may rebuild an
                // old epoch's committee uncached.
                self.aggregator.precheck_old_vote(&vote.checkpoint)?;
                let committee = committee_for(vote.checkpoint.slot).inspect_err(|_| {
                    no_committee = true;
                })?;
                Ok(self.add_vote(vote, &committee)?.map(PqSend::All))
            }
            PqObject::Certificate(certificate) => {
                self.precheck_old_certificate(&certificate.checkpoint)?;
                self.accept_certificate(&certificate, &mut committee_for)?;
                Ok(None)
            }
            PqObject::Request { interval_index } => {
                Ok(self.answer(source, interval_index, Instant::now()))
            }
        });
        match &result {
            Ok(_) | Err(FinalityError::OutOfWindow { .. }) => {}
            // SIMD-0772: the record of the checkpoint's epoch or of the next
            // is not here yet: kept and tried again (not the peer's
            // failure, no certification).
            Err(FinalityError::AwaitingEpoch { epoch }) => {
                if self.may_await(&source, *epoch, vote_interval) {
                    if self.awaiting.len() >= MAX_AWAITING {
                        self.awaiting.pop_front();
                    }
                    self.awaiting.push_back((source, bytes.to_vec()));
                }
            }
            Err(_) if no_committee => {}
            Err(_) => {
                let failures = self.failures.entry(source).or_default();
                *failures = failures.saturating_add(1);
            }
        }
        result
    }

    /// Forget peers' failures (see [`FAILURE_RESET`]).
    pub fn reset_failures(&mut self) {
        self.failures.clear();
    }

    /// Catch-up, answering side: this node's own vote for `interval_index`,
    /// for `source` only, within the per-peer and global rate limits.
    /// PR4 e2e S3: both limits are charged before the lookup, a miss
    /// included, and the lookup decodes nothing ([`Self::served_vote`]).
    fn answer(&mut self, source: Pubkey, interval_index: u64, now: Instant) -> Option<PqSend> {
        if self
            .answered
            .get(&source)
            .is_some_and(|at| now.saturating_duration_since(*at) < ANSWER_INTERVAL_PER_SOURCE)
        {
            return None;
        }
        let (window, count) = &mut self.answer_budget;
        if now.saturating_duration_since(*window) >= Duration::from_secs(1) {
            *window = now;
            *count = 0;
        }
        if *count >= MAX_ANSWERS_PER_SECOND {
            return None;
        }
        if self.answered.len() >= MAX_SOURCES {
            self.answered
                .retain(|_, at| now.saturating_duration_since(*at) < ANSWER_INTERVAL_PER_SOURCE);
        }
        if self.answered.len() >= MAX_SOURCES {
            return None;
        }
        *count = count.saturating_add(1);
        self.answered.insert(source, now);
        let vote = self.served_vote(interval_index)?;
        Some(PqSend::To(source, vote))
    }

    /// This node's own vote for `interval_index`: a recent one, the newest
    /// of its epoch (SIMD-0772), or its signature in the certificate kept
    /// for a proven epoch (which survives a restart). PR4 e2e S3: from
    /// memory only (`certificate_votes`), no certificate is decoded here.
    fn served_vote(&self, interval_index: u64) -> Option<PqObject> {
        self.served
            .get(&interval_index)
            .or_else(|| {
                self.served_epochs
                    .values()
                    .chain(
                        self.certificate_votes
                            .values()
                            .filter_map(|(_, vote)| vote.as_ref()),
                    )
                    .find(|(k, _)| *k == interval_index)
                    .map(|(_, vote)| vote)
            })
            .cloned()
    }

    /// PR4 e2e S3: `me`'s vote in `certificate`, if it signed it.
    fn own_vote_in(certificate: &CheckpointCertificate, me: &Pubkey) -> Option<(u64, PqObject)> {
        let (_, level, signature) = certificate
            .signatures
            .iter()
            .find(|(voter, _, _)| voter == me)?;
        Some((
            certificate.checkpoint.interval_index,
            PqObject::Vote(CheckpointVote {
                checkpoint: certificate.checkpoint,
                voter: *me,
                level: *level,
                signature: signature.clone(),
            }),
        ))
    }

    /// PR4 e2e S3: keeps `me`'s vote in the certificate of `epoch` for the
    /// checkpoint at `slot` (`vote`, [`Self::own_vote_in`]) unless a newer
    /// certificate of the epoch is held; the newest `MAX_EPOCH_CERTIFICATES`
    /// epochs.
    fn keep_certificate_vote(&mut self, epoch: Epoch, slot: Slot, vote: Option<(u64, PqObject)>) {
        if self
            .certificate_votes
            .get(&epoch)
            .is_some_and(|(held, _)| *held >= slot)
        {
            return;
        }
        self.certificate_votes.insert(epoch, (slot, vote));
        while self.certificate_votes.len() > MAX_EPOCH_CERTIFICATES {
            self.certificate_votes.pop_first();
        }
    }

    /// PR4 e2e S3: (re)loads `certificate_votes` for `identity` from the
    /// certificates the status keeps (each decoded once here, at a root
    /// advance, not per request).
    fn load_certificate_votes(&mut self, identity: Pubkey) {
        self.certificate_votes.clear();
        self.certificate_votes_for = Some(identity);
        for epoch in self.status.epoch_certificate_epochs() {
            let Some(certificate) = self
                .status
                .epoch_certificate(epoch)
                .and_then(|encoded| CheckpointCertificate::decode(&encoded).ok())
            else {
                continue;
            };
            let vote = Self::own_vote_in(&certificate, &identity);
            self.keep_certificate_vote(epoch, certificate.checkpoint.slot, vote);
        }
    }

    /// Catch-up, asking side: a request for the votes of the newest rooted
    /// checkpoint that has no certificate yet, or (SIMD-0772) of the newest
    /// own checkpoint of the oldest epoch without a proof, when one is due at
    /// `now`. Review r1 M3: the two are asked for independently (the gap may
    /// last for good, and under the binding the newest one moves the rooting
    /// cap), each with its own timer, the one due longest first, and two
    /// requests at least [`CATCH_UP_SPACING`] apart (the answering side
    /// answers a peer once per [`ANSWER_INTERVAL_PER_SOURCE`]).
    pub fn catch_up(&mut self, now: Instant) -> Option<PqObject> {
        if self.status.is_halted() {
            self.catch_up = None;
            self.gap_catch_up = None;
            return None;
        }
        let gap = self
            .status
            .oldest_gap(self.interval)
            .and_then(|(_, held)| held)
            .map(|held| held.interval_index)
            .filter(|k| !self.certified.contains_key(k));
        match gap {
            None => self.gap_catch_up = None,
            Some(k)
                if self
                    .gap_catch_up
                    .as_ref()
                    .is_none_or(|catch_up| catch_up.interval_index != k) =>
            {
                self.gap_catch_up = Some(CatchUp {
                    interval_index: k,
                    next_request: now,
                    requests: 0,
                });
            }
            Some(_) => {}
        }
        // Asked for for as long as it lasts, more slowly after a while.
        let slow_down = |catch_up: &mut CatchUp| {
            catch_up.requests = 0;
            catch_up.next_request = now
                .checked_add(CATCH_UP_RETRY.saturating_mul(6))
                .unwrap_or(now);
        };
        if let Some(catch_up) = self.gap_catch_up.as_mut()
            && catch_up.requests >= MAX_CATCH_UP_REQUESTS
        {
            slow_down(catch_up);
        }
        let bound = self.status.is_consensus_bound();
        if let Some(catch_up) = self.catch_up.as_mut() {
            if self.certified.contains_key(&catch_up.interval_index) {
                self.catch_up = None;
            } else if catch_up.requests >= MAX_CATCH_UP_REQUESTS {
                // Review 15 M5: under the binding a member's root may be
                // held at the cap until this checkpoint is certified, and no
                // new rooted checkpoint would ask again: keep asking.
                if bound {
                    slow_down(catch_up);
                } else {
                    self.catch_up = None;
                }
            }
        }
        if self
            .last_request
            .is_some_and(|at| now.saturating_duration_since(at) < CATCH_UP_SPACING)
        {
            return None;
        }
        let due = |catch_up: &Option<CatchUp>| {
            catch_up
                .as_ref()
                .filter(|catch_up| now >= catch_up.next_request)
                .map(|catch_up| catch_up.next_request)
        };
        let gap_due = due(&self.gap_catch_up);
        let newest_due = due(&self.catch_up).filter(|_| {
            self.catch_up
                .as_ref()
                .map(|catch_up| catch_up.interval_index)
                != gap
        });
        let target = match (gap_due, newest_due) {
            (None, None) => return None,
            (Some(gap_at), Some(newest_at)) if newest_at < gap_at => self.catch_up.as_mut(),
            (Some(_), _) => self.gap_catch_up.as_mut(),
            (None, Some(_)) => self.catch_up.as_mut(),
        }?;
        target.requests = target.requests.saturating_add(1);
        target.next_request = now.checked_add(CATCH_UP_RETRY).unwrap_or(now);
        let interval_index = target.interval_index;
        self.last_request = Some(now);
        Some(PqObject::Request { interval_index })
    }

    /// Own votes to send again (each at most [`RESENDS`] times).
    pub fn resend(&mut self) -> Vec<PqObject> {
        self.my_votes
            .values_mut()
            .filter(|(_, left)| *left > 0)
            .map(|(object, left)| {
                *left = left.saturating_sub(1);
                object.clone()
            })
            .collect()
    }

    /// SIGAUDIT NC3: apply the certificate a pinned bootstrap verified with
    /// the downloaded snapshot (against the pinned keys only): verified here
    /// against the full committee like any certificate, after which the
    /// node's rooted chain must reach its checkpoint (or PQ finality halts).
    pub fn apply_boot_certificate(
        &mut self,
        encoded: &[u8],
        committee_for: impl FnOnce(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Result<Checkpoint, FinalityError> {
        let certificate = CheckpointCertificate::decode(encoded)?;
        self.verify_certificate(&certificate, committee_for)?;
        Ok(certificate.checkpoint)
    }

    /// SIMD-0772: the one check every certificate (received, built by the
    /// aggregator, or left by a pinned bootstrap) passes before it is
    /// recorded: [`CheckpointCertificate::verify`] against the two-epoch
    /// committee of its epoch.
    fn verify_certificate(
        &mut self,
        certificate: &CheckpointCertificate,
        committee_for: impl FnOnce(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Result<(), FinalityError> {
        let checkpoint = certificate.checkpoint;
        if !checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        // Already certified here: no ML-DSA verify for a replay.
        if self.certified.get(&checkpoint.interval_index) == Some(&checkpoint) {
            return Ok(());
        }
        let committee = committee_for(checkpoint.slot)?;
        certificate.verify(&self.domain, &committee)?;
        // Review r1 S8: kept and served without the signatures not checked.
        self.on_certified(&certificate.checked_only(&committee));
        Ok(())
    }

    /// PR4 review SF-1: a received certificate for an interval below the
    /// aggregator's window of which this node holds no own checkpoint is
    /// refused before the committee lookup, which may rebuild an old
    /// epoch's committee uncached, and before its ML-DSA verification:
    /// useless work (the tracker ignores intervals below its floor), and a
    /// genuine old certificate replayed would verify in full, uncharged.
    /// `OutOfWindow` is not charged to the peer, as for a vote. Not
    /// [`CheckpointAggregator::precheck_old_vote`]: its extra intervals are
    /// only the newest
    /// [`x1_mldsa_pq::finality::MAX_EXTRA_INTERVALS`] unproven ones, while the
    /// certificate that clears an epoch gap may be older;
    /// [`Self::own_checkpoint`] covers every unproven checkpoint. A
    /// malformed checkpoint is refused first (charged), as
    /// [`Self::accept_certificate`] would.
    fn precheck_old_certificate(&self, checkpoint: &Checkpoint) -> Result<(), FinalityError> {
        if !checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        let interval_index = checkpoint.interval_index;
        if interval_index < self.aggregator.lowest()
            && self.own_checkpoint(interval_index).is_none()
        {
            return Err(FinalityError::OutOfWindow { interval_index });
        }
        Ok(())
    }

    /// [`Self::verify_certificate`], or (owner decision 4) a certificate
    /// that reaches only the consensus level
    /// ([`CheckpointCertificate::verify_consensus`]): recorded for the
    /// consensus binding's fork choice and rooting cap, not PQ finality.
    fn accept_certificate(
        &mut self,
        certificate: &CheckpointCertificate,
        committee_for: impl FnOnce(Slot) -> Result<Arc<CheckpointCommittee>, FinalityError>,
    ) -> Result<(), FinalityError> {
        let checkpoint = certificate.checkpoint;
        if !checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        if self.certified.get(&checkpoint.interval_index) == Some(&checkpoint) {
            return Ok(());
        }
        let committee = committee_for(checkpoint.slot)?;
        match self.verify_certificate(certificate, |_| Ok(committee.clone())) {
            Err(err @ FinalityError::InsufficientStake { .. }) => {
                if self.consensus_certified.get(&checkpoint.interval_index) == Some(&checkpoint) {
                    return Ok(());
                }
                certificate
                    .verify_consensus(&self.domain, &committee)
                    .map_err(|_| err)?;
                self.on_consensus_certified(&certificate.checked_only(&committee));
                Ok(())
            }
            result => result,
        }
    }

    /// Owner decision 4: a certificate at the consensus level only.
    fn on_consensus_certified(&mut self, certificate: &CheckpointCertificate) {
        let checkpoint = certificate.checkpoint;
        if let Err(err) = self.tracker.apply(certificate) {
            self.halt(&format!(
                "two certificates for interval {}: {err:?}",
                checkpoint.interval_index
            ));
            return;
        }
        self.consensus_certified
            .insert(checkpoint.interval_index, checkpoint);
        self.status
            .record_certified(checkpoint.slot, checkpoint.block_id);
        self.check_consensus_against_own(checkpoint);
    }

    /// Owner decision 4: the consensus binding's cap counts from a
    /// consensus-level certified checkpoint once it is the own rooted one; a
    /// different one halts (as any certificate does).
    fn check_consensus_against_own(&mut self, certified: Checkpoint) {
        match self.own_checkpoint(certified.interval_index) {
            None => {}
            Some(own) if own == certified => self.status.record_consensus_final(certified.slot),
            Some(own) => self.halt(&format!(
                "certified checkpoint {certified:?} is not the rooted one {own:?}"
            )),
        }
    }

    /// The own rooted checkpoint of interval `k` (SIMD-0772: kept with the
    /// epoch progress while its epoch has no proof).
    fn own_checkpoint(&self, k: u64) -> Option<Checkpoint> {
        // Review r1 S3: of this domain's interval only (an index of another
        // interval is another checkpoint).
        self.own.get(&k).copied().or_else(|| {
            self.status
                .unproven_checkpoint(k, self.interval)
                .map(|(_, held)| Checkpoint {
                    interval_index: held.interval_index,
                    slot: held.slot,
                    block_id: held.block_id,
                    bank_hash: held.bank_hash,
                })
        })
    }

    fn add_vote(
        &mut self,
        vote: CheckpointVote,
        committee: &Arc<CheckpointCommittee>,
    ) -> Result<Option<PqObject>, FinalityError> {
        match self.aggregator.add_vote(vote, &self.domain, committee)? {
            AggregatorEvent::Counted | AggregatorEvent::Duplicate => Ok(None),
            AggregatorEvent::Certificate(certificate)
            | AggregatorEvent::ConsensusCertificate(certificate) => {
                // SIMD-0772: the aggregator's certificate goes through the
                // same check as a received one.
                let committee = committee.clone();
                self.accept_certificate(&certificate, |_| Ok(committee))?;
                let object = PqObject::Certificate(certificate);
                Ok(object.datagrams().is_some().then_some(object))
            }
            AggregatorEvent::Equivocation(evidence) => {
                self.status.add_evidence();
                let Some(left_out) = self.equivocation_log_slot(Instant::now()) else {
                    return Ok(None);
                };
                error!(
                    "X1 PQ finality: {} signed two checkpoints for interval {}: {:?} and {:?} \
                     ({left_out} earlier reports not logged)",
                    evidence.first.voter,
                    evidence.first.checkpoint.interval_index,
                    evidence.first.checkpoint,
                    evidence.second.checkpoint,
                );
                datapoint_error!(
                    "x1-pq-finality-equivocation",
                    ("voter", evidence.first.voter.to_string(), String),
                    (
                        "interval_index",
                        evidence.first.checkpoint.interval_index,
                        i64
                    ),
                    ("left_out", left_out, i64),
                );
                Ok(None)
            }
        }
    }

    /// Section 3 item 15: whether an equivocation report may be logged at
    /// `now` ([`MAX_EQUIVOCATION_LOGS`] per [`EQUIVOCATION_LOG_WINDOW`]):
    /// `Some(the number left out since the last logged)`, or `None` (left
    /// out, counted).
    fn equivocation_log_slot(&mut self, now: Instant) -> Option<u64> {
        let (window, logged, left_out) = &mut self.equivocation_logs;
        if now.saturating_duration_since(*window) >= EQUIVOCATION_LOG_WINDOW {
            *window = now;
            *logged = 0;
        }
        if *logged >= MAX_EQUIVOCATION_LOGS {
            *left_out = left_out.saturating_add(1);
            return None;
        }
        *logged = logged.saturating_add(1);
        Some(std::mem::take(left_out))
    }

    fn on_certified(&mut self, certificate: &CheckpointCertificate) {
        let checkpoint = certificate.checkpoint;
        if let Err(err) = self.tracker.apply(certificate) {
            self.halt(&format!(
                "two certificates for interval {}: {err:?}",
                checkpoint.interval_index
            ));
            return;
        }
        self.certified.insert(checkpoint.interval_index, checkpoint);
        self.certificates
            .insert(checkpoint.interval_index, certificate.clone());
        // SIGAUDIT GD1: fork choice and rooting follow the newest certified
        // checkpoint under the consensus binding. SIMD-0772 (owner decision
        // 4): at once, as for a consensus-level certificate: the epoch-gap
        // rule holds back PQ finality only.
        self.status
            .record_certified(checkpoint.slot, checkpoint.block_id);
        self.check_against_own(checkpoint);
    }

    /// A certified checkpoint becomes PQ-final once it is this node's own
    /// rooted checkpoint of the interval (SIMD-0772: and the epoch-gap rule
    /// allows it, [`PqFinalityStatus::on_own_certified`]); a different one
    /// halts.
    fn check_against_own(&mut self, certified: Checkpoint) {
        let k = certified.interval_index;
        // SIMD-0772: an own checkpoint of an epoch without a proof is kept
        // with the epoch progress after the root has moved on.
        match self.own_checkpoint(k) {
            None => {}
            Some(own) if own == certified => {
                // Owner decision 4: the rooting cap counts from it whatever
                // the epoch-gap rule says.
                self.status.record_consensus_final(certified.slot);
                let encoded = self
                    .certificates
                    .get(&k)
                    .map(CheckpointCertificate::encode)
                    .unwrap_or_default();
                // PR4 e2e S3: its own vote, for catch-up after the vote
                // itself left `served`.
                if let Some(me) = self.me
                    && let Some(certificate) = self.certificates.get(&k)
                {
                    let vote = Self::own_vote_in(certificate, &me);
                    let slot = certificate.checkpoint.slot;
                    self.keep_certificate_vote(self.epoch_of(&certified), slot, vote);
                }
                let finalized = self.status.on_own_certified(
                    progress_checkpoint(&certified, self.interval),
                    self.epoch_of(&certified),
                    self.own_banks.get(&k).cloned(),
                    &encoded,
                );
                // SIMD-0772 rule 3: a PQ-finalized checkpoint of the own
                // chain (review r1 S5: directly, every earlier epoch proven):
                // a lost record resumes from the newest.
                if let Some(newest) = finalized.iter().max_by_key(|checkpoint| checkpoint.slot) {
                    self.resume_vote_record(LastVote {
                        slot: newest.slot,
                        block_id: newest.block_id,
                        bank_hash: newest.bank_hash,
                    });
                }
                if finalized.is_empty() && !self.status.is_halted() {
                    debug!(
                        "X1 PQ finality: checkpoint {certified:?} certified, waiting for a proof \
                         of an earlier epoch"
                    );
                }
                for checkpoint in finalized {
                    info!(
                        "X1 PQ finality: slot {} PQ-finalized (interval {})",
                        checkpoint.slot, checkpoint.interval_index
                    );
                    datapoint_info!(
                        "x1-pq-finality",
                        ("pq_finalized_slot", checkpoint.slot, i64),
                        ("interval_index", checkpoint.interval_index, i64),
                    );
                }
            }
            Some(own) => {
                self.halt(&format!(
                    "certified checkpoint {certified:?} is not the rooted one {own:?}"
                ));
            }
        }
    }

    fn halt(&self, why: &str) {
        if self.status.halt_with_reason(why) {
            error!(
                "X1 PQ finality HALTED: {why}. BLS finality disagrees with the ML-DSA \
                 checkpoints: treat every slot after the last PQ-finalized one as unsafe"
            );
            datapoint_error!("x1-pq-finality-halted", ("reason", why, String));
        }
    }
}

/// How much a vote signed with `key` counts, for the choice among the keys of
/// one identity: its stake over the two epochs (PQ finality), then its stake
/// in the checkpoint's own epoch (owner decision 4, the consensus level).
fn signing_preference(key: &SignerKey) -> (u128, u64) {
    let [current, next] = key.weights.map(u128::from);
    (current.saturating_add(next), key.current)
}

/// SIMD-0772 rule 3: the last-vote record's form of `checkpoint`.
fn last_vote(checkpoint: &Checkpoint) -> LastVote {
    LastVote {
        slot: checkpoint.slot,
        block_id: checkpoint.block_id,
        bank_hash: checkpoint.bank_hash,
    }
}

/// The epoch progress's form of `checkpoint`.
fn progress_checkpoint(checkpoint: &Checkpoint, interval: u64) -> ProgressCheckpoint {
    ProgressCheckpoint {
        interval,
        interval_index: checkpoint.interval_index,
        slot: checkpoint.slot,
        block_id: checkpoint.block_id,
        bank_hash: checkpoint.bank_hash,
    }
}

/// SIMD-0772: the frozen record of `epoch`, from `bank`'s stakes of that
/// epoch only (each staked vote account's node identity, stake and anchor
/// as the epoch's stakes hold them, and all the admitted stake): the same on
/// every node of the chain, and unaffected by later anchor changes. `None`
/// while `bank` has no stakes for the epoch.
pub fn epoch_record(bank: &Bank, epoch: Epoch) -> Option<EpochRecord> {
    let mut record = EpochRecord::new(epoch, 0);
    record.total_stake = solana_runtime::x1_pq_finality::for_each_epoch_vote_account(
        bank,
        epoch,
        |vote, node_identity, stake, data| {
            record.insert_vote_account(vote, node_identity, stake, data)
        },
    )?;
    Some(record)
}

/// SIMD-0772: public keys seen for node identities (gossip bindings, this
/// node's own keys), kept while a record in use still has an anchor they
/// open: the live identity cache drops a key as soon as the live anchor
/// changes, but the records of the current and next epoch may still name
/// it. A key counts only where it opens a record's commitment.
#[derive(Debug, Default)]
pub struct CheckpointKeys {
    keys: HashMap<Pubkey, Vec<CandidateKey>>,
}

/// A candidate key of a node identity: (level, public key).
pub type CandidateKey = (Level, Arc<Vec<u8>>);

impl CheckpointKeys {
    /// Remember `public_key` for `identity` (at most
    /// [`MAX_KEYS_PER_SIGNER`] per identity, the newest).
    pub fn observe(&mut self, identity: Pubkey, level: Level, public_key: Arc<Vec<u8>>) {
        let keys = self.keys.entry(identity).or_default();
        if keys
            .iter()
            .any(|(held_level, held)| *held_level == level && *held == public_key)
        {
            return;
        }
        if keys.len() >= MAX_KEYS_PER_SIGNER {
            keys.remove(0);
        }
        keys.push((level, public_key));
    }

    /// The keys known for `identity`.
    pub fn candidates(&self, identity: &Pubkey) -> Vec<(Level, Arc<Vec<u8>>)> {
        self.keys.get(identity).cloned().unwrap_or_default()
    }

    /// Keep only the keys that open an anchor in one of `records`.
    pub fn retain(&mut self, records: &[&EpochRecord]) {
        self.keys.retain(|identity, keys| {
            keys.retain(|(level, public_key)| {
                records
                    .iter()
                    .any(|record| record.identity_opens(identity, *level, public_key))
            });
            !keys.is_empty()
        });
    }

    pub fn len(&self) -> usize {
        self.keys.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// SIMD-0772: the two-epoch committee of `current` (the checkpoint's epoch)
/// and `next`, with the keys of `keys`, the gossip bindings of `cache` and
/// this node's own `my_keys` (every key seen is remembered in `keys`).
pub fn build_checkpoint_committee(
    current: &EpochRecord,
    next: &EpochRecord,
    cache: Option<&MlDsaIdentityCache>,
    keys: &mut CheckpointKeys,
    me: &Pubkey,
    my_keys: &[Arc<MlDsaIdentityKeypair>],
) -> CheckpointCommittee {
    for identity in current.identities().chain(next.identities()) {
        if let Some(bound) = cache.and_then(|cache| cache.get(identity)) {
            keys.observe(*identity, bound.level, bound.public_key.clone());
        }
    }
    for key in my_keys {
        keys.observe(*me, key.level(), Arc::new(key.public_key().to_vec()));
    }
    CheckpointCommittee::from_records(current, next, |identity| keys.candidates(identity))
}

/// Review 15 M8: whether `root_bank`'s chain holds the boot certificate's
/// `checkpoint` (by bank hash, which commits to the block and its parent):
/// `None` while the root has not reached its slot, or when the root is so far
/// past it that SlotHashes no longer covers it.
pub fn boot_checkpoint_on_chain(checkpoint: &Checkpoint, root_bank: &Bank) -> Option<bool> {
    if root_bank.slot() < checkpoint.slot {
        return None;
    }
    if root_bank.slot() == checkpoint.slot {
        return Some(root_bank.hash().to_bytes() == checkpoint.bank_hash);
    }
    let slot_hashes = root_bank.get_slot_hashes()?;
    if let Some(hash) = slot_hashes.get(&checkpoint.slot) {
        return Some(hash.to_bytes() == checkpoint.bank_hash);
    }
    // Covered (an older ancestor is listed) but absent: not on this chain.
    slot_hashes
        .iter()
        .any(|slot_hash| slot_hash.slot < checkpoint.slot)
        .then_some(false)
}

/// The epoch's committee: the stake of every node identity, keyed by the
/// ML-DSA keys the identity cache holds and the on-chain anchors confirm.
/// This node's own key is added from `my_keys` when its anchor commits to it
/// (its own binding is not in the gossip cache).
/// SIMD-0772: used for the FEC set (shred) signatures; checkpoints use
/// [`build_checkpoint_committee`].
pub fn build_committee(
    bank: &Bank,
    slot: Slot,
    cache: &MlDsaIdentityCache,
    me: &Pubkey,
    my_keys: &[Arc<MlDsaIdentityKeypair>],
) -> Option<Committee> {
    let stakes = bank
        .epoch_stakes_from_slot(slot)?
        .node_id_to_vote_accounts();
    let mut committee = Committee::from_identity_cache(
        stakes.iter().map(|(id, node)| (*id, node.total_stake)),
        cache,
    );
    if committee.get(me).is_none()
        && let Some(node) = stakes.get(me)
    {
        'anchors: for anchor in cache.anchors(me) {
            for key in my_keys {
                if committee
                    .insert_anchored(
                        *me,
                        node.total_stake,
                        anchor,
                        key.level(),
                        Arc::new(key.public_key().to_vec()),
                    )
                    .is_ok()
                {
                    break 'anchors;
                }
            }
        }
    }
    Some(committee)
}

pub struct PqCheckpointServiceConfig {
    pub exit: Arc<AtomicBool>,
    pub interval: u64,
    pub sharable_banks: SharableBanks,
    pub cluster_info: Arc<ClusterInfo>,
    pub mldsa_identity_cache: Option<Arc<RwLock<MlDsaIdentityCache>>>,
    pub egress: mpsc::Sender<EgressMessage>,
    pub rooted_receiver: Receiver<PqRooted>,
    pub datagram_receiver: Receiver<Datagram>,
    /// Shared with the commitment service and snapshot gossip, which cap
    /// `finalized` and SnapshotHashes at it while it is enforced.
    pub status: Arc<PqFinalityStatus>,
    /// Gap 6 step 2: the blockstore's FEC set roots (signing queue and
    /// verified roots); `None` disables FEC set signatures.
    pub mldsa_fec_roots: Option<Arc<MlDsaFecRoots>>,
    /// SIMD-0772 rule 3: the committed parent links (from the blockstore:
    /// `voting_utils::x1_committed_parent`) that tell whether a checkpoint
    /// descends from the last vote after a restart (`None`: undecided, no
    /// vote until a PQ-finalized checkpoint).
    pub parent_of: Option<ParentOf>,
}

/// The thread that runs [`PqCheckpointState`] on Votor's traffic.
pub struct PqCheckpointService {
    thread: JoinHandle<()>,
    status: Arc<PqFinalityStatus>,
}

impl PqCheckpointService {
    pub fn new(config: PqCheckpointServiceConfig) -> Self {
        let status = config.status.clone();
        let root_bank = config.sharable_banks.root();
        let state = PqCheckpointState::with_status(
            Self::domain(&root_bank, &config.cluster_info, config.interval),
            status.clone(),
        )
        .with_epoch_schedule(root_bank.epoch_schedule().clone());
        let state = match config.parent_of.clone() {
            Some(parent_of) => state.with_parent_of(parent_of),
            None => state,
        };
        // Review r1 M2: a cluster created with the checkpoints gate active:
        // a node starting at the genesis root has cast no checkpoint vote.
        if root_bank.slot() == 0 && gates_on(&root_bank) {
            status.note_genesis_start(&config.cluster_info.id());
        }
        let thread = Builder::new()
            .name("solVotorPqCkpt".to_string())
            .spawn(move || Self::run(config, state))
            .unwrap();
        Self { thread, status }
    }

    pub fn status(&self) -> &Arc<PqFinalityStatus> {
        &self.status
    }

    /// External audit M4: the checkpoint domain of `root_bank`'s cluster,
    /// this restart (shred version) and the interval in force.
    fn domain(
        root_bank: &Bank,
        cluster_info: &ClusterInfo,
        base_interval: u64,
    ) -> CheckpointDomain {
        CheckpointDomain {
            genesis_hash: root_bank.genesis_hash().to_bytes(),
            shred_version: cluster_info.my_shred_version(),
            interval: checkpoint_interval(root_bank, base_interval),
        }
    }

    pub fn join(self) -> thread::Result<()> {
        self.thread.join()
    }

    /// SIGAUDIT GD1 and external audit M4: the checkpoint domain follows
    /// `root_bank` (the interval switches with the consensus gate: a new
    /// domain, so votes cut with the old interval no longer count), and the
    /// consensus binding follows the gate while PQ finality is enforced.
    /// `active`: [`is_active`] on `root_bank` (review r1 SF4: from the
    /// caller's per-epoch cache, not a scan of the vote accounts per call).
    fn sync_domain(
        root_bank: &Bank,
        active: bool,
        cluster_info: &ClusterInfo,
        base_interval: u64,
        state: &mut PqCheckpointState,
        status: &Arc<PqFinalityStatus>,
    ) {
        let domain = Self::domain(root_bank, cluster_info, base_interval);
        if *state.domain() != domain {
            info!(
                "X1 PQ finality: checkpoint domain now {domain:?} (was {:?})",
                state.domain()
            );
            // Review r1 M1: rule 3 holds across the switch.
            state.switch_domain(domain, root_bank.epoch_schedule().clone());
            // Review 15 M7: a certificate of the old domain is not served.
            status.remove_latest_certificate();
        }
        let consensus_active = active
            && root_bank
                .feature_set
                .is_active(&enable_mldsa_checkpoint_consensus::id());
        if status.is_enforced() && consensus_active {
            if status.start_consensus(root_bank.slot(), domain.interval) {
                info!(
                    "X1 PQ finality binds consensus from root {}: no vote or root while halted, \
                     roots capped at {} intervals past the last PQ-final checkpoint",
                    root_bank.slot(),
                    solana_runtime::x1_pq_finality::MAX_ROOT_INTERVALS_PAST_PQ_FINAL,
                );
            }
        } else if status.is_consensus_bound() {
            status.stop_consensus();
        }
    }

    fn run(config: PqCheckpointServiceConfig, mut state: PqCheckpointState) {
        let PqCheckpointServiceConfig {
            exit,
            interval: base_interval,
            sharable_banks,
            cluster_info,
            mldsa_identity_cache,
            egress,
            rooted_receiver,
            datagram_receiver,
            status,
            mldsa_fec_roots,
            parent_of: _,
        } = config;
        let mut last_failure_reset = Instant::now();
        let mut ingress = PqIngress::default();
        let mut ingress_epoch = None;
        let mut active_cache = ActiveCache::default();
        let mut committees: HashMap<Epoch, (Instant, Arc<Committee>)> = HashMap::new();
        // SIMD-0772: the frozen record of each epoch in use (built once from
        // the epoch's stakes), the keys seen for them, and the two-epoch
        // checkpoint committees (rebuilt as keys arrive).
        let mut records: BTreeMap<Epoch, Arc<EpochRecord>> = BTreeMap::new();
        let mut checkpoint_keys = CheckpointKeys::default();
        // Review r2 N3: each kept with the identity (and keys) it was built
        // for: after a set-identity it is rebuilt at once.
        let mut checkpoint_committees: HashMap<Epoch, (Instant, Pubkey, Arc<CheckpointCommittee>)> =
            HashMap::new();
        // Review r2 S2: the root epoch (and identity, review r3 S2) a
        // blocked last-vote record was last reported at.
        let mut reported_vote_blocked: Option<(Epoch, Pubkey)> = None;
        // SIMD-0772: the root epoch an epoch gap was last reported at.
        let mut reported_gap: Option<Epoch> = None;
        // SIMD-0772 (owner decision 3): the root epoch the BLS fallback was
        // last reported at.
        let mut reported_fallback: Option<Epoch> = None;
        // SIMD-0772 rule 3: a root bank without the gates was seen.
        let mut saw_gates_off = false;
        let mut last_resend = Instant::now();
        let mut last_committee_publish: Option<(Epoch, Instant)> = None;
        // PR4 combined review S1: a rebuild changed a cached committee
        // (a binding arrived, a key changed), so the shred path gets it at
        // the next publish check instead of up to COMMITTEE_PUBLISH_INTERVAL
        // later.
        let committee_changed = Cell::new(false);
        let mut reported_stall: Option<u64> = None;
        // NEXT-REVIEW C14: the root enforcement started at in this process.
        let mut enforced_at: Option<Slot> = None;
        // Review 15 S7: the highest root Votor reported; the shared root bank
        // can lag it (PqRooted is sent before the root is set), and syncing
        // the domain against an older root could switch the interval back.
        let mut highest_rooted: Slot = 0;
        // Review r1 M4: the newest root seen (shared root bank or Votor's
        // report): enforcement does not start at an older one.
        let mut seen_root: Slot = 0;
        // Review r1 S1: the newest root bank known (Votor's report can be
        // ahead of the shared root bank): checkpoint committees are built
        // from it, e.g. at the first slot of an epoch, where only the new
        // root's bank holds the next epoch's stakes.
        let mut newest_root_bank = sharable_banks.root();
        // Review 15 M7: the certificate of a previous run is not served (it
        // may be below the snapshots advertised now, or of another domain).
        status.remove_latest_certificate();
        // SIGAUDIT NC3: the certificate a pinned bootstrap left (verified
        // against the pins). Review 15 M8: its checkpoint is compared with
        // the rooted chain (PQ finality halts on a mismatch), whether or not
        // the full committee is known yet; separately it is verified
        // against the committee once checkpoints are active (at most every
        // COMMITTEE_REFRESH, for BOOT_CERTIFICATE_TIMEOUT from the first
        // active iteration), which records it for the consensus binding.
        let mut boot_certificate = status.boot_certificate();
        let mut boot_checkpoint = boot_certificate
            .as_deref()
            .and_then(|encoded| CheckpointCertificate::decode(encoded).ok())
            .map(|certificate| certificate.checkpoint);
        let mut boot_file = boot_certificate.is_some();
        let mut boot_started: Option<Instant> = None;
        let mut boot_last_attempt: Option<Instant> = None;
        let check_boot_checkpoint = |boot_checkpoint: &mut Option<Checkpoint>, root_bank: &Bank| {
            let Some(checkpoint) = *boot_checkpoint else {
                return;
            };
            match boot_checkpoint_on_chain(&checkpoint, root_bank) {
                Some(true) => {
                    info!(
                        "X1 PQ finality: the rooted chain (root {}) holds the boot certificate's \
                         checkpoint {checkpoint:?}",
                        root_bank.slot()
                    );
                    *boot_checkpoint = None;
                }
                Some(false) => {
                    let why = format!(
                        "the rooted chain (root {}) does not hold the boot certificate's \
                         checkpoint {checkpoint:?}",
                        root_bank.slot()
                    );
                    if status.halt_with_reason(&why) {
                        error!("X1 PQ finality HALTED: {why}");
                        datapoint_error!("x1-pq-finality-halted", ("reason", why, String));
                    }
                    *boot_checkpoint = None;
                }
                None if root_bank.slot()
                    > checkpoint.slot.saturating_add(MAX_BOOT_CHECK_DISTANCE) =>
                {
                    warn!(
                        "X1 PQ finality: the boot certificate's checkpoint {checkpoint:?} could \
                         not be compared with the rooted chain (root {} is past SlotHashes)",
                        root_bank.slot()
                    );
                    *boot_checkpoint = None;
                }
                None => {}
            }
        };
        let send_one = |send: PqSend| {
            let (peer, object) = match send {
                PqSend::All(object) => (None, object),
                PqSend::To(peer, object) => (Some(peer), object),
            };
            for message in object.datagrams().into_iter().flatten() {
                let message = match peer {
                    None => EgressMessage::Broadcast(message),
                    Some(peer) => EgressMessage::Unicast { peer, message },
                };
                if egress.try_send(message).is_err() {
                    warn!(
                        "X1 PQ finality: Votor egress full or closed, checkpoint fragment dropped"
                    );
                }
            }
        };
        let send = |objects: Vec<PqObject>| {
            for object in objects {
                send_one(PqSend::All(object));
            }
        };
        let my_keys = || {
            cluster_info
                .mldsa_slot_signer()
                .read()
                .unwrap()
                .as_ref()
                .map(|signer| signer.keys.clone())
                .unwrap_or_default()
        };
        while !exit.load(Ordering::Relaxed) {
            let root_bank = sharable_banks.root();
            let me = cluster_info.id();
            let keys = my_keys();
            if root_bank.slot() > newest_root_bank.slot() {
                newest_root_bank = root_bank.clone();
            }
            state.observe_root_epoch(newest_root_bank.epoch());
            let committee_bank = std::cell::RefCell::new(newest_root_bank.clone());
            // Review r2 N3: the identity and keys committees are built for
            // (updated with them before `on_rooted`).
            let committee_identity = std::cell::RefCell::new((me, keys.clone()));
            let mut committee_for = |slot: Slot| -> Option<Arc<Committee>> {
                let cache = mldsa_identity_cache.as_ref()?;
                let epoch = root_bank.epoch_schedule().get_epoch(slot);
                if let Some((built, committee)) = committees.get(&epoch)
                    && committee_is_fresh(built.elapsed(), committee)
                {
                    return Some(committee.clone());
                }
                let committee = Arc::new(build_committee(
                    &root_bank,
                    slot,
                    &cache.read().unwrap(),
                    &me,
                    &keys,
                )?);
                if committees
                    .get(&epoch)
                    .is_some_and(|(_, cached)| **cached != *committee)
                {
                    committee_changed.set(true);
                }
                committees.retain(|e, _| e.saturating_add(1) >= root_bank.epoch());
                committees.insert(epoch, (Instant::now(), committee.clone()));
                Some(committee)
            };
            // SIMD-0772: the checkpoint committee of a slot's epoch `E`, from
            // the records of `E` and `E + 1` (AwaitingEpoch while either is
            // not available here).
            let oldest_needed = status
                .epoch_progress()
                .and_then(|progress| progress.unproven.keys().next().copied())
                .unwrap_or(root_bank.epoch())
                .min(root_bank.epoch().saturating_sub(1));
            records.retain(|epoch, _| *epoch >= oldest_needed);
            checkpoint_committees.retain(|epoch, _| *epoch >= oldest_needed);
            let mut checkpoint_committee_for =
                |slot: Slot| -> Result<Arc<CheckpointCommittee>, FinalityError> {
                    let bank = committee_bank.borrow().clone();
                    let epoch = bank.epoch_schedule().get_epoch(slot);
                    let (me, keys) = committee_identity.borrow().clone();
                    if let Some((built, built_for, committee)) = checkpoint_committees.get(&epoch)
                        && *built_for == me
                        && built.elapsed() < COMMITTEE_REFRESH_UNKEYED
                    {
                        return Ok(committee.clone());
                    }
                    let mut record = |epoch: Epoch| -> Result<Arc<EpochRecord>, FinalityError> {
                        if let Some(record) = records.get(&epoch) {
                            return Ok(record.clone());
                        }
                        let record = Arc::new(
                            epoch_record(&bank, epoch)
                                .ok_or(FinalityError::AwaitingEpoch { epoch })?,
                        );
                        records.insert(epoch, record.clone());
                        // Review r1 N4: evicted from the middle: the oldest
                        // two (an epoch gap's committee) and the newest stay.
                        while records.len() > MAX_RECORDS {
                            let Some(evict) = records.keys().nth(2).copied() else {
                                break;
                            };
                            records.remove(&evict);
                        }
                        Ok(record)
                    };
                    let current = record(epoch)?;
                    let next = record(epoch.saturating_add(1))?;
                    let cache = mldsa_identity_cache
                        .as_ref()
                        .map(|cache| cache.read().unwrap());
                    let committee = Arc::new(build_checkpoint_committee(
                        &current,
                        &next,
                        cache.as_deref(),
                        &mut checkpoint_keys,
                        &me,
                        &keys,
                    ));
                    drop(cache);
                    checkpoint_keys.retain(&records.values().map(Arc::as_ref).collect::<Vec<_>>());
                    checkpoint_committees.insert(epoch, (Instant::now(), me, committee.clone()));
                    Ok(committee)
                };
            // Gap 6 step 2: publish the committees of the root's epoch and
            // the next for the shred path's FEC set signatures (every few
            // seconds, and at once after a rebuild changed one; built from
            // the cache, refreshed every COMMITTEE_REFRESH, or
            // COMMITTEE_REFRESH_UNKEYED while one has an unkeyed member).
            if let Some(fec_roots) = mldsa_fec_roots
                .as_deref()
                .filter(|_| mldsa_fec_roots::is_gate_active(&root_bank))
                && (committee_changed.get()
                    || last_committee_publish.is_none_or(|(epoch, at)| {
                        epoch != root_bank.epoch() || at.elapsed() >= COMMITTEE_PUBLISH_INTERVAL
                    }))
            {
                last_committee_publish = Some((root_bank.epoch(), Instant::now()));
                for epoch in [root_bank.epoch(), root_bank.epoch().saturating_add(1)] {
                    let first_slot = root_bank.epoch_schedule().get_first_slot_in_epoch(epoch);
                    if let Some(committee) = committee_for(first_slot.max(root_bank.slot())) {
                        fec_roots.set_committee(epoch, committee);
                    }
                }
                // What changed is published (rebuilds above included).
                committee_changed.set(false);
            }
            // Enforcement follows the gate: it starts with the first root
            // advance Votor reports under the gate (at the root then), and
            // ends if the gates are no longer active on the root bank.
            // SIMD-0772 (owner decision 3): below the keyed-stake margin
            // `finalized` falls back to BLS finality, explicitly; capping
            // re-engages at the first root reported above it again.
            let gates = gates_on(&root_bank);
            let active = active_cache.is_active(&root_bank);
            if !gates {
                if status.is_enforced() {
                    status.stop_enforcing();
                }
                status.clear_bls_fallback();
                saw_gates_off = true;
            } else {
                // SIMD-0772 rule 3: this node saw the gate activate, so it
                // has cast no checkpoint vote: an empty last-vote record.
                if saw_gates_off {
                    saw_gates_off = false;
                    status.note_gate_activation(&me);
                }
                // (Also once per process: a restart during the fallback.)
                // Review r1 M4: not on a shared root bank older than a root
                // Votor reported (it may be of the epoch before).
                if !active
                    && !status.is_halted()
                    && root_bank.slot() >= highest_rooted
                    && (status.is_enforced()
                        || !status.is_bls_fallback()
                        || reported_fallback.is_none())
                {
                    let epoch = root_bank.epoch();
                    let ended = status.enter_bls_fallback(epoch);
                    if ended || reported_fallback != Some(epoch) {
                        reported_fallback = Some(epoch);
                        error!(
                            "X1 PQ finality: keyed stake of epoch {epoch} is below the {} bps \
                             margin: finalized falls back to BLS finality (root {}){}",
                            MIN_KEYED_STAKE_BPS,
                            root_bank.slot(),
                            if ended { "; PQ capping ended" } else { "" },
                        );
                        datapoint_error!(
                            "x1-pq-bls-fallback",
                            ("fallback", true, bool),
                            ("epoch", epoch, i64),
                            ("root", root_bank.slot(), i64),
                        );
                    }
                }
            }
            track_enforced_at(&mut enforced_at, status.is_enforced(), root_bank.slot());
            seen_root = seen_root.max(root_bank.slot());
            if root_bank.slot() >= highest_rooted {
                Self::sync_domain(
                    &root_bank,
                    active,
                    &cluster_info,
                    base_interval,
                    &mut state,
                    &status,
                );
            }
            let domain = *state.domain();
            check_boot_checkpoint(&mut boot_checkpoint, &root_bank);
            // Review 15 M5: only a committee member's roots are capped.
            if status.is_consensus_bound() {
                status.set_consensus_member(
                    checkpoint_committee_for(root_bank.slot()).is_ok_and(|c| c.contains(&me)),
                );
            }
            // SIMD-0772 (owner decision 2): an epoch without a proof stops
            // `finalized` for good unless a late proof arrives: alert once
            // per root epoch while it lasts.
            // Review r1 M5: also when this node holds no own checkpoint of
            // the epoch (it missed it: no proof can ever match here).
            if let Some((gap_epoch, held)) = status.oldest_gap(domain.interval)
                && reported_gap != Some(root_bank.epoch())
            {
                reported_gap = Some(root_bank.epoch());
                error!(
                    "X1 PQ finality: epoch {gap_epoch} has no verified checkpoint proof: \
                     finalized is withheld for every later epoch (SIMD-0772 epoch-gap rule) until \
                     one arrives (root {}, finalized {:?}){}. If the epoch can never be proven, \
                     the operator reset is deliberate: docs/x1-pq/01-votor-certificates.md \
                     section 6 item 13",
                    root_bank.slot(),
                    status.finalized_slot(),
                    if held.is_none() {
                        "; this node holds no own rooted checkpoint of that epoch (it missed the \
                         epoch, e.g. down for longer than an epoch), so no proof can match: only \
                         the operator reset clears it"
                    } else {
                        ""
                    },
                );
                datapoint_error!(
                    "x1-pq-epoch-gap",
                    ("epoch", gap_epoch, i64),
                    ("root", root_bank.slot(), i64),
                    ("own_checkpoint", held.is_some(), bool),
                );
            }
            // Review r2 S2: a committee member whose last-vote record is lost,
            // undecided or off its rooted chain casts no checkpoint vote
            // (lost, undecided: until a PQ-finalized checkpoint of its own
            // chain; off-record: until the operator resets the record):
            // alert once per root epoch and identity while it lasts.
            if active
                && reported_vote_blocked != Some((root_bank.epoch(), me))
                && let Some(reason) = state.vote_blocked(&me)
                && checkpoint_committee_for(root_bank.slot()).is_ok_and(|c| c.contains(&me))
            {
                reported_vote_blocked = Some((root_bank.epoch(), me));
                let gap = status.oldest_gap(domain.interval);
                let way_back = if reason == "off-record" {
                    "it votes again only after the operator investigates and resets the record \
                     (x1-pq-last-vote.reset)"
                        .to_string()
                } else {
                    match gap {
                        Some((epoch, None)) => format!(
                            "it waits for a PQ-finalized checkpoint of its own chain, which \
                             cannot come before the operator reset of the epoch progress: epoch \
                             {epoch} is unproven and this node holds no own checkpoint of it"
                        ),
                        Some((epoch, Some(_))) => format!(
                            "it waits for a PQ-finalized checkpoint of its own chain, which needs \
                             a late proof of the unproven epoch {epoch} first"
                        ),
                        None => {
                            "it waits for a PQ-finalized checkpoint of its own chain".to_string()
                        }
                    }
                };
                error!(
                    "X1 PQ finality: {me} is a checkpoint committee member but casts no \
                     checkpoint vote: its last-vote record is {reason} (SIMD-0772 rule 3); \
                     {way_back} (root {}; docs/x1-pq/01-votor-certificates.md section 6 item 13)",
                    root_bank.slot(),
                );
                datapoint_error!(
                    "x1-pq-vote-blocked",
                    ("reason", reason, String),
                    ("root", root_bank.slot(), i64),
                    ("gap_epoch", gap.map_or(-1, |(epoch, _)| epoch as i64), i64),
                    (
                        "own_checkpoint",
                        gap.is_some_and(|(_, held)| held.is_some()),
                        bool
                    ),
                );
            }
            if active
                && let Some(encoded) = boot_certificate.as_deref()
                && boot_last_attempt.is_none_or(|at| at.elapsed() >= COMMITTEE_REFRESH)
            {
                boot_last_attempt = Some(Instant::now());
                let started = *boot_started.get_or_insert_with(Instant::now);
                match state.apply_boot_certificate(encoded, &mut checkpoint_committee_for) {
                    Ok(checkpoint) => {
                        info!(
                            "X1 PQ finality: boot certificate for slot {} verified against the \
                             committee",
                            checkpoint.slot
                        );
                        boot_certificate = None;
                    }
                    Err(err) if started.elapsed() > BOOT_CERTIFICATE_TIMEOUT => {
                        // Not a halt: the committee may still lack bindings.
                        // The rooted chain is compared with the pinned
                        // checkpoint regardless (Review 15 M8).
                        error!(
                            "X1 PQ finality: the boot certificate did not verify against the \
                             committee within {BOOT_CERTIFICATE_TIMEOUT:?}: {err:?}"
                        );
                        datapoint_error!(
                            "x1-pq-boot-certificate-unverified",
                            ("error", format!("{err:?}"), String),
                        );
                        boot_certificate = None;
                    }
                    Err(err) => {
                        debug!("X1 PQ finality: boot certificate not applied yet: {err:?}")
                    }
                }
            }
            // The file goes once both are settled (a restart before then
            // repeats them).
            if boot_file && boot_certificate.is_none() && boot_checkpoint.is_none() {
                boot_file = false;
                status.remove_boot_certificate();
            }
            // External audit M5: alert when PQ finality trails the root.
            // NEXT-REVIEW C14: not before the first checkpoint interval
            // after enforcement started has passed (until then `finalized`
            // may still stand where it started, e.g. at a boot checkpoint).
            if let Some(finalized) = status
                .finalized_slot()
                .filter(|_| stall_alert_due(enforced_at, root_bank.slot(), domain.interval))
            {
                let behind = root_bank.slot().saturating_sub(finalized);
                let stalled = behind > STALL_ALERT_INTERVALS.saturating_mul(domain.interval);
                let k = root_bank
                    .slot()
                    .checked_div(domain.interval)
                    .unwrap_or_default();
                if stalled && reported_stall != Some(k) {
                    reported_stall = Some(k);
                    error!(
                        "X1 PQ finality stalled: finalized at slot {finalized}, root {} ({behind} \
                         slots behind; halted: {}){}",
                        root_bank.slot(),
                        status.is_halted(),
                        if status.is_consensus_bound() {
                            "; rooting stops at the cap"
                        } else {
                            ""
                        },
                    );
                    datapoint_error!(
                        "x1-pq-finality-stalled",
                        ("finalized_slot", finalized, i64),
                        ("root", root_bank.slot(), i64),
                        ("halted", status.is_halted(), bool),
                    );
                }
            }
            crossbeam_channel::select! {
                recv(rooted_receiver) -> rooted => {
                    let Ok(rooted) = rooted else { break };
                    // The event handler only sends while the gate is active.
                    // Enforcement starts at the new root's own bank (the
                    // shared root bank can be one root behind): its account
                    // state is still complete there, and is pinned.
                    let new_root_bank = rooted.root_bank.clone().unwrap_or_else(|| root_bank.clone());
                    highest_rooted = highest_rooted.max(new_root_bank.slot());
                    check_boot_checkpoint(&mut boot_checkpoint, &new_root_bank);
                    // The event handler cut these checkpoints with the
                    // interval of this bank.
                    let running = active_cache.is_active(&new_root_bank);
                    // Review r1 M4: not at a root older than one already
                    // seen (a queued report), nor below the margin.
                    let newest = new_root_bank.slot() >= seen_root;
                    seen_root = seen_root.max(new_root_bank.slot());
                    if running && newest && status.start_enforcing(&new_root_bank) {
                        enforced_at = Some(new_root_bank.slot());
                        info!(
                            "X1 PQ finality enforced from slot {}: finalized follows \
                             ML-DSA checkpoint certificates",
                            new_root_bank.slot()
                        );
                    }
                    status.on_root(&new_root_bank);
                    // External audit L12: at each new epoch, drop the
                    // reassembly state of peers no longer staked.
                    if ingress_epoch != Some(new_root_bank.epoch()) {
                        ingress_epoch = Some(new_root_bank.epoch());
                        ingress.retain_sources(|node| is_votor_staked(&new_root_bank, node));
                    }
                    Self::sync_domain(
                        &new_root_bank,
                        running,
                        &cluster_info,
                        base_interval,
                        &mut state,
                        &status,
                    );
                    // Review r1 S1: the committee from the newest root bank.
                    if new_root_bank.slot() > newest_root_bank.slot() {
                        newest_root_bank = new_root_bank.clone();
                        *committee_bank.borrow_mut() = new_root_bank.clone();
                    }
                    // Review r1 N3: the identity and keys as they are now
                    // (a set-identity during the wait).
                    let me = cluster_info.id();
                    let keys = my_keys();
                    *committee_identity.borrow_mut() = (me, keys.clone());
                    send(state.on_rooted(&rooted, &me, &keys, &mut checkpoint_committee_for));
                }
                recv(datagram_receiver) -> datagram => {
                    let Ok(Datagram { peer_pubkey, message, .. }) = datagram else { break };
                    if !active {
                        continue;
                    }
                    let Some(object) = ingress.insert(peer_pubkey, &message) else {
                        continue;
                    };
                    {
                        match state.on_object(peer_pubkey, &object, &mut checkpoint_committee_for) {
                            Ok(Some(out)) => send_one(out),
                            Ok(None) => {}
                            Err(err) => debug!(
                                "X1 PQ finality: object from {peer_pubkey} refused: {err:?}"
                            ),
                        }
                    }
                }
                default(Duration::from_millis(500)) => {}
            }
            if last_resend.elapsed() >= RESEND_INTERVAL {
                last_resend = Instant::now();
                send(state.resend());
            }
            if let Some(request) = state.catch_up(Instant::now()) {
                send(vec![request]);
            }
            for out in state.retry_awaiting_at_new_epoch(&mut checkpoint_committee_for) {
                send_one(out);
            }
            if last_failure_reset.elapsed() >= FAILURE_RESET {
                last_failure_reset = Instant::now();
                state.reset_failures();
            }
        }
    }
}

/// A channel's two ends.
pub type Channel<T> = (Sender<T>, Receiver<T>);

/// Channels the validator wires: the event handler sends root advances,
/// the BLS sigverifier forwards fragments.
pub fn channels() -> (Channel<PqRooted>, Channel<Datagram>) {
    (
        crossbeam_channel::bounded(1_024),
        crossbeam_channel::bounded(PQ_DATAGRAM_CHANNEL_SIZE),
    )
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use {
        super::*,
        agave_votor_messages::consensus_message::BlockId,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_runtime::{
            bank::SlotLeader,
            bank_forks::BankForks,
            genesis_utils::{
                ValidatorVoteKeypairs, activate_feature, create_genesis_config,
                create_genesis_config_with_vote_accounts,
            },
            x1_pq_finality::{
                LAST_VOTE_FILE, LAST_VOTE_RESET_FILE, MAX_ROOT_INTERVALS_PAST_PQ_FINAL,
            },
        },
        solana_signer::Signer,
        x1_mldsa_identity::{Level, MlDsaIdentityBinding, cache::AnchoredKey},
        x1_mldsa_pq::fragment::{MAX_FRAGMENTS, PACKET_MTU},
    };

    const INTERVAL: u64 = 4;
    const GENESIS: CheckpointDomain = CheckpointDomain {
        genesis_hash: [9; 32],
        shred_version: 3,
        interval: INTERVAL,
    };

    struct Validator {
        identity: Pubkey,
        vote: Pubkey,
        key: Arc<MlDsaIdentityKeypair>,
    }

    impl Validator {
        fn new(seed: u8, level: Level) -> Self {
            Self {
                identity: Pubkey::new_from_array([seed; 32]),
                vote: Pubkey::new_from_array([seed.wrapping_add(100); 32]),
                key: Arc::new(MlDsaIdentityKeypair::from_seed(level, &[seed; 32]).unwrap()),
            }
        }

        fn anchor(&self) -> AnchoredKey {
            anchor_of(&self.identity, &self.vote, &self.key)
        }
    }

    fn anchor_of(identity: &Pubkey, vote: &Pubkey, key: &MlDsaIdentityKeypair) -> AnchoredKey {
        AnchoredKey {
            vote_account: *vote,
            level: key.level().as_u8(),
            commitment: x1_mldsa_program::identity_anchor::commitment(
                key.level().as_u8(),
                key.public_key(),
                identity,
                vote,
            ),
        }
    }

    /// Equal stakes of 100 in the checkpoint's epoch and the next, the same
    /// keys: 3 of 4 reach 60 %.
    fn committee(validators: &[Validator]) -> Arc<CheckpointCommittee> {
        Arc::new(two_epoch_committee(validators, &[100; 16], &[100; 16]))
    }

    /// The record of an epoch: `validators[i]` anchored with its key and
    /// `stakes[i]` (0: not in the epoch).
    fn record_of(epoch: Epoch, validators: &[Validator], stakes: &[u64]) -> EpochRecord {
        let mut record = EpochRecord::new(epoch, stakes.iter().take(validators.len()).sum());
        for (v, stake) in validators.iter().zip(stakes) {
            let anchor = v.anchor();
            record.insert(
                v.vote,
                x1_mldsa_pq::checkpoint_committee::RecordAccount {
                    node_identity: v.identity,
                    stake: *stake,
                    level: anchor.level,
                    commitment: anchor.commitment,
                },
            );
        }
        record
    }

    /// The two-epoch committee of `validators` with `current` and `next`
    /// stakes (each validator's own key).
    fn two_epoch_committee(
        validators: &[Validator],
        current: &[u64],
        next: &[u64],
    ) -> CheckpointCommittee {
        CheckpointCommittee::from_records(
            &record_of(0, validators, current),
            &record_of(1, validators, next),
            |identity| {
                validators
                    .iter()
                    .filter(|v| v.identity == *identity)
                    .map(|v| (v.key.level(), Arc::new(v.key.public_key().to_vec())))
                    .collect()
            },
        )
    }

    /// The two-epoch committee of `current` and `next`, 100 of stake each,
    /// with every key of both known.
    fn committee_of(current: &[Validator], next: &[Validator]) -> Arc<CheckpointCommittee> {
        Arc::new(CheckpointCommittee::from_records(
            &record_of(0, current, &[100; 16]),
            &record_of(1, next, &[100; 16]),
            |identity| {
                current
                    .iter()
                    .chain(next)
                    .filter(|v| v.identity == *identity)
                    .map(|v| (v.key.level(), Arc::new(v.key.public_key().to_vec())))
                    .collect()
            },
        ))
    }

    fn checkpoint(k: u64, slot: Slot, block: u8) -> Checkpoint {
        Checkpoint {
            interval_index: k,
            slot,
            block_id: [block; 32],
            bank_hash: [block.wrapping_add(1); 32],
        }
    }

    /// Review 15 M8: the boot certificate's checkpoint against the rooted
    /// chain, by bank hash, at and past its slot.
    #[test]
    fn boot_checkpoint_against_the_rooted_chain() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot| {
            let bank = Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ));
            bank.freeze();
            bank
        };
        bank0.freeze();
        let bank1 = child(&bank0, 1);
        let bank2 = child(&bank1, 2);
        let bank4 = child(&bank2, 4);
        // Another fork: 1 -> 3 -> 5 (no slot 2).
        let bank3 = child(&bank1, 3);
        let bank5 = child(&bank3, 5);
        let at_2 = |bank_hash: [u8; 32]| Checkpoint {
            interval_index: 1,
            slot: 2,
            block_id: [0; 32],
            bank_hash,
        };
        let genuine = at_2(bank2.hash().to_bytes());
        let other = at_2([9; 32]);
        assert_eq!(boot_checkpoint_on_chain(&genuine, &bank1), None);
        assert_eq!(boot_checkpoint_on_chain(&genuine, &bank2), Some(true));
        assert_eq!(boot_checkpoint_on_chain(&other, &bank2), Some(false));
        assert_eq!(boot_checkpoint_on_chain(&genuine, &bank4), Some(true));
        assert_eq!(boot_checkpoint_on_chain(&other, &bank4), Some(false));
        assert_eq!(boot_checkpoint_on_chain(&genuine, &bank5), Some(false));
    }

    #[test]
    fn rooted_checkpoints_follow_the_rooted_chain() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let mut parent = bank_forks.read().unwrap().root_bank();
        let mut banks = vec![parent.clone()];
        // Slots 4, 7 and 8 are skipped; 6 has no block id.
        for slot in [1, 2, 3, 5, 6, 9, 10] {
            let bank = Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ));
            if slot != 6 {
                bank.set_block_id(Some(BlockId::from(Hash::new_from_array([slot as u8; 32]))));
            }
            banks.push(bank.clone());
            parent = bank;
        }
        let tip = parent;
        let slots = |old_root, tip: &Arc<Bank>| -> Vec<(u64, Slot)> {
            rooted_checkpoints(old_root, tip, INTERVAL)
                .iter()
                .map(|c| (c.interval_index, c.slot))
                .collect()
        };
        // Interval 1 (slot 4 skipped) -> 5, interval 2 (7, 8 skipped) -> 9.
        assert_eq!(slots(0, &tip), vec![(1, 5), (2, 9)]);
        // An interval already rooted is not reported again.
        assert_eq!(slots(5, &tip), vec![(2, 9)]);
        assert_eq!(slots(6, &tip), vec![(2, 9)]);
        assert_eq!(slots(9, &tip), vec![]);
        assert_eq!(slots(3, &banks[4]), vec![(1, 5)]);
        // No block id, no checkpoint (the vote could not name the block).
        assert_eq!(slots(3, &banks[5]), vec![(1, 5)]);
        assert_eq!(slots(0, &banks[3]), vec![]);
        assert_eq!(rooted_checkpoints(0, &tip, 0), vec![]);
        let c = rooted_checkpoints(0, &tip, INTERVAL)[0];
        assert_eq!(c.block_id, [5; 32]);
        assert_eq!(c.bank_hash, banks[4].hash().to_bytes());
    }

    #[test]
    fn objects_fit_votor_datagrams() {
        for (level, fragments) in [(Level::MlDsa44, 3), (Level::MlDsa87, 5)] {
            let v = Validator::new(1, level);
            let vote = PqObject::Vote(CheckpointVote::sign(
                &v.key,
                &GENESIS,
                checkpoint(1, 900, 1),
                v.identity,
            ));
            let datagrams = vote.datagrams().unwrap();
            assert_eq!(datagrams.len(), fragments, "{level:?}");
            for d in &datagrams {
                assert!(d.len() <= VOTOR_FRAGMENT_MTU && d.len() < PACKET_MTU);
                assert!(fragment::is_fragment(d));
            }
            assert_eq!(PqObject::decode(&vote.encode()).unwrap(), vote);
        }
        // A certificate travels whole only while it fits MAX_FRAGMENTS: 7
        // ML-DSA-44 signers do, 8 do not (every node then builds its own).
        let validators: Vec<_> = (1..=8).map(|i| Validator::new(i, Level::MlDsa44)).collect();
        let votes: Vec<_> = validators
            .iter()
            .map(|v| CheckpointVote::sign(&v.key, &GENESIS, checkpoint(1, 900, 1), v.identity))
            .collect();
        let seven = PqObject::Certificate(
            CheckpointCertificate::from_votes(votes[..7].iter().cloned()).unwrap(),
        );
        assert_eq!(seven.datagrams().unwrap().len(), MAX_FRAGMENTS - 1);
        assert_eq!(PqObject::decode(&seven.encode()).unwrap(), seven);
        let eight = PqObject::Certificate(CheckpointCertificate::from_votes(votes).unwrap());
        assert!(eight.datagrams().is_none());
        assert!(PqObject::decode(&[3, 1, 2]).is_err());
    }

    /// Several validators running [`PqCheckpointState`], exchanging every
    /// object as Votor datagrams (fragments delivered in reverse order).
    struct Network {
        validators: Vec<Validator>,
        states: Vec<PqCheckpointState>,
        ingress: Vec<PqIngress>,
        committee: Arc<CheckpointCommittee>,
        /// Validators that receive nothing (offline, or missed the votes).
        offline: Vec<bool>,
    }

    impl Network {
        fn new(n: u8) -> Self {
            let validators: Vec<_> = (1..=n).map(|i| Validator::new(i, Level::MlDsa44)).collect();
            Self {
                committee: committee(&validators),
                states: (0..n).map(|_| PqCheckpointState::new(GENESIS)).collect(),
                ingress: (0..n).map(|_| PqIngress::default()).collect(),
                offline: vec![false; usize::from(n)],
                validators,
            }
        }

        /// SIMD-0772: validators whose statuses apply the epoch-gap rule,
        /// with `epoch_schedule`.
        fn with_epoch_rule(n: u8, epoch_schedule: &EpochSchedule) -> Self {
            let mut net = Self::new(n);
            net.states = (0..n)
                .map(|_| {
                    PqCheckpointState::with_status(
                        GENESIS,
                        Arc::new(PqFinalityStatus::with_epoch_rule(
                            GENESIS.genesis_hash,
                            GENESIS.shred_version,
                        )),
                    )
                    .with_epoch_schedule(epoch_schedule.clone())
                })
                .collect();
            net
        }

        fn root(&mut self, i: usize, root: Slot, checkpoint: Checkpoint) -> Vec<PqObject> {
            self.root_bank(i, root, checkpoint, None)
        }

        fn root_bank(
            &mut self,
            i: usize,
            root: Slot,
            checkpoint: Checkpoint,
            bank: Option<Arc<Bank>>,
        ) -> Vec<PqObject> {
            let committee = self.committee.clone();
            self.states[i].on_rooted(
                &PqRooted {
                    root,
                    checkpoints: vec![checkpoint],
                    banks: bank.into_iter().collect(),
                    root_bank: None,
                },
                &self.validators[i].identity,
                std::slice::from_ref(&self.validators[i].key),
                |_| Ok(committee.clone()),
            )
        }

        /// Deliver `objects` from `from` to every other validator, and what
        /// they produce in turn, until nothing is left.
        fn deliver(&mut self, from: usize, objects: Vec<PqObject>) {
            self.deliver_sends(from, objects.into_iter().map(PqSend::All).collect());
        }

        /// Returns the number of datagrams sent.
        fn deliver_sends(&mut self, from: usize, sends: Vec<PqSend>) -> usize {
            let mut sent = 0;
            let mut queue: Vec<(usize, Option<Pubkey>, Bytes)> = vec![];
            let enqueue = |queue: &mut Vec<_>, from: usize, send: PqSend| {
                let (to, object) = match send {
                    PqSend::All(object) => (None, object),
                    PqSend::To(to, object) => (Some(to), object),
                };
                for d in object.datagrams().unwrap().into_iter().rev() {
                    assert!(d.len() <= VOTOR_FRAGMENT_MTU && d.len() < PACKET_MTU);
                    queue.push((from, to, d));
                }
            };
            for send in sends {
                enqueue(&mut queue, from, send);
            }
            while !queue.is_empty() {
                let (from, only, datagram) = queue.remove(0);
                sent += 1;
                let source = self.validators[from].identity;
                for to in (0..self.states.len()).filter(|to| *to != from) {
                    if self.offline[to]
                        || only.is_some_and(|only| only != self.validators[to].identity)
                    {
                        continue;
                    }
                    let Some(object) = self.ingress[to].insert(source, &datagram) else {
                        continue;
                    };
                    let committee = self.committee.clone();
                    if let Ok(Some(out)) =
                        self.states[to].on_object(source, &object, |_| Ok(committee.clone()))
                    {
                        enqueue(&mut queue, to, out);
                    }
                }
            }
            sent
        }

        fn pq_finalized(&self, i: usize) -> Option<Slot> {
            self.states[i].status().pq_finalized_slot()
        }
    }

    #[test]
    fn validators_reach_pq_finality_over_fragments() {
        let mut net = Network::new(4);
        let c = checkpoint(2, 9, 7);
        // Validators 0..3 root the checkpoint and sign; 3 has not rooted it
        // yet when the votes arrive.
        let mut sent = vec![];
        for i in 0..3 {
            sent.push(net.root(i, 10, c));
        }
        for (i, objects) in sent.into_iter().enumerate() {
            assert!(matches!(objects.as_slice(), [PqObject::Vote(_)]));
            net.deliver(i, objects);
        }
        for i in 0..3 {
            assert_eq!(net.pq_finalized(i), Some(9), "validator {i}");
        }
        // 3 holds a certificate but has not rooted the block: not final yet.
        assert_eq!(net.pq_finalized(3), None);
        let late = net.root(3, 12, c);
        assert_eq!(net.pq_finalized(3), Some(9));
        net.deliver(3, late);
        for i in 0..4 {
            assert!(!net.states[i].status().is_halted());
            assert_eq!(net.states[i].status().evidence_count(), 0);
        }
        // Each validator re-sends its own vote a bounded number of times.
        for _ in 0..RESENDS {
            assert_eq!(net.states[0].resend().len(), 1);
        }
        assert!(net.states[0].resend().is_empty());
    }

    #[test]
    fn below_threshold_is_not_final() {
        let mut net = Network::new(4);
        let c = checkpoint(1, 5, 3);
        for i in 0..2 {
            let objects = net.root(i, 6, c);
            net.deliver(i, objects);
        }
        for i in 0..4 {
            assert_eq!(net.pq_finalized(i), None);
        }
    }

    /// BLS finality forged for one validator: its rooted checkpoint is not
    /// the one 60 % of the stake signed with ML-DSA. It halts PQ finality
    /// instead of following.
    #[test]
    fn forged_bls_finality_halts_pq_finality() {
        let mut net = Network::new(4);
        let honest = checkpoint(1, 5, 3);
        let forged = checkpoint(1, 5, 4);
        let objects = net.root(3, 6, forged);
        net.deliver(3, objects);
        for i in 0..3 {
            let objects = net.root(i, 6, honest);
            net.deliver(i, objects);
        }
        for i in 0..3 {
            assert_eq!(net.pq_finalized(i), Some(5));
        }
        assert_eq!(net.pq_finalized(3), None);
        assert!(net.states[3].status().is_halted());
        // Later honest checkpoints do not resume it, and (SIMD-0772 rule
        // 3) the halted node signs none of them.
        let next = checkpoint(2, 9, 5);
        for i in 0..4 {
            let objects = net.root(i, 10, next);
            if i == 3 {
                assert!(!objects.iter().any(|o| matches!(o, PqObject::Vote(_))));
                assert!(!net.states[3].my_votes.contains_key(&2));
            }
            net.deliver(i, objects);
        }
        assert_eq!(net.pq_finalized(0), Some(9));
        assert_eq!(net.pq_finalized(3), None);
    }

    #[test]
    fn equivocation_is_evidence() {
        let mut net = Network::new(4);
        let v = &net.validators[1];
        let first = PqObject::Vote(CheckpointVote::sign(
            &v.key,
            &GENESIS,
            checkpoint(1, 5, 3),
            v.identity,
        ));
        let second = PqObject::Vote(CheckpointVote::sign(
            &v.key,
            &GENESIS,
            checkpoint(1, 6, 4),
            v.identity,
        ));
        net.deliver(1, vec![first, second.clone()]);
        assert_eq!(net.states[0].status().evidence_count(), 1);
        // External audit L12: replayed, it is not verified and counted again.
        net.deliver(1, vec![second.clone(), second]);
        assert_eq!(net.states[0].status().evidence_count(), 1);
    }

    /// Section 3 item 15: equivocation reports are logged at most
    /// `MAX_EQUIVOCATION_LOGS` per window; the next window's first report
    /// carries the number left out.
    #[test]
    fn equivocation_logs_are_rate_limited() {
        let net = Network::new(4);
        let mut state = net.states.into_iter().next().unwrap();
        let t0 = Instant::now();
        state.equivocation_logs = (t0, 0, 0);
        assert_eq!(state.equivocation_log_slot(t0), Some(0));
        for _ in 1..MAX_EQUIVOCATION_LOGS {
            assert!(state.equivocation_log_slot(t0).is_some());
        }
        for _ in 0..1_000 {
            assert_eq!(state.equivocation_log_slot(t0), None);
        }
        let later = t0 + EQUIVOCATION_LOG_WINDOW;
        assert_eq!(state.equivocation_log_slot(later), Some(1_000));
        assert_eq!(state.equivocation_log_slot(later), Some(0));
    }

    /// Section 3 item 15: the reassembly state is bounded: past
    /// `MAX_SOURCES` peers a new peer's fragments are dropped (the known
    /// peers' are still taken), and a peer's pending objects are bounded.
    #[test]
    fn ingress_sources_are_bounded() {
        let object = vec![7u8; 2 * VOTOR_FRAGMENT_MTU];
        let fragments = fragment::fragment(&object, VOTOR_FRAGMENT_MTU).unwrap();
        let mut ingress = PqIngress::default();
        let sources: Vec<Pubkey> = (0..MAX_SOURCES + 10)
            .map(|_| Pubkey::new_unique())
            .collect();
        for source in &sources {
            assert_eq!(ingress.insert(*source, &fragments[0]), None);
        }
        assert_eq!(ingress.num_sources(), MAX_SOURCES);
        // A kept peer completes its object; a peer past the cap does not.
        let deliver_rest = |ingress: &mut PqIngress, source| {
            fragments[1..]
                .iter()
                .filter_map(|fragment| ingress.insert(source, fragment))
                .last()
        };
        assert!(fragments.len() >= 2);
        assert_eq!(deliver_rest(&mut ingress, sources[0]), Some(object.clone()));
        let late = sources[MAX_SOURCES + 1];
        assert_eq!(ingress.insert(late, &fragments[0]), None);
        assert_eq!(deliver_rest(&mut ingress, late), None);
        assert_eq!(ingress.num_sources(), MAX_SOURCES);
    }

    /// External audit L12: the reassembly state of peers staked in none of
    /// the previous, current and next epochs is dropped.
    #[test]
    fn ingress_sources_outside_the_staked_set_are_dropped() {
        let validator = ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new());
        let genesis = create_genesis_config_with_vote_accounts(
            1_000_000_000,
            std::slice::from_ref(&validator),
            vec![100],
        );
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let staked = validator.node_keypair.pubkey();
        let gone = Pubkey::new_unique();
        assert!(is_votor_staked(&bank, &staked));
        assert!(!is_votor_staked(&bank, &gone));
        let mut ingress = PqIngress::default();
        // A first fragment of a two-fragment object from each.
        let object = vec![7u8; 2 * VOTOR_FRAGMENT_MTU];
        let first = fragment::fragment(&object, VOTOR_FRAGMENT_MTU)
            .unwrap()
            .remove(0);
        for source in [staked, gone] {
            assert_eq!(ingress.insert(source, &first), None);
        }
        assert_eq!(ingress.num_sources(), 2);
        ingress.retain_sources(|node| is_votor_staked(&bank, node));
        assert_eq!(ingress.num_sources(), 1);
        assert!(ingress.sources.contains_key(&staked));
    }

    /// External audit I7: a root advance the full channel did not take goes
    /// with the next one, its checkpoints first, at most the newest
    /// `MAX_CARRIED_CHECKPOINTS`.
    #[test]
    fn carried_root_advance_merges_in_order() {
        let rooted = |root, ks: std::ops::Range<u64>| PqRooted {
            root,
            checkpoints: ks.map(|k| checkpoint(k, k * 10, k as u8)).collect(),
            banks: vec![],
            root_bank: None,
        };
        let merged = rooted(30, 3..4).merged_after(rooted(20, 1..3));
        assert_eq!(merged.root, 30);
        assert_eq!(
            merged
                .checkpoints
                .iter()
                .map(|c| c.interval_index)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let merged = rooted(1_000, 60..100).merged_after(rooted(600, 0..60));
        assert_eq!(merged.checkpoints.len(), MAX_CARRIED_CHECKPOINTS);
        assert_eq!(merged.checkpoints[0].interval_index, 36);
        assert_eq!(merged.checkpoints.last().unwrap().interval_index, 99);
        // Review r1 N5: not across the consensus gate turning on (another
        // interval); with the same gate state, carried.
        let bank = |consensus: bool| {
            let mut genesis_config = create_genesis_config(1_000_000).genesis_config;
            if consensus {
                activate_feature(&mut genesis_config, enable_mldsa_checkpoint_consensus::id());
            }
            Some(Arc::new(Bank::new_for_tests(&genesis_config)))
        };
        let (off, on) = (bank(false), bank(true));
        let with_bank = |root, ks, root_bank: &Option<Arc<Bank>>| PqRooted {
            root_bank: root_bank.clone(),
            ..rooted(root, ks)
        };
        let merged = with_bank(30, 3..4, &on).merged_after(with_bank(20, 1..3, &off));
        assert_eq!(merged.checkpoints.len(), 1);
        let merged = with_bank(30, 3..4, &on).merged_after(with_bank(20, 1..3, &on));
        assert_eq!(merged.checkpoints.len(), 3);
    }

    /// NEXT-REVIEW C14: no stall alert before enforcement has run one
    /// checkpoint interval.
    #[test]
    fn stall_alert_waits_one_interval_after_enforcement() {
        assert!(!stall_alert_due(None, 10_000, 100));
        assert!(!stall_alert_due(Some(1_000), 1_000, 100));
        assert!(!stall_alert_due(Some(1_000), 1_099, 100));
        assert!(stall_alert_due(Some(1_000), 1_100, 100));
        // Review r1 M5: a status restored from the ledger directory is
        // enforced from the start: the alert counts from the first root seen
        // (before, it never fired after a restart with saved progress).
        let mut enforced_at = None;
        track_enforced_at(&mut enforced_at, true, 5_000);
        assert_eq!(enforced_at, Some(5_000));
        track_enforced_at(&mut enforced_at, true, 5_400);
        assert_eq!(enforced_at, Some(5_000));
        assert!(stall_alert_due(enforced_at, 5_100, 100));
        track_enforced_at(&mut enforced_at, false, 5_500);
        assert_eq!(enforced_at, None);
    }

    /// SIGAUDIT NC3: the certificate of a new PQ-final checkpoint is written
    /// to the ledger directory (served to bootstrapping nodes); a boot
    /// certificate is verified against the full committee and then holds the
    /// rooted chain to it: a node whose rooted checkpoint differs halts.
    #[test]
    fn boot_certificate_and_latest_certificate_file() {
        use solana_runtime::x1_pq_finality::{
            BOOT_CERTIFICATE_FILE, LATEST_CERTIFICATE_FILE, halt_marker_path,
        };
        let net = Network::new(4);
        let c = checkpoint(1, 5, 3);
        let certificate = CheckpointCertificate::from_votes(
            net.validators[..3]
                .iter()
                .map(|v| CheckpointVote::sign(&v.key, &GENESIS, c, v.identity)),
        )
        .unwrap();
        let encoded = certificate.encode();
        let committee = net.committee.clone();
        let committee_for = |_| Ok(committee.clone());
        let rooted = |checkpoint| PqRooted {
            root: 6,
            checkpoints: vec![checkpoint],
            banks: vec![],
            root_bank: None,
        };

        // A booting node: the certificate left by the bootstrap is read,
        // verified, and the node's chain reaches its checkpoint: PQ-final,
        // and the certificate is written for the next booting node.
        let ledger = tempfile::TempDir::new().unwrap();
        std::fs::write(ledger.path().join(BOOT_CERTIFICATE_FILE), &encoded).unwrap();
        let status = Arc::new(PqFinalityStatus::with_halt_marker(halt_marker_path(
            ledger.path(),
        )));
        assert_eq!(status.boot_certificate().as_deref(), Some(&encoded[..]));
        let mut node = PqCheckpointState::with_status(GENESIS, status.clone());
        // No committee yet: retried later.
        assert!(
            node.apply_boot_certificate(&encoded, |_| {
                Err(FinalityError::AwaitingEpoch { epoch: 1 })
            })
            .is_err()
        );
        assert_eq!(node.apply_boot_certificate(&encoded, committee_for), Ok(c));
        status.remove_boot_certificate();
        assert!(status.boot_certificate().is_none());
        node.on_rooted(&rooted(c), &Pubkey::new_unique(), &[], committee_for);
        assert_eq!(status.pq_finalized_slot(), Some(5));
        let written = std::fs::read(ledger.path().join(LATEST_CERTIFICATE_FILE)).unwrap();
        assert_eq!(
            CheckpointCertificate::decode(&written).unwrap(),
            certificate
        );

        // A booting node whose snapshot put it on another chain: halted.
        let ledger = tempfile::TempDir::new().unwrap();
        let status = Arc::new(PqFinalityStatus::with_halt_marker(halt_marker_path(
            ledger.path(),
        )));
        let mut node = PqCheckpointState::with_status(GENESIS, status.clone());
        assert_eq!(node.apply_boot_certificate(&encoded, committee_for), Ok(c));
        node.on_rooted(
            &rooted(checkpoint(1, 5, 4)),
            &Pubkey::new_unique(),
            &[],
            committee_for,
        );
        assert!(status.is_halted());
        assert!(!ledger.path().join(LATEST_CERTIFICATE_FILE).exists());

        // A certificate from another cluster restart is refused.
        let mut other = PqCheckpointState::new(CheckpointDomain {
            shred_version: GENESIS.shred_version + 1,
            ..GENESIS
        });
        assert!(
            other
                .apply_boot_certificate(&encoded, committee_for)
                .is_err()
        );
    }

    /// S1: a vote below the aggregator's window (an old epoch's interval)
    /// or not a checkpoint of the interval is refused before the committee
    /// lookup (no committee rebuild); an out-of-window vote is not charged
    /// to the peer, a malformed one is.
    #[test]
    fn old_votes_are_refused_before_the_committee_lookup() {
        let net = Network::new(4);
        let mut state = PqCheckpointState::new(GENESIS);
        state.aggregator.purge_below(10);
        let source = Pubkey::new_unique();
        let lookups = std::cell::Cell::new(0);
        let committee = net.committee.clone();
        let committee_for = |_| {
            lookups.set(lookups.get() + 1);
            Ok(committee.clone())
        };
        let vote = |c| {
            PqObject::Vote(CheckpointVote::sign(
                &net.validators[0].key,
                &GENESIS,
                c,
                net.validators[0].identity,
            ))
            .encode()
        };
        // An old interval (below the window).
        assert_eq!(
            state.on_object(source, &vote(checkpoint(2, 2 * INTERVAL, 3)), committee_for),
            Err(FinalityError::OutOfWindow { interval_index: 2 })
        );
        assert_eq!(lookups.get(), 0);
        assert!(!state.failures.contains_key(&source));
        // Not a checkpoint of the interval (slot before its start).
        assert_eq!(
            state.on_object(source, &vote(checkpoint(12, 5, 3)), committee_for),
            Err(FinalityError::NotACheckpoint)
        );
        assert_eq!(lookups.get(), 0);
        assert_eq!(state.failures.get(&source), Some(&1));
        // In the window: looked up and counted.
        assert_eq!(
            state.on_object(
                source,
                &vote(checkpoint(12, 12 * INTERVAL, 3)),
                committee_for
            ),
            Ok(None)
        );
        assert_eq!(lookups.get(), 1);
    }

    /// PR4 review SF-1: a genuine certificate below the aggregator's window
    /// of which this node holds no own checkpoint is refused before the
    /// committee lookup (no committee rebuild, no ML-DSA verification) and
    /// not charged to the peer; a malformed one is refused first and
    /// charged; one in the window is looked up and certified.
    #[test]
    fn old_certificates_are_refused_before_the_committee_lookup() {
        let net = Network::new(4);
        let mut state = PqCheckpointState::new(GENESIS);
        state.aggregator.purge_below(10);
        let source = Pubkey::new_unique();
        let lookups = std::cell::Cell::new(0);
        let committee = net.committee.clone();
        let committee_for = |_| {
            lookups.set(lookups.get() + 1);
            Ok(committee.clone())
        };
        let certificate = |c| {
            PqObject::Certificate(
                CheckpointCertificate::from_votes(
                    net.validators[1..]
                        .iter()
                        .map(|v| CheckpointVote::sign(&v.key, &GENESIS, c, v.identity)),
                )
                .unwrap(),
            )
            .encode()
        };
        // A genuine certificate of an old interval, no own checkpoint.
        let old = checkpoint(2, 2 * INTERVAL, 3);
        assert_eq!(state.own_checkpoint(2), None);
        for _ in 0..2 {
            assert_eq!(
                state.on_object(source, &certificate(old), committee_for),
                Err(FinalityError::OutOfWindow { interval_index: 2 })
            );
        }
        assert_eq!(lookups.get(), 0);
        assert!(!state.failures.contains_key(&source));
        assert!(state.certified.is_empty());
        // Not a checkpoint of the interval (slot before its start).
        assert_eq!(
            state.on_object(source, &certificate(checkpoint(2, 5, 3)), committee_for),
            Err(FinalityError::NotACheckpoint)
        );
        assert_eq!(lookups.get(), 0);
        assert_eq!(state.failures.get(&source), Some(&1));
        // In the window: looked up and certified.
        let current = checkpoint(12, 12 * INTERVAL, 3);
        assert_eq!(
            state.on_object(source, &certificate(current), committee_for),
            Ok(None)
        );
        assert_eq!(lookups.get(), 1);
        assert_eq!(state.certified.get(&12), Some(&current));
    }

    /// PR4 review SF-1: the certificate that clears an epoch gap still
    /// passes the below-window refusal when its interval is older than the
    /// newest [`x1_mldsa_pq::finality::MAX_EXTRA_INTERVALS`] unproven ones
    /// (out of the aggregator's extra intervals, which a vote's precheck
    /// would refuse): the own unproven checkpoint admits it.
    #[test]
    fn gap_certificate_older_than_the_extra_intervals_is_accepted() {
        let schedule = EpochSchedule::custom(32, 32, false);
        let bank0 = bank_chain(&[]).remove(0);
        let mut net = Network::with_epoch_rule(4, &schedule);
        for state in &net.states {
            assert!(state.status().start_enforcing(&bank0));
        }
        let c0 = checkpoint(1, 4, 1);
        for i in 0..4 {
            let objects = net.root(i, 5, c0);
            net.deliver(i, objects);
        }
        assert_eq!(net.pq_finalized(0), Some(4));
        // Validator 0 roots every checkpoint of epochs 1 to 10 (intervals 8
        // to 87) and receives none of their votes: 80 unproven intervals,
        // the extra ones the newest 64 below the window (22 to 85).
        net.offline[0] = true;
        let own = |k: u64| checkpoint(k, k * INTERVAL, k as u8);
        for k in 8..88 {
            let _lost = net.root(0, k * INTERVAL + 1, own(k));
        }
        net.offline[0] = false;
        let state = &mut net.states[0];
        let unproven = state.status().unproven_intervals(INTERVAL);
        assert_eq!(unproven.len(), 80);
        assert!(unproven.len() > x1_mldsa_pq::finality::MAX_EXTRA_INTERVALS);
        // The gap is epoch 1; catch-up asks for its newest checkpoint,
        // interval 15: below the window and out of the extra intervals.
        let gap = own(15);
        assert_eq!(
            state.status().oldest_gap(INTERVAL).map(|(epoch, _)| epoch),
            Some(1)
        );
        assert_eq!(
            state.catch_up(Instant::now()),
            Some(PqObject::Request { interval_index: 15 })
        );
        assert!(15 < state.aggregator.lowest());
        assert!(!state.aggregator.accepts(15));
        assert_eq!(
            state.aggregator.precheck_old_vote(&gap),
            Err(FinalityError::OutOfWindow { interval_index: 15 })
        );
        // Its certificate is accepted and clears the gap.
        let certificate = CheckpointCertificate::from_votes(
            net.validators[1..]
                .iter()
                .map(|v| CheckpointVote::sign(&v.key, &GENESIS, gap, v.identity)),
        )
        .unwrap();
        let committee = net.committee.clone();
        let lookups = std::cell::Cell::new(0);
        let source = net.validators[1].identity;
        assert_eq!(
            net.states[0].on_object(source, &PqObject::Certificate(certificate).encode(), |_| {
                lookups.set(lookups.get() + 1);
                Ok(committee.clone())
            },),
            Ok(None)
        );
        assert_eq!(lookups.get(), 1);
        assert!(!net.states[0].failures.contains_key(&source));
        assert_eq!(net.states[0].certified.get(&15), Some(&gap));
        assert_eq!(net.pq_finalized(0), Some(15 * INTERVAL));
        assert_ne!(
            net.states[0]
                .status()
                .oldest_gap(INTERVAL)
                .map(|(epoch, _)| epoch),
            Some(1)
        );
    }

    /// A node that only receives the certificate (an observer, or one that
    /// missed the votes) verifies it; a forged certificate is refused and
    /// its sender ignored after repeated failures.
    #[test]
    fn received_certificates_are_verified() {
        let net = Network::new(4);
        let c = checkpoint(1, 5, 3);
        let votes: Vec<_> = net.validators[..3]
            .iter()
            .map(|v| CheckpointVote::sign(&v.key, &GENESIS, c, v.identity))
            .collect();
        let certificate = CheckpointCertificate::from_votes(votes.clone()).unwrap();
        let mut observer = PqCheckpointState::new(GENESIS);
        let committee = net.committee.clone();
        let committee_for = |_| Ok(committee.clone());
        let source = Pubkey::new_unique();

        // Two signers: under the threshold, refused before any verify.
        let short = CheckpointCertificate::from_votes(votes[..2].iter().cloned()).unwrap();
        assert!(matches!(
            observer.on_object(
                source,
                &PqObject::Certificate(short).encode(),
                committee_for
            ),
            Err(FinalityError::InsufficientStake { .. })
        ));
        // A flipped signature byte.
        let mut forged = certificate.clone();
        forged.signatures[0].2[10] ^= 1;
        assert!(matches!(
            observer.on_object(
                source,
                &PqObject::Certificate(forged.clone()).encode(),
                committee_for
            ),
            Err(FinalityError::InvalidSignature(_))
        ));
        // Another cluster's certificate (other genesis hash) does not verify.
        let mut other = PqCheckpointState::new(CheckpointDomain {
            genesis_hash: [8; 32],
            ..GENESIS
        });
        assert!(
            other
                .on_object(
                    source,
                    &PqObject::Certificate(certificate.clone()).encode(),
                    committee_for
                )
                .is_err()
        );
        // External audit M4: nor one from before a restart of this cluster
        // (other shred version, e.g. after a rollback hard fork).
        let mut restarted = PqCheckpointState::new(CheckpointDomain {
            shred_version: GENESIS.shred_version + 1,
            ..GENESIS
        });
        assert!(matches!(
            restarted.on_object(
                source,
                &PqObject::Certificate(certificate.clone()).encode(),
                committee_for
            ),
            Err(FinalityError::InvalidSignature(_))
        ));
        // The genuine one is accepted; PQ-final once rooted here.
        assert_eq!(
            observer.on_object(
                source,
                &PqObject::Certificate(certificate.clone()).encode(),
                committee_for
            ),
            Ok(None)
        );
        assert_eq!(observer.status().pq_finalized_slot(), None);
        observer.on_rooted(
            &PqRooted {
                root: 6,
                checkpoints: vec![c],
                banks: vec![],
                root_bank: None,
            },
            &Pubkey::new_unique(),
            &[],
            committee_for,
        );
        assert_eq!(observer.status().pq_finalized_slot(), Some(5));

        // A source that keeps sending bad objects is ignored until the next
        // rooted checkpoint.
        let mut node = PqCheckpointState::new(GENESIS);
        for _ in 0..MAX_FAILURES_PER_SOURCE {
            assert!(node.on_object(source, &[0xff], committee_for).is_err());
        }
        assert_eq!(
            node.on_object(
                source,
                &PqObject::Certificate(certificate).encode(),
                committee_for
            ),
            Ok(None)
        );
        assert!(node.certified.is_empty());
    }

    fn bank_chain(slots: &[Slot]) -> Vec<Arc<Bank>> {
        let genesis = create_genesis_config(1_000_000_000);
        let mut banks = vec![Arc::new(Bank::new_for_tests(&genesis.genesis_config))];
        for slot in slots {
            let parent = banks.last().unwrap().clone();
            banks.push(Arc::new(Bank::new_from_parent(
                parent,
                SlotLeader::default(),
                *slot,
            )));
        }
        banks
    }

    /// Gate on: `finalized` stays at the last PQ-final checkpoint (here the
    /// root enforcement started at) while the root moves past a checkpoint
    /// without a certificate, advances once the certificate is in, and
    /// stops for good when PQ finality halts. Gate off: as upstream.
    #[test]
    fn enforced_finality_follows_certificates() {
        let banks = bank_chain(&[5, 9, 13]);
        let (bank0, bank5, bank9, bank13) = (&banks[0], &banks[1], &banks[2], &banks[3]);
        let mut net = Network::new(4);
        for state in &net.states {
            assert!(state.status().start_enforcing(bank0));
        }
        let finalized =
            |net: &Network, i: usize, root: Slot| net.states[i].status().cap_finalized(root);
        let c1 = checkpoint(1, 5, 3);
        // Two of four sign: rooted past the checkpoint, no certificate.
        for i in 0..2 {
            let objects = net.root_bank(i, 6, c1, Some(bank5.clone()));
            net.deliver(i, objects);
        }
        for i in 0..4 {
            assert_eq!(finalized(&net, i, 6), 0, "validator {i}");
            assert_eq!(net.pq_finalized(i), None);
        }
        // The third vote completes the certificate.
        let objects = net.root_bank(2, 6, c1, Some(bank5.clone()));
        net.deliver(2, objects);
        for i in 0..3 {
            assert_eq!(finalized(&net, i, 6), 5, "validator {i}");
            assert_eq!(net.states[i].status().finalized_bank().unwrap().slot(), 5);
        }
        // 3 holds the certificate but has not rooted the checkpoint.
        assert_eq!(finalized(&net, 3, 6), 0);
        let objects = net.root_bank(3, 6, c1, Some(bank5.clone()));
        net.deliver(3, objects);
        assert_eq!(finalized(&net, 3, 6), 5);

        // Validator 0's BLS finality was forged at interval 2: the certified
        // checkpoint is not its rooted one. It halts and `finalized` stops.
        let honest = checkpoint(2, 9, 5);
        let forged = checkpoint(2, 9, 6);
        let objects = net.root_bank(0, 10, forged, Some(bank9.clone()));
        net.deliver(0, objects);
        for i in 1..4 {
            let objects = net.root_bank(i, 10, honest, Some(bank9.clone()));
            net.deliver(i, objects);
        }
        assert!(net.states[0].status().is_halted());
        assert_eq!(finalized(&net, 0, 10), 5);
        for i in 1..4 {
            assert_eq!(finalized(&net, i, 10), 9, "validator {i}");
        }
        // Later certificates do not move the halted node.
        let c3 = checkpoint(3, 13, 7);
        for i in 0..4 {
            let objects = net.root_bank(i, 14, c3, Some(bank13.clone()));
            net.deliver(i, objects);
        }
        assert_eq!(finalized(&net, 0, 14), 5);
        assert_eq!(net.pq_finalized(0), Some(5));
        assert_eq!(finalized(&net, 1, 14), 13);

        // Gate off (never enforced): the same certificates leave
        // `finalized` at the root, as upstream.
        let mut net = Network::new(4);
        for i in 0..4 {
            let objects = net.root_bank(i, 6, c1, Some(bank5.clone()));
            net.deliver(i, objects);
        }
        for i in 0..4 {
            assert!(!net.states[i].status().is_enforced());
            assert_eq!(net.pq_finalized(i), Some(5));
            assert_eq!(finalized(&net, i, 6), 6);
            assert!(net.states[i].status().finalized_bank().is_none());
        }
    }

    /// A node that was offline while an interval was certified (and then
    /// restarted with a fresh state) roots the checkpoint after the live
    /// votes and their re-sends are over. Its catch-up request (one
    /// datagram) brings each peer's vote, unicast, and it certifies.
    #[test]
    fn late_restarted_node_catches_up() {
        let banks = bank_chain(&[5]);
        let mut net = Network::new(4);
        net.offline[3] = true;
        let c = checkpoint(1, 5, 3);
        for i in 0..3 {
            let objects = net.root(i, 6, c);
            net.deliver(i, objects);
            assert!(net.states[i].catch_up(Instant::now()).is_none());
        }
        for i in 0..3 {
            assert_eq!(net.pq_finalized(i), Some(5));
            while !net.states[i].resend().is_empty() {}
        }
        net.offline[3] = false;
        net.states[3] = PqCheckpointState::new(GENESIS);
        net.ingress[3] = PqIngress::default();
        assert!(net.states[3].status().start_enforcing(&banks[0]));
        let objects = net.root_bank(3, 6, c, Some(banks[1].clone()));
        net.deliver(3, objects);
        assert_eq!(net.pq_finalized(3), None);
        assert_eq!(net.states[3].status().cap_finalized(6), 0);

        let now = Instant::now();
        assert!(
            net.states[3].catch_up(now).is_none(),
            "not before the delay"
        );
        let request = net.states[3].catch_up(now + CATCH_UP_RETRY).unwrap();
        assert_eq!(request, PqObject::Request { interval_index: 1 });
        let datagrams = request.datagrams().unwrap();
        assert_eq!(datagrams.len(), 1);
        assert_eq!(datagrams[0].len(), fragment::HEADER_SIZE + 9);
        assert!(datagrams[0].len() <= VOTOR_FRAGMENT_MTU && datagrams[0].len() < PACKET_MTU);
        assert_eq!(PqObject::decode(&request.encode()).unwrap(), request);
        // The request, three unicast votes (3 fragments each at ML-DSA-44)
        // and the certificate 3 builds.
        let sent = net.deliver_sends(3, vec![PqSend::All(request)]);
        assert!(sent > 3 * 3, "{sent}");
        assert_eq!(net.pq_finalized(3), Some(5));
        assert_eq!(net.states[3].status().cap_finalized(6), 5);
        assert!(!net.states[3].status().is_halted());
        // Certified: no more requests.
        assert!(net.states[3].catch_up(now + CATCH_UP_RETRY * 10).is_none());
    }

    #[test]
    fn catch_up_is_rate_limited() {
        let mut net = Network::new(4);
        let c = checkpoint(1, 5, 3);
        net.root(0, 6, c);
        let requester = Pubkey::new_unique();
        let now = Instant::now();
        let state = &mut net.states[0];
        // Unknown interval: nothing to answer, and (PR4 e2e S3) the miss is
        // charged to the peer's limit.
        let prober = Pubkey::new_unique();
        assert!(state.answer(prober, 2, now).is_none());
        assert!(state.answer(prober, 1, now).is_none());
        assert!(matches!(
            state.answer(requester, 1, now),
            Some(PqSend::To(to, PqObject::Vote(_))) if to == requester
        ));
        // Once per ANSWER_INTERVAL_PER_SOURCE per peer.
        assert!(state.answer(requester, 1, now).is_none());
        assert!(
            state
                .answer(requester, 1, now + ANSWER_INTERVAL_PER_SOURCE)
                .is_some()
        );
        // At most MAX_ANSWERS_PER_SECOND in all.
        let later = now + Duration::from_secs(10);
        for _ in 0..MAX_ANSWERS_PER_SECOND {
            assert!(state.answer(Pubkey::new_unique(), 1, later).is_some());
        }
        assert!(state.answer(Pubkey::new_unique(), 1, later).is_none());
        assert!(
            state
                .answer(Pubkey::new_unique(), 1, later + Duration::from_secs(1))
                .is_some()
        );

        // The asking side: at most MAX_CATCH_UP_REQUESTS per checkpoint,
        // CATCH_UP_RETRY apart.
        let mut net = Network::new(4);
        net.root(0, 6, c);
        let state = &mut net.states[0];
        let mut at = now;
        let mut requests = 0;
        for _ in 0..(u32::from(MAX_CATCH_UP_REQUESTS) * 2) {
            at += CATCH_UP_RETRY;
            if state.catch_up(at).is_some() {
                requests += 1;
                assert!(state.catch_up(at).is_none());
            }
        }
        assert_eq!(requests, MAX_CATCH_UP_REQUESTS);
        // A newer rooted checkpoint replaces it; halted asks nothing.
        net.root(0, 10, checkpoint(2, 9, 5));
        let state = &mut net.states[0];
        assert_eq!(
            state.catch_up(at + CATCH_UP_RETRY * 2),
            Some(PqObject::Request { interval_index: 2 })
        );
        state.halt("test");
        assert!(state.catch_up(at + CATCH_UP_RETRY * 4).is_none());

        // Review 15 M5: under the consensus binding the request is not
        // dropped after MAX_CATCH_UP_REQUESTS: it pauses, then asks again.
        let mut net = Network::new(4);
        net.root(0, 6, c);
        let state = &mut net.states[0];
        assert!(state.status().start_consensus(0, 4));
        let mut at = now;
        let mut requests = 0;
        for _ in 0..(u32::from(MAX_CATCH_UP_REQUESTS) * 4) {
            at += CATCH_UP_RETRY;
            if state.catch_up(at).is_some() {
                requests += 1;
            }
        }
        assert!(requests > u32::from(MAX_CATCH_UP_REQUESTS), "{requests}");
        // Votes are kept about 6.4 hours, whatever the interval.
        assert_eq!(retained_votes(900), 64);
        assert_eq!(retained_votes(64), 900);
        assert_eq!(retained_votes(0), 64);
    }

    /// PR4 e2e S3: catch-up requests are charged before the lookup, so
    /// misses use up the per-peer and the global limits; and an own vote
    /// that is only in a kept epoch certificate (after a restart) is served
    /// from the vote kept at the root advance, never by decoding the
    /// certificate for a request.
    #[test]
    fn catch_up_misses_are_charged_and_certificates_are_not_decoded() {
        let mut net = Network::new(4);
        let c = checkpoint(1, 5, 3);
        net.root(0, 6, c);
        let state = &mut net.states[0];
        let now = Instant::now();
        // The global limit, used up by misses alone.
        for _ in 0..MAX_ANSWERS_PER_SECOND {
            assert!(state.answer(Pubkey::new_unique(), 7, now).is_none());
        }
        assert!(state.answer(Pubkey::new_unique(), 1, now).is_none());
        let next = now + Duration::from_secs(1);
        assert!(state.answer(Pubkey::new_unique(), 1, next).is_some());
        // The per-peer limit, used up by a miss.
        let peer = Pubkey::new_unique();
        let later = now + Duration::from_secs(10);
        assert!(state.answer(peer, 7, later).is_none());
        assert!(state.answer(peer, 1, later).is_none());
        assert!(
            state
                .answer(peer, 1, later + ANSWER_INTERVAL_PER_SOURCE)
                .is_some()
        );

        // Epochs 0 and 1 certified everywhere: each status keeps its epoch
        // certificates.
        let schedule = EpochSchedule::custom(32, 32, false);
        let banks = bank_chain(&[4, 36]);
        let mut net = Network::with_epoch_rule(4, &schedule);
        for state in &net.states {
            assert!(state.status().start_enforcing(&banks[0]));
        }
        let (c0, c1) = (checkpoint(1, 4, 1), checkpoint(9, 36, 2));
        for (root, c, bank) in [(5, c0, &banks[1]), (37, c1, &banks[2])] {
            for i in 0..4 {
                let objects = net.root_bank(i, root, c, Some(bank.clone()));
                net.deliver(i, objects);
            }
        }
        assert_eq!(net.pq_finalized(1), Some(36));
        let me = net.validators[1].identity;
        let status = net.states[1].status().clone();
        assert!(status.epoch_certificate(1).is_some());
        let own_vote = net.states[1].served.get(&9).cloned().unwrap();
        // A restart: a fresh state over the same status. The request path
        // does not decode the kept certificate.
        let mut restarted =
            PqCheckpointState::with_status(GENESIS, status).with_epoch_schedule(schedule);
        restarted.me = Some(me);
        assert!(restarted.served.is_empty() && restarted.served_epochs.is_empty());
        assert_eq!(restarted.served_vote(9), None);
        assert!(restarted.answer(Pubkey::new_unique(), 9, now).is_none());
        // The root advance keeps the own vote of each kept certificate.
        restarted.load_certificate_votes(me);
        assert_eq!(restarted.certificate_votes.len(), 2);
        assert_eq!(restarted.served_vote(9), Some(own_vote.clone()));
        let source = Pubkey::new_unique();
        assert_eq!(
            restarted.answer(source, 9, now),
            Some(PqSend::To(source, own_vote))
        );
        // Another identity did not sign: nothing to serve.
        restarted.load_certificate_votes(Pubkey::new_unique());
        assert_eq!(restarted.served_vote(9), None);
    }

    #[test]
    fn committee_from_anchors_bindings_and_own_key() {
        let validators: Vec<_> = (0..3)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect();
        let genesis = create_genesis_config_with_vote_accounts(
            1_000_000_000,
            &validators,
            vec![100, 200, 300],
        );
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let id = |i: usize| validators[i].node_keypair.pubkey();
        let vote = |i: usize| validators[i].vote_keypair.pubkey();
        let keys: Vec<_> = (0..3u8)
            .map(|i| Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[i; 32]).unwrap()))
            .collect();
        let mut cache = MlDsaIdentityCache::new();
        // 0 (this node) and 1 are anchored; 2 only has a gossip binding.
        cache.set_onchain_anchors(HashMap::from([
            (id(0), vec![anchor_of(&id(0), &vote(0), &keys[0])]),
            (id(1), vec![anchor_of(&id(1), &vote(1), &keys[1])]),
        ]));
        for (i, key) in keys.iter().enumerate().skip(1) {
            cache
                .insert(&id(i), &MlDsaIdentityBinding::new(id(i), key, 1))
                .unwrap();
        }
        let committee = build_committee(&bank, 0, &cache, &id(0), &keys[..1]).unwrap();
        assert_eq!(committee.len(), 2);
        assert_eq!(committee.get(&id(0)).unwrap().stake, 100);
        assert_eq!(committee.get(&id(1)).unwrap().stake, 200);
        assert!(committee.get(&id(2)).is_none());
        assert!(committee.total_stake() >= 600);
        // Another node's key for this identity does not enter.
        let committee = build_committee(&bank, 0, &cache, &id(0), &keys[2..]).unwrap();
        assert!(committee.get(&id(0)).is_none());
    }

    /// PR4 combined review S1: a committee with an anchored, staked member
    /// whose key it lacks is reused for COMMITTEE_REFRESH_UNKEYED only, so a
    /// binding that arrives meanwhile is picked up within seconds; a fully
    /// keyed one for COMMITTEE_REFRESH. The rebuild with the binding differs
    /// from the cached committee (what publishes it at once).
    #[test]
    fn committee_with_an_unkeyed_member_is_rebuilt_sooner() {
        const { assert!(COMMITTEE_REFRESH_UNKEYED.as_secs() < COMMITTEE_REFRESH.as_secs()) };
        let id = |i: u8| Pubkey::new_from_array([i + 1; 32]);
        let vote = |i: u8| Pubkey::new_from_array([i + 101; 32]);
        let keys: Vec<_> = (0..2u8)
            .map(|i| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[i; 32]).unwrap())
            .collect();
        let stakes = [(id(0), 100), (id(1), 200)];
        let mut cache = MlDsaIdentityCache::new();
        cache.set_onchain_anchors(HashMap::from([
            (id(0), vec![anchor_of(&id(0), &vote(0), &keys[0])]),
            (id(1), vec![anchor_of(&id(1), &vote(1), &keys[1])]),
        ]));
        cache
            .insert(&id(0), &MlDsaIdentityBinding::new(id(0), &keys[0], 1))
            .unwrap();

        // 1 is anchored and staked but its binding has not arrived.
        let unkeyed = Committee::from_identity_cache(stakes, &cache);
        assert_eq!(unkeyed.num_unkeyed(), 1);
        assert!(committee_is_fresh(Duration::ZERO, &unkeyed));
        assert!(committee_is_fresh(
            COMMITTEE_REFRESH_UNKEYED - Duration::from_millis(1),
            &unkeyed
        ));
        assert!(!committee_is_fresh(COMMITTEE_REFRESH_UNKEYED, &unkeyed));
        assert!(!committee_is_fresh(
            COMMITTEE_REFRESH - Duration::from_millis(1),
            &unkeyed
        ));

        // Its binding arrives: the rebuild differs and is fully keyed.
        cache
            .insert(&id(1), &MlDsaIdentityBinding::new(id(1), &keys[1], 1))
            .unwrap();
        let keyed = Committee::from_identity_cache(stakes, &cache);
        assert_eq!(keyed.num_unkeyed(), 0);
        assert!(keyed.get(&id(1)).is_some());
        assert_ne!(keyed, unkeyed);
        assert!(committee_is_fresh(COMMITTEE_REFRESH_UNKEYED, &keyed));
        assert!(committee_is_fresh(
            COMMITTEE_REFRESH - Duration::from_millis(1),
            &keyed
        ));
        assert!(!committee_is_fresh(COMMITTEE_REFRESH, &keyed));
        // A rebuild from an unchanged cache is equal (nothing to publish).
        assert_eq!(Committee::from_identity_cache(stakes, &cache), keyed);
    }

    /// External audit M5: checkpoints are on only with the anchor gate and
    /// at least 80 % of the epoch's stake anchored at the boundary; the
    /// consensus binding needs them on too, and selects the short interval.
    #[test]
    fn activation_needs_anchor_gate_and_keyed_stake() {
        let validators: Vec<_> = (0..5)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect();
        let bank_with = |features: &[Pubkey], anchored: usize| {
            let mut genesis = create_genesis_config_with_vote_accounts(
                1_000_000_000,
                &validators,
                vec![100; validators.len()],
            );
            // Default-length epochs (no warmup): the short-epoch interval
            // does not apply.
            genesis.genesis_config.epoch_schedule = EpochSchedule::without_warmup();
            for feature in features {
                activate_feature(&mut genesis.genesis_config, *feature);
            }
            if !features.contains(&enable_mldsa_identity_anchor::id()) {
                genesis
                    .genesis_config
                    .accounts
                    .remove(&enable_mldsa_identity_anchor::id());
            }
            for (i, v) in validators.iter().enumerate().take(anchored) {
                solana_runtime::genesis_utils::anchor_genesis_vote_account(
                    &mut genesis.genesis_config,
                    &v.vote_keypair.pubkey(),
                    44,
                    &[i as u8 + 1; x1_mldsa_program::ML_DSA_44_PUBLIC_KEY_SIZE],
                )
                .unwrap();
            }
            Bank::new_for_tests(&genesis.genesis_config)
        };
        let checkpoints = enable_mldsa_finality_checkpoints::id();
        let anchor = enable_mldsa_identity_anchor::id();
        let consensus = enable_mldsa_checkpoint_consensus::id();
        // The checkpoints gate alone, even fully anchored: off.
        assert!(!is_active(&bank_with(&[checkpoints], 5)));
        // SIMD-0772 (owner decision 3): below the margin the checkpoints
        // are off and `finalized` falls back to BLS finality (the service
        // reports it: `PqFinalityStatus::enter_bls_fallback`).
        let below_margin = bank_with(&[checkpoints, anchor], 3);
        assert!(gates_on(&below_margin));
        assert!(!is_active(&below_margin));
        // Review 15 S5: the cache answers per epoch.
        let mut cache = ActiveCache::default();
        assert!(!cache.is_active(&bank_with(&[checkpoints], 5)));
        assert_eq!(cache.0, Some((0, false)));
        // With the anchor gate: 3 of 5 (60 %) anchored is off, 4 of 5 on.
        assert!(!is_active(&bank_with(&[checkpoints, anchor], 3)));
        let bank = bank_with(&[checkpoints, anchor], 4);
        assert_eq!(bank.x1_epoch_anchored_stake_bps(bank.epoch()), Some(8_000));
        assert!(is_active(&bank));
        // Review 15 S5: within an epoch the cached answer stands (a root
        // bank's gates and epoch stakes change only at a boundary); a fresh
        // cache reads the bank.
        assert!(!cache.is_active(&bank));
        assert!(ActiveCache::default().is_active(&bank));
        assert!(!is_consensus_active(&bank));
        assert_eq!(
            checkpoint_interval(&bank, CHECKPOINT_INTERVAL),
            CHECKPOINT_INTERVAL
        );
        // The consensus binding: only with checkpoints on.
        assert!(!is_consensus_active(&bank_with(
            &[checkpoints, anchor, consensus],
            3
        )));
        let bank = bank_with(&[checkpoints, anchor, consensus], 4);
        assert!(is_consensus_active(&bank));
        assert_eq!(
            checkpoint_interval(&bank, CHECKPOINT_INTERVAL),
            CONSENSUS_CHECKPOINT_INTERVAL
        );
        assert_eq!(checkpoint_interval(&bank, INTERVAL), INTERVAL);

        // Review 15 S14 (2), SIGAUDIT GD1: `sync_domain` moves the domain to
        // the interval in force (a new domain when the consensus gate turns
        // on or off) and binds consensus only while finality is enforced on
        // a root bank with the binding gate.
        let node = Keypair::new();
        let cluster_info = ClusterInfo::new(
            solana_gossip::contact_info::ContactInfo::new_localhost(&node.pubkey(), 0),
            Arc::new(node),
            solana_net_utils::SocketAddrSpace::Unspecified,
        );
        let status = Arc::new(PqFinalityStatus::default());
        let plain = bank_with(&[checkpoints, anchor], 4);
        let bound = Arc::new(bank);
        let mut state = PqCheckpointState::with_status(
            PqCheckpointService::domain(&plain, &cluster_info, CHECKPOINT_INTERVAL),
            status.clone(),
        );
        let sync = |bank: &Bank, state: &mut PqCheckpointState| {
            PqCheckpointService::sync_domain(
                bank,
                is_active(bank),
                &cluster_info,
                CHECKPOINT_INTERVAL,
                state,
                &status,
            )
        };
        sync(&plain, &mut state);
        assert_eq!(state.domain().interval, CHECKPOINT_INTERVAL);
        assert!(!status.is_consensus_bound());
        // The binding gate, not enforced: the shorter interval, not bound.
        sync(&bound, &mut state);
        assert_eq!(state.domain().interval, CONSENSUS_CHECKPOINT_INTERVAL);
        assert!(!status.is_consensus_bound());
        // Enforced: bound; the gate off again on the root bank: unbound,
        // and the domain goes back to the base interval.
        assert!(status.start_enforcing(&bound));
        sync(&bound, &mut state);
        assert!(status.is_consensus_bound());
        sync(&plain, &mut state);
        assert!(!status.is_consensus_bound());
        assert_eq!(state.domain().interval, CHECKPOINT_INTERVAL);
        status.stop_enforcing();
    }

    /// A test block: (slot, the byte its block id repeats).
    type TestBlock = (Slot, u8);

    /// SIMD-0772 rule 3: a state whose status keeps the last-vote record in
    /// `ledger`, with committed parent links (block -> parent) from
    /// `parents`.
    fn ledger_state(
        ledger: &std::path::Path,
        parents: &[(TestBlock, TestBlock)],
    ) -> PqCheckpointState {
        type Block = (Slot, [u8; 32]);
        let parents: HashMap<Block, Block> = parents
            .iter()
            .map(|((slot, block), (parent, parent_block))| {
                ((*slot, [*block; 32]), (*parent, [*parent_block; 32]))
            })
            .collect();
        PqCheckpointState::with_status(
            GENESIS,
            Arc::new(PqFinalityStatus::with_ledger(
                ledger,
                GENESIS.genesis_hash,
                GENESIS.shred_version,
            )),
        )
        .with_parent_of(Arc::new(move |slot, block_id| {
            parents.get(&(slot, *block_id)).copied()
        }))
    }

    fn signs(objects: &[PqObject]) -> bool {
        objects.iter().any(|o| matches!(o, PqObject::Vote(_)))
    }

    /// SIMD-0772 rule 3: the last vote survives a restart. After it, the
    /// same block and a descendant (linked by block id) are signed; a block
    /// of another fork, or one that cannot be linked, is not.
    #[test]
    fn last_vote_record_across_restarts() {
        let ledger = tempfile::tempdir().unwrap();
        let mut net = Network::new(4);
        let me = net.validators[0].identity;
        let c1 = checkpoint(1, 5, 3);
        let c2 = checkpoint(2, 9, 5);
        // Fork: slot 9 built on another block at slot 5.
        let other = checkpoint(2, 9, 6);
        let parents = [((9, 5), (7, 4)), ((7, 4), (5, 3)), ((9, 6), (5, 9))];

        // The gate already active, no record: no vote, and nothing written.
        net.states[0] = ledger_state(ledger.path(), &parents);
        assert!(!signs(&net.root(0, 6, c1)));
        assert!(!ledger.path().join(LAST_VOTE_FILE).exists());
        // This node saw the gate activate: an empty record, then votes.
        net.states[0] = ledger_state(ledger.path(), &parents);
        net.states[0].status().note_gate_activation(&me);
        assert_eq!(net.states[0].status().last_pq_vote(&me), LastPqVote::NoVote);
        assert!(signs(&net.root(0, 6, c1)));
        assert_eq!(
            net.states[0].status().last_pq_vote(&me),
            LastPqVote::Voted(last_vote(&c1))
        );

        // Restart: the same block is fine, then its descendant.
        net.states[0] = ledger_state(ledger.path(), &parents);
        assert_eq!(
            net.states[0].status().last_pq_vote(&me),
            LastPqVote::Voted(last_vote(&c1))
        );
        assert!(signs(&net.root(0, 6, c1)));
        // Restart: a descendant at once, linked through the blockstore.
        net.states[0] = ledger_state(ledger.path(), &parents);
        assert!(signs(&net.root(0, 10, c2)));
        assert_eq!(
            net.states[0].status().last_pq_vote(&me),
            LastPqVote::Voted(last_vote(&c2))
        );

        // Restart onto another fork: refused, and for later blocks too.
        net.states[0] = ledger_state(ledger.path(), &[((13, 8), (9, 6)), ((9, 6), (5, 3))]);
        assert!(!signs(&net.root(0, 14, checkpoint(3, 13, 8))));
        assert!(!signs(&net.root(0, 18, checkpoint(4, 17, 10))));
        assert_eq!(
            net.states[0].status().last_pq_vote(&me),
            LastPqVote::Voted(last_vote(&c2))
        );
        // A block below the last vote, or one at its slot of another fork.
        net.states[0] = ledger_state(ledger.path(), &parents);
        assert!(!signs(&net.root(0, 6, c1)));
        assert!(!signs(&net.root(0, 10, other)));
        // Restart where the blockstore cannot link the chain: undecided, no
        // vote.
        net.states[0] = ledger_state(ledger.path(), &[]);
        assert!(!signs(&net.root(0, 14, checkpoint(3, 13, 7))));
    }

    /// SIMD-0772 rule 3: a lost (missing) or corrupt record: no vote until a
    /// PQ-finalized checkpoint of this node's own chain is seen; voting
    /// resumes from it.
    #[test]
    fn lost_or_corrupt_last_vote_record_waits_for_a_certificate() {
        for corrupt in [false, true] {
            let ledger = tempfile::tempdir().unwrap();
            if corrupt {
                std::fs::write(ledger.path().join(LAST_VOTE_FILE), b"{not json").unwrap();
            }
            let mut net = Network::new(4);
            let me = net.validators[0].identity;
            net.states[0] = ledger_state(ledger.path(), &[]);
            let c1 = checkpoint(1, 5, 3);
            assert!(!signs(&net.root(0, 6, c1)), "corrupt: {corrupt}");
            assert_eq!(net.states[0].status().last_pq_vote(&me), LastPqVote::Lost);
            // The others certify the checkpoint this node rooted.
            for i in 1..4 {
                let objects = net.root(i, 6, c1);
                net.deliver(i, objects);
            }
            assert_eq!(net.states[0].certified.get(&1), Some(&c1));
            assert_eq!(
                net.states[0].status().last_pq_vote(&me),
                LastPqVote::Voted(last_vote(&c1))
            );
            // Voting resumes (the next rooted checkpoint descends from it).
            assert!(signs(&net.root(0, 10, checkpoint(2, 9, 5))));
        }
    }

    /// SIMD-0772 rule 3: after set-identity the new identity uses its own
    /// record: the old identity's record does not let it vote, and it does
    /// not touch the old one. An operator reset lets it start empty.
    #[test]
    fn set_identity_uses_the_new_identity_record() {
        let ledger = tempfile::tempdir().unwrap();
        let mut net = Network::new(4);
        let (old, new) = (net.validators[0].identity, net.validators[1].identity);
        let new_key = net.validators[1].key.clone();
        net.states[0] = ledger_state(ledger.path(), &[]);
        net.states[0].status().note_gate_activation(&old);
        let c1 = checkpoint(1, 5, 3);
        assert!(signs(&net.root(0, 6, c1)));
        // set-identity to `new` (no record of its own on this node).
        let committee = net.committee.clone();
        let rooted = |root, checkpoint| PqRooted {
            root,
            checkpoints: vec![checkpoint],
            banks: vec![],
            root_bank: None,
        };
        let c2 = checkpoint(2, 9, 5);
        let out = net.states[0].on_rooted(
            &rooted(10, c2),
            &new,
            std::slice::from_ref(&new_key),
            |_| Ok(committee.clone()),
        );
        assert!(!signs(&out));
        let status = net.states[0].status().clone();
        assert_eq!(status.last_pq_vote(&new), LastPqVote::Lost);
        assert_eq!(status.last_pq_vote(&old), LastPqVote::Voted(last_vote(&c1)));
        // The operator resets the record (after checking that `new` cast
        // no conflicting vote): it starts empty and votes.
        std::fs::write(ledger.path().join(LAST_VOTE_RESET_FILE), b"").unwrap();
        net.states[0] = ledger_state(ledger.path(), &[]);
        let out = net.states[0].on_rooted(
            &rooted(14, checkpoint(3, 13, 7)),
            &new,
            std::slice::from_ref(&new_key),
            |_| Ok(committee.clone()),
        );
        assert!(signs(&out));
        assert!(!ledger.path().join(LAST_VOTE_RESET_FILE).exists());
        let status = net.states[0].status().clone();
        assert_eq!(
            status.last_pq_vote(&new),
            LastPqVote::Voted(last_vote(&checkpoint(3, 13, 7)))
        );
        // The reset cleared the old identity's record with the rest.
        assert_eq!(status.last_pq_vote(&old), LastPqVote::Lost);
    }

    /// SIMD-0772 rule 3: a vote whose record cannot be written is not sent.
    #[test]
    fn last_vote_write_failure_sends_nothing() {
        let ledger = tempfile::tempdir().unwrap();
        let mut net = Network::new(4);
        let me = net.validators[0].identity;
        net.states[0] = ledger_state(ledger.path(), &[]);
        net.states[0].status().note_gate_activation(&me);
        // The temporary file's path is taken by a directory: writes fail.
        let blocker = ledger.path().join(LAST_VOTE_FILE).with_extension("tmp");
        std::fs::create_dir(&blocker).unwrap();
        let c1 = checkpoint(1, 5, 3);
        assert!(!signs(&net.root(0, 6, c1)));
        assert!(net.states[0].my_votes.is_empty());
        assert_eq!(net.states[0].status().last_pq_vote(&me), LastPqVote::NoVote);
        std::fs::remove_dir(&blocker).unwrap();
        assert!(signs(&net.root(0, 10, checkpoint(2, 9, 5))));
    }

    /// SIMD-0772 owner decision 4: under the consensus binding, rooting
    /// continues when less than 60 % carries over from E to E + 1: the
    /// checkpoint is certified at the consensus level (60 % of E's own
    /// record) and the rooting cap counts from it, while PQ finality (two
    /// epochs) stays back.
    #[test]
    fn rooting_continues_when_carry_over_is_short() {
        let mut net = Network::new(4);
        // Validators 2 and 3 leave at E + 1 and two others join: carry-over
        // 50 %.
        let next: Vec<Validator> = [1, 2, 53, 54]
            .into_iter()
            .map(|seed| Validator::new(seed, Level::MlDsa44))
            .collect();
        net.committee = committee_of(&net.validators, &next);
        for state in &net.states {
            assert!(state.status().start_consensus(0, INTERVAL));
            state.status().set_consensus_member(true);
        }
        let cap = |net: &Network| net.states[0].status().root_limit().unwrap();
        assert_eq!(cap(&net), MAX_ROOT_INTERVALS_PAST_PQ_FINAL * INTERVAL);
        let c1 = checkpoint(1, 5, 3);
        for i in 0..4 {
            let objects = net.root(i, 6, c1);
            net.deliver(i, objects);
        }
        for i in 0..4 {
            let status = net.states[i].status();
            // Not PQ-final: only 50 % carried over.
            assert_eq!(status.pq_finalized_slot(), None, "validator {i}");
            assert!(net.states[i].certified.is_empty());
            // Consensus level: rooting goes on past the old cap.
            assert_eq!(status.consensus_final_slot(), 5);
            assert_eq!(status.certified_checkpoint(), Some((5, c1.block_id)));
            assert!(!status.is_halted());
        }
        assert_eq!(cap(&net), 5 + MAX_ROOT_INTERVALS_PAST_PQ_FINAL * INTERVAL);
        // And again at the next checkpoint, past the first cap.
        let far = checkpoint(8, 33, 7);
        for i in 0..4 {
            let objects = net.root(i, 34, far);
            net.deliver(i, objects);
        }
        assert_eq!(cap(&net), 33 + MAX_ROOT_INTERVALS_PAST_PQ_FINAL * INTERVAL);
        assert_eq!(net.states[0].status().pq_finalized_slot(), None);
    }

    /// SIMD-0772: a key rotation between E and E + 1 does not take a
    /// validator out of the two-epoch tally: with every key rotated, the
    /// votes signed with E's keys still make the checkpoint PQ-final.
    #[test]
    fn rotation_does_not_hold_back_pq_finality() {
        let mut net = Network::new(4);
        let next: Vec<Validator> = net
            .validators
            .iter()
            .zip(50..)
            .map(|(v, seed)| Validator {
                identity: v.identity,
                vote: v.vote,
                key: Validator::new(seed, Level::MlDsa44).key,
            })
            .collect();
        net.committee = committee_of(&net.validators, &next);
        // Loaded with E + 1's key only: no vote for a checkpoint of E.
        let c = checkpoint(1, 5, 3);
        let committee = net.committee.clone();
        let mut state = PqCheckpointState::new(GENESIS);
        let rooted = PqRooted {
            root: 6,
            checkpoints: vec![c],
            banks: vec![],
            root_bank: None,
        };
        let sent = state.on_rooted(
            &rooted,
            &next[0].identity,
            std::slice::from_ref(&next[0].key),
            |_| Ok(committee.clone()),
        );
        assert!(!signs(&sent));
        // With E's keys: 3 of 4 (75 % in both epochs).
        for i in 0..3 {
            let objects = net.root(i, 6, c);
            assert!(signs(&objects));
            net.deliver(i, objects);
        }
        for i in 0..3 {
            assert_eq!(net.pq_finalized(i), Some(5), "validator {i}");
        }
    }

    /// An identity whose vote accounts anchor different keys (a staggered
    /// rotation) votes once per checkpoint, with the held key that weighs
    /// most: the two-epoch stake first, then the stake of the epoch itself;
    /// whatever the order of the keys.
    #[test]
    fn votes_with_the_held_key_that_weighs_most() {
        let identity = Pubkey::new_unique();
        let accounts: Vec<_> = (1..=3)
            .map(|seed| Validator {
                identity,
                ..Validator::new(seed, Level::MlDsa44)
            })
            .collect();
        let c = checkpoint(1, 5, 3);
        // The index of the key the vote is signed with; `known` is the order
        // the committee learned the keys in, `held` the node's own order.
        let signed_with = |current: &[u64], next: &[u64], known: &[usize], held: &[usize]| {
            let committee = Arc::new(CheckpointCommittee::from_records(
                &record_of(0, &accounts, current),
                &record_of(1, &accounts, next),
                |_| {
                    known
                        .iter()
                        .map(|i| &accounts[*i].key)
                        .map(|key| (key.level(), Arc::new(key.public_key().to_vec())))
                        .collect()
                },
            ));
            let keys: Vec<_> = held.iter().map(|i| accounts[*i].key.clone()).collect();
            let sent = PqCheckpointState::new(GENESIS).on_rooted(
                &PqRooted {
                    root: 6,
                    checkpoints: vec![c],
                    banks: vec![],
                    root_bank: None,
                },
                &identity,
                &keys,
                |_| Ok(committee.clone()),
            );
            let votes: Vec<_> = sent
                .iter()
                .filter_map(|object| match object {
                    PqObject::Vote(vote) => Some(vote),
                    _ => None,
                })
                .collect();
            let [vote] = votes.as_slice() else {
                panic!("one vote per checkpoint: {votes:?}");
            };
            let key = vote.verify_key(&GENESIS, &committee).unwrap();
            accounts
                .iter()
                .position(|v| v.key.public_key() == key.public_key.as_slice())
                .unwrap()
        };
        for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0], [1, 0, 2]] {
            for held in [[0, 1, 2], [2, 1, 0]] {
                // 0 leaves at E + 1: its key weighs [0, 0], however much it
                // has in E; of the others, 1 weighs most.
                assert_eq!(signed_with(&[900, 60, 40], &[0, 60, 40], &order, &held), 1);
                // Over both epochs, not in E alone.
                assert_eq!(signed_with(&[900, 40, 60], &[0, 80, 20], &order, &held), 1);
                // None carries over: the most stake in E.
                assert_eq!(signed_with(&[10, 20, 70], &[0, 0, 0], &order, &held), 2);
            }
            // Among the keys this node holds only.
            assert_eq!(
                signed_with(&[900, 60, 40], &[0, 60, 40], &order, &[0, 2]),
                2
            );
            assert_eq!(signed_with(&[900, 60, 40], &[0, 60, 40], &order, &[0]), 0);
        }
    }

    /// The seventh SIMD-0772 verifier case of qavvi
    /// (late-proof-across-rotation; the other six are in `x1-mldsa-pq`
    /// `finality::tests::simd0772_fixtures`), with the epoch-gap rule. Epoch
    /// N covers slots 100N to 100N + 99, epoch 10 is the first; only B votes,
    /// with B0 in epochs 10 and 11 and B1 from 12. Proofs arrive for epochs
    /// 10, 12, then 11: PQ-finalized at 1050, held at 1050, then 1204, the
    /// late vote being checked against epoch 11's key although the live key
    /// is B1 by then.
    #[test]
    fn simd0772_late_proof_across_rotation() {
        let a = Validator::new(1, Level::MlDsa44);
        let b0 = Validator::new(2, Level::MlDsa44);
        let c = Validator::new(3, Level::MlDsa44);
        let b1 = Validator {
            key: Validator::new(4, Level::MlDsa44).key,
            ..Validator::new(2, Level::MlDsa44)
        };
        let (b0_key, b1_key) = (b0.key.clone(), b1.key.clone());
        let b_identity = b0.identity;
        let before = [b0, a];
        let after = [b1, c];
        let records = [
            record_of(10, &before, &[60, 40]),
            record_of(11, &before, &[65, 35]),
            record_of(12, &after, &[63, 37]),
            record_of(13, &after, &[62, 38]),
        ];
        // The verifier saw B0, then (the live cache has dropped it) only B1.
        let mut cache = MlDsaIdentityCache::new();
        let mut keys = CheckpointKeys::default();
        let mut committees = HashMap::new();
        for (current, live) in [(0, &before[0]), (2, &after[0]), (1, &after[0])] {
            cache.set_onchain_anchors(HashMap::from([(b_identity, vec![live.anchor()])]));
            let _ = cache.insert(
                &b_identity,
                &MlDsaIdentityBinding::new(b_identity, &live.key, 1 + current as u64),
            );
            assert_eq!(
                cache.get(&b_identity).unwrap().public_key.as_slice(),
                live.key.public_key()
            );
            let committee = build_checkpoint_committee(
                &records[current],
                &records[current + 1],
                Some(&cache),
                &mut keys,
                &Pubkey::new_unique(),
                &[],
            );
            keys.retain(&records.iter().collect::<Vec<_>>());
            committees.insert(10 + current as u64, Arc::new(committee));
        }
        assert_eq!(
            committees[&11].signer_keys(&b_identity)[0].weights,
            [65, 63]
        );

        let schedule = EpochSchedule::custom(100, 100, false);
        let mut genesis = create_genesis_config(1_000_000_000);
        genesis.genesis_config.epoch_schedule = schedule.clone();
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let start = Arc::new(Bank::new_from_parent(bank0, SlotLeader::default(), 1_000));
        assert_eq!(start.epoch(), 10);
        let mut node = PqCheckpointState::with_status(
            GENESIS,
            Arc::new(PqFinalityStatus::with_epoch_rule(
                GENESIS.genesis_hash,
                GENESIS.shred_version,
            )),
        )
        .with_epoch_schedule(schedule.clone());
        assert!(node.status().start_enforcing(&start));
        let committee_for = |slot| Ok(committees[&schedule.get_epoch(slot)].clone());
        // The verifier roots the chain itself (it does not vote).
        let root = |node: &mut PqCheckpointState, checkpoint: Checkpoint| {
            let sent = node.on_rooted(
                &PqRooted {
                    root: checkpoint.slot + 1,
                    checkpoints: vec![checkpoint],
                    banks: vec![],
                    root_bank: None,
                },
                &Pubkey::new_from_array([99; 32]),
                &[],
                committee_for,
            );
            assert!(!signs(&sent));
        };
        let deliver =
            |node: &mut PqCheckpointState, checkpoint: Checkpoint, key: &MlDsaIdentityKeypair| {
                let vote = CheckpointVote::sign(key, &GENESIS, checkpoint, b_identity);
                node.on_object(b_identity, &PqObject::Vote(vote).encode(), committee_for)
            };
        let at = |slot: Slot, block| checkpoint(slot / INTERVAL, slot, block);
        let (c10, c11, c12) = (at(1_050, 1), at(1_199, 2), at(1_204, 3));
        let finalized = |node: &PqCheckpointState| node.status().pq_finalized_slot();

        root(&mut node, c10);
        assert!(deliver(&mut node, c10, &b0_key).is_ok());
        assert_eq!(finalized(&node), Some(1_050));
        // Epoch 11's vote does not arrive; epoch 12's proof is retained.
        root(&mut node, c11);
        root(&mut node, c12);
        assert!(deliver(&mut node, c12, &b1_key).is_ok());
        assert_eq!(finalized(&node), Some(1_050));
        assert_eq!(node.status().oldest_gap(INTERVAL).unwrap().0, 11);
        // Signed with B1, epoch 11's vote proves nothing.
        assert_eq!(
            deliver(&mut node, c11, &b1_key),
            Err(FinalityError::InvalidSignature(b_identity))
        );
        assert_eq!(finalized(&node), Some(1_050));
        // The late vote, with B0: epochs 11 and 12 are released.
        assert!(deliver(&mut node, c11, &b0_key).is_ok());
        assert_eq!(finalized(&node), Some(1_204));
        assert_eq!(node.status().oldest_gap(INTERVAL), None);
        assert!(!node.status().is_halted());
    }

    /// SIMD-0772: an object whose epoch's next record is not available here
    /// waits (not certified, not recorded for fork choice, not the peer's
    /// failure) and is accepted once the record appears.
    #[test]
    fn awaiting_epoch_record_then_accepted() {
        let net = Network::new(4);
        let c = checkpoint(1, 5, 3);
        let votes: Vec<_> = net.validators[..3]
            .iter()
            .map(|v| CheckpointVote::sign(&v.key, &GENESIS, c, v.identity))
            .collect();
        let certificate = CheckpointCertificate::from_votes(votes.clone()).unwrap();
        let committee = net.committee.clone();
        let awaiting = |_| Err(FinalityError::AwaitingEpoch { epoch: 1 });
        let source = Pubkey::new_unique();

        // A whole certificate (the root in epoch 0).
        let mut node = PqCheckpointState::new(GENESIS);
        node.observe_root_epoch(0);
        let encoded = PqObject::Certificate(certificate.clone()).encode();
        for _ in 0..MAX_FAILURES_PER_SOURCE + 1 {
            assert_eq!(
                node.on_object(source, &encoded, awaiting),
                Err(FinalityError::AwaitingEpoch { epoch: 1 })
            );
        }
        assert!(node.failures.is_empty());
        assert!(node.certified.is_empty());
        assert_eq!(node.status().certified_checkpoint(), None);
        // Review r1 S4: one source holds at most MAX_AWAITING_PER_SOURCE.
        assert_eq!(node.num_awaiting(), MAX_AWAITING_PER_SOURCE);
        // Still missing: still waiting.
        assert!(node.retry_awaiting(awaiting).is_empty());
        assert_eq!(node.num_awaiting(), MAX_AWAITING_PER_SOURCE);
        // The record appears: accepted (and recorded) once.
        node.retry_awaiting(|_| Ok(committee.clone()));
        assert_eq!(node.num_awaiting(), 0);
        assert_eq!(node.certified.get(&1), Some(&c));
        assert_eq!(node.status().certified_checkpoint(), Some((5, c.block_id)));
        node.on_rooted(
            &PqRooted {
                root: 6,
                checkpoints: vec![c],
                banks: vec![],
                root_bank: None,
            },
            &Pubkey::new_unique(),
            &[],
            |_| Ok(committee.clone()),
        );
        assert_eq!(node.status().pq_finalized_slot(), Some(5));

        // Votes: kept, and once the record is there they build the
        // certificate (on the next root advance, or the service's retry).
        let mut node = PqCheckpointState::new(GENESIS);
        node.observe_root_epoch(0);
        for vote in &votes {
            let encoded = PqObject::Vote(vote.clone()).encode();
            assert_eq!(
                node.on_object(vote.voter, &encoded, awaiting),
                Err(FinalityError::AwaitingEpoch { epoch: 1 })
            );
        }
        assert_eq!(node.num_awaiting(), 3);
        // Review r1 S4: not again within the root epoch they were tried at.
        node.retried_at_epoch = Some(0);
        assert!(
            node.retry_awaiting_at_new_epoch(|_| Ok(committee.clone()))
                .is_empty()
        );
        assert_eq!(node.num_awaiting(), 3);
        node.observe_root_epoch(1);
        let out = node.retry_awaiting_at_new_epoch(|_| Ok(committee.clone()));
        assert!(matches!(
            out.as_slice(),
            [PqSend::All(PqObject::Certificate(_))]
        ));
        assert_eq!(node.certified.get(&1), Some(&c));
        // The buffer is bounded (the newest kept).
        let mut node = PqCheckpointState::new(GENESIS);
        node.observe_root_epoch(0);
        for _ in 0..MAX_AWAITING + 5 {
            let _ = node.on_object(Pubkey::new_unique(), &encoded, awaiting);
        }
        assert_eq!(node.num_awaiting(), MAX_AWAITING);
        // Review r1 S4: kept only while the record can still appear (at
        // most two epochs past the root's), and a vote only for an interval
        // the aggregator accepts.
        let mut node = PqCheckpointState::new(GENESIS);
        let missing = |epoch| move |_| Err(FinalityError::AwaitingEpoch { epoch });
        let _ = node.on_object(source, &encoded, missing(1));
        assert_eq!(node.num_awaiting(), 0, "no root yet");
        node.observe_root_epoch(5);
        for epoch in [3, 5, 8, 100] {
            let _ = node.on_object(source, &encoded, missing(epoch));
        }
        assert_eq!(node.num_awaiting(), 0);
        let _ = node.on_object(source, &encoded, missing(7));
        assert_eq!(node.num_awaiting(), 1);
        let far = CheckpointVote::sign(
            &net.validators[0].key,
            &GENESIS,
            checkpoint(1_000, 4_000, 1),
            net.validators[0].identity,
        );
        let _ = node.on_object(source, &PqObject::Vote(far).encode(), missing(6));
        assert_eq!(node.num_awaiting(), 1);
        let near = CheckpointVote::sign(
            &net.validators[0].key,
            &GENESIS,
            checkpoint(2, 8, 1),
            net.validators[0].identity,
        );
        let _ = node.on_object(source, &PqObject::Vote(near).encode(), missing(6));
        assert_eq!(node.num_awaiting(), 2);
    }

    /// SIMD-0772 epoch-gap rule end to end over fragments: validator 0
    /// misses the votes of epoch 1; epoch 2 is certified while epoch 1 has no
    /// proof, so neither its PQ-finalized slot nor `finalized` move. Its
    /// catch-up asks for epoch 1's checkpoint first (below the aggregator's
    /// window, and below the root); the late proof makes epoch 1 and then
    /// epoch 2 PQ-final, in order.
    #[test]
    fn epoch_gap_filled_by_a_late_proof() {
        // 32-slot epochs, 4-slot intervals.
        let schedule = EpochSchedule::custom(32, 32, false);
        let banks = bank_chain(&[4, 36, 68]);
        let (bank0, bank4, bank36, bank68) = (&banks[0], &banks[1], &banks[2], &banks[3]);
        let mut net = Network::with_epoch_rule(4, &schedule);
        for state in &net.states {
            assert!(state.status().start_enforcing(bank0));
        }
        let finalized = |net: &Network, i: usize| net.states[i].status().cap_finalized(u64::MAX);
        // Epoch 0 (interval 1, slot 4): everyone.
        let c0 = checkpoint(1, 4, 1);
        for i in 0..4 {
            let objects = net.root_bank(i, 5, c0, Some(bank4.clone()));
            net.deliver(i, objects);
        }
        for i in 0..4 {
            assert_eq!(net.pq_finalized(i), Some(4), "validator {i}");
            assert_eq!(finalized(&net, i), 4);
        }
        // Epoch 1 (interval 9, slot 36): validator 0 receives nothing, and
        // its own vote is lost.
        let c1 = checkpoint(9, 36, 2);
        net.offline[0] = true;
        for i in 1..4 {
            let objects = net.root_bank(i, 37, c1, Some(bank36.clone()));
            net.deliver(i, objects);
        }
        let _lost = net.root_bank(0, 37, c1, Some(bank36.clone()));
        for i in 1..4 {
            while !net.states[i].resend().is_empty() {}
        }
        net.offline[0] = false;
        assert_eq!(net.pq_finalized(0), Some(4));
        // Epoch 2 (interval 17, slot 68): certified everywhere; validator 0
        // holds it pending behind the gap.
        let c2 = checkpoint(17, 68, 3);
        for i in 0..4 {
            let objects = net.root_bank(i, 69, c2, Some(bank68.clone()));
            net.deliver(i, objects);
        }
        for i in 1..4 {
            assert_eq!(net.pq_finalized(i), Some(68), "validator {i}");
            assert_eq!(finalized(&net, i), 68);
        }
        assert_eq!(net.states[0].certified.get(&17), Some(&c2));
        assert_eq!(net.pq_finalized(0), Some(4));
        assert_eq!(finalized(&net, 0), 4);
        assert!(!net.states[0].status().is_halted());
        let progress = net.states[0].status().epoch_progress().unwrap();
        assert_eq!(progress.proven_through, Some(0));
        assert_eq!(
            progress.pending.keys().copied().collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(net.states[0].status().oldest_gap(INTERVAL).unwrap().0, 1);

        // Catch-up asks for the gap (epoch 1's checkpoint), not the newest.
        let now = Instant::now();
        let request = net.states[0].catch_up(now).unwrap();
        assert_eq!(request, PqObject::Request { interval_index: 9 });
        net.deliver_sends(0, vec![PqSend::All(request)]);
        // The late proof: epoch 1, then epoch 2, PQ-final in order.
        assert_eq!(net.states[0].certified.get(&9), Some(&c1));
        assert_eq!(net.pq_finalized(0), Some(68));
        assert_eq!(finalized(&net, 0), 68);
        let progress = net.states[0].status().epoch_progress().unwrap();
        assert_eq!(progress.proven_through, Some(2));
        assert!(progress.pending.is_empty() && progress.unproven.is_empty());
        assert_eq!(net.states[0].status().oldest_gap(INTERVAL), None);
        assert!(!net.states[0].status().is_halted());
    }

    /// SIMD-0772: an epoch's record comes from that epoch's stakes only: the
    /// anchors as the epoch snapshot holds them, every account's own stake,
    /// all the admitted stake as the total. A later change of a live vote
    /// account's anchor does not change it; the next record (taken at the
    /// next boundary) would. The key store keeps a key the live cache has
    /// dropped while a record still names it.
    #[test]
    fn epoch_record_is_frozen_and_keys_outlive_the_live_cache() {
        let validators: Vec<_> = (0..3)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect();
        let mut genesis = create_genesis_config_with_vote_accounts(
            1_000_000_000,
            &validators,
            vec![100, 200, 300],
        );
        let keys: Vec<_> = (0..3u8)
            .map(|i| Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[i; 32]).unwrap()))
            .collect();
        // 0 and 1 anchored; 2 not.
        for i in 0..2 {
            solana_runtime::genesis_utils::anchor_genesis_vote_account(
                &mut genesis.genesis_config,
                &validators[i].vote_keypair.pubkey(),
                44,
                keys[i].public_key(),
            )
            .unwrap();
        }
        let bank = Bank::new_for_tests(&genesis.genesis_config);
        let id = |i: usize| validators[i].node_keypair.pubkey();
        let vote = |i: usize| validators[i].vote_keypair.pubkey();
        let record = epoch_record(&bank, 0).unwrap();
        assert_eq!(record.epoch, 0);
        assert_eq!(
            record.total_stake,
            bank.epoch_stakes(0).unwrap().total_stake()
        );
        assert!(record.total_stake >= 600);
        assert_eq!(record.accounts.len(), 2);
        assert_eq!(record.accounts[&vote(1)].stake, 200);
        assert_eq!(record.accounts[&vote(1)].node_identity, id(1));
        assert!(record.opens(&vote(0), &id(0), Level::MlDsa44, keys[0].public_key()));
        assert!(!record.opens(&vote(0), &id(0), Level::MlDsa44, keys[1].public_key()));
        assert!(epoch_record(&bank, 1).is_some());
        assert!(epoch_record(&bank, 99).is_none());

        // The live account of 0 is re-anchored to another key: the frozen
        // record does not move.
        let rotated = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[42; 32]).unwrap();
        let mut data = vec![];
        solana_runtime::x1_pq_finality::for_each_epoch_vote_account(&bank, 0, |v, _, _, d| {
            if v == vote(0) {
                data = d.to_vec();
            }
        });
        x1_mldsa_program::identity_anchor::AnchorRecord::genesis(
            44,
            rotated.public_key(),
            &id(0),
            &vote(0),
        )
        .unwrap()
        .write_to_vote_account_data(&mut data)
        .unwrap();
        let mut account = bank.get_account(&vote(0)).unwrap();
        account.set_data_from_slice(&data);
        bank.store_account(&vote(0), &account);
        // (The live account now opens to the rotated key.)
        assert!(
            x1_mldsa_program::identity_anchor::AnchorRecord::for_identity(&data, &id(0))
                .is_some_and(
                    |anchor| anchor.commitment == anchor_of(&id(0), &vote(0), &rotated).commitment
                )
        );
        assert_eq!(epoch_record(&bank, 0).unwrap(), record);

        // The checkpoint committee from the records, with the keys seen in
        // the cache (gossip bindings) and this node's own key.
        let mut cache = MlDsaIdentityCache::new();
        cache.set_onchain_anchors(HashMap::from([(
            id(1),
            vec![anchor_of(&id(1), &vote(1), &keys[1])],
        )]));
        cache
            .insert(&id(1), &MlDsaIdentityBinding::new(id(1), &keys[1], 1))
            .unwrap();
        let mut store = CheckpointKeys::default();
        let committee = build_checkpoint_committee(
            &record,
            &record,
            Some(&cache),
            &mut store,
            &id(0),
            &keys[..1],
        );
        assert_eq!(committee.totals(), [record.total_stake, record.total_stake]);
        assert_eq!(committee.signer_keys(&id(0))[0].weights, [100, 100]);
        assert_eq!(committee.signer_keys(&id(1))[0].weights, [200, 200]);
        assert!(!committee.contains(&id(2)));
        // The live cache drops 1's key (its live anchor changed): the store
        // still has it for the records that name it.
        cache.set_onchain_anchors(HashMap::from([(
            id(1),
            vec![anchor_of(&id(1), &vote(1), &rotated)],
        )]));
        assert!(cache.get(&id(1)).is_none());
        let committee =
            build_checkpoint_committee(&record, &record, Some(&cache), &mut store, &id(0), &[]);
        assert_eq!(committee.signer_keys(&id(1))[0].weights, [200, 200]);
        // Once no record in use names it, it goes.
        store.retain(&[&EpochRecord::new(5, 1)]);
        assert!(store.is_empty());
    }

    /// SIMD-0772: in an epoch shorter than four intervals the interval is a
    /// quarter of the epoch (at least 1), so every epoch can hold a
    /// checkpoint; default 432,000-slot epochs are unaffected. A
    /// bootstrapping node accepts every interval the schedule can produce.
    #[test]
    fn short_epoch_interval_rule() {
        assert_eq!(short_epoch_interval(900, 432_000), 900);
        assert_eq!(short_epoch_interval(64, 432_000), 64);
        assert_eq!(short_epoch_interval(900, 32), 8);
        assert_eq!(short_epoch_interval(900, 3_000), 750);
        assert_eq!(short_epoch_interval(900, 3), 1);
        assert_eq!(short_epoch_interval(900, 0), 1);
        let bank = |schedule: EpochSchedule, consensus: bool| {
            let mut genesis_config = create_genesis_config(1_000_000).genesis_config;
            genesis_config.epoch_schedule = schedule;
            if consensus {
                activate_feature(&mut genesis_config, enable_mldsa_checkpoint_consensus::id());
            }
            Bank::new_for_tests(&genesis_config)
        };
        // Default epochs.
        let default = bank(EpochSchedule::without_warmup(), false);
        assert_eq!(checkpoint_interval(&default, CHECKPOINT_INTERVAL), 900);
        let default = bank(EpochSchedule::without_warmup(), true);
        assert_eq!(checkpoint_interval(&default, CHECKPOINT_INTERVAL), 64);
        // A test cluster's short epochs, and a warmup epoch.
        let short = bank(EpochSchedule::custom(400, 400, false), false);
        assert_eq!(checkpoint_interval(&short, CHECKPOINT_INTERVAL), 100);
        let short = bank(EpochSchedule::custom(400, 400, false), true);
        assert_eq!(checkpoint_interval(&short, CHECKPOINT_INTERVAL), 64);
        let warmup = bank(EpochSchedule::custom(8_192, 8_192, true), false);
        assert_eq!(warmup.epoch_schedule().get_slots_in_epoch(0), 32);
        assert_eq!(checkpoint_interval(&warmup, CHECKPOINT_INTERVAL), 8);
        // Every epoch length of the schedule.
        assert_eq!(
            possible_checkpoint_intervals(&EpochSchedule::without_warmup()),
            vec![64, 900]
        );
        assert_eq!(
            possible_checkpoint_intervals(&EpochSchedule::custom(8_192, 8_192, true)),
            vec![8, 16, 32, 64, 128, 256, 512, 900]
        );
    }

    /// The service end to end: two validators (half the stake each, so both
    /// must sign), each with its own thread, channels and identity cache;
    /// what one sends on its Votor egress is fed into the other's datagram
    /// channel, as the transport and the BLS sigverifier do.
    #[test]
    fn service_end_to_end() {
        let validators: Vec<_> = (0..2)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect();
        let mut genesis =
            create_genesis_config_with_vote_accounts(1_000_000_000, &validators, vec![100, 100]);
        activate_feature(
            &mut genesis.genesis_config,
            enable_mldsa_finality_checkpoints::id(),
        );
        let keys: Vec<_> = (0..2u8)
            .map(|i| Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[i; 32]).unwrap()))
            .collect();
        // External audit M5: checkpoints need the anchor gate and 80 % of
        // the stake anchored.
        activate_feature(
            &mut genesis.genesis_config,
            enable_mldsa_identity_anchor::id(),
        );
        for (v, key) in validators.iter().zip(&keys) {
            solana_runtime::genesis_utils::anchor_genesis_vote_account(
                &mut genesis.genesis_config,
                &v.vote_keypair.pubkey(),
                44,
                key.public_key(),
            )
            .unwrap();
        }
        let id = |i: usize| validators[i].node_keypair.pubkey();
        let anchors: HashMap<_, _> = (0..2)
            .map(|i| {
                (
                    id(i),
                    vec![anchor_of(
                        &id(i),
                        &validators[i].vote_keypair.pubkey(),
                        &keys[i],
                    )],
                )
            })
            .collect();
        let exit = Arc::new(AtomicBool::new(false));
        let mut services = vec![];
        let mut rooted_senders = vec![];
        let mut datagram_senders = vec![];
        let mut egresses = vec![];
        for i in 0..2 {
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            assert!(is_active(&bank));
            let bank_forks = BankForks::new_rw_arc(bank);
            let cluster_info =
                crate::tests::get_cluster_info(validators[i].node_keypair.insecure_clone());
            cluster_info.set_mldsa_slot_signer(Some(
                solana_gossip::cluster_info::MlDsaSlotSigner {
                    keys: vec![keys[i].clone()],
                    vote_account: validators[i].vote_keypair.pubkey(),
                },
            ));
            let mut cache = MlDsaIdentityCache::new();
            cache.set_onchain_anchors(anchors.clone());
            // The other validator's gossip binding.
            let other = 1 - i;
            cache
                .insert(
                    &id(other),
                    &MlDsaIdentityBinding::new(id(other), &keys[other], 1),
                )
                .unwrap();
            let ((rooted_sender, rooted_receiver), (datagram_sender, datagram_receiver)) =
                channels();
            let (egress, egress_receiver) = mpsc::channel(1_024);
            services.push(PqCheckpointService::new(PqCheckpointServiceConfig {
                exit: exit.clone(),
                interval: INTERVAL,
                sharable_banks: bank_forks.read().unwrap().sharable_banks(),
                cluster_info,
                mldsa_identity_cache: Some(Arc::new(RwLock::new(cache))),
                egress,
                rooted_receiver,
                datagram_receiver,
                status: Arc::default(),
                mldsa_fec_roots: None,
                parent_of: None,
            }));
            rooted_senders.push(rooted_sender);
            datagram_senders.push(datagram_sender);
            egresses.push(egress_receiver);
        }
        let c = checkpoint(1, 5, 3);
        for sender in &rooted_senders {
            sender
                .send(PqRooted {
                    root: 6,
                    checkpoints: vec![c],
                    banks: vec![],
                    root_bank: None,
                })
                .unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut fragments = [0usize; 2];
        while services
            .iter()
            .any(|s| s.status().pq_finalized_slot().is_none())
        {
            assert!(Instant::now() < deadline, "no PQ finality: {fragments:?}");
            for i in 0..2 {
                while let Ok(egress) = egresses[i].try_recv() {
                    let (EgressMessage::Broadcast(message)
                    | EgressMessage::Unicast { message, .. }) = egress;
                    assert!(message.len() <= VOTOR_FRAGMENT_MTU);
                    fragments[i] += 1;
                    datagram_senders[1 - i]
                        .send(Datagram {
                            peer_pubkey: id(i),
                            peer_address: "127.0.0.1:8000".parse().unwrap(),
                            message,
                        })
                        .unwrap();
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
        for service in &services {
            assert_eq!(service.status().pq_finalized_slot(), Some(5));
            assert!(!service.status().is_halted());
            // Enforced from the first root advance (at the genesis root:
            // the root advance carried no bank for the checkpoint).
            assert!(service.status().is_enforced());
            assert_eq!(service.status().finalized_slot(), Some(0));
        }
        // Each sent its vote (3 fragments at ML-DSA-44).
        assert!(fragments.iter().all(|f| *f >= 3), "{fragments:?}");
        exit.store(true, Ordering::Relaxed);
        for service in services {
            service.join().unwrap();
        }
    }

    /// Sign as `validator` (its identity and key) at a root advance.
    fn root_as(
        state: &mut PqCheckpointState,
        validator: &Validator,
        committee: &Arc<CheckpointCommittee>,
        root: Slot,
        checkpoints: Vec<Checkpoint>,
    ) -> Vec<PqObject> {
        state.on_rooted(
            &PqRooted {
                root,
                checkpoints,
                banks: vec![],
                root_bank: None,
            },
            &validator.identity,
            std::slice::from_ref(&validator.key),
            |_| Ok(committee.clone()),
        )
    }

    /// Review r1 M1: a change of the checkpoint domain (the interval switch
    /// when the consensus gate activates, a warmup epoch) keeps rule 3's
    /// state: a descendant of the last vote is still signed (before, the
    /// parent lookup and what was known about the last vote were dropped,
    /// and no node voted again until a PQ-finalized checkpoint).
    #[test]
    fn interval_switch_keeps_the_last_vote_rule() {
        let ledger = tempfile::tempdir().unwrap();
        let mut net = Network::new(4);
        let me = net.validators[0].identity;
        let c1 = checkpoint(1, 5, 3);
        net.states[0] = ledger_state(ledger.path(), &[((9, 5), (5, 3))]);
        net.states[0].status().note_gate_activation(&me);
        assert!(signs(&net.root(0, 6, c1)));
        // The switch as the service makes it (here the configured interval
        // changes).
        let bank = bank_chain(&[]).remove(0);
        let node = Keypair::new();
        let cluster_info = ClusterInfo::new(
            solana_gossip::contact_info::ContactInfo::new_localhost(&node.pubkey(), 0),
            Arc::new(node),
            solana_net_utils::SocketAddrSpace::Unspecified,
        );
        let status = net.states[0].status().clone();
        let before = *net.states[0].domain();
        PqCheckpointService::sync_domain(
            &bank,
            false,
            &cluster_info,
            2 * INTERVAL,
            &mut net.states[0],
            &status,
        );
        assert_ne!(*net.states[0].domain(), before);
        let c2 = checkpoint(2, 9, 5);
        assert!(signs(&net.root(0, 10, c2)));
        assert_eq!(status.last_pq_vote(&me), LastPqVote::Voted(last_vote(&c2)));
        // A fresh state of the new domain (a restart) links it by block id.
        net.states[0] = ledger_state(ledger.path(), &[((13, 8), (9, 5))]);
        assert!(signs(&net.root(0, 14, checkpoint(3, 13, 8))));
    }

    /// Review r1 M6: at an identity change the last-vote record is read
    /// again, so the newest record an operator copied from the instance the
    /// identity ran on is the one used (before, the old in-memory record
    /// was, and a block conflicting with the later vote was signed).
    #[test]
    fn identity_change_reads_the_last_vote_record_again() {
        let ledger = tempfile::tempdir().unwrap();
        let mut net = Network::new(4);
        let committee = net.committee.clone();
        let (v, w) = (net.validators[0].identity, net.validators[1].identity);
        net.states[0] = ledger_state(ledger.path(), &[((13, 8), (9, 5)), ((9, 5), (5, 3))]);
        let status = net.states[0].status().clone();
        status.note_gate_activation(&v);
        status.note_gate_activation(&w);
        assert!(signs(&root_as(
            &mut net.states[0],
            &net.validators[0],
            &committee,
            6,
            vec![checkpoint(1, 5, 3)],
        )));
        // set-identity to W.
        assert!(signs(&root_as(
            &mut net.states[0],
            &net.validators[1],
            &committee,
            10,
            vec![checkpoint(2, 9, 5)],
        )));
        // Meanwhile V voted elsewhere on a block of another fork (slot 11);
        // the operator copies that instance's record here.
        let elsewhere = tempfile::tempdir().unwrap();
        let record = ledger.path().join(LAST_VOTE_FILE);
        std::fs::copy(&record, elsewhere.path().join(LAST_VOTE_FILE)).unwrap();
        let newer = LastVote {
            slot: 11,
            block_id: [7; 32],
            bank_hash: [8; 32],
        };
        PqFinalityStatus::with_ledger(
            elsewhere.path(),
            GENESIS.genesis_hash,
            GENESIS.shred_version,
        )
        .save_last_pq_vote(&v, Some(newer))
        .unwrap();
        std::fs::copy(elsewhere.path().join(LAST_VOTE_FILE), &record).unwrap();
        // Review r2 S1: W votes again before the set-identity back: its save
        // merges the copied record, it does not overwrite it.
        assert!(signs(&root_as(
            &mut net.states[0],
            &net.validators[1],
            &committee,
            12,
            vec![checkpoint(3, 11, 9)],
        )));
        // set-identity back to V: its newer vote is the one checked, and the
        // rooted block (not its descendant) is refused.
        assert!(!signs(&root_as(
            &mut net.states[0],
            &net.validators[0],
            &committee,
            14,
            vec![checkpoint(4, 13, 8)],
        )));
        assert_eq!(status.last_pq_vote(&v), LastPqVote::Voted(newer));
    }

    /// Review r1 M3: with an epoch gap that lasts, catch-up still asks for
    /// the newest rooted checkpoint without a certificate (spaced from the
    /// gap's request): under the binding its certificate moves the rooting
    /// cap (owner decision 4) while PQ finality waits for the gap.
    #[test]
    fn catch_up_asks_for_the_newest_beside_an_epoch_gap() {
        let schedule = EpochSchedule::custom(32, 32, false);
        let bank0 = bank_chain(&[]).remove(0);
        let mut net = Network::with_epoch_rule(4, &schedule);
        for state in &net.states {
            assert!(state.status().start_enforcing(&bank0));
        }
        let status = net.states[0].status().clone();
        assert!(status.start_consensus(0, INTERVAL));
        status.set_consensus_member(true);
        let c0 = checkpoint(1, 4, 1);
        for i in 0..4 {
            let objects = net.root(i, 5, c0);
            net.deliver(i, objects);
        }
        assert_eq!(net.pq_finalized(0), Some(4));
        // Validator 0 receives none of the votes of epochs 1 and 2.
        let (c1, c2) = (checkpoint(9, 36, 2), checkpoint(17, 68, 3));
        net.offline[0] = true;
        for (c, root) in [(c1, 37), (c2, 69)] {
            for i in 1..4 {
                let objects = net.root(i, root, c);
                net.deliver(i, objects);
            }
            let _lost = net.root(0, root, c);
        }
        net.offline[0] = false;
        assert_eq!(status.oldest_gap(INTERVAL).map(|(epoch, _)| epoch), Some(1));
        let limit = status.root_limit().unwrap();
        let now = Instant::now();
        // The gap first (due at once), then nothing within the spacing.
        assert_eq!(
            net.states[0].catch_up(now),
            Some(PqObject::Request { interval_index: 9 })
        );
        assert_eq!(net.states[0].catch_up(now + Duration::from_secs(1)), None);
        // The newest is asked for too (before: never, while the gap lasted).
        let later = now + CATCH_UP_RETRY + Duration::from_secs(1);
        let request = net.states[0].catch_up(later).unwrap();
        assert_eq!(request, PqObject::Request { interval_index: 17 });
        net.deliver_sends(0, vec![PqSend::All(request)]);
        assert_eq!(net.states[0].certified.get(&17), Some(&c2));
        assert_eq!(status.consensus_final_slot(), 68);
        assert!(status.root_limit().unwrap() > limit);
        assert_eq!(net.pq_finalized(0), Some(4));
        // The gap is still asked for.
        assert_eq!(
            net.states[0].catch_up(later + CATCH_UP_RETRY),
            Some(PqObject::Request { interval_index: 9 })
        );
    }

    /// Review r1 S1: an own checkpoint whose committee is not ready at its
    /// root advance (the next epoch's record) is voted on at the next one.
    #[test]
    fn own_vote_waits_for_its_committee() {
        let mut net = Network::new(4);
        let committee = net.committee.clone();
        let rooted = |root, checkpoints| PqRooted {
            root,
            checkpoints,
            banks: vec![],
            root_bank: None,
        };
        let v = &net.validators[0];
        let out = net.states[0].on_rooted(
            &rooted(33, vec![checkpoint(8, 32, 4)]),
            &v.identity,
            std::slice::from_ref(&v.key),
            |_| Err(FinalityError::AwaitingEpoch { epoch: 2 }),
        );
        assert!(!signs(&out));
        let out = net.states[0].on_rooted(
            &rooted(34, vec![]),
            &v.identity,
            std::slice::from_ref(&v.key),
            |_| Ok(committee.clone()),
        );
        assert!(signs(&out));
        let out = net.states[0].on_rooted(
            &rooted(35, vec![]),
            &v.identity,
            std::slice::from_ref(&v.key),
            |_| Ok(committee.clone()),
        );
        assert!(!signs(&out), "once");

        // Review r2 N3: a member whose key is not loaded yet (just after a
        // set-identity) votes at the next root advance with it.
        let out = net.states[0].on_rooted(
            &rooted(41, vec![checkpoint(10, 40, 4)]),
            &v.identity,
            &[],
            |_| Ok(committee.clone()),
        );
        assert!(!signs(&out));
        let out = net.states[0].on_rooted(
            &rooted(42, vec![]),
            &v.identity,
            std::slice::from_ref(&v.key),
            |_| Ok(committee.clone()),
        );
        assert!(signs(&out));
    }

    /// Review r1 S3: an interval index kept for an unproven epoch under one
    /// checkpoint interval is not matched with a certificate of another
    /// interval (another checkpoint: before, a false halt).
    #[test]
    fn interval_index_of_another_interval_is_another_checkpoint() {
        let schedule = EpochSchedule::custom(64, 64, false);
        let net = Network::new(4);
        let committee = net.committee.clone();
        let bank0 = bank_chain(&[]).remove(0);
        let status = Arc::new(PqFinalityStatus::with_epoch_rule(
            GENESIS.genesis_hash,
            GENESIS.shred_version,
        ));
        assert!(status.start_enforcing(&bank0));
        let domain16 = CheckpointDomain {
            interval: 16,
            ..GENESIS
        };
        let mut state = PqCheckpointState::with_status(domain16, status.clone())
            .with_epoch_schedule(schedule.clone());
        // Epoch 1's checkpoint at index 5 (slot 80) of interval 16: rooted,
        // never proven.
        let old = Checkpoint {
            interval_index: 5,
            slot: 80,
            block_id: [1; 32],
            bank_hash: [2; 32],
        };
        root_as(&mut state, &net.validators[0], &committee, 81, vec![old]);
        assert_eq!(status.unproven_checkpoint(5, 16).map(|(e, _)| e), Some(1));
        // Interval 32 now: index 5 is slot 160, certified before this node
        // roots it.
        let domain32 = CheckpointDomain {
            interval: 32,
            ..GENESIS
        };
        state.switch_domain(domain32, schedule);
        let new = Checkpoint {
            interval_index: 5,
            slot: 160,
            block_id: [3; 32],
            bank_hash: [4; 32],
        };
        let certificate = CheckpointCertificate::from_votes(
            net.validators[1..]
                .iter()
                .map(|v| CheckpointVote::sign(&v.key, &domain32, new, v.identity)),
        )
        .unwrap();
        state
            .on_object(
                Pubkey::new_unique(),
                &PqObject::Certificate(certificate).encode(),
                |_| Ok(committee.clone()),
            )
            .unwrap();
        assert_eq!(state.certified.get(&5), Some(&new));
        assert!(!status.is_halted());
    }

    /// Review r1 S5: a lost last-vote record resumes only from a checkpoint
    /// that is PQ-final (every earlier epoch proven), not from a certified
    /// one still behind an epoch gap.
    #[test]
    fn lost_record_resumes_only_from_a_pq_final_checkpoint() {
        let schedule = EpochSchedule::custom(32, 32, false);
        let ledger = tempfile::tempdir().unwrap();
        let bank0 = bank_chain(&[]).remove(0);
        let mut net = Network::with_epoch_rule(4, &schedule);
        let me = net.validators[0].identity;
        net.states[0] = ledger_state(ledger.path(), &[]).with_epoch_schedule(schedule);
        for state in &net.states {
            assert!(state.status().start_enforcing(&bank0));
        }
        let (c0, c1, c2) = (
            checkpoint(1, 4, 1),
            checkpoint(9, 36, 2),
            checkpoint(17, 68, 3),
        );
        // Validator 0 (no record: no vote) receives nothing of epochs 0, 1.
        net.offline[0] = true;
        for (c, root) in [(c0, 5), (c1, 37)] {
            for i in 1..4 {
                let objects = net.root(i, root, c);
                net.deliver(i, objects);
            }
            assert!(!signs(&net.root(0, root, c)));
        }
        net.offline[0] = false;
        // Epoch 2 is certified here, behind the gap.
        assert!(!signs(&net.root(0, 69, c2)));
        for i in 1..4 {
            let objects = net.root(i, 69, c2);
            net.deliver(i, objects);
        }
        assert_eq!(net.states[0].certified.get(&17), Some(&c2));
        assert_eq!(net.pq_finalized(0), None);
        assert_eq!(net.states[0].status().last_pq_vote(&me), LastPqVote::Lost);
        // Review r2 S2: the service alerts on this (a member that cannot
        // vote); the others can.
        assert_eq!(net.states[0].vote_blocked(&me), Some("lost"));
        assert_eq!(
            net.states[1].vote_blocked(&net.validators[1].identity),
            None
        );
        // Epoch 0's proof arrives: PQ-final, the record resumes from it.
        let request = net.states[0].catch_up(Instant::now()).unwrap();
        assert_eq!(request, PqObject::Request { interval_index: 1 });
        net.deliver_sends(0, vec![PqSend::All(request)]);
        assert_eq!(net.pq_finalized(0), Some(4));
        assert_eq!(
            net.states[0].status().last_pq_vote(&me),
            LastPqVote::Voted(last_vote(&c0))
        );
        assert_eq!(net.states[0].vote_blocked(&me), None);
    }

    /// Review r3 S1: the alert check reads the record without using an
    /// operator reset: the grant is left for the identity that votes first
    /// (a validator set after starting under an unstaked identity).
    #[test]
    fn vote_blocked_check_leaves_the_reset_for_the_voting_identity() {
        let ledger = tempfile::tempdir().unwrap();
        std::fs::write(ledger.path().join(LAST_VOTE_RESET_FILE), b"").unwrap();
        let mut net = Network::new(4);
        let committee = net.committee.clone();
        let unstaked = Validator::new(50, Level::MlDsa44);
        let v = net.validators[0].identity;
        net.states[0] = ledger_state(ledger.path(), &[]);
        assert!(!signs(&root_as(
            &mut net.states[0],
            &unstaked,
            &committee,
            6,
            vec![checkpoint(1, 5, 3)],
        )));
        assert_eq!(net.states[0].vote_blocked(&unstaked.identity), None);
        // set-identity to V: V starts from the empty record and signs.
        assert!(signs(&root_as(
            &mut net.states[0],
            &net.validators[0],
            &committee,
            10,
            vec![checkpoint(2, 9, 5)],
        )));
        assert_eq!(
            net.states[0].status().last_pq_vote(&v),
            LastPqVote::Voted(last_vote(&checkpoint(2, 9, 5)))
        );
    }

    /// Review r3 S2: no `x1-pq-vote-blocked` between a failover copy and the
    /// root that reads it (the state has not handled a root as V yet); once
    /// it has and V has no record, it is reported.
    #[test]
    fn vote_blocked_only_after_a_root_as_that_identity() {
        let ledger = tempfile::tempdir().unwrap();
        let mut net = Network::new(4);
        let committee = net.committee.clone();
        let unstaked = Validator::new(50, Level::MlDsa44);
        let v = net.validators[0].identity;
        net.states[0] = ledger_state(ledger.path(), &[]);
        root_as(&mut net.states[0], &unstaked, &committee, 6, vec![]);
        assert!(net.states[0].status().last_pq_vote_lost(&v));
        // The operator copies V's record in, then sets the identity: before
        // the next root nothing is reported for V.
        PqFinalityStatus::with_ledger(ledger.path(), GENESIS.genesis_hash, GENESIS.shred_version)
            .save_last_pq_vote(&v, None)
            .unwrap();
        assert_eq!(net.states[0].vote_blocked(&v), None);
        assert!(signs(&root_as(
            &mut net.states[0],
            &net.validators[0],
            &committee,
            10,
            vec![checkpoint(2, 9, 5)],
        )));
        assert_eq!(net.states[0].vote_blocked(&v), None);

        // Without any record: reported once a root was handled as V.
        let empty = tempfile::tempdir().unwrap();
        let mut state = ledger_state(empty.path(), &[]);
        assert_eq!(state.vote_blocked(&v), None);
        assert!(!signs(&root_as(
            &mut state,
            &net.validators[0],
            &committee,
            10,
            vec![checkpoint(2, 9, 5)],
        )));
        assert_eq!(state.vote_blocked(&v), Some("lost"));
    }

    /// Review r1 S8: a certificate is stored (and served) without the
    /// signatures that were not checked (no known key).
    #[test]
    fn stored_certificate_keeps_checked_signatures_only() {
        let mut net = Network::new(4);
        let committee = net.committee.clone();
        let outsider = Validator::new(50, Level::MlDsa44);
        let c = checkpoint(1, 5, 3);
        let mut votes: Vec<_> = net.validators[1..]
            .iter()
            .map(|v| CheckpointVote::sign(&v.key, &GENESIS, c, v.identity))
            .collect();
        votes.push(CheckpointVote::sign(
            &outsider.key,
            &GENESIS,
            c,
            outsider.identity,
        ));
        let certificate = CheckpointCertificate::from_votes(votes).unwrap();
        assert_eq!(certificate.signatures.len(), 4);
        net.states[0]
            .on_object(
                Pubkey::new_unique(),
                &PqObject::Certificate(certificate).encode(),
                |_| Ok(committee.clone()),
            )
            .unwrap();
        let stored = &net.states[0].certificates[&1];
        assert_eq!(stored.signatures.len(), 3);
        assert!(
            stored
                .signatures
                .iter()
                .all(|(voter, _, _)| *voter != outsider.identity)
        );
    }

    /// Review r1 S10: the partial votes of an interval that leaves the
    /// aggregator's window while its epoch has no proof are kept.
    #[test]
    fn partial_votes_of_an_unproven_interval_survive_the_window() {
        let schedule = EpochSchedule::custom(32, 32, false);
        let bank0 = bank_chain(&[]).remove(0);
        let mut net = Network::with_epoch_rule(4, &schedule);
        assert!(net.states[0].status().start_enforcing(&bank0));
        let committee = net.committee.clone();
        let c1 = checkpoint(9, 36, 2);
        let (v1, v2) = {
            let vote = |i: usize| {
                let v = &net.validators[i];
                PqObject::Vote(CheckpointVote::sign(&v.key, &GENESIS, c1, v.identity)).encode()
            };
            (vote(1), vote(2))
        };
        // Rooted (the own vote) and one more vote: below the threshold.
        assert!(signs(&net.root(0, 37, c1)));
        net.states[0]
            .on_object(net.validators[1].identity, &v1, |_| Ok(committee.clone()))
            .unwrap();
        assert!(net.states[0].certified.is_empty());
        // The root moves into epoch 2: interval 9 leaves the window.
        let _ = net.root(0, 69, checkpoint(17, 68, 3));
        assert!(
            net.states[0]
                .status()
                .unproven_intervals(INTERVAL)
                .contains(&9)
        );
        // The next vote completes it (before: the earlier ones were gone).
        net.states[0]
            .on_object(net.validators[2].identity, &v2, |_| Ok(committee.clone()))
            .unwrap();
        assert_eq!(net.states[0].certified.get(&9), Some(&c1));
        assert_eq!(net.pq_finalized(0), Some(36));
    }

    /// Review r1 S12 (and M1, M2, S1 in the service): two validators whose
    /// statuses keep their state in ledger directories, committed parent
    /// links from a blockstore-like lookup, the gates active at genesis (no
    /// last-vote record: a node at the genesis root starts empty), an epoch
    /// boundary whose first slot is a checkpoint and whose interval differs
    /// (warmup), and a restart.
    #[test]
    fn service_with_ledger_across_an_epoch_and_a_restart() {
        let validators: Vec<_> = (0..2)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect();
        let mut genesis =
            create_genesis_config_with_vote_accounts(1_000_000_000, &validators, vec![100, 100]);
        // Warmup: epoch 0 has 32 slots (interval 8), epoch 1 64 (interval 16).
        genesis.genesis_config.epoch_schedule = EpochSchedule::custom(64, 64, true);
        let base = 16;
        for feature in [
            enable_mldsa_finality_checkpoints::id(),
            enable_mldsa_identity_anchor::id(),
        ] {
            activate_feature(&mut genesis.genesis_config, feature);
        }
        let keys: Vec<_> = (0..2u8)
            .map(|i| Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[i; 32]).unwrap()))
            .collect();
        for (v, key) in validators.iter().zip(&keys) {
            solana_runtime::genesis_utils::anchor_genesis_vote_account(
                &mut genesis.genesis_config,
                &v.vote_keypair.pubkey(),
                44,
                key.public_key(),
            )
            .unwrap();
        }
        let id = |i: usize| validators[i].node_keypair.pubkey();
        let anchors: HashMap<_, _> = (0..2)
            .map(|i| {
                (
                    id(i),
                    vec![anchor_of(
                        &id(i),
                        &validators[i].vote_keypair.pubkey(),
                        &keys[i],
                    )],
                )
            })
            .collect();
        // One chain of banks, shared by both (the same cluster).
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let schedule = bank0.epoch_schedule().clone();
        assert_eq!(schedule.get_first_slot_in_epoch(1), 32);
        assert_eq!(checkpoint_interval(&bank0, base), 8);
        let mut chain = vec![bank0.clone()];
        for slot in [8, 9, 32, 33, 48, 49] {
            let parent = chain.last().unwrap().clone();
            chain.push(Arc::new(Bank::new_from_parent(
                parent,
                SlotLeader::default(),
                slot,
            )));
        }
        let bank_at = |slot: Slot| chain.iter().find(|b| b.slot() == slot).unwrap().clone();
        assert_eq!(checkpoint_interval(&bank_at(33), base), 16);
        let c8 = checkpoint(1, 8, 1);
        let c32 = checkpoint(2, 32, 2);
        let c48 = checkpoint(3, 48, 3);
        let parents: HashMap<(Slot, [u8; 32]), (Slot, [u8; 32])> = [
            ((32, [2; 32]), (8, [1; 32])),
            ((48, [3; 32]), (32, [2; 32])),
        ]
        .into_iter()
        .collect();
        let parent_of: ParentOf =
            Arc::new(move |slot, block_id| parents.get(&(slot, *block_id)).copied());
        let ledgers: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();

        type Node = (
            PqCheckpointService,
            Sender<PqRooted>,
            Sender<Datagram>,
            mpsc::Receiver<EgressMessage>,
        );
        let start = |exit: &Arc<AtomicBool>| -> Vec<Node> {
            (0..2)
                .map(|i| {
                    let bank_forks =
                        BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
                    let cluster_info =
                        crate::tests::get_cluster_info(validators[i].node_keypair.insecure_clone());
                    cluster_info.set_mldsa_slot_signer(Some(
                        solana_gossip::cluster_info::MlDsaSlotSigner {
                            keys: vec![keys[i].clone()],
                            vote_account: validators[i].vote_keypair.pubkey(),
                        },
                    ));
                    let status = Arc::new(PqFinalityStatus::with_ledger(
                        ledgers[i].path(),
                        bank0.genesis_hash().to_bytes(),
                        cluster_info.my_shred_version(),
                    ));
                    let mut cache = MlDsaIdentityCache::new();
                    cache.set_onchain_anchors(anchors.clone());
                    let other = 1 - i;
                    cache
                        .insert(
                            &id(other),
                            &MlDsaIdentityBinding::new(id(other), &keys[other], 1),
                        )
                        .unwrap();
                    let ((rooted_sender, rooted_receiver), (datagram_sender, datagram_receiver)) =
                        channels();
                    let (egress, egress_receiver) = mpsc::channel(1_024);
                    let service = PqCheckpointService::new(PqCheckpointServiceConfig {
                        exit: exit.clone(),
                        interval: base,
                        sharable_banks: bank_forks.read().unwrap().sharable_banks(),
                        cluster_info,
                        mldsa_identity_cache: Some(Arc::new(RwLock::new(cache))),
                        egress,
                        rooted_receiver,
                        datagram_receiver,
                        status,
                        mldsa_fec_roots: None,
                        parent_of: Some(parent_of.clone()),
                    });
                    (service, rooted_sender, datagram_sender, egress_receiver)
                })
                .collect()
        };
        // Root advance `root` carrying checkpoint `c` (with its bank) on
        // every node, then the traffic between them until both reach PQ
        // finality at `c`.
        let advance = |nodes: &mut Vec<Node>, root: Slot, c: Checkpoint| {
            for (_, rooted, _, _) in nodes.iter() {
                rooted
                    .send(PqRooted {
                        root,
                        checkpoints: vec![c],
                        banks: vec![bank_at(c.slot)],
                        root_bank: Some(bank_at(root)),
                    })
                    .unwrap();
            }
            // Both handle the root advance before their votes cross.
            thread::sleep(Duration::from_millis(300));
            let deadline = Instant::now() + Duration::from_secs(60);
            while nodes
                .iter()
                .any(|(service, ..)| service.status().pq_finalized_slot() != Some(c.slot))
            {
                assert!(Instant::now() < deadline, "no PQ finality at {c:?}");
                for i in 0..2 {
                    while let Ok(egress) = nodes[i].3.try_recv() {
                        let (EgressMessage::Broadcast(message)
                        | EgressMessage::Unicast { message, .. }) = egress;
                        nodes[1 - i]
                            .2
                            .send(Datagram {
                                peer_pubkey: id(i),
                                peer_address: "127.0.0.1:8000".parse().unwrap(),
                                message,
                            })
                            .unwrap();
                    }
                }
                thread::sleep(Duration::from_millis(20));
            }
        };
        let stop = |exit: &Arc<AtomicBool>, nodes: Vec<Node>| {
            exit.store(true, Ordering::Relaxed);
            for (service, ..) in nodes {
                service.join().unwrap();
            }
        };

        let exit = Arc::new(AtomicBool::new(false));
        let mut nodes = start(&exit);
        // Review r1 M2: at the genesis root with the gates active and no
        // record file: an empty record (written), so the nodes vote.
        for (i, (service, ..)) in nodes.iter().enumerate() {
            assert_eq!(service.status().last_pq_vote(&id(i)), LastPqVote::NoVote);
            assert!(ledgers[i].path().join(LAST_VOTE_FILE).exists());
        }
        advance(&mut nodes, 9, c8);
        // The epoch boundary: the checkpoint at epoch 1's first slot, of a
        // new interval (review r1 M1), with a committee from the new root's
        // bank (review r1 S1).
        advance(&mut nodes, 33, c32);
        for (i, (service, ..)) in nodes.iter().enumerate() {
            assert_eq!(service.status().finalized_slot(), Some(32));
            assert_eq!(
                service.status().last_pq_vote(&id(i)),
                LastPqVote::Voted(last_vote(&c32))
            );
        }
        stop(&exit, nodes);

        // Restart: the progress and the record come back from the ledger
        // directories; the next checkpoint is linked to the last vote by
        // block id.
        let exit = Arc::new(AtomicBool::new(false));
        let mut nodes = start(&exit);
        for (i, (service, ..)) in nodes.iter().enumerate() {
            assert!(service.status().is_enforced());
            assert_eq!(service.status().finalized_slot(), Some(32));
            assert_eq!(
                service.status().last_pq_vote(&id(i)),
                LastPqVote::Voted(last_vote(&c32))
            );
        }
        advance(&mut nodes, 49, c48);
        for (i, (service, ..)) in nodes.iter().enumerate() {
            assert_eq!(service.status().finalized_slot(), Some(48));
            assert!(!service.status().is_halted());
            assert_eq!(
                service.status().last_pq_vote(&id(i)),
                LastPqVote::Voted(last_vote(&c48))
            );
        }
        stop(&exit, nodes);
    }
}
