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
//! 2. **Transport.** A vote (2,527 bytes at ML-DSA-44, 4,734 at ML-DSA-87
//!    with its kind byte) does not fit one Votor datagram, so it travels as
//!    3 or 5 [`fragment`]s of at most [`VOTOR_FRAGMENT_MTU`] bytes, broadcast
//!    to every Votor peer on the same QUIC connections as BLS votes. The BLS
//!    sigverifier recognises fragments by their magic (a Votor message starts
//!    with its wire version byte) and routes them here; without the gate it
//!    drops them as malformed, as before.
//! 3. **Reassembly** is per sending peer ([`PqIngress`], one bounded
//!    [`Reassembler`] per authenticated QUIC identity), so a peer can only
//!    evict its own partial objects.
//! 4. **Verification.** Votes go through [`CheckpointAggregator`] (cheap
//!    checks before any ML-DSA verify) against the epoch's
//!    [`Committee`] of anchored keys; certificates received whole are
//!    verified with [`CheckpointCertificate::verify`]. A peer whose objects
//!    keep failing is ignored until the next rooted checkpoint.
//! 5. **PQ finality.** A checkpoint is PQ-final once a certificate (at least
//!    60 % of all the epoch stake) certifies it **and** it is the checkpoint
//!    of this node's own rooted chain. [`PqFinalityStatus`] then advances the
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
//!    own signed vote for that interval, unicast. Both sides are rate-limited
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
    solana_gossip::cluster_info::ClusterInfo,
    solana_ledger::mldsa_fec_roots::{self, MlDsaFecRoots},
    solana_metrics::{datapoint_error, datapoint_info},
    solana_pubkey::Pubkey,
    solana_runtime::{bank::Bank, bank_forks::SharableBanks},
    std::{
        cell::Cell,
        collections::{BTreeMap, HashMap},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
    tokio::sync::mpsc,
    x1_mldsa_identity::{MlDsaIdentityCache, MlDsaIdentityKeypair},
    x1_mldsa_pq::{
        committee::Committee,
        finality::{
            AggregatorEvent, CHECKPOINT_THRESHOLD_BPS, Checkpoint, CheckpointAggregator,
            CheckpointCertificate, CheckpointDomain, CheckpointVote, DEFAULT_CHECKPOINT_INTERVAL,
            FinalityError, PqFinalityTracker,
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

/// Own votes kept to answer catch-up requests, in slots (about 16 hours):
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

pub use solana_runtime::x1_pq_finality::PqFinalityStatus;

/// Whether checkpoints are on for `bank` (read on the root bank by every
/// caller): `enable_mldsa_finality_checkpoints` and, external audit M5, its
/// prerequisite `enable_mldsa_identity_anchor`, with at least
/// [`MIN_KEYED_STAKE_BPS`] of the epoch's stake anchored at the epoch
/// boundary. There is no fallback to BLS finality: below the margin
/// checkpoints are simply off (and `finalized` follows the root, as
/// upstream).
pub fn is_active(bank: &Bank) -> bool {
    bank.feature_set
        .is_active(&enable_mldsa_finality_checkpoints::id())
        && bank
            .feature_set
            .is_active(&enable_mldsa_identity_anchor::id())
        && bank
            .x1_epoch_anchored_stake_bps(bank.epoch())
            .is_some_and(|bps| bps >= MIN_KEYED_STAKE_BPS)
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
pub fn checkpoint_interval(bank: &Bank, base: u64) -> u64 {
    if bank
        .feature_set
        .is_active(&enable_mldsa_checkpoint_consensus::id())
    {
        base.min(CONSENSUS_CHECKPOINT_INTERVAL)
    } else {
        base
    }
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
        let consensus_gate = |rooted: &PqRooted| {
            rooted.root_bank.as_ref().map(|bank| {
                bank.feature_set
                    .is_active(&enable_mldsa_checkpoint_consensus::id())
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

/// The newest rooted checkpoint without a certificate, and the catch-up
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
    /// Per-peer failures of checkpoint votes, certificates and requests.
    failures: HashMap<Pubkey, u32>,
    status: Arc<PqFinalityStatus>,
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
            failures: HashMap::new(),
            status,
        }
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
        mut committee_for: impl FnMut(Slot) -> Option<Arc<Committee>>,
    ) -> Vec<PqObject> {
        let lowest = rooted
            .root
            .checked_div(self.interval)
            .unwrap_or_default()
            .saturating_sub(1)
            .max(1);
        self.aggregator.purge_below(lowest);
        self.tracker.purge_below(lowest);
        self.own.retain(|k, _| *k >= lowest);
        self.own_banks.retain(|k, _| *k >= lowest);
        self.my_votes.retain(|k, _| *k >= lowest);
        self.certified.retain(|k, _| *k >= lowest);
        self.certificates.retain(|k, _| *k >= lowest);
        let retained = retained_votes(self.interval);
        self.served
            .retain(|k, _| k.saturating_add(retained) >= lowest);
        let mut out = Vec::new();
        for (i, checkpoint) in rooted.checkpoints.iter().enumerate() {
            self.reset_failures();
            let k = checkpoint.interval_index;
            self.own.insert(k, *checkpoint);
            if let Some(bank) = rooted.banks.get(i) {
                self.own_banks.insert(k, bank.clone());
            }
            if let Some(certified) = self.certified.get(&k).copied() {
                self.check_against_own(certified);
            } else if self.catch_up.as_ref().is_none_or(|c| c.interval_index < k) {
                self.catch_up = Some(CatchUp {
                    interval_index: k,
                    next_request: Instant::now()
                        .checked_add(CATCH_UP_RETRY)
                        .unwrap_or_else(Instant::now),
                    requests: 0,
                });
            }
            let Some(committee) = committee_for(checkpoint.slot) else {
                continue;
            };
            let Some(member) = committee.get(identity) else {
                continue;
            };
            let Some(key) = keys.iter().find(|key| {
                key.level() == member.level && key.public_key() == member.public_key.as_slice()
            }) else {
                continue;
            };
            let vote = CheckpointVote::sign(key, &self.domain, *checkpoint, *identity);
            self.my_votes
                .insert(k, (PqObject::Vote(vote.clone()), RESENDS));
            self.served.insert(k, PqObject::Vote(vote.clone()));
            out.push(PqObject::Vote(vote.clone()));
            if let Ok(Some(certificate)) = self.add_vote(vote, &committee) {
                out.push(certificate);
            }
        }
        out
    }

    /// A whole object from `source`. Returns what to send on (a certificate
    /// this vote completed, or the answer to a catch-up request).
    pub fn on_object(
        &mut self,
        source: Pubkey,
        bytes: &[u8],
        mut committee_for: impl FnMut(Slot) -> Option<Arc<Committee>>,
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
        let result = PqObject::decode(bytes).and_then(|object| match object {
            PqObject::Vote(vote) => {
                let Some(committee) = committee_for(vote.checkpoint.slot) else {
                    no_committee = true;
                    return Err(FinalityError::UnknownSigner(vote.voter));
                };
                Ok(self.add_vote(vote, &committee)?.map(PqSend::All))
            }
            PqObject::Certificate(certificate) => {
                self.verify_certificate(&certificate, &mut committee_for)?;
                Ok(None)
            }
            PqObject::Request { interval_index } => {
                Ok(self.answer(source, interval_index, Instant::now()))
            }
        });
        match &result {
            Ok(_) | Err(FinalityError::OutOfWindow { .. }) => {}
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
    fn answer(&mut self, source: Pubkey, interval_index: u64, now: Instant) -> Option<PqSend> {
        let vote = self.served.get(&interval_index)?;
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
        *count = count.saturating_add(1);
        if self.answered.len() >= MAX_SOURCES {
            self.answered
                .retain(|_, at| now.saturating_duration_since(*at) < ANSWER_INTERVAL_PER_SOURCE);
        }
        if self.answered.len() >= MAX_SOURCES {
            return None;
        }
        self.answered.insert(source, now);
        Some(PqSend::To(source, vote.clone()))
    }

    /// Catch-up, asking side: a request for the votes of the newest rooted
    /// checkpoint that has no certificate yet, when one is due at `now`.
    pub fn catch_up(&mut self, now: Instant) -> Option<PqObject> {
        let catch_up = self.catch_up.as_mut()?;
        let k = catch_up.interval_index;
        if catch_up.requests >= MAX_CATCH_UP_REQUESTS && self.status.is_consensus_bound() {
            // Review 15 M5: under the binding a member's root may be held at
            // the cap until this checkpoint is certified, and no new rooted
            // checkpoint would ask again: keep asking, more slowly.
            catch_up.requests = 0;
            catch_up.next_request = now
                .checked_add(CATCH_UP_RETRY.saturating_mul(6))
                .unwrap_or(now);
            return None;
        }
        if self.certified.contains_key(&k)
            || self.status.is_halted()
            || catch_up.requests >= MAX_CATCH_UP_REQUESTS
        {
            self.catch_up = None;
            return None;
        }
        if now < catch_up.next_request {
            return None;
        }
        catch_up.requests = catch_up.requests.saturating_add(1);
        catch_up.next_request = now.checked_add(CATCH_UP_RETRY).unwrap_or(now);
        Some(PqObject::Request { interval_index: k })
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
        committee_for: impl FnOnce(Slot) -> Option<Arc<Committee>>,
    ) -> Result<Checkpoint, FinalityError> {
        let certificate = CheckpointCertificate::decode(encoded)?;
        self.verify_certificate(&certificate, committee_for)?;
        Ok(certificate.checkpoint)
    }

    fn verify_certificate(
        &mut self,
        certificate: &CheckpointCertificate,
        committee_for: impl FnOnce(Slot) -> Option<Arc<Committee>>,
    ) -> Result<(), FinalityError> {
        let checkpoint = certificate.checkpoint;
        if !checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        // Already certified here: no ML-DSA verify for a replay.
        if self.certified.get(&checkpoint.interval_index) == Some(&checkpoint) {
            return Ok(());
        }
        let committee = committee_for(checkpoint.slot)
            .ok_or(FinalityError::Malformed("no committee for the checkpoint"))?;
        certificate.verify(&self.domain, &committee, CHECKPOINT_THRESHOLD_BPS)?;
        self.on_certified(certificate);
        Ok(())
    }

    fn add_vote(
        &mut self,
        vote: CheckpointVote,
        committee: &Committee,
    ) -> Result<Option<PqObject>, FinalityError> {
        match self
            .aggregator
            .add_vote(vote, &self.domain, committee, CHECKPOINT_THRESHOLD_BPS)?
        {
            AggregatorEvent::Counted | AggregatorEvent::Duplicate => Ok(None),
            AggregatorEvent::Certificate(certificate) => {
                self.on_certified(&certificate);
                let object = PqObject::Certificate(certificate);
                Ok(object.datagrams().is_some().then_some(object))
            }
            AggregatorEvent::Equivocation(evidence) => {
                self.status.add_evidence();
                error!(
                    "X1 PQ finality: {} signed two checkpoints for interval {}: {:?} and {:?}",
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
                );
                Ok(None)
            }
        }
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
        // checkpoint under the consensus binding.
        self.status
            .record_certified(checkpoint.slot, checkpoint.block_id);
        self.check_against_own(checkpoint);
    }

    /// A certified checkpoint becomes PQ-final once it is this node's own
    /// rooted checkpoint of the interval; a different one halts.
    fn check_against_own(&mut self, certified: Checkpoint) {
        match self.own.get(&certified.interval_index) {
            None => {}
            Some(own) if *own == certified => {
                if self.status.record_pq_final(certified.slot) {
                    // SIGAUDIT NC3: served to bootstrapping nodes.
                    if let Some(certificate) = self.certificates.get(&certified.interval_index) {
                        self.status.write_latest_certificate(&certificate.encode());
                    }
                    info!(
                        "X1 PQ finality: slot {} PQ-finalized (interval {})",
                        certified.slot, certified.interval_index
                    );
                    datapoint_info!(
                        "x1-pq-finality",
                        ("pq_finalized_slot", certified.slot, i64),
                        ("interval_index", certified.interval_index, i64),
                    );
                }
                // Enforced: `finalized` moves to the checkpoint's bank.
                if let Some(bank) = self.own_banks.get(&certified.interval_index) {
                    self.status.advance(bank.clone());
                }
            }
            Some(own) => {
                let own = *own;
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

/// The epoch's committee: the stake of every node identity, keyed by the
/// ML-DSA keys the identity cache holds and the on-chain anchors confirm.
/// This node's own key is added from `my_keys` when its anchor commits to it
/// (its own binding is not in the gossip cache).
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
}

/// The thread that runs [`PqCheckpointState`] on Votor's traffic.
pub struct PqCheckpointService {
    thread: JoinHandle<()>,
    status: Arc<PqFinalityStatus>,
}

impl PqCheckpointService {
    pub fn new(config: PqCheckpointServiceConfig) -> Self {
        let status = config.status.clone();
        let state = PqCheckpointState::with_status(
            Self::domain(
                &config.sharable_banks.root(),
                &config.cluster_info,
                config.interval,
            ),
            status.clone(),
        );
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
            *state = PqCheckpointState::with_status(domain, status.clone());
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
        } = config;
        let mut last_failure_reset = Instant::now();
        let mut ingress = PqIngress::default();
        let mut ingress_epoch = None;
        let mut active_cache = ActiveCache::default();
        let mut committees: HashMap<Epoch, (Instant, Arc<Committee>)> = HashMap::new();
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
            // ends if the gate is no longer active on the root bank.
            let active = active_cache.is_active(&root_bank);
            if status.is_enforced() && !active {
                status.stop_enforcing();
            }
            if !status.is_enforced() {
                enforced_at = None;
            }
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
                    committee_for(root_bank.slot()).is_some_and(|c| c.get(&me).is_some()),
                );
            }
            if active
                && let Some(encoded) = boot_certificate.as_deref()
                && boot_last_attempt.is_none_or(|at| at.elapsed() >= COMMITTEE_REFRESH)
            {
                boot_last_attempt = Some(Instant::now());
                let started = *boot_started.get_or_insert_with(Instant::now);
                match state.apply_boot_certificate(encoded, &mut committee_for) {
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
                    if status.start_enforcing(&new_root_bank) {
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
                    // The event handler cut these checkpoints with the
                    // interval of this bank.
                    Self::sync_domain(
                        &new_root_bank,
                        active_cache.is_active(&new_root_bank),
                        &cluster_info,
                        base_interval,
                        &mut state,
                        &status,
                    );
                    send(state.on_rooted(&rooted, &me, &keys, &mut committee_for));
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
                        match state.on_object(peer_pubkey, &object, &mut committee_for) {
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

    /// Equal stakes of 100: 3 of 4 reach 60 %.
    fn committee(validators: &[Validator]) -> Arc<Committee> {
        let mut committee = Committee::new(100 * validators.len() as u64);
        for v in validators {
            committee
                .insert_anchored(
                    v.identity,
                    100,
                    &v.anchor(),
                    v.key.level(),
                    Arc::new(v.key.public_key().to_vec()),
                )
                .unwrap();
        }
        Arc::new(committee)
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
        committee: Arc<Committee>,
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
                |_| Some(committee.clone()),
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
                        self.states[to].on_object(source, &object, |_| Some(committee.clone()))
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
        // Later honest checkpoints do not resume it.
        let next = checkpoint(2, 9, 5);
        for i in 0..4 {
            let objects = net.root(i, 10, next);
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
        let committee_for = |_| Some(committee.clone());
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
        assert!(node.apply_boot_certificate(&encoded, |_| None).is_err());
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
        let committee_for = |_| Some(committee.clone());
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
        // Unknown interval: nothing to answer.
        assert!(state.answer(requester, 2, now).is_none());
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
        // Votes are kept about 16 hours, whatever the interval.
        assert_eq!(retained_votes(900), 64);
        assert_eq!(retained_votes(64), 900);
        assert_eq!(retained_votes(0), 64);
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
}
