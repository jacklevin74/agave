//! X1 gap 1, enforced (phase 3, `enable_mldsa_finality_checkpoints`): the
//! node's post-quantum finality, shared by
//!
//! * Votor's checkpoint service, which advances it when a certified ML-DSA
//!   checkpoint is a checkpoint of the node's own rooted chain and halts it
//!   when a certified checkpoint contradicts that chain;
//! * the commitment service, which caps the `finalized` commitment
//!   (`BlockCommitmentCache::highest_super_majority_root`, hence RPC
//!   `finalized`, signature statuses and subscriptions) at it;
//! * RPC, which serves `finalized` state from [`PqFinalityStatus::finalized_bank`];
//! * snapshot gossip, which holds SnapshotHashes above it.
//!
//! Rooting keeps following BLS finality (liveness). While enforcement is on,
//! the `finalized` slot only ever moves to the bank of a PQ-final
//! checkpoint: it never passes the PQ-finalized slot, never moves while
//! halted, and never goes back. The starting point is the root when
//! enforcement starts (gate activation, or node start with the gate
//! active): the node's own replayed ledger or snapshot, which it trusts as
//! it trusts its starting state in every other respect.
//!
//! The bank below the root: the PQ-finalized slot trails the root by up to
//! an interval plus the certification time, and `BankForks` prunes every
//! bank below its root. The checkpoint service therefore keeps the bank of
//! each recent rooted checkpoint (one bank per interval, not the range up
//! to the root) and hands the certified one here. Through such a bank the
//! slot, its block, hash, blockhash queue and status-cache entries are
//! exact. Its account state is exact only while accounts cleaning is held
//! at its slot: an account read looks up the entries of the bank's
//! ancestors and the roots at or below them, and cleaning drops every
//! rooted entry older than an account's newest one at or below the clean
//! root, so once cleaning passes the slot an account written since reads as
//! missing. This status therefore holds a [`CleanRootPin`] at the finalized
//! slot (cleaning stops there, as for an ongoing scan), moved with it,
//! for at most [`MAX_PINNED_STATE_SLOTS`] behind the root; past that (no
//! certificate for that long, or halted) the pin is released or moved to
//! the root, and [`PqFinalityStatus::finalized_state`] reports the state
//! as unavailable (RPC then refuses account reads at `finalized`).
//! Account scans never see a bank's own slot below the root (they read the
//! latest roots), so RPC refuses scans through the kept bank. See
//! `docs/x1-pq/01-votor-certificates.md` section 6.
//!
//! **Consensus binding** (SIGAUDIT GD1, `enable_mldsa_checkpoint_consensus`,
//! opt-in, with `enable_mldsa_finality_checkpoints`). While the checkpoint
//! service reports it active ([`PqFinalityStatus::start_consensus`]), Votor
//! asks this status before it votes, roots or picks a block:
//!
//! * [`PqFinalityStatus::voting_allowed`]: no vote of any kind while halted;
//! * [`PqFinalityStatus::root_allowed`]: no root while halted, none more than
//!   [`MAX_ROOT_INTERVALS_PAST_PQ_FINAL`] intervals past the last PQ-final
//!   checkpoint (or past the root the binding started at), and none that
//!   does not descend from the newest certified checkpoint. PR4 e2e M2: once
//!   the checkpoint of the current root's interval is certified
//!   ([`PqFinalityStatus::root_cap_released`]), Votor may root the lowest
//!   finalized block past that cap ([`PqFinalityStatus::root_check_with`]),
//!   so a finalization gap longer than the cap does not stall rooting;
//! * [`PqFinalityStatus::admits_block`]: a block at or after the newest
//!   certified checkpoint's slot that does not descend from it is not voted
//!   on (fork choice).
//!
//! Off, every one of them answers yes (upstream behaviour).
//!
//! A halt survives a restart (review 3 S1): the kept bank is lost on
//! restart, and enforcement would start again at the new root, which no
//! certificate covers. With a marker path ([`PqFinalityStatus::with_halt_marker`],
//! the ledger directory's [`HALT_MARKER_FILE`]), the first halt writes the
//! marker, and the validator refuses to start while it exists
//! ([`check_halt_marker`]) until the operator has investigated and deleted
//! it.
//!
//! **Epoch-gap rule** (SIMD-0772, [`EpochProgress`]). Once enforcement has
//! started, a certified checkpoint of this node's rooted chain in epoch `e`
//! becomes PQ-final only if every epoch from the base epoch (the epoch of
//! the trusted start) to `e - 1` has a verified proof (a certified checkpoint
//! of the own chain); otherwise it waits, and a late proof for the missing
//! epoch releases the waiting ones in ascending order. The same test guards
//! the PQ-finalized slot, the certificate served to bootstrapping nodes and
//! `finalized` (hence RPC and SnapshotHashes)
//! ([`PqFinalityStatus::on_own_certified`]). Owner decision 4: neither this
//! rule nor the two-epoch threshold ever stops rooting: the consensus
//! binding's fork choice and rooting cap count checkpoints certified by
//! their own epoch's stake ([`PqFinalityStatus::record_consensus_final`]).
//! Owner decision 3: below the keyed-stake margin `finalized` falls back to
//! BLS finality explicitly ([`PqFinalityStatus::enter_bls_fallback`]) and
//! the gap chain re-bases when capping re-engages. An epoch that never
//! gets a proof stops `finalized` for good (by design); the operator's
//! deliberate reset is to delete [`EPOCH_PROGRESS_FILE`]. The progress is
//! saved in the ledger directory ([`PqFinalityStatus::with_ledger`]), so a
//! restart keeps `finalized` at the saved slot instead of the new root;
//! while that slot's bank is gone, [`PqFinalityStatus::finalized_unavailable`]
//! makes RPC refuse `finalized` reads instead of serving the root.
//!
//! **Last PQ vote** (SIMD-0772 rule 3, [`LAST_VOTE_FILE`]). Each identity's
//! last checkpoint vote is synced to the ledger directory before the vote is
//! sent ([`PqFinalityStatus::save_last_pq_vote`]); the checkpoint service
//! signs only that block or a descendant, and a lost record waits for a
//! PQ-finalized checkpoint of the own chain ([`LastPqVote::Lost`]).

pub use solana_accounts_db::accounts_db::CleanRootPin;
use {
    crate::{bank::Bank, bank_forks::BankForks},
    log::{debug, error, info, warn},
    serde::{Deserialize, Serialize},
    solana_clock::{Epoch, Slot},
    std::{
        collections::BTreeMap,
        io::Write,
        path::{Path, PathBuf},
        sync::{
            Arc, Mutex, RwLock, Weak,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
    },
};

/// The file in the ledger directory that records a PQ finality halt
/// (review 3 S1).
pub const HALT_MARKER_FILE: &str = "x1-pq-finality-halted";

/// The halt marker of the ledger at `ledger_path`.
pub fn halt_marker_path(ledger_path: &Path) -> PathBuf {
    ledger_path.join(HALT_MARKER_FILE)
}

/// SIGAUDIT NC3: the file in the ledger directory holding the certificate
/// (`CheckpointCertificate::encode`) of the latest PQ-final checkpoint,
/// written by the checkpoint service and served over RPC HTTP at
/// [`CERTIFICATE_DOWNLOAD_PATH`] next to the snapshot archives.
pub const LATEST_CERTIFICATE_FILE: &str = "x1-pq-checkpoint-certificate.bin";
/// SIGAUDIT NC3: the RPC HTTP path of [`LATEST_CERTIFICATE_FILE`].
pub const CERTIFICATE_DOWNLOAD_PATH: &str = "/x1-pq-checkpoint-certificate.bin";
/// SIGAUDIT NC3: the certificate a pinned bootstrap verified with the
/// downloaded snapshot; the checkpoint service re-verifies it against the
/// full committee and holds the node's rooted chain to it.
pub const BOOT_CERTIFICATE_FILE: &str = "x1-pq-boot-certificate.bin";

/// At validator start: refuse while the ledger's halt marker exists. PQ
/// finality halted on this node (a certified ML-DSA checkpoint contradicted
/// its rooted chain); a restart would otherwise clear the halt and report
/// an uncertified root as `finalized`.
pub fn check_halt_marker(ledger_path: &Path) -> Result<(), String> {
    let marker = halt_marker_path(ledger_path);
    if !marker.exists() {
        return Ok(());
    }
    let contents = std::fs::read_to_string(&marker).unwrap_or_default();
    Err(format!(
        "X1 PQ finality halted on this node before the restart ({}): {}. The rooted chain \
         disagrees with a certified ML-DSA checkpoint: treat every slot after the last \
         PQ-finalized one as unsafe. Investigate, then delete {} to start again (PQ finality then \
         restarts at the new root).",
        marker.display(),
        contents.trim().replace('\n', "; "),
        marker.display(),
    ))
}

/// SIGAUDIT GD1: under the consensus binding, a node roots at most this many
/// checkpoint intervals past its last PQ-final checkpoint (or past the root
/// the binding started at). At the consensus interval (64 slots) that is 512
/// slots, about 3.4 minutes at 400 ms: certification of an interval takes
/// one interval plus a few seconds, so honest rooting never meets the cap.
pub const MAX_ROOT_INTERVALS_PAST_PQ_FINAL: u64 = 8;

/// X1 (PR4 first-slot SafeToNotar): how many committed parent links
/// [`PqFinalityStatus::admits_by_ancestry`] follows to reach a held bank or
/// the certified slot (eight leader windows). Past that the block stays
/// held until more of its chain is replayed.
pub const MAX_ANCESTRY_STEPS: usize = 32;

/// How far below the root the finalized bank's account state is kept
/// readable: three checkpoint intervals (`pq_checkpoint::CHECKPOINT_INTERVAL`,
/// 900 slots), so one missed certification does not lose it. Accounts
/// cleaning holds back by up to this many slots while enforced.
pub const MAX_PINNED_STATE_SLOTS: Slot = 2_700;

/// The finalized bank kept below the root, and the pin that keeps its
/// account state readable (`None` once that state may be gone).
#[derive(Clone, Debug)]
pub struct FinalizedState {
    pub bank: Arc<Bank>,
    pub state_pin: Option<Arc<CleanRootPin>>,
}

fn pin_state(bank: &Bank) -> Option<Arc<CleanRootPin>> {
    bank.rc
        .accounts
        .accounts_db
        .try_pin_clean_root(bank.slot())
        .map(Arc::new)
}

/// SIMD-0772: the epoch-gap state, in the ledger directory (see the module
/// documentation). Written whole, synced and renamed.
pub const EPOCH_PROGRESS_FILE: &str = "x1-pq-epoch-progress.json";
/// SIMD-0772: the ledger subdirectory holding one certificate
/// (`CheckpointCertificate::encode`) per proven epoch, `<epoch>.bin`: the
/// newest certified checkpoint of the own chain in that epoch.
pub const EPOCH_CERTIFICATES_DIR: &str = "x1-pq-epoch-certificates";
/// Epoch certificates kept (the newest epochs).
pub const MAX_EPOCH_CERTIFICATES: usize = 32;
/// Own rooted checkpoints kept per epoch without a proof (the newest).
pub const MAX_UNPROVEN_PER_EPOCH: usize = 8;
/// Epochs without a proof whose own checkpoints are kept (the oldest: the
/// gap that holds `finalized`).
pub const MAX_UNPROVEN_EPOCHS: usize = 32;
/// Banks of pending checkpoints held (the newest epochs; review r1 S9).
pub const MAX_PENDING_BANKS: usize = 2;
const EPOCH_PROGRESS_VERSION: u32 = 1;

/// SIMD-0772 rule 3 (GAPS 3b): this node's last checkpoint vote per
/// identity, in the ledger directory next to the epoch progress, keyed by
/// genesis hash and shred version but not by interval (the rule holds across
/// the interval switch). Written whole, synced and renamed before a vote is
/// sent. The newest one is copied to the instance that takes the identity
/// over before its set-identity (it is read again at every identity change),
/// like the vote history; two live instances do not share one.
pub const LAST_VOTE_FILE: &str = "x1-pq-last-vote.json";
/// SIMD-0772 rule 3: an operator's assertion that this node cast no
/// checkpoint vote that the next one could conflict with (an upgrade with
/// the gate already active, or a lost record): the next identity to vote
/// starts from an empty record, and the file is removed.
pub const LAST_VOTE_RESET_FILE: &str = "x1-pq-last-vote.reset";
const LAST_VOTE_VERSION: u32 = 1;

/// SIMD-0772 rule 3: a checkpoint vote as the last-vote record keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastVote {
    pub slot: Slot,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
}

/// SIMD-0772 rule 3: what the record says about an identity's last vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastPqVote {
    /// No record for it (missing or unreadable while the gate is active):
    /// no vote until a PQ-finalized checkpoint of the own chain is seen.
    Lost,
    /// An empty record: it has not voted (any block may be voted on).
    NoVote,
    /// Its last vote: only that block or a descendant may be voted on.
    Voted(LastVote),
}

#[derive(Debug, Serialize, Deserialize)]
struct LastVoteFile {
    version: u32,
    genesis_hash: [u8; 32],
    shred_version: u16,
    /// identity (base58) -> its last vote (`None`: an empty record).
    votes: BTreeMap<String, Option<LastVote>>,
}

#[derive(Debug, Default)]
struct LastVotes {
    votes: BTreeMap<solana_pubkey::Pubkey, Option<LastVote>>,
    /// The next identity without a record starts from an empty one (once):
    /// a new cluster restart (its votes are of another domain), or the
    /// operator's reset file.
    fresh_grant: bool,
    /// Review r1 M2: there was no record file (not an unreadable one).
    missing: bool,
    /// Review r2 S1/N1: the record started empty from the operator's reset
    /// file: until it is written, the file on disk is not merged back.
    reset: bool,
}

type LastVoteMap = BTreeMap<solana_pubkey::Pubkey, Option<LastVote>>;

/// Review r2 S1: merge `other` into `into`, per identity: a vote beats an
/// empty record, the higher slot beats the lower.
fn merge_last_votes(into: &mut LastVoteMap, other: &LastVoteMap) {
    for (identity, vote) in other {
        let newer = match (into.get(identity), vote) {
            (None, _) => true,
            (Some(None), Some(_)) => true,
            (Some(Some(held)), Some(vote)) => vote.slot > held.slot,
            (Some(_), None) => false,
        };
        if newer {
            into.insert(*identity, *vote);
        }
    }
}

/// SIMD-0772 (owner decision 3): what the PQ finality status reports
/// (RPC `getX1PqFinality`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PqStatusReport {
    /// `finalized` is capped at PQ finality.
    pub enforced: bool,
    /// `finalized` is BLS-only right now: the checkpoints gate is active
    /// but the keyed stake of the root epoch is below the margin.
    pub bls_fallback: bool,
    pub halted: bool,
    /// The latest PQ-final checkpoint slot (0: none).
    pub pq_finalized_slot: Slot,
    /// The slot `finalized` stands at while enforced.
    pub finalized_slot: Option<Slot>,
}

/// A checkpoint as the epoch progress keeps it (the fields of
/// `x1_mldsa_pq::finality::Checkpoint`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressCheckpoint {
    pub interval_index: u64,
    pub slot: Slot,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
    /// The checkpoint interval (slots) it was cut with: interval indexes of
    /// another interval are other checkpoints (review r1 S3).
    #[serde(default)]
    pub interval: u64,
}

/// SIMD-0772 epoch-gap rule (see the module documentation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochProgress {
    pub version: u32,
    /// The cluster and restart it belongs to.
    pub genesis_hash: [u8; 32],
    pub shred_version: u16,
    /// The root enforcement started at (the trusted start) and its epoch.
    pub start_slot: Slot,
    pub start_epoch: Epoch,
    /// The first epoch that needs a proof: the start epoch, or the next one
    /// when the start root comes after the start epoch's last checkpoint
    /// (a node joining late in an epoch trusts that epoch's and the next
    /// epoch's records from its starting state). Set at the first own
    /// checkpoint after the start.
    pub base_epoch: Option<Epoch>,
    /// Every epoch from `base_epoch` to this one has a proof.
    pub proven_through: Option<Epoch>,
    /// The latest PQ-final checkpoint.
    pub last_final: Option<ProgressCheckpoint>,
    /// Certified own checkpoints of epochs behind a gap (the newest per
    /// epoch): proven, waiting for the gap.
    pub pending: BTreeMap<Epoch, ProgressCheckpoint>,
    /// Own rooted checkpoints of epochs without a proof yet (newest
    /// [`MAX_UNPROVEN_PER_EPOCH`] per epoch), so a late certificate for one
    /// of them can still be matched with the own chain.
    pub unproven: BTreeMap<Epoch, Vec<ProgressCheckpoint>>,
    /// SIMD-0772 (owner decision 3): PQ finality fell back to BLS finality
    /// in this epoch (keyed stake below the margin). The file then only
    /// marks the fallback: a restart does not cap `finalized` at a slot it
    /// has since passed.
    #[serde(default)]
    pub bls_fallback_epoch: Option<Epoch>,
}

/// What [`EpochProgress::on_own_certified`] did with a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnCertified {
    /// Before the base epoch: not a proof, nothing moves.
    Ignored,
    /// A proof behind a gap: kept until the gap is filled.
    Pending,
    /// PQ-final now, with the pending checkpoints it released, ascending.
    Final(Vec<(Epoch, ProgressCheckpoint)>),
}

impl EpochProgress {
    pub fn new(
        genesis_hash: [u8; 32],
        shred_version: u16,
        start_slot: Slot,
        start_epoch: Epoch,
    ) -> Self {
        Self {
            version: EPOCH_PROGRESS_VERSION,
            genesis_hash,
            shred_version,
            start_slot,
            start_epoch,
            base_epoch: None,
            proven_through: None,
            last_final: None,
            pending: BTreeMap::new(),
            unproven: BTreeMap::new(),
            bls_fallback_epoch: None,
        }
    }

    /// The first epoch whose certificates are not trusted yet: every epoch
    /// below it (from the base) has a proof. A certificate for a block in an
    /// epoch at or below it is checked against trusted records.
    pub fn frontier(&self) -> Epoch {
        match (self.proven_through, self.base_epoch) {
            (Some(proven), _) => proven.saturating_add(1),
            (None, Some(base)) => base,
            (None, None) => self.start_epoch,
        }
    }

    fn ensure_base(&mut self, epoch: Epoch) {
        if self.base_epoch.is_none() && epoch >= self.start_epoch {
            self.base_epoch = Some(epoch.min(self.start_epoch.saturating_add(1)));
        }
    }

    /// This node rooted `checkpoint` (in `epoch`). Returns whether the
    /// progress changed (to be saved).
    pub fn on_own_rooted(&mut self, checkpoint: ProgressCheckpoint, epoch: Epoch) -> bool {
        let had_base = self.base_epoch.is_some();
        if checkpoint.slot > self.start_slot {
            self.ensure_base(epoch);
        }
        let changed = had_base != self.base_epoch.is_some();
        if self.base_epoch.is_none_or(|base| epoch < base)
            || epoch < self.frontier()
            || self.pending.contains_key(&epoch)
        {
            return changed;
        }
        if !self.unproven.contains_key(&epoch) && self.unproven.len() >= MAX_UNPROVEN_EPOCHS {
            return changed;
        }
        let kept = self.unproven.entry(epoch).or_default();
        if kept
            .iter()
            .any(|held| held.interval_index == checkpoint.interval_index)
        {
            return changed;
        }
        kept.push(checkpoint);
        kept.sort_by_key(|held| held.interval_index);
        let excess = kept.len().saturating_sub(MAX_UNPROVEN_PER_EPOCH);
        kept.drain(..excess);
        true
    }

    /// A certified checkpoint of the own rooted chain (in `epoch`): PQ-final
    /// if every epoch from the base to `epoch - 1` is proven, else pending.
    pub fn on_own_certified(
        &mut self,
        checkpoint: ProgressCheckpoint,
        epoch: Epoch,
    ) -> OwnCertified {
        self.ensure_base(epoch);
        let Some(base) = self.base_epoch.filter(|base| epoch >= *base) else {
            return OwnCertified::Ignored;
        };
        if epoch > self.frontier() {
            let held = self.pending.entry(epoch).or_insert(checkpoint);
            if held.slot < checkpoint.slot {
                *held = checkpoint;
            }
            self.unproven.remove(&epoch);
            return OwnCertified::Pending;
        }
        let mut released = vec![(epoch, checkpoint)];
        self.proven_through = Some(self.proven_through.unwrap_or(base).max(epoch));
        while let Some(pending_epoch) = self
            .pending
            .keys()
            .next()
            .copied()
            .filter(|pending_epoch| *pending_epoch <= self.frontier())
        {
            if let Some(pending) = self.pending.remove(&pending_epoch) {
                released.push((pending_epoch, pending));
            }
            self.proven_through = Some(self.proven_through.unwrap_or(base).max(pending_epoch));
        }
        let frontier = self.frontier();
        self.unproven.retain(|epoch, _| *epoch >= frontier);
        if let Some(newest) = released
            .iter()
            .map(|(_, checkpoint)| *checkpoint)
            .max_by_key(|checkpoint| checkpoint.slot)
            && self.last_final.is_none_or(|last| last.slot < newest.slot)
        {
            self.last_final = Some(newest);
        }
        OwnCertified::Final(released)
    }

    /// The own rooted checkpoint of interval `interval_index` (of checkpoint
    /// interval `interval`) kept for an epoch without a proof, if any.
    pub fn unproven_checkpoint(
        &self,
        interval_index: u64,
        interval: u64,
    ) -> Option<(Epoch, ProgressCheckpoint)> {
        self.unproven.iter().find_map(|(epoch, kept)| {
            kept.iter()
                .find(|held| held.interval_index == interval_index && held.interval == interval)
                .map(|held| (*epoch, *held))
        })
    }

    /// The interval indexes of the own checkpoints (of checkpoint interval
    /// `interval`) kept for epochs without a proof.
    pub fn unproven_intervals(&self, interval: u64) -> Vec<u64> {
        self.unproven
            .values()
            .flatten()
            .filter(|held| held.interval == interval)
            .map(|held| held.interval_index)
            .collect()
    }

    /// The oldest epoch without a proof that holds `finalized` back: the
    /// frontier, once a later epoch has a proof or an own rooted checkpoint.
    /// With it, its newest own checkpoint of checkpoint interval `interval`
    /// (what catch-up asks for first), if this node holds one: review r1
    /// M5, a node that missed the whole epoch (down for longer) holds none,
    /// and the gap can then only be cleared by the operator reset.
    pub fn oldest_gap(&self, interval: u64) -> Option<(Epoch, Option<ProgressCheckpoint>)> {
        self.base_epoch?;
        let frontier = self.frontier();
        let later = self.pending.keys().any(|epoch| *epoch > frontier)
            || self.unproven.keys().any(|epoch| *epoch > frontier);
        later.then(|| {
            let held = self.unproven.get(&frontier).and_then(|kept| {
                kept.iter()
                    .rev()
                    .find(|held| held.interval == interval)
                    .copied()
            });
            (frontier, held)
        })
    }

    /// The slot `finalized` stands at by this progress: the latest PQ-final
    /// checkpoint, or the start root.
    pub fn finalized_slot(&self) -> Slot {
        self.last_final
            .map_or(self.start_slot, |last| last.slot.max(self.start_slot))
    }
}

/// SIMD-0772: the frozen per-epoch record's input. Calls `f` with each
/// vote account of `bank`'s stakes for `epoch` that has stake (address, node
/// identity, stake, account data as the epoch's stakes hold them) and returns
/// all the admitted stake of the epoch (`EpochStakes::total_stake`); `None`
/// while `bank` has no stakes for `epoch`.
pub fn for_each_epoch_vote_account(
    bank: &Bank,
    epoch: Epoch,
    mut f: impl FnMut(solana_pubkey::Pubkey, solana_pubkey::Pubkey, u64, &[u8]),
) -> Option<u64> {
    use solana_account::ReadableAccount;
    let stakes = bank.epoch_stakes(epoch)?;
    let vote_accounts = stakes.stakes().vote_accounts();
    for (vote, stake) in vote_accounts.delegated_stakes() {
        if stake == 0 {
            continue;
        }
        if let Some(account) = vote_accounts.get(vote) {
            f(
                *vote,
                *account.node_pubkey(),
                stake,
                account.account().data(),
            );
        }
    }
    Some(stakes.total_stake())
}

/// Write `contents` to `path`: a temporary file, synced, then renamed
/// (and the directory synced, best effort).
fn write_synced(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    write_durable(path, contents, false)
}

/// [`write_synced`], failing unless every step succeeded: with
/// `dir_sync_required` (review r1 N1: the last-vote record, whose vote is
/// sent only once the rename survives a crash) the directory sync too.
fn write_durable(path: &Path, contents: &[u8], dir_sync_required: bool) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    let synced = path
        .parent()
        .map(|dir| std::fs::File::open(dir).and_then(|dir| dir.sync_all()))
        .unwrap_or(Ok(()));
    if dir_sync_required {
        synced?;
    }
    Ok(())
}

/// The version byte of the checkpoint certificates this node uses
/// (`x1_mldsa_pq::finality::CHECKPOINT_VERSION`; that crate is a test-only
/// dependency here, and the tests check that the two are equal).
const CERTIFICATE_VERSION: u8 = 3;

/// Whether `encoded` is a checkpoint certificate of [`CERTIFICATE_VERSION`].
/// One that a node of another version left on disk does not verify any more.
fn is_current_certificate(encoded: &[u8]) -> bool {
    encoded.first() == Some(&CERTIFICATE_VERSION)
}

/// The checkpoint slot of an encoded checkpoint certificate
/// (`x1_mldsa_pq::finality::CheckpointCertificate::encode`: a version byte,
/// then the checkpoint: interval index, slot, ... little endian); `None` for
/// one of another version.
fn certificate_slot(encoded: &[u8]) -> Option<Slot> {
    if !is_current_certificate(encoded) {
        return None;
    }
    encoded
        .get(9..17)
        .and_then(|slot| slot.try_into().ok())
        .map(Slot::from_le_bytes)
}

/// The saved epoch progress of the ledger at `ledger_path`, if it belongs to
/// (`genesis_hash`, `shred_version`).
pub fn load_epoch_progress(
    ledger_path: &Path,
    genesis_hash: &[u8; 32],
    shred_version: u16,
) -> Option<EpochProgress> {
    let path = ledger_path.join(EPOCH_PROGRESS_FILE);
    let bytes = std::fs::read(&path).ok()?;
    match serde_json::from_slice::<EpochProgress>(&bytes) {
        Ok(progress)
            if progress.version == EPOCH_PROGRESS_VERSION
                && progress.genesis_hash == *genesis_hash
                && progress.shred_version == shred_version =>
        {
            Some(progress)
        }
        Ok(progress) => {
            warn!(
                "X1 PQ finality: {} belongs to another cluster restart (shred version {}, ours \
                 {shred_version}) or version: ignored, PQ finality starts again at the new root",
                path.display(),
                progress.shred_version,
            );
            None
        }
        Err(err) => {
            error!(
                "X1 PQ finality: {} is unreadable ({err}): ignored, PQ finality starts again at \
                 the new root",
                path.display()
            );
            None
        }
    }
}

/// See the module documentation. Off (not enforced) by default: every
/// consumer then behaves as upstream.
#[derive(Debug, Default)]
pub struct PqFinalityStatus {
    enforced: AtomicBool,
    /// 0 until the first checkpoint is PQ-final.
    pq_finalized_slot: AtomicU64,
    halted: AtomicBool,
    evidence: AtomicU64,
    /// While enforced: the bank `finalized` stands at (the latest PQ-final
    /// checkpoint bank this node holds, or the root when enforcement
    /// started).
    finalized_bank: RwLock<Option<Arc<Bank>>>,
    /// While enforced: holds accounts cleaning at a slot at or below the
    /// finalized one (see the module documentation). Locked after
    /// `finalized_bank`.
    state_pin: Mutex<Option<Arc<CleanRootPin>>>,
    /// Where the first halt is recorded (review 3 S1), if anywhere.
    halt_marker: Option<PathBuf>,
    /// SIGAUDIT GD1: the consensus binding is on.
    consensus: AtomicBool,
    /// SIGAUDIT GD1: the root the binding started at (rooting cap base
    /// until the first PQ-final checkpoint after it).
    consensus_base_slot: AtomicU64,
    /// SIGAUDIT GD1: the checkpoint interval in force (slots).
    consensus_interval: AtomicU64,
    /// SIGAUDIT GD1: the newest certified checkpoint (slot, block id), from
    /// any verified certificate, own rooted chain or not.
    certified: RwLock<Option<(Slot, [u8; 32])>>,
    /// Review 15 M5: this node is a member of the root epoch's checkpoint
    /// committee (set by the checkpoint service). Only a member's roots are
    /// capped: a node that is not in the committee (RPC, unstaked) receives
    /// no checkpoint votes and could never move the cap.
    consensus_member: AtomicBool,
    /// Review 15 M6: the bank forks, to find the certified block when a
    /// candidate precedes it (weak: the status outlives nothing).
    bank_forks: RwLock<Option<Weak<RwLock<BankForks>>>>,
    /// SIMD-0772: the cluster restart (genesis hash, shred version) the
    /// epoch-gap rule runs under; `None`: the rule is off (legacy tests).
    progress_key: Option<([u8; 32], u16)>,
    /// SIMD-0772: whether the progress is saved in the ledger directory.
    progress_saved: bool,
    /// SIMD-0772: the epoch-gap state, from the start of enforcement (or
    /// restored from the ledger directory).
    progress: Mutex<Option<EpochProgress>>,
    /// SIMD-0772: the banks of the pending checkpoints (memory only).
    pending_banks: Mutex<BTreeMap<Epoch, Arc<Bank>>>,
    /// SIMD-0772: the newest certificate of each proven epoch (slot,
    /// encoded), also in [`EPOCH_CERTIFICATES_DIR`].
    epoch_certificates: Mutex<BTreeMap<Epoch, (Slot, Vec<u8>)>>,
    /// SIMD-0772: after a restart, the saved `finalized` slot whose bank is
    /// gone (0: none). Cleared once `finalized` moves to a held bank.
    saved_finalized: AtomicU64,
    /// SIMD-0772 (owner decision 3): `finalized` follows BLS finality
    /// because the root epoch's keyed stake is below the margin.
    bls_fallback: AtomicBool,
    /// SIMD-0772 (owner decision 4): the newest checkpoint of the own chain
    /// certified by 60 % of its epoch's stake alone (two-epoch rule and
    /// epoch-gap rule not applied): the consensus binding's cap counts
    /// from it, so those rules never stop rooting.
    consensus_final_slot: AtomicU64,
    /// SIMD-0772 rule 3: the last-vote record (loaded on first use, and
    /// again at an identity change: review r1 M6).
    last_votes: Mutex<Option<LastVotes>>,
    /// Review r1 M4: the highest `finalized` slot reported while not
    /// enforced (it followed the root); enforcement never starts below it,
    /// so `finalized` does not move back. Updated and read under the
    /// `finalized_bank` lock.
    reported_unenforced: AtomicU64,
}

impl PqFinalityStatus {
    /// A status whose first halt writes `marker` (see [`check_halt_marker`]).
    pub fn with_halt_marker(marker: PathBuf) -> Self {
        Self {
            halt_marker: Some(marker),
            ..Self::default()
        }
    }

    /// SIMD-0772: a status for the ledger at `ledger_path` (halt marker, epoch
    /// progress saved there) of the cluster restart (`genesis_hash`,
    /// `shred_version`). Progress saved by an earlier run of this restart is
    /// restored: enforcement resumes with `finalized` at the saved slot (its
    /// bank is gone: [`Self::finalized_unavailable`]) until a newer
    /// checkpoint is PQ-final. Nothing is written until enforcement starts
    /// (the gate off: no file).
    pub fn with_ledger(ledger_path: &Path, genesis_hash: [u8; 32], shred_version: u16) -> Self {
        let status = Self {
            halt_marker: Some(halt_marker_path(ledger_path)),
            progress_key: Some((genesis_hash, shred_version)),
            progress_saved: true,
            ..Self::default()
        };
        if let Some(progress) = load_epoch_progress(ledger_path, &genesis_hash, shred_version) {
            status.restore(progress);
        }
        status
    }

    /// SIMD-0772: a status that applies the epoch-gap rule without saving it
    /// (tests).
    pub fn with_epoch_rule(genesis_hash: [u8; 32], shred_version: u16) -> Self {
        Self {
            progress_key: Some((genesis_hash, shred_version)),
            ..Self::default()
        }
    }

    fn restore(&self, progress: EpochProgress) {
        if let Some(epoch) = progress.bls_fallback_epoch {
            info!(
                "X1 PQ finality: fell back to BLS finality in epoch {epoch} before the restart; \
                 PQ capping re-engages once the keyed stake is back at the margin"
            );
            self.bls_fallback.store(true, Ordering::Release);
            return;
        }
        let finalized = progress.finalized_slot();
        if let Some(last) = progress.last_final {
            self.pq_finalized_slot.store(last.slot, Ordering::Release);
        }
        info!(
            "X1 PQ finality: epoch progress restored (base epoch {:?}, proven through {:?}, {} \
             pending, {} unproven epochs): finalized stays at slot {finalized}",
            progress.base_epoch,
            progress.proven_through,
            progress.pending.len(),
            progress.unproven.len(),
        );
        self.saved_finalized
            .store(finalized.max(1), Ordering::Release);
        *self.progress.lock().unwrap() = Some(progress);
        self.enforced.store(true, Ordering::Release);
    }

    /// The ledger directory (the halt marker's), if this status has one.
    fn ledger_dir(&self) -> Option<&Path> {
        self.halt_marker.as_deref().and_then(Path::parent)
    }

    fn save_progress(&self, progress: &EpochProgress) {
        if !self.progress_saved {
            return;
        }
        let Some(dir) = self.ledger_dir() else {
            return;
        };
        let result = serde_json::to_vec(progress)
            .map_err(std::io::Error::other)
            .and_then(|bytes| write_synced(&dir.join(EPOCH_PROGRESS_FILE), &bytes));
        if let Err(err) = result {
            error!("X1 PQ finality: epoch progress not saved: {err}");
            solana_metrics::datapoint_error!(
                "x1-pq-epoch-progress-unsaved",
                ("error", err.to_string(), String),
            );
        }
    }

    fn remove_progress_files(&self) {
        if !self.progress_saved {
            return;
        }
        if let Some(dir) = self.ledger_dir() {
            let _ = std::fs::remove_file(dir.join(EPOCH_PROGRESS_FILE));
            let _ = std::fs::remove_dir_all(dir.join(EPOCH_CERTIFICATES_DIR));
        }
    }

    /// SIMD-0772: the epoch progress (a copy), while the epoch-gap rule runs.
    pub fn epoch_progress(&self) -> Option<EpochProgress> {
        self.progress.lock().unwrap().clone()
    }

    /// SIMD-0772: the certificate kept for proven `epoch` (the newest
    /// certified checkpoint of the own chain in it), from memory or the
    /// ledger directory (there, only one of this node's certificate version).
    pub fn epoch_certificate(&self, epoch: Epoch) -> Option<Vec<u8>> {
        if let Some((_, encoded)) = self.epoch_certificates.lock().unwrap().get(&epoch) {
            return Some(encoded.clone());
        }
        self.epoch_certificate_file(epoch)
    }

    /// PR4 e2e S3: the epochs whose certificate is kept, in memory or in
    /// the ledger directory (ascending). The Votor checkpoint state reads
    /// them once per identity to keep its own vote of each, so that a
    /// catch-up answer never decodes a certificate. Files are listed by name:
    /// [`Self::epoch_certificate`] returns `None` for one of another version.
    pub fn epoch_certificate_epochs(&self) -> Vec<Epoch> {
        let mut epochs: std::collections::BTreeSet<Epoch> = self
            .epoch_certificates
            .lock()
            .unwrap()
            .keys()
            .copied()
            .collect();
        if self.progress_saved
            && let Some(entries) = self
                .ledger_dir()
                .and_then(|dir| std::fs::read_dir(dir.join(EPOCH_CERTIFICATES_DIR)).ok())
        {
            epochs.extend(entries.flatten().filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()?
                    .strip_suffix(".bin")?
                    .parse::<Epoch>()
                    .ok()
            }));
        }
        epochs.into_iter().collect()
    }

    /// The certificate of `epoch` in [`EPOCH_CERTIFICATES_DIR`], if any. A
    /// file of another certificate version (from before an upgrade) counts as
    /// none: it is not served or written as the latest, and does not keep a
    /// new certificate out.
    fn epoch_certificate_file(&self, epoch: Epoch) -> Option<Vec<u8>> {
        if !self.progress_saved {
            return None;
        }
        std::fs::read(
            self.ledger_dir()?
                .join(EPOCH_CERTIFICATES_DIR)
                .join(format!("{epoch}.bin")),
        )
        .ok()
        .filter(|encoded| is_current_certificate(encoded))
    }

    fn keep_epoch_certificate(&self, epoch: Epoch, slot: Slot, encoded: &[u8]) {
        let mut kept = self.epoch_certificates.lock().unwrap();
        // Review r1 N6: after a restart the epoch's certificate may only be
        // on disk; an older checkpoint's does not replace it.
        let held = kept.get(&epoch).map(|(held, _)| *held).or_else(|| {
            self.epoch_certificate_file(epoch)
                .as_deref()
                .and_then(certificate_slot)
        });
        if held.is_some_and(|held| held >= slot) {
            return;
        }
        kept.insert(epoch, (slot, encoded.to_vec()));
        // Review r1 S2: the newest MAX_EPOCH_CERTIFICATES epochs, counted
        // from the newest epoch (not from what this process has kept, which
        // is empty after a restart).
        let newest = kept.keys().next_back().copied().unwrap_or(epoch);
        let max = MAX_EPOCH_CERTIFICATES as Epoch;
        kept.retain(|kept_epoch, _| kept_epoch.saturating_add(max) > newest);
        drop(kept);
        if !self.progress_saved {
            return;
        }
        let Some(dir) = self
            .ledger_dir()
            .map(|dir| dir.join(EPOCH_CERTIFICATES_DIR))
        else {
            return;
        };
        let result = std::fs::create_dir_all(&dir)
            .and_then(|()| write_synced(&dir.join(format!("{epoch}.bin")), encoded));
        if let Err(err) = result {
            warn!("X1 PQ finality: certificate of epoch {epoch} not written: {err}");
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let old = name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".bin"))
                    .and_then(|epoch| epoch.parse::<Epoch>().ok())
                    .is_some_and(|old| old.saturating_add(max) <= newest);
                if old {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }

    /// SIMD-0772: this node rooted `checkpoint` in `epoch`: kept while its
    /// epoch has no proof (a late certificate can then still be matched).
    pub fn on_own_rooted(&self, checkpoint: ProgressCheckpoint, epoch: Epoch) {
        let mut progress = self.progress.lock().unwrap();
        if let Some(progress) = progress.as_mut()
            && progress.on_own_rooted(checkpoint, epoch)
        {
            self.save_progress(progress);
        }
    }

    /// SIMD-0772: the own rooted checkpoint of `interval_index` (of
    /// checkpoint interval `interval`) kept for an epoch without a proof.
    pub fn unproven_checkpoint(
        &self,
        interval_index: u64,
        interval: u64,
    ) -> Option<(Epoch, ProgressCheckpoint)> {
        self.progress
            .lock()
            .unwrap()
            .as_ref()?
            .unproven_checkpoint(interval_index, interval)
    }

    /// SIMD-0772: the interval indexes (of checkpoint interval `interval`)
    /// kept for epochs without a proof (the aggregator accepts their votes).
    pub fn unproven_intervals(&self, interval: u64) -> Vec<u64> {
        self.progress
            .lock()
            .unwrap()
            .as_ref()
            .map(|progress| progress.unproven_intervals(interval))
            .unwrap_or_default()
    }

    /// SIMD-0772: the oldest epoch without a proof that holds `finalized`
    /// back, and its newest own checkpoint of checkpoint interval
    /// `interval` if this node holds one (catch-up asks for it first): see
    /// [`EpochProgress::oldest_gap`].
    pub fn oldest_gap(&self, interval: u64) -> Option<(Epoch, Option<ProgressCheckpoint>)> {
        self.progress.lock().unwrap().as_ref()?.oldest_gap(interval)
    }

    /// SIMD-0772, the single choke point: a certified checkpoint that is the
    /// node's own rooted one, in `epoch`, with its bank (if held) and
    /// encoded certificate. Without the epoch-gap rule (not configured, or
    /// enforcement not started) it is PQ-final at once, as before. With it,
    /// it is PQ-final only if every epoch from the base to `epoch - 1` has a
    /// proof; otherwise it waits, and a late proof releases the waiting
    /// ones in ascending order. Each PQ-final checkpoint moves the
    /// PQ-finalized slot, the served certificate and `finalized`. Returns
    /// the checkpoints that became PQ-final (ascending).
    pub fn on_own_certified(
        &self,
        checkpoint: ProgressCheckpoint,
        epoch: Epoch,
        bank: Option<Arc<Bank>>,
        certificate: &[u8],
    ) -> Vec<ProgressCheckpoint> {
        if self.is_halted() {
            return Vec::new();
        }
        let outcome = {
            let mut progress = self.progress.lock().unwrap();
            match progress.as_mut() {
                None => None,
                Some(progress) => {
                    let outcome = progress.on_own_certified(checkpoint, epoch);
                    if outcome != OwnCertified::Ignored {
                        self.save_progress(progress);
                    }
                    Some(outcome)
                }
            }
        };
        let Some(outcome) = outcome else {
            // Review item #8: in the BLS fallback enforcement has stopped
            // (and its certificate file is gone); a certified checkpoint
            // still queued from before is not PQ-final: nothing is recorded
            // or written, and the epoch-gap rule is not skipped. (Before
            // enforcement starts, and at boot, this branch is used.)
            if self.is_bls_fallback() {
                return Vec::new();
            }
            // No epoch-gap rule: as before.
            if self.record_pq_final(checkpoint.slot) {
                self.write_latest_certificate(certificate);
            }
            if let Some(bank) = bank {
                self.advance(bank);
            }
            return vec![checkpoint];
        };
        match outcome {
            OwnCertified::Ignored => Vec::new(),
            OwnCertified::Pending => {
                self.keep_epoch_certificate(epoch, checkpoint.slot, certificate);
                if let Some(bank) = bank {
                    let mut banks = self.pending_banks.lock().unwrap();
                    if banks
                        .get(&epoch)
                        .is_none_or(|held| held.slot() < bank.slot())
                    {
                        banks.insert(epoch, bank);
                    }
                    // Review r1 S9: a gap may last for good; `finalized`
                    // moves to the newest released bank, so only the newest
                    // are held (a release without its bank is handled).
                    while banks.len() > MAX_PENDING_BANKS {
                        banks.pop_first();
                    }
                }
                Vec::new()
            }
            OwnCertified::Final(released) => {
                self.keep_epoch_certificate(epoch, checkpoint.slot, certificate);
                let mut banks = self.pending_banks.lock().unwrap();
                let mut finalized = Vec::with_capacity(released.len());
                for (i, (released_epoch, released_checkpoint)) in released.into_iter().enumerate() {
                    let (bank, encoded) = if i == 0 {
                        (bank.clone(), Some(certificate.to_vec()))
                    } else {
                        (
                            banks
                                .remove(&released_epoch)
                                .filter(|bank| bank.slot() == released_checkpoint.slot),
                            self.epoch_certificate(released_epoch),
                        )
                    };
                    if self.record_pq_final(released_checkpoint.slot)
                        && let Some(encoded) = encoded
                    {
                        self.write_latest_certificate(&encoded);
                    }
                    if let Some(bank) = bank {
                        self.advance(bank);
                    }
                    finalized.push(released_checkpoint);
                }
                drop(banks);
                finalized
            }
        }
    }

    /// SIGAUDIT NC3: record the encoded certificate of a new PQ-final
    /// checkpoint in [`LATEST_CERTIFICATE_FILE`] (written whole, then
    /// renamed, so RPC never serves a partial file).
    pub fn write_latest_certificate(&self, encoded: &[u8]) {
        let Some(dir) = self.ledger_dir() else {
            return;
        };
        let tmp = dir.join(format!("{LATEST_CERTIFICATE_FILE}.tmp"));
        if let Err(err) = std::fs::write(&tmp, encoded)
            .and_then(|()| std::fs::rename(&tmp, dir.join(LATEST_CERTIFICATE_FILE)))
        {
            warn!("X1 PQ finality: certificate not written: {err}");
        }
    }

    /// Review 15 M7: remove [`LATEST_CERTIFICATE_FILE`] (at service start,
    /// when enforcement stops, on a checkpoint domain change), so RPC never
    /// serves a certificate from before (another domain, or below the
    /// snapshots it now advertises).
    pub fn remove_latest_certificate(&self) {
        if let Some(dir) = self.ledger_dir() {
            let _ = std::fs::remove_file(dir.join(LATEST_CERTIFICATE_FILE));
        }
    }

    /// SIGAUDIT NC3: the boot certificate a pinned bootstrap left in the
    /// ledger directory ([`BOOT_CERTIFICATE_FILE`]), if any.
    pub fn boot_certificate(&self) -> Option<Vec<u8>> {
        std::fs::read(self.ledger_dir()?.join(BOOT_CERTIFICATE_FILE)).ok()
    }

    /// SIGAUDIT NC3: the boot certificate was applied (or refused): remove
    /// it, so a later restart does not apply it again.
    pub fn remove_boot_certificate(&self) {
        if let Some(dir) = self.ledger_dir() {
            let _ = std::fs::remove_file(dir.join(BOOT_CERTIFICATE_FILE));
        }
    }

    /// The highest slot that is final against a quantum attacker: a
    /// certified checkpoint of this node's rooted chain.
    pub fn pq_finalized_slot(&self) -> Option<Slot> {
        Some(self.pq_finalized_slot.load(Ordering::Acquire)).filter(|s| *s != 0)
    }

    /// Whether a certified checkpoint conflicted with the rooted chain (or
    /// with another certificate): PQ finality has stopped for good.
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    /// Checkpoint equivocations seen (slashable evidence).
    pub fn evidence_count(&self) -> u64 {
        self.evidence.load(Ordering::Relaxed)
    }

    /// Whether `finalized` is capped (the gate is active and Votor roots).
    pub fn is_enforced(&self) -> bool {
        self.enforced.load(Ordering::Acquire)
    }

    /// While enforced: the bank `finalized` stands at.
    pub fn finalized_bank(&self) -> Option<Arc<Bank>> {
        if !self.is_enforced() {
            return None;
        }
        self.finalized_bank.read().unwrap().clone()
    }

    /// While enforced: the finalized bank and, while its account state is
    /// readable, the pin that keeps it so (hold it while reading).
    pub fn finalized_state(&self) -> Option<FinalizedState> {
        if !self.is_enforced() {
            return None;
        }
        let finalized_bank = self.finalized_bank.read().unwrap();
        let bank = finalized_bank.as_ref()?.clone();
        let state_pin = self
            .state_pin
            .lock()
            .unwrap()
            .clone()
            .filter(|pin| pin.slot() == bank.slot());
        Some(FinalizedState { bank, state_pin })
    }

    /// The slot accounts cleaning is held at, if any.
    pub fn pinned_slot(&self) -> Option<Slot> {
        self.state_pin
            .lock()
            .unwrap()
            .as_ref()
            .map(|pin| pin.slot())
    }

    /// While enforced: the slot `finalized` stands at (SIMD-0772: after a
    /// restart, the saved slot until a newer checkpoint is PQ-final).
    pub fn finalized_slot(&self) -> Option<Slot> {
        if !self.is_enforced() {
            return None;
        }
        self.finalized_bank()
            .map(|bank| bank.slot())
            .or_else(|| self.finalized_unavailable())
    }

    /// SIMD-0772: while enforced after a restart, the saved `finalized` slot
    /// whose bank this node no longer holds: RPC refuses `finalized` reads
    /// there (it must not fall back to the root bank).
    pub fn finalized_unavailable(&self) -> Option<Slot> {
        if !self.is_enforced() {
            return None;
        }
        Some(self.saved_finalized.load(Ordering::Acquire))
            .filter(|slot| *slot != 0)
            .filter(|_| self.finalized_bank.read().unwrap().is_none())
    }

    /// The `finalized` slot to report once `root` is rooted: `root` while
    /// not enforced; otherwise the finalized bank's slot (never above
    /// `root`).
    ///
    /// Review r1 M4: while not enforced the reported slot is remembered
    /// (under the `finalized_bank` lock, which [`Self::start_enforcing`]
    /// holds), and enforcement never starts below it.
    pub fn cap_finalized(&self, root: Slot) -> Slot {
        let finalized_bank = self.finalized_bank.read().unwrap();
        if !self.is_enforced() {
            self.reported_unenforced.fetch_max(root, Ordering::AcqRel);
            return root;
        }
        finalized_bank
            .as_ref()
            .map(|bank| bank.slot())
            .or_else(|| Some(self.saved_finalized.load(Ordering::Acquire)).filter(|s| *s != 0))
            .map_or(root, |finalized| finalized.min(root))
    }

    /// Start (or keep) enforcing. The first time, `finalized` starts at
    /// `root_bank`, which must be the current root (its account state is
    /// then still complete and is pinned). Returns whether enforcement
    /// started now.
    ///
    /// SIMD-0772: with the epoch-gap rule configured, the epoch progress
    /// starts here too (trusted start: `root_bank`), and is saved. A status
    /// restored from the ledger directory is already enforced: nothing
    /// changes.
    ///
    /// Review r1 M4: not at a root below the `finalized` slot already
    /// reported while not enforced (a queued root advance behind the
    /// commitment service): `finalized` never moves back; the next root
    /// advance starts it.
    pub fn start_enforcing(&self, root_bank: &Arc<Bank>) -> bool {
        if self.is_enforced() {
            return false;
        }
        let mut finalized_bank = self.finalized_bank.write().unwrap();
        if self.is_enforced() {
            return false;
        }
        let reported = self.reported_unenforced.load(Ordering::Acquire);
        if root_bank.slot() < reported {
            debug!(
                "X1 PQ finality: enforcement not started at root {}: finalized was already \
                 reported at {reported}",
                root_bank.slot()
            );
            return false;
        }
        if finalized_bank.is_none() {
            *finalized_bank = Some(root_bank.clone());
            *self.state_pin.lock().unwrap() = pin_state(root_bank);
        }
        if let Some((genesis_hash, shred_version)) = self.progress_key {
            let mut progress = self.progress.lock().unwrap();
            if progress.is_none() {
                self.remove_progress_files();
                let started = EpochProgress::new(
                    genesis_hash,
                    shred_version,
                    root_bank.slot(),
                    root_bank.epoch(),
                );
                self.save_progress(&started);
                *progress = Some(started);
            }
        }
        self.enforced.store(true, Ordering::Release);
        if self.bls_fallback.swap(false, Ordering::AcqRel) {
            info!(
                "X1 PQ finality: keyed stake back at the margin: PQ capping re-engaged, finalized \
                 held at root {} until PQ finality passes it",
                root_bank.slot()
            );
            solana_metrics::datapoint_info!(
                "x1-pq-bls-fallback",
                ("fallback", false, bool),
                ("slot", root_bank.slot(), i64),
                ("epoch", root_bank.epoch(), i64),
            );
        }
        true
    }

    /// SIMD-0772 (owner decision 3): the checkpoints gate is active but the
    /// keyed stake of `epoch` (the root's) is below the margin: `finalized`
    /// falls back to BLS finality (it moves on with the root, never back).
    /// While enforced, enforcement ends (the epoch-gap chain re-bases when
    /// it re-engages) and the fallback is saved, so a restart does not cap
    /// `finalized` at the old PQ-final slot again. Not while halted: a halt
    /// keeps `finalized` where it is. Returns whether enforcement ended now.
    pub fn enter_bls_fallback(&self, epoch: Epoch) -> bool {
        if self.is_halted() {
            return false;
        }
        let was_enforced = self.is_enforced();
        self.bls_fallback.store(true, Ordering::Release);
        if !was_enforced {
            return false;
        }
        self.stop_enforcing();
        self.bls_fallback.store(true, Ordering::Release);
        if let Some((genesis_hash, shred_version)) = self.progress_key {
            let mut marker = EpochProgress::new(genesis_hash, shred_version, 0, epoch);
            marker.bls_fallback_epoch = Some(epoch);
            self.save_progress(&marker);
        }
        true
    }

    /// SIMD-0772 (owner decision 3): whether `finalized` is BLS-only right
    /// now because of the keyed-stake margin.
    pub fn is_bls_fallback(&self) -> bool {
        self.bls_fallback.load(Ordering::Acquire)
    }

    /// The gate is off: no fallback to report (and its marker goes).
    pub fn clear_bls_fallback(&self) {
        if self.bls_fallback.swap(false, Ordering::AcqRel) && !self.is_enforced() {
            self.remove_progress_files();
        }
    }

    /// What this status reports (RPC `getX1PqFinality`).
    pub fn report(&self) -> PqStatusReport {
        PqStatusReport {
            enforced: self.is_enforced(),
            bls_fallback: self.is_bls_fallback(),
            halted: self.is_halted(),
            pq_finalized_slot: self.pq_finalized_slot().unwrap_or_default(),
            finalized_slot: self.finalized_slot(),
        }
    }

    /// SIMD-0772 (owner decision 4): a checkpoint of the own chain at `slot`
    /// is certified by 60 % of its epoch's stake (whatever the next epoch's
    /// record and the epoch-gap rule say): the consensus binding's cap
    /// counts from it.
    pub fn record_consensus_final(&self, slot: Slot) {
        if self.is_halted() {
            return;
        }
        self.consensus_final_slot.fetch_max(slot, Ordering::AcqRel);
    }

    /// SIMD-0772 (owner decision 4): see [`Self::record_consensus_final`]
    /// (0: none).
    pub fn consensus_final_slot(&self) -> Slot {
        self.consensus_final_slot.load(Ordering::Acquire)
    }

    fn load_last_votes(&self) -> LastVotes {
        let Some(dir) = self.ledger_dir().filter(|_| self.progress_saved) else {
            return LastVotes::default();
        };
        let Some((genesis_hash, shred_version)) = self.progress_key else {
            return LastVotes::default();
        };
        let reset = dir.join(LAST_VOTE_RESET_FILE);
        if reset.exists() {
            // Review r1 N2: a reset that cannot be removed would empty the
            // record again at every start: refused.
            match std::fs::remove_file(&reset) {
                Ok(()) => {
                    warn!(
                        "X1 PQ finality: {} found: the last-vote record starts empty for the next \
                         identity to vote (operator reset)",
                        reset.display()
                    );
                    return LastVotes {
                        votes: BTreeMap::new(),
                        fresh_grant: true,
                        missing: false,
                        reset: true,
                    };
                }
                Err(err) => error!(
                    "X1 PQ finality: {} cannot be removed ({err}): operator reset refused, the \
                     last-vote record is read as it is",
                    reset.display()
                ),
            }
        }
        let path = dir.join(LAST_VOTE_FILE);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(
                    "X1 PQ finality: no last-vote record ({}: {err}): no checkpoint vote until a \
                     PQ-finalized checkpoint of this node's chain is seen",
                    path.display()
                );
                return LastVotes {
                    missing: err.kind() == std::io::ErrorKind::NotFound,
                    ..LastVotes::default()
                };
            }
        };
        match serde_json::from_slice::<LastVoteFile>(&bytes) {
            Ok(file)
                if file.version == LAST_VOTE_VERSION
                    && file.genesis_hash == genesis_hash
                    && file.shred_version == shred_version =>
            {
                let votes = file
                    .votes
                    .into_iter()
                    .filter_map(|(identity, vote)| Some((identity.parse().ok()?, vote)))
                    .collect();
                LastVotes {
                    votes,
                    fresh_grant: false,
                    missing: false,
                    reset: false,
                }
            }
            Ok(file) if file.version == LAST_VOTE_VERSION && file.genesis_hash == genesis_hash => {
                info!(
                    "X1 PQ finality: last-vote record of shred version {} (ours {shred_version}): \
                     a new cluster restart, its votes are of another domain",
                    file.shred_version
                );
                LastVotes {
                    votes: BTreeMap::new(),
                    fresh_grant: true,
                    missing: false,
                    reset: false,
                }
            }
            Ok(_) | Err(_) => {
                error!(
                    "X1 PQ finality: last-vote record {} is unreadable: no checkpoint vote until \
                     a PQ-finalized checkpoint of this node's chain is seen",
                    path.display()
                );
                solana_metrics::datapoint_error!(
                    "x1-pq-last-vote-lost",
                    ("unreadable", true, bool)
                );
                LastVotes::default()
            }
        }
    }

    fn write_last_votes(
        &self,
        votes: &BTreeMap<solana_pubkey::Pubkey, Option<LastVote>>,
    ) -> std::io::Result<()> {
        let Some(dir) = self.ledger_dir().filter(|_| self.progress_saved) else {
            return Ok(());
        };
        let Some((genesis_hash, shred_version)) = self.progress_key else {
            return Ok(());
        };
        let file = LastVoteFile {
            version: LAST_VOTE_VERSION,
            genesis_hash,
            shred_version,
            votes: votes
                .iter()
                .map(|(identity, vote)| (identity.to_string(), *vote))
                .collect(),
        };
        let bytes = serde_json::to_vec(&file).map_err(std::io::Error::other)?;
        write_durable(&dir.join(LAST_VOTE_FILE), &bytes, true)
    }

    /// Review r2 S1: the record file as it is on disk now, if it is readable
    /// and of this cluster restart (else `None`: nothing to merge).
    fn read_last_votes_file(&self) -> Option<LastVoteMap> {
        let dir = self.ledger_dir().filter(|_| self.progress_saved)?;
        let (genesis_hash, shred_version) = self.progress_key?;
        let file =
            serde_json::from_slice::<LastVoteFile>(&std::fs::read(dir.join(LAST_VOTE_FILE)).ok()?)
                .ok()?;
        (file.version == LAST_VOTE_VERSION
            && file.genesis_hash == genesis_hash
            && file.shred_version == shred_version)
            .then(|| {
                file.votes
                    .into_iter()
                    .filter_map(|(identity, vote)| Some((identity.parse().ok()?, vote)))
                    .collect()
            })
    }

    /// Review r2 S1: write `identity`'s record (`vote`) merged with the file
    /// on disk (an operator may have copied a newer one in: per identity the
    /// higher slot wins), unless an operator reset is pending (it wins). If
    /// the file holds a newer vote of `identity` itself than this process
    /// knew, nothing is written and an error is returned (the caller decided
    /// on a stale record); the memory then holds the newer vote.
    fn write_merged(
        &self,
        last_votes: &mut LastVotes,
        identity: &solana_pubkey::Pubkey,
        vote: Option<LastVote>,
    ) -> std::io::Result<()> {
        let mut votes = last_votes.votes.clone();
        if !last_votes.reset
            && let Some(disk) = self.read_last_votes_file()
        {
            let held = votes.get(identity).copied().flatten();
            merge_last_votes(&mut votes, &disk);
            let merged = votes.get(identity).copied().flatten();
            if merged != held {
                last_votes.votes = votes;
                return Err(std::io::Error::other(format!(
                    "the record on disk holds a newer vote of {identity} (slot {:?}): read again",
                    merged.map(|vote| vote.slot)
                )));
            }
        }
        votes.insert(*identity, vote);
        self.write_last_votes(&votes)?;
        last_votes.votes = votes;
        last_votes.reset = false;
        Ok(())
    }

    /// Whether the record is kept on disk (else in memory, where an identity
    /// without a record has not voted: tests).
    fn last_votes_saved(&self) -> bool {
        self.progress_saved && self.progress_key.is_some() && self.ledger_dir().is_some()
    }

    /// SIMD-0772 rule 3: `identity`'s last checkpoint vote, from the record.
    pub fn last_pq_vote(&self, identity: &solana_pubkey::Pubkey) -> LastPqVote {
        let mut guard = self.last_votes.lock().unwrap();
        let last_votes = guard.get_or_insert_with(|| self.load_last_votes());
        match last_votes.votes.get(identity) {
            Some(Some(vote)) => return LastPqVote::Voted(*vote),
            Some(None) => return LastPqVote::NoVote,
            None => {}
        }
        if !self.last_votes_saved() {
            return LastPqVote::NoVote;
        }
        if !last_votes.fresh_grant {
            return LastPqVote::Lost;
        }
        match self.write_merged(last_votes, identity, None) {
            Ok(()) => {
                last_votes.fresh_grant = false;
                LastPqVote::NoVote
            }
            Err(err) => {
                error!("X1 PQ finality: last-vote record not written: {err}");
                match last_votes.votes.get(identity) {
                    Some(Some(vote)) => LastPqVote::Voted(*vote),
                    _ => LastPqVote::Lost,
                }
            }
        }
    }

    /// Review r3 S1: whether `identity`'s record is lost, read only: an
    /// unused grant (an operator reset, a new cluster restart) counts as not
    /// lost and is left for the identity that votes first.
    pub fn last_pq_vote_lost(&self, identity: &solana_pubkey::Pubkey) -> bool {
        if !self.last_votes_saved() {
            return false;
        }
        let mut guard = self.last_votes.lock().unwrap();
        let last_votes = guard.get_or_insert_with(|| self.load_last_votes());
        !last_votes.votes.contains_key(identity) && !last_votes.fresh_grant
    }

    /// SIMD-0772 rule 3: record `vote` as `identity`'s last checkpoint vote
    /// (`None`: an empty record), synced to disk. A vote is sent only if
    /// this succeeds.
    pub fn save_last_pq_vote(
        &self,
        identity: &solana_pubkey::Pubkey,
        vote: Option<LastVote>,
    ) -> std::io::Result<()> {
        let mut guard = self.last_votes.lock().unwrap();
        let last_votes = guard.get_or_insert_with(|| self.load_last_votes());
        if !self.last_votes_saved() {
            last_votes.votes.insert(*identity, vote);
            return Ok(());
        }
        self.write_merged(last_votes, identity, vote)
            .inspect_err(|err| {
                error!("X1 PQ finality: last-vote record not written, vote not sent: {err}");
                solana_metrics::datapoint_error!(
                    "x1-pq-last-vote-unsaved",
                    ("error", err.to_string(), String),
                );
            })
    }

    /// Review r1 M2: this node starts at the genesis root with the
    /// checkpoints gate already active there (a cluster created with it) and
    /// there is no record file: it has cast no checkpoint vote on this
    /// cluster, so `identity` starts from an empty record. An unreadable file
    /// stays lost.
    pub fn note_genesis_start(&self, identity: &solana_pubkey::Pubkey) {
        if !self.last_votes_saved() {
            return;
        }
        let missing = {
            let mut guard = self.last_votes.lock().unwrap();
            let last_votes = guard.get_or_insert_with(|| self.load_last_votes());
            last_votes.missing && !last_votes.votes.contains_key(identity)
        };
        if missing && self.save_last_pq_vote(identity, None).is_ok() {
            info!(
                "X1 PQ finality: started at the genesis root with checkpoints active and no \
                 last-vote record: {identity} starts from an empty record"
            );
        }
    }

    /// Review r1 M6: the node identity changed: the record is read from disk
    /// again (an operator may have copied the newest one from the instance
    /// the identity ran on). Review r2 S1: merged with what this process
    /// holds, per identity the higher slot (a copied file older than the
    /// record here does not replace it). Review r2 N1: an unused operator
    /// reset is kept (and wins over the merge); an empty-record grant from a
    /// file of an older cluster restart is not.
    pub fn reload_last_votes(&self) {
        if !self.last_votes_saved() {
            return;
        }
        let mut guard = self.last_votes.lock().unwrap();
        if guard.as_ref().is_some_and(|held| held.reset) {
            return;
        }
        let held = guard.take();
        let mut reloaded = self.load_last_votes();
        // Review r2 N1: a grant from a file of an older cluster restart is
        // for the identity at the start; the new one may have voted
        // elsewhere since (only an operator reset found now grants).
        if !reloaded.reset {
            reloaded.fresh_grant = false;
        }
        if let Some(held) = held {
            if !reloaded.reset {
                merge_last_votes(&mut reloaded.votes, &held.votes);
            }
            reloaded.missing |= held.missing;
        }
        *guard = Some(reloaded);
    }

    /// SIMD-0772 rule 3: this node saw the checkpoints gate activate: it has
    /// cast no checkpoint vote yet, so `identity` starts from an empty record
    /// and activation does not wait for a certificate. Review r2 N2: only if
    /// there was no record file (as [`Self::note_genesis_start`]); an
    /// unreadable one stays lost.
    pub fn note_gate_activation(&self, identity: &solana_pubkey::Pubkey) {
        if !self.last_votes_saved() {
            return;
        }
        let missing = {
            let mut guard = self.last_votes.lock().unwrap();
            let last_votes = guard.get_or_insert_with(|| self.load_last_votes());
            last_votes.missing && !last_votes.votes.contains_key(identity)
        };
        if missing {
            let _ = self.save_last_pq_vote(identity, None);
        }
    }

    /// Stop enforcing (the gate is no longer active): `finalized` follows
    /// the root again, and cleaning is no longer held. SIMD-0772: the epoch
    /// progress ends too, and its files are removed.
    pub fn stop_enforcing(&self) {
        self.enforced.store(false, Ordering::Release);
        self.remove_latest_certificate();
        *self.finalized_bank.write().unwrap() = None;
        *self.state_pin.lock().unwrap() = None;
        self.saved_finalized.store(0, Ordering::Release);
        if self.progress.lock().unwrap().take().is_some() {
            self.remove_progress_files();
        }
        self.pending_banks.lock().unwrap().clear();
        self.epoch_certificates.lock().unwrap().clear();
    }

    /// The node rooted `root_bank`: bound how long cleaning is held. Once
    /// the pin is more than [`MAX_PINNED_STATE_SLOTS`] behind the root (or
    /// there is none), it moves to the root, so a checkpoint rooted from
    /// now on keeps its state; while halted it is released instead
    /// (`finalized` cannot move any more).
    pub fn on_root(&self, root_bank: &Bank) {
        if !self.is_enforced() {
            return;
        }
        let _finalized_bank = self.finalized_bank.read().unwrap();
        let mut state_pin = self.state_pin.lock().unwrap();
        let within_bound = state_pin.as_ref().is_some_and(|pin| {
            root_bank.slot().saturating_sub(pin.slot()) <= MAX_PINNED_STATE_SLOTS
        });
        if within_bound {
            return;
        }
        *state_pin = if self.is_halted() {
            None
        } else {
            pin_state(root_bank)
        };
    }

    /// A checkpoint at `slot` is PQ-final. Returns whether the PQ-finalized
    /// slot advanced (never while halted).
    pub fn record_pq_final(&self, slot: Slot) -> bool {
        if self.is_halted() {
            return false;
        }
        self.pq_finalized_slot.fetch_max(slot, Ordering::AcqRel) < slot
    }

    /// The bank of a PQ-final checkpoint: `finalized` moves to it if it is
    /// newer (never while halted, never back).
    pub fn advance(&self, bank: Arc<Bank>) -> bool {
        if self.is_halted() || !self.is_enforced() {
            return false;
        }
        let mut finalized_bank = self.finalized_bank.write().unwrap();
        let saved = Some(self.saved_finalized.load(Ordering::Acquire)).filter(|slot| *slot != 0);
        if finalized_bank
            .as_ref()
            .map(|held| held.slot())
            .or(saved)
            .is_some_and(|held| held >= bank.slot())
        {
            return false;
        }
        self.saved_finalized.store(0, Ordering::Release);
        // Pinning succeeds while no clean has passed the slot, which the
        // previous pin (at or below it) guarantees.
        if let Some(pin) = pin_state(&bank) {
            *self.state_pin.lock().unwrap() = Some(pin);
        }
        *finalized_bank = Some(bank);
        true
    }

    /// Halt PQ finality. Returns whether this call halted it.
    pub fn halt(&self) -> bool {
        self.halt_with_reason("")
    }

    /// Halt PQ finality for `why`; the first halt writes the halt marker.
    /// Returns whether this call halted it.
    pub fn halt_with_reason(&self, why: &str) -> bool {
        if self.halted.swap(true, Ordering::AcqRel) {
            return false;
        }
        if let Some(marker) = &self.halt_marker {
            let contents = format!(
                "reason: {why}\npq_finalized_slot: {:?}\nfinalized_slot: {:?}\n",
                self.pq_finalized_slot(),
                self.finalized_bank
                    .read()
                    .unwrap()
                    .as_ref()
                    .map(|bank| bank.slot()),
            );
            // S4: durable (tmp, fsync, rename, directory fsync): a crash
            // right after the halt still refuses the restart.
            if let Err(err) = write_durable(marker, contents.as_bytes(), false) {
                error!(
                    "X1 PQ finality halted, but the halt marker {} could not be written: {err}",
                    marker.display()
                );
            }
        }
        true
    }

    /// Count one piece of equivocation evidence.
    pub fn add_evidence(&self) {
        self.evidence.fetch_add(1, Ordering::Relaxed);
    }

    /// SIGAUDIT GD1: turn the consensus binding on at `root` with checkpoint
    /// `interval` (the root the cap counts from until the next PQ-final
    /// checkpoint). Returns whether it started now.
    pub fn start_consensus(&self, root: Slot, interval: u64) -> bool {
        self.consensus_interval.store(interval, Ordering::Release);
        if self.consensus.load(Ordering::Acquire) {
            return false;
        }
        self.consensus_base_slot.store(root, Ordering::Release);
        self.consensus.store(true, Ordering::Release);
        true
    }

    /// Review 15 M6: the bank forks the certified block is looked up in.
    pub fn set_bank_forks(&self, bank_forks: &Arc<RwLock<BankForks>>) {
        *self.bank_forks.write().unwrap() = Some(Arc::downgrade(bank_forks));
    }

    /// The bank at `slot` in the bank forks, if set and held. Takes the bank
    /// forks read lock: not for callers that hold it (they pass their own
    /// lookup to the `_with` methods).
    fn lookup_bank(&self, slot: Slot) -> Option<Arc<Bank>> {
        let bank_forks = self.bank_forks.read().unwrap().as_ref()?.upgrade()?;
        bank_forks.read().unwrap().get(slot)
    }

    /// Review 15 M5: whether this node is in the root epoch's checkpoint
    /// committee (only then are its roots capped).
    pub fn set_consensus_member(&self, member: bool) {
        self.consensus_member.store(member, Ordering::Release);
    }

    /// SIGAUDIT GD1: turn the consensus binding off (the gate is not active).
    pub fn stop_consensus(&self) {
        self.consensus.store(false, Ordering::Release);
        *self.certified.write().unwrap() = None;
    }

    /// SIGAUDIT GD1: whether the consensus binding is on.
    pub fn is_consensus_bound(&self) -> bool {
        self.consensus.load(Ordering::Acquire)
    }

    /// SIGAUDIT GD1: a verified certificate certified the checkpoint at
    /// (`slot`, `block_id`); the newest one constrains fork choice and
    /// rooting.
    pub fn record_certified(&self, slot: Slot, block_id: [u8; 32]) {
        let mut certified = self.certified.write().unwrap();
        if certified.is_none_or(|(held, _)| held < slot) {
            *certified = Some((slot, block_id));
        }
    }

    /// SIGAUDIT GD1: the newest certified checkpoint (slot, block id).
    pub fn certified_checkpoint(&self) -> Option<(Slot, [u8; 32])> {
        *self.certified.read().unwrap()
    }

    /// SIGAUDIT GD1: the highest slot this node may root under the binding
    /// (`None`: no cap). Review 15 M5: only a committee member is capped (a
    /// node outside the committee receives no checkpoint votes, so nothing
    /// would ever move its cap).
    pub fn root_limit(&self) -> Option<Slot> {
        if !self.is_consensus_bound() || !self.consensus_member.load(Ordering::Acquire) {
            return None;
        }
        // SIMD-0772 (owner decision 4): the two-epoch and epoch-gap rules
        // hold back PQ finality, never rooting: the cap also counts from
        // the newest checkpoint certified by its own epoch's stake.
        let base = self
            .pq_finalized_slot()
            .unwrap_or_default()
            .max(self.consensus_final_slot())
            .max(self.consensus_base_slot.load(Ordering::Acquire));
        let interval = self.consensus_interval.load(Ordering::Acquire);
        Some(base.saturating_add(MAX_ROOT_INTERVALS_PAST_PQ_FINAL.saturating_mul(interval)))
    }

    /// PR4 e2e M2: whether a root past [`Self::root_limit`] may be taken
    /// from the current root `root`: the checkpoint of `root`'s interval
    /// (the newest own rooted one) is certified, i.e. the newest certified
    /// own checkpoint (or the root the binding started at) is in that
    /// interval or later. The newest checkpoint this node rooted is then
    /// certified (intervals a jump passed over are covered as its
    /// ancestors), so nothing more can move the cap: without this, a
    /// finalization gap longer than the cap (no directly finalized block in
    /// `(root, limit]`, e.g. a long run of skipped or only notarized slots)
    /// would stall rooting for good, with every validator healthy. Votor
    /// then roots the lowest finalized block above the limit, and no other
    /// above it until that root's own checkpoint is certified.
    pub fn root_cap_released(&self, root: Slot) -> bool {
        let interval = self.consensus_interval.load(Ordering::Acquire);
        if interval == 0 {
            return false;
        }
        let certified = self
            .pq_finalized_slot()
            .unwrap_or_default()
            .max(self.consensus_final_slot())
            .max(self.consensus_base_slot.load(Ordering::Acquire));
        certified >= root / interval * interval
    }

    /// SIGAUDIT GD1: whether Votor may cast votes (any kind): not while the
    /// binding is on and PQ finality is halted.
    pub fn voting_allowed(&self) -> bool {
        !(self.is_consensus_bound() && self.is_halted())
    }

    /// SIGAUDIT GD1: whether `bank` (a block Votor would vote on) is on the
    /// newest certified checkpoint's chain: it descends from the certified
    /// block, or (Review 15 M6) it precedes it and is the certified block's
    /// ancestor. A candidate below a certified block this node does not hold
    /// is admitted (the checkpoint service halts if the rooted chain
    /// contradicts a certificate). Always yes without the binding.
    pub fn admits_block(&self, bank: &Bank) -> bool {
        self.admits_block_with(bank, |slot| self.lookup_bank(slot))
    }

    /// [`Self::admits_block`], with the certified block looked up by `lookup`
    /// (for callers that hold the bank forks lock).
    pub fn admits_block_with(
        &self,
        bank: &Bank,
        lookup: impl FnOnce(Slot) -> Option<Arc<Bank>>,
    ) -> bool {
        if !self.is_consensus_bound() {
            return true;
        }
        let Some((slot, block_id)) = self.certified_checkpoint() else {
            return true;
        };
        admits_block_at(bank, slot, &block_id, lookup)
    }

    /// SIGAUDIT GD1, Review 15 S4: whether the block (`slot`, `block_id`) may
    /// be notarized: [`Self::admits_block`] on its bank. Under the binding
    /// with a certified checkpoint, a block whose bank this node does not
    /// hold is not admitted.
    pub fn admits(&self, slot: Slot, block_id: &[u8; 32]) -> bool {
        if !self.is_consensus_bound() || self.certified_checkpoint().is_none() {
            return true;
        }
        self.lookup_bank(slot)
            .filter(|bank| bank.block_id().is_some_and(|id| id.as_bytes() == block_id))
            .is_some_and(|bank| self.admits_block(&bank))
    }

    /// X1 (PR4 first-slot SafeToNotar): [`Self::admits`], deciding from the
    /// block's ancestry when this node does not hold its bank (the block was
    /// not replayed: not received, or another version of the slot is held).
    ///
    /// `parent_of(slot, block_id)` must return the parent (slot, block id)
    /// that the block commits to (its full blockstore copy whose double
    /// merkle root is `block_id`: the parent is a leaf of that root), or
    /// `None` if it is not known. The walk follows those links from the
    /// block down to the certified slot or to the first block whose bank
    /// this node holds, and then applies [`Self::admits_block`]'s rule: it
    /// gives the answer `admits_block` would give on the block's bank once
    /// replayed (whose ancestry is that chain). Undecided (a link missing,
    /// more than [`MAX_ANCESTRY_STEPS`] steps) is not admitted. No block is
    /// treated as rejected: see [`Self::admits_by_ancestry_rejecting`].
    pub fn admits_by_ancestry(
        &self,
        slot: Slot,
        block_id: &[u8; 32],
        parent_of: impl FnMut(Slot, &[u8; 32]) -> Option<(Slot, [u8; 32])>,
    ) -> bool {
        self.admits_by_ancestry_rejecting(slot, block_id, parent_of, |_, _| false)
    }

    /// [`Self::admits_by_ancestry`], refusing a walk through a block
    /// `rejected(slot, block_id)` names (one that this node's replay
    /// rejected, best effort), held bank or not: neither it nor a block built
    /// on it is admitted (PR4 first-slot review r2 S1). The certified block
    /// itself is admitted by its id before this check.
    pub fn admits_by_ancestry_rejecting(
        &self,
        slot: Slot,
        block_id: &[u8; 32],
        mut parent_of: impl FnMut(Slot, &[u8; 32]) -> Option<(Slot, [u8; 32])>,
        mut rejected: impl FnMut(Slot, &[u8; 32]) -> bool,
    ) -> bool {
        if !self.is_consensus_bound() {
            return true;
        }
        let Some((certified_slot, certified_id)) = self.certified_checkpoint() else {
            return true;
        };
        let held = |slot: Slot, block_id: &[u8; 32]| {
            self.lookup_bank(slot)
                .filter(|bank| bank.block_id().is_some_and(|id| id.as_bytes() == block_id))
        };
        if slot < certified_slot {
            if rejected(slot, block_id) {
                return false;
            }
            // `admits_block` below the certified slot needs only the id.
            if let Some(bank) = held(slot, block_id) {
                return admits_block_at(&bank, certified_slot, &certified_id, |slot| {
                    self.lookup_bank(slot)
                });
            }
            return match self.lookup_bank(certified_slot).filter(|certified| {
                certified
                    .block_id()
                    .is_some_and(|id| *id.as_bytes() == certified_id)
            }) {
                Some(certified) => descends_from(&certified, slot, block_id),
                None => true,
            };
        }
        let (mut slot, mut block_id) = (slot, *block_id);
        for _ in 0..=MAX_ANCESTRY_STEPS {
            if slot == certified_slot {
                return block_id == certified_id;
            }
            if slot < certified_slot {
                // The chain skips the certified slot.
                return false;
            }
            if rejected(slot, &block_id) {
                return false;
            }
            if let Some(bank) = held(slot, &block_id) {
                // `admits_block`'s rule at or above the certified slot, with
                // the checkpoint read above: a certificate recorded since
                // must not be applied to this ancestor alone (review r1 M1).
                return admits_block_at(&bank, certified_slot, &certified_id, |_| None);
            }
            let Some((parent_slot, parent_id)) = parent_of(slot, &block_id) else {
                return false;
            };
            if parent_slot >= slot {
                return false;
            }
            (slot, block_id) = (parent_slot, parent_id);
        }
        false
    }

    /// SIGAUDIT GD1: whether Votor may root `bank`: always without the
    /// binding; with it, not while halted, not past [`Self::root_limit`],
    /// and only on the newest certified checkpoint's chain.
    pub fn root_allowed(&self, bank: &Bank) -> bool {
        self.root_allowed_with(bank, |slot| self.lookup_bank(slot))
    }

    /// [`Self::root_allowed`], with the certified block looked up by
    /// `lookup` (for callers that hold the bank forks lock).
    pub fn root_allowed_with(
        &self,
        bank: &Bank,
        lookup: impl FnOnce(Slot) -> Option<Arc<Bank>>,
    ) -> bool {
        if !self.is_consensus_bound() {
            return true;
        }
        !self.is_halted()
            && self.root_limit().is_none_or(|limit| bank.slot() <= limit)
            && self.admits_block_with(bank, lookup)
    }

    /// PR4 e2e M2: [`Self::root_allowed_with`] for Votor's root candidates,
    /// with the current root `root`: a candidate past [`Self::root_limit`]
    /// that is otherwise allowed is [`RootCheck::PastLimit`] while
    /// [`Self::root_cap_released`] (Votor then roots the lowest such
    /// candidate if no candidate within the limit is allowed), else
    /// refused.
    pub fn root_check_with(
        &self,
        bank: &Bank,
        root: Slot,
        lookup: impl FnOnce(Slot) -> Option<Arc<Bank>>,
    ) -> RootCheck {
        if !self.is_consensus_bound() {
            return RootCheck::Allowed;
        }
        if self.is_halted() {
            return RootCheck::Refused;
        }
        // S2: the cheap cap comparison first; the ancestry walk only for a
        // candidate the cap lets through (during a cap stall every
        // finalized candidate is past it, and the walk per candidate per
        // pass grew quadratically).
        let check = match self.root_limit() {
            Some(limit) if bank.slot() > limit => {
                if !self.root_cap_released(root) {
                    return RootCheck::Refused;
                }
                RootCheck::PastLimit
            }
            _ => RootCheck::Allowed,
        };
        if !self.admits_block_with(bank, lookup) {
            return RootCheck::Refused;
        }
        check
    }
}

/// PR4 e2e M2: [`PqFinalityStatus::root_check_with`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootCheck {
    /// May be rooted.
    Allowed,
    /// Past the rooting cap while the cap is released: only the lowest such
    /// candidate, and only if no candidate is [`RootCheck::Allowed`].
    PastLimit,
    /// May not be rooted.
    Refused,
}

/// [`PqFinalityStatus::admits_block`]'s rule against the certified checkpoint
/// (`slot`, `block_id`), read once by the caller; the certified block is
/// looked up by `lookup`.
fn admits_block_at(
    bank: &Bank,
    slot: Slot,
    block_id: &[u8; 32],
    lookup: impl FnOnce(Slot) -> Option<Arc<Bank>>,
) -> bool {
    if bank.slot() >= slot {
        return descends_from(bank, slot, block_id);
    }
    let Some(certified) = lookup(slot).filter(|certified| {
        certified
            .block_id()
            .is_some_and(|id| id.as_bytes() == block_id)
    }) else {
        return true;
    };
    match bank.block_id() {
        Some(id) => descends_from(&certified, bank.slot(), id.as_bytes()),
        None => certified.ancestors.contains_key(&bank.slot()),
    }
}

/// Whether `bank`'s chain holds the block (`slot`, `block_id`), or `bank`
/// precedes `slot`. A chain that ends (pruned below the root) above `slot`
/// counts as descending: the rooted chain is checked against every
/// certificate by the checkpoint service, which halts on a contradiction.
fn descends_from(bank: &Bank, slot: Slot, block_id: &[u8; 32]) -> bool {
    if bank.slot() < slot {
        return true;
    }
    let mut current = Some(bank);
    let mut parent_holder;
    while let Some(b) = current {
        if b.slot() == slot {
            return b.block_id().is_some_and(|id| id.as_bytes() == block_id);
        }
        if b.slot() < slot {
            return false;
        }
        parent_holder = b.parent();
        match parent_holder.as_deref() {
            Some(parent) => current = Some(parent),
            None => return true,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{bank::SlotLeader, genesis_utils::create_genesis_config},
        solana_account::AccountSharedData,
        solana_pubkey::Pubkey,
        std::collections::HashMap,
    };

    /// PR4 e2e M2: a finalization gap longer than the rooting cap. The next
    /// finalized block is past the limit; while the checkpoint of the
    /// current root's interval is certified (or the root is the one the
    /// binding started at) the cap is released and the candidate is
    /// `PastLimit` (Votor roots the lowest such); after that root, until
    /// its own checkpoint is certified, a candidate past the limit is
    /// refused again. Before the fix it was refused for good.
    #[test]
    fn root_cap_released_after_a_finalization_gap() {
        use agave_votor_messages::consensus_message::BlockId;
        const INTERVAL: u64 = 64;
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot: Slot, id: u8| {
            let bank = Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ));
            bank.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [id; 32],
            ))));
            bank
        };
        let pq = PqFinalityStatus::default();
        let none = |_: Slot| None;
        // Off: always allowed.
        let far = child(&bank0, 10_000, 1);
        assert_eq!(pq.root_check_with(&far, 0, none), RootCheck::Allowed);
        assert!(pq.start_consensus(0, INTERVAL));
        pq.set_consensus_member(true);
        let limit = MAX_ROOT_INTERVALS_PAST_PQ_FINAL * INTERVAL;
        assert_eq!(pq.root_limit(), Some(limit));
        // No directly finalized block in (0, limit]: the next one is more
        // than 8 intervals past the root.
        let a = child(&bank0, limit + INTERVAL + 5, 0xa);
        assert!(!pq.root_allowed(&a));
        // At the start root nothing rooted is uncertified: released.
        assert!(pq.root_cap_released(0));
        assert_eq!(pq.root_check_with(&a, 0, none), RootCheck::PastLimit);
        let within = child(&bank0, limit, 0xc);
        assert_eq!(pq.root_check_with(&within, 0, none), RootCheck::Allowed);
        // A rooted (its checkpoint, of interval 9, not certified yet).
        let b = child(&a, a.slot() + limit + INTERVAL, 0xb);
        assert!(!pq.root_cap_released(a.slot()));
        assert_eq!(pq.root_check_with(&b, a.slot(), none), RootCheck::Refused);
        // A checkpoint of an earlier interval certified: still refused.
        pq.record_consensus_final(limit);
        assert!(!pq.root_cap_released(a.slot()));
        assert_eq!(pq.root_check_with(&b, a.slot(), none), RootCheck::Refused);
        // A's checkpoint certified: released again, B is the next root.
        pq.record_consensus_final(a.slot());
        assert!(b.slot() > pq.root_limit().unwrap());
        assert!(pq.root_cap_released(a.slot()));
        assert_eq!(pq.root_check_with(&b, a.slot(), none), RootCheck::PastLimit);
        // Halted, or off the certified chain: refused whatever the cap.
        pq.record_certified(a.slot(), [0xee; 32]);
        assert_eq!(pq.root_check_with(&b, a.slot(), none), RootCheck::Refused);
        let pq2 = PqFinalityStatus::default();
        assert!(pq2.start_consensus(0, INTERVAL));
        pq2.set_consensus_member(true);
        pq2.halt();
        assert_eq!(pq2.root_check_with(&a, 0, none), RootCheck::Refused);
        // Outside the committee: not capped.
        let pq3 = PqFinalityStatus::default();
        assert!(pq3.start_consensus(0, INTERVAL));
        assert_eq!(pq3.root_check_with(&far, 0, none), RootCheck::Allowed);
    }

    /// S2: a candidate past the rooting cap while it is not released is
    /// refused before the ancestry walk (the certified-block lookup is never
    /// made); one the cap lets through is still checked against the
    /// certified chain.
    #[test]
    fn root_check_refuses_past_the_cap_before_the_ancestry_walk() {
        const INTERVAL: u64 = 64;
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let pq = PqFinalityStatus::default();
        assert!(pq.start_consensus(0, INTERVAL));
        pq.set_consensus_member(true);
        let limit = pq.root_limit().unwrap();
        let root = limit + 1;
        assert!(!pq.root_cap_released(root));
        let past = Arc::new(Bank::new_from_parent(
            bank0.clone(),
            SlotLeader::default(),
            limit + 5,
        ));
        // A certified checkpoint above the candidate: checking the chain
        // would look the certified block up.
        pq.record_certified(limit + 1_000, [0xcc; 32]);
        let lookups = std::cell::Cell::new(0);
        let lookup = |_: Slot| {
            lookups.set(lookups.get() + 1);
            None
        };
        assert_eq!(pq.root_check_with(&past, root, lookup), RootCheck::Refused);
        assert_eq!(lookups.get(), 0);
        // Within the cap: the chain is checked (the lookup is made).
        let within = Arc::new(Bank::new_from_parent(bank0, SlotLeader::default(), limit));
        assert_eq!(
            pq.root_check_with(&within, root, lookup),
            RootCheck::Allowed
        );
        assert_eq!(lookups.get(), 1);
    }

    /// SIGAUDIT GD1: the consensus binding. Off, everything is allowed; on,
    /// a halt stops voting and rooting, rooting is capped past the last
    /// PQ-final checkpoint (or the start root), and blocks off the newest
    /// certified checkpoint's chain are neither voted on nor rooted.
    #[test]
    fn consensus_binding() {
        use agave_votor_messages::consensus_message::BlockId;
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot: Slot, id: u8| {
            let bank = Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ));
            bank.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [id; 32],
            ))));
            bank
        };
        // Two forks from slot 1: A (2, 3) and B (2', 4).
        let bank1 = child(&bank0, 1, 1);
        let a2 = child(&bank1, 2, 0xa2);
        let a3 = child(&a2, 3, 0xa3);
        let b2 = child(&bank1, 2, 0xb2);
        let b4 = child(&b2, 4, 0xb4);
        let pq = PqFinalityStatus::default();

        // Off: everything allowed, even halted.
        pq.record_certified(2, [0xa2; 32]);
        assert!(pq.admits_block(&b4));
        assert!(pq.root_allowed(&b4));
        assert_eq!(pq.root_limit(), None);
        pq.halt();
        assert!(pq.voting_allowed());

        let pq = PqFinalityStatus::default();
        assert!(pq.start_consensus(1, 4));
        assert!(!pq.start_consensus(1, 4));
        // Review 15 M5: a node outside the committee is not capped.
        assert_eq!(pq.root_limit(), None);
        pq.set_consensus_member(true);
        // No certificate yet: the cap counts from the start root.
        assert_eq!(
            pq.root_limit(),
            Some(1 + MAX_ROOT_INTERVALS_PAST_PQ_FINAL * 4)
        );
        assert!(pq.admits_block(&b4) && pq.admits_block(&a3));
        // A certificate for A's checkpoint at slot 2: B is refused.
        pq.record_certified(2, [0xa2; 32]);
        assert!(pq.admits_block(&a3) && pq.admits_block(&a2) && pq.admits_block(&bank1));
        assert!(!pq.admits_block(&b4) && !pq.admits_block(&b2));
        assert!(pq.root_allowed(&a3) && !pq.root_allowed(&b4));
        // An older certificate does not replace it.
        pq.record_certified(1, [1; 32]);
        assert_eq!(pq.certified_checkpoint(), Some((2, [0xa2; 32])));
        // The cap follows the PQ-final checkpoint.
        assert!(pq.record_pq_final(30));
        assert_eq!(
            pq.root_limit(),
            Some(30 + MAX_ROOT_INTERVALS_PAST_PQ_FINAL * 4)
        );
        let far = child(&a3, 30 + MAX_ROOT_INTERVALS_PAST_PQ_FINAL * 4 + 1, 9);
        assert!(!pq.root_allowed(&far));
        // Halted: no vote, no root.
        assert!(pq.voting_allowed());
        pq.halt();
        assert!(!pq.voting_allowed());
        assert!(!pq.root_allowed(&a3));
        // Off again: as upstream.
        pq.stop_consensus();
        assert!(pq.voting_allowed() && pq.root_allowed(&far) && pq.admits_block(&b4));

        // Review 15 M6: a candidate below the certified slot must be the
        // certified block's ancestor (when this node holds that block).
        let pq = PqFinalityStatus::default();
        assert!(pq.start_consensus(1, 4));
        pq.record_certified(3, [0xa3; 32]);
        let holds_a3 = |slot: Slot| (slot == 3).then(|| a3.clone());
        assert!(pq.admits_block_with(&a2, holds_a3));
        assert!(pq.admits_block_with(&bank1, holds_a3));
        assert!(!pq.admits_block_with(&b2, holds_a3));
        assert!(!pq.root_allowed_with(&b2, holds_a3));
        assert!(pq.root_allowed_with(&a2, holds_a3));
        // Not held (or another block at that slot): admitted.
        assert!(pq.admits_block_with(&b2, |_| None));
        assert!(pq.admits_block_with(&b2, |_| Some(b4.clone())));
        // Through the bank forks.
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        pq.set_bank_forks(&bank_forks);
        assert!(pq.admits_block(&b2));
        drop(bank_forks);
        assert!(pq.admits_block(&b2));
        // `admits` needs the block's bank once a checkpoint is certified.
        assert!(!pq.admits(2, &[0xb2; 32]));
        assert!(PqFinalityStatus::default().admits(2, &[0xb2; 32]));
    }

    /// PR4 first-slot SafeToNotar: admission of a block whose bank is not
    /// held, from the parent links it commits to. It matches `admits` when
    /// the bank is held, and otherwise what `admits_block` would answer on
    /// the bank once replayed; anything undecided is refused.
    #[test]
    fn admits_by_ancestry() {
        use agave_votor_messages::consensus_message::BlockId;
        let genesis = create_genesis_config(1_000_000_000);
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let insert = |parent_slot: Slot, slot: Slot, id: u8| {
            let parent = bank_forks.read().unwrap().get(parent_slot).unwrap();
            let bank = Bank::new_from_parent(parent, SlotLeader::default(), slot);
            bank.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [id; 32],
            ))));
            bank_forks.write().unwrap().insert(bank);
        };
        // Held: 0 -> 1 -> 2 (0xa2). Block 2' (0xb2, child of 1) is held in
        // another bank forks below, as the other version of slot 2.
        insert(0, 1, 1);
        insert(1, 2, 0xa2);
        // Committed parent links of blocks this node has no bank for.
        let links: HashMap<(Slot, [u8; 32]), (Slot, [u8; 32])> = [
            // 3 -> 2 (held, certified)
            ((3, [0x13; 32]), (2, [0xa2; 32])),
            // 5 -> 4 -> 2
            ((5, [0x15; 32]), (4, [0x14; 32])),
            ((4, [0x14; 32]), (2, [0xa2; 32])),
            // 4' -> 1: skips the certified slot 2
            ((4, [0x24; 32]), (1, [1; 32])),
            // 3' -> 2', another version of the certified slot
            ((3, [0x23; 32]), (2, [0xb2; 32])),
            // 6 -> 6: not a lower slot
            ((6, [0x16; 32]), (6, [0x16; 32])),
        ]
        .into_iter()
        .collect();
        let parent_of = |slot: Slot, id: &[u8; 32]| links.get(&(slot, *id)).copied();

        // Binding off, or no certificate: everything, as `admits`.
        let pq = PqFinalityStatus::default();
        pq.set_bank_forks(&bank_forks);
        assert!(pq.admits_by_ancestry(4, &[0x24; 32], parent_of));
        assert!(pq.start_consensus(1, 4));
        assert!(pq.admits_by_ancestry(4, &[0x24; 32], parent_of));
        assert!(pq.admits_by_ancestry(9, &[9; 32], |_, _| None));

        pq.record_certified(2, [0xa2; 32]);
        // A held bank: the same answer as `admits`, no link needed.
        for (slot, id) in [(1, [1; 32]), (2, [0xa2; 32])] {
            assert!(pq.admits(slot, &id));
            assert!(pq.admits_by_ancestry(slot, &id, |_, _| None));
        }
        // Not held: decided from the committed chain.
        assert!(!pq.admits(3, &[0x13; 32]));
        assert!(pq.admits_by_ancestry(3, &[0x13; 32], parent_of));
        assert!(pq.admits_by_ancestry(5, &[0x15; 32], parent_of));
        assert!(!pq.admits_by_ancestry(4, &[0x24; 32], parent_of));
        assert!(!pq.admits_by_ancestry(3, &[0x23; 32], parent_of));
        assert!(!pq.admits_by_ancestry(6, &[0x16; 32], parent_of));
        // A missing link is undecided.
        assert!(!pq.admits_by_ancestry(3, &[0x33; 32], parent_of));
        assert!(!pq.admits_by_ancestry(5, &[0x15; 32], |slot, id| {
            (slot == 5)
                .then_some((4, [0x14; 32]))
                .filter(|_| *id == [0x15; 32])
        }));
        // At the certified slot only the certified block id.
        assert!(!pq.admits_by_ancestry(2, &[0xc2; 32], parent_of));
        // Below the certified slot: on the held certified block's chain.
        assert!(pq.admits_by_ancestry(1, &[1; 32], |_, _| None));
        assert!(!pq.admits_by_ancestry(1, &[0x71; 32], |_, _| None));

        // Through a held bank off the certified chain: 3' -> 2' (held).
        let other_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        {
            let bank0 = other_forks.read().unwrap().root_bank();
            let bank1 = Bank::new_from_parent(bank0, SlotLeader::default(), 1);
            bank1.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [1; 32],
            ))));
            let bank1 = other_forks
                .write()
                .unwrap()
                .insert(bank1)
                .clone_without_scheduler();
            let b2 = Bank::new_from_parent(bank1, SlotLeader::default(), 2);
            b2.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [0xb2; 32],
            ))));
            other_forks.write().unwrap().insert(b2);
        }
        pq.set_bank_forks(&other_forks);
        assert!(!pq.admits_by_ancestry(3, &[0x23; 32], parent_of));
        // The certified block is not held there: below it, admitted (as
        // `admits_block`).
        assert!(pq.admits_by_ancestry(1, &[0x71; 32], |_, _| None));
        pq.set_bank_forks(&bank_forks);

        // The walk is bounded: MAX_ANCESTRY_STEPS links reach slot 2, one
        // more is undecided.
        let chain = |slot: Slot, id: &[u8; 32]| {
            (slot > 2 && *id == [slot as u8; 32]).then(|| {
                let parent = slot - 1;
                let parent_id = if parent == 2 {
                    [0xa2; 32]
                } else {
                    [parent as u8; 32]
                };
                (parent, parent_id)
            })
        };
        let top = 2 + MAX_ANCESTRY_STEPS as Slot;
        assert!(pq.admits_by_ancestry(top, &[top as u8; 32], chain));
        assert!(!pq.admits_by_ancestry(top + 1, &[(top + 1) as u8; 32], chain));
    }

    /// PR4 first-slot, review r1 M1: the walk applies one certified
    /// checkpoint throughout. A newer certificate recorded while it runs,
    /// above the held ancestor it reaches, must not admit a block off both
    /// certified chains (before the fix: refused, admitted during the
    /// recording, refused after).
    #[test]
    fn admits_by_ancestry_with_a_certificate_recorded_during_the_walk() {
        use agave_votor_messages::consensus_message::BlockId;
        let genesis = create_genesis_config(1_000_000_000);
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let insert = |parent_slot: Slot, slot: Slot, id: u8| {
            let parent = bank_forks.read().unwrap().get(parent_slot).unwrap();
            let bank = Bank::new_from_parent(parent, SlotLeader::default(), slot);
            bank.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [id; 32],
            ))));
            bank_forks.write().unwrap().insert(bank);
        };
        // Held: 1, 2 (child of 1, certified) and 3 (child of 1: skips 2).
        insert(0, 1, 1);
        insert(1, 2, 2);
        insert(1, 3, 3);
        let pq = PqFinalityStatus::default();
        pq.set_bank_forks(&bank_forks);
        assert!(pq.start_consensus(1, 4));
        pq.record_certified(2, [2; 32]);
        // Block 5 (not held) is a child of 3.
        let link = |slot: Slot, _: &[u8; 32]| (slot == 5).then_some((3, [3; 32]));
        assert!(!pq.admits_by_ancestry(5, &[5; 32], link));
        // A certificate for slot 4 (a block this node does not hold) is
        // recorded while the walk reads the link.
        let recorded = std::cell::Cell::new(false);
        assert!(!pq.admits_by_ancestry(5, &[5; 32], |slot, id| {
            if !recorded.replace(true) {
                pq.record_certified(4, [4; 32]);
            }
            link(slot, id)
        }));
        assert_eq!(pq.certified_checkpoint(), Some((4, [4; 32])));
        assert!(!pq.admits_by_ancestry(5, &[5; 32], link));
    }

    /// PR4 first-slot, review r2 S1: a block the caller names as rejected is
    /// refused even when its bank is held (replay set its block id, then
    /// found a bank hash mismatch), and so is a child that has no bank.
    #[test]
    fn admits_by_ancestry_refuses_a_rejected_block() {
        use agave_votor_messages::consensus_message::BlockId;
        let genesis = create_genesis_config(1_000_000_000);
        let bank_forks = BankForks::new_rw_arc(Bank::new_for_tests(&genesis.genesis_config));
        let insert = |parent_slot: Slot, slot: Slot, id: u8| {
            let parent = bank_forks.read().unwrap().get(parent_slot).unwrap();
            let bank = Bank::new_from_parent(parent, SlotLeader::default(), slot);
            bank.set_block_id(Some(BlockId::from(solana_hash::Hash::new_from_array(
                [id; 32],
            ))));
            bank_forks.write().unwrap().insert(bank);
        };
        // Held: 1 (certified), 4 (child of 1). Block 5 (no bank) -> 4.
        insert(0, 1, 1);
        insert(1, 4, 4);
        let pq = PqFinalityStatus::default();
        pq.set_bank_forks(&bank_forks);
        assert!(pq.start_consensus(1, 4));
        pq.record_certified(1, [1; 32]);
        let link = |slot: Slot, _: &[u8; 32]| (slot == 5).then_some((4, [4; 32]));
        let none = |_: Slot, _: &[u8; 32]| false;
        let four = |slot: Slot, id: &[u8; 32]| slot == 4 && *id == [4; 32];
        assert!(pq.admits_by_ancestry_rejecting(4, &[4; 32], link, none));
        assert!(pq.admits_by_ancestry_rejecting(5, &[5; 32], link, none));
        assert!(!pq.admits_by_ancestry_rejecting(4, &[4; 32], link, four));
        assert!(!pq.admits_by_ancestry_rejecting(5, &[5; 32], link, four));
        // Another version of slot 4 is not affected.
        assert!(!four(4, &[0x44; 32]));
        // The certified block is admitted by its id.
        assert!(pq.admits_by_ancestry_rejecting(1, &[1; 32], link, |_, _| true));
        // Below the certified slot (now 4) too.
        pq.record_certified(4, [4; 32]);
        assert!(pq.admits_by_ancestry_rejecting(1, &[1; 32], link, none));
        assert!(!pq.admits_by_ancestry_rejecting(1, &[1; 32], link, |slot, _| slot == 1));
    }

    /// Review 3 M1: the finalized bank below the root reads the account
    /// state as of its slot after cleaning has run on later roots, while the
    /// pin holds; past the bound the state is reported unavailable.
    #[test]
    fn finalized_state_readable_after_clean() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let key = Pubkey::new_unique();
        let owner = Pubkey::default();
        let child = |parent: &Arc<Bank>, slot| {
            Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let root = |bank: &Arc<Bank>| {
            bank.freeze();
            bank.squash();
        };
        let bank1 = child(&bank0, 1);
        bank1.store_account(&key, &AccountSharedData::new(10, 0, &owner));
        root(&bank1);
        let pq = PqFinalityStatus::default();
        assert!(pq.start_enforcing(&bank1));
        assert_eq!(pq.pinned_slot(), Some(1));
        let write_and_root = |parent: &Arc<Bank>, slot, lamports| {
            let bank = child(parent, slot);
            bank.store_account(&key, &AccountSharedData::new(lamports, 0, &owner));
            root(&bank);
            bank.force_flush_accounts_cache();
            bank.clean_accounts();
            pq.on_root(&bank);
            bank
        };
        let mut banks = vec![bank1.clone()];
        for slot in 2..=4 {
            let bank = write_and_root(banks.last().unwrap(), slot, 10 + slot);
            banks.push(bank);
        }
        let mut tip = banks.last().unwrap().clone();
        // Cleaned up to slot 3, held at 1: the finalized bank still reads 10.
        let state = pq.finalized_state().unwrap();
        assert_eq!(state.bank.slot(), 1);
        assert!(state.state_pin.is_some());
        assert_eq!(state.bank.get_balance(&key), 10);
        assert_eq!(tip.get_balance(&key), 14);
        // (A reader's copy of the pin holds cleaning too: release it.)
        drop(state);
        // A PQ-final checkpoint at 3 (rooted, held by the pin at 1): reads 13.
        let bank3 = banks[2].clone();
        assert_eq!(bank3.slot(), 3);
        assert!(pq.advance(bank3));
        assert_eq!(pq.pinned_slot(), Some(3));
        tip = write_and_root(&tip, 5, 15);
        let state = pq.finalized_state().unwrap();
        assert_eq!((state.bank.slot(), state.bank.get_balance(&key)), (3, 13));
        assert!(state.state_pin.is_some());
        drop(state);
        // No certificate for longer than the bound: the pin moves to the
        // root and the finalized bank's state is reported unavailable (after
        // the next clean it no longer reads 13).
        let far = 3 + MAX_PINNED_STATE_SLOTS + 1;
        tip = write_and_root(&tip, far, 20);
        assert_eq!(pq.pinned_slot(), Some(far));
        let state = pq.finalized_state().unwrap();
        assert_eq!(state.bank.slot(), 3);
        assert!(state.state_pin.is_none());
        tip = write_and_root(&tip, far + 1, 21);
        assert_eq!(state.bank.get_balance(&key), 0);
        // A checkpoint rooted after the move is pinned again on advance.
        assert!(pq.advance(tip.clone()));
        assert!(pq.finalized_state().unwrap().state_pin.is_some());
        // Halted: past the bound the pin is released, not moved.
        assert!(pq.halt());
        tip = write_and_root(&tip, far + 2 + MAX_PINNED_STATE_SLOTS, 22);
        assert_eq!(pq.pinned_slot(), None);
        assert!(pq.finalized_state().unwrap().state_pin.is_none());
        // Gate off: nothing held.
        pq.stop_enforcing();
        assert!(pq.finalized_state().is_none());
        assert_eq!(pq.pinned_slot(), None);
        drop(tip);
    }

    #[test]
    fn caps_finalized_only_while_enforced() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot| {
            Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let pq = PqFinalityStatus::default();
        // Off: as upstream.
        assert!(!pq.is_enforced());
        assert_eq!(pq.cap_finalized(4), 4);
        assert!(pq.finalized_bank().is_none());
        assert!(!pq.advance(child(&bank0, 3)));
        // Enforcing from root 5: finalized stays there until a PQ-final
        // checkpoint bank arrives.
        let bank5 = child(&bank0, 5);
        assert!(pq.start_enforcing(&bank5));
        assert!(!pq.start_enforcing(&child(&bank5, 6)));
        assert_eq!(pq.cap_finalized(40), 5);
        assert_eq!(pq.cap_finalized(4), 4);
        assert!(pq.record_pq_final(9));
        assert!(!pq.record_pq_final(8));
        assert_eq!(pq.pq_finalized_slot(), Some(9));
        let bank9 = child(&bank5, 9);
        assert!(pq.advance(bank9.clone()));
        assert_eq!(pq.cap_finalized(40), 9);
        assert_eq!(pq.finalized_bank().unwrap().slot(), 9);
        // Never back.
        assert!(!pq.advance(child(&bank5, 7)));
        assert_eq!(pq.cap_finalized(40), 9);
        // Halted: nothing moves any more.
        assert!(pq.halt());
        assert!(!pq.halt());
        assert!(pq.halt_marker.is_none());
        assert!(!pq.record_pq_final(20));
        assert!(!pq.advance(child(&bank9, 20)));
        assert_eq!(pq.cap_finalized(40), 9);
        assert_eq!(pq.pq_finalized_slot(), Some(9));
        // Gate off again: follows the root.
        pq.stop_enforcing();
        assert_eq!(pq.cap_finalized(40), 40);
        pq.add_evidence();
        assert_eq!(pq.evidence_count(), 1);
    }

    /// The checkpoint interval of the tests' progress checkpoints.
    const I: u64 = 10;

    fn progress_checkpoint(interval_index: u64, slot: Slot) -> ProgressCheckpoint {
        ProgressCheckpoint {
            interval_index,
            slot,
            block_id: [slot as u8; 32],
            bank_hash: [slot as u8 ^ 0xff; 32],
            interval: I,
        }
    }

    /// SIMD-0772 epoch-gap rule, on the state alone: a proof for E + 2
    /// while E + 1 has none waits; the late E + 1 proof releases E + 1 and
    /// E + 2 in order. Before the base epoch nothing counts.
    #[test]
    fn epoch_progress_gap_rule() {
        let c = progress_checkpoint;
        // Started at root 50 in epoch 5 (100-slot epochs in this example).
        let mut p = EpochProgress::new([1; 32], 7, 50, 5);
        assert_eq!(p.frontier(), 5);
        // A checkpoint carried from before the start, in an older epoch.
        assert_eq!(p.on_own_certified(c(4, 40), 4), OwnCertified::Ignored);
        // Own rooted checkpoints after the start set the base epoch.
        assert!(p.on_own_rooted(c(6, 60), 5));
        assert_eq!(p.base_epoch, Some(5));
        assert_eq!(
            p.on_own_certified(c(6, 60), 5),
            OwnCertified::Final(vec![(5, c(6, 60))])
        );
        assert_eq!(p.proven_through, Some(5));
        assert!(p.unproven.is_empty());
        // Epoch 6: rooted, never certified (a gap).
        assert!(p.on_own_rooted(c(11, 110), 6));
        assert!(p.on_own_rooted(c(12, 120), 6));
        assert_eq!(p.oldest_gap(I), None, "no later epoch yet");
        // Epoch 7: rooted and certified: pending, not final.
        assert!(p.on_own_rooted(c(16, 160), 7));
        assert_eq!(p.oldest_gap(I), Some((6, Some(c(12, 120)))));
        // Review r1 S3: an index of another checkpoint interval is another
        // checkpoint.
        assert_eq!(p.oldest_gap(I * 2), Some((6, None)));
        assert_eq!(p.on_own_certified(c(16, 160), 7), OwnCertified::Pending);
        assert_eq!(p.last_final, Some(c(6, 60)));
        assert_eq!(p.unproven_intervals(I), vec![11, 12]);
        assert_eq!(p.unproven_checkpoint(12, I), Some((6, c(12, 120))));
        assert!(p.unproven_intervals(I * 2).is_empty());
        assert_eq!(p.unproven_checkpoint(12, I * 2), None);
        // Later own checkpoints of the proven-pending epoch are not kept.
        assert!(!p.on_own_rooted(c(17, 170), 7));
        // The late proof for epoch 6 releases 6 and then 7.
        assert_eq!(
            p.on_own_certified(c(11, 110), 6),
            OwnCertified::Final(vec![(6, c(11, 110)), (7, c(16, 160))])
        );
        assert_eq!(p.proven_through, Some(7));
        assert_eq!(p.last_final, Some(c(16, 160)));
        assert!(p.pending.is_empty() && p.unproven.is_empty());
        assert_eq!(p.finalized_slot(), 160);
        // Same epoch again, or an older one: final (nothing behind it).
        assert_eq!(
            p.on_own_certified(c(17, 170), 7),
            OwnCertified::Final(vec![(7, c(17, 170))])
        );

        // A node that starts after the last checkpoint of its epoch: the
        // base is the next epoch (its records are trusted from the start).
        let mut late = EpochProgress::new([1; 32], 7, 98, 5);
        assert!(late.on_own_rooted(c(10, 100), 6));
        assert_eq!(late.base_epoch, Some(6));
        // ... never further than that.
        let mut later = EpochProgress::new([1; 32], 7, 98, 5);
        later.on_own_rooted(c(20, 200), 7);
        assert_eq!(later.base_epoch, Some(6));
        assert_eq!(later.on_own_certified(c(20, 200), 7), OwnCertified::Pending);
        // Review r1 M5: epoch 6 has no own checkpoint here (the node missed
        // it): still reported as the gap, without a checkpoint to ask for.
        assert_eq!(later.oldest_gap(I), Some((6, None)));
    }

    /// SIMD-0772: the status as the single choke point. Without the
    /// epoch-gap rule everything is as before; with it, finalized, the
    /// PQ-finalized slot, the served certificate and the certified
    /// checkpoint for fork choice wait for the gap, and follow in order once
    /// it is filled. Saved, a restart keeps `finalized` at the saved slot
    /// (bank gone: reported unavailable). Gate off: no file.
    /// SIMD-0772 (owner decision 3): below the keyed-stake margin after PQ
    /// finality started, `finalized` falls back to BLS finality (reported,
    /// and saved so a restart does not cap it at the old slot); back at the
    /// margin, capping re-engages at the root, never moving `finalized`
    /// back; a restart while enforced keeps the cap.
    #[test]
    fn bls_fallback_and_reengage() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |slot| {
            Arc::new(Bank::new_from_parent(
                bank0.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let genesis_hash = bank0.genesis_hash().to_bytes();
        let ledger = tempfile::tempdir().unwrap();
        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert_eq!(status.report(), PqStatusReport::default());
        let certify = |status: &PqFinalityStatus, slot: Slot| {
            let bank = child(slot);
            let epoch = bank.epoch();
            status.on_own_certified(progress_checkpoint(slot / 4, slot), epoch, Some(bank), b"c")
        };
        assert!(status.start_enforcing(&child(10)));
        assert_eq!(certify(&status, 20).len(), 1);
        assert_eq!(status.cap_finalized(100), 20);
        // Restart above the margin: the cap is kept (not the BLS root).
        drop(status);
        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert!(status.is_enforced());
        assert_eq!(status.cap_finalized(120), 20);
        assert!(!status.is_bls_fallback());
        // Below the margin: BLS finality, reported.
        assert!(status.enter_bls_fallback(0));
        assert!(!status.enter_bls_fallback(0));
        assert!(status.is_bls_fallback());
        assert!(!status.is_enforced());
        assert_eq!(status.cap_finalized(130), 130);
        let report = status.report();
        assert!(report.bls_fallback && !report.enforced);
        assert_eq!(report.pq_finalized_slot, 20);
        // A restart during the fallback does not cap at 20 again.
        drop(status);
        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert!(!status.is_enforced());
        assert!(status.is_bls_fallback());
        assert_eq!(status.cap_finalized(140), 140);
        // Back at the margin: capping re-engages at the root (140): held
        // there, not moved back, until PQ finality passes it.
        assert!(status.start_enforcing(&child(140)));
        assert!(!status.is_bls_fallback());
        assert_eq!(status.cap_finalized(200), 140);
        // The epoch-gap chain re-bases at the recovery root.
        let progress = status.epoch_progress().unwrap();
        assert_eq!(progress.start_slot, 140);
        assert_eq!(progress.bls_fallback_epoch, None);
        assert!(!status.advance(child(100)));
        assert_eq!(certify(&status, 150).len(), 1);
        assert_eq!(status.cap_finalized(200), 150);
        drop(status);
        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert_eq!(status.cap_finalized(220), 150);
        // Halted: no fallback, `finalized` stays.
        status.halt();
        assert!(!status.enter_bls_fallback(0));
        assert!(status.is_enforced());
        assert_eq!(status.cap_finalized(300), 150);
        // Gate off: the fallback is over and its file goes.
        let off = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 4);
        assert!(!off.enter_bls_fallback(0));
        assert!(off.is_bls_fallback());
        off.clear_bls_fallback();
        assert!(!off.is_bls_fallback());
    }

    /// Review item #8: a certified checkpoint handled after the node entered
    /// the BLS fallback (a root advance still queued) is not PQ-final: the
    /// PQ-finalized slot does not move and no certificate file is written.
    /// Once enforcement re-engages the next checkpoint is recorded.
    #[test]
    fn own_certified_in_bls_fallback_records_nothing() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |slot| {
            Arc::new(Bank::new_from_parent(
                bank0.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let genesis_hash = bank0.genesis_hash().to_bytes();
        let ledger = tempfile::tempdir().unwrap();
        let latest = ledger.path().join(LATEST_CERTIFICATE_FILE);
        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        let certify = |slot: Slot, certificate: &[u8]| {
            let bank = child(slot);
            let epoch = bank.epoch();
            status.on_own_certified(
                progress_checkpoint(slot / 4, slot),
                epoch,
                Some(bank),
                certificate,
            )
        };
        assert!(status.start_enforcing(&child(10)));
        assert_eq!(certify(20, b"twenty").len(), 1);
        assert_eq!(std::fs::read(&latest).unwrap(), b"twenty");
        assert!(status.enter_bls_fallback(0));
        assert!(!latest.exists());
        // The queued root advance's checkpoint: nothing recorded.
        assert!(certify(30, b"thirty").is_empty());
        assert_eq!(status.pq_finalized_slot(), Some(20));
        assert!(!latest.exists());
        assert!(status.epoch_progress().is_none());
        assert_eq!(status.cap_finalized(130), 130);
        // Re-engaged: the next checkpoint is recorded.
        assert!(status.start_enforcing(&child(140)));
        assert_eq!(
            certify(150, b"one fifty"),
            vec![progress_checkpoint(150 / 4, 150)]
        );
        assert_eq!(status.pq_finalized_slot(), Some(150));
        assert_eq!(std::fs::read(&latest).unwrap(), b"one fifty");
        assert_eq!(status.cap_finalized(200), 150);
    }

    /// SIMD-0772 rule 3: the last-vote record: per identity, synced, keyed by
    /// genesis hash and shred version (not by interval). A missing or
    /// unreadable record is lost; a new cluster restart (another shred
    /// version) or the operator's reset file gives one identity an empty
    /// record. Without a ledger (tests) an identity starts empty.
    #[test]
    fn last_vote_record() {
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        let vote = |slot| LastVote {
            slot,
            block_id: [slot as u8; 32],
            bank_hash: [slot as u8 + 1; 32],
        };
        let memory = PqFinalityStatus::default();
        assert_eq!(memory.last_pq_vote(&a), LastPqVote::NoVote);
        memory.save_last_pq_vote(&a, Some(vote(5))).unwrap();
        assert_eq!(memory.last_pq_vote(&a), LastPqVote::Voted(vote(5)));

        let ledger = tempfile::tempdir().unwrap();
        let open =
            |shred_version| PqFinalityStatus::with_ledger(ledger.path(), [7; 32], shred_version);
        // Missing (the gate already active): lost, and nothing is written.
        let status = open(3);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::Lost);
        assert!(!ledger.path().join(LAST_VOTE_FILE).exists());
        // Activation seen: an empty record; then a vote; round trip.
        status.note_gate_activation(&a);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::NoVote);
        status.save_last_pq_vote(&a, Some(vote(9))).unwrap();
        drop(status);
        let status = open(3);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::Voted(vote(9)));
        assert_eq!(status.last_pq_vote(&b), LastPqVote::Lost);
        // Activation does not overwrite a vote.
        status.note_gate_activation(&a);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::Voted(vote(9)));
        drop(status);
        // A new cluster restart: its votes are of another domain; the first
        // identity starts empty, the next one has no record.
        let status = open(4);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::NoVote);
        assert_eq!(status.last_pq_vote(&b), LastPqVote::Lost);
        drop(status);
        assert_eq!(open(4).last_pq_vote(&a), LastPqVote::NoVote);
        // Corrupt: lost.
        std::fs::write(ledger.path().join(LAST_VOTE_FILE), b"\x00garbage").unwrap();
        assert_eq!(open(4).last_pq_vote(&a), LastPqVote::Lost);
        // The operator's reset: one identity starts empty, the file goes.
        std::fs::write(ledger.path().join(LAST_VOTE_RESET_FILE), b"").unwrap();
        let status = open(4);
        assert_eq!(status.last_pq_vote(&b), LastPqVote::NoVote);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::Lost);
        assert!(!ledger.path().join(LAST_VOTE_RESET_FILE).exists());
        // A failed write leaves the record as it was.
        let tmp = ledger.path().join(LAST_VOTE_FILE).with_extension("tmp");
        std::fs::create_dir(&tmp).unwrap();
        assert!(status.save_last_pq_vote(&b, Some(vote(3))).is_err());
        assert_eq!(status.last_pq_vote(&b), LastPqVote::NoVote);
        std::fs::remove_dir(&tmp).unwrap();
        drop(status);

        // Review r1 N2: a reset that cannot be removed (here a directory) is
        // refused: the record is read as it is.
        let reset = ledger.path().join(LAST_VOTE_RESET_FILE);
        std::fs::create_dir(&reset).unwrap();
        let status = open(4);
        assert_eq!(status.last_pq_vote(&a), LastPqVote::Lost);
        assert_eq!(status.last_pq_vote(&b), LastPqVote::NoVote);
        std::fs::remove_dir(&reset).unwrap();

        // Review r1 M6: at an identity change the record is read again: a
        // newer vote copied in from another instance is used.
        status.save_last_pq_vote(&b, Some(vote(20))).unwrap();
        let copied = std::fs::read(ledger.path().join(LAST_VOTE_FILE)).unwrap();
        status.save_last_pq_vote(&b, Some(vote(10))).unwrap();
        std::fs::write(ledger.path().join(LAST_VOTE_FILE), &copied).unwrap();
        assert_eq!(status.last_pq_vote(&b), LastPqVote::Voted(vote(10)));
        status.reload_last_votes();
        assert_eq!(status.last_pq_vote(&b), LastPqVote::Voted(vote(20)));
        // ... keeping an unused operator reset.
        std::fs::write(&reset, b"").unwrap();
        let status = open(4);
        status.reload_last_votes();
        status.reload_last_votes();
        assert_eq!(status.last_pq_vote(&a), LastPqVote::NoVote);

        // Review r1 M2: a node starting at the genesis root with the gate
        // active there and no record file: an empty record. An unreadable
        // file stays lost; an existing record is kept.
        let genesis_start = |write: Option<&[u8]>| {
            let ledger = tempfile::tempdir().unwrap();
            if let Some(contents) = write {
                std::fs::write(ledger.path().join(LAST_VOTE_FILE), contents).unwrap();
            }
            let status = PqFinalityStatus::with_ledger(ledger.path(), [7; 32], 3);
            status.note_genesis_start(&a);
            (status.last_pq_vote(&a), ledger)
        };
        let (missing, ledger) = genesis_start(None);
        assert_eq!(missing, LastPqVote::NoVote);
        assert!(ledger.path().join(LAST_VOTE_FILE).exists());
        assert_eq!(genesis_start(Some(b"{not json")).0, LastPqVote::Lost);
        let kept = PqFinalityStatus::with_ledger(ledger.path(), [7; 32], 3);
        kept.save_last_pq_vote(&a, Some(vote(4))).unwrap();
        let bytes = std::fs::read(ledger.path().join(LAST_VOTE_FILE)).unwrap();
        assert_eq!(genesis_start(Some(&bytes)).0, LastPqVote::Voted(vote(4)));
        // Without a ledger: nothing to do.
        PqFinalityStatus::default().note_genesis_start(&a);

        // Review r2 S1: a save merges the file on disk (a record copied in
        // while this node runs is not lost), per identity the higher slot.
        let ledger = tempfile::tempdir().unwrap();
        let file = ledger.path().join(LAST_VOTE_FILE);
        let open =
            |shred_version| PqFinalityStatus::with_ledger(ledger.path(), [7; 32], shred_version);
        let status = open(3);
        status.note_gate_activation(&a);
        status.note_gate_activation(&b);
        status.save_last_pq_vote(&b, Some(vote(5))).unwrap();
        let copied = {
            let elsewhere = open(3);
            elsewhere.save_last_pq_vote(&a, Some(vote(30))).unwrap();
            std::fs::read(&file).unwrap()
        };
        std::fs::write(&file, &copied).unwrap();
        status.save_last_pq_vote(&b, Some(vote(6))).unwrap();
        let on_disk = open(3);
        assert_eq!(on_disk.last_pq_vote(&a), LastPqVote::Voted(vote(30)));
        assert_eq!(on_disk.last_pq_vote(&b), LastPqVote::Voted(vote(6)));
        // A newer vote of the saving identity itself on disk: not written
        // (decided on a stale record), the newer one is used from then on.
        on_disk.save_last_pq_vote(&b, Some(vote(40))).unwrap();
        assert!(status.save_last_pq_vote(&b, Some(vote(7))).is_err());
        assert_eq!(status.last_pq_vote(&b), LastPqVote::Voted(vote(40)));
        // An older file copied over a newer record: the reload keeps it.
        let older = std::fs::read(&file).unwrap();
        status.save_last_pq_vote(&a, Some(vote(50))).unwrap();
        std::fs::write(&file, &older).unwrap();
        status.reload_last_votes();
        assert_eq!(status.last_pq_vote(&a), LastPqVote::Voted(vote(50)));
        // The operator reset still wins over the merge.
        std::fs::write(ledger.path().join(LAST_VOTE_RESET_FILE), b"").unwrap();
        let reset = open(3);
        assert_eq!(reset.last_pq_vote(&b), LastPqVote::NoVote);
        assert_eq!(reset.last_pq_vote(&a), LastPqVote::Lost);
        drop(reset);
        // An unreadable file does not stop a save.
        std::fs::write(&file, b"{not json").unwrap();
        status.save_last_pq_vote(&a, Some(vote(51))).unwrap();
        assert_eq!(open(3).last_pq_vote(&a), LastPqVote::Voted(vote(51)));

        // Review r2 N1: the empty-record grant of a new cluster restart is
        // for the identity at the start, not for one set later.
        let restarted = open(4);
        restarted.reload_last_votes();
        assert_eq!(restarted.last_pq_vote(&b), LastPqVote::Lost);
        // Review r2 N2: seeing the gate activate does not turn an unreadable
        // record into an empty one.
        std::fs::write(&file, b"{not json").unwrap();
        let unreadable = open(3);
        unreadable.note_gate_activation(&a);
        assert_eq!(unreadable.last_pq_vote(&a), LastPqVote::Lost);
    }

    /// Review r1 M4: enforcement does not start below a `finalized` slot
    /// already reported while not enforced (a queued root advance), so
    /// `finalized` never moves back; it starts at a later root.
    #[test]
    fn enforcement_never_starts_below_a_reported_finalized() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot| {
            Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let status = PqFinalityStatus::default();
        assert_eq!(status.cap_finalized(10), 10);
        let bank5 = child(&bank0, 5);
        assert!(!status.start_enforcing(&bank5));
        assert!(status.cap_finalized(11) >= 10);
        let bank12 = child(&bank5, 12);
        assert!(status.start_enforcing(&bank12));
        assert_eq!(status.cap_finalized(13), 12);
        // The same during a BLS fallback (it follows the root again).
        assert!(status.enter_bls_fallback(0));
        assert_eq!(status.cap_finalized(30), 30);
        assert!(!status.start_enforcing(&child(&bank12, 20)));
        assert_eq!(status.cap_finalized(31), 31);
        assert!(status.start_enforcing(&child(&bank12, 31)));
        assert_eq!(status.cap_finalized(40), 31);
    }

    /// Review r1 S9: behind a gap only the newest pending banks are held;
    /// the late proof releases every pending checkpoint, `finalized` moves
    /// to the newest.
    #[test]
    fn pending_banks_are_bounded() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let schedule = bank0.epoch_schedule().clone();
        let mut banks = vec![bank0.clone()];
        for epoch in 1..=6 {
            let parent = banks.last().unwrap().clone();
            let slot = schedule.get_first_slot_in_epoch(epoch) + 8;
            banks.push(Arc::new(Bank::new_from_parent(
                parent,
                SlotLeader::default(),
                slot,
            )));
        }
        let status = PqFinalityStatus::with_epoch_rule([7; 32], 3);
        let start = Arc::new(Bank::new_from_parent(
            bank0.clone(),
            SlotLeader::default(),
            schedule.get_first_slot_in_epoch(1) + 1,
        ));
        assert!(status.start_enforcing(&start));
        let checkpoint = |bank: &Arc<Bank>| progress_checkpoint(bank.slot() / 4, bank.slot());
        for bank in &banks[1..] {
            status.on_own_rooted(checkpoint(bank), bank.epoch());
        }
        let certify = |bank: &Arc<Bank>| {
            status.on_own_certified(checkpoint(bank), bank.epoch(), Some(bank.clone()), b"c")
        };
        assert_eq!(certify(&banks[1]).len(), 1);
        // Epoch 2 has no proof; 3 to 6 wait.
        for bank in &banks[3..] {
            assert!(certify(bank).is_empty());
        }
        assert_eq!(
            status.pending_banks.lock().unwrap().len(),
            MAX_PENDING_BANKS
        );
        assert_eq!(certify(&banks[2]).len(), 5);
        assert_eq!(status.finalized_slot(), Some(banks[6].slot()));
    }

    /// SIMD-0772 (owner decision 4): the binding's rooting cap counts from a
    /// checkpoint certified by its own epoch's stake, whatever PQ finality
    /// (two epochs, epoch gaps) says.
    #[test]
    fn rooting_cap_counts_from_consensus_final() {
        let status = PqFinalityStatus::default();
        assert!(status.start_consensus(0, 64));
        status.set_consensus_member(true);
        assert_eq!(status.root_limit(), Some(8 * 64));
        status.record_consensus_final(100);
        assert_eq!(status.pq_finalized_slot(), None);
        assert_eq!(status.root_limit(), Some(100 + 8 * 64));
        status.record_consensus_final(50);
        assert_eq!(status.root_limit(), Some(100 + 8 * 64));
        status.halt();
        status.record_consensus_final(1_000);
        assert_eq!(status.consensus_final_slot(), 100);
    }

    #[test]
    fn epoch_gap_choke_point_and_persistence() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot| {
            Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let epoch_of = |bank: &Bank| bank.epoch_schedule().get_epoch(bank.slot());
        let schedule = bank0.epoch_schedule().clone();
        let first = |epoch| schedule.get_first_slot_in_epoch(epoch);
        let checkpoint_of = |bank: &Bank| progress_checkpoint(bank.slot() / 4, bank.slot());
        let genesis_hash = bank0.genesis_hash().to_bytes();

        // Gate off: never enforced, nothing written.
        let ledger = tempfile::tempdir().unwrap();
        let off = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        let b = child(&bank0, first(1) + 8);
        assert_eq!(
            off.on_own_certified(checkpoint_of(&b), 1, Some(b.clone()), b"c"),
            vec![checkpoint_of(&b)]
        );
        assert_eq!(off.pq_finalized_slot(), Some(b.slot()));
        assert_eq!(off.cap_finalized(1_000), 1_000);
        assert!(off.epoch_progress().is_none());
        assert!(!ledger.path().join(EPOCH_PROGRESS_FILE).exists());
        assert!(!ledger.path().join(EPOCH_CERTIFICATES_DIR).exists());

        // Enforced from a root in epoch 1.
        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        let start = child(&bank0, first(1) + 1);
        assert!(status.start_enforcing(&start));
        assert!(ledger.path().join(EPOCH_PROGRESS_FILE).exists());
        let in_1 = child(&start, first(1) + 8);
        let in_2 = child(&in_1, first(2) + 8);
        let in_3 = child(&in_2, first(3) + 8);
        for bank in [&in_1, &in_2, &in_3] {
            status.on_own_rooted(checkpoint_of(bank), epoch_of(bank));
        }
        let certify = |bank: &Arc<Bank>, certificate: &[u8]| {
            status.on_own_certified(
                checkpoint_of(bank),
                epoch_of(bank),
                Some(bank.clone()),
                certificate,
            )
        };
        assert_eq!(certify(&in_1, b"\x03one"), vec![checkpoint_of(&in_1)]);
        assert_eq!(status.cap_finalized(u64::MAX), in_1.slot());
        // Epoch 3 is certified while epoch 2 has no proof: nothing moves.
        assert!(certify(&in_3, b"\x03three").is_empty());
        assert_eq!(status.cap_finalized(u64::MAX), in_1.slot());
        assert_eq!(status.pq_finalized_slot(), Some(in_1.slot()));
        assert_eq!(status.oldest_gap(I), Some((2, Some(checkpoint_of(&in_2)))));
        assert_eq!(
            status.unproven_intervals(I),
            vec![checkpoint_of(&in_2).interval_index]
        );
        let latest = ledger.path().join(LATEST_CERTIFICATE_FILE);
        assert_eq!(std::fs::read(&latest).unwrap(), b"\x03one");
        // One certificate per proven epoch is kept.
        assert_eq!(
            status.epoch_certificate(3).as_deref(),
            Some(&b"\x03three"[..])
        );

        // Restart now (the gap still open): the saved progress comes back,
        // `finalized` stays at the saved slot without its bank.
        let restarted = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert!(restarted.is_enforced());
        assert_eq!(restarted.finalized_slot(), Some(in_1.slot()));
        assert_eq!(restarted.finalized_unavailable(), Some(in_1.slot()));
        assert!(restarted.finalized_bank().is_none());
        assert_eq!(restarted.cap_finalized(u64::MAX), in_1.slot());
        assert_eq!(restarted.pq_finalized_slot(), Some(in_1.slot()));
        assert_eq!(restarted.epoch_progress(), status.epoch_progress());
        assert_eq!(
            restarted.epoch_certificate(3).as_deref(),
            Some(&b"\x03three"[..])
        );
        // A new root does not move it (already enforced).
        assert!(!restarted.start_enforcing(&in_3));
        assert_eq!(restarted.cap_finalized(u64::MAX), in_1.slot());
        // Another cluster restart (shred version): not restored.
        let other = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 4);
        assert!(!other.is_enforced());
        drop(other);

        // The late proof for epoch 2: 2 and then 3 are PQ-final.
        assert_eq!(
            certify(&in_2, b"\x03two"),
            vec![checkpoint_of(&in_2), checkpoint_of(&in_3)]
        );
        assert_eq!(status.cap_finalized(u64::MAX), in_3.slot());
        assert_eq!(status.pq_finalized_slot(), Some(in_3.slot()));
        assert_eq!(std::fs::read(&latest).unwrap(), b"\x03three");
        assert_eq!(status.oldest_gap(I), None);
        // The restarted node, given the same proof, follows too (epoch 3's
        // proof was saved): its saved slot is left for the bank. Epoch 3's
        // bank was in the other process, so `finalized` moves to epoch 2's
        // and the PQ-finalized slot to epoch 3's checkpoint.
        assert_eq!(
            restarted.on_own_certified(checkpoint_of(&in_2), 2, Some(in_2.clone()), b"\x03two"),
            vec![checkpoint_of(&in_2), checkpoint_of(&in_3)]
        );
        assert_eq!(restarted.finalized_unavailable(), None);
        assert_eq!(restarted.finalized_slot(), Some(in_2.slot()));
        assert_eq!(restarted.pq_finalized_slot(), Some(in_3.slot()));
        // Review r1 S2: the restart did not delete older epochs'
        // certificates; N6: an older checkpoint's certificate does not
        // replace the one on disk.
        assert_eq!(
            restarted.epoch_certificate(1).as_deref(),
            Some(&b"\x03one"[..])
        );
        let mut older = vec![0u8; 17];
        older[0] = CERTIFICATE_VERSION;
        older[9..17].copy_from_slice(&(in_3.slot() - 1).to_le_bytes());
        let mut newer =
            std::fs::read(ledger.path().join(EPOCH_CERTIFICATES_DIR).join("3.bin")).unwrap();
        newer.resize(17, 0);
        newer[9..17].copy_from_slice(&in_3.slot().to_le_bytes());
        std::fs::write(
            ledger.path().join(EPOCH_CERTIFICATES_DIR).join("3.bin"),
            &newer,
        )
        .unwrap();
        let fresh = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        fresh.keep_epoch_certificate(3, in_3.slot() - 1, &older);
        assert_eq!(fresh.epoch_certificate(3), Some(newer));
        // Pruned by distance from the newest epoch.
        fresh.keep_epoch_certificate(1 + MAX_EPOCH_CERTIFICATES as Epoch, 1, &older);
        assert_eq!(fresh.epoch_certificate(1), None);
        assert!(fresh.epoch_certificate(2).is_some());

        // Halted: nothing moves.
        assert!(status.halt());
        let in_4 = child(&in_3, first(4) + 8);
        assert!(certify(&in_4, b"four").is_empty());

        // Gate off again: the progress and its files go.
        status.stop_enforcing();
        assert!(!ledger.path().join(EPOCH_PROGRESS_FILE).exists());
        assert!(!ledger.path().join(EPOCH_CERTIFICATES_DIR).exists());
        assert!(status.epoch_progress().is_none());
    }

    /// A certificate of another version (from before an upgrade) left in the
    /// ledger directory is not used: not returned, not written as the latest
    /// when a gap is released, and no obstacle to a new certificate, even of
    /// an older checkpoint.
    #[test]
    fn certificates_of_another_version_on_disk_are_ignored() {
        use x1_mldsa_pq::finality::{CHECKPOINT_VERSION, Checkpoint, CheckpointCertificate};
        assert_eq!(CERTIFICATE_VERSION, CHECKPOINT_VERSION);
        let encoded = |slot| {
            CheckpointCertificate {
                checkpoint: Checkpoint {
                    interval_index: slot / I,
                    slot,
                    block_id: [1; 32],
                    bank_hash: [2; 32],
                },
                signatures: vec![],
            }
            .encode()
        };
        let version_2 = |slot| {
            let mut encoded = encoded(slot);
            encoded[0] = 2;
            encoded
        };
        assert_eq!(certificate_slot(&encoded(77)), Some(77));
        assert_eq!(certificate_slot(&version_2(77)), None);
        assert_eq!(certificate_slot(&[]), None);

        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let schedule = bank0.epoch_schedule().clone();
        let genesis_hash = bank0.genesis_hash().to_bytes();
        let first = |epoch| schedule.get_first_slot_in_epoch(epoch);
        let start = Arc::new(Bank::new_from_parent(
            bank0,
            SlotLeader::default(),
            first(1) + 1,
        ));
        let slot_in = |epoch| first(epoch) + 8;
        let checkpoint_in = |epoch| progress_checkpoint(slot_in(epoch) / I, slot_in(epoch));
        let certify = |status: &PqFinalityStatus, epoch| {
            status.on_own_certified(checkpoint_in(epoch), epoch, None, &encoded(slot_in(epoch)))
        };

        // Epoch 1 proven, 3 waiting behind the gap of 2; then an upgrade:
        // the files are the old version's.
        let ledger = tempfile::tempdir().unwrap();
        let file = |epoch: Epoch| {
            ledger
                .path()
                .join(EPOCH_CERTIFICATES_DIR)
                .join(format!("{epoch}.bin"))
        };
        let latest = ledger.path().join(LATEST_CERTIFICATE_FILE);
        let before = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert!(before.start_enforcing(&start));
        for epoch in 1..=3 {
            before.on_own_rooted(checkpoint_in(epoch), epoch);
        }
        assert_eq!(certify(&before, 1), vec![checkpoint_in(1)]);
        assert!(certify(&before, 3).is_empty());
        assert_eq!(before.epoch_certificate(3), Some(encoded(slot_in(3))));
        drop(before);
        for epoch in [1, 3] {
            std::fs::write(file(epoch), version_2(slot_in(epoch))).unwrap();
        }

        let status = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 3);
        assert_eq!(status.epoch_certificate(1), None);
        assert_eq!(status.epoch_certificate(3), None);
        // The gap is filled: 2 and 3 are PQ-final, and the certificate served
        // is epoch 2's, not the old one of epoch 3.
        assert_eq!(
            certify(&status, 2),
            vec![checkpoint_in(2), checkpoint_in(3)]
        );
        assert_eq!(status.pq_finalized_slot(), Some(slot_in(3)));
        assert_eq!(std::fs::read(&latest).unwrap(), encoded(slot_in(2)));
        // A new certificate replaces the old file, although that one names a
        // later checkpoint.
        let new = encoded(slot_in(3) - 1);
        status.keep_epoch_certificate(3, slot_in(3) - 1, &new);
        assert_eq!(status.epoch_certificate(3).as_ref(), Some(&new));
        assert_eq!(std::fs::read(file(3)).unwrap(), new);
    }

    /// Review 3 S1: the first halt writes the ledger's halt marker, and the
    /// validator start check refuses while it exists.
    #[test]
    fn halt_is_persisted_and_refuses_restart() {
        let ledger = tempfile::tempdir().unwrap();
        assert_eq!(check_halt_marker(ledger.path()), Ok(()));
        let pq = PqFinalityStatus::with_halt_marker(halt_marker_path(ledger.path()));
        assert!(pq.record_pq_final(900));
        assert!(pq.halt_with_reason("certified checkpoint is not the rooted one"));
        let contents = std::fs::read_to_string(halt_marker_path(ledger.path())).unwrap();
        assert!(contents.contains("certified checkpoint is not the rooted one"));
        // S4: written through a synced temporary file, none left behind.
        assert!(
            !halt_marker_path(ledger.path())
                .with_extension("tmp")
                .exists()
        );
        assert!(contents.contains("pq_finalized_slot: Some(900)"));
        assert!(!pq.halt_with_reason("again"));
        let err = check_halt_marker(ledger.path()).unwrap_err();
        assert!(err.contains("certified checkpoint is not the rooted one"));
        assert!(err.contains(HALT_MARKER_FILE));
        // The operator's action: deleting the marker.
        std::fs::remove_file(halt_marker_path(ledger.path())).unwrap();
        assert_eq!(check_halt_marker(ledger.path()), Ok(()));
    }
}
