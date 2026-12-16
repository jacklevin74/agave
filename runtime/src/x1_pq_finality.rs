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
//!   does not descend from the newest certified checkpoint;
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

pub use solana_accounts_db::accounts_db::CleanRootPin;
use {
    crate::{bank::Bank, bank_forks::BankForks},
    log::{error, warn},
    solana_clock::Slot,
    std::{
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
}

impl PqFinalityStatus {
    /// A status whose first halt writes `marker` (see [`check_halt_marker`]).
    pub fn with_halt_marker(marker: PathBuf) -> Self {
        Self {
            halt_marker: Some(marker),
            ..Self::default()
        }
    }

    /// The ledger directory (the halt marker's), if this status has one.
    fn ledger_dir(&self) -> Option<&Path> {
        self.halt_marker.as_deref().and_then(Path::parent)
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

    /// While enforced: the slot `finalized` stands at.
    pub fn finalized_slot(&self) -> Option<Slot> {
        self.finalized_bank().map(|bank| bank.slot())
    }

    /// The `finalized` slot to report once `root` is rooted: `root` while
    /// not enforced; otherwise the finalized bank's slot (never above
    /// `root`).
    pub fn cap_finalized(&self, root: Slot) -> Slot {
        self.finalized_slot()
            .map_or(root, |finalized| finalized.min(root))
    }

    /// Start (or keep) enforcing. The first time, `finalized` starts at
    /// `root_bank`, which must be the current root (its account state is
    /// then still complete and is pinned). Returns whether enforcement
    /// started now.
    pub fn start_enforcing(&self, root_bank: &Arc<Bank>) -> bool {
        if self.is_enforced() {
            return false;
        }
        let mut finalized_bank = self.finalized_bank.write().unwrap();
        if finalized_bank.is_none() {
            *finalized_bank = Some(root_bank.clone());
            *self.state_pin.lock().unwrap() = pin_state(root_bank);
        }
        self.enforced.store(true, Ordering::Release);
        true
    }

    /// Stop enforcing (the gate is no longer active): `finalized` follows
    /// the root again, and cleaning is no longer held.
    pub fn stop_enforcing(&self) {
        self.enforced.store(false, Ordering::Release);
        self.remove_latest_certificate();
        *self.finalized_bank.write().unwrap() = None;
        *self.state_pin.lock().unwrap() = None;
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
        if finalized_bank
            .as_ref()
            .is_some_and(|held| held.slot() >= bank.slot())
        {
            return false;
        }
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
            if let Err(err) = std::fs::write(marker, contents) {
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
        let base = self
            .pq_finalized_slot()
            .unwrap_or_default()
            .max(self.consensus_base_slot.load(Ordering::Acquire));
        let interval = self.consensus_interval.load(Ordering::Acquire);
        Some(base.saturating_add(MAX_ROOT_INTERVALS_PAST_PQ_FINAL.saturating_mul(interval)))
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
                // must not be applied to this ancestor alone (fable r1 M1).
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

    /// PR4 first-slot, fable r1 M1: the walk applies one certified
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

    /// PR4 first-slot, fable r2 S1: a block the caller names as rejected is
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
        assert_eq!(pq.cap_finalized(10), 10);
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
