use {
    crate::{
        commitment::CommitmentAggregationData,
        common::nonblocking_send,
        vote_history::{VoteHistory, VoteHistoryError},
        vote_history_storage::{SavedVoteHistory, SavedVoteHistoryVersions, VoteHistoryStorage},
        voting_service::BLSOp,
    },
    agave_bls_sigverify::{
        metric_types::ConsensusMetricsEventSender,
        rewards::{RewardInput, rewards_wants_vote},
    },
    agave_votor_messages::{
        consensus_message::{BLS_KEYPAIR_DERIVE_SEED, VoteMessage},
        vote::Vote,
        wire::get_vote_payload_to_sign,
    },
    crossbeam_channel::{Sender, TrySendError},
    solana_bls_signatures::{BlsError, keypair::Keypair as BLSKeypair},
    solana_clock::{Epoch, Slot},
    solana_gossip::cluster_info::ClusterInfo,
    solana_keypair::Keypair,
    solana_ledger::leader_schedule_cache::LeaderScheduleCache,
    solana_pubkey::Pubkey,
    solana_runtime::{bank::Bank, bank_forks::SharableBanks, epoch_stakes::BLSPubkeyStakeEntry},
    solana_signer::Signer,
    solana_streamer::{evicting_sender::EvictingSender, streamer::ChannelSend},
    solana_transaction::Transaction,
    std::{
        collections::{HashMap, hash_map::Entry},
        sync::{Arc, RwLock},
    },
    thiserror::Error,
};

#[derive(Debug)]
pub enum GenerateVoteTxResult {
    // The following are transient errors
    // non voting validator, not eligible for refresh
    // until authorized keypair is overridden
    NonVoting,
    // hot spare validator, not eligible for refresh
    // until set identity is invoked
    HotSpare,
    // The hash verification at startup has not completed
    WaitForStartupVerification,
    // Wait to vote slot is not reached
    WaitToVoteSlot(Slot),
    // no rank found, this can happen if the validator
    // is not staked in the current epoch, but it may
    // still be staked in future or past epochs, so this
    // is considered a transient error
    NoRankFound,

    // The following are misconfiguration errors
    // The authorized voter for the given pubkey and Epoch does not exist
    NoAuthorizedVoter(Pubkey, Epoch),
    // The vote account associated with given pubkey does not exist
    VoteAccountNotFound(Pubkey),

    // The following are the successful cases
    // Generated a vote transaction
    Tx(Transaction),
    // Generated a VoteMessage
    Vote(VoteMessage),
}

impl GenerateVoteTxResult {
    pub fn is_non_voting(&self) -> bool {
        matches!(self, Self::NonVoting)
    }

    pub fn is_hot_spare(&self) -> bool {
        matches!(self, Self::HotSpare)
    }

    pub fn is_invalid_config(&self) -> bool {
        match self {
            Self::NoAuthorizedVoter(_, _) | Self::VoteAccountNotFound(_) => true,
            Self::NonVoting
            | Self::HotSpare
            | Self::WaitForStartupVerification
            | Self::WaitToVoteSlot(_)
            | Self::NoRankFound => false,
            Self::Tx(_) | Self::Vote(_) => false,
        }
    }

    pub fn is_transient_error(&self) -> bool {
        match self {
            Self::NoAuthorizedVoter(_, _) | Self::VoteAccountNotFound(_) => false,
            Self::NonVoting
            | Self::HotSpare
            | Self::WaitForStartupVerification
            | Self::WaitToVoteSlot(_)
            | Self::NoRankFound => true,
            Self::Tx(_) | Self::Vote(_) => false,
        }
    }
}

#[derive(Debug, Error)]
pub enum VoteError {
    #[error("Unable to generate bls vote message, transient error: {0:?}")]
    TransientError(Box<GenerateVoteTxResult>),
    #[error("Unable to generate bls vote message, configuration error: {0:?}")]
    InvalidConfig(Box<GenerateVoteTxResult>),
    #[error("Channel \"{0}\" disconnected")]
    ChannelDisconnected(&'static str),
    #[error("Saved vote history error {0}")]
    SavedVoteHistoryError(#[from] VoteHistoryError),
}

/// Context required to construct vote transactions
pub(crate) struct VotingContext {
    pub(crate) cluster_info: Arc<ClusterInfo>,
    pub(crate) leader_schedule: Arc<LeaderScheduleCache>,
    pub(crate) vote_history: VoteHistory,
    pub(crate) vote_account_pubkey: Pubkey,
    pub(crate) identity_keypair: Arc<Keypair>,
    pub(crate) authorized_voter_keypairs: Arc<RwLock<Vec<Arc<Keypair>>>>,
    pub(crate) vote_history_storage: Arc<dyn VoteHistoryStorage>,
    // The BLS keypair should always change with authorized_voter_keypairs.
    pub(crate) derived_bls_keypairs: HashMap<Pubkey, Arc<BLSKeypair>>,
    /// X1 (gap 3, NC6): the configured BLS keypairs, shared with admin RPC.
    pub(crate) configured_bls_keypairs: SharedBlsKeypairs,
    pub(crate) own_vote_sender: EvictingSender<VoteMessage>,
    pub(crate) own_reward_sender: Sender<RewardInput>,
    pub(crate) bls_sender: Sender<BLSOp>,
    pub(crate) commitment_sender: Sender<CommitmentAggregationData>,
    pub(crate) wait_to_vote_slot: Option<u64>,
    pub(crate) sharable_banks: SharableBanks,
    pub(crate) consensus_metrics_sender: ConsensusMetricsEventSender,
    /// SIGAUDIT GD1: the ML-DSA finality status; under the consensus binding
    /// (`enable_mldsa_checkpoint_consensus`) a halt stops every vote, and
    /// fork choice and rooting follow the newest certified checkpoint.
    pub(crate) x1_pq_finality: Option<Arc<solana_runtime::x1_pq_finality::PqFinalityStatus>>,
}

impl VotingContext {
    /// SIGAUDIT GD1: PQ finality halted under the consensus binding: no vote
    /// of any kind (none recorded in vote history either).
    pub(crate) fn x1_voting_halted(&self) -> bool {
        self.x1_pq_finality
            .as_ref()
            .is_some_and(|status| !status.voting_allowed())
    }

    /// SIGAUDIT GD1: whether `bank` may be voted on (descends from the
    /// newest certified checkpoint under the binding).
    pub(crate) fn x1_admits_block(&self, bank: &solana_runtime::bank::Bank) -> bool {
        self.x1_pq_finality
            .as_ref()
            .is_none_or(|status| status.admits_block(bank))
    }

    /// SIGAUDIT GD1, Review 15 S4: whether the block (`slot`, `block_id`)
    /// may be notarized (any notarize vote, fallback included).
    pub(crate) fn x1_admits(&self, block: &agave_votor_messages::consensus_message::Block) -> bool {
        self.x1_pq_finality
            .as_ref()
            .is_none_or(|status| status.admits(block.slot, block.block_id.as_bytes()))
    }

    /// X1 (PR4 first-slot SafeToNotar): [`Self::x1_admits`] for the
    /// notarize-fallback vote, deciding from the block's committed ancestry
    /// when its bank is not held (`PqFinalityStatus::admits_by_ancestry`).
    /// A block's parent is read from its full copy in `blockstore` (either
    /// column) whose double merkle root is the block id: the parent is a
    /// leaf of that root, so it is the parent the voted-on block id commits
    /// to. A block not full there, or without a parent block id, leaves the
    /// chain undecided (not admitted).
    pub(crate) fn x1_admits_by_ancestry(
        &self,
        block: &agave_votor_messages::consensus_message::Block,
        blockstore: &solana_ledger::blockstore::Blockstore,
    ) -> bool {
        self.x1_pq_finality.as_ref().is_none_or(|status| {
            status.admits_by_ancestry_rejecting(
                block.slot,
                block.block_id.as_bytes(),
                |slot, block_id| x1_committed_parent(blockstore, slot, block_id),
                |slot, block_id| x1_rejected(blockstore, slot, block_id),
            )
        })
    }

    /// SIGAUDIT GD1: whether `bank` may be rooted (not while halted, not past
    /// the cap, only on the newest certified checkpoint's chain), with the
    /// current root `root` (`PqFinalityStatus::root_check_with`). PR4 e2e
    /// M2: a candidate past the cap is `PastLimit` while the cap is
    /// released. `lookup` finds a bank by slot (the caller holds the bank
    /// forks lock).
    pub(crate) fn x1_root_check(
        &self,
        bank: &solana_runtime::bank::Bank,
        root: solana_clock::Slot,
        lookup: impl FnOnce(solana_clock::Slot) -> Option<Arc<solana_runtime::bank::Bank>>,
    ) -> solana_runtime::x1_pq_finality::RootCheck {
        self.x1_pq_finality.as_ref().map_or(
            solana_runtime::x1_pq_finality::RootCheck::Allowed,
            |status| status.root_check_with(bank, root, lookup),
        )
    }
}

/// X1 (PR4 first-slot SafeToNotar): the parent (slot, block id) that the
/// block (`slot`, `block_id`) commits to: from the slot meta of its full copy
/// in `blockstore` (original or alternate column) whose double merkle root is
/// `block_id`. The root's last leaf hashes that parent, so the link is fixed
/// by the block id. `None` if no full copy with that root is held, the parent
/// block id is not set (a block without a header), or on a blockstore error.
pub fn x1_committed_parent(
    blockstore: &solana_ledger::blockstore::Blockstore,
    slot: Slot,
    block_id: &[u8; 32],
) -> Option<(Slot, [u8; 32])> {
    let (slot_meta, _location) = blockstore
        .get_slot_meta_for_block_id(slot, solana_hash::Hash::new_from_array(*block_id))
        .ok()
        .flatten()?;
    let parent_slot = slot_meta.parent_slot?;
    (slot_meta.parent_block_id != solana_hash::Hash::default())
        .then(|| (parent_slot, slot_meta.parent_block_id.to_bytes()))
}

/// X1 (PR4 first-slot, review r1 S1 and r2 S1-S2): whether this node's
/// replay rejected the block (`slot`, `block_id`): the slot is marked dead
/// and its original-column copy (the one replay works on) has that double
/// merkle root. Covers a rejection before the bank's block id is set (an
/// invalid or missing ML-DSA slot signature) and after it (a bank hash
/// mismatch, whose bank stays held). The ancestry walk admits neither such a
/// block nor one built on it.
///
/// Best effort, as "dead" does not always mean "replay rejected this block":
/// * the refusal is lost once replay clears the dead flag: when it switches
///   to another version of the slot (the rejected block moves to the
///   alternate column), and also for the same block when a ParentReady names
///   it or a descendant (the cluster certified that chain; the block is
///   admitted until replay rejects it again), or if a switch lands between
///   the two reads here. The race also works the other way: the version just
///   switched in can be refused once on the old version's dead flag; it
///   stays held and the next retry tick admits it;
/// * insertion also marks a slot dead for a conflicting shred while it is
///   not full; if the slot then fills with the block, it is refused although
///   replay never saw it (as before the ancestry walk), until its
///   certificate or the root;
/// * a block that is full but not yet replayed is admitted: the refusal
///   applies only once replay has marked it dead.
pub(crate) fn x1_rejected(
    blockstore: &solana_ledger::blockstore::Blockstore,
    slot: Slot,
    block_id: &[u8; 32],
) -> bool {
    blockstore.is_dead(slot)
        && blockstore
            .get_double_merkle_root(
                slot,
                solana_ledger::blockstore_meta::BlockLocation::Original,
            )
            .ok()
            .flatten()
            .is_some_and(|root| root.to_bytes() == *block_id)
}

/// X1 (gap 3 of `docs/x1-pq`): the key under which a BLS keypair loaded
/// from a file (`--authorized-voter-bls-keypair`) is kept in the BLS keypair
/// map, next to the keypairs derived from authorized voters (keyed by the
/// voter's pubkey). SHA-256 of a domain tag and the BLS public key, so it
/// never collides with a voter pubkey.
pub fn configured_bls_keypair_key(bls_keypair: &BLSKeypair) -> Pubkey {
    Pubkey::new_from_array(
        solana_sha256_hasher::hashv(&[
            b"x1-configured-bls-keypair",
            &bls_keypair.public.to_bytes_compressed(),
        ])
        .to_bytes(),
    )
}

/// X1 (gap 3, SIGAUDIT NC6): the BLS keypairs loaded from files
/// (`--authorized-voter-bls-keypair`, admin RPC `addAuthorizedVoterBls`),
/// shared so that one added at run time is used from the next vote on.
pub type SharedBlsKeypairs = Arc<RwLock<Vec<Arc<BLSKeypair>>>>;

/// X1 (NC6): add the configured keypairs not yet in `derived_bls_keypairs`
/// (under [`configured_bls_keypair_key`]).
pub fn sync_configured_bls_keypairs(
    configured: &[Arc<BLSKeypair>],
    derived_bls_keypairs: &mut HashMap<Pubkey, Arc<BLSKeypair>>,
) {
    for keypair in configured {
        derived_bls_keypairs
            .entry(configured_bls_keypair_key(keypair))
            .or_insert_with(|| keypair.clone());
    }
}

/// X1 SIGAUDIT GD8: slot of the last warning about voting with a derived
/// BLS key (one warning per [`DERIVED_BLS_WARN_INTERVAL_SLOTS`]).
static LAST_DERIVED_BLS_WARNING: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
const DERIVED_BLS_WARN_INTERVAL_SLOTS: u64 = 1_000;

/// X1 SIGAUDIT GD8: whether this cluster runs the PQ gates (so a BLS key
/// derived from the Ed25519 voter key is the weak link), and whether
/// `require_standalone_bls_vote_key` refuses voting with one.
fn derived_bls_policy(bank: &Bank) -> (bool, bool) {
    let pq = bank
        .feature_set
        .is_active(&agave_feature_set::enable_mldsa_identity_anchor::id());
    let refuse = bank
        .feature_set
        .is_active(&agave_feature_set::require_standalone_bls_vote_key::id());
    (pq, refuse)
}

/// X1 (gap 3): a BLS keypair map seeded with the configured BLS keypairs
/// (independent of any Ed25519 key). [`generate_vote_tx`] signs with a
/// configured keypair whose public key is the vote account's on-chain BLS
/// key before it derives one from an authorized voter.
pub fn bls_keypairs_with_configured(
    configured: &[Arc<BLSKeypair>],
) -> HashMap<Pubkey, Arc<BLSKeypair>> {
    configured
        .iter()
        .map(|keypair| (configured_bls_keypair_key(keypair), keypair.clone()))
        .collect()
}

fn get_or_insert_bls_keypair(
    derived_bls_keypairs: &mut HashMap<Pubkey, Arc<BLSKeypair>>,
    authorized_voter_keypair: &Keypair,
) -> Result<Arc<BLSKeypair>, BlsError> {
    let pubkey = authorized_voter_keypair.pubkey();
    match derived_bls_keypairs.entry(pubkey) {
        Entry::Occupied(e) => Ok(e.get().clone()),
        Entry::Vacant(e) => {
            let bls_keypair = Arc::new(BLSKeypair::derive_from_signer(
                authorized_voter_keypair,
                BLS_KEYPAIR_DERIVE_SEED,
            )?);
            e.insert(bls_keypair.clone());
            Ok(bls_keypair)
        }
    }
}

pub fn generate_vote_tx(
    vote: Vote,
    bank: &Bank,
    vote_account_pubkey: Pubkey,
    shred_version: u16,
    identity_keypair: &Keypair,
    authorized_voter_keypairs: &RwLock<Vec<Arc<Keypair>>>,
    wait_to_vote_slot: Option<u64>,
    derived_bls_keypairs: &mut HashMap<Pubkey, Arc<BLSKeypair>>,
) -> GenerateVoteTxResult {
    if authorized_voter_keypairs.read().unwrap().is_empty() {
        return GenerateVoteTxResult::NonVoting;
    }
    if bank.get_vote_account(&vote_account_pubkey).is_none() {
        return GenerateVoteTxResult::VoteAccountNotFound(vote_account_pubkey);
    }
    if let Some(slot) = wait_to_vote_slot
        && vote.slot() < slot
    {
        return GenerateVoteTxResult::WaitToVoteSlot(slot);
    }

    let rank_map = bank
        .get_rank_map(vote.slot())
        .unwrap_or_else(|| panic!("could not find rank map for slot {}", vote.slot()));

    let Some(&my_rank) = rank_map.get_rank_for_vote_pubkey(&vote_account_pubkey) else {
        return GenerateVoteTxResult::NoRankFound;
    };
    let BLSPubkeyStakeEntry {
        vote_account_pubkey: expected_vote_pubkey,
        node_pubkey: expected_node_pubkey,
        bls_pubkey: expected_bls_pubkey,
        stake,
    } = rank_map
        .get_pubkey_stake_entry(my_rank as usize)
        .expect("rank-map index should be valid");

    if expected_vote_pubkey != &vote_account_pubkey {
        warn!(
            "Rank-map vote pubkey mismatch: rank={my_rank}; expected={vote_account_pubkey}; \
             got={expected_vote_pubkey}",
        );
        return GenerateVoteTxResult::VoteAccountNotFound(vote_account_pubkey);
    }
    if expected_node_pubkey != &identity_keypair.pubkey() {
        warn!(
            "Rank-map node pubkey mismatch: rank={my_rank}; expected={expected_node_pubkey}; \
             got={}",
            identity_keypair.pubkey(),
        );
        return GenerateVoteTxResult::HotSpare;
    }

    // X1 (gap 3): a *configured* keypair (loaded from a file, stored under
    // `configured_bls_keypair_key`) that matches the on-chain BLS key; else
    // derive one from the current authorized voters, exactly as upstream. A
    // keypair derived earlier from a voter that has since been removed is
    // never used (it is stored under that voter's pubkey).
    let held = derived_bls_keypairs
        .iter()
        .find(|(key, keypair)| {
            &keypair.public == expected_bls_pubkey && **key == configured_bls_keypair_key(keypair)
        })
        .map(|(_, keypair)| keypair.clone());
    // Derive from the current authorized voters: the key itself if nothing
    // is configured, and (Review 16 S8) to tell whether a configured key is
    // really standalone: a file holding the key derived from a current
    // voter is no better than the derivation.
    let derived =
        authorized_voter_keypairs
            .read()
            .unwrap()
            .iter()
            .find_map(|authorized_voter_keypair| {
                let bls_keypair =
                    get_or_insert_bls_keypair(derived_bls_keypairs, authorized_voter_keypair)
                        .unwrap_or_else(|e| panic!("Failed to derive my own BLS keypair: {e}"));
                (&bls_keypair.public == expected_bls_pubkey).then_some(bls_keypair)
            });
    let mut derived_refused = false;
    let Some(bls_keypair) = (match (held, derived) {
        (Some(held), None) => Some(held),
        (None, None) => None,
        (held, Some(derived)) => {
            let derived = held.unwrap_or(derived);
            // X1 SIGAUDIT GD8: the on-chain BLS key is the one derived from an
            // Ed25519 voter key: whoever forges that key has this one too.
            let (pq, refuse) = derived_bls_policy(bank);
            let slot = vote.slot();
            let last = LAST_DERIVED_BLS_WARNING.load(std::sync::atomic::Ordering::Relaxed);
            if (pq || refuse)
                && (last == 0 || slot.saturating_sub(last) >= DERIVED_BLS_WARN_INTERVAL_SLOTS)
            {
                LAST_DERIVED_BLS_WARNING.store(slot.max(1), std::sync::atomic::Ordering::Relaxed);
                if refuse {
                    error!(
                        "vote account {vote_account_pubkey}: the on-chain BLS key is derived from \
                         an Ed25519 voter key and require_standalone_bls_vote_key is active: not \
                         voting (register a standalone key: mldsa-cli bls keygen, vote \
                         authorize-bls, --authorized-voter-bls-keypair)"
                    );
                } else {
                    warn!(
                        "vote account {vote_account_pubkey}: voting with a BLS key derived from \
                         an Ed25519 voter key on a cluster with the ML-DSA gates on (SIGAUDIT \
                         GD8); register a standalone key (mldsa-cli bls keygen, vote \
                         authorize-bls, --authorized-voter-bls-keypair)"
                    );
                }
                solana_metrics::datapoint_warn!(
                    "x1-derived-bls-vote-key",
                    ("vote_account", vote_account_pubkey.to_string(), String),
                    ("refused", refuse, bool),
                );
            }
            if refuse {
                derived_refused = true;
                None
            } else {
                Some(derived)
            }
        }
    }) else {
        if derived_refused {
            return GenerateVoteTxResult::NonVoting;
        }
        warn!(
            "No authorized voter keypair matches rank-map BLS key for vote account \
             {vote_account_pubkey}. Unable to vote"
        );
        return GenerateVoteTxResult::NonVoting;
    };

    let vote_payload_to_sign = get_vote_payload_to_sign(vote, shred_version);
    GenerateVoteTxResult::Vote(VoteMessage {
        vote,
        signature: bls_keypair.sign(&vote_payload_to_sign).into(),
        rank: my_rank,
        stake: *stake,
    })
}

/// Creates a vote message from `vote`, respecting `context.wait_to_vote_slot` only if `respect_wait_to_vote` is true
fn create_vote_message(
    vote: Vote,
    context: &mut VotingContext,
    respect_wait_to_vote: bool,
) -> Result<VoteMessage, VoteError> {
    let bank = context.sharable_banks.root();
    let wait_to_vote_slot = if respect_wait_to_vote {
        context.wait_to_vote_slot
    } else {
        None
    };
    sync_configured_bls_keypairs(
        &context.configured_bls_keypairs.read().unwrap(),
        &mut context.derived_bls_keypairs,
    );
    match generate_vote_tx(
        vote,
        &bank,
        context.vote_account_pubkey,
        context.cluster_info.my_shred_version(),
        &context.identity_keypair,
        &context.authorized_voter_keypairs,
        wait_to_vote_slot,
        &mut context.derived_bls_keypairs,
    ) {
        GenerateVoteTxResult::Vote(vote_msg) => Ok(vote_msg),
        e => {
            if e.is_transient_error() {
                Err(VoteError::TransientError(Box::new(e)))
            } else {
                Err(VoteError::InvalidConfig(Box::new(e)))
            }
        }
    }
}

fn handle_skippable_vote_error(err: VoteError, action: &str) -> Result<(), VoteError> {
    match err {
        VoteError::InvalidConfig(e) => {
            warn!("Failed to {action}: {e:?}");
            // These are not fatal errors, just skip the vote for now. But they are
            // misconfigurations that should be warned about.
            Ok(())
        }
        VoteError::TransientError(e) => {
            info!("Failed to {action}: {e:?}");
            // These are transient errors, just skip the vote for now.
            Ok(())
        }
        e => Err(e),
    }
}

/// Build a normal push-vote BLS op.
///
/// This updates vote history, sends the vote to the certificate pool and reward service for
/// ingestion, and saves vote history for persistence.
pub(crate) fn insert_vote_and_create_bls_message(
    vote: Vote,
    context: &mut VotingContext,
) -> Result<Option<BLSOp>, VoteError> {
    if context.x1_voting_halted() {
        warn!(
            "{}: X1 PQ finality halted, not voting {vote:?}",
            context.cluster_info.id()
        );
        return Ok(None);
    }
    // Update and save the vote history
    context.vote_history.add_vote(vote);

    let Some(vote_msg) =
        create_and_send_own_vote_message(vote, context, /* respect_wait_to_vote */ true)?
    else {
        return Ok(None);
    };

    let saved_vote_history =
        SavedVoteHistory::new(&context.vote_history, &context.identity_keypair)?;
    context
        .vote_history_storage
        .store(&SavedVoteHistoryVersions::from(saved_vote_history))?;

    // Return vote for sending
    Ok(Some(BLSOp::PushVote {
        vote: Arc::new(vote_msg),
    }))
}

pub(crate) fn create_and_send_own_vote_message(
    vote: Vote,
    context: &mut VotingContext,
    respect_wait_to_vote: bool,
) -> Result<Option<VoteMessage>, VoteError> {
    if context.x1_voting_halted() {
        return Ok(None);
    }
    let vote_msg = match create_vote_message(vote, context, respect_wait_to_vote) {
        Ok(vote_msg) => vote_msg,
        Err(e) => {
            handle_skippable_vote_error(e, "generate vote message")?;
            return Ok(None);
        }
    };

    let channel_name = "own_vote_sender";
    let my_pubkey = &context.cluster_info.id();
    match context.own_vote_sender.try_send(vote_msg.clone()) {
        Ok(()) => (),
        Err(TrySendError::Full(_)) => {
            warn!("{my_pubkey}: evicting channel \"{channel_name}\" was full, dropped old vote");
        }
        Err(TrySendError::Disconnected(_)) => {
            return Err(VoteError::ChannelDisconnected(channel_name));
        }
    }

    let root_slot = context.sharable_banks.root().slot();
    if rewards_wants_vote(
        my_pubkey,
        &context.leader_schedule,
        root_slot,
        &vote_msg.vote,
    ) {
        let msg = RewardInput::Own(vote_msg.clone());
        nonblocking_send(
            my_pubkey,
            &context.own_reward_sender,
            msg,
            "own_reward_sender",
        )
        .map_err(VoteError::ChannelDisconnected)?;
    }
    Ok(Some(vote_msg))
}

pub(crate) fn generate_refresh_vote_message(
    vote: Vote,
    vctx: &mut VotingContext,
) -> Result<Option<VoteMessage>, VoteError> {
    if vctx.x1_voting_halted() {
        return Ok(None);
    }
    match create_vote_message(vote, vctx, /* respect_wait_to_vote */ true) {
        Ok(vote_msg) => Ok(Some(vote_msg)),
        Err(e) => {
            handle_skippable_vote_error(e, "generate refresh vote message")?;
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::vote_history_storage::NullVoteHistoryStorage,
        agave_votor_messages::consensus_message::{Block, BlockId},
        crossbeam_channel::{Receiver, bounded},
        solana_gossip::contact_info::ContactInfo,
        solana_net_utils::SocketAddrSpace,
        solana_runtime::{
            bank::{Bank, SlotLeader},
            bank_forks::BankForks,
            epoch_stakes::VersionedEpochStakes,
            genesis_utils::{ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts},
        },
        std::sync::{Arc, RwLock},
    };

    fn generate_expected_consensus_message(
        ctx: &VotingContext,
        vote: Vote,
        my_bls_keypair: &BLSKeypair,
        root_bank: &Bank,
    ) -> VoteMessage {
        let payload = get_vote_payload_to_sign(vote, ctx.cluster_info.my_shred_version());
        let signature = my_bls_keypair.sign(&payload);
        let rank_map = root_bank.get_rank_map(vote.slot()).unwrap();
        let stake = rank_map.get_pubkey_stake_entry(0).unwrap().stake;
        VoteMessage {
            vote,
            signature: signature.into(),
            rank: 0,
            stake,
        }
    }

    fn setup_voting_context_and_bank_forks(
        own_vote_sender: EvictingSender<VoteMessage>,
        validator_keypairs: &[ValidatorVoteKeypairs],
        my_index: usize,
    ) -> (VotingContext, Receiver<RewardInput>) {
        let (voting_context, _, reward_votes_receiver) =
            setup_voting_context_and_bank_forks_with_forks(
                own_vote_sender,
                validator_keypairs,
                my_index,
            );
        (voting_context, reward_votes_receiver)
    }

    fn setup_voting_context_and_bank_forks_with_forks(
        own_vote_sender: EvictingSender<VoteMessage>,
        validator_keypairs: &[ValidatorVoteKeypairs],
        my_index: usize,
    ) -> (VotingContext, Arc<RwLock<BankForks>>, Receiver<RewardInput>) {
        setup_voting_context_with_features(own_vote_sender, validator_keypairs, my_index, &[])
    }

    fn setup_voting_context_with_features(
        own_vote_sender: EvictingSender<VoteMessage>,
        validator_keypairs: &[ValidatorVoteKeypairs],
        my_index: usize,
        features: &[Pubkey],
    ) -> (VotingContext, Arc<RwLock<BankForks>>, Receiver<RewardInput>) {
        // Can't have stake of 0, so start at 1 and go to 10. In descending order, so 0 has largest stake.
        let stakes: Vec<u64> = (1u64..=10).rev().map(|x| x.saturating_mul(100)).collect();
        let mut genesis =
            create_genesis_config_with_vote_accounts(1_000_000_000, validator_keypairs, stakes);
        for feature in features {
            solana_runtime::genesis_utils::activate_feature(&mut genesis.genesis_config, *feature);
        }
        let bank0 = Bank::new_for_tests(&genesis.genesis_config);
        let bank_forks = BankForks::new_rw_arc(bank0);

        let my_keys = &validator_keypairs[my_index];
        let contact_info = ContactInfo::new_localhost(&my_keys.node_keypair.pubkey(), 0);
        let cluster_info = Arc::new(ClusterInfo::new(
            contact_info,
            Arc::new(my_keys.node_keypair.insecure_clone()),
            SocketAddrSpace::Unspecified,
        ));
        let sharable_banks = bank_forks.read().unwrap().sharable_banks();
        let leader_schedule = Arc::new(LeaderScheduleCache::new_from_bank(&sharable_banks.root()));
        let bls_sender = bounded(1024).0;
        let commitment_sender = bounded(1024).0;
        let consensus_metrics_sender = bounded(1024).0;
        let (own_reward_aggregates_sender, own_reward_aggregates_receiver) = bounded(1024);
        let voting_context = VotingContext {
            cluster_info,
            vote_history: VoteHistory::new(my_keys.node_keypair.pubkey(), 0),
            vote_account_pubkey: my_keys.vote_keypair.pubkey(),
            identity_keypair: Arc::new(my_keys.node_keypair.insecure_clone()),
            authorized_voter_keypairs: Arc::new(RwLock::new(vec![Arc::new(
                my_keys.vote_keypair.insecure_clone(),
            )])),
            vote_history_storage: Arc::new(NullVoteHistoryStorage::default()),
            derived_bls_keypairs: HashMap::new(),
            configured_bls_keypairs: Arc::default(),
            own_vote_sender,
            own_reward_sender: own_reward_aggregates_sender,
            bls_sender,
            commitment_sender,
            wait_to_vote_slot: None,
            sharable_banks,
            consensus_metrics_sender,
            leader_schedule,
            x1_pq_finality: None,
        };
        (voting_context, bank_forks, own_reward_aggregates_receiver)
    }

    #[test]
    fn test_generate_own_vote_message() {
        let (own_vote_sender, own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, own_reward_aggregates_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);
        let my_bls_keypair = BLSKeypair::derive_from_signer(
            &validator_keypairs[my_index].vote_keypair,
            BLS_KEYPAIR_DERIVE_SEED,
        )
        .unwrap();

        // Generate a normal notarization vote and check it's sent out correctly.
        let block_id = BlockId::new_unique();
        let vote_slot = 2;
        let block = Block {
            slot: vote_slot,
            block_id,
        };
        let vote = Vote::new_notarization_vote(block);
        let result = insert_vote_and_create_bls_message(vote, &mut voting_context)
            .ok()
            .unwrap()
            .unwrap();
        let expected_message = generate_expected_consensus_message(
            &voting_context,
            vote,
            &my_bls_keypair,
            &voting_context.sharable_banks.root(),
        );
        if let BLSOp::PushVote { vote } = result {
            let msg = Arc::unwrap_or_clone(vote);
            assert_eq!(msg, expected_message);
        } else {
            panic!("Expected BLSOp::VotePush, got {result:?}");
        }

        // Check that own vote sender receives the vote
        let own_vote_msg = own_vote_receiver.recv().unwrap();
        assert_eq!(own_vote_msg, expected_message);

        // Check that the reward service receives the vote.
        let reward_input = own_reward_aggregates_receiver.recv().unwrap();
        let RewardInput::Own(expected_reward_vote_msg) = reward_input else {
            panic!("invalid msg type received");
        };
        assert_eq!(expected_reward_vote_msg, expected_message);

        let refresh_vote = Vote::new_notarization_vote(Block {
            slot: vote_slot,
            block_id,
        });
        let refresh_result = generate_refresh_vote_message(refresh_vote, &mut voting_context)
            .ok()
            .unwrap()
            .unwrap();
        assert_eq!(refresh_result.vote.slot(), vote_slot);
        assert_eq!(refresh_result, expected_message);
        assert!(own_vote_receiver.try_recv().is_err());
        assert!(own_reward_aggregates_receiver.try_recv().is_err());
    }

    #[test]
    fn test_wait_to_vote_slot() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // If we haven't reached wait_to_vote_slot yet, return Ok(None)
        voting_context.wait_to_vote_slot = Some(4);
        let vote = Vote::new_finalization_vote(2);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_none()
        );

        // If we have reached wait_to_vote_slot, we should be able to vote
        voting_context.wait_to_vote_slot = Some(1);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_non_voting_node() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // Empty authorized voter keypairs to simulate non voting node
        voting_context.authorized_voter_keypairs = Arc::new(std::sync::RwLock::new(vec![]));
        let vote = Vote::new_skip_vote(5);
        assert!(matches!(
            generate_vote_tx(
                vote,
                &voting_context.sharable_banks.root(),
                voting_context.vote_account_pubkey,
                voting_context.cluster_info.my_shred_version(),
                &voting_context.identity_keypair,
                &voting_context.authorized_voter_keypairs,
                voting_context.wait_to_vote_slot,
                &mut voting_context.derived_bls_keypairs,
            ),
            GenerateVoteTxResult::NonVoting
        ));

        // Recover correct value to vote again
        voting_context.authorized_voter_keypairs = Arc::new(RwLock::new(vec![Arc::new(
            validator_keypairs[my_index].vote_keypair.insecure_clone(),
        )]));
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );
    }

    /// X1 (gap 3 of docs/x1-pq): a BLS keypair loaded from a file signs the
    /// votes even when no authorized voter's Ed25519 key derives it.
    #[test]
    fn test_configured_bls_keypair_without_derivation() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);
        // The on-chain BLS key (genesis) as a standalone keypair file would
        // hold it.
        let on_chain_bls = Arc::new(
            BLSKeypair::derive_from_signer(
                &validator_keypairs[my_index].vote_keypair,
                BLS_KEYPAIR_DERIVE_SEED,
            )
            .unwrap(),
        );
        // The authorized voter is now an unrelated Ed25519 key: deriving
        // from it gives another BLS key, so the node cannot vote...
        voting_context.authorized_voter_keypairs =
            Arc::new(RwLock::new(vec![Arc::new(Keypair::new())]));
        let vote = Vote::new_skip_vote(5);
        let generate = |context: &mut VotingContext| {
            generate_vote_tx(
                vote,
                &context.sharable_banks.root(),
                context.vote_account_pubkey,
                context.cluster_info.my_shred_version(),
                &context.identity_keypair,
                &context.authorized_voter_keypairs,
                context.wait_to_vote_slot,
                &mut context.derived_bls_keypairs,
            )
        };
        assert!(matches!(
            generate(&mut voting_context),
            GenerateVoteTxResult::NonVoting
        ));
        // ... until the BLS keypair is configured.
        voting_context.derived_bls_keypairs =
            bls_keypairs_with_configured(std::slice::from_ref(&on_chain_bls));
        let GenerateVoteTxResult::Vote(message) = generate(&mut voting_context) else {
            panic!("expected a vote");
        };
        let payload =
            get_vote_payload_to_sign(vote, voting_context.cluster_info.my_shred_version());
        assert!(on_chain_bls.verify(&message.signature, &payload).is_ok());
        // The configured key never collides with a voter pubkey entry.
        assert_ne!(
            configured_bls_keypair_key(&on_chain_bls),
            validator_keypairs[my_index].vote_keypair.pubkey()
        );
    }

    /// X1 SIGAUDIT GD8: under `require_standalone_bls_vote_key` a node whose
    /// on-chain BLS key is the one derived from its Ed25519 voter does not
    /// vote, also with that key loaded from a file (Review 16 S8: the node
    /// derives from its current voters and compares). A configured key that
    /// no current voter derives votes. Without the gate every case votes.
    #[test]
    fn test_x1_require_standalone_bls_vote_key() {
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let vote = Vote::new_skip_vote(5);
        let generate = |context: &mut VotingContext| {
            sync_configured_bls_keypairs(
                &context.configured_bls_keypairs.read().unwrap(),
                &mut context.derived_bls_keypairs,
            );
            generate_vote_tx(
                vote,
                &context.sharable_banks.root(),
                context.vote_account_pubkey,
                context.cluster_info.my_shred_version(),
                &context.identity_keypair,
                &context.authorized_voter_keypairs,
                context.wait_to_vote_slot,
                &mut context.derived_bls_keypairs,
            )
        };
        for gate in [false, true] {
            let features = if gate {
                vec![agave_feature_set::require_standalone_bls_vote_key::id()]
            } else {
                vec![]
            };
            let (mut context, _forks, _rewards) = setup_voting_context_with_features(
                EvictingSender::new_bounded(1024).0,
                &validator_keypairs,
                my_index,
                &features,
            );
            let derived = generate(&mut context);
            if gate {
                assert!(matches!(derived, GenerateVoteTxResult::NonVoting));
            } else {
                assert!(matches!(derived, GenerateVoteTxResult::Vote(_)));
            }
            // The same key, loaded from a file (admin RPC or the flag):
            // still derived from the current voter.
            let on_chain = Arc::new(
                BLSKeypair::derive_from_signer(
                    &validator_keypairs[my_index].vote_keypair,
                    BLS_KEYPAIR_DERIVE_SEED,
                )
                .unwrap(),
            );
            context.derived_bls_keypairs.clear();
            context
                .configured_bls_keypairs
                .write()
                .unwrap()
                .push(on_chain);
            let from_file = generate(&mut context);
            if gate {
                assert!(matches!(from_file, GenerateVoteTxResult::NonVoting));
            } else {
                assert!(matches!(from_file, GenerateVoteTxResult::Vote(_)));
            }
            // The voter moved to another Ed25519 key, which does not derive
            // the on-chain BLS key: the configured key is standalone and
            // votes.
            context.authorized_voter_keypairs =
                Arc::new(RwLock::new(vec![Arc::new(Keypair::new())]));
            context.derived_bls_keypairs.clear();
            assert!(matches!(
                generate(&mut context),
                GenerateVoteTxResult::Vote(_)
            ));
        }
    }

    /// X1 (gap 3, review M2): without a configured keypair the derived path
    /// is upstream's: a BLS keypair derived from a voter that was removed
    /// from the authorized voters is not used any more.
    #[test]
    fn test_removed_voter_derived_bls_keypair_is_not_reused() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);
        let vote = Vote::new_skip_vote(5);
        let generate = |context: &mut VotingContext| {
            generate_vote_tx(
                vote,
                &context.sharable_banks.root(),
                context.vote_account_pubkey,
                context.cluster_info.my_shred_version(),
                &context.identity_keypair,
                &context.authorized_voter_keypairs,
                context.wait_to_vote_slot,
                &mut context.derived_bls_keypairs,
            )
        };
        // Voter V: votes, and its derived BLS keypair is cached.
        assert!(matches!(
            generate(&mut voting_context),
            GenerateVoteTxResult::Vote(_)
        ));
        assert!(!voting_context.derived_bls_keypairs.is_empty());
        // removeAllAuthorizedVoters + addAuthorizedVoter W: W derives another
        // BLS key, so the node does not vote (V's cached key is not used).
        voting_context.authorized_voter_keypairs =
            Arc::new(RwLock::new(vec![Arc::new(Keypair::new())]));
        assert!(matches!(
            generate(&mut voting_context),
            GenerateVoteTxResult::NonVoting
        ));
    }

    #[test]
    fn test_wrong_identity_keypair() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // Wrong identity keypair should return HotSpare based on rank_map.node_pubkey.
        let wrong_identity_keypair = Arc::new(Keypair::new());
        let vote = Vote::new_unique_notar(6);
        assert!(matches!(
            generate_vote_tx(
                vote,
                &voting_context.sharable_banks.root(),
                voting_context.vote_account_pubkey,
                voting_context.cluster_info.my_shred_version(),
                &wrong_identity_keypair,
                &voting_context.authorized_voter_keypairs,
                voting_context.wait_to_vote_slot,
                &mut voting_context.derived_bls_keypairs,
            ),
            GenerateVoteTxResult::HotSpare
        ));
    }

    #[test]
    fn test_wrong_vote_account_pubkey() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // Wrong vote account pubkey
        voting_context.vote_account_pubkey = Pubkey::new_unique();
        let vote = Vote::new_unique_notar(7);
        assert!(
            generate_refresh_vote_message(vote, &mut voting_context)
                .unwrap()
                .is_none()
        );

        // Recover correct value to vote again
        voting_context.vote_account_pubkey = validator_keypairs[my_index].vote_keypair.pubkey();
        assert!(
            generate_refresh_vote_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    #[should_panic(expected = "could not find rank map for slot 1000000000")]
    fn test_panic_on_future_slot() {
        agave_logger::setup();
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // If we try to vote for a slot in the future, we should panic
        let vote = Vote::new_unique_notar(1_000_000_000);
        let _ = insert_vote_and_create_bls_message(vote, &mut voting_context);
    }

    #[test]
    fn test_zero_staked_validator_fails_voting() {
        agave_logger::setup();
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(10_000);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, bank_forks, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks_with_forks(
                own_vote_sender,
                &validator_keypairs,
                my_index,
            );

        // Set the stake of my_index to 0 in epoch 2
        // For epoch 2, make validator my_index to be zero stake, others have stake in ascending order, 1 < 2 < ... < 9
        let bank = voting_context.sharable_banks.root();
        assert_eq!(bank.epoch(), 0);
        assert!(bank.epoch_stakes(2).is_none());
        let vote_accounts_hash_map = validator_keypairs
            .iter()
            .enumerate()
            .map(|(i, keypairs)| {
                let stake = if i == my_index {
                    0
                } else {
                    i.saturating_mul(100)
                };
                let authorized_voter = keypairs.vote_keypair.pubkey();
                // Read vote_account from bank 0
                let vote_account = bank.get_vote_account(&authorized_voter).unwrap();
                (authorized_voter, (stake as u64, vote_account))
            })
            .collect();
        let mut new_bank = Bank::new_from_parent(bank, SlotLeader::default(), 1);
        assert!(new_bank.epoch_stakes(2).is_none());
        let epoch2_epoch_stakes = VersionedEpochStakes::new_for_tests(vote_accounts_hash_map, 2);
        new_bank.set_epoch_stakes_for_test(2, epoch2_epoch_stakes);
        assert!(new_bank.epoch_stakes(2).is_some());
        new_bank.freeze();
        bank_forks.write().unwrap().insert(new_bank);
        bank_forks.write().unwrap().set_root(1, None, None);
        voting_context.sharable_banks = bank_forks.read().unwrap().sharable_banks();

        // If we try to vote for a slot in epoch 1, it should succeed
        let first_slot_in_epoch_1 = voting_context
            .sharable_banks
            .root()
            .epoch_schedule()
            .get_first_slot_in_epoch(1);
        let vote = Vote::new_unique_notar(first_slot_in_epoch_1);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );

        // If we try to vote for a slot in epoch 2, we should get NoRankFound error
        let first_slot_in_epoch_2 = voting_context
            .sharable_banks
            .root()
            .epoch_schedule()
            .get_first_slot_in_epoch(2);
        let vote = Vote::new_unique_notar(first_slot_in_epoch_2);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_none()
        );
    }
}
