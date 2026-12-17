//! Handles incoming VotorEvents to take action or
//! notify block creation loop

use {
    crate::{
        commitment::{CommitmentType, update_commitment_cache},
        common::{blocking_send, nonblocking_send},
        event::{
            CompletedBlock, LatestSwitchRequest, RepairEvent, RepairEventSender, SwitchBankEvent,
            VotorEvent, VotorEventReceiver,
        },
        event_handler::stats::EventHandlerStats,
        pq_checkpoint,
        root_utils::{self, RootContext},
        timer_manager::TimerManager,
        vote_history::{VoteHistory, VoteHistoryError},
        voting_service::BLSOp,
        voting_utils::{
            VoteError, VotingContext, create_and_send_own_vote_message,
            generate_refresh_vote_message, insert_vote_and_create_bls_message,
        },
        votor::{ExitOnDrop, SharedContext},
    },
    agave_bls_sigverify::metric_types::ConsensusMetricsEvent,
    agave_votor_messages::{
        consensus_message::{Block, BlockId},
        migration::MigrationStatus,
        vote::Vote,
    },
    crossbeam_channel::select,
    parking_lot::RwLock,
    solana_clock::Slot,
    solana_measure::measure::Measure,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::{Bank, bank_hash_details},
        leader_schedule_utils::{
            first_of_consecutive_leader_slots, last_of_consecutive_leader_slots, leader_slot_index,
        },
        x1_pq_finality::RootCheck,
    },
    solana_signer::Signer,
    solana_validator_exit::Exit,
    std::{
        collections::{BTreeMap, BTreeSet},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder, JoinHandle},
        time::{Duration, Instant},
    },
    thiserror::Error,
};

mod stats;

/// X1 (PR4 first-slot SafeToNotar): how often the event loop retries held
/// `SafeToNotar` blocks while any is held. Covers what no event signals: a
/// held block that becomes full in the blockstore (its committed parent can
/// then be checked), and a bank frozen without a `Block` event (an ML-DSA
/// leader binding mismatch withholds it).
const X1_HELD_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Banks that have completed replay, but are yet to be voted on
/// in the form of (block, parent block)
pub(crate) type PendingBlocks = BTreeMap<Slot, Vec<(Block, Block)>>;

/// Inputs for the event handler thread
pub(crate) struct EventHandlerContext {
    pub(crate) exit: Arc<AtomicBool>,
    pub(crate) validator_exit: Arc<std::sync::RwLock<Exit>>,
    pub(crate) migration_status: Arc<MigrationStatus>,

    pub(crate) event_receiver: VotorEventReceiver,
    pub(crate) timer_manager: Arc<RwLock<TimerManager>>,

    // Contexts
    pub(crate) shared_context: SharedContext,
    pub(crate) voting_context: VotingContext,
    pub(crate) root_context: RootContext,
}

#[derive(Debug, Error)]
enum EventLoopError {
    #[error("Channel {0} disconnected")]
    ChannelDisconnected(&'static str),
    #[error("Error generating and inserting vote")]
    VotingError(#[from] VoteError),
    #[error("Set identity error")]
    SetIdentityError(#[from] VoteHistoryError),
}

pub(crate) struct EventHandler {
    t_event_handler: JoinHandle<()>,
}

struct LocalContext {
    pub(crate) my_pubkey: Pubkey,
    pub(crate) genesis_block: Block,
    pub(crate) pending_blocks: PendingBlocks,
    pub(crate) finalized_blocks: BTreeSet<Block>,
    pub(crate) received_shred: BTreeSet<Slot>,
    pub(crate) stats: EventHandlerStats,
    /// When in standstill, tracks the highest finalized slot at the time standstill was detected.
    /// Used to calculate dynamic timeout extensions (5% per leader window since standstill).
    /// Reset to `None` when a later finalization is observed, including through identity root
    /// reconciliation.
    pub(crate) standstill_slot: Option<Slot>,
    /// X1 (SIGAUDIT GD1, Review 15 S4): blocks whose `SafeToNotar` arrived
    /// while the certified-chain check could not admit them, or while voting
    /// was halted. The consensus pool emits `SafeToNotar` once per block. The
    /// check decides from the block's bank or, when that is not held, from
    /// the parent chain the block commits to (its full blockstore copy):
    /// a first-slot block may not be received yet, or this node may hold
    /// another version of the slot. The notarize-fallback vote is cast on the
    /// next `Block`, `Timeout` or `Standstill` event or retry tick
    /// ([`X1_HELD_RETRY_INTERVAL`]) at which the check admits it. Pruned at
    /// each root and reconciled on set-identity.
    pub(crate) x1_deferred_safe_to_notar: BTreeSet<Block>,
}

impl EventHandler {
    pub(crate) fn new(ctx: EventHandlerContext) -> Self {
        let t_event_handler = Builder::new()
            .name("solVotorEvLoop".to_string())
            .spawn(move || {
                if let Err(e) = Self::event_loop(ctx) {
                    info!("Event loop exited: {e:?}. Shutting down");
                }
            })
            .unwrap();

        Self { t_event_handler }
    }

    fn event_loop(context: EventHandlerContext) -> Result<(), EventLoopError> {
        let EventHandlerContext {
            exit,
            validator_exit,
            migration_status,
            event_receiver,
            timer_manager,
            shared_context: ctx,
            voting_context: mut vctx,
            root_context: rctx,
        } = context;
        {
            // consumers have to observe the shutdown before they observe a closed channel.
            let _exit_on_drop = ExitOnDrop::new(validator_exit);
            let mut local_context = LocalContext {
                my_pubkey: ctx.cluster_info.keypair().pubkey(),
                genesis_block: Block::default(),
                pending_blocks: PendingBlocks::default(),
                finalized_blocks: BTreeSet::default(),
                received_shred: BTreeSet::default(),
                stats: EventHandlerStats::new(),
                standstill_slot: None,
                x1_deferred_safe_to_notar: BTreeSet::default(),
            };

            // Wait until migration has completed
            info!("{}: Event loop initialized", local_context.my_pubkey);
            let Some(genesis_block) = migration_status.wait_for_migration_or_exit(&exit) else {
                // Exited during migration
                return Ok(());
            };
            local_context.genesis_block = genesis_block;
            let root_slot = vctx.sharable_banks.root().slot();
            info!(
                "{}: Event loop starting genesis {genesis_block:?} root {root_slot}",
                local_context.my_pubkey
            );

            // Check for set identity
            if let Err(e) = Self::handle_set_identity(&ctx, &mut vctx, &mut local_context) {
                error!(
                    "Unable to load new vote history when attempting to change identity at \
                     startup from {} to {} on voting loop startup, Exiting: {}",
                    vctx.vote_history.node_pubkey,
                    ctx.cluster_info.id(),
                    e
                );
                return Err(EventLoopError::SetIdentityError(e));
            }
            Self::send_vote_history_to_consensus_pool(&local_context.my_pubkey, &mut vctx)?;
            let mut x1_held_retried_at = Instant::now();

            while !exit.load(Ordering::Relaxed) {
                let mut receive_event_time = Measure::start("receive_event");
                // X1: runs the held SafeToNotar retry tick first.
                let Some(event) = Self::x1_receive_event(
                    &ctx,
                    &mut vctx,
                    &mut local_context,
                    &mut x1_held_retried_at,
                    &event_receiver,
                )?
                else {
                    continue;
                };
                receive_event_time.stop();
                local_context.stats.receive_event_time_us = local_context
                    .stats
                    .receive_event_time_us
                    .saturating_add(receive_event_time.as_us() as u32);

                let root_bank = vctx.sharable_banks.root();
                if event.should_ignore(root_bank.slot().max(vctx.vote_history.root())) {
                    local_context.stats.ignored = local_context.stats.ignored.saturating_add(1);
                    continue;
                }

                let mut event_processing_time = Measure::start("event_processing");
                let stats_event = local_context.stats.handle_event_arrival(&event);
                let votes = Self::handle_event(
                    event,
                    &timer_manager,
                    &ctx,
                    &mut vctx,
                    &rctx,
                    &mut local_context,
                )?;
                event_processing_time.stop();
                local_context
                    .stats
                    .incr_event_with_timing(stats_event, event_processing_time.as_us());

                let mut send_votes_batch_time = Measure::start("send_votes_batch");
                for vote in votes {
                    local_context.stats.incr_vote(&vote);
                    nonblocking_send(
                        &local_context.my_pubkey,
                        &vctx.bls_sender,
                        vote,
                        "bls_sender",
                    )
                    .map_err(EventLoopError::ChannelDisconnected)?;
                }
                send_votes_batch_time.stop();
                local_context.stats.send_votes_batch_time_us = local_context
                    .stats
                    .send_votes_batch_time_us
                    .saturating_add(send_votes_batch_time.as_us() as u32);
                local_context.stats.maybe_report();
            }
        }

        Ok(())
    }

    fn handle_parent_ready_event(
        slot: Slot,
        parent_block: Block,
        vctx: &mut VotingContext,
        ctx: &SharedContext,
        local_context: &mut LocalContext,
        timer_manager: &RwLock<TimerManager>,
        votes: &mut Vec<BLSOp>,
    ) -> Result<(), EventLoopError> {
        let my_pubkey = &local_context.my_pubkey;
        info!("{my_pubkey}: Parent ready {slot} {parent_block:?}");
        let now = Instant::now();
        nonblocking_send(
            &local_context.my_pubkey,
            &vctx.consensus_metrics_sender,
            (now, ConsensusMetricsEvent::ParentReadySeen { slot }),
            "consensus_metrics_sender",
        )
        .map_err(EventLoopError::ChannelDisconnected)?;
        Self::record_window_start(slot, Instant::now(), ctx, vctx);

        // We need to ensure that we've replayed the parent bank.
        if parent_block.slot > vctx.sharable_banks.root().slot() {
            request_switch(&ctx.latest_switch_request, *my_pubkey, parent_block);
        }

        vctx.vote_history.add_parent_ready(slot, parent_block);
        Self::check_pending_blocks(my_pubkey, &mut local_context.pending_blocks, vctx, votes)?;
        let root_bank = vctx.sharable_banks.root();
        let delta_block = Duration::from_nanos_u128(root_bank.ns_per_slot_at_slot(slot));
        let delta_first_fec_set = delta_block;
        let timeout_inserted = timer_manager.write().set_timeouts(
            slot,
            local_context.standstill_slot,
            delta_first_fec_set,
            delta_block,
        );
        if timeout_inserted {
            local_context.stats.timeout_set = local_context.stats.timeout_set.saturating_add(1);
        }

        let mut highest_parent_ready = ctx.highest_parent_ready.write().unwrap();
        let (current_slot, _) = *highest_parent_ready;

        if slot > current_slot {
            *highest_parent_ready = (slot, parent_block);
        }
        Ok(())
    }

    fn handle_event(
        event: VotorEvent,
        timer_manager: &RwLock<TimerManager>,
        ctx: &SharedContext,
        vctx: &mut VotingContext,
        rctx: &RootContext,
        local_context: &mut LocalContext,
    ) -> Result<Vec<BLSOp>, EventLoopError> {
        let mut votes = vec![];
        match event {
            // Block has completed replay
            VotorEvent::Block(CompletedBlock { slot, bank }) => {
                debug_assert!(bank.is_frozen());
                let now = Instant::now();
                let event = ConsensusMetricsEvent::ReplayCompleted {
                    leader: *bank.leader_id(),
                    slot,
                };
                nonblocking_send(
                    &local_context.my_pubkey,
                    &vctx.consensus_metrics_sender,
                    (now, event),
                    "consensus_metrics_sender",
                )
                .map_err(EventLoopError::ChannelDisconnected)?;
                let (block, parent_block) = Self::get_block_parent_block(&bank);
                info!(
                    "{}: Block {block:?} parent {parent_block:?}",
                    local_context.my_pubkey
                );
                let x1_admitted = vctx.x1_admits_block(&bank);
                if !x1_admitted {
                    // SIGAUDIT GD1: off the newest certified checkpoint's
                    // chain; never notarized here (the window times out to
                    // skip as for any block not voted on).
                    warn!(
                        "{}: X1 PQ finality: block {block:?} does not descend from the newest \
                         certified checkpoint, not voting on it",
                        local_context.my_pubkey
                    );
                } else if Self::try_notar(
                    &local_context.my_pubkey,
                    block,
                    parent_block,
                    &mut local_context.pending_blocks,
                    vctx,
                    &mut votes,
                )? {
                    Self::check_pending_blocks(
                        &local_context.my_pubkey,
                        &mut local_context.pending_blocks,
                        vctx,
                        &mut votes,
                    )?;
                } else if !vctx.vote_history.voted(slot) {
                    local_context
                        .pending_blocks
                        .entry(slot)
                        .or_default()
                        .push((block, parent_block));
                }
                // X1: held SafeToNotar blocks, this one or one whose chain
                // runs through it (its replay may decide their admission).
                // Kept while not admitted or while voting is halted.
                Self::retry_deferred_safe_to_notar(ctx, local_context, vctx, &mut votes)?;
                Self::check_rootable_blocks_and_bank_hash_mismatches(
                    &local_context.my_pubkey,
                    ctx,
                    vctx,
                    rctx,
                    &mut local_context.pending_blocks,
                    &mut local_context.finalized_blocks,
                    &mut local_context.received_shred,
                    &mut local_context.x1_deferred_safe_to_notar,
                    &mut local_context.stats,
                );
                if let Some(parent_block) =
                    Self::add_missing_parent_ready(block, ctx, vctx, local_context)
                {
                    Self::handle_parent_ready_event(
                        slot,
                        parent_block,
                        vctx,
                        ctx,
                        local_context,
                        timer_manager,
                        &mut votes,
                    )?;
                }
            }

            // Block has received a notarization certificate
            VotorEvent::BlockNotarized(block) => {
                info!("{}: Block Notarized {block:?}", local_context.my_pubkey);
                vctx.vote_history.add_block_notarized(block);
                Self::try_final(&local_context.my_pubkey, block, vctx, &mut votes)?;
                request_repair(&ctx.repair_event_sender, &local_context.my_pubkey, block)?;
            }

            VotorEvent::BlockNotarFallback(block) => {
                info!(
                    "{}: Block notar-fallback {block:?}",
                    local_context.my_pubkey
                );
                request_repair(&ctx.repair_event_sender, &local_context.my_pubkey, block)?;
            }

            VotorEvent::FirstShred(slot) => {
                info!("{}: First shred {slot}", local_context.my_pubkey);
                local_context.received_shred.insert(slot);
            }

            // Received a parent ready notification for `slot`
            VotorEvent::ParentReady { slot, parent_block } => {
                Self::handle_parent_ready_event(
                    slot,
                    parent_block,
                    vctx,
                    ctx,
                    local_context,
                    timer_manager,
                    &mut votes,
                )?;
            }

            VotorEvent::TimeoutCrashedLeader(slot) => {
                info!("{}: TimeoutCrashedLeader {slot}", local_context.my_pubkey);
                if vctx.vote_history.voted(slot) || local_context.received_shred.contains(&slot) {
                    return Ok(votes);
                }
                Self::try_skip_window(
                    &local_context.my_pubkey,
                    slot,
                    &mut local_context.pending_blocks,
                    vctx,
                    &mut votes,
                )?;
            }

            // Skip timer for the slot has fired
            VotorEvent::Timeout(slot) => {
                info!("{}: Timeout {slot}", local_context.my_pubkey);
                // X1: a held SafeToNotar block whose bank froze without a
                // Block event (Review S1).
                Self::retry_deferred_safe_to_notar(ctx, local_context, vctx, &mut votes)?;
                if vctx.vote_history.voted(slot) {
                    return Ok(votes);
                }
                Self::try_skip_window(
                    &local_context.my_pubkey,
                    slot,
                    &mut local_context.pending_blocks,
                    vctx,
                    &mut votes,
                )?;
            }

            // We have observed the safe to notar condition, and can send a notar fallback vote
            VotorEvent::SafeToNotar(block) => {
                info!("{}: SafeToNotar {block:?}", local_context.my_pubkey);
                Self::try_skip_window(
                    &local_context.my_pubkey,
                    block.slot,
                    &mut local_context.pending_blocks,
                    vctx,
                    &mut votes,
                )?;
                if vctx.vote_history.its_over(block.slot)
                    || vctx
                        .vote_history
                        .voted_notar_fallback(block.slot, block.block_id)
                {
                    return Ok(votes);
                }
                // SIGAUDIT GD1, Review 15 S4: not off the certified chain,
                // decided from the block's bank or, when this node does not
                // hold it, from the parent chain the block commits to.
                let admitted = vctx.x1_admits_by_ancestry(&block, &ctx.blockstore);
                if !admitted || vctx.x1_voting_halted() {
                    // This event is not emitted again: keep it, and vote once
                    // the check admits it (and voting is not halted).
                    // Dropping it can leave a slot with neither certificate
                    // when no other node can supply the missing vote.
                    // Retried on Block, Timeout and Standstill events and
                    // every X1_HELD_RETRY_INTERVAL; pruned at each new root.
                    info!(
                        "{}: X1 PQ finality: SafeToNotar {block:?} not admitted yet (block or its \
                         chain not held, off the certified chain, or voting halted), deferring \
                         the notarize-fallback vote",
                        local_context.my_pubkey
                    );
                    local_context.x1_deferred_safe_to_notar.insert(block);
                    if !admitted {
                        Self::x1_fetch_held(ctx, local_context, block)?;
                    }
                    return Ok(votes);
                }
                Self::try_notar_fallback(&local_context.my_pubkey, block, vctx, &mut votes)?;
            }

            // We have observed the safe to skip condition, and can send a skip fallback vote
            VotorEvent::SafeToSkip(slot) => {
                info!("{}: SafeToSkip {slot}", local_context.my_pubkey);
                Self::try_skip_window(
                    &local_context.my_pubkey,
                    slot,
                    &mut local_context.pending_blocks,
                    vctx,
                    &mut votes,
                )?;
                if vctx.vote_history.its_over(slot) || vctx.vote_history.voted_skip_fallback(slot) {
                    return Ok(votes);
                }
                info!(
                    "{}: Voting skip-fallback for {slot}",
                    local_context.my_pubkey
                );
                if let Some(bls_op) =
                    insert_vote_and_create_bls_message(Vote::new_skip_fallback_vote(slot), vctx)?
                {
                    votes.push(bls_op);
                }
            }

            // It is time to produce our leader window
            VotorEvent::ProduceWindow(window_info) => {
                info!("{}: ProduceWindow {window_info:?}", local_context.my_pubkey);
                nonblocking_send(
                    &local_context.my_pubkey,
                    &ctx.leader_window_info_sender,
                    window_info,
                    "leader_window_info_sender",
                )
                .map_err(EventLoopError::ChannelDisconnected)?;
            }

            // We have finalized this block consider it for rooting
            VotorEvent::Finalized(block, is_fast_finalization) => {
                info!(
                    "{}: Finalized {block:?} fast: {is_fast_finalization}",
                    local_context.my_pubkey
                );
                local_context.finalized_blocks.insert(block);
                request_repair(&ctx.repair_event_sender, &local_context.my_pubkey, block)?;

                Self::check_rootable_blocks_and_bank_hash_mismatches(
                    &local_context.my_pubkey,
                    ctx,
                    vctx,
                    rctx,
                    &mut local_context.pending_blocks,
                    &mut local_context.finalized_blocks,
                    &mut local_context.received_shred,
                    &mut local_context.x1_deferred_safe_to_notar,
                    &mut local_context.stats,
                );

                if let Some(slot) = local_context.standstill_slot
                    && block.slot > slot
                {
                    local_context.standstill_slot = None;
                    info!(
                        "{}: Standstill initially detected at slot={slot} has ended at slot={}. \
                         Ending timeout extension",
                        local_context.my_pubkey, block.slot
                    );
                }

                if let Some(parent_block) =
                    Self::add_missing_parent_ready(block, ctx, vctx, local_context)
                {
                    Self::handle_parent_ready_event(
                        block.slot,
                        parent_block,
                        vctx,
                        ctx,
                        local_context,
                        timer_manager,
                        &mut votes,
                    )?;
                }
                nonblocking_send(
                    &local_context.my_pubkey,
                    &vctx.consensus_metrics_sender,
                    (
                        Instant::now(),
                        ConsensusMetricsEvent::SlotFinalized { slot: block.slot },
                    ),
                    "consensus_metrics_sender",
                )
                .map_err(EventLoopError::ChannelDisconnected)?;
            }

            // We have not observed a finalization certificate in a while, refresh our votes
            VotorEvent::Standstill(highest_finalized_slot) => {
                info!(
                    "{}: Standstill {highest_finalized_slot}",
                    local_context.my_pubkey
                );
                // Record the highest finalized slot for dynamic timeout extension.
                match local_context.standstill_slot {
                    Some(old_slot) => {
                        debug_assert_eq!(highest_finalized_slot, old_slot);
                        if highest_finalized_slot != old_slot {
                            warn!(
                                "{}: Standstill for slot {highest_finalized_slot}
                                 issued while standstill for slot {old_slot} active.",
                                local_context.my_pubkey
                            );
                        }
                    }
                    None => {
                        local_context.standstill_slot = Some(highest_finalized_slot);
                        info!(
                            "{}: Extending timeouts starting at slot {highest_finalized_slot}",
                            local_context.my_pubkey
                        );
                    }
                }
                // certs refresh happens in ConsensusPoolService
                Self::refresh_votes(
                    &local_context.my_pubkey,
                    highest_finalized_slot,
                    vctx,
                    &mut votes,
                )?;
                // X1: a held SafeToNotar block whose bank froze without a
                // Block event (Review S1).
                Self::retry_deferred_safe_to_notar(ctx, local_context, vctx, &mut votes)?;
                // X1 (review r1 S2): fetch the blocks still not admitted again;
                // block-id repair forgets a block whose request could not be
                // sent, and drops a repeat of one it is fetching.
                let not_admitted: Vec<Block> = local_context
                    .x1_deferred_safe_to_notar
                    .iter()
                    .filter(|block| !vctx.x1_admits_by_ancestry(block, &ctx.blockstore))
                    .copied()
                    .collect();
                for block in not_admitted {
                    Self::x1_fetch_held(ctx, local_context, block)?;
                }
            }

            // Operator called set identity make sure that our keypair is updated for voting
            VotorEvent::SetIdentity => {
                info!("{}: SetIdentity", local_context.my_pubkey);
                if let Err(e) = Self::handle_set_identity(ctx, vctx, local_context) {
                    error!(
                        "Unable to load new vote history when attempting to change identity from \
                         {} to {} in voting loop, Exiting: {}",
                        vctx.vote_history.node_pubkey,
                        ctx.cluster_info.id(),
                        e
                    );
                    return Err(EventLoopError::SetIdentityError(e));
                }
                Self::send_vote_history_to_consensus_pool(&local_context.my_pubkey, vctx)?;
            }
        }
        Ok(votes)
    }

    fn record_window_start(
        slot: Slot,
        started_at: Instant,
        ctx: &SharedContext,
        vctx: &VotingContext,
    ) {
        let root_bank = vctx.sharable_banks.root();
        let slot_duration = Duration::from_nanos_u128(root_bank.ns_per_slot_at_slot(slot));
        ctx.alpenglow_slot_clock
            .update(slot, started_at, slot_duration);
    }

    /// Under normal cases we should have a parent ready for first slot of every window.
    /// But it could be we joined when the later slots of the window are finalized, then
    /// we never saw the parent ready for the first slot and haven't voted for first slot
    /// so we can't keep processing rest of the window. This is especially a problem for
    /// cluster standstill.
    /// For example:
    ///    A 40%
    ///    B 40%
    ///    C 30%
    /// A and B finalize block together up to slot 9, now A exited and C joined.
    /// C sees block 9 as finalized, but it never had parent ready triggered for slot 8.
    /// C can't vote for any slot in the window because there is no parent ready for slot 8.
    /// While B is stuck because it is waiting for >60% of the votes to finalize slot 9.
    /// The cluster will get stuck.
    /// After we add the following function, C will see that block 9 is finalized yet
    /// it never had parent ready for slot 9, so it will trigger parent ready for slot 9,
    /// this means C will immediately vote Notarize for  slot 9, then vote Notarize for
    /// all later slots. So B and C together can keep finalizing the blocks and unstuck the
    /// cluster. If we get a finalization cert for later slots of the window and we have the
    /// block replayed, trace back to the first slot of the window and emit parent ready.
    ///
    /// Returns [`Some(Block)`] of the parent if the parent ready for the `finalized_block` should be added.
    fn add_missing_parent_ready(
        finalized_block: Block,
        ctx: &SharedContext,
        vctx: &mut VotingContext,
        local_context: &mut LocalContext,
    ) -> Option<Block> {
        let Block { slot, block_id } = finalized_block;
        let first_slot_of_window = first_of_consecutive_leader_slots(slot);
        if first_slot_of_window == 0 {
            return None;
        }
        if vctx.vote_history.highest_parent_ready_slot() >= Some(first_slot_of_window)
            || !local_context.finalized_blocks.contains(&finalized_block)
        {
            return None;
        }
        // If the block is missing, we can't trigger parent ready
        let bank = ctx.bank_forks.read().unwrap().get(slot)?;
        if !bank.is_frozen() {
            // We haven't finished replay for the block, so we can't trigger parent ready
            return None;
        }
        if bank.block_id() != Some(block_id) {
            // We have a different block id for the slot, repair should kick in later
            return None;
        }
        let parent_bank = bank.parent()?;
        let parent_slot = parent_bank.slot();
        let Some(parent_block_id) = parent_bank.block_id() else {
            // Maybe this bank is set to root after we drop bank_forks.
            error!(
                "{}: Unable to find block id for parent bank {parent_slot} to trigger parent ready",
                local_context.my_pubkey
            );
            return None;
        };
        info!(
            "{}: Triggering parent ready for slot {slot} with parent {parent_slot} \
             {parent_block_id}",
            local_context.my_pubkey
        );
        Some(Block {
            slot: parent_slot,
            block_id: parent_block_id,
        })
    }

    fn handle_set_identity(
        ctx: &SharedContext,
        vctx: &mut VotingContext,
        local_context: &mut LocalContext,
    ) -> Result<(), VoteHistoryError> {
        let new_identity = ctx.cluster_info.keypair();
        let new_pubkey = new_identity.pubkey();
        // This covers both:
        // - startup set-identity so that vote_history is outdated but my_pubkey == new_pubkey
        // - set-identity during normal operation, vote_history == my_pubkey != new_pubkey
        if local_context.my_pubkey != new_pubkey || vctx.vote_history.node_pubkey != new_pubkey {
            let my_old_pubkey = vctx.vote_history.node_pubkey;
            local_context.my_pubkey = new_pubkey;
            vctx.vote_history =
                VoteHistory::restore(ctx.vote_history_storage.as_ref(), &local_context.my_pubkey)
                    .unwrap_or_else(|_| VoteHistory::new(new_pubkey, 0));
            vctx.identity_keypair = new_identity;
            warn!(
                "set-identity: from {my_old_pubkey} to {}",
                local_context.my_pubkey
            );
        }
        vctx.vote_history
            .initialize_genesis(local_context.genesis_block);

        let effective_root = vctx
            .vote_history
            .root()
            .max(vctx.sharable_banks.root().slot());
        // Block events at or below the effective root are ignored. Keep pending blocks consistent
        // with that boundary and with votes restored for the new identity.
        local_context
            .pending_blocks
            .retain(|slot, _| *slot > effective_root && !vctx.vote_history.voted(*slot));
        // X1 (Review M1): a held SafeToNotar block stays only if the restored
        // history still voted in its slot (SafeToNotar requires it) and did
        // not vote notarize or notarize-fallback for that block.
        local_context.x1_deferred_safe_to_notar.retain(|block| {
            block.slot > effective_root
                && vctx.vote_history.voted(block.slot)
                && vctx.vote_history.voted_notar(block.slot) != Some(block.block_id)
                && !vctx
                    .vote_history
                    .voted_notar_fallback(block.slot, block.block_id)
        });

        // Advancing past the slot where standstill was detected is equivalent to observing the
        // later finalization that normally clears it.
        if let Some(standstill_slot) = local_context.standstill_slot
            && standstill_slot < effective_root
        {
            local_context.standstill_slot = None;
            info!(
                "{}: Standstill initially detected at slot={standstill_slot} has ended at \
                 restored effective root {effective_root}",
                local_context.my_pubkey
            );
        }
        Ok(())
    }

    fn send_vote_history_to_consensus_pool(
        my_pubkey: &Pubkey,
        vctx: &mut VotingContext,
    ) -> Result<(), VoteError> {
        let root = vctx
            .vote_history
            .root()
            .max(vctx.sharable_banks.root().slot());
        let votes = vctx.vote_history.votes_cast_since(root.saturating_sub(1));
        for vote in votes {
            info!("{my_pubkey}: Initializing consensus pool with restored vote {vote:?}");
            create_and_send_own_vote_message(vote, vctx, /* respect_wait_to_vote */ false)?;
        }

        Ok(())
    }

    fn get_block_parent_block(bank: &Bank) -> (Block, Block) {
        let slot = bank.slot();
        let block = Block {
            slot,
            block_id: bank.block_id().expect("Block id must be set upstream"),
        };
        let parent_slot = bank.parent_slot();
        let parent_block_id = bank.parent_block_id().unwrap_or_else(|| {
            // To account for child of genesis and snapshots we insert a
            // default block id here. Charlie is working on a SIMD to add block
            // id to snapshots, which can allow us to remove this and update
            // the default case in parent ready tracker.
            trace!("Using default block id for {slot} parent {parent_slot}");
            BlockId::default()
        });
        let parent_block = Block {
            slot: parent_slot,
            block_id: parent_block_id,
        };
        (block, parent_block)
    }

    /// Tries to vote notarize on `block`:
    /// - We have not voted notarize or skip for `slot(block)`
    /// - Either it's the first leader block of the window and we are parent ready
    /// - or it's a consecutive slot and we have voted notarize on the parent
    ///
    /// The boolean in the Result indicates whether we actually voted notarize.
    /// An error returned will cause the voting process to be aborted.
    fn try_notar(
        my_pubkey: &Pubkey,
        Block { slot, block_id }: Block,
        parent_block: Block,
        pending_blocks: &mut PendingBlocks,
        voting_context: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<bool, VoteError> {
        if voting_context.vote_history.voted(slot) {
            return Ok(false);
        }
        // SIGAUDIT GD1, Review 15 S4: every notarize path (pending blocks
        // included) skips a block off the newest certified checkpoint's
        // chain, and none while PQ finality is halted under the binding.
        if voting_context.x1_voting_halted() || !voting_context.x1_admits(&Block { slot, block_id })
        {
            return Ok(false);
        }

        if leader_slot_index(slot) == 0 || slot == 1 {
            if !voting_context
                .vote_history
                .is_parent_ready(slot, &parent_block)
            {
                // Need to ingest more certificates first
                return Ok(false);
            }
        } else {
            if parent_block.slot.saturating_add(1) != slot {
                // Non consecutive
                return Ok(false);
            }
            if voting_context.vote_history.voted_notar(parent_block.slot)
                != Some(parent_block.block_id)
            {
                // Voted skip, or notarize on a different version of the parent
                return Ok(false);
            }
        }

        info!("{my_pubkey}: Voting notarize for {slot} {block_id}");
        if let Some(bls_op) = insert_vote_and_create_bls_message(
            Vote::new_notarization_vote(Block { slot, block_id }),
            voting_context,
        )? {
            votes.push(bls_op);
        }
        update_commitment_cache(
            my_pubkey,
            CommitmentType::Notarize,
            slot,
            &voting_context.commitment_sender,
        );
        pending_blocks.remove(&slot);

        Self::try_final(my_pubkey, Block { slot, block_id }, voting_context, votes)?;

        Ok(true)
    }

    /// Checks the pending blocks that have completed replay to see if they
    /// are eligble to be voted on now
    fn check_pending_blocks(
        my_pubkey: &Pubkey,
        pending_blocks: &mut PendingBlocks,
        voting_context: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<(), VoteError> {
        let blocks_to_check: Vec<(Block, Block)> = pending_blocks
            .values()
            .flat_map(|blocks| blocks.iter())
            .copied()
            .collect();

        for (block, parent_block) in blocks_to_check {
            Self::try_notar(
                my_pubkey,
                block,
                parent_block,
                pending_blocks,
                voting_context,
                votes,
            )?;
        }
        Ok(())
    }

    /// Tries to send a finalize vote for the block if
    /// - the block has a notarization certificate
    /// - we have not already voted finalize
    /// - we voted notarize for the block
    /// - we have not voted skip, notarize fallback or skip fallback in the slot (bad window)
    ///
    /// The boolean in the Result indicates whether we actually voted finalize.
    /// An error returned will cause the voting process to be aborted.
    fn try_final(
        my_pubkey: &Pubkey,
        block: Block,
        voting_context: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<bool, VoteError> {
        if !voting_context.vote_history.is_block_notarized(&block)
            || voting_context.vote_history.its_over(block.slot)
            || voting_context.vote_history.bad_window(block.slot)
        {
            return Ok(false);
        }

        if voting_context
            .vote_history
            .voted_notar(block.slot)
            .is_none_or(|bid| bid != block.block_id)
        {
            return Ok(false);
        }

        info!("{my_pubkey}: Voting finalize for {}", block.slot);
        if let Some(bls_op) = insert_vote_and_create_bls_message(
            Vote::new_finalization_vote(block.slot),
            voting_context,
        )? {
            votes.push(bls_op);
        }
        Ok(true)
    }

    /// Cast a notarize-fallback vote for `block`, unless its slot is at or
    /// below the root, this node has not voted in the slot (SafeToNotar requires
    /// it; it no longer holds after set-identity to a fresh vote history),
    /// it voted notarize for this very block (the pair is invalid to
    /// peers), it voted to finalize the slot or it already voted
    /// notarize-fallback for the block. The caller has checked the X1
    /// certified-chain admission. Returns whether a vote message was
    /// produced (a hot spare or non-voting node records the vote in its
    /// history, as upstream, but sends nothing).
    fn try_notar_fallback(
        my_pubkey: &Pubkey,
        block: Block,
        vctx: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<bool, EventLoopError> {
        if block.slot <= vctx.vote_history.root()
            || !vctx.vote_history.voted(block.slot)
            || vctx.vote_history.voted_notar(block.slot) == Some(block.block_id)
            || vctx.vote_history.its_over(block.slot)
            || vctx
                .vote_history
                .voted_notar_fallback(block.slot, block.block_id)
        {
            return Ok(false);
        }
        info!("{my_pubkey}: Voting notarize-fallback for {block:?}");
        let Some(bls_op) =
            insert_vote_and_create_bls_message(Vote::new_notarization_fallback_vote(block), vctx)?
        else {
            return Ok(false);
        };
        votes.push(bls_op);
        Ok(true)
    }

    /// X1 (Review S1, PR4 first-slot): retry the held SafeToNotar blocks the
    /// certified-chain check admits now, from the block's bank or its
    /// committed parent chain ([`VotingContext::x1_admits_by_ancestry`]).
    /// Kept while voting is halted; dropped at or below the root and once
    /// voted on or declined.
    fn retry_deferred_safe_to_notar(
        ctx: &SharedContext,
        local_context: &mut LocalContext,
        vctx: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<(), EventLoopError> {
        if local_context.x1_deferred_safe_to_notar.is_empty() || vctx.x1_voting_halted() {
            return Ok(());
        }
        let root = vctx.vote_history.root();
        let held = std::mem::take(&mut local_context.x1_deferred_safe_to_notar);
        for block in held {
            if block.slot <= root {
                continue;
            }
            if !vctx.x1_admits_by_ancestry(&block, &ctx.blockstore) {
                local_context.x1_deferred_safe_to_notar.insert(block);
                continue;
            }
            if Self::try_notar_fallback(&local_context.my_pubkey, block, vctx, votes)? {
                info!(
                    "{}: X1 PQ finality: held SafeToNotar {block:?} admitted on retry, cast the \
                     deferred notarize-fallback vote",
                    local_context.my_pubkey
                );
            }
        }
        Ok(())
    }

    /// X1: [`Self::retry_deferred_safe_to_notar`] from the event loop, at most
    /// every [`X1_HELD_RETRY_INTERVAL`] while blocks are held; the votes are
    /// sent at once.
    fn x1_maybe_retry_held(
        ctx: &SharedContext,
        vctx: &mut VotingContext,
        local_context: &mut LocalContext,
        retried_at: &mut Instant,
    ) -> Result<(), EventLoopError> {
        if local_context.x1_deferred_safe_to_notar.is_empty()
            || retried_at.elapsed() < X1_HELD_RETRY_INTERVAL
        {
            return Ok(());
        }
        *retried_at = Instant::now();
        let mut votes = vec![];
        Self::retry_deferred_safe_to_notar(ctx, local_context, vctx, &mut votes)?;
        for vote in votes {
            local_context.stats.incr_vote(&vote);
            nonblocking_send(
                &local_context.my_pubkey,
                &vctx.bls_sender,
                vote,
                "bls_sender",
            )
            .map_err(EventLoopError::ChannelDisconnected)?;
        }
        Ok(())
    }

    /// X1: the next votor event, or `None` after an idle timeout. First runs
    /// the held SafeToNotar retry tick ([`Self::x1_maybe_retry_held`]); while
    /// blocks are held it waits at most [`X1_HELD_RETRY_INTERVAL`], so the
    /// tick runs at that period on an idle channel.
    fn x1_receive_event(
        ctx: &SharedContext,
        vctx: &mut VotingContext,
        local_context: &mut LocalContext,
        retried_at: &mut Instant,
        event_receiver: &VotorEventReceiver,
    ) -> Result<Option<VotorEvent>, EventLoopError> {
        Self::x1_maybe_retry_held(ctx, vctx, local_context, retried_at)?;
        let idle = if local_context.x1_deferred_safe_to_notar.is_empty() {
            Duration::from_secs(1)
        } else {
            X1_HELD_RETRY_INTERVAL
        };
        select! {
            recv(event_receiver) -> msg => msg
                .map(Some)
                .map_err(|_| EventLoopError::ChannelDisconnected("votor_event_receiver")),
            default(idle) => Ok(None),
        }
    }

    /// X1 (PR4 first-slot): a held SafeToNotar block that the check does not
    /// admit (not received, another version of the slot held, or full with
    /// an ancestor missing): fetch it by id, without releasing ML-DSA FEC
    /// root filtering. Block-id repair queues its parent when the block is
    /// already full, and drops a repeat of a block it is fetching.
    fn x1_fetch_held(
        ctx: &SharedContext,
        local_context: &LocalContext,
        block: Block,
    ) -> Result<(), EventLoopError> {
        info!(
            "{}: X1 PQ finality: held SafeToNotar {block:?} not admitted, fetching it and its \
             chain (FetchHeldBlock)",
            local_context.my_pubkey
        );
        blocking_send(
            &local_context.my_pubkey,
            &ctx.repair_event_sender,
            RepairEvent::FetchHeldBlock { block },
            "repair_event_sender",
        )
        .map_err(EventLoopError::ChannelDisconnected)
    }

    fn try_skip_window(
        my_pubkey: &Pubkey,
        slot: Slot,
        pending_blocks: &mut PendingBlocks,
        voting_context: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<(), VoteError> {
        // In case we set root in the middle of a leader window,
        // it's not necessary to vote skip prior to it and we won't
        // be able to check vote history if we've already voted on it
        let root_slot = voting_context
            .vote_history
            .root()
            .max(voting_context.sharable_banks.root().slot());
        let start = first_of_consecutive_leader_slots(slot).max(root_slot);
        for s in start..=last_of_consecutive_leader_slots(slot) {
            if voting_context.vote_history.voted(s) {
                continue;
            }
            info!("{my_pubkey}: Voting skip for {s}");
            if let Some(bls_op) =
                insert_vote_and_create_bls_message(Vote::new_skip_vote(s), voting_context)?
            {
                votes.push(bls_op);
            }
            pending_blocks.remove(&s);
        }
        Ok(())
    }

    /// Refresh all votes cast for slots > highest_finalized_slot
    fn refresh_votes(
        my_pubkey: &Pubkey,
        highest_finalized_slot: Slot,
        voting_context: &mut VotingContext,
        votes: &mut Vec<BLSOp>,
    ) -> Result<(), VoteError> {
        let mut refreshed_votes = Vec::new();
        for vote in voting_context
            .vote_history
            .votes_cast_since(highest_finalized_slot)
        {
            info!("{my_pubkey}: Refreshing vote {vote:?}");
            if let Some(vote_msg) = generate_refresh_vote_message(vote, voting_context)? {
                refreshed_votes.push(Arc::new(vote_msg));
            }
        }
        if !refreshed_votes.is_empty() {
            votes.push(BLSOp::RefreshVotes {
                votes: refreshed_votes,
            });
        }
        Ok(())
    }

    /// Checks if we can set root on a new block
    /// The block must be:
    /// - Present in bank forks
    /// - Newer than the current root
    /// - We must have already voted on bank.slot()
    /// - Bank is frozen and finished shredding
    /// - Block has a finalization certificate
    ///
    /// If so set root on the highest block that fits these conditions
    ///
    /// Additionally check if any of the finalized blocks is frozen with a bank hash mismatch.
    /// If so panic as it is unrecoverable.
    fn check_rootable_blocks_and_bank_hash_mismatches(
        my_pubkey: &Pubkey,
        ctx: &SharedContext,
        vctx: &mut VotingContext,
        rctx: &RootContext,
        pending_blocks: &mut PendingBlocks,
        finalized_blocks: &mut BTreeSet<Block>,
        received_shred: &mut BTreeSet<Slot>,
        x1_deferred_safe_to_notar: &mut BTreeSet<Block>,
        stats: &mut EventHandlerStats,
    ) {
        let bank_forks_r = ctx.bank_forks.read().unwrap();
        let old_root = bank_forks_r.root().max(vctx.vote_history.root());
        // PR4 e2e M2: the lowest candidate past the PQ rooting cap, rooted
        // only if none within the cap is rootable and the cap is released.
        let mut x1_past_limit: Option<(Block, solana_hash::Hash)> = None;
        let rootable = finalized_blocks
            .iter()
            .filter_map(|&block| {
                let bank = bank_forks_r.get(block.slot)?;

                // Check for bank hash mismatch
                if bank.is_frozen()
                    && bank.block_id() == Some(block.block_id)
                    && let Some(expected_hash) = bank.expected_bank_hash()
                    && expected_hash != bank.hash()
                {
                    if let Err(err) = bank_hash_details::write_bank_hash_details_file(&bank) {
                        error!("Unable to write bank hash details file: {err}");
                    }
                    panic!(
                        "{my_pubkey}: Block {block:?} has been finalized, however we have a bank \
                         hash mismatch. The cluster bank hash is {expected_hash} however we \
                         computed {}. At this point we will be unable to recover. Ensure that you \
                         are running a supported Agave version for this cluster. If this is not \
                         operator error,please save a copy of your ledger to share on discord and \
                         restart from a snapshot > {}.",
                        bank.hash(),
                        block.slot
                    );
                }

                // Check if this block is rootable
                if !(block.slot > old_root
                    && vctx.vote_history.voted(block.slot)
                    && bank.is_frozen()
                    && bank.block_id().is_some_and(|bid| bid == block.block_id))
                {
                    return None;
                }
                // SIGAUDIT GD1: under the consensus binding not while
                // halted, not past the cap (PR4 e2e M2: unless released),
                // only on the certified chain.
                match vctx.x1_root_check(&bank, old_root, |slot| bank_forks_r.get(slot)) {
                    RootCheck::Allowed => Some((block, bank.hash())),
                    RootCheck::PastLimit => {
                        if x1_past_limit.is_none_or(|(lowest, _)| block.slot < lowest.slot) {
                            x1_past_limit = Some((block, bank.hash()));
                        }
                        None
                    }
                    RootCheck::Refused => None,
                }
            })
            .max_by_key(|(block, _)| block.slot);
        let Some((new_root, bank_hash)) = rootable.or(x1_past_limit) else {
            // No rootable banks
            return;
        };
        // X1 (gap 1): the ML-DSA checkpoints this root finalizes, found while
        // the banks between the two roots are still linked.
        let x1_pq_rooted = rctx.x1_pq_rooted_sender.as_ref().and_then(|sender| {
            let bank = bank_forks_r.get(new_root.slot)?;
            pq_checkpoint::is_active(&bank).then(|| {
                let (checkpoints, banks) = pq_checkpoint::rooted_checkpoint_banks(
                    old_root,
                    &bank,
                    pq_checkpoint::checkpoint_interval(&bank, pq_checkpoint::CHECKPOINT_INTERVAL),
                )
                .into_iter()
                .unzip();
                (
                    sender,
                    pq_checkpoint::PqRooted {
                        root: new_root.slot,
                        checkpoints,
                        banks,
                        root_bank: Some(bank.clone()),
                    },
                )
            })
        });
        drop(bank_forks_r);
        if let Some((sender, rooted)) = x1_pq_rooted {
            // External audit I7: a full channel does not lose the
            // checkpoints: they go with the next root advance.
            let mut carry = rctx.x1_pq_rooted_carry.lock().unwrap();
            let rooted = match carry.take() {
                Some(older) => rooted.merged_after(older),
                None => rooted,
            };
            match sender.try_send(rooted) {
                Ok(()) => {}
                Err(crossbeam_channel::TrySendError::Full(rooted)) => {
                    warn!(
                        "{my_pubkey}: X1 PQ checkpoint channel full: root {} sent with the next",
                        rooted.root
                    );
                    *carry = Some(rooted);
                }
                Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                    warn!("{my_pubkey}: X1 PQ checkpoint channel closed");
                }
            }
        }
        root_utils::set_root(
            my_pubkey,
            new_root,
            bank_hash,
            ctx,
            vctx,
            rctx,
            pending_blocks,
            finalized_blocks,
            received_shred,
            x1_deferred_safe_to_notar,
        );
        stats.set_root(new_root.slot);
    }

    pub(crate) fn join(self) -> thread::Result<()> {
        self.t_event_handler.join()
    }
}

/// Sends a repair event to the block ID repair service.
fn request_repair(
    sender: &RepairEventSender,
    my_pubkey: &Pubkey,
    block: Block,
) -> Result<(), EventLoopError> {
    let event = RepairEvent::FetchBlock { block };
    blocking_send(my_pubkey, sender, event, "repair_event_sender")
        .map_err(EventLoopError::ChannelDisconnected)
}

/// Updates the latest switch-bank request for replay to consume.
fn request_switch(latest: &LatestSwitchRequest, my_pubkey: Pubkey, block: Block) {
    let event = SwitchBankEvent::Switch { block };
    if let Some(prev) = latest.try_advance(event) {
        trace!("{my_pubkey}: Overwriting previous switch request {prev:?} with ({block:?})");
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            commitment::CommitmentAggregationData,
            event::{LeaderWindowInfo, RepairEventReceiver},
            slot_clock::SharedAlpenglowSlotClock,
            vote_history_storage::{
                FileVoteHistoryStorage, SavedVoteHistory, SavedVoteHistoryVersions,
                VoteHistoryStorage,
            },
            voting_service::BLSOp,
        },
        agave_bls_sigverify::{metric_types::ConsensusMetricsEventReceiver, rewards::RewardInput},
        agave_votor_messages::{
            consensus_message::{BLS_KEYPAIR_DERIVE_SEED, VoteMessage},
            wire::get_vote_payload_to_sign,
        },
        crossbeam_channel::{Receiver, Sender, TryRecvError, bounded},
        parking_lot::RwLock as PlRwLock,
        solana_bls_signatures::{keypair::Keypair as BLSKeypair, signature::SignatureAffine},
        solana_gossip::{cluster_info::ClusterInfo, contact_info::ContactInfo},
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_ledger::{
            blockstore::Blockstore, blockstore_options::BlockstoreOptions, get_tmp_ledger_path,
            leader_schedule_cache::LeaderScheduleCache,
        },
        solana_net_utils::SocketAddrSpace,
        solana_runtime::{
            bank::{Bank, BankTestConfig, SlotLeader},
            bank_forks::BankForks,
            bank_forks_controller::{BankForksController, BankForksControllerError},
            genesis_utils::{ValidatorVoteKeypairs, create_genesis_config_with_vote_accounts},
            installed_scheduler_pool::BankWithScheduler,
        },
        solana_streamer::evicting_sender::EvictingSender,
        std::{
            collections::HashMap,
            fs::remove_file,
            path::PathBuf,
            sync::{Arc, RwLock},
            time::Instant,
        },
        tempfile::TempDir,
    };

    struct EventHandlerTestContext {
        bls_receiver: Receiver<BLSOp>,
        commitment_receiver: Receiver<CommitmentAggregationData>,
        own_vote_receiver: Receiver<VoteMessage>,
        #[allow(dead_code)] // Keep receiver alive to prevent SenderDisconnected errors
        own_reward_aggregates_receiver: Receiver<RewardInput>,
        bank_forks: Arc<RwLock<BankForks>>,
        my_bls_keypair: BLSKeypair,
        timer_manager: Arc<PlRwLock<TimerManager>>,
        leader_window_info_receiver: Receiver<LeaderWindowInfo>,
        highest_parent_ready: Arc<RwLock<(Slot, Block)>>,
        drop_bank_receiver: Receiver<Vec<BankWithScheduler>>,
        cluster_info: Arc<ClusterInfo>,
        consensus_metrics_receiver: ConsensusMetricsEventReceiver,
        #[allow(dead_code)] // Keep receiver alive to prevent SenderDisconnected errors
        repair_event_receiver: RepairEventReceiver,
        shared_context: SharedContext,
        voting_context: VotingContext,
        root_context: RootContext,
        local_context: LocalContext,
        bls_ops: Vec<BLSOp>,
        vote_history_storage: Arc<FileVoteHistoryStorage>,
        // Keep the temp directory alive for vote history and bank hash details.
        _test_dir: TempDir,
    }

    struct DirectBankForksController {
        my_pubkey: Pubkey,
        bank_forks: Arc<RwLock<BankForks>>,
        blockstore: Arc<Blockstore>,
        leader_schedule_cache: Arc<LeaderScheduleCache>,
        drop_bank_sender: Sender<Vec<BankWithScheduler>>,
    }

    impl BankForksController for DirectBankForksController {
        fn insert_bank(&self, bank: Bank) -> Result<BankWithScheduler, BankForksControllerError> {
            Ok(self.bank_forks.write().unwrap().insert(bank))
        }

        fn enqueue_set_root(&self, new_root: Block) {
            let new_root = new_root.slot;
            root_utils::check_and_handle_new_root(
                new_root,
                new_root,
                None,
                Some(new_root),
                &None,
                None,
                &self.drop_bank_sender,
                &self.blockstore,
                &self.leader_schedule_cache,
                &self.bank_forks,
                None,
                &self.my_pubkey,
                |_| {},
            );
        }

        fn clear_bank(&self, slot: Slot) -> Result<(), BankForksControllerError> {
            let bank_to_clear = self.bank_forks.read().unwrap().get_with_scheduler(slot);
            if let Some(bank) = bank_to_clear {
                let _ = bank.wait_for_completed_scheduler();
            }

            self.bank_forks.write().unwrap().clear_bank(slot, false);
            Ok(())
        }
    }

    fn setup() -> EventHandlerTestContext {
        setup_with(|_, _| {})
    }

    /// [`setup`], with `genesis_hook` run on the genesis config first.
    fn setup_with(
        genesis_hook: impl FnOnce(
            &mut solana_runtime::genesis_utils::GenesisConfigInfo,
            &[ValidatorVoteKeypairs],
        ),
    ) -> EventHandlerTestContext {
        let (bls_sender, bls_receiver) = bounded(1024);
        let (commitment_sender, commitment_receiver) = bounded(1024);
        let (own_vote_sender, own_vote_receiver) = EvictingSender::new_bounded(1024);
        let (reward_aggregates_sender, reward_aggregates_receiver) = bounded(1024);
        let (drop_bank_sender, drop_bank_receiver) = bounded(1024);
        let exit = Arc::new(AtomicBool::new(false));
        let (event_sender, _event_receiver) = bounded(1024);
        let (consensus_metrics_sender, consensus_metrics_receiver) = bounded(1024);
        let (leader_window_info_sender, leader_window_info_receiver) = bounded(1024);
        let (repair_event_sender, repair_event_receiver) = bounded(1024);
        let latest_switch_request = LatestSwitchRequest::default();

        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let stakes = (0..validator_keypairs.len())
            .rev()
            .map(|i| 100_u64.saturating_add(i as u64))
            .collect::<Vec<_>>();
        let mut genesis =
            create_genesis_config_with_vote_accounts(1_000_000_000, &validator_keypairs, stakes);
        genesis_hook(&mut genesis, &validator_keypairs);
        let my_index = 0;
        let my_node_keypair = validator_keypairs[my_index].node_keypair.insecure_clone();
        let my_vote_keypair = validator_keypairs[my_index].vote_keypair.insecure_clone();
        let my_bls_keypair =
            BLSKeypair::derive_from_signer(&my_vote_keypair, BLS_KEYPAIR_DERIVE_SEED).unwrap();
        let test_dir = TempDir::new().unwrap();
        let mut bank_test_config = BankTestConfig::default();
        bank_test_config.accounts_db_config.bank_hash_details_dir = test_dir.path().to_path_buf();
        let bank0 = Bank::new_with_paths_for_tests(
            &genesis.genesis_config,
            Some(bank_test_config),
            vec![],
            None,
        );
        let bank_forks = BankForks::new_rw_arc(bank0);
        let contact_info = ContactInfo::new_localhost(&my_node_keypair.pubkey(), 0);
        let cluster_info = Arc::new(ClusterInfo::new(
            contact_info,
            Arc::new(my_node_keypair.insecure_clone()),
            SocketAddrSpace::Unspecified,
        ));
        let timer_manager = Arc::new(PlRwLock::new(TimerManager::new(
            cluster_info.clone(),
            event_sender,
            exit,
            Arc::default(),
            Arc::new(MigrationStatus::default()),
        )));
        let blockstore = Arc::new(
            Blockstore::open_with_options(
                &get_tmp_ledger_path!(),
                BlockstoreOptions::default_for_tests(),
            )
            .unwrap(),
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(
            &bank_forks.read().unwrap().root_bank(),
        ));
        let bank_forks_controller = Arc::new(DirectBankForksController {
            my_pubkey: my_node_keypair.pubkey(),
            bank_forks: bank_forks.clone(),
            blockstore: blockstore.clone(),
            leader_schedule_cache: leader_schedule_cache.clone(),
            drop_bank_sender: drop_bank_sender.clone(),
        });
        let highest_parent_ready = Arc::new(RwLock::default());
        let alpenglow_slot_clock = SharedAlpenglowSlotClock::default();

        let vote_history_storage =
            Arc::new(FileVoteHistoryStorage::new(test_dir.path().to_path_buf()));
        let shared_context = SharedContext {
            cluster_info: cluster_info.clone(),
            alpenglow_slot_clock,
            bank_forks: bank_forks.clone(),
            vote_history_storage: vote_history_storage.clone(),
            leader_window_info_sender,
            blockstore: blockstore.clone(),
            highest_parent_ready: highest_parent_ready.clone(),
            repair_event_sender,
            latest_switch_request,
        };

        let mut vote_history = VoteHistory::new(my_node_keypair.pubkey(), 0);
        vote_history.initialize_genesis(Block::default());
        let voting_context = VotingContext {
            cluster_info: cluster_info.clone(),
            identity_keypair: Arc::new(my_node_keypair.insecure_clone()),
            sharable_banks: bank_forks.read().unwrap().sharable_banks(),
            vote_history,
            bls_sender,
            commitment_sender,
            vote_account_pubkey: my_vote_keypair.pubkey(),
            wait_to_vote_slot: None,
            authorized_voter_keypairs: Arc::new(RwLock::new(vec![Arc::new(my_vote_keypair)])),
            vote_history_storage: vote_history_storage.clone(),
            derived_bls_keypairs: HashMap::new(),
            configured_bls_keypairs: Arc::default(),
            own_vote_sender,
            own_reward_sender: reward_aggregates_sender,
            consensus_metrics_sender,
            leader_schedule: leader_schedule_cache,
            x1_pq_finality: None,
        };

        let root_context = RootContext {
            bank_notification_sender: None,
            bank_forks_controller,
            x1_pq_rooted_sender: None,
            x1_pq_rooted_carry: std::sync::Mutex::default(),
        };

        let local_context = LocalContext {
            my_pubkey: my_node_keypair.pubkey(),
            genesis_block: Block::default(),
            pending_blocks: BTreeMap::new(),
            finalized_blocks: BTreeSet::new(),
            received_shred: BTreeSet::new(),
            stats: EventHandlerStats::default(),
            standstill_slot: None,
            x1_deferred_safe_to_notar: BTreeSet::new(),
        };

        EventHandlerTestContext {
            bls_receiver,
            commitment_receiver,
            own_vote_receiver,
            own_reward_aggregates_receiver: reward_aggregates_receiver,
            bank_forks,
            my_bls_keypair,
            timer_manager,
            leader_window_info_receiver,
            drop_bank_receiver,
            cluster_info,
            consensus_metrics_receiver,
            repair_event_receiver,
            highest_parent_ready,
            shared_context,
            voting_context,
            root_context,
            local_context,
            bls_ops: vec![],
            vote_history_storage,
            _test_dir: test_dir,
        }
    }

    impl EventHandlerTestContext {
        fn send_parent_ready_event(&mut self, slot: Slot, parent_block: Block) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::ParentReady { slot, parent_block },
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_timeout_event(&mut self, slot: Slot) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::Timeout(slot),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_block_event(&mut self, slot: Slot, bank: Arc<Bank>) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::Block(CompletedBlock { slot, bank }),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_block_notarized_event(&mut self, block: Block) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::BlockNotarized(block),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_timeout_crashed_leader_event(&mut self, slot: Slot) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::TimeoutCrashedLeader(slot),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_first_shred_event(&mut self, slot: Slot) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::FirstShred(slot),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_safe_to_notar_event(&mut self, block: Block) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::SafeToNotar(block),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_safe_to_skip_event(&mut self, slot: Slot) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::SafeToSkip(slot),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_produce_window_event(
            &mut self,
            start_slot: Slot,
            end_slot: Slot,
            parent_block: Block,
        ) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::ProduceWindow(LeaderWindowInfo {
                    start_slot,
                    end_slot,
                    parent_block,
                    block_timer: Instant::now(),
                }),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_finalized_event(&mut self, block: Block, is_fast_finalization: bool) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::Finalized(block, is_fast_finalization),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_set_identity_event(&mut self) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::SetIdentity,
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn send_standstill_event(&mut self, highest_finalized_slot: Slot) {
            let mut new_ops = EventHandler::handle_event(
                VotorEvent::Standstill(highest_finalized_slot),
                &self.timer_manager,
                &self.shared_context,
                &mut self.voting_context,
                &self.root_context,
                &mut self.local_context,
            )
            .unwrap();
            self.bls_ops.append(&mut new_ops);
        }

        fn create_block_only(&mut self, slot: Slot, parent_bank: Arc<Bank>) -> Arc<Bank> {
            let bank = Bank::new_from_parent(parent_bank, SlotLeader::new_unique(), slot);
            bank.set_block_id(Some(BlockId::new_unique()));
            bank.freeze();
            let mut bank_forks_w = self.bank_forks.write().unwrap();
            bank_forks_w.insert(bank);
            bank_forks_w.get(slot).unwrap()
        }

        fn create_block_and_send_block_event(
            &mut self,
            slot: Slot,
            parent_bank: Arc<Bank>,
        ) -> Arc<Bank> {
            let bank = self.create_block_only(slot, parent_bank);
            self.send_block_event(slot, bank.clone());
            bank
        }

        fn check_for_votes(&mut self, expected_votes: &[Vote]) {
            for v in expected_votes {
                let expected_message = self.expected_vote_message(v);
                let mut found = false;
                self.bls_ops.retain_mut(|bls_op| match bls_op {
                    BLSOp::PushVote { vote, .. } => {
                        let keep = vote.as_ref() != &expected_message;
                        found |= !keep;
                        keep
                    }
                    BLSOp::RefreshVotes { votes } => {
                        let previous_len = votes.len();
                        votes.retain(|vote| vote.as_ref() != &expected_message);
                        found |= votes.len() != previous_len;
                        !votes.is_empty()
                    }
                    BLSOp::PushCertificates { .. } | BLSOp::RefreshCertificates { .. } => true,
                });
                assert!(found, "Did not find expected vote: {expected_message:?}");
            }
        }

        fn expected_vote_message(&self, expected_vote: &Vote) -> VoteMessage {
            let payload =
                get_vote_payload_to_sign(*expected_vote, self.cluster_info.my_shred_version());
            let signature = SignatureAffine::from(self.my_bls_keypair.sign(&payload));
            let root_bank = self.bank_forks.read().unwrap().root_bank();
            let rank_map = root_bank.get_rank_map(expected_vote.slot()).unwrap();
            let stake = rank_map.get_pubkey_stake_entry(0).unwrap().stake;
            VoteMessage {
                vote: *expected_vote,
                rank: 0,
                signature,
                stake,
            }
        }

        fn check_for_vote(&mut self, expected_vote: &Vote) {
            let expected_message = self.expected_vote_message(expected_vote);
            let mut found = false;
            self.bls_ops.retain_mut(|bls_op| match bls_op {
                BLSOp::PushVote { vote, .. } => {
                    let keep = vote.as_ref() != &expected_message;
                    found |= !keep;
                    keep
                }
                BLSOp::RefreshVotes { votes } => {
                    let previous_len = votes.len();
                    votes.retain(|vote| vote.as_ref() != &expected_message);
                    found |= votes.len() != previous_len;
                    !votes.is_empty()
                }
                BLSOp::PushCertificates { .. } | BLSOp::RefreshCertificates { .. } => true,
            });
            assert!(found, "Did not find expected vote: {expected_message:?}");
            // Also check own_vote_receiver
            let own_vote_msg = self.own_vote_receiver.try_recv().unwrap();
            assert_eq!(own_vote_msg, expected_message);
        }

        fn check_for_own_vote(&self, expected_vote: &Vote) {
            let expected_message = self.expected_vote_message(expected_vote);
            let own_vote_msg = self.own_vote_receiver.try_recv().unwrap();
            assert_eq!(own_vote_msg, expected_message);
        }

        fn check_for_own_votes(&self, expected_votes: &[Vote]) {
            let mut received_messages = Vec::with_capacity(expected_votes.len());
            for _ in expected_votes {
                let vote_msg = self.own_vote_receiver.try_recv().unwrap();
                received_messages.push(vote_msg.clone());
            }

            for expected_vote in expected_votes {
                let expected_message = self.expected_vote_message(expected_vote);
                let index = received_messages
                    .iter()
                    .position(|message| message == &expected_message)
                    .unwrap_or_else(|| panic!("missing own vote {expected_vote:?}"));
                received_messages.remove(index);
            }
            assert!(received_messages.is_empty());
        }

        fn check_no_own_vote(&self) {
            assert_eq!(
                self.own_vote_receiver.try_recv().err(),
                Some(TryRecvError::Empty)
            );
        }

        fn check_for_commitment(&mut self, expected_type: CommitmentType, expected_slot: Slot) {
            let commitment = self.commitment_receiver.try_recv().unwrap();
            assert_eq!(commitment.commitment_type, expected_type);
            assert_eq!(commitment.slot, expected_slot);
        }

        fn check_no_vote_or_commitment(&mut self) {
            assert_eq!(
                self.bls_receiver.try_recv().err(),
                Some(TryRecvError::Empty)
            );
            assert_eq!(
                self.commitment_receiver.try_recv().err(),
                Some(TryRecvError::Empty)
            );
        }

        fn check_parent_ready_slot(&self, expected: (Slot, Block)) {
            assert_eq!(*self.highest_parent_ready.read().unwrap(), expected);
            let slot = expected.0;
            self.check_timeout_set(slot);
        }

        fn check_timeout_set(&self, expected_slot: Slot) {
            assert!(self.timer_manager.read().is_timeout_set(expected_slot));
        }

        fn check_alpenglow_slot(&self, expected_slot: Slot) {
            let slot_info = self
                .shared_context
                .alpenglow_slot_clock
                .load()
                .expect("Votor should have published an Alpenglow slot");
            assert_eq!(slot_info.slot, expected_slot);
            assert_eq!(
                slot_info.slot_duration,
                Duration::from_nanos_u128(
                    self.voting_context
                        .sharable_banks
                        .root()
                        .ns_per_slot_at_slot(expected_slot)
                )
            );
        }

        fn check_for_metrics_event(&self, expected: ConsensusMetricsEvent) {
            let event = self
                .consensus_metrics_receiver
                .try_recv()
                .expect("Should receive metrics event");
            assert_eq!(event.1, expected);
        }

        fn crate_vote_history_storage_and_switch_identity(
            &mut self,
            new_identity: &Keypair,
        ) -> PathBuf {
            let saved_vote_history =
                SavedVoteHistory::new(&VoteHistory::new(new_identity.pubkey(), 0), &new_identity)
                    .unwrap();
            assert!(
                self.vote_history_storage
                    .store(&SavedVoteHistoryVersions::from(saved_vote_history),)
                    .is_ok()
            );
            self.cluster_info
                .set_keypair(Arc::new(new_identity.insecure_clone()));

            self.send_set_identity_event();
            self.vote_history_storage.filename(&new_identity.pubkey())
        }
    }

    #[test]
    fn test_received_block_event_and_parent_ready_event() {
        // Test different orders of received block event and parent ready event
        // some will send Notarize immediately, some will wait for parent ready
        let mut test_context = setup();
        // Received block event which says block has completed replay

        // If there is a parent ready for block 1 Notarization is sent out.
        let slot = 1;
        test_context.send_parent_ready_event(slot, test_context.local_context.genesis_block);
        test_context.check_parent_ready_slot((slot, test_context.local_context.genesis_block));
        test_context.check_alpenglow_slot(slot);
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(slot, root_bank);
        let block_id_1 = bank1.block_id().unwrap();

        test_context.check_for_metrics_event(ConsensusMetricsEvent::ParentReadySeen { slot });

        // We should receive Notarize Vote for block 1
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot,
            block_id: block_id_1,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, slot);
        // Add block event for 1 again will not trigger another Notarize or commitment
        test_context.send_block_event(1, bank1.clone());
        test_context.check_no_vote_or_commitment();

        let slot = 2;
        let bank2 = test_context.create_block_and_send_block_event(slot, bank1.clone());
        test_context.check_alpenglow_slot(1);
        let block_id_2 = bank2.block_id().unwrap();

        // Because 2 is middle of window, we should see Notarize vote for block 2 even without parentready
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot,
            block_id: block_id_2,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, slot);
        // Slot 3 somehow links to block 1, should not trigger Notarize vote because it has a wrong parent (not 2)
        let _ = test_context.create_block_and_send_block_event(3, bank1);
        test_context.check_no_vote_or_commitment();

        // Slot 4 completed replay without parent ready or parent notarized should not trigger Notarize vote
        let slot = 4;
        let bank4 = test_context.create_block_and_send_block_event(slot, bank2);
        let block_id_4 = bank4.block_id().unwrap();

        // Send parent ready for slot 4 should trigger Notarize vote for slot 4
        test_context.send_parent_ready_event(
            slot,
            Block {
                slot: 2,
                block_id: block_id_2,
            },
        );
        test_context.check_parent_ready_slot((
            slot,
            Block {
                slot: 2,
                block_id: block_id_2,
            },
        ));
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot,
            block_id: block_id_4,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, slot);
    }

    #[test]
    fn test_restored_parent_ready_sets_timeout() {
        let mut test_context = setup();
        let slot = 4;
        let parent_block = Block::new_unique(3);

        assert!(
            test_context
                .voting_context
                .vote_history
                .add_parent_ready(slot, parent_block)
        );
        assert!(!test_context.timer_manager.read().is_timeout_set(slot));

        test_context.send_parent_ready_event(slot, parent_block);
        test_context.check_timeout_set(slot);
        assert_eq!(test_context.local_context.stats.timeout_set, 1);
    }

    #[test]
    fn test_received_block_notarized_and_timeout() {
        // Test block notarized event will trigger Finalize vote when all conditions are met
        // But it will not trigger Finalize if any of the conditions are not met
        let mut test_context = setup();

        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1 = bank1.block_id().unwrap();

        // Add parent ready for 0 to trigger notar vote for 1
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot: 1,
            block_id: block_id_1,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, 1);
        // Send block notarized event should trigger Finalize vote
        test_context.send_block_notarized_event(Block {
            slot: 1,
            block_id: block_id_1,
        });
        test_context.check_for_vote(&Vote::new_finalization_vote(1));

        let bank2 = test_context.create_block_and_send_block_event(2, bank1);
        let block_id_2 = bank2.block_id().unwrap();
        // Both Notarize and Finalize votes should trigger for 2
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot: 2,
            block_id: block_id_2,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, 2);
        test_context.send_block_notarized_event(Block {
            slot: 2,
            block_id: block_id_2,
        });
        test_context.check_for_vote(&Vote::new_finalization_vote(2));

        // Create bank3 but do not Notarize, so Finalize vote should not trigger
        let slot = 3;
        let bank3 = test_context.create_block_only(slot, bank2);
        let block_id_3 = bank3.block_id().unwrap();
        // Check no notarization vote for 3
        test_context.check_no_vote_or_commitment();

        test_context.send_block_notarized_event(Block {
            slot,
            block_id: block_id_3,
        });
        // Check no Finalize vote for 3
        test_context.check_no_vote_or_commitment();

        // Now send Block event simulating replay completed for 3
        test_context.send_block_event(slot, bank3.clone());
        // There should be a notarization vote for 3
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot,
            block_id: block_id_3,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, slot);
        // Check there is a Finalize vote for 3
        test_context.check_for_vote(&Vote::new_finalization_vote(slot));

        // After casting finalization vote for 3, we will not send skip fallback
        test_context.send_safe_to_skip_event(slot);
        test_context.check_no_vote_or_commitment();

        // Simulate that block 4 never arrives, we create block 4 but send timeout event
        let slot = 4;
        let bank4 = test_context.create_block_only(slot, bank3);
        test_context.send_timeout_event(slot);
        test_context.check_alpenglow_slot(1);
        // We did eventually complete replay for 4
        test_context.send_block_event(slot, bank4.clone());
        // There should be a skip vote for 4 to 7 each
        test_context.check_for_vote(&Vote::new_skip_vote(slot));
        test_context.check_for_vote(&Vote::new_skip_vote(slot + 1));
        test_context.check_for_vote(&Vote::new_skip_vote(slot + 2));
        test_context.check_for_vote(&Vote::new_skip_vote(slot + 3));

        // Now we get block 5, it's replayed and we get block_notarized, but since 4~7 is a bad
        // window already, we shouldn't have notarize or finalize vote for 5
        let slot = 5;
        let bank5 = test_context.create_block_only(slot, bank4);
        test_context.send_block_event(slot, bank5);
        test_context.check_no_vote_or_commitment();
    }

    #[test]
    fn test_received_timeout_crashed_leader_and_first_shred() {
        let mut test_context = setup();

        // Simulate a crashed leader for slot 4
        test_context.send_timeout_crashed_leader_event(4);

        // Since we don't have any shred for block 4, we should vote skip for 4-7
        test_context.check_for_vote(&Vote::new_skip_vote(4));
        test_context.check_for_vote(&Vote::new_skip_vote(5));
        test_context.check_for_vote(&Vote::new_skip_vote(6));
        test_context.check_for_vote(&Vote::new_skip_vote(7));

        // Now if we received one shred for slot 8, then we should not do anything when
        // receiving timeout_crashed_leader_event for slot 8
        test_context.send_first_shred_event(8);
        assert_eq!(
            test_context.shared_context.alpenglow_slot_clock.load(),
            None
        );
        test_context.send_timeout_crashed_leader_event(8);
        test_context.check_no_vote_or_commitment();
    }

    #[test]
    fn test_try_skip_window_starts_after_unaligned_genesis() {
        let mut test_context = setup();
        let genesis_slot = 1;
        let genesis_block = Block::new_unique(genesis_slot);
        test_context
            .voting_context
            .vote_history
            .initialize_genesis(genesis_block);

        test_context.send_timeout_event(2);

        assert!(test_context.voting_context.vote_history.voted(genesis_slot));
        assert!(
            !test_context
                .voting_context
                .vote_history
                .skipped(genesis_slot)
        );
        test_context.check_for_vote(&Vote::new_skip_vote(2));
        test_context.check_for_vote(&Vote::new_skip_vote(3));
        assert!(test_context.bls_ops.is_empty());
        test_context.check_no_own_vote();
    }

    #[test]
    fn test_try_skip_window_clears_pending_blocks() {
        let mut test_context = setup();

        // Without a parent ready, the replayed block for slot 1 can't be voted on yet
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        test_context.create_block_and_send_block_event(1, root_bank);
        test_context.check_no_vote_or_commitment();
        assert!(test_context.local_context.pending_blocks.contains_key(&1));

        // Skipping the window means we will never vote notarize on the pending block
        test_context.send_timeout_event(1);
        test_context.check_for_vote(&Vote::new_skip_vote(1));
        test_context.check_for_vote(&Vote::new_skip_vote(2));
        test_context.check_for_vote(&Vote::new_skip_vote(3));
        assert!(test_context.local_context.pending_blocks.is_empty());
    }

    #[test]
    fn test_received_safe_to_notar() {
        let mut test_context = setup();

        // We can theoretically not vote skip here and test will pass, but in real world
        // safe_to_notar event only fires after we voted skip for the whole window
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank_1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1_old = bank_1.block_id().unwrap();
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);

        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot: 1,
            block_id: block_id_1_old,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, 1);

        // Now we got safe_to_notar event for slot 1 and a different block id
        let block_id_1_1 = BlockId::new_unique();
        test_context.send_safe_to_notar_event(Block {
            slot: 1,
            block_id: block_id_1_1,
        });
        // We should see rest of the window skipped
        test_context.check_for_vote(&Vote::new_skip_vote(2));
        test_context.check_for_vote(&Vote::new_skip_vote(3));
        // We should also see notarize fallback for the new block id
        test_context.check_for_vote(&Vote::new_notarization_fallback_vote(Block {
            slot: 1,
            block_id: block_id_1_1,
        }));

        // We can trigger safe_to_notar event again for a different block id
        // In this test you can trigger this any number of times, but the white paper
        // proved we can only get up to 3 different block ids on a slot, and our
        // certificate pool implementation checks that.
        let block_id_1_2 = BlockId::new_unique();
        test_context.send_safe_to_notar_event(Block {
            slot: 1,
            block_id: block_id_1_2,
        });
        // No skips this time because we already skipped the rest of the window
        // We should also see notarize fallback for the new block id
        test_context.check_for_vote(&Vote::new_notarization_fallback_vote(Block {
            slot: 1,
            block_id: block_id_1_2,
        }));

        // But getting safe_to_notar for a block id we voted before should be no-op
        test_context.send_safe_to_notar_event(Block {
            slot: 1,
            block_id: block_id_1_1,
        });
        test_context.check_no_vote_or_commitment();
    }

    #[test]
    fn test_received_safe_to_skip() {
        let mut test_context = setup();

        // The safe_to_skip event only fires after we voted notarize for the slot
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank_1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1 = bank_1.block_id().unwrap();
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);

        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot: 1,
            block_id: block_id_1,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, 1);
        // Now we got safe_to_skip event for slot 1
        test_context.send_safe_to_skip_event(1);
        // We should see rest of the window skipped
        test_context.check_for_vote(&Vote::new_skip_vote(2));
        test_context.check_for_vote(&Vote::new_skip_vote(3));
        // We should see skip fallback for slot 1
        test_context.check_for_vote(&Vote::new_skip_fallback_vote(1));

        // We can trigger safe_to_skip event again, this should be a no-op
        test_context.send_safe_to_skip_event(1);
        test_context.check_no_vote_or_commitment();
    }

    #[test]
    fn test_received_produce_window() {
        let mut test_context = setup();

        // Produce a full window of blocks
        // Assume the leader for 1-3 is us, send produce window event
        test_context.send_produce_window_event(1, 3, test_context.local_context.genesis_block);

        // Check that leader_window_info is sent via channel
        let received_leader_window_info =
            test_context.leader_window_info_receiver.try_recv().unwrap();
        assert_eq!(received_leader_window_info.start_slot, 1);
        assert_eq!(received_leader_window_info.end_slot, 3);
        assert_eq!(
            received_leader_window_info.parent_block,
            test_context.local_context.genesis_block,
        );

        // Suddenly I found out I produced block 1 already, send new produce window event
        let block_id_1 = BlockId::new_unique();
        test_context.send_produce_window_event(
            2,
            3,
            Block {
                slot: 1,
                block_id: block_id_1,
            },
        );
        let received_leader_window_info =
            test_context.leader_window_info_receiver.try_recv().unwrap();
        assert_eq!(received_leader_window_info.start_slot, 2);
        assert_eq!(received_leader_window_info.end_slot, 3);
        assert_eq!(
            received_leader_window_info.parent_block,
            Block {
                slot: 1,
                block_id: block_id_1
            }
        );
    }

    #[test]
    fn test_received_finalized() {
        let mut test_context = setup();

        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1 = bank1.block_id().unwrap();

        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);

        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot: 1,
            block_id: block_id_1,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, 1);
        // Now we got finalized event for slot 1
        test_context.send_finalized_event(
            Block {
                slot: 1,
                block_id: block_id_1,
            },
            true,
        );
        // Listen on drop bank receiver, it should get bank 0
        let dropped_banks = test_context.drop_bank_receiver.try_recv().unwrap();
        assert_eq!(dropped_banks.len(), 1);
        assert_eq!(dropped_banks[0].slot(), 0);
        // The bank forks root should be updated to 1
        assert_eq!(test_context.bank_forks.read().unwrap().root(), 1);
    }

    /// X1 (gap 1): rooting reports the root advance to the ML-DSA checkpoint
    /// service only while `enable_mldsa_finality_checkpoints` is active on
    /// the new root.
    #[test_case::test_case(true ; "gate active")]
    #[test_case::test_case(false ; "gate inactive")]
    fn test_x1_pq_checkpoint_root_hook(gate: bool) {
        // External audit M5: checkpoints need the stake anchored.
        let mut test_context = setup_with(|genesis, validators| {
            for (i, v) in validators.iter().enumerate() {
                solana_runtime::genesis_utils::anchor_genesis_vote_account(
                    &mut genesis.genesis_config,
                    &v.vote_keypair.pubkey(),
                    44,
                    &[(i as u8).wrapping_add(1); x1_mldsa_program::ML_DSA_44_PUBLIC_KEY_SIZE],
                )
                .unwrap();
            }
        });
        let (sender, receiver) = crossbeam_channel::unbounded();
        test_context.root_context.x1_pq_rooted_sender = Some(sender);
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let mut bank = Bank::new_from_parent(root_bank, SlotLeader::new_unique(), 1);
        if gate {
            bank.activate_feature(&agave_feature_set::enable_mldsa_finality_checkpoints::id());
        }
        bank.set_block_id(Some(BlockId::new_unique()));
        bank.freeze();
        let bank1 = {
            let mut bank_forks_w = test_context.bank_forks.write().unwrap();
            bank_forks_w.insert(bank);
            bank_forks_w.get(1).unwrap()
        };
        assert_eq!(pq_checkpoint::is_active(&bank1), gate);
        test_context.send_block_event(1, bank1.clone());
        let block_1 = Block {
            slot: 1,
            block_id: bank1.block_id().unwrap(),
        };
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.check_for_vote(&Vote::new_notarization_vote(block_1));
        test_context.send_finalized_event(block_1, true);
        assert_eq!(test_context.bank_forks.read().unwrap().root(), 1);
        if gate {
            // Slot 1 crosses no checkpoint interval boundary.
            let rooted = receiver.try_recv().unwrap();
            assert_eq!(
                (rooted.root, rooted.checkpoints, rooted.banks.len()),
                (1, vec![], 0)
            );
            // The new root's own bank: enforcement starts there.
            assert_eq!(rooted.root_bank.map(|bank| bank.slot()), Some(1));
        } else {
            assert!(receiver.try_recv().is_err());
        }
    }

    /// SIGAUDIT GD1: under the consensus binding, a block off the newest
    /// certified checkpoint's chain is not voted on, a block on it is, and
    /// while PQ finality is halted nothing is voted on or rooted.
    #[test_case::test_case(false ; "certified on another fork")]
    #[test_case::test_case(true ; "certified on this chain")]
    fn test_x1_pq_consensus_binding(on_chain: bool) {
        let mut test_context = setup();
        let status = Arc::new(solana_runtime::x1_pq_finality::PqFinalityStatus::default());
        status.set_bank_forks(&test_context.bank_forks);
        test_context.voting_context.x1_pq_finality = Some(status.clone());
        assert!(status.start_consensus(0, 4));
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank = Bank::new_from_parent(root_bank, SlotLeader::new_unique(), 1);
        bank.set_block_id(Some(BlockId::new_unique()));
        bank.freeze();
        let bank1 = {
            let mut bank_forks_w = test_context.bank_forks.write().unwrap();
            bank_forks_w.insert(bank);
            bank_forks_w.get(1).unwrap()
        };
        let block_1 = Block {
            slot: 1,
            block_id: bank1.block_id().unwrap(),
        };
        let certified = if on_chain {
            *block_1.block_id.as_bytes()
        } else {
            [0xee; 32]
        };
        status.record_certified(1, certified);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.send_block_event(1, bank1.clone());
        assert_eq!(test_context.voting_context.vote_history.voted(1), on_chain);
        if !on_chain {
            return;
        }
        test_context.check_for_vote(&Vote::new_notarization_vote(block_1));
        // Halted: no vote of any kind, and the finalized block is not rooted.
        status.halt();
        assert!(
            insert_vote_and_create_bls_message(
                Vote::new_skip_vote(2),
                &mut test_context.voting_context
            )
            .unwrap()
            .is_none()
        );
        assert!(!test_context.voting_context.vote_history.voted(2));
        test_context.send_finalized_event(block_1, true);
        assert_eq!(test_context.bank_forks.read().unwrap().root(), 0);
    }

    /// Review 15 S4: the pending-block path and notarize-fallback also skip a
    /// block off the newest certified checkpoint's chain.
    #[test]
    fn test_x1_pq_consensus_binding_pending_and_fallback() {
        let mut test_context = setup();
        let status = Arc::new(solana_runtime::x1_pq_finality::PqFinalityStatus::default());
        status.set_bank_forks(&test_context.bank_forks);
        test_context.voting_context.x1_pq_finality = Some(status.clone());
        assert!(status.start_consensus(0, 4));
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank = Bank::new_from_parent(root_bank, SlotLeader::new_unique(), 1);
        bank.set_block_id(Some(BlockId::new_unique()));
        bank.freeze();
        let bank1 = {
            let mut bank_forks_w = test_context.bank_forks.write().unwrap();
            bank_forks_w.insert(bank);
            bank_forks_w.get(1).unwrap()
        };
        let block_1 = Block {
            slot: 1,
            block_id: bank1.block_id().unwrap(),
        };
        // The block arrives before its parent is ready: pending (admitted then).
        test_context.send_block_event(1, bank1.clone());
        assert!(!test_context.voting_context.vote_history.voted(1));
        // A certificate on another fork arrives; then the parent is ready.
        status.record_certified(1, [0xee; 32]);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        assert!(!test_context.voting_context.vote_history.voted(1));
        // Nor a notarize-fallback vote.
        test_context.send_safe_to_notar_event(block_1);
        assert!(
            !test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(1, block_1.block_id)
        );
    }

    /// X1 stall fix: turns the consensus binding on with block `certified`
    /// (slot 1) as the newest certified checkpoint.
    fn x1_bind(
        test_context: &mut EventHandlerTestContext,
        certified: [u8; 32],
    ) -> Arc<solana_runtime::x1_pq_finality::PqFinalityStatus> {
        x1_bind_at(test_context, 1, certified)
    }

    /// [`x1_bind`] with the certified checkpoint at `slot`.
    fn x1_bind_at(
        test_context: &mut EventHandlerTestContext,
        slot: Slot,
        certified: [u8; 32],
    ) -> Arc<solana_runtime::x1_pq_finality::PqFinalityStatus> {
        let status = Arc::new(solana_runtime::x1_pq_finality::PqFinalityStatus::default());
        status.set_bank_forks(&test_context.bank_forks);
        test_context.voting_context.x1_pq_finality = Some(status.clone());
        assert!(status.start_consensus(0, 4));
        status.record_certified(slot, certified);
        status
    }

    /// Inserts a frozen bank for `block` as a child of `parent`, without a
    /// Block event.
    fn x1_insert_bank(
        test_context: &EventHandlerTestContext,
        parent: Arc<Bank>,
        block: Block,
    ) -> Arc<Bank> {
        let bank = Bank::new_from_parent(parent, SlotLeader::new_unique(), block.slot);
        bank.set_block_id(Some(block.block_id));
        bank.freeze();
        let mut bank_forks_w = test_context.bank_forks.write().unwrap();
        bank_forks_w.insert(bank);
        bank_forks_w.get(block.slot).unwrap()
    }

    /// PR4 e2e M2: a committee member under the consensus binding whose
    /// next finalized block lies more than `8 * interval` slots past its
    /// root (a long run of skipped slots). Before the fix nothing was ever
    /// rooted (the cap counts from rooted checkpoints only). Now the lowest
    /// finalized block past the cap is rooted while the checkpoint of the
    /// root's interval is certified, and the next one past the cap waits
    /// for that root's own checkpoint to be certified.
    #[test]
    fn test_x1_root_cap_released_after_a_finalization_gap() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let status = Arc::new(solana_runtime::x1_pq_finality::PqFinalityStatus::default());
        status.set_bank_forks(&test_context.bank_forks);
        test_context.voting_context.x1_pq_finality = Some(status.clone());
        let interval = 4;
        assert!(status.start_consensus(0, interval));
        status.set_consensus_member(true);
        let limit = status.root_limit().unwrap();
        assert_eq!(
            limit,
            solana_runtime::x1_pq_finality::MAX_ROOT_INTERVALS_PAST_PQ_FINAL * interval
        );
        // The first block after the gap, past the limit (a leader window's
        // first slot).
        let block_a = Block {
            slot: limit + 2 * interval,
            block_id: BlockId::new_unique(),
        };
        let bank_a = x1_insert_bank(&test_context, root_bank, block_a);
        test_context
            .send_parent_ready_event(block_a.slot, test_context.local_context.genesis_block);
        test_context.send_block_event(block_a.slot, bank_a.clone());
        test_context.check_for_vote(&Vote::new_notarization_vote(block_a));
        test_context.send_finalized_event(block_a, false);
        assert_eq!(test_context.bank_forks.read().unwrap().root(), block_a.slot);

        // The next one past the limit again: A's checkpoint is not certified.
        let block_b = Block {
            slot: block_a.slot + limit + 2 * interval,
            block_id: BlockId::new_unique(),
        };
        let bank_b = x1_insert_bank(&test_context, bank_a, block_b);
        test_context.send_parent_ready_event(block_b.slot, block_a);
        test_context.send_block_event(block_b.slot, bank_b);
        test_context.check_for_vote(&Vote::new_notarization_vote(block_b));
        test_context.send_finalized_event(block_b, false);
        assert_eq!(test_context.bank_forks.read().unwrap().root(), block_a.slot);
        // A's checkpoint is certified: B is rooted.
        status.record_consensus_final(block_a.slot);
        assert!(block_b.slot > status.root_limit().unwrap());
        test_context.send_finalized_event(block_b, false);
        assert_eq!(test_context.bank_forks.read().unwrap().root(), block_b.slot);
    }

    /// X1 stall fix, Review nits 1-2: a held block at the new root is
    /// dropped when the root is set (not only at the next deferral), and no
    /// notarize-fallback vote is cast at or below the root.
    #[test]
    fn test_x1_deferred_safe_to_notar_pruned_at_root() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1);
        test_context.check_for_vote(&Vote::new_notarization_vote(block_1));
        // SafeToNotar for another version of slot 1, whose bank this node
        // does not hold: held.
        let other_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        test_context.send_safe_to_notar_event(other_1);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&other_1)
        );
        // Block 1 is finalized and rooted: the held block goes.
        test_context.send_finalized_event(block_1, false);
        assert_eq!(test_context.bank_forks.read().unwrap().root(), 1);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
        let mut votes = vec![];
        assert!(
            !EventHandler::try_notar_fallback(
                &test_context.local_context.my_pubkey,
                other_1,
                &mut test_context.voting_context,
                &mut votes,
            )
            .unwrap()
        );
        assert!(votes.is_empty());
    }

    /// X1 stall fix, Review M1: a held block and set-identity to an
    /// identity with a fresh vote history. `reinsert` puts the block back
    /// after the reconciliation, to exercise the guard in
    /// `try_notar_fallback` alone.
    ///
    /// * slot 2: the new history has not voted in the slot; casting the
    ///   held vote would fail `VoteHistory::add_vote`'s assert (panic).
    /// * slot 1: the Block event first casts notarize for the block; the
    ///   held notarize-fallback for the same block would follow, a pair
    ///   peers treat as invalid.
    #[test_case::test_case(2, false ; "unvoted slot, reconciled")]
    #[test_case::test_case(2, true ; "unvoted slot, guard")]
    #[test_case::test_case(1, false ; "notarized block, reconciled")]
    #[test_case::test_case(1, true ; "notarized block, guard")]
    fn test_x1_held_safe_to_notar_after_set_identity(slot: Slot, reinsert: bool) {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        if slot == 2 {
            x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        } else {
            // The certified checkpoint is genesis (block id set here), so
            // that block 1 (not in the blockstore, bank not held yet)
            // cannot be decided before its replay. Certifying block 1
            // itself would admit it by its id alone, with no hold.
            root_bank.set_block_id(Some(BlockId::default()));
            x1_bind_at(&mut test_context, 0, [0; 32]);
        }
        let held = if slot == 2 {
            let bank1 = x1_insert_bank(&test_context, root_bank.clone(), block_1);
            test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
            test_context.send_block_event(1, bank1);
            Block {
                slot: 2,
                block_id: BlockId::new_unique(),
            }
        } else {
            block_1
        };
        // SafeToNotar before the bank exists: the window is skipped, the
        // block is held.
        test_context.send_safe_to_notar_event(held);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&held)
        );

        test_context.crate_vote_history_storage_and_switch_identity(&Keypair::new());
        assert!(!test_context.voting_context.vote_history.voted(slot));
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
        if reinsert {
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .insert(held);
        }

        // The held block's replay completes (no panic).
        let bank = if slot == 2 {
            let bank1 = test_context.bank_forks.read().unwrap().get(1).unwrap();
            x1_insert_bank(&test_context, bank1, held)
        } else {
            test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
            x1_insert_bank(&test_context, root_bank, held)
        };
        test_context.send_block_event(slot, bank);
        if slot == 1 {
            assert_eq!(
                test_context.voting_context.vote_history.voted_notar(1),
                Some(held.block_id)
            );
        }
        assert!(
            !test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(slot, held.block_id)
        );
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
    }

    /// X1 stall fix, Review S1: replay can freeze a held block's bank
    /// without a Block event (ML-DSA leader binding mismatch). Standstill
    /// and Timeout retry the held blocks the certified-chain check admits;
    /// while voting is halted they stay held.
    #[test_case::test_case(0 ; "standstill")]
    #[test_case::test_case(1 ; "timeout")]
    #[test_case::test_case(2 ; "standstill while halted")]
    fn test_x1_held_safe_to_notar_retried_without_block_event(trigger: u8) {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        let status = x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1.clone());
        let block_2 = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        test_context.send_safe_to_notar_event(block_2);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_2)
        );
        // Not retried while the bank is missing.
        test_context.send_standstill_event(0);
        assert!(
            !test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(2, block_2.block_id)
        );
        // The bank is frozen, but no Block event follows.
        x1_insert_bank(&test_context, bank1, block_2);
        if trigger == 2 {
            status.halt();
        }
        match trigger {
            1 => test_context.send_timeout_event(3),
            _ => test_context.send_standstill_event(0),
        }
        let voted = trigger != 2;
        assert_eq!(
            test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(2, block_2.block_id),
            voted
        );
        assert_eq!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_2),
            !voted
        );
    }

    /// X1 stall fix: under the binding with a certified checkpoint, a
    /// `SafeToNotar` that arrives before the block's bank is frozen (an
    /// intrawindow block is reported as soon as it is full in the
    /// blockstore) is kept, and the notarize-fallback vote is cast when the
    /// block's replay completes, if the block is on the certified chain.
    /// Before the fix the event was dropped and never emitted again, so the
    /// vote was never cast.
    #[test_case::test_case(true ; "on the certified chain")]
    #[test_case::test_case(false ; "certified on another fork")]
    fn test_x1_safe_to_notar_before_replay(on_chain: bool) {
        let mut test_context = setup();
        let status = Arc::new(solana_runtime::x1_pq_finality::PqFinalityStatus::default());
        status.set_bank_forks(&test_context.bank_forks);
        test_context.voting_context.x1_pq_finality = Some(status.clone());
        assert!(status.start_consensus(0, 4));
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_only(1, root_bank);
        let block_1 = Block {
            slot: 1,
            block_id: bank1.block_id().unwrap(),
        };
        // Block 1 is the certified checkpoint, or a checkpoint on another
        // fork is certified (then block 1 is not voted on either).
        let certified = if on_chain {
            *block_1.block_id.as_bytes()
        } else {
            [0xee; 32]
        };
        status.record_certified(1, certified);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.send_block_event(1, bank1.clone());
        if on_chain {
            test_context.check_for_vote(&Vote::new_notarization_vote(block_1));
            test_context.check_for_commitment(CommitmentType::Notarize, 1);
        }

        // SafeToNotar for block 2 (child of block 1) before this node holds
        // its bank: the rest of the window is skipped, no fallback vote yet.
        let block_2 = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        test_context.send_safe_to_notar_event(block_2);
        if !on_chain {
            // Block 1 was not voted on, so the skip covers it too.
            test_context.check_for_vote(&Vote::new_skip_vote(1));
        }
        test_context.check_for_vote(&Vote::new_skip_vote(2));
        test_context.check_for_vote(&Vote::new_skip_vote(3));
        assert!(
            !test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(2, block_2.block_id)
        );
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_2)
        );

        // Replay of block 2 completes.
        let bank2 = Bank::new_from_parent(bank1, SlotLeader::new_unique(), 2);
        bank2.set_block_id(Some(block_2.block_id));
        bank2.freeze();
        let bank2 = {
            let mut bank_forks_w = test_context.bank_forks.write().unwrap();
            bank_forks_w.insert(bank2);
            bank_forks_w.get(2).unwrap()
        };
        test_context.send_block_event(2, bank2);
        // Off the certified chain it stays held (for the Timeout and
        // Standstill retries) until the root passes it.
        assert_eq!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_2),
            !on_chain
        );
        assert_eq!(
            test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(2, block_2.block_id),
            on_chain
        );
        if on_chain {
            test_context.check_for_vote(&Vote::new_notarization_fallback_vote(block_2));
        }
        test_context.check_no_own_vote();

        // Another SafeToNotar for the same block changes nothing.
        test_context.send_safe_to_notar_event(block_2);
        test_context.check_no_own_vote();
    }

    #[test]
    fn test_finalized_leaves_rooted_commitment_to_replay() {
        // Ignores set-root commands, like replay before it gets to one.
        struct NoopSetRootBankForksController {
            inner: Arc<dyn BankForksController>,
        }

        impl BankForksController for NoopSetRootBankForksController {
            fn insert_bank(
                &self,
                bank: Bank,
            ) -> Result<BankWithScheduler, BankForksControllerError> {
                self.inner.insert_bank(bank)
            }

            fn enqueue_set_root(&self, _new_root: Block) {}

            fn clear_bank(&self, slot: Slot) -> Result<(), BankForksControllerError> {
                self.inner.clear_bank(slot)
            }
        }

        let mut test_context = setup();
        test_context.root_context.bank_forks_controller =
            Arc::new(NoopSetRootBankForksController {
                inner: test_context.root_context.bank_forks_controller.clone(),
            });

        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_1 = Block {
            slot: 1,
            block_id: bank1.block_id().unwrap(),
        };
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.check_parent_ready_slot((1, test_context.local_context.genesis_block));
        test_context.check_for_vote(&Vote::new_notarization_vote(block_1));
        test_context.check_for_commitment(CommitmentType::Notarize, 1);

        // Votor picks slot 1 as root, but replay hasn't written the root marker
        // yet, so the commitment cache must not hear about the root.
        test_context.send_finalized_event(block_1, true);
        assert!(
            !test_context
                .commitment_receiver
                .try_iter()
                .any(|commitment| commitment.commitment_type == CommitmentType::Rooted),
            "votor published a root before replay applied it",
        );
    }

    #[test]
    #[should_panic(expected = "we have a bank hash mismatch")]
    fn test_finalized_block_with_bank_hash_mismatch_panics() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank = test_context.create_block_only(1, root_bank);
        let block_id = bank.block_id().unwrap();
        let expected_hash = Hash::new_unique();
        bank.set_expected_bank_hash(expected_hash);

        test_context.send_finalized_event(Block { slot: 1, block_id }, true);
    }

    #[test]
    fn test_finalized_different_block_id_with_bank_hash_mismatch_does_not_panic() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank = test_context.create_block_only(1, root_bank);
        let expected_hash = Hash::new_unique();
        bank.set_expected_bank_hash(expected_hash);
        let finalized_block_id = BlockId::new_unique();

        test_context.send_finalized_event(
            Block {
                slot: 1,
                block_id: finalized_block_id,
            },
            true,
        );
    }

    #[test]
    fn test_recovery_parent_ready_keeps_anchored_window_time() {
        let mut test_context = setup();
        let root_bank = test_context.voting_context.sharable_banks.root();
        let bank4 = test_context.create_block_and_send_block_event(4, root_bank);
        test_context.send_parent_ready_event(4, test_context.local_context.genesis_block);
        test_context.check_alpenglow_slot(4);
        let anchor = test_context.shared_context.alpenglow_slot_clock.load();
        let block4 = Block {
            slot: 4,
            block_id: bank4.block_id().unwrap(),
        };
        let bank5 = test_context.create_block_and_send_block_event(5, bank4);
        let block5 = Block {
            slot: 5,
            block_id: bank5.block_id().unwrap(),
        };

        // Root advancement prunes readiness for slot 4 before asynchronous bank
        // cleanup. Recovery can establish readiness for 5 while its parent is
        // still available, but this must not restart the window's clock.
        test_context.voting_context.vote_history.set_root(5);
        assert_eq!(
            test_context
                .voting_context
                .vote_history
                .highest_parent_ready_slot(),
            None
        );
        test_context.send_finalized_event(block5, true);
        test_context.check_parent_ready_slot((5, block4));
        assert_eq!(
            test_context.shared_context.alpenglow_slot_clock.load(),
            anchor
        );

        test_context.send_parent_ready_event(8, block5);
        test_context.check_alpenglow_slot(8);
    }

    #[test]
    fn test_parent_ready_in_middle_of_window() {
        let mut test_context = setup();

        // We just woke up and received finalize for slot 5
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank4 = test_context.create_block_and_send_block_event(4, root_bank);
        let block_id_4 = bank4.block_id().unwrap();

        let bank5 = test_context.create_block_and_send_block_event(5, bank4);
        let block_id_5 = bank5.block_id().unwrap();

        test_context.send_finalized_event(
            Block {
                slot: 5,
                block_id: block_id_5,
            },
            true,
        );

        // We should now have parent ready for slot 5
        test_context.check_parent_ready_slot((
            5,
            Block {
                slot: 4,
                block_id: block_id_4,
            },
        ));

        // We are partitioned off from rest of the network, and suddenly received finalize for
        // slot 9 a little before we finished replay slot 9
        let bank9 = test_context.create_block_only(9, bank5);
        let block_id_9 = bank9.block_id().unwrap();
        test_context.send_finalized_event(
            Block {
                slot: 9,
                block_id: block_id_9,
            },
            true,
        );

        test_context.send_block_event(9, bank9);

        // We should now have parent ready for slot 9
        test_context.check_parent_ready_slot((
            9,
            Block {
                slot: 5,
                block_id: block_id_5,
            },
        ));
    }

    #[test]
    fn test_parent_ready_for_first_slot_of_window() {
        let mut test_context = setup();

        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1 = bank1.block_id().unwrap();

        let bank4 = test_context.create_block_and_send_block_event(4, bank1);
        let block_id_4 = bank4.block_id().unwrap();

        test_context.send_finalized_event(
            Block {
                slot: 4,
                block_id: block_id_4,
            },
            true,
        );

        test_context.check_parent_ready_slot((
            4,
            Block {
                slot: 1,
                block_id: block_id_1,
            },
        ));
    }

    #[test]
    fn test_received_standstill() {
        let mut test_context = setup();

        // Send notarize vote for slot 1 then skip rest of the window
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1 = bank1.block_id().unwrap();
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);

        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot: 1,
            block_id: block_id_1,
        }));

        test_context.send_timeout_event(2);
        test_context.check_for_vote(&Vote::new_skip_vote(2));
        test_context.check_for_vote(&Vote::new_skip_vote(3));

        // Send a standstill event with highest finalized at 0, we should refresh all the votes
        test_context.send_standstill_event(0);

        test_context.check_for_votes(&[
            Vote::new_notarization_vote(Block {
                slot: 1,
                block_id: block_id_1,
            }),
            Vote::new_skip_vote(2),
            Vote::new_skip_vote(3),
        ]);

        // Finalize block 1, should deactivate standstill
        test_context.send_finalized_event(
            Block {
                slot: 1,
                block_id: block_id_1,
            },
            true,
        );
        assert!(test_context.local_context.standstill_slot.is_none());

        // Send another standstill event with highest finalized at 1, we should refresh votes for 2 and 3 only
        test_context.send_standstill_event(1);

        test_context.check_for_votes(&[Vote::new_skip_vote(2), Vote::new_skip_vote(3)]);
    }

    #[test]
    fn test_startup_replays_vote_history_to_consensus_pool() {
        let mut test_context = setup();
        let notarize_vote = Vote::new_unique_notar(1);
        let skip_vote = Vote::new_skip_vote(2);
        let fallback_vote = Vote::new_skip_fallback_vote(2);
        test_context
            .voting_context
            .vote_history
            .add_vote(notarize_vote);
        test_context.voting_context.vote_history.add_vote(skip_vote);
        test_context
            .voting_context
            .vote_history
            .add_vote(fallback_vote);

        EventHandler::send_vote_history_to_consensus_pool(
            &test_context.local_context.my_pubkey,
            &mut test_context.voting_context,
        )
        .unwrap();

        test_context.check_for_own_votes(&[notarize_vote, skip_vote, fallback_vote]);
        test_context.check_no_own_vote();
        assert!(test_context.bls_ops.is_empty());
        assert_eq!(
            test_context.bls_receiver.try_recv().err(),
            Some(TryRecvError::Empty)
        );
    }

    #[test]
    fn test_received_set_identity() {
        let mut test_context = setup();
        let old_identity = test_context.cluster_info.keypair().insecure_clone();
        let new_identity = Keypair::new();
        let mut files_to_remove = vec![];

        // Before set identity we need to manually create the vote history storage file for new identity
        files_to_remove
            .push(test_context.crate_vote_history_storage_and_switch_identity(&new_identity));

        // Should not send any votes because we set to a different identity
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let _ = test_context.create_block_and_send_block_event(1, root_bank.clone());
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);

        // There should be no votes but we should see commitments for hot spares
        assert_eq!(
            test_context.bls_receiver.try_recv().err(),
            Some(TryRecvError::Empty)
        );
        test_context.check_for_commitment(CommitmentType::Notarize, 1);

        // Now set back to original identity
        files_to_remove
            .push(test_context.crate_vote_history_storage_and_switch_identity(&old_identity));

        // We should now be able to vote again
        let slot = 4;
        let bank4 = test_context.create_block_and_send_block_event(slot, root_bank);
        let block_id_4 = bank4.block_id().unwrap();
        test_context.send_parent_ready_event(slot, test_context.local_context.genesis_block);
        test_context.check_for_vote(&Vote::new_notarization_vote(Block {
            slot,
            block_id: block_id_4,
        }));
        test_context.check_for_commitment(CommitmentType::Notarize, slot);

        for file in files_to_remove {
            let _ = remove_file(file);
        }
    }

    #[test]
    fn test_set_identity_reconciles_local_state_with_restored_history() {
        let mut test_context = setup();
        let new_identity = Keypair::new();
        let restored_root = 2;
        let voted_slot = restored_root + 2;
        let mut restored_vote_history = VoteHistory::new(new_identity.pubkey(), 0);
        restored_vote_history.add_vote(Vote::new_skip_vote(restored_root));
        restored_vote_history.set_root(restored_root);
        restored_vote_history.add_vote(Vote::new_skip_vote(voted_slot));
        let saved_vote_history =
            SavedVoteHistory::new(&restored_vote_history, &new_identity).unwrap();
        test_context
            .vote_history_storage
            .store(&SavedVoteHistoryVersions::from(saved_vote_history))
            .unwrap();

        let parent_block = Block::default();
        for slot in [
            restored_root - 1,
            restored_root,
            restored_root + 1,
            voted_slot,
        ] {
            test_context
                .local_context
                .pending_blocks
                .insert(slot, vec![(Block::new_unique(slot), parent_block)]);
        }
        test_context.local_context.standstill_slot = Some(restored_root - 1);

        test_context
            .cluster_info
            .set_keypair(Arc::new(new_identity.insecure_clone()));
        test_context.send_set_identity_event();

        assert_eq!(
            test_context.voting_context.vote_history.root(),
            restored_root
        );
        assert_eq!(
            test_context
                .local_context
                .pending_blocks
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![restored_root + 1],
        );
        assert!(test_context.local_context.standstill_slot.is_none());

        // Any event that rechecks pending blocks used to query the stale slot and panic.
        test_context.send_parent_ready_event(restored_root + 1, parent_block);

        // Standstill at the restored root is not stale and must establish a new baseline without
        // comparing against the superseded slot. Reprocessing SetIdentity must preserve baselines
        // at or above the root.
        test_context.send_standstill_event(restored_root);
        test_context.send_set_identity_event();
        assert_eq!(
            test_context.local_context.standstill_slot,
            Some(restored_root)
        );
        test_context.local_context.standstill_slot = Some(restored_root + 1);
        test_context.send_set_identity_event();
        assert_eq!(
            test_context.local_context.standstill_slot,
            Some(restored_root + 1)
        );
    }

    #[test]
    fn test_set_identity_reconciles_pending_blocks_with_effective_bank_root() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let effective_root = 4;
        let rooted_bank = test_context.create_block_and_send_block_event(effective_root, root_bank);
        let rooted_block = Block {
            slot: effective_root,
            block_id: rooted_bank.block_id().unwrap(),
        };
        test_context.send_parent_ready_event(effective_root, Block::default());
        test_context.send_finalized_event(rooted_block, true);
        assert_eq!(
            test_context.bank_forks.read().unwrap().root(),
            effective_root
        );

        let new_identity = Keypair::new();
        let restored_root = 2;
        let voted_slot = effective_root + 2;
        let mut restored_vote_history = VoteHistory::new(new_identity.pubkey(), 0);
        restored_vote_history.add_vote(Vote::new_skip_vote(restored_root));
        restored_vote_history.set_root(restored_root);
        restored_vote_history.add_vote(Vote::new_skip_vote(voted_slot));
        let saved_vote_history =
            SavedVoteHistory::new(&restored_vote_history, &new_identity).unwrap();
        test_context
            .vote_history_storage
            .store(&SavedVoteHistoryVersions::from(saved_vote_history))
            .unwrap();

        let parent_block = Block::default();
        for slot in [
            effective_root - 1,
            effective_root,
            effective_root + 1,
            voted_slot,
        ] {
            test_context
                .local_context
                .pending_blocks
                .insert(slot, vec![(Block::new_unique(slot), parent_block)]);
        }

        test_context
            .cluster_info
            .set_keypair(Arc::new(new_identity.insecure_clone()));
        test_context.send_set_identity_event();

        assert_eq!(
            test_context.voting_context.vote_history.root(),
            restored_root
        );
        assert_eq!(
            test_context
                .local_context
                .pending_blocks
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![effective_root + 1],
        );
    }

    #[test]
    fn test_set_identity_replays_restored_vote_history_to_consensus_pool() {
        let mut test_context = setup();
        let old_identity = test_context.cluster_info.keypair().insecure_clone();
        let new_identity = Keypair::new();
        let vote_history_storage = test_context.vote_history_storage.clone();

        let new_vote_history = VoteHistory::new(new_identity.pubkey(), 0);
        let saved_vote_history = SavedVoteHistory::new(&new_vote_history, &new_identity).unwrap();
        vote_history_storage
            .store(&SavedVoteHistoryVersions::from(saved_vote_history))
            .unwrap();

        let restored_vote = Vote::new_unique_notar(1);
        let mut old_vote_history = VoteHistory::new(old_identity.pubkey(), 0);
        old_vote_history.add_vote(restored_vote);
        let saved_vote_history = SavedVoteHistory::new(&old_vote_history, &old_identity).unwrap();
        vote_history_storage
            .store(&SavedVoteHistoryVersions::from(saved_vote_history))
            .unwrap();
        old_vote_history.initialize_genesis(Block::default());

        test_context
            .cluster_info
            .set_keypair(Arc::new(new_identity.insecure_clone()));
        test_context.send_set_identity_event();
        test_context.check_no_own_vote();

        test_context
            .cluster_info
            .set_keypair(Arc::new(old_identity.insecure_clone()));
        test_context.send_set_identity_event();

        assert_eq!(test_context.voting_context.vote_history, old_vote_history);
        test_context.check_for_own_vote(&restored_vote);
        test_context.check_no_own_vote();
        assert!(test_context.bls_ops.is_empty());
    }

    #[test]
    fn test_standstill_slot_tracking() {
        let mut test_context = setup();

        // Initially standstill_slot should be None
        assert!(test_context.local_context.standstill_slot.is_none());

        // Set up some state
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let bank1 = test_context.create_block_and_send_block_event(1, root_bank);
        let block_id_1 = bank1.block_id().unwrap();
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        let block = Block {
            slot: 1,
            block_id: block_id_1,
        };
        test_context.check_for_vote(&Vote::new_notarization_vote(block));

        // Send standstill event - should record the standstill slot
        test_context.send_standstill_event(0);

        // The standstill_slot should now be set to the highest finalized
        assert!(test_context.local_context.standstill_slot.is_some());
        let standstill_slot = test_context.local_context.standstill_slot.unwrap();
        // The highest finalized should be 0 since we haven't finalized a slot after genesis
        assert_eq!(standstill_slot, 0);

        // Send another standstill event - should not change the existing standstill_slot
        test_context.send_standstill_event(0);
        assert_eq!(test_context.local_context.standstill_slot, Some(0));

        // Send a finalized event - should reset standstill_slot
        test_context.send_finalized_event(
            Block {
                slot: 1,
                block_id: block_id_1,
            },
            false,
        );
        assert!(test_context.local_context.standstill_slot.is_none());
    }

    /// X1 PR4 first-slot: the shreds of a full block at `slot` whose block
    /// header names `parent` (a header FEC set, then a footer), and the
    /// block (its id is the double merkle root the blockstore computes).
    fn x1_full_block(slot: Slot, parent: Block) -> (Vec<solana_ledger::shred::Shred>, Block) {
        use {
            solana_entry::block_component::{
                BlockComponent, BlockFooterV1, BlockHeaderV1, VersionedBlockMarker,
            },
            solana_ledger::{
                blockstore_meta::BlockLocation,
                get_tmp_ledger_path_auto_delete,
                shred::{DATA_SHREDS_PER_FEC_BLOCK, ProcessShredsStats, Shredder},
            },
        };
        let keypair = Keypair::new();
        let shredder = Shredder::new(slot, parent.slot, 0, 0).unwrap();
        let mut stats = ProcessShredsStats::default();
        let header = BlockComponent::new_block_marker(VersionedBlockMarker::from_block_header(
            BlockHeaderV1 {
                parent_slot: parent.slot,
                parent_block_id: parent.block_id,
            },
        ));
        let mut shreds = shredder.make_merkle_shreds_from_component(
            &keypair,
            &header,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut stats,
        );
        let next = DATA_SHREDS_PER_FEC_BLOCK as u32;
        let footer = BlockComponent::new_block_marker(VersionedBlockMarker::from_block_footer(
            BlockFooterV1 {
                bank_hash: Hash::new_unique(),
                block_producer_time_nanos: 0,
                block_user_agent: vec![],
                block_final_cert: None,
                skip_reward_cert: None,
                notar_reward_cert: None,
            },
        ));
        shreds.extend(shredder.make_merkle_shreds_from_component(
            &keypair,
            &footer,
            true,
            Hash::new_unique(),
            next,
            next,
            &mut stats,
        ));
        let ledger_path = get_tmp_ledger_path_auto_delete!();
        let scratch = Blockstore::open(ledger_path.path()).unwrap();
        scratch.insert_shreds(shreds.clone(), true).unwrap();
        let block_id = scratch
            .get_double_merkle_root(slot, BlockLocation::Original)
            .unwrap()
            .expect("full block");
        (
            shreds,
            Block {
                slot,
                block_id: BlockId::from(block_id),
            },
        )
    }

    /// X1 PR4 first-slot: stores `block` (its `shreds`) in the alternate
    /// column, as block-id repair does for another version of a slot.
    fn x1_insert_alternate(
        test_context: &EventHandlerTestContext,
        shreds: &[solana_ledger::shred::Shred],
        block: Block,
    ) {
        use {
            solana_ledger::{
                blockstore_meta::BlockLocation,
                blockstore_metrics::BlockstoreInsertionMetrics,
                shred::filter::{ShredRecoveryContext, new_dummy_retransmit_sender},
            },
            std::borrow::Cow,
        };
        let blockstore = &test_context.shared_context.blockstore;
        let location = BlockLocation::Alternate {
            block_id: block.block_id.to_hash(),
        };
        let mut recovery = ShredRecoveryContext::new(
            new_dummy_retransmit_sender(),
            test_context.bank_forks.read().unwrap().root_bank(),
            shreds[0].version(),
        );
        let mut pinnable_slice = blockstore.new_pinnable_slice();
        let mut write_batch = blockstore.get_write_batch();
        // Block-id repair fetches data shreds only.
        let data: Vec<_> = shreds
            .iter()
            .filter(|shred| shred.is_data())
            .map(|shred| (Cow::Borrowed(shred), true, location, None))
            .collect();
        blockstore
            .insert_shreds_at_location_handle_duplicate(
                data,
                true,
                &mut recovery,
                &mut pinnable_slice,
                &mut write_batch,
                &|_| {},
                &mut BlockstoreInsertionMetrics::default(),
            )
            .unwrap();
        assert_eq!(
            blockstore
                .get_slot_meta_for_block_id(block.slot, block.block_id.to_hash())
                .unwrap()
                .unwrap()
                .1,
            location
        );
    }

    /// X1 PR4 first-slot: the held-block retry tick of the event loop, due
    /// now. Its votes go to the BLS channel.
    fn x1_retry_tick(test_context: &mut EventHandlerTestContext) {
        let mut retried_at = Instant::now().checked_sub(X1_HELD_RETRY_INTERVAL).unwrap();
        EventHandler::x1_maybe_retry_held(
            &test_context.shared_context,
            &mut test_context.voting_context,
            &mut test_context.local_context,
            &mut retried_at,
        )
        .unwrap();
        test_context
            .bls_ops
            .extend(test_context.bls_receiver.try_iter());
    }

    /// Whether a notarize-fallback vote for `block` was sent.
    fn x1_notar_fallback_sent(test_context: &EventHandlerTestContext, block: Block) -> bool {
        let vote = Vote::new_notarization_fallback_vote(block);
        test_context
            .bls_ops
            .iter()
            .any(|op| matches!(op, BLSOp::PushVote { vote: message } if message.vote == vote))
    }

    /// The repair events votor sent.
    fn x1_repair_events(test_context: &EventHandlerTestContext) -> Vec<RepairEvent> {
        test_context.repair_event_receiver.try_iter().collect()
    }

    /// X1 PR4 first-slot (review r1 S2, case a): SafeToNotar for the first
    /// slot of a window whose block this node has not received. The block is
    /// held and fetched by id without releasing FEC filtering. Once it is
    /// full in the blockstore, the retry tick decides from the parent the
    /// block commits to, and casts the notarize-fallback vote without the
    /// block ever being replayed. Off the certified chain it stays held.
    #[test_case::test_case(true ; "on the certified chain")]
    #[test_case::test_case(false ; "off the certified chain")]
    fn test_x1_first_slot_safe_to_notar_not_received(on_chain: bool) {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        let certified = if on_chain {
            *block_1.block_id.as_bytes()
        } else {
            [0xee; 32]
        };
        x1_bind(&mut test_context, certified);
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1);
        assert_eq!(
            test_context.voting_context.vote_history.voted_notar(1),
            on_chain.then_some(block_1.block_id)
        );
        x1_repair_events(&test_context);

        // Block 4 (first slot of the window 4-7), child of block 1: not
        // received. Its SafeToNotar skips the window and holds it.
        let (shreds, block_4) = x1_full_block(4, block_1);
        test_context.send_safe_to_notar_event(block_4);
        for slot in 4..=7 {
            assert!(test_context.voting_context.vote_history.skipped(slot));
        }
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_4)
        );
        assert!(!x1_notar_fallback_sent(&test_context, block_4));
        assert_eq!(
            x1_repair_events(&test_context),
            vec![RepairEvent::FetchHeldBlock { block: block_4 }]
        );
        // Nothing to decide from while the block is missing. Standstill
        // fetches it again (review r1 S2).
        x1_retry_tick(&mut test_context);
        test_context.send_standstill_event(0);
        assert!(
            !test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(4, block_4.block_id)
        );
        assert_eq!(
            x1_repair_events(&test_context),
            vec![RepairEvent::FetchHeldBlock { block: block_4 }]
        );

        // The block arrives (turbine or repair), and is never replayed.
        test_context
            .shared_context
            .blockstore
            .insert_shreds(shreds, true)
            .unwrap();
        x1_retry_tick(&mut test_context);
        assert!(test_context.bank_forks.read().unwrap().get(4).is_none());
        assert_eq!(
            test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(4, block_4.block_id),
            on_chain
        );
        assert_eq!(x1_notar_fallback_sent(&test_context, block_4), on_chain);
        assert_eq!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_4),
            !on_chain
        );
        // No repeat. Standstill fetches a block still held again (its
        // chain, off the certified one here), and nothing once voted on.
        test_context.bls_ops.clear();
        x1_retry_tick(&mut test_context);
        test_context.send_standstill_event(0);
        assert!(!x1_notar_fallback_sent(&test_context, block_4));
        assert_eq!(
            x1_repair_events(&test_context),
            if on_chain {
                vec![]
            } else {
                vec![RepairEvent::FetchHeldBlock { block: block_4 }]
            }
        );
    }

    /// X1 PR4 first-slot (review r1 S2, case b): this node replayed and
    /// notarized another version b' of the slot. SafeToNotar(b) is held and b
    /// is fetched by id; once block-id repair has stored b in the alternate
    /// column, the vote is cast from b's committed parent, with no version
    /// switch. b' stays the replayed bank.
    #[test]
    fn test_x1_other_version_safe_to_notar() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1.clone());
        // b' (slot 4, child of 1) is received, replayed and notarized.
        let (other_shreds, other_4) = x1_full_block(4, block_1);
        test_context
            .shared_context
            .blockstore
            .insert_shreds(other_shreds, true)
            .unwrap();
        test_context.send_parent_ready_event(4, block_1);
        let bank4 = x1_insert_bank(&test_context, bank1, other_4);
        test_context.send_block_event(4, bank4);
        assert_eq!(
            test_context.voting_context.vote_history.voted_notar(4),
            Some(other_4.block_id)
        );
        x1_repair_events(&test_context);

        // SafeToNotar for b (also a child of 1): the bank held for slot 4
        // is b', so the bank-based check cannot admit b.
        let (shreds, block_4) = x1_full_block(4, block_1);
        assert_ne!(block_4, other_4);
        assert!(!test_context.voting_context.x1_admits(&block_4));
        test_context.send_safe_to_notar_event(block_4);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_4)
        );
        assert_eq!(
            x1_repair_events(&test_context),
            vec![RepairEvent::FetchHeldBlock { block: block_4 }]
        );
        x1_retry_tick(&mut test_context);
        assert!(!x1_notar_fallback_sent(&test_context, block_4));

        // Block-id repair stores b in the alternate column.
        x1_insert_alternate(&test_context, &shreds, block_4);
        x1_retry_tick(&mut test_context);
        assert!(x1_notar_fallback_sent(&test_context, block_4));
        assert!(
            test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(4, block_4.block_id)
        );
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
        assert_eq!(
            test_context.bank_forks.read().unwrap().block_id(4),
            Some(other_4.block_id)
        );
    }

    /// X1 PR4 first-slot: a held block whose parent this node has not
    /// replayed yet (both full in the blockstore) is voted on at the
    /// parent's Block event, which retries every held block.
    #[test]
    fn test_x1_held_safe_to_notar_admitted_when_parent_replays() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1.clone());
        // Block 3 (child of 1), and block 4 (child of 3) are full; neither
        // is replayed. The chain 4 -> 3 -> 1 reaches the certified block.
        let (shreds_3, block_3) = x1_full_block(3, block_1);
        let (shreds_4, block_4) = x1_full_block(4, block_3);
        let blockstore = test_context.shared_context.blockstore.clone();
        blockstore.insert_shreds(shreds_4, true).unwrap();
        test_context.send_timeout_event(2);
        test_context.send_safe_to_notar_event(block_4);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_4)
        );
        // Full, but its parent is missing: fetched (review r1 S2), so that
        // block-id repair queues the parent.
        assert_eq!(
            x1_repair_events(&test_context),
            vec![RepairEvent::FetchHeldBlock { block: block_4 }]
        );
        // Block 3 arrives: the walk 4 -> 3 -> 1 admits block 4.
        blockstore.insert_shreds(shreds_3, true).unwrap();
        x1_retry_tick(&mut test_context);
        assert!(x1_notar_fallback_sent(&test_context, block_4));
        test_context.bls_ops.clear();

        // Same with the parent's Block event, for a block whose parent is
        // not in the blockstore but replayed.
        let block_8_parent = Block {
            slot: 7,
            block_id: BlockId::new_unique(),
        };
        let (shreds_8, block_8) = x1_full_block(8, block_8_parent);
        blockstore.insert_shreds(shreds_8, true).unwrap();
        test_context.send_timeout_event(8);
        test_context.send_safe_to_notar_event(block_8);
        x1_retry_tick(&mut test_context);
        assert!(!x1_notar_fallback_sent(&test_context, block_8));
        let bank3 = x1_insert_bank(&test_context, bank1, block_3);
        let bank7 = x1_insert_bank(&test_context, bank3, block_8_parent);
        test_context.send_block_event(7, bank7);
        assert!(x1_notar_fallback_sent(&test_context, block_8));
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
    }

    /// X1 PR4 first-slot (review r1 S1): a block whose local copy replay
    /// marked dead (an invalid or missing ML-DSA slot signature, for
    /// example) is not admitted from its ancestry, nor is a block built on
    /// it. Once the dead flag is cleared (another version switched in, or
    /// the parent repaired) the walk admits it again.
    #[test]
    fn test_x1_dead_block_not_admitted_from_ancestry() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1);
        // Blocks 4 (child of 1) and 5 (child of 4), full in the original
        // column; replay marked slot 4 dead.
        let (shreds_4, block_4) = x1_full_block(4, block_1);
        let (shreds_5, block_5) = x1_full_block(5, block_4);
        let blockstore = test_context.shared_context.blockstore.clone();
        blockstore.insert_shreds(shreds_4, true).unwrap();
        blockstore.insert_shreds(shreds_5, true).unwrap();
        let admits = |test_context: &EventHandlerTestContext, block: &Block| {
            test_context
                .voting_context
                .x1_admits_by_ancestry(block, &test_context.shared_context.blockstore)
        };
        assert!(admits(&test_context, &block_4));
        assert!(admits(&test_context, &block_5));
        blockstore.set_dead_slot(4).unwrap();
        assert!(!admits(&test_context, &block_4));
        assert!(!admits(&test_context, &block_5));

        test_context.send_safe_to_notar_event(block_4);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_4)
        );
        x1_retry_tick(&mut test_context);
        assert!(!x1_notar_fallback_sent(&test_context, block_4));

        blockstore.remove_dead_slot(4).unwrap();
        x1_retry_tick(&mut test_context);
        assert!(x1_notar_fallback_sent(&test_context, block_4));
        assert!(admits(&test_context, &block_5));
    }

    /// X1 PR4 first-slot (review r2 S1): replay set the block id and froze
    /// the bank, then marked the slot dead (a bank hash mismatch): the bank
    /// stays held. Neither the block nor its child (no bank) is admitted
    /// from its ancestry while the slot is dead.
    #[test]
    fn test_x1_rejected_held_bank_not_admitted_from_ancestry() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        let (shreds_4, block_4) = x1_full_block(4, block_1);
        let (shreds_5, block_5) = x1_full_block(5, block_4);
        let blockstore = test_context.shared_context.blockstore.clone();
        blockstore.insert_shreds(shreds_4, true).unwrap();
        blockstore.insert_shreds(shreds_5, true).unwrap();
        x1_insert_bank(&test_context, bank1, block_4);
        let admits = |block: &Block| {
            test_context
                .voting_context
                .x1_admits_by_ancestry(block, &test_context.shared_context.blockstore)
        };
        assert!(admits(&block_4));
        assert!(admits(&block_5));
        // Another version of slot 4, in the alternate column.
        let (other_shreds, other_4) = x1_full_block(4, block_1);
        x1_insert_alternate(&test_context, &other_shreds, other_4);
        blockstore.set_dead_slot(4).unwrap();
        assert!(test_context.voting_context.x1_admits(&block_4));
        assert!(!admits(&block_4));
        assert!(!admits(&block_5));
        // The dead flag is for the original column's block only.
        assert!(admits(&other_4));
        blockstore.remove_dead_slot(4).unwrap();
        assert!(admits(&block_4));
        assert!(admits(&block_5));
    }

    /// X1 PR4 first-slot (review r1 S3): the event loop's receive runs the
    /// held-block retry tick, and while blocks are held it waits at most
    /// X1_HELD_RETRY_INTERVAL, so a held block is voted on within about one
    /// interval on an idle channel.
    #[test]
    fn test_x1_receive_event_runs_the_retry_tick() {
        let mut test_context = setup();
        let (event_sender, event_receiver) = bounded(16);
        // Slot 2 skipped on timeout; block 2 held, admissible (no binding).
        test_context.send_timeout_event(2);
        let block_2 = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        test_context
            .local_context
            .x1_deferred_safe_to_notar
            .insert(block_2);
        let mut retried_at = Instant::now();
        let mut receive = |test_context: &mut EventHandlerTestContext| {
            EventHandler::x1_receive_event(
                &test_context.shared_context,
                &mut test_context.voting_context,
                &mut test_context.local_context,
                &mut retried_at,
                &event_receiver,
            )
            .unwrap()
        };
        // Not due yet: no vote; the idle wait is one retry interval.
        let started = Instant::now();
        assert!(receive(&mut test_context).is_none());
        let waited = started.elapsed();
        assert!(waited >= X1_HELD_RETRY_INTERVAL, "{waited:?}");
        assert!(waited < Duration::from_millis(900), "{waited:?}");
        test_context
            .bls_ops
            .extend(test_context.bls_receiver.try_iter());
        assert!(!x1_notar_fallback_sent(&test_context, block_2));
        // Due now: the tick casts the vote, then an event is returned.
        event_sender.send(VotorEvent::Timeout(3)).unwrap();
        assert!(matches!(
            receive(&mut test_context),
            Some(VotorEvent::Timeout(3))
        ));
        test_context
            .bls_ops
            .extend(test_context.bls_receiver.try_iter());
        assert!(x1_notar_fallback_sent(&test_context, block_2));
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
        drop(event_sender);
    }

    /// X1 PR4 (review r2 nit 2): a SafeToNotar the check admits but that
    /// arrives while voting is halted is held, not dropped, and voted on
    /// once voting is allowed again.
    #[test]
    fn test_x1_admitted_safe_to_notar_held_while_halted() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        let status = x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1.clone());
        // Slot 2 skipped on timeout; block 2's bank is held (admitted).
        test_context.send_timeout_event(2);
        assert!(test_context.voting_context.vote_history.skipped(2));
        let block_2 = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        x1_insert_bank(&test_context, bank1, block_2);
        assert!(test_context.voting_context.x1_admits(&block_2));
        status.halt();
        test_context.send_safe_to_notar_event(block_2);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_2)
        );
        assert!(!x1_notar_fallback_sent(&test_context, block_2));
        // Admitted, so nothing to fetch.
        assert!(x1_repair_events(&test_context).is_empty());
        x1_retry_tick(&mut test_context);
        assert!(!x1_notar_fallback_sent(&test_context, block_2));
        // The binding is turned off: voting is allowed again.
        status.stop_consensus();
        x1_retry_tick(&mut test_context);
        assert!(x1_notar_fallback_sent(&test_context, block_2));
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
    }

    /// X1 PR4 (review r1 nit 5, r2 nit 4): a held block whose slot gets this
    /// node's finalize vote before the block can be admitted is declined
    /// and dropped: no notarize-fallback vote after a finalize vote.
    #[test]
    fn test_x1_held_safe_to_notar_finalized_before_replay() {
        let mut test_context = setup();
        let root_bank = test_context
            .bank_forks
            .read()
            .unwrap()
            .sharable_banks()
            .root();
        let block_1 = Block {
            slot: 1,
            block_id: BlockId::new_unique(),
        };
        x1_bind(&mut test_context, *block_1.block_id.as_bytes());
        let bank1 = x1_insert_bank(&test_context, root_bank, block_1);
        test_context.send_parent_ready_event(1, test_context.local_context.genesis_block);
        test_context.send_block_event(1, bank1.clone());
        // b' at slot 2 replayed and notarized.
        let other_2 = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        let bank2 = x1_insert_bank(&test_context, bank1, other_2);
        test_context.send_block_event(2, bank2);
        assert_eq!(
            test_context.voting_context.vote_history.voted_notar(2),
            Some(other_2.block_id)
        );
        // SafeToNotar(b) for slot 2, not received: held.
        let (shreds, block_2) = x1_full_block(2, block_1);
        test_context.send_safe_to_notar_event(block_2);
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .contains(&block_2)
        );
        // b' is notarized: this node votes to finalize slot 2.
        test_context.send_block_notarized_event(other_2);
        assert!(test_context.voting_context.vote_history.its_over(2));
        // b becomes admissible: declined (finalize voted) and dropped.
        test_context
            .shared_context
            .blockstore
            .insert_shreds(shreds, true)
            .unwrap();
        assert!(
            test_context
                .voting_context
                .x1_admits_by_ancestry(&block_2, &test_context.shared_context.blockstore)
        );
        x1_retry_tick(&mut test_context);
        assert!(!x1_notar_fallback_sent(&test_context, block_2));
        assert!(
            !test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(2, block_2.block_id)
        );
        assert!(
            test_context
                .local_context
                .x1_deferred_safe_to_notar
                .is_empty()
        );
    }

    /// X1 PR4 (review r2 nit 3): `try_notar_fallback` reports a vote only
    /// when a vote message was produced. Before the wait-to-vote slot the
    /// vote is recorded in vote history (as upstream) but nothing is sent.
    #[test]
    fn test_x1_try_notar_fallback_reports_sent_votes_only() {
        let mut test_context = setup();
        test_context.send_timeout_event(2);
        assert!(test_context.voting_context.vote_history.skipped(2));
        let block_2 = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        test_context.voting_context.wait_to_vote_slot = Some(1_000);
        let mut votes = vec![];
        assert!(
            !EventHandler::try_notar_fallback(
                &test_context.local_context.my_pubkey,
                block_2,
                &mut test_context.voting_context,
                &mut votes,
            )
            .unwrap()
        );
        assert!(votes.is_empty());
        assert!(
            test_context
                .voting_context
                .vote_history
                .voted_notar_fallback(2, block_2.block_id)
        );
        test_context.voting_context.wait_to_vote_slot = None;
        let block_2b = Block {
            slot: 2,
            block_id: BlockId::new_unique(),
        };
        assert!(
            EventHandler::try_notar_fallback(
                &test_context.local_context.my_pubkey,
                block_2b,
                &mut test_context.voting_context,
                &mut votes,
            )
            .unwrap()
        );
        assert_eq!(votes.len(), 1);
    }
}
