use {
    crate::x1_fec_ingest::{
        FecIngestContext, FecIngestStats, FecSignatureIngest, take_signature_packets,
    },
    agave_worker_pool::{ResultRecvError, ResultWorkerPool, TrySendError, WorkerPoolConfig},
    crossbeam_channel::{Receiver, RecvTimeoutError, SendError, Sender},
    itertools::Itertools,
    solana_clock::Slot,
    solana_gossip::{cluster_info::ClusterInfo, contact_info::Protocol},
    solana_ledger::{
        blockstore_meta::BlockLocation,
        leader_schedule_cache::LeaderScheduleCache,
        mldsa_fec_roots::MlDsaFecRoots,
        shred::{
            self,
            filter::{RETRANSMIT_SHRED_BATCH_SIZE, RetransmitSender},
            layout::{is_retransmitter_signed_variant, set_retransmitter_signature},
        },
        sigverify_shreds::{LruCache, SlotPubkeys, verify_shred_cpu},
    },
    solana_perf::{
        deduper::Deduper,
        packet::{BytesPacket, PacketBatch},
    },
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank,
        bank_forks::{BankForks, SharableBanks},
    },
    solana_signature::Signature,
    solana_signer::Signer,
    std::{
        collections::HashSet,
        net::IpAddr,
        num::NonZeroUsize,
        sync::{Arc, RwLock},
        thread::{Builder, JoinHandle},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    },
};

// 34MB where each cache entry is 136 bytes.
const SIGVERIFY_LRU_CACHE_CAPACITY: usize = 1 << 18;

const DEDUPER_FALSE_POSITIVE_RATE: f64 = 0.001;
const DEDUPER_NUM_BITS: u64 = 637_534_199; // 76MB
const DEDUPER_RESET_CYCLE: Duration = Duration::from_secs(5 * 60);

/// Maximum number of packet batches processed in a single sigverify iteration.
///
/// In case of legitimate sigverify traffic sigverify stage keeps up with fetch stage and processes
/// one packet batch per iteration. If a backlog accumulates, this limits each iteration to
/// `SIGVERIFY_SHRED_BATCH_SIZE` batches, each up to `PACKETS_PER_BATCH` shreds.
const SIGVERIFY_SHRED_BATCH_SIZE: NonZeroUsize = NonZeroUsize::new(128).unwrap();

#[allow(clippy::enum_variant_names)]
enum ShredSigverifyError {
    RecvDisconnected,
    RecvTimeout,
    SendError,
}

pub type RepairNonceLocationLookup = dyn Fn(shred::Nonce) -> Option<BlockLocation> + Send + Sync;

#[derive(Default)]
struct WorkerStats {
    num_discards_post: usize,
    num_duplicates: usize,
}

impl WorkerStats {
    fn accumulate(&mut self, stats: Self) {
        self.num_discards_post += stats.num_discards_post;
        self.num_duplicates += stats.num_duplicates;
    }

    fn add_batch(&mut self, counters: WorkerCounters) {
        self.accumulate(Self {
            num_discards_post: usize::from(counters.num_discards_post),
            num_duplicates: usize::from(counters.num_duplicates),
        });
    }
}

#[derive(Default)]
struct WorkerCounters {
    num_discards_post: u16,
    num_duplicates: u16,
}

#[derive(Clone)]
struct WorkerContext {
    sigverify_cache: Arc<RwLock<LruCache>>,
    sharable_banks: SharableBanks,
    leader_schedule_cache: Arc<LeaderScheduleCache>,
    deduper: Arc<Deduper<2, [u8]>>,
}

fn verify_batch(
    batch: &mut PacketBatch,
    ctx: &WorkerContext,
    self_pubkey: &Pubkey,
) -> WorkerCounters {
    debug_assert!(batch.len() <= usize::from(u16::MAX));
    let mut counters = WorkerCounters::default();

    // Repair shreds include a randomly generated u32 nonce, so it does not
    // make sense to deduplicate the entire packet payload (i.e. they are not
    // duplicate of any other packet.data(..)).
    // If the nonce is excluded from the deduper then false positives might
    // prevent us from repairing a block until the deduper is reset after
    // DEDUPER_RESET_CYCLE. A workaround is to also repair "coding" shreds to
    // add some redundancy but that is not implemented at the moment.
    // Because the repair nonce is already verified in shred-fetch-stage we can
    // exclude repair shreds from the deduper, but we still need to pass the
    // repair shred to the deduper to filter out duplicates from the turbine
    // path once a shred is repaired.
    // For backward compatibility we need to allow trailing bytes in the packet
    // after the shred payload, but have to exclude them here from the deduper.
    // The retransmitter signature is hop-specific, so it is also excluded from
    // the deduper.
    for packet in batch.iter_mut() {
        if packet.meta().discard() {
            continue;
        }

        let duplicate = shred::wire::get_shred_without_retransmitter_signature(packet)
            .map(|shred| ctx.deduper.dedup(shred))
            .unwrap_or(true);

        if duplicate && !packet.meta().repair() {
            packet.meta_mut().set_discard(true);
            counters.num_duplicates += 1;
        }
    }

    let working_bank = ctx.sharable_banks.load().working_bank;

    let slot_leaders = get_slot_leaders(
        self_pubkey,
        batch,
        ctx.leader_schedule_cache.as_ref(),
        working_bank.as_ref(),
    )
    .filter_map(|(slot, pubkey)| pubkey.map(|pubkey| (slot, pubkey)))
    .chain(std::iter::once((Slot::MAX, Pubkey::default())))
    .collect::<SlotPubkeys>();

    for packet in batch.iter_mut() {
        if packet.meta().discard() {
            counters.num_discards_post += 1;
            continue;
        }

        if !verify_shred_cpu(packet, &slot_leaders, ctx.sigverify_cache.as_ref()) {
            packet.meta_mut().set_discard(true);
            counters.num_discards_post += 1;
        }
    }

    counters
}

struct BatchJob {
    batch: PacketBatch,
    self_pubkey: Pubkey,
}

struct BatchResult {
    batch: PacketBatch,
    counters: WorkerCounters,
}

struct ShredSigverifyWorkers {
    pool: ResultWorkerPool<BatchJob, BatchResult>,
}

impl ShredSigverifyWorkers {
    fn new(
        num_workers: NonZeroUsize,
        sigverify_cache: Arc<RwLock<LruCache>>,
        deduper: Arc<Deduper<2, [u8]>>,
        bank_forks: Arc<RwLock<BankForks>>,
        leader_schedule_cache: Arc<LeaderScheduleCache>,
    ) -> Self {
        // Keep a cheap lock-free handle to the current working bank.
        let sharable_banks = bank_forks.read().unwrap().sharable_banks();

        let worker_context = WorkerContext {
            sigverify_cache,
            sharable_banks,
            leader_schedule_cache,
            deduper,
        };

        let config = WorkerPoolConfig {
            job_queue_capacity: SIGVERIFY_SHRED_BATCH_SIZE,
            ..WorkerPoolConfig::new("solSvrfyShred", num_workers)
        };
        let pool = ResultWorkerPool::spawn(config, SIGVERIFY_SHRED_BATCH_SIZE, |_worker_id| {
            let ctx = worker_context.clone();
            move |job: BatchJob| {
                let BatchJob {
                    mut batch,
                    self_pubkey,
                } = job;
                let counters = verify_batch(&mut batch, &ctx, &self_pubkey);
                BatchResult { batch, counters }
            }
        })
        .expect("failed to spawn shred sigverify workers");

        Self { pool }
    }

    fn process_batches(&self, packets: &mut Vec<PacketBatch>, self_pubkey: &Pubkey) -> WorkerStats {
        if packets.is_empty() {
            return WorkerStats::default();
        }

        debug_assert!(
            packets.len() <= SIGVERIFY_SHRED_BATCH_SIZE.get(),
            "run_shred_sigverify collects one batch plus at most SIGVERIFY_SHRED_BATCH_SIZE - 1 \
             additional batches"
        );

        let num_batches = packets.len();

        for batch in packets.drain(..) {
            self.pool.send(BatchJob {
                batch,
                self_pubkey: *self_pubkey,
            });
        }

        let mut worker_stats = WorkerStats::default();

        for _ in 0..num_batches {
            match self.pool.recv() {
                Ok(BatchResult { batch, counters }) => {
                    worker_stats.add_batch(counters);
                    packets.push(batch);
                }
                Err(ResultRecvError::WorkerPanicked) => {
                    panic!("shred sigverify worker panicked");
                }
                Err(ResultRecvError::Disconnected) => {
                    panic!("all shred sigverify workers died");
                }
            }
        }

        worker_stats
    }
}

pub fn spawn_shred_sigverify(
    cluster_info: Arc<ClusterInfo>,
    bank_forks: Arc<RwLock<BankForks>>,
    leader_schedule_cache: Arc<LeaderScheduleCache>,
    shred_fetch_receiver: Receiver<PacketBatch>,
    retransmit_sender: RetransmitSender,
    verified_sender: Sender<Vec<(shred::Payload, /*is_repaired:*/ bool, BlockLocation)>>,
    repair_nonce_location_lookup: Arc<RepairNonceLocationLookup>,
    num_sigverify_threads: NonZeroUsize,
    // X1 gap 6 step 2 (`enable_mldsa_fec_signatures`).
    mldsa_fec_roots: Option<Arc<MlDsaFecRoots>>,
) -> JoinHandle<()> {
    let mut stats = ShredSigVerifyStats::new(Instant::now());

    let sigverify_cache = Arc::new(RwLock::new(LruCache::new(SIGVERIFY_LRU_CACHE_CAPACITY)));

    let deduper = {
        let mut rng = rand::rng();
        Arc::new(Deduper::<2, [u8]>::new(&mut rng, DEDUPER_NUM_BITS))
    };

    let workers = ShredSigverifyWorkers::new(
        num_sigverify_threads,
        sigverify_cache,
        deduper.clone(),
        bank_forks.clone(),
        leader_schedule_cache.clone(),
    );

    let run_shred_sigverify = move || {
        let mut rng = rand::rng();
        let mut shred_buffer = Vec::with_capacity(SIGVERIFY_SHRED_BATCH_SIZE.get());
        // X1 gap 6 step 2, phase 4: FEC set signatures on the shred path.
        let mut x1_ingest = X1Ingest {
            ingest: FecSignatureIngest::default(),
            bank_forks: bank_forks.clone(),
            leader_schedule_cache: leader_schedule_cache.clone(),
            last_root: None,
            cluster_info: Some(cluster_info.clone()),
            staked_ips: Arc::default(),
            staked_ips_at: None,
        };
        // External audit L11: the FEC set signatures' ML-DSA verifications
        // of a call run in parallel on a small pool of their own. This
        // coordinator thread (it also drives the Ed25519 workers and the hold
        // deadlines) waits for the batch, so its time on them is about
        // halved, not removed (review r1 SF6).
        match rayon::ThreadPoolBuilder::new()
            .num_threads(X1_FEC_VERIFY_THREADS)
            .thread_name(|i| format!("solX1FecVrfy{i:02}"))
            .build()
        {
            Ok(pool) => x1_ingest.ingest.set_verify_pool(Arc::new(pool)),
            Err(err) => warn!("X1 FEC verify pool not started ({err}): verifying inline"),
        }

        loop {
            if deduper.maybe_reset(&mut rng, DEDUPER_FALSE_POSITIVE_RATE, DEDUPER_RESET_CYCLE) {
                stats.num_deduper_saturations += 1;
            }

            // Read the identity on every iteration because it might be hot swapped.
            let self_pubkey = cluster_info.keypair().pubkey();

            match run_shred_sigverify(
                &workers,
                &self_pubkey,
                &shred_fetch_receiver,
                &retransmit_sender,
                &verified_sender,
                repair_nonce_location_lookup.as_ref(),
                mldsa_fec_roots.as_deref(),
                &mut x1_ingest,
                &mut stats,
                &mut shred_buffer,
            ) {
                Ok(()) => (),
                Err(ShredSigverifyError::RecvTimeout) => (),
                Err(ShredSigverifyError::RecvDisconnected) => break,
                Err(ShredSigverifyError::SendError) => break,
            }

            stats.maybe_submit();
        }
    };

    Builder::new()
        .name("solShredVerifr".to_string())
        .spawn(run_shred_sigverify)
        .expect("failed to spawn shred sigverify coordinator thread")
}

#[allow(clippy::too_many_arguments)]
fn run_shred_sigverify(
    workers: &ShredSigverifyWorkers,
    self_pubkey: &Pubkey,
    shred_fetch_receiver: &Receiver<PacketBatch>,
    retransmit_sender: &RetransmitSender,
    verified_sender: &Sender<Vec<(shred::Payload, /*is_repaired:*/ bool, BlockLocation)>>,
    repair_nonce_location_lookup: &RepairNonceLocationLookup,
    mldsa_fec_roots: Option<&MlDsaFecRoots>,
    x1_ingest: &mut X1Ingest,
    stats: &mut ShredSigVerifyStats,
    shred_buffer: &mut Vec<PacketBatch>,
) -> Result<(), ShredSigverifyError> {
    const RECV_TIMEOUT: Duration = Duration::from_secs(1);

    // X1: wake up for the next hold deadline as well.
    let timeout = x1_ingest
        .ingest
        .next_deadline()
        .map(|deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .clamp(Duration::from_millis(1), RECV_TIMEOUT)
        })
        .unwrap_or(RECV_TIMEOUT);
    match shred_fetch_receiver.recv_timeout(timeout) {
        Ok(packets) => {
            stats.num_packets += packets.len();
            shred_buffer.push(packets);
        }
        Err(RecvTimeoutError::Timeout) if x1_ingest.ingest.has_work() => {}
        Err(err) => return Err(err.into()),
    }

    for packets in shred_fetch_receiver.try_iter().take(
        SIGVERIFY_SHRED_BATCH_SIZE
            .get()
            .saturating_sub(shred_buffer.len()),
    ) {
        stats.num_packets += packets.len();
        shred_buffer.push(packets);
    }

    let now = Instant::now();

    stats.num_iters += 1;
    stats.num_batches += shred_buffer.len();
    // X1 gap 6 step 2: FEC set signature packets are not shreds (always
    // taken out, used only under the gate).
    let x1_fec_active = mldsa_fec_roots.is_some_and(|roots| roots.is_active());
    let x1_signature_packets = take_signature_packets(shred_buffer, x1_fec_active);
    stats.num_discards_pre += count_discards(shred_buffer).saturating_sub(x1_signature_packets.1);
    let x1_signature_packets = x1_signature_packets.0;

    let worker_stats = workers.process_batches(shred_buffer, self_pubkey);
    stats.worker_stats.accumulate(worker_stats);

    stats.verify_micros += now.elapsed().as_micros() as u64;

    let mut retransmit_shreds = Vec::new();
    let mut verified_shreds = Vec::new();

    // Extract shred payload from packets, and separate out repaired shreds.
    let mut extracted = Vec::new();
    for packet in shred_buffer
        .iter()
        .flat_map(|batch| batch.iter())
        .filter(|packet| !packet.meta().discard())
    {
        let Some((mut shred, location)) =
            extract_shred_and_location(packet, repair_nonce_location_lookup, stats)
        else {
            continue;
        };

        if maybe_clear_retransmitter_signature(&mut shred).is_err() {
            continue;
        }
        extracted.push((shred, location));
    }

    // X1 gap 6 step 2: verify and relay the leaders' FEC set signatures;
    // drop, before retransmit and insertion, the shreds of a FEC set whose
    // root the leader's ML-DSA signature contradicts, and hold a signing
    // leader's turbine shreds until their FEC set is verified. Never the
    // shreds block-id repair fetches into the alternate column: that is
    // the block the cluster certified (review 3 M2).
    let mut x1_relay = Vec::new();
    if let Some(fec_roots) = mldsa_fec_roots.filter(|roots| roots.is_active()) {
        // One instant (the call's `now`) for the whole ingest (review 8 nit).
        let context = x1_ingest.context(fec_roots, now);
        x1_relay = x1_ingest
            .ingest
            .on_packets_from(x1_signature_packets, &context, fec_roots, now);
        extracted = x1_ingest.ingest.admit(extracted, &context, fec_roots, now);
        // Each with its location (SIGAUDIT GD6: held repaired shreds go
        // back to the original column).
        extracted.extend(x1_ingest.ingest.poll_located(&context, fec_roots, now));
        let x1_stats = x1_ingest.ingest.take_stats();
        stats.num_x1_fec_root_conflicts += x1_stats.num_dropped;
        stats.x1_fec.accumulate(&x1_stats);
    } else if x1_ingest.ingest.has_work() {
        // The gate went off: let everything held go, and drop what waits
        // (review r1 N3: parked signatures too, or the loop keeps waking).
        extracted.extend(x1_ingest.ingest.drain_located());
    }

    // Relayed signature packets go down the tree first, ahead of the
    // shreds they verify.
    for packet in x1_relay {
        retransmit_shreds.push(shred::Payload::from(packet));
    }

    for (shred, location) in extracted {
        if let Some(location) = location {
            verified_shreds.push((shred, /* is_repaired */ true, location));
        } else {
            retransmit_shreds.push(shred.clone());
            verified_shreds.push((shred, /* is_repaired */ false, BlockLocation::Original));
        }
    }

    stats.num_retransmit_shreds += retransmit_shreds.len();

    // SIGAUDIT GD6 (artifact T6): relayed signatures the retransmit queue
    // refuses are marked unrelayed, so a later copy in their tree goes on.
    let x1_fec_required = mldsa_fec_roots.is_some_and(|roots| roots.is_required());
    for shreds in &retransmit_shreds
        .into_iter()
        .chunks(RETRANSMIT_SHRED_BATCH_SIZE)
    {
        if let Err(send_err) = retransmit_sender.try_send(shreds.collect()) {
            match send_err {
                TrySendError::Full(shreds) => {
                    stats.num_retransmit_stage_overflow_shreds += shreds.len();
                    if x1_fec_required {
                        for shred in &shreds {
                            if solana_ledger::mldsa_fec_roots::is_signature_packet(shred.as_ref()) {
                                x1_ingest.ingest.unrelay(shred.as_ref());
                            }
                        }
                        let x1_stats = x1_ingest.ingest.take_stats();
                        stats.x1_fec.accumulate(&x1_stats);
                    }
                }
                TrySendError::Disconnected(_) => {
                    return Err(ShredSigverifyError::SendError);
                }
            }
        }
        stats.max_retransmit_queue_len = stats
            .max_retransmit_queue_len
            .max(retransmit_sender.queue_len());
    }

    if !verified_shreds.is_empty() {
        verified_sender.send(verified_shreds)?;
    }

    stats.elapsed_micros += now.elapsed().as_micros() as u64;
    shred_buffer.clear();

    Ok(())
}

fn extract_shred_and_location(
    packet: &BytesPacket,
    repair_nonce_location_lookup: &RepairNonceLocationLookup,
    stats: &mut ShredSigVerifyStats,
) -> Option<(shred::Payload, Option<BlockLocation>)> {
    let (shred_bytes, nonce) = shred::layout::get_shred_and_repair_nonce(packet)?;

    let location = match nonce {
        None => None,
        Some(nonce) => match repair_nonce_location_lookup(nonce) {
            Some(location) => Some(location),
            None => {
                stats.num_unknown_block_location += 1;
                return None;
            }
        },
    };

    let payload = shred::Payload::from(packet.buffer().slice(..shred_bytes.len()));

    Some((payload, location))
}

/// Zeroes the retransmitter signature of the `shred` if it is of resigned variant.
///
/// `verify_retransmitter_signature` feature will never be activated, so we do not need to make
/// them. The signature is outside of the Merkle tree and the leader signed data, so its
/// contents do not affect shred validity. Writing zeros is ensuring all offsets are valid.
///
/// Overwriting the signature with zeros ensures we do not forward untrusted bytes.
fn maybe_clear_retransmitter_signature(shred: &mut shred::Payload) -> Result<(), shred::Error> {
    if is_retransmitter_signed_variant(shred.as_ref())? {
        let mut payload = shred.as_mut();
        set_retransmitter_signature(payload.as_mut(), &Signature::default())?;
    }
    Ok(())
}

// Returns pubkey of leaders for shred slots referenced in the packets.
// Marks packets as discard if:
//   - fails to deserialize the shred slot.
//   - slot leader is unknown.
//   - slot leader is the node itself (circular transmission), unless the
//     shred is a repair response.
//
// A repair response for one of the node's own leader slots is kept and
// verified against the node's own pubkey: it answers a request of this node
// (the shred fetch stage checked its nonce) and only the node itself can
// have signed it. A node restarted from a snapshot older than its last
// leader slots can only get those blocks back by repair.
fn get_slot_leaders<'a>(
    self_pubkey: &'a Pubkey,
    batch: &'a mut PacketBatch,
    leader_schedule_cache: &'a LeaderScheduleCache,
    bank: &'a Bank,
) -> impl Iterator<Item = (Slot, Option<Pubkey>)> + 'a {
    batch
        .iter_mut()
        .filter(|packet| !packet.meta().discard())
        .filter_map(move |packet| {
            let shred = shred::layout::get_shred(packet);
            let slot = shred.and_then(shred::layout::get_slot)?;
            let repair = packet.meta().repair();
            let leader = leader_schedule_cache
                .slot_leader_at(slot, Some(bank))
                .map(|leader| leader.id)
                .filter(|leader| repair || leader != self_pubkey);

            if leader.is_none() {
                packet.meta_mut().set_discard(true);
            }

            Some((slot, leader))
        })
}

fn count_discards(packets: &[PacketBatch]) -> usize {
    packets
        .iter()
        .flat_map(|batch| batch.iter())
        .filter(|packet| packet.meta().discard())
        .count()
}

impl From<RecvTimeoutError> for ShredSigverifyError {
    fn from(err: RecvTimeoutError) -> Self {
        match err {
            RecvTimeoutError::Timeout => Self::RecvTimeout,
            RecvTimeoutError::Disconnected => Self::RecvDisconnected,
        }
    }
}

impl<T> From<SendError<T>> for ShredSigverifyError {
    fn from(_: SendError<T>) -> Self {
        Self::SendError
    }
}

struct ShredSigVerifyStats {
    since: Instant,
    num_iters: usize,
    num_batches: usize,
    num_packets: usize,
    num_deduper_saturations: usize,
    num_discards_pre: usize,
    worker_stats: WorkerStats,
    num_retransmit_stage_overflow_shreds: usize,
    num_retransmit_shreds: usize,
    /// Maximum observed number of queued retransmit batches since the previous report.
    max_retransmit_queue_len: usize,
    /// This means the OutstandingRequests cache is saturated and we
    /// threw away a verified shred due to being unable to fetch the storage location
    num_unknown_block_location: usize,
    /// X1 gap 6 step 2: shreds dropped for an ML-DSA-verified FEC set root.
    num_x1_fec_root_conflicts: usize,
    /// X1 gap 6 step 2, phase 4: FEC set signatures and held shreds.
    x1_fec: FecIngestStats,
    elapsed_micros: u64,
    verify_micros: u64,
}

impl ShredSigVerifyStats {
    const METRICS_SUBMIT_CADENCE: Duration = Duration::from_secs(2);

    fn new(now: Instant) -> Self {
        Self {
            since: now,
            num_iters: 0,
            num_batches: 0,
            num_packets: 0,
            num_deduper_saturations: 0,
            num_discards_pre: 0,
            worker_stats: WorkerStats::default(),
            num_retransmit_stage_overflow_shreds: 0,
            num_retransmit_shreds: 0,
            max_retransmit_queue_len: 0,
            num_unknown_block_location: 0,
            num_x1_fec_root_conflicts: 0,
            x1_fec: FecIngestStats::default(),
            elapsed_micros: 0,
            verify_micros: 0,
        }
    }

    fn maybe_submit(&mut self) {
        if self.since.elapsed() <= Self::METRICS_SUBMIT_CADENCE {
            return;
        }

        datapoint_info!(
            "shred_sigverify",
            ("num_iters", self.num_iters, i64),
            ("num_batches", self.num_batches, i64),
            ("num_packets", self.num_packets, i64),
            ("num_discards_pre", self.num_discards_pre, i64),
            ("num_deduper_saturations", self.num_deduper_saturations, i64),
            (
                "num_discards_post",
                self.worker_stats.num_discards_post,
                i64
            ),
            ("num_duplicates", self.worker_stats.num_duplicates, i64),
            (
                "num_retransmit_stage_overflow_shreds",
                self.num_retransmit_stage_overflow_shreds,
                i64
            ),
            ("num_retransmit_shreds", self.num_retransmit_shreds, i64),
            ("retransmit_queue_len", self.max_retransmit_queue_len, i64),
            (
                "num_unknown_block_location",
                self.num_unknown_block_location,
                i64
            ),
            (
                "num_x1_fec_root_conflicts",
                self.num_x1_fec_root_conflicts,
                i64
            ),
            ("num_x1_fec_sig_packets", self.x1_fec.num_packets, i64),
            (
                "num_x1_fec_sig_bad_packets",
                self.x1_fec.num_bad_packets,
                i64
            ),
            (
                "num_x1_fec_sigs_verified",
                self.x1_fec.num_signatures_verified,
                i64
            ),
            (
                "num_x1_fec_sigs_invalid",
                self.x1_fec.num_signatures_invalid,
                i64
            ),
            // Section 3: the reasons, which sum to `num_x1_fec_sigs_invalid`
            // (docs/x1-pq/06-shreds.md).
            (
                "num_x1_fec_invalid_malformed",
                self.x1_fec.num_invalid_malformed,
                i64
            ),
            (
                "num_x1_fec_invalid_mismatch",
                self.x1_fec.num_invalid_mismatch,
                i64
            ),
            (
                "num_x1_fec_invalid_wrong_leader",
                self.x1_fec.num_invalid_wrong_leader,
                i64
            ),
            (
                "num_x1_fec_invalid_unknown_leader",
                self.x1_fec.num_invalid_unknown_leader,
                i64
            ),
            (
                "num_x1_fec_invalid_level_mismatch",
                self.x1_fec.num_invalid_level_mismatch,
                i64
            ),
            (
                "num_x1_fec_invalid_bad_signature",
                self.x1_fec.num_invalid_bad_signature,
                i64
            ),
            (
                "num_x1_fec_sigs_staked_source",
                self.x1_fec.num_signatures_staked_source,
                i64
            ),
            (
                "num_x1_fec_sig_relayed_packets",
                self.x1_fec.num_relayed_packets,
                i64
            ),
            ("num_x1_fec_held", self.x1_fec.num_held, i64),
            (
                "num_x1_fec_released_verified",
                self.x1_fec.num_released_verified,
                i64
            ),
            (
                "num_x1_fec_hold_timeouts",
                self.x1_fec.num_hold_timeouts,
                i64
            ),
            ("num_x1_fec_hold_full", self.x1_fec.num_hold_full, i64),
            ("num_x1_fec_hold_expired", self.x1_fec.num_hold_expired, i64),
            ("num_x1_fec_hold_stale", self.x1_fec.num_hold_stale, i64),
            (
                "num_x1_fec_dropped_required",
                self.x1_fec.num_dropped_required,
                i64
            ),
            (
                "num_x1_fec_held_repaired",
                self.x1_fec.num_held_repaired,
                i64
            ),
            (
                "num_x1_fec_hold_full_repaired",
                self.x1_fec.num_hold_full_repaired,
                i64
            ),
            (
                "num_x1_fec_hold_duplicates",
                self.x1_fec.num_hold_duplicates,
                i64
            ),
            (
                "num_x1_fec_sigs_parked_keyless",
                self.x1_fec.num_signatures_parked_keyless,
                i64
            ),
            (
                "num_x1_fec_sigs_parked_refused",
                self.x1_fec.num_signatures_parked_refused,
                i64
            ),
            (
                "num_x1_fec_parked_dropped",
                self.x1_fec.num_parked_dropped,
                i64
            ),
            (
                "num_x1_fec_sigs_promoted",
                self.x1_fec.num_signatures_promoted,
                i64
            ),
            (
                "num_x1_fec_sig_relay_unsent",
                self.x1_fec.num_relay_unsent,
                i64
            ),
            ("max_x1_fec_held_shreds", self.x1_fec.max_held_shreds, i64),
            ("max_x1_fec_parked", self.x1_fec.max_parked, i64),
            (
                "num_x1_fec_dropped_ahead",
                self.x1_fec.num_dropped_ahead,
                i64
            ),
            (
                "num_x1_fec_sig_packets_no_room",
                self.x1_fec.num_signature_packets_no_room,
                i64
            ),
            ("num_x1_fec_hold_pruned", self.x1_fec.num_hold_pruned, i64),
            (
                "num_x1_fec_sigs_refused",
                self.x1_fec.num_signatures_refused,
                i64
            ),
            ("elapsed_micros", self.elapsed_micros, i64),
            ("verify_micros", self.verify_micros, i64),
        );

        *self = Self::new(Instant::now());
    }
}

/// External audit L11: threads of the FEC set signature verify pool.
const X1_FEC_VERIFY_THREADS: usize = 2;

/// Section 3 items 3 and 18: how often the addresses of staked nodes (whose
/// FEC set signature packets are queued ahead of other senders') are read
/// again from gossip and the root bank.
const X1_STAKED_IPS_REFRESH: Duration = Duration::from_secs(10);

/// X1 gap 6 step 2, phase 4: the coordinator's FEC signature ingest and
/// what it looks leaders and committees up in.
struct X1Ingest {
    ingest: FecSignatureIngest,
    bank_forks: Arc<RwLock<BankForks>>,
    leader_schedule_cache: Arc<LeaderScheduleCache>,
    last_root: Option<Slot>,
    /// Section 3 items 3 and 18: where the staked nodes' addresses come
    /// from (`None` in tests: no sender is staked).
    cluster_info: Option<Arc<ClusterInfo>>,
    /// The TVU and gossip IP addresses of the nodes staked in the root
    /// bank's epoch, as of `staked_ips_at`.
    staked_ips: Arc<HashSet<IpAddr>>,
    staked_ips_at: Option<Instant>,
}

impl X1Ingest {
    fn context<'a>(&mut self, fec_roots: &'a MlDsaFecRoots, now: Instant) -> X1IngestContext<'a> {
        let root_bank = self.bank_forks.read().unwrap().root_bank();
        if self.last_root != Some(root_bank.slot()) {
            self.last_root = Some(root_bank.slot());
            // Review 8 M1: the root's age (wall time now minus the root
            // bank's timestamp) puts a restarted node's lead clock at the
            // tip, not at its old root. The block footer's nanosecond time
            // when the bank has it, else the clock sysvar's seconds (review
            // 9 nit: whole seconds are off by up to 5 slots at 200 ms).
            let now_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or_default();
            let root_nanos = root_bank
                .get_nanosecond_clock()
                .map(i128::from)
                .unwrap_or_else(|| {
                    i128::from(root_bank.clock().unix_timestamp).saturating_mul(1_000_000_000)
                });
            // A root time below zero or later than now gives an age of zero,
            // the narrow side (review 10 S2).
            let root_age = u128::try_from(root_nanos)
                .map(|root_nanos| {
                    Duration::from_nanos(
                        u64::try_from(now_nanos.saturating_sub(root_nanos)).unwrap_or(u64::MAX),
                    )
                })
                .unwrap_or(Duration::ZERO);
            let slot_duration =
                Duration::from_nanos(u64::try_from(root_bank.ns_per_slot).unwrap_or(u64::MAX));
            self.ingest
                .set_root_aged(root_bank.slot(), now, root_age, slot_duration);
        }
        if let Some(cluster_info) = &self.cluster_info
            && self
                .staked_ips_at
                .is_none_or(|at| now.saturating_duration_since(at) >= X1_STAKED_IPS_REFRESH)
        {
            self.staked_ips_at = Some(now);
            self.staked_ips = Arc::new(x1_staked_ips(
                cluster_info,
                &root_bank.current_epoch_staked_nodes(),
            ));
        }
        X1IngestContext {
            root_bank,
            leader_schedule_cache: self.leader_schedule_cache.clone(),
            fec_roots,
            staked_ips: self.staked_ips.clone(),
        }
    }
}

/// Section 3 items 3 and 18: the TVU and gossip IP addresses gossip has for
/// the nodes with stake in `staked_nodes`.
fn x1_staked_ips(
    cluster_info: &ClusterInfo,
    staked_nodes: &std::collections::HashMap<Pubkey, u64>,
) -> HashSet<IpAddr> {
    cluster_info
        .tvu_peers(|node| {
            staked_nodes
                .get(node.pubkey())
                .is_some_and(|stake| *stake > 0)
                .then(|| [node.tvu(Protocol::UDP), node.gossip()])
        })
        .into_iter()
        .flatten()
        .flatten()
        .flatten()
        .map(|addr| addr.ip())
        .collect()
}

struct X1IngestContext<'a> {
    root_bank: Arc<Bank>,
    leader_schedule_cache: Arc<LeaderScheduleCache>,
    fec_roots: &'a MlDsaFecRoots,
    staked_ips: Arc<HashSet<IpAddr>>,
}

impl FecIngestContext for X1IngestContext<'_> {
    fn leader(&self, slot: Slot) -> Option<Pubkey> {
        self.leader_schedule_cache
            .slot_leader_at(slot, Some(&self.root_bank))
            .map(|leader| leader.id)
    }

    fn committee(&self, slot: Slot) -> Option<Arc<x1_mldsa_pq::committee::Committee>> {
        self.fec_roots
            .committee(self.root_bank.epoch_schedule().get_epoch(slot))
    }

    fn genesis_hash(&self) -> [u8; 32] {
        self.root_bank.genesis_hash().to_bytes()
    }

    fn slot_duration(&self) -> Duration {
        Duration::from_nanos(u64::try_from(self.root_bank.ns_per_slot).unwrap_or(u64::MAX))
    }

    /// SIGAUDIT GD6: under `require_mldsa_fec_signatures`, the slot's leader
    /// must sign if it is anchored and staked ([`x1_fec_leader_required`]).
    fn leader_required(&self, slot: Slot) -> bool {
        x1_fec_leader_required(
            self.fec_roots.is_required(),
            self.leader(slot),
            self.committee(slot).as_deref(),
        )
    }

    fn source_staked(&self, ip: &IpAddr) -> bool {
        self.staked_ips.contains(ip)
    }
}

/// SIGAUDIT GD6 (MF-2 review r1/r2 note): whether `leader` is held to
/// signing its FEC sets under `require_mldsa_fec_signatures`: it is anchored
/// on chain and staked in the slot's epoch (`Committee::is_anchored`),
/// whether or not its key is known here. An anchored leader whose gossip
/// binding has not arrived is held too (fail closed, as MF-2 does for QUIC,
/// Votor and repair): its sets cannot be verified until the binding
/// arrives (and the cached committee is rebuilt). Its signatures received
/// meanwhile are parked, not discarded (artifact T4), and verified once the
/// key is known: within the hold the sets go on; after it they have been
/// dropped, but the recorded roots let ordinary repair pass them. A
/// signature that never reached this node is not repaired (signatures
/// travel on turbine only): such a set comes back through repair only if a
/// later set's verified signature vouches for it through the chained roots;
/// for a slot none of whose signatures verified, only a block-id repair
/// `FetchBlock` (which calls `stop_filtering`) opens it. Deciding on "key
/// known" let a leader through on Ed25519 alone whenever its binding was
/// kept from this node.
///
/// PR4 e2e S8 (doc 06 §8): a known leader while no committee of the slot's
/// epoch is published here (the first seconds after a restart) is held too,
/// fail closed: its signatures are parked as keyless meanwhile and its sets
/// go on once the committee is published. The ingest does not cache this
/// answer (`FecSignatureIngest::leader_required` caches only once the
/// committee is known), so a leader the published committee does not
/// anchor is let through from then on.
pub(crate) fn x1_fec_leader_required(
    required: bool,
    leader: Option<Pubkey>,
    committee: Option<&x1_mldsa_pq::committee::Committee>,
) -> bool {
    required && leader.is_some_and(|leader| committee.is_none_or(|c| c.is_anchored(&leader)))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        rand::Rng,
        solana_entry::entry::{Entry, create_ticks},
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_ledger::{
            genesis_utils::create_genesis_config_with_leader,
            shred::{ProcessShredsStats, Shredder, layout::get_retransmitter_signature},
        },
        solana_perf::packet::{BytesPacketBatch, PacketFlags},
        solana_runtime::bank::Bank,
        solana_signer::Signer,
        test_case::test_case,
    };

    // Keep the cache small for unit tests.
    const TEST_SIGVERIFY_LRU_CACHE_CAPACITY: usize = 128;

    fn new_sigverify_workers(
        bank_forks: Arc<RwLock<BankForks>>,
        leader_schedule_cache: Arc<LeaderScheduleCache>,
        num_workers: usize,
    ) -> ShredSigverifyWorkers {
        let sigverify_cache = Arc::new(RwLock::new(LruCache::new(
            TEST_SIGVERIFY_LRU_CACHE_CAPACITY,
        )));

        new_sigverify_workers_with_cache(
            bank_forks,
            leader_schedule_cache,
            sigverify_cache,
            num_workers,
        )
    }

    // Allows panic-path tests to inject a poisoned cache.
    fn new_sigverify_workers_with_cache(
        bank_forks: Arc<RwLock<BankForks>>,
        leader_schedule_cache: Arc<LeaderScheduleCache>,
        sigverify_cache: Arc<RwLock<LruCache>>,
        num_workers: usize,
    ) -> ShredSigverifyWorkers {
        let deduper = {
            let mut rng = rand::rng();
            Arc::new(Deduper::<2, [u8]>::new(&mut rng, DEDUPER_NUM_BITS))
        };

        ShredSigverifyWorkers::new(
            NonZeroUsize::new(num_workers).unwrap(),
            sigverify_cache,
            deduper,
            bank_forks,
            leader_schedule_cache,
        )
    }

    /// Review 3 M2: shreds that block-id repair fetches into the alternate
    /// column (the certified block) bypass the FEC root filter; turbine and
    /// original-column repair shreds of a contradicted FEC set do not, until
    /// the slot is released.
    #[test]
    fn test_x1_fec_root_filter_skips_alternate_column() {
        struct NoContext;
        impl FecIngestContext for NoContext {
            fn leader(&self, _: Slot) -> Option<Pubkey> {
                None
            }
            fn committee(&self, _: Slot) -> Option<Arc<x1_mldsa_pq::committee::Committee>> {
                None
            }
            fn genesis_hash(&self) -> [u8; 32] {
                [0; 32]
            }
            fn slot_duration(&self) -> Duration {
                Duration::from_millis(200)
            }
        }
        let leader = Keypair::new();
        let shredder = Shredder::new(5, 4, 1, 0).unwrap();
        let make = || {
            shredder
                .entries_to_resigned_merkle_shreds_for_tests(
                    &leader,
                    &create_ticks(2, 1, Hash::new_unique()),
                    true,
                    Hash::default(),
                    0,
                    0,
                )
                .0
        };
        let (signed, other) = (make(), make());
        assert_eq!(signed[0].fec_set_index(), other[0].fec_set_index());
        let roots = MlDsaFecRoots::default();
        roots.set_root(0, true);
        roots.record_verified(5, 0, signed[0].merkle_root().unwrap());
        let alternate = BlockLocation::Alternate {
            block_id: Hash::new_unique(),
        };
        let extracted = || -> Vec<(shred::Payload, Option<BlockLocation>)> {
            vec![
                (other[0].payload().clone(), None),
                (other[0].payload().clone(), Some(BlockLocation::Original)),
                (other[0].payload().clone(), Some(alternate)),
                (signed[0].payload().clone(), None),
            ]
        };
        let mut ingest = FecSignatureIngest::default();
        let kept = ingest.admit(extracted(), &NoContext, &roots, Instant::now());
        assert_eq!(
            kept.iter()
                .map(|(_, location)| *location)
                .collect::<Vec<_>>(),
            vec![Some(alternate), None]
        );
        assert_eq!(kept[1].0, *signed[0].payload());
        assert!(roots.stop_filtering(5));
        assert_eq!(
            ingest
                .admit(extracted(), &NoContext, &roots, Instant::now())
                .len(),
            4
        );
    }

    /// Review 4 S5: a 200-FEC-set slot through `run_shred_sigverify` (the
    /// Ed25519 workers, the FEC signature ingest, the retransmit sender and
    /// the window channel), with each FEC set's shreds arriving *before* its
    /// signature (the leader sends the shreds first and signs after), and a
    /// forged version of FEC set 100 ahead of both. Every honest shred and
    /// every signature packet reaches retransmit, every honest shred the
    /// window service, no forged shred either; every set after the first
    /// is held until its signature is verified.
    #[test]
    fn test_x1_two_hundred_fec_sets_through_run_shred_sigverify() {
        use {
            crate::broadcast_stage::x1_fec_signer::signature_packets,
            agave_worker_pool::{WorkerPool, WorkerPoolConfig},
            solana_ledger::mldsa_fec_roots::OwnFecRoot,
            x1_mldsa_identity::{Level, MlDsaIdentityKeypair, anchor, cache::AnchoredKey},
            x1_mldsa_pq::committee::Committee,
        };
        const NUM_SETS: usize = 200;
        const FORGED: usize = 100;
        const SLOT: Slot = 1;
        let leader = Arc::new(Keypair::new());
        // A long slot (about a minute): a debug build streams the 200 FEC
        // sets slower than a real slot, and a set past the slot's expected
        // end would time out under load (correctly, but not what this test
        // checks).
        let mut genesis_config =
            create_genesis_config_with_leader(100, &leader.pubkey(), 10).genesis_config;
        genesis_config.ticks_per_slot = genesis_config.ticks_per_slot.saturating_mul(200);
        let bank = Bank::new_for_tests(&genesis_config);
        assert!(bank.ns_per_slot >= 30_000_000_000, "{}", bank.ns_per_slot);
        let genesis_hash = bank.genesis_hash().to_bytes();
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let bank_forks = BankForks::new_rw_arc(bank);
        let workers = new_sigverify_workers(bank_forks.clone(), leader_schedule_cache.clone(), 2);
        // The leader's anchored ML-DSA key, published as the committee.
        let key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[8; 32]).unwrap());
        let vote = Pubkey::new_unique();
        let mut committee = Committee::new(100);
        committee
            .insert_anchored(
                leader.pubkey(),
                100,
                &AnchoredKey {
                    vote_account: vote,
                    level: key.level().as_u8(),
                    commitment: anchor::anchor_commitment(&key, &leader.pubkey(), &vote),
                },
                key.level(),
                Arc::new(key.public_key().to_vec()),
            )
            .unwrap();
        let committee = Arc::new(committee);
        let fec_roots = MlDsaFecRoots::default();
        fec_roots.set_root(0, true);
        fec_roots.set_committee(0, committee.clone());
        // The slot: real chained merkle shreds, and a forged FEC set 100.
        let shredder = Shredder::new(SLOT, 0, 0, 0).unwrap();
        let make = |seed: u32, last: bool, chained: Hash, next: (u32, u32)| -> Vec<shred::Shred> {
            let mut hash = [0u8; 32];
            hash[..4].copy_from_slice(&seed.to_le_bytes());
            let (data, code) = shredder.entries_to_merkle_shreds_for_tests(
                &leader,
                &create_ticks(3, 1, Hash::new_from_array(hash)),
                last,
                chained,
                next.0,
                next.1,
                &mut ProcessShredsStats::default(),
            );
            data.into_iter().chain(code).collect()
        };
        let mut sets = Vec::with_capacity(NUM_SETS);
        let mut forged = Vec::new();
        let (mut chained, mut at) = (Hash::new_from_array([0xcc; 32]), (0u32, 0u32));
        for i in 0..NUM_SETS {
            let set = make(i as u32, i + 1 == NUM_SETS, chained, at);
            if i == FORGED {
                forged = make(1_000_000, false, chained, at);
            }
            chained = set[0].merkle_root().unwrap();
            let max = |code: bool| {
                set.iter()
                    .filter(|s| s.is_code() == code)
                    .map(|s| s.index())
                    .max()
                    .unwrap()
                    + 1
            };
            at = (max(false), max(true));
            sets.push(set);
        }
        let addr: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let signature = |set: &[shred::Shred]| -> Vec<Vec<u8>> {
            signature_packets(
                &OwnFecRoot {
                    slot: SLOT,
                    fec_set_index: set[0].fec_set_index(),
                    merkle_root: set[0].merkle_root().unwrap(),
                    last_in_slot: false,
                },
                &leader.pubkey(),
                std::slice::from_ref(&key),
                &committee,
                &genesis_hash,
                |_| Some(addr),
                None,
            )
            .unwrap()
            .into_iter()
            .map(|(packet, _)| packet)
            .collect()
        };
        let batch = |payloads: Vec<Vec<u8>>| -> PacketBatch {
            PacketBatch::from(BytesPacketBatch::from(
                payloads
                    .into_iter()
                    .map(|payload| BytesPacket::from_bytes(None, payload))
                    .collect::<Vec<_>>(),
            ))
        };
        let shreds = |set: &[shred::Shred]| -> Vec<Vec<u8>> {
            set.iter().map(|s| s.payload().to_vec()).collect()
        };
        // The retransmit sender and the window channel.
        let (retransmitted_sender, retransmitted) = crossbeam_channel::unbounded();
        let mut config = WorkerPoolConfig::new("solTestX1Rt", NonZeroUsize::MIN);
        config.job_queue_capacity = NonZeroUsize::new(1 << 16).unwrap();
        let retransmit_sender: RetransmitSender = Arc::new(
            WorkerPool::spawn(config, move |_| {
                let sender = retransmitted_sender.clone();
                move |batch: solana_ledger::shred::filter::ShredBatch| {
                    for shred in batch {
                        sender.send(shred.to_vec()).unwrap();
                    }
                }
            })
            .unwrap(),
        );
        let (verified_sender, verified_receiver) = crossbeam_channel::unbounded();
        let (fetch_sender, fetch_receiver) = crossbeam_channel::unbounded();
        let lookup = |_: shred::Nonce| None::<BlockLocation>;
        let mut x1_ingest = X1Ingest {
            ingest: FecSignatureIngest::default(),
            bank_forks: bank_forks.clone(),
            leader_schedule_cache: leader_schedule_cache.clone(),
            last_root: None,
            cluster_info: None,
            staked_ips: Arc::default(),
            staked_ips_at: None,
        };
        let mut stats = ShredSigVerifyStats::new(Instant::now());
        let mut buffer = Vec::new();
        let mut run = |x1_ingest: &mut X1Ingest, packets: Vec<Vec<u8>>| {
            fetch_sender.send(batch(packets)).unwrap();
            run_shred_sigverify(
                &workers,
                &Pubkey::new_unique(),
                &fetch_receiver,
                &retransmit_sender,
                &verified_sender,
                &lookup,
                Some(&fec_roots),
                x1_ingest,
                &mut stats,
                &mut buffer,
            )
            .unwrap_or_else(|_| panic!("run_shred_sigverify failed"));
        };
        let mut signature_packets_sent = Vec::new();
        // Signed up front (debug-build ML-DSA signing is slow): under load,
        // signing inside the loop could take longer than the hold timeout of
        // a reached set past the slot's end.
        let mut signatures: Vec<Vec<Vec<u8>>> = sets.iter().map(|set| signature(set)).collect();
        for (i, set) in sets.iter().enumerate() {
            if i == FORGED {
                run(&mut x1_ingest, shreds(&forged));
            }
            run(&mut x1_ingest, shreds(set));
            // Held from the second FEC set on (the leader signs).
            if i > 0 {
                assert!(x1_ingest.ingest.num_held() >= set.len(), "set {i}");
            }
            std::thread::sleep(Duration::from_millis(1));
            let packets = std::mem::take(&mut signatures[i]);
            signature_packets_sent.extend(packets.clone());
            run(&mut x1_ingest, packets);
            assert_eq!(x1_ingest.ingest.num_held(), 0, "set {i}");
        }
        assert!(!x1_ingest.ingest.has_work());
        drop(run);
        drop(retransmit_sender);
        let retransmitted: Vec<Vec<u8>> = retransmitted.try_iter().collect();
        let honest: Vec<Vec<u8>> = sets.iter().flat_map(|set| shreds(set)).collect();
        let forged: Vec<Vec<u8>> = shreds(&forged);
        let mut expected = honest.clone();
        expected.extend(signature_packets_sent);
        let mut sorted = retransmitted.clone();
        sorted.sort();
        expected.sort();
        assert_eq!(sorted, expected);
        assert!(retransmitted.iter().all(|shred| !forged.contains(shred)));
        let mut inserted: Vec<Vec<u8>> = verified_receiver
            .try_iter()
            .flatten()
            .map(|(shred, _, _)| shred.to_vec())
            .collect();
        inserted.sort();
        let mut honest = honest;
        honest.sort();
        assert_eq!(inserted, honest);
        for set in &sets {
            assert_eq!(
                fec_roots.verified_root(SLOT, set[0].fec_set_index()),
                set[0].merkle_root().ok()
            );
        }
        assert_eq!(stats.x1_fec.num_signatures_verified, NUM_SETS);
        assert_eq!(stats.x1_fec.num_dropped, forged.len());
        assert_eq!(stats.x1_fec.num_hold_timeouts, 0);
    }

    #[test]
    fn test_dedup_ignores_retransmitter_signature() {
        let mut rng = rand::rng();
        let leader_keypair = Keypair::new();
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();
        let entries = create_ticks(1, 1, Hash::new_unique());
        let (shreds_data, _) = shredder.entries_to_resigned_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            true, // is_last_in_slot
            Hash::new_unique(),
            0,
            0,
        );
        let shred = shreds_data.into_iter().next().unwrap();
        let mut other_shred = shred.clone().into_payload();
        let mut shred = shred.into_payload();

        shred::wire::set_retransmitter_signature(shred.as_mut().as_mut(), &Signature::new_unique())
            .unwrap();
        shred::wire::set_retransmitter_signature(
            other_shred.as_mut().as_mut(),
            &Signature::new_unique(),
        )
        .unwrap();

        let shred_packet = shred.to_bytes_packet(None);
        let other_packet = other_shred.to_bytes_packet(None);
        assert_ne!(shred_packet.data(..), other_packet.data(..));

        let deduper = Deduper::<2, [u8]>::new(&mut rng, /*num_bits:*/ 1024);
        let shred_bytes =
            shred::wire::get_shred_without_retransmitter_signature(&shred_packet).unwrap();
        let other_bytes =
            shred::wire::get_shred_without_retransmitter_signature(&other_packet).unwrap();
        assert_eq!(shred_bytes, other_bytes);
        assert!(!deduper.dedup(shred_bytes));
        assert!(deduper.dedup(other_bytes));
    }

    #[test]
    #[should_panic(expected = "shred sigverify worker panicked")]
    fn test_sigverify_worker_panic_is_propagated() {
        let leader_keypair = Arc::new(Keypair::new());
        let node_pubkey = Pubkey::new_unique();
        let leader_pubkey = leader_keypair.pubkey();

        let bank = Bank::new_for_tests(
            &create_genesis_config_with_leader(100, &leader_pubkey, 10).genesis_config,
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let bank_forks = BankForks::new_rw_arc(bank);

        let sigverify_cache = Arc::new(RwLock::new(LruCache::new(
            TEST_SIGVERIFY_LRU_CACHE_CAPACITY,
        )));
        let sigverify_cache_to_poison = sigverify_cache.clone();

        let poison_result = std::thread::spawn(move || {
            let _guard = sigverify_cache_to_poison.write().unwrap();
            panic!("poison shred sigverify cache");
        })
        .join();

        assert!(poison_result.is_err());

        let workers =
            new_sigverify_workers_with_cache(bank_forks, leader_schedule_cache, sigverify_cache, 1);

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();

        let (shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let shred = &shreds[0];
        let batch = BytesPacketBatch::from(vec![shred.payload().to_bytes_packet(None)]);
        let mut batches = vec![PacketBatch::from(batch)];

        workers.process_batches(&mut batches, &node_pubkey);
    }

    #[test]
    fn test_sigverify_shreds_verify_batches() {
        let leader_keypair = Arc::new(Keypair::new());
        let wrong_keypair = Keypair::new();
        let node_pubkey = Pubkey::new_unique();
        let leader_pubkey = leader_keypair.pubkey();

        let bank = Bank::new_for_tests(
            &create_genesis_config_with_leader(100, &leader_pubkey, 10).genesis_config,
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let bank_forks = BankForks::new_rw_arc(bank);

        let workers = new_sigverify_workers(bank_forks, leader_schedule_cache, 3);

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();

        let (valid_shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let (invalid_shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
            &wrong_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let batch = BytesPacketBatch::from(vec![
            valid_shreds[0].payload().to_bytes_packet(None),
            invalid_shreds[0].payload().to_bytes_packet(None),
        ]);
        let mut batches = vec![PacketBatch::from(batch)];

        let worker_stats = workers.process_batches(&mut batches, &node_pubkey);

        assert_eq!(worker_stats.num_discards_post, 1);
        assert!(!batches[0].first().unwrap().meta().discard());
        assert!(batches[0].get(1).unwrap().meta().discard());
    }

    #[test_case(true)]
    #[test_case(false)]
    fn test_maybe_clear_retransmitter_signature(is_last_in_slot: bool) {
        let mut rng = rand::rng();

        let leader_keypair = Keypair::new();
        let chained_merkle_root = Hash::new_from_array(rng.random());

        let shredder = Shredder::new(0, 0, 0, 0).unwrap();
        let entries = vec![Entry::new(&Hash::default(), 0, vec![])];
        let (data_shreds, coding_shreds) = shredder.entries_to_resigned_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            is_last_in_slot,
            chained_merkle_root,
            0,
            0,
        );
        let shreds: Vec<_> = data_shreds.into_iter().chain(coding_shreds).collect();

        let upstream_signature = Signature::from([1u8; 64]);
        for shred in shreds {
            let mut payload = shred.into_payload();

            if is_last_in_slot {
                set_retransmitter_signature(payload.as_mut().as_mut(), &upstream_signature)
                    .expect("last FEC set in slot should be of resigned variant");
            }

            let original = payload.clone();
            maybe_clear_retransmitter_signature(&mut payload)
                .expect("valid shred should not be rejected");

            if is_last_in_slot {
                assert_eq!(
                    get_retransmitter_signature(payload.as_ref())
                        .expect("resigned variant should have retransmitter signature"),
                    Signature::default(),
                    "retransmitter signature should be zeroed"
                );
            } else {
                assert_eq!(payload, original, "shred should not be modified");
            }
        }
    }

    #[test]
    fn test_extract_shred_and_location_bytes_packet_is_zero_copy() {
        let leader_keypair = Keypair::new();

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();

        let (shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let bytes_packet = shreds[0].payload().to_bytes_packet(None);
        let buffer_ptr = bytes_packet.buffer().as_ptr();

        let mut stats = ShredSigVerifyStats::new(Instant::now());
        let repair_nonce_location_lookup = |_| None;

        let (payload, location) =
            extract_shred_and_location(&bytes_packet, &repair_nonce_location_lookup, &mut stats)
                .unwrap();

        assert!(location.is_none());
        assert_eq!(payload.bytes.as_ptr(), buffer_ptr);
        assert_eq!(payload.bytes.as_ref(), shreds[0].payload().bytes.as_ref());
    }

    #[test]
    fn test_sigverify_workers_fanout_aggregates_stats() {
        const NUM_WORKERS: usize = 3;
        const NUM_BATCHES: usize = NUM_WORKERS;

        let leader_keypair = Arc::new(Keypair::new());
        let wrong_keypair = Keypair::new();
        let node_pubkey = Pubkey::new_unique();
        let leader_pubkey = leader_keypair.pubkey();

        let bank = Bank::new_for_tests(
            &create_genesis_config_with_leader(100, &leader_pubkey, 10).genesis_config,
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let bank_forks = BankForks::new_rw_arc(bank);

        let workers = new_sigverify_workers(bank_forks, leader_schedule_cache, NUM_WORKERS);

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();

        let mut batches = Vec::with_capacity(NUM_BATCHES);

        for index in 0..NUM_BATCHES {
            let signing_keypair = if index % 2 == 0 {
                leader_keypair.as_ref()
            } else {
                &wrong_keypair
            };

            // Use a different chained Merkle root for every batch so that
            // otherwise-valid shreds are not treated as duplicates.
            let (shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
                signing_keypair,
                &entries,
                false,
                Hash::new_unique(),
                0,
                0,
                &mut ProcessShredsStats::default(),
            );

            let shred = &shreds[0];
            let batch = BytesPacketBatch::from(vec![shred.payload().to_bytes_packet(None)]);
            batches.push(PacketBatch::from(batch));
        }

        let worker_stats = workers.process_batches(&mut batches, &node_pubkey);

        assert_eq!(batches.len(), NUM_BATCHES);

        let num_discards = batches
            .iter()
            .flat_map(|batch| batch.iter())
            .filter(|packet| packet.meta().discard())
            .count();

        assert_eq!(num_discards, NUM_BATCHES / 2);
        assert_eq!(worker_stats.num_discards_post, NUM_BATCHES / 2);
        assert_eq!(worker_stats.num_duplicates, 0);
    }

    #[test]
    fn test_sigverify_workers_dedup_across_batches() {
        const NUM_WORKERS: usize = 4;
        const NUM_BATCHES: usize = NUM_WORKERS;

        let leader_keypair = Arc::new(Keypair::new());
        let node_pubkey = Pubkey::new_unique();
        let leader_pubkey = leader_keypair.pubkey();

        let bank = Bank::new_for_tests(
            &create_genesis_config_with_leader(100, &leader_pubkey, 10).genesis_config,
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let bank_forks = BankForks::new_rw_arc(bank);

        let workers = new_sigverify_workers(bank_forks, leader_schedule_cache, NUM_WORKERS);

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();

        let (shreds, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let shred = &shreds[0];
        let mut batches = Vec::with_capacity(NUM_BATCHES);

        for _ in 0..NUM_BATCHES {
            let batch = BytesPacketBatch::from(vec![shred.payload().to_bytes_packet(None)]);
            batches.push(PacketBatch::from(batch));
        }

        let worker_stats = workers.process_batches(&mut batches, &node_pubkey);

        assert_eq!(batches.len(), NUM_BATCHES);

        let num_discards = batches
            .iter()
            .flat_map(|batch| batch.iter())
            .filter(|packet| packet.meta().discard())
            .count();

        let num_survivors = NUM_BATCHES - num_discards;

        // Deduper<2> sets two atomic bits for each payload. Concurrent workers can
        // race while setting those bits, so at most two copies may be accepted.
        assert!((1..=2).contains(&num_survivors));

        assert_eq!(worker_stats.num_duplicates, num_discards);
        assert_eq!(worker_stats.num_discards_post, num_discards);
    }

    #[test]
    fn test_sigverify_workers_repair_shreds_are_deduped_but_not_discarded() {
        let leader_keypair = Arc::new(Keypair::new());
        let node_pubkey = Pubkey::new_unique();
        let leader_pubkey = leader_keypair.pubkey();

        let bank = Bank::new_for_tests(
            &create_genesis_config_with_leader(100, &leader_pubkey, 10).genesis_config,
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        let bank_forks = BankForks::new_rw_arc(bank);

        let workers = new_sigverify_workers(bank_forks, leader_schedule_cache, 3);

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();

        let (shreds_a, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let (shreds_b, _) = shredder.entries_to_merkle_shreds_for_tests(
            &leader_keypair,
            &entries,
            false,
            Hash::new_unique(),
            0,
            0,
            &mut ProcessShredsStats::default(),
        );

        let shred_a = &shreds_a[0];
        let shred_b = &shreds_b[0];

        let turbine_a = shred_a.payload().to_bytes_packet(None);

        let mut repair_a = shred_a.payload().to_bytes_packet(None);
        repair_a.meta_mut().flags |= PacketFlags::REPAIR;

        let mut repair_b = shred_b.payload().to_bytes_packet(None);
        repair_b.meta_mut().flags |= PacketFlags::REPAIR;

        let turbine_b = shred_b.payload().to_bytes_packet(None);

        let batch = BytesPacketBatch::from(vec![turbine_a, repair_a, repair_b, turbine_b]);
        let mut batches = vec![PacketBatch::from(batch)];

        let worker_stats = workers.process_batches(&mut batches, &node_pubkey);
        let batch = &batches[0];

        assert!(!batch.first().unwrap().meta().discard());
        assert!(!batch.get(1).unwrap().meta().discard());
        assert!(!batch.get(2).unwrap().meta().discard());
        assert!(batch.get(3).unwrap().meta().discard());

        assert_eq!(worker_stats.num_duplicates, 1);
        assert_eq!(worker_stats.num_discards_post, 1);
    }

    /// A node restarted from a snapshot older than its own last leader slots
    /// repairs those blocks: a repair response for one of its own leader
    /// slots is verified against its own pubkey and kept. The same shred
    /// over turbine is still discarded (circular transmission), and a
    /// repair response for its slot signed by another key is discarded.
    #[test]
    fn test_sigverify_repaired_shreds_of_own_leader_slot_are_kept() {
        let node_keypair = Arc::new(Keypair::new());
        let node_pubkey = node_keypair.pubkey();
        let other_keypair = Keypair::new();

        // The node is the leader of every slot.
        let bank = Bank::new_for_tests(
            &create_genesis_config_with_leader(100, &node_pubkey, 10).genesis_config,
        );
        let leader_schedule_cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        assert_eq!(
            leader_schedule_cache
                .slot_leader_at(1, Some(&bank))
                .map(|leader| leader.id),
            Some(node_pubkey)
        );
        let bank_forks = BankForks::new_rw_arc(bank);
        let workers = new_sigverify_workers(bank_forks, leader_schedule_cache, 3);

        let entries = create_ticks(1, 1, Hash::new_unique());
        let shredder = Shredder::new(1, 0, 1, 0).unwrap();
        let make_shreds = |keypair: &Keypair| {
            shredder
                .entries_to_merkle_shreds_for_tests(
                    keypair,
                    &entries,
                    false,
                    Hash::new_unique(),
                    0,
                    0,
                    &mut ProcessShredsStats::default(),
                )
                .0
        };
        let own_shreds = make_shreds(&node_keypair);
        let other_shreds = make_shreds(&other_keypair);
        let repair_packet = |shred: &shred::Shred| {
            let mut packet = shred.payload().to_bytes_packet(None);
            packet.meta_mut().flags |= PacketFlags::REPAIR;
            packet
        };

        let batch = BytesPacketBatch::from(vec![
            // Turbine: circular transmission.
            own_shreds[0].payload().to_bytes_packet(None),
            // Repair responses signed by the node itself.
            repair_packet(&own_shreds[1]),
            repair_packet(&own_shreds[2]),
            // A repair response for the node's slot signed by another key.
            repair_packet(&other_shreds[3]),
        ]);
        let mut batches = vec![PacketBatch::from(batch)];

        let worker_stats = workers.process_batches(&mut batches, &node_pubkey);
        let discards: Vec<bool> = batches[0]
            .iter()
            .map(|packet| packet.meta().discard())
            .collect();
        assert_eq!(discards, vec![true, false, false, true]);
        assert_eq!(worker_stats.num_discards_post, 2);
    }

    /// SIGAUDIT GD6 (MF-2 review note): under `require_mldsa_fec_signatures`
    /// a leader is held to signing when it is anchored and staked, with or
    /// without its key known here; not an unanchored or unstaked one, and
    /// nobody with the gate off. Fails with the earlier "key known" rule
    /// (`committee.get(..)`) on the unkeyed leader.
    #[test]
    fn x1_fec_leader_required_follows_the_anchor() {
        use {
            std::collections::HashMap,
            x1_mldsa_identity::{
                Level, MlDsaIdentityBinding, MlDsaIdentityKeypair,
                cache::{AnchoredKey, MlDsaIdentityCache},
            },
            x1_mldsa_pq::committee::Committee,
        };
        let key = |seed: u8| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let (keyed, unkeyed, unstaked, unanchored) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (k1, k2, k3) = (key(1), key(2), key(3));
        let anchor = |identity: &Pubkey, key: &MlDsaIdentityKeypair| {
            let vote = Pubkey::new_unique();
            AnchoredKey {
                vote_account: vote,
                level: key.level().as_u8(),
                commitment: x1_mldsa_program::identity_anchor::commitment(
                    key.level().as_u8(),
                    key.public_key(),
                    identity,
                    &vote,
                ),
            }
        };
        let mut cache = MlDsaIdentityCache::new();
        cache.set_onchain_anchors(HashMap::from([
            (keyed, vec![anchor(&keyed, &k1)]),
            (unkeyed, vec![anchor(&unkeyed, &k2)]),
            (unstaked, vec![anchor(&unstaked, &k3)]),
        ]));
        // Only `keyed` has a gossip binding here.
        cache
            .insert(&keyed, &MlDsaIdentityBinding::new(keyed, &k1, 1))
            .unwrap();
        let committee = Committee::from_identity_cache(
            [(keyed, 10), (unkeyed, 10), (unstaked, 0), (unanchored, 10)],
            &cache,
        );
        assert!(committee.get(&unkeyed).is_none());
        for (leader, expected) in [
            (keyed, true),
            (unkeyed, true),
            (unstaked, false),
            (unanchored, false),
        ] {
            assert_eq!(
                x1_fec_leader_required(true, Some(leader), Some(&committee)),
                expected,
                "{leader}"
            );
            assert!(!x1_fec_leader_required(
                false,
                Some(leader),
                Some(&committee)
            ));
        }
        assert!(!x1_fec_leader_required(true, None, Some(&committee)));
        // PR4 e2e S8: a known leader without a published committee is held
        // (fail closed); nobody with the gate off or the leader unknown.
        for leader in [keyed, unkeyed, unstaked, unanchored] {
            assert!(x1_fec_leader_required(true, Some(leader), None));
            assert!(!x1_fec_leader_required(false, Some(leader), None));
        }
        assert!(!x1_fec_leader_required(true, None, None));
    }
}
