//! Service to send transaction packets to the external scheduler.
//!

use {
    agave_banking_stage_ingress_types::{BankingPacketBatch, BankingPacketReceiver},
    agave_scheduler_bindings::{SharableTransactionRegion, TpuToPackMessage, tpu_message_flags},
    agave_scheduler_handshake::AgaveTpuToPackSession,
    rts_alloc::Allocator,
    solana_perf::packet::{Meta, PacketFlags},
    std::{
        net::IpAddr,
        ptr::NonNull,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread::JoinHandle,
        time::{Duration, Instant},
    },
    tokio_util::sync::CancellationToken,
};

pub struct BankingPacketReceivers {
    pub non_vote_receiver: BankingPacketReceiver,
    pub gossip_vote_receiver: Option<BankingPacketReceiver>,
    pub tpu_vote_receiver: Option<BankingPacketReceiver>,
}

/// Interval at which [`TpuToPackStats`] are reported.
const STATS_REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Least time between two `warn!`s for a full shared region.
const REGION_FULL_WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Rate limit for the region-full `warn!`: the drops are counted in the
/// `tpu_to_pack` metric every second, and logged at most once per
/// [`REGION_FULL_WARN_INTERVAL`] with the number dropped since the last log.
#[derive(Debug, Default)]
struct RegionFullWarning {
    last_warn: Option<Instant>,
    dropped_since_warn: u64,
}

impl RegionFullWarning {
    /// Records `dropped` region-full drops at `now`; returns the count to
    /// log when a warning is due.
    fn record(&mut self, dropped: u64, now: Instant) -> Option<u64> {
        self.dropped_since_warn = self.dropped_since_warn.saturating_add(dropped);
        if self.dropped_since_warn == 0 {
            return None;
        }
        if let Some(last) = self.last_warn
            && now.saturating_duration_since(last) < REGION_FULL_WARN_INTERVAL
        {
            return None;
        }
        self.last_warn = Some(now);
        Some(std::mem::take(&mut self.dropped_since_warn))
    }

    /// Drops counted since the last warning, for a final warning when the
    /// thread exits; `None` if there are none.
    fn take_remaining(&mut self) -> Option<u64> {
        let dropped = std::mem::take(&mut self.dropped_since_warn);
        (dropped > 0).then_some(dropped)
    }
}

fn warn_region_full(dropped: u64) {
    warn!(
        "Shared region to the external scheduler is full: dropped {dropped} packets since the \
         last warning."
    );
}

/// Packets handed to, or dropped on the way to, the external scheduler.
#[derive(Debug, Default, PartialEq, Eq)]
struct TpuToPackStats {
    /// Packets written to the external scheduler's queue.
    written: u64,
    /// Packets larger than the shared-memory allocator's largest size class
    /// (`rts_alloc::MAX_ALLOC_SIZE`, 4,096 bytes), e.g. v1 transactions of
    /// 4,097..=8,192 bytes once `enable_tx_v1_8k` is active and up to 12,288 once
    /// `enable_tx_v1_12k` is. They cannot be
    /// passed to the external scheduler and are dropped.
    dropped_oversize: u64,
    /// Packets that fit a size class but could not be allocated (the shared
    /// region is full).
    dropped_allocation_failed: u64,
    /// Packets dropped because the queue to the external scheduler was full.
    dropped_queue_full: u64,
}

impl TpuToPackStats {
    fn accumulate(&mut self, other: &Self) {
        self.written = self.written.saturating_add(other.written);
        self.dropped_oversize = self.dropped_oversize.saturating_add(other.dropped_oversize);
        self.dropped_allocation_failed = self
            .dropped_allocation_failed
            .saturating_add(other.dropped_allocation_failed);
        self.dropped_queue_full = self
            .dropped_queue_full
            .saturating_add(other.dropped_queue_full);
    }

    fn report(&self) {
        datapoint_info!(
            "tpu_to_pack",
            ("written", self.written, i64),
            ("dropped_oversize", self.dropped_oversize, i64),
            (
                "dropped_allocation_failed",
                self.dropped_allocation_failed,
                i64
            ),
            ("dropped_queue_full", self.dropped_queue_full, i64),
        );
    }
}

/// Spawns a thread to receive packets from TPU and send them to the external scheduler.
pub fn spawn(
    exit: Arc<AtomicBool>,
    shutdown_signal: CancellationToken,
    receivers: BankingPacketReceivers,
    AgaveTpuToPackSession {
        allocator,
        producer,
    }: AgaveTpuToPackSession,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("solTpu2Pack".to_string())
        .spawn(move || {
            tpu_to_pack(exit, shutdown_signal, receivers, allocator, producer);
        })
        .unwrap()
}

fn tpu_to_pack(
    exit: Arc<AtomicBool>,
    shutdown_signal: CancellationToken,
    receivers: BankingPacketReceivers,
    allocator: Allocator,
    mut producer: shaq::spsc::Producer<TpuToPackMessage>,
) {
    // select! requires actual receivers, so in the case of None for vote receivers,
    // we create a dummy channel that can never receive.
    let non_vote_receiver = receivers.non_vote_receiver;
    let gossip_vote_receiver = receivers
        .gossip_vote_receiver
        .unwrap_or_else(crossbeam_channel::never);
    let tpu_vote_receiver = receivers
        .tpu_vote_receiver
        .unwrap_or_else(crossbeam_channel::never);

    let mut stats = TpuToPackStats::default();
    let mut last_report = Instant::now();
    let mut region_full_warning = RegionFullWarning::default();
    while !exit.load(Ordering::Relaxed) {
        if last_report.elapsed() >= STATS_REPORT_INTERVAL {
            if stats != TpuToPackStats::default() {
                stats.report();
            }
            stats = TpuToPackStats::default();
            last_report = Instant::now();
        }
        let packet_batch = match crossbeam_channel::select! {
            recv(non_vote_receiver) -> msg => msg,
            recv(gossip_vote_receiver) -> msg => msg,
            recv(tpu_vote_receiver) -> msg => msg,
            default(Duration::from_secs(1)) => {
                // Log drops held back by the rate limit even when no more
                // batches arrive.
                if let Some(dropped) = region_full_warning.record(0, Instant::now()) {
                    warn_region_full(dropped);
                }
                continue;
            }
        } {
            Ok(packet_batch) => packet_batch,
            Err(crossbeam_channel::RecvError) => {
                // Senders have been dropped, signal shutdown and exit.
                shutdown_signal.cancel();

                break;
            }
        };
        let batch_stats = handle_packet_batch(&allocator, &mut producer, packet_batch);
        if let Some(dropped) =
            region_full_warning.record(batch_stats.dropped_allocation_failed, Instant::now())
        {
            warn_region_full(dropped);
        }
        stats.accumulate(&batch_stats);
    }
    if stats != TpuToPackStats::default() {
        stats.report();
    }
    if let Some(dropped) = region_full_warning.take_remaining() {
        warn_region_full(dropped);
    }
}

/// Copies every packet of `packet_batch` into the shared region and queues it
/// for the external scheduler. A packet that cannot be passed on (too large
/// for the allocator, no space left, or a full queue) is dropped on its own;
/// the rest of the batch is still handled.
fn handle_packet_batch(
    allocator: &Allocator,
    producer: &mut shaq::spsc::Producer<TpuToPackMessage>,
    packet_batch: BankingPacketBatch,
) -> TpuToPackStats {
    let mut stats = TpuToPackStats::default();
    // Clean all remote frees in allocator so we have as much
    // room as possible.
    allocator.clean_remote_frees();

    let mut write_batch = producer.write_batch();

    for packet in packet_batch.iter() {
        // Check if the packet is valid and get the bytes.
        let Some(packet_bytes) = packet.data(..) else {
            continue;
        };
        let packet_size = packet_bytes.len();

        // Allocate space for the packet to be copied into. A packet that
        // cannot be allocated is dropped alone: the packets behind it in the
        // batch are still passed on (one oversize packet must not take the
        // rest of the batch with it).
        let Some(allocated_ptr) = allocator.allocate(packet_size as u32) else {
            if packet_size > rts_alloc::MAX_ALLOC_SIZE {
                debug!("Dropping a {packet_size}-byte packet: larger than any allocation.");
                stats.dropped_oversize += 1;
            } else {
                debug!("Failed to allocate {packet_size} bytes. Dropping the packet.");
                stats.dropped_allocation_failed += 1;
            }
            continue;
        };
        // Get the offset of the allocated pointer in the allocator.
        // SAFETY: `allocated_ptr` was allocated from `allocator`.
        let allocated_ptr_offset_in_allocator = unsafe { allocator.offset(allocated_ptr) };

        // SAFETY:
        // - `allocated_ptr` is valid for `packet_size` bytes.
        let message = unsafe {
            copy_packet_and_populate_message(
                packet_bytes,
                packet.meta(),
                allocated_ptr,
                allocated_ptr_offset_in_allocator,
            )
        };

        if write_batch.try_write(message).is_err() {
            // SAFETY: `allocated_ptr` was allocated by `allocator`
            //         and not previously freed.
            unsafe { allocator.free(allocated_ptr) };
            stats.dropped_queue_full += 1;
        } else {
            stats.written += 1;
        }
    }

    // Publish the messages, making them available to the consumer.
    drop(write_batch);
    stats
}

/// # Safety:
/// - `allocated_ptr` must be valid for `packet_bytes.len()` bytes.
unsafe fn copy_packet_and_populate_message(
    packet_bytes: &[u8],
    packet_meta: &Meta,
    allocated_ptr: NonNull<u8>,
    allocated_ptr_offset_in_allocator: usize,
) -> TpuToPackMessage {
    // Copy the packet data into the allocated memory.
    // SAFETY:
    // - `allocated_ptr` is valid for `packet_size` bytes.
    // - src and dst are valid pointers that are properly aligned
    //   and do not overlap.
    unsafe {
        allocated_ptr.copy_from_nonoverlapping(
            NonNull::new(packet_bytes.as_ptr().cast_mut()).expect("packet bytes must be non-null"),
            packet_bytes.len(),
        );
    }

    // Create a sharable transaction region for the packet.
    let transaction = SharableTransactionRegion {
        offset: allocated_ptr_offset_in_allocator,
        length: packet_bytes.len() as u32,
    };

    // Translate flags from meta.
    let tpu_message_flags = flags_from_meta(packet_meta.flags);

    // Get the source address of the packet - convert to expected format.
    let src_addr = map_src_addr(packet_meta.addr);

    TpuToPackMessage {
        transaction,
        flags: tpu_message_flags,
        src_addr,
    }
}

fn flags_from_meta(flags: PacketFlags) -> u8 {
    let mut tpu_message_flags = 0;

    if flags.contains(PacketFlags::SIMPLE_VOTE_TX) {
        tpu_message_flags |= tpu_message_flags::IS_SIMPLE_VOTE;
    }
    if flags.contains(PacketFlags::FORWARDED) {
        tpu_message_flags |= tpu_message_flags::FORWARDED;
    }
    if flags.contains(PacketFlags::FROM_STAKED_NODE) {
        tpu_message_flags |= tpu_message_flags::FROM_STAKED_NODE;
    }

    tpu_message_flags
}

fn map_src_addr(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(ipv4) => ipv4.to_ipv6_mapped().octets(),
        IpAddr::V6(ipv6) => ipv6.octets(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_region_full_warning_is_rate_limited() {
        let mut warning = super::RegionFullWarning::default();
        let start = std::time::Instant::now();
        let interval = super::REGION_FULL_WARN_INTERVAL;
        // No drops, no warning.
        assert_eq!(warning.record(0, start), None);
        // First drop warns right away.
        assert_eq!(warning.record(3, start), Some(3));
        // Later drops within the interval are only counted.
        assert_eq!(warning.record(2, start + interval / 2), None);
        assert_eq!(warning.record(0, start + interval / 2), None);
        assert_eq!(
            warning.record(4, start + interval - std::time::Duration::from_millis(1)),
            None
        );
        // Once the interval has passed, the next record logs the total.
        assert_eq!(warning.record(0, start + interval), Some(6));
        assert_eq!(warning.record(0, start + 3 * interval), None);
        assert_eq!(warning.record(1, start + 3 * interval), Some(1));
        // Drops held back by the rate limit are returned once on exit.
        assert_eq!(warning.take_remaining(), None);
        assert_eq!(warning.record(5, start + 3 * interval), None);
        assert_eq!(warning.take_remaining(), Some(5));
        assert_eq!(warning.take_remaining(), None);
    }

    use {
        super::*,
        solana_perf::packet::{BytesPacket, PacketBatch},
        std::net::Ipv4Addr,
    };

    fn packet_of_len(len: usize, fill: u8) -> BytesPacket {
        let mut meta = Meta::default();
        meta.size = len;
        BytesPacket::new(vec![fill; len].into(), meta)
    }

    /// The audit's finding 11: a 12 KB packet (larger than any rts-alloc size
    /// class) is dropped on its own; the packets behind it in the same batch
    /// are still written.
    #[test]
    fn test_handle_packet_batch_drops_only_oversize_packet() {
        assert_eq!(rts_alloc::MAX_ALLOC_SIZE, 4096);
        let file = tempfile::tempfile().unwrap();
        // SAFETY: `file` is a fresh, empty file used only for this allocator.
        let allocator = unsafe { Allocator::create(&file, 4 << 20, 1, 64 << 10) }.unwrap();
        let (mut producer, mut consumer) = shaq::spsc::pair::<TpuToPackMessage>(16).unwrap();

        let batch: BankingPacketBatch = Arc::new(PacketBatch::from(vec![
            packet_of_len(200, 1),
            packet_of_len(12_288, 2),
            packet_of_len(rts_alloc::MAX_ALLOC_SIZE, 3),
            packet_of_len(300, 4),
        ]));
        let stats = handle_packet_batch(&allocator, &mut producer, batch);
        assert_eq!(
            stats,
            TpuToPackStats {
                written: 3,
                dropped_oversize: 1,
                ..TpuToPackStats::default()
            }
        );

        let mut received = Vec::new();
        while let Some(message) = consumer.try_read() {
            // SAFETY: the offset was produced by `allocator` for this message.
            let ptr = unsafe { allocator.ptr_from_offset(message.transaction.offset) };
            // SAFETY: the region holds `length` bytes copied from the packet.
            let bytes = unsafe {
                std::slice::from_raw_parts(ptr.as_ptr(), message.transaction.length as usize)
            };
            received.push((bytes.len(), bytes[0]));
            // SAFETY: allocated by `allocator` and not freed yet.
            unsafe { allocator.free(ptr) };
        }
        assert_eq!(received, vec![(200, 1), (4096, 3), (300, 4)]);
    }

    /// Exactly the case in the audit: [small, 12 KB, small] writes two messages.
    #[test]
    fn test_handle_packet_batch_small_12k_small() {
        let file = tempfile::tempfile().unwrap();
        // SAFETY: `file` is a fresh, empty file used only for this allocator.
        let allocator = unsafe { Allocator::create(&file, 4 << 20, 1, 64 << 10) }.unwrap();
        let (mut producer, mut consumer) = shaq::spsc::pair::<TpuToPackMessage>(16).unwrap();

        let batch: BankingPacketBatch = Arc::new(PacketBatch::from(vec![
            packet_of_len(176, 1),
            packet_of_len(12_288, 2),
            packet_of_len(176, 3),
        ]));
        let stats = handle_packet_batch(&allocator, &mut producer, batch);
        assert_eq!(stats.written, 2);
        assert_eq!(stats.dropped_oversize, 1);
        assert_eq!(stats.dropped_allocation_failed, 0);
        assert_eq!(stats.dropped_queue_full, 0);
        let mut count = 0;
        while consumer.try_read().is_some() {
            count += 1;
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn test_copy_packet_and_populate_message() {
        let packet_bytes = vec![1, 2, 3, 4, 5];
        let src_ip = Ipv4Addr::new(192, 168, 1, 1);
        let mut packet_meta = Meta::default();
        packet_meta.size = packet_bytes.len();
        packet_meta.addr = IpAddr::V4(src_ip);
        packet_meta.port = 1;
        packet_meta.flags = PacketFlags::all();

        // Buffer to simulate allocated memory
        let mut buffer = [0u8; 256];
        const DUMMY_OFFSET: usize = 42;

        let tpu_to_pack_message = unsafe {
            copy_packet_and_populate_message(
                packet_bytes.as_slice(),
                &packet_meta,
                NonNull::new(buffer.as_mut_ptr()).unwrap(),
                DUMMY_OFFSET,
            )
        };

        assert_eq!(&buffer[..packet_bytes.len()], packet_bytes.as_slice());
        assert_eq!(tpu_to_pack_message.transaction.offset, DUMMY_OFFSET);
        assert_eq!(
            tpu_to_pack_message.transaction.length,
            packet_bytes.len() as u32
        );
        assert_eq!(
            tpu_to_pack_message.flags,
            tpu_message_flags::IS_SIMPLE_VOTE
                | tpu_message_flags::FORWARDED
                | tpu_message_flags::FROM_STAKED_NODE
        );
        assert_eq!(
            tpu_to_pack_message.src_addr,
            src_ip.to_ipv6_mapped().octets()
        );
    }

    #[test]
    fn test_flags_from_meta() {
        assert_eq!(
            flags_from_meta(PacketFlags::empty()),
            tpu_message_flags::NONE
        );
        assert_eq!(
            flags_from_meta(PacketFlags::SIMPLE_VOTE_TX),
            tpu_message_flags::IS_SIMPLE_VOTE
        );
        assert_eq!(
            flags_from_meta(PacketFlags::FORWARDED),
            tpu_message_flags::FORWARDED
        );
        assert_eq!(
            flags_from_meta(PacketFlags::FROM_STAKED_NODE),
            tpu_message_flags::FROM_STAKED_NODE
        );
        assert_eq!(
            flags_from_meta(
                PacketFlags::SIMPLE_VOTE_TX
                    | PacketFlags::FORWARDED
                    | PacketFlags::FROM_STAKED_NODE
            ),
            tpu_message_flags::IS_SIMPLE_VOTE
                | tpu_message_flags::FORWARDED
                | tpu_message_flags::FROM_STAKED_NODE
        );
    }
}
