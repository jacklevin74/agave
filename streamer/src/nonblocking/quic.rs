use {
    crate::{
        nonblocking::{
            connection_rate_limiter::ConnectionRateLimiter,
            qos::{ConnectionContext, OpaqueStreamerCounter, QosController},
        },
        quic::{QuicServerError, QuicStreamerConfig, StreamerStats, configure_server},
        streamer::{ChannelSend, StakedNodes},
    },
    bytes::{BufMut, Bytes, BytesMut},
    crossbeam_channel::TrySendError,
    futures::{Future, StreamExt as _, stream::FuturesUnordered},
    indexmap::map::{Entry, IndexMap},
    quinn::{Accept, Connecting, Connection, Endpoint},
    rand::{Rng, rng},
    smallvec::SmallVec,
    solana_keypair::Keypair,
    solana_net_utils::{quic_socket::QuicSocket, token_bucket::TokenBucket},
    solana_packet::PACKET_DATA_SIZE,
    solana_perf::packet::{BytesPacket, Meta, PacketBatch},
    solana_pubkey::Pubkey,
    solana_tls_utils::get_remote_pubkey,
    std::{
        array, fmt,
        iter::repeat_with,
        net::{IpAddr, SocketAddr},
        ops::RangeInclusive,
        pin::Pin,
        sync::{
            Arc, RwLock,
            atomic::{AtomicU64, AtomicUsize, Ordering},
        },
        task::Poll,
        time::{Duration, Instant},
    },
    tokio::{
        // CAUTION: It's kind of sketch that we're mixing async and sync locks (see the RwLock above).
        // This is done so that sync code can also access the stake table.
        // Make sure we don't hold a sync lock across an await - including the await to
        // lock an async Mutex. This does not happen now and should not happen as long as we
        // don't hold an async Mutex and sync RwLock at the same time (currently true)
        // but if we do, the scope of the RwLock must always be a subset of the async Mutex
        // (i.e. lock order is always async Mutex -> RwLock). Also, be careful not to
        // introduce any other awaits while holding the RwLock.
        select,
        task::JoinHandle,
        time::{sleep, timeout},
    },
    tokio_util::{sync::CancellationToken, task::TaskTracker},
    x1_mldsa_pq::peer_attestation::quic::{receive_client_attestation, send_server_attestation},
};

pub const DEFAULT_WAIT_FOR_CHUNK_TIMEOUT: Duration = Duration::from_secs(2);

pub const ALPN_TPU_PROTOCOL_ID: &[u8] = b"solana-tpu";

const CONNECTION_CLOSE_CODE_DROPPED_ENTRY: u32 = 1;
const CONNECTION_CLOSE_REASON_DROPPED_ENTRY: &[u8] = b"dropped";

pub(crate) const CONNECTION_CLOSE_CODE_DISALLOWED: u32 = 2;
pub(crate) const CONNECTION_CLOSE_REASON_DISALLOWED: &[u8] = b"disallowed";

const CONNECTION_CLOSE_CODE_TOO_MANY: u32 = 4;
const CONNECTION_CLOSE_REASON_TOO_MANY: &[u8] = b"too_many";

const CONNECTION_CLOSE_CODE_INVALID_STREAM: u32 = 5;
const CONNECTION_CLOSE_REASON_INVALID_STREAM: &[u8] = b"invalid_stream";

/// `STOP_SENDING` error code for a stream dropped because its connection
/// already had `max_large_transactions_in_flight_per_connection` large
/// transactions in flight. The connection itself stays open.
///
/// The limit applies to every stream larger than `PACKET_DATA_SIZE` (1232
/// bytes), whatever its size class and independently of the large-transaction gates: it
/// also covers the 1233..=4096-byte v1 transactions accepted since
/// `enable_tx_v1`. The transaction in a stopped stream is dropped, not queued.
/// A client sees the stop as a stream write error carrying code 6 (quinn
/// `WriteError::Stopped(6)`); it should treat it as back-pressure and resend
/// later or on another connection (`tpu-client-next` retries it).
pub const STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT: u32 = 6;

/// Returns packet bytes that do not hold a large-transaction in-flight slot.
///
/// A received transaction larger than `PACKET_DATA_SIZE` keeps its
/// connection's large-transaction slot for as long as any clone of its bytes
/// exists. Consumers that may hold a transaction for a long time (the banking
/// stage buffer and the forwarding stage, up to the transaction's max age)
/// must take its bytes through this function at the sigverify handoff: a
/// large payload (at most 12 KiB) is copied into an owned buffer, so the slot
/// is released as soon as the sigverified batch is dropped. Otherwise one
/// sender could keep `max_large_transactions_in_flight_per_connection`
/// transactions parked downstream and get every other large transaction on
/// the same connection stopped. Payloads of `PACKET_DATA_SIZE` bytes or less
/// never hold a slot and are returned without copying.
pub fn detach_large_packet_bytes(bytes: &Bytes) -> Bytes {
    if bytes.len() > PACKET_DATA_SIZE {
        Bytes::copy_from_slice(bytes)
    } else {
        bytes.clone()
    }
}

/// Total new connection counts per second. Heuristically taken from
/// the default staked and unstaked connection limits. Might be adjusted
/// later.
const TOTAL_CONNECTIONS_PER_SECOND: f64 = 2500.0;

/// Max burst of connections above sustained rate to pass through
const MAX_CONNECTION_BURST: u64 = 1000;

/// Timeout for connection handshake. Timer starts once we get Initial from the
/// peer, and is canceled when we get a Handshake packet from them.
const QUIC_CONNECTION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Absolute max RTT to allow for a legitimate connection.
/// Enough to cover any non-malicious link on Earth.
pub(crate) const MAX_RTT: Duration = Duration::from_millis(320);
/// Prevent connections from having 0 RTT when RTT is too small,
/// as this would break some BDP calculations and assign zero bandwidth
pub(crate) const MIN_RTT: Duration = Duration::from_millis(2);

/// How many RTTs worth of delay can we tolerate on stream reassembly
/// before considering stream to be "too late". 1.5 RTT should be enough
/// for any reasonable fragmentation to be resolved, so the only way
/// a stream reassembly would be delayed more is when something
/// extraordinary has occurred (congestion control or flow control blocking)
const LATE_REASSEMBLY_THRESHOLD: f32 = 1.5;

// With the previous 1232-byte transaction limit, transactions were empirically
// observed to use at most 4 chunks.
// With the new 4096-byte limit, a max-sized transaction normally spans 3 or 4
// full datagrams. Use 8 to allow headroom for partially filled datagrams.
// This also sets the point at which PacketAccumulator stops retaining zero-copy
// datagram slices and coalesces the stream into one owned buffer, so raising it
// raises the memory a single stream can pin. See `PacketAccumulator::push`.
const MAX_EXPECTED_TRANSACTION_CHUNKS: usize = 8;

// A struct to accumulate the bytes making up
// a packet, along with their offsets, and the
// packet metadata. We use this accumulator to avoid
// multiple copies of the Bytes (when building up
// the Packet and then when copying the Packet into a PacketBatch)
struct PacketAccumulator {
    pub meta: Meta,
    // The capacity here should match or exceed the capacity of the chunks array used
    // by handle_connection().
    pub chunks: SmallVec<[Bytes; MAX_EXPECTED_TRANSACTION_CHUNKS]>,
    // Set once a stream buffers more than MAX_EXPECTED_TRANSACTION_CHUNKS chunks: from
    // then on incoming bytes are copied into this single owned buffer rather than
    // retained as datagram slices. See `PacketAccumulator::push`.
    coalesced: Option<BytesMut>,
    pub start_time: Instant,
    /// Held once the stream has grown beyond `PACKET_DATA_SIZE` bytes; moved
    /// into the packet buffer when the stream completes.
    pub large_transaction_guard: Option<LargeTransactionGuard>,
}

impl PacketAccumulator {
    fn new(meta: Meta) -> Self {
        Self {
            meta,
            chunks: SmallVec::default(),
            coalesced: None,
            start_time: Instant::now(),
            large_transaction_guard: None,
        }
    }

    // Coalesce before the SmallVec spills to the heap, releasing retained datagram
    // slices. For streams that complete successfully, this moves the allocation and
    // copy earlier: completion reuses this buffer without another allocation or copy.
    // Allocate to the stream cap so subsequent chunks need no reallocation;
    // handle_chunks enforces that cap. The frozen buffer keeps that cap-sized
    // allocation for the packet's lifetime rather than shrinking to the final stream
    // length, which is acceptable for streams already past the expected chunk count.
    // Allocating the full cap up front is acceptable because handle_connection reads one
    // stream per connection at a time, so a peer can hold at most one such buffer per
    // connection. At the TPU's 12,288-byte cap a full-size stream is about 11
    // datagrams, more than MAX_EXPECTED_TRANSACTION_CHUNKS, so it is normally
    // coalesced into one 12,288-byte buffer. Revisit this if streams are ever read
    // concurrently or the cap grows well beyond that.
    fn push(&mut self, chunk: Bytes, max_size: usize) {
        if self.coalesced.is_none() && self.chunks.len() >= MAX_EXPECTED_TRANSACTION_CHUNKS {
            let mut buf = BytesMut::with_capacity(max_size);
            for chunk in self.chunks.drain(..) {
                buf.put_slice(&chunk);
            }
            self.coalesced = Some(buf);
        }
        match &mut self.coalesced {
            Some(buf) => buf.put_slice(&chunk),
            None => self.chunks.push(chunk),
        }
    }
}

/// Per-connection limit on large (> `PACKET_DATA_SIZE`) transactions in flight.
///
/// One instance is shared by all streams of a connection. A
/// [`LargeTransactionGuard`] is taken when a stream crosses
/// `PACKET_DATA_SIZE` bytes and is released when the last reference to the
/// resulting packet buffer is dropped (or when the stream fails). The banking
/// and forwarding stages copy large payloads at the sigverify handoff
/// ([`detach_large_packet_bytes`]), so the count covers stream reassembly, the
/// sigverify channel and sigverify, not the time a transaction waits in a
/// downstream buffer.
#[derive(Clone)]
struct LargeTransactionLimiter {
    in_flight: Arc<AtomicUsize>,
    max_in_flight: usize,
}

impl LargeTransactionLimiter {
    fn new(max_in_flight: usize) -> Self {
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
            max_in_flight,
        }
    }

    fn try_acquire(&self) -> Option<LargeTransactionGuard> {
        self.in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |in_flight| {
                (in_flight < self.max_in_flight).then_some(in_flight.saturating_add(1))
            })
            .ok()
            .map(|_| LargeTransactionGuard {
                in_flight: Arc::clone(&self.in_flight),
            })
    }

    #[cfg(test)]
    fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }
}

struct LargeTransactionGuard {
    in_flight: Arc<AtomicUsize>,
}

impl Drop for LargeTransactionGuard {
    fn drop(&mut self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Packet bytes that keep a [`LargeTransactionGuard`] alive for as long as
/// any clone of the resulting `Bytes` exists.
struct GuardedBytes {
    bytes: Bytes,
    _guard: LargeTransactionGuard,
}

impl AsRef<[u8]> for GuardedBytes {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

#[derive(Copy, Clone, Debug)]
pub enum ConnectionPeerType {
    Unstaked,
    Staked(u64),
}

impl ConnectionPeerType {
    pub(crate) fn is_staked(&self) -> bool {
        matches!(self, ConnectionPeerType::Staked(_))
    }
}

pub struct SpawnNonBlockingServerResult {
    pub endpoints: Vec<Endpoint>,
    pub stats: Arc<StreamerStats>,
    pub thread: JoinHandle<()>,
    pub max_concurrent_connections: usize,
}

/// Spawn a streamer instance in the current tokio runtime.
///
/// Accepts any packet sink implementing [`ChannelSend`].
pub(crate) fn spawn_server<Q, C>(
    name: &'static str,
    stats: Arc<StreamerStats>,
    sockets: impl IntoIterator<Item = QuicSocket>,
    keypair: &Keypair,
    packet_sender: impl ChannelSend<PacketBatch>,
    quic_server_params: QuicStreamerConfig,
    qos: Q,
    cancel: CancellationToken,
) -> Result<SpawnNonBlockingServerResult, QuicServerError>
where
    Q: QosController<C> + Send + Sync + 'static,
    C: ConnectionContext + Send + Sync + 'static,
{
    let sockets: Vec<_> = sockets.into_iter().collect();
    info!("Start {name} quic server on {sockets:?}");
    let config = configure_server(keypair, &quic_server_params)?;

    let endpoints = sockets
        .into_iter()
        .map(|sock| {
            sock.into_endpoint(Some(config.clone()))
                .map_err(QuicServerError::EndpointFailed)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let max_concurrent_connections = qos.max_concurrent_connections();
    let handle = tokio::spawn({
        run_server(
            name,
            endpoints.clone(),
            packet_sender,
            stats.clone(),
            quic_server_params,
            cancel,
            qos,
        )
    });

    Ok(SpawnNonBlockingServerResult {
        endpoints,
        stats,
        thread: handle,
        max_concurrent_connections,
    })
}

/// struct ease tracking connections of all stages, so that we do not have to
/// litter the code with open connection tracking. This is added into the
/// connection table as part of the ConnectionEntry. The reference is auto
/// reduced when it is dropped.
pub struct ClientConnectionTracker {
    pub(crate) stats: Arc<StreamerStats>,
}

/// This is required by ConnectionEntry for supporting debug format.
impl fmt::Debug for ClientConnectionTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamerClientConnection")
            .field(
                "open_connections:",
                &self.stats.open_connections.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Drop for ClientConnectionTracker {
    /// When this is dropped, reduce the open connection count.
    fn drop(&mut self) {
        self.stats.open_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

impl ClientConnectionTracker {
    /// Check the max_concurrent_connections limit and if it is within the limit
    /// create ClientConnectionTracker and increment open connection count. Otherwise returns Err
    fn new(stats: Arc<StreamerStats>, max_concurrent_connections: usize) -> Result<Self, ()> {
        let open_connections = stats.open_connections.fetch_add(1, Ordering::Relaxed);
        if open_connections >= max_concurrent_connections {
            stats.open_connections.fetch_sub(1, Ordering::Relaxed);
            debug!(
                "There are too many concurrent connections opened already: open: \
                 {open_connections}, max: {max_concurrent_connections}"
            );
            return Err(());
        }

        Ok(Self { stats })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_server<Q, C>(
    name: &'static str,
    endpoints: Vec<Endpoint>,
    packet_batch_sender: impl ChannelSend<PacketBatch>,
    stats: Arc<StreamerStats>,
    quic_server_params: QuicStreamerConfig,
    cancel: CancellationToken,
    qos: Q,
) -> ()
where
    Q: QosController<C> + Send + Sync + 'static,
    C: ConnectionContext + Send + Sync + 'static,
{
    let quic_server_params = Arc::new(quic_server_params);
    let num_shards = (quic_server_params.num_threads.get() * 2).next_power_of_two();
    let rate_limiter = Arc::new(ConnectionRateLimiter::new(
        quic_server_params.max_connections_per_ipaddr_per_min,
        // allow for 10x burst to make sure we can accommodate legitimate
        // bursts from container environments running multiple pods on same IP
        quic_server_params.max_connections_per_ipaddr_per_min * 10,
        num_shards,
    ));
    let overall_connection_rate_limiter = Arc::new(TokenBucket::new(
        MAX_CONNECTION_BURST,
        MAX_CONNECTION_BURST,
        TOTAL_CONNECTIONS_PER_SECOND,
    ));

    const WAIT_FOR_CONNECTION_TIMEOUT: Duration = Duration::from_secs(1);
    debug!("spawn quic server");
    let mut last_datapoint = Instant::now();
    stats
        .quic_endpoints_count
        .store(endpoints.len(), Ordering::Relaxed);

    let mut accepts = endpoints
        .iter()
        .enumerate()
        .map(|(i, incoming)| {
            Box::pin(EndpointAccept {
                accept: incoming.accept(),
                endpoint: i,
            })
        })
        .collect::<FuturesUnordered<_>>();
    let mut qos = qos;
    qos.spawn_background_tasks();
    let qos = Arc::new(qos);
    let tasks = TaskTracker::new();
    loop {
        let timeout_connection = select! {
            ready = accepts.next() => {
                if let Some((connecting, i)) = ready {
                    accepts.push(
                        Box::pin(EndpointAccept {
                            accept: endpoints[i].accept(),
                            endpoint: i,
                        }
                    ));
                    Ok(connecting)
                } else {
                    // we can't really get here - we never poll an empty FuturesUnordered
                    continue
                }
            }
            _ = tokio::time::sleep(WAIT_FOR_CONNECTION_TIMEOUT) => {
                Err(())
            }
            _ = cancel.cancelled() => break,
        };

        if last_datapoint.elapsed().as_secs() >= 5 {
            stats.report(name);
            last_datapoint = Instant::now();
        }

        if let Ok(Some(incoming)) = timeout_connection {
            // our connection/handshake abuse mitigation policy is one of shed
            // fast and bound resource consumption. attempting to be "smarter"
            // before a peer has asserted control over their ip address by
            // completing the retry challenge creates a scenario whereby peers
            // can attack one another via ip spoofing. employ the following
            // * limit duration of in-flight connection attempts with a timeout
            // * protect against connection attempt bursts with a global rate-limiter
            // * rate-limit abusive peers by (control-asserted) ip
            // * cap total connections per-peer/ip

            stats
                .total_incoming_connection_attempts
                .fetch_add(1, Ordering::Relaxed);

            // check overall connection request rate limiter
            if overall_connection_rate_limiter.current_tokens() == 0 {
                stats
                    .connection_rate_limited_across_all
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    "Ignoring incoming connection from {} due to overall rate limit.",
                    incoming.remote_address()
                );
                incoming.ignore();
                continue;
            }
            // then perform per IpAddr rate limiting
            if !rate_limiter.is_allowed(&incoming.remote_address().ip()) {
                stats
                    .connection_rate_limited_per_ipaddr
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    "Ignoring incoming connection from {} due to per-IP rate limiting.",
                    incoming.remote_address()
                );
                incoming.ignore();
                continue;
            }

            let Ok(client_connection_tracker) =
                ClientConnectionTracker::new(stats.clone(), qos.max_concurrent_connections())
            else {
                stats
                    .refused_connections_too_many_open_connections
                    .fetch_add(1, Ordering::Relaxed);
                incoming.refuse();
                continue;
            };

            stats
                .outstanding_incoming_connection_attempts
                .fetch_add(1, Ordering::Relaxed);
            let connecting = incoming.accept();
            match connecting {
                Ok(connecting) => {
                    let rate_limiter = rate_limiter.clone();
                    let overall_connection_rate_limiter = overall_connection_rate_limiter.clone();
                    tasks.spawn(setup_connection(
                        connecting,
                        rate_limiter,
                        overall_connection_rate_limiter,
                        client_connection_tracker,
                        packet_batch_sender.clone(),
                        stats.clone(),
                        quic_server_params.clone(),
                        qos.clone(),
                        tasks.clone(),
                    ));
                }
                Err(err) => {
                    stats
                        .outstanding_incoming_connection_attempts
                        .fetch_sub(1, Ordering::Relaxed);
                    debug!("Incoming::accept(): error {err:?}");
                }
            }
        } else {
            debug!("accept(): Timed out waiting for connection");
        }
    }
    tasks.close();
    tasks.wait().await;
}

pub fn get_connection_stake(
    connection: &Connection,
    staked_nodes: &RwLock<StakedNodes>,
) -> Option<(Pubkey, u64, u64)> {
    let pubkey = get_remote_pubkey(connection)?;
    debug!("Peer public key is {pubkey:?}");
    let (stake, total_stake) = get_pubkey_stake(&pubkey, staked_nodes)?;
    Some((pubkey, stake, total_stake))
}

pub(crate) fn get_pubkey_stake(
    pubkey: &Pubkey,
    staked_nodes: &RwLock<StakedNodes>,
) -> Option<(u64, u64)> {
    let staked_nodes = staked_nodes.read().unwrap();
    Some((
        staked_nodes.get_node_stake(pubkey)?,
        staked_nodes.total_stake(),
    ))
}

fn stake_revalidation_interval(range: &RangeInclusive<Duration>) -> Duration {
    Duration::from_millis(
        rng().random_range(range.start().as_millis() as u64..=range.end().as_millis() as u64),
    )
}

#[derive(Debug)]
pub(crate) enum ConnectionHandlerError {
    ConnectionAddError,
}

pub(crate) fn update_open_connections_stat<S: OpaqueStreamerCounter>(
    stats: &StreamerStats,
    connection_table: &ConnectionTable<S>,
) {
    if connection_table.is_staked() {
        stats
            .open_staked_connections
            .store(connection_table.table_size(), Ordering::Relaxed);
        stats
            .peak_open_staked_connections
            .fetch_max(connection_table.table_size(), Ordering::Relaxed);
    } else {
        stats
            .open_unstaked_connections
            .store(connection_table.table_size(), Ordering::Relaxed);
        stats
            .peak_open_unstaked_connections
            .fetch_max(connection_table.table_size(), Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn setup_connection<Q, C>(
    connecting: Connecting,
    rate_limiter: Arc<ConnectionRateLimiter>,
    overall_connection_rate_limiter: Arc<TokenBucket>,
    client_connection_tracker: ClientConnectionTracker,
    packet_sender: impl ChannelSend<PacketBatch>,
    stats: Arc<StreamerStats>,
    server_params: Arc<QuicStreamerConfig>,
    qos: Arc<Q>,
    tasks: TaskTracker,
) where
    Q: QosController<C> + Send + Sync + 'static,
    C: ConnectionContext + Send + Sync + 'static,
{
    let from = connecting.remote_address();
    let res = timeout(QUIC_CONNECTION_HANDSHAKE_TIMEOUT, connecting).await;
    stats
        .outstanding_incoming_connection_attempts
        .fetch_sub(1, Ordering::Relaxed);
    if let Ok(connecting_result) = res {
        match connecting_result {
            Ok(new_connection) => {
                debug!("Got a connection {from:?}");
                // now that we have observed the handshake we can be certain
                // that the initiator owns an IP address, we can update rate
                // limiters on the server
                if !rate_limiter.register_connection(&from.ip()) {
                    debug!("Reject connection from {from:?} -- rate limiting exceeded");
                    stats
                        .connection_rate_limited_per_ipaddr
                        .fetch_add(1, Ordering::Relaxed);
                    new_connection.close(
                        CONNECTION_CLOSE_CODE_DISALLOWED.into(),
                        CONNECTION_CLOSE_REASON_DISALLOWED,
                    );
                    return;
                }

                if overall_connection_rate_limiter.consume_tokens(1).is_err() {
                    debug!(
                        "Reject connection from {:?} -- total rate limiting exceeded",
                        from.ip()
                    );
                    stats
                        .connection_rate_limited_across_all
                        .fetch_add(1, Ordering::Relaxed);
                    new_connection.close(
                        CONNECTION_CLOSE_CODE_DISALLOWED.into(),
                        CONNECTION_CLOSE_REASON_DISALLOWED,
                    );
                    return;
                }

                stats.total_new_connections.fetch_add(1, Ordering::Relaxed);

                // X1 gap 8, phase 3: this server's ML-DSA attestation to a
                // staked client (`enable_mldsa_server_attestation`), off the
                // connection's path; the client reads it before it sends.
                if let (Some(handle), Some(client)) = (
                    &server_params.mldsa_peer_attestation,
                    get_remote_pubkey(&new_connection),
                ) && handle.server_config().is_some()
                {
                    let (handle, connection) = (handle.clone(), new_connection.clone());
                    tokio::spawn(async move {
                        send_server_attestation(&handle, &connection, &client).await;
                    });
                }

                // X1 gap 8: an anchored identity's stake only with its
                // ML-DSA client attestation (read off the first stream).
                let unattested = match (
                    &server_params.mldsa_peer_attestation,
                    get_remote_pubkey(&new_connection),
                ) {
                    (Some(handle), Some(client)) => {
                        let outcome = receive_client_attestation(
                            handle,
                            &new_connection,
                            &client,
                            // No streams are granted before the QoS admits
                            // the connection: grant the attestation's.
                            true,
                        )
                        .await;
                        if outcome.is_refused() {
                            debug!(
                                "ML-DSA peer attestation of {client} from {from:?} refused: \
                                 {outcome:?}"
                            );
                        }
                        outcome.is_refused()
                    }
                    _ => false,
                };
                let mut conn_context = if unattested {
                    qos.build_unattested_connection_context(&new_connection)
                } else {
                    qos.build_connection_context(&new_connection)
                };
                if let Some(cancel_connection) = qos
                    .try_add_connection(
                        client_connection_tracker,
                        &new_connection,
                        &mut conn_context,
                    )
                    .await
                {
                    tasks.spawn(handle_connection(
                        packet_sender.clone(),
                        from,
                        new_connection,
                        stats,
                        server_params.clone(),
                        conn_context.clone(),
                        qos,
                        cancel_connection,
                    ));
                }
            }
            Err(e) => {
                handle_connection_error(e, &stats, from);
            }
        }
    } else {
        stats
            .connection_setup_timeout
            .fetch_add(1, Ordering::Relaxed);
    }
}

fn handle_connection_error(e: quinn::ConnectionError, stats: &StreamerStats, from: SocketAddr) {
    debug!("error: {e:?} from: {from:?}");
    stats.connection_setup_error.fetch_add(1, Ordering::Relaxed);
    match e {
        quinn::ConnectionError::TimedOut => {
            stats
                .connection_setup_error_timed_out
                .fetch_add(1, Ordering::Relaxed);
        }
        quinn::ConnectionError::ConnectionClosed(_) => {
            stats
                .connection_setup_error_closed
                .fetch_add(1, Ordering::Relaxed);
        }
        quinn::ConnectionError::TransportError(_) => {
            stats
                .connection_setup_error_transport
                .fetch_add(1, Ordering::Relaxed);
        }
        quinn::ConnectionError::ApplicationClosed(_) => {
            stats
                .connection_setup_error_app_closed
                .fetch_add(1, Ordering::Relaxed);
        }
        quinn::ConnectionError::Reset => {
            stats
                .connection_setup_error_reset
                .fetch_add(1, Ordering::Relaxed);
        }
        quinn::ConnectionError::LocallyClosed => {
            stats
                .connection_setup_error_locally_closed
                .fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

async fn handle_connection<Q, C>(
    packet_sender: impl ChannelSend<PacketBatch>,
    remote_address: SocketAddr,
    connection: Connection,
    stats: Arc<StreamerStats>,
    server_params: Arc<QuicStreamerConfig>,
    context: C,
    qos: Arc<Q>,
    cancel: CancellationToken,
) where
    Q: QosController<C> + Send + Sync + 'static,
    C: ConnectionContext + Send + Sync + 'static,
{
    let peer_type = context.peer_type();
    debug!(
        "quic new connection {} streams: {} connections: {}",
        remote_address,
        stats.active_streams.load(Ordering::Relaxed),
        stats.total_connections.load(Ordering::Relaxed),
    );
    stats.total_connections.fetch_add(1, Ordering::Relaxed);

    // cache the RTT to avoid grabbing lock for every stream.
    // we only use that for some stats here, so if it gets stale during connection lifetime
    // it is not the end of the world.
    let rtt = connection.rtt();
    let large_transaction_limiter =
        LargeTransactionLimiter::new(server_params.max_large_transactions_in_flight_per_connection);
    let stake_revalidation_timer = sleep(stake_revalidation_interval(
        &server_params.stake_revalidation_interval,
    ));
    tokio::pin!(stake_revalidation_timer);
    'conn: loop {
        // Wait for new streams. If the peer is disconnected we get a cancellation signal and stop
        // the connection task.
        let mut stream = select! {
            stream = connection.accept_uni() => match stream {
                Ok(stream) => stream,
                Err(e) => {
                    debug!("stream error: {e:?}");
                    break;
                }
            },
            _ = cancel.cancelled() => break,
            _ = &mut stake_revalidation_timer, if peer_type.is_staked() => {
                if !qos.has_sufficient_stake(&context) {
                    debug!("Closing connection from {remote_address}: peer stake dropped");
                    break;
                }
                stake_revalidation_timer.as_mut().reset(
                    tokio::time::Instant::now()
                        + stake_revalidation_interval(&server_params.stake_revalidation_interval),
                );
                continue;
            },
        };

        qos.on_new_stream(&context).await;
        qos.on_stream_accepted(&context);
        stats.active_streams.fetch_add(1, Ordering::Relaxed);
        stats.total_new_streams.fetch_add(1, Ordering::Relaxed);

        let mut meta = Meta::default();
        meta.set_socket_addr(&remote_address);
        meta.set_from_staked_node(matches!(peer_type, ConnectionPeerType::Staked(_)));
        if let Some(pubkey) = context.remote_pubkey() {
            meta.set_remote_pubkey(pubkey);
        }

        let mut accum = PacketAccumulator::new(meta);
        // Bytes values are small, so overall the array takes 256 bytes, and the "cost" of
        // overallocating a few bytes is negligible compared to the cost of having to do multiple
        // read_chunks() calls.
        let mut chunks: [Bytes; MAX_EXPECTED_TRANSACTION_CHUNKS] = array::from_fn(|_| Bytes::new());

        loop {
            // Read the next chunks, waiting up to `wait_for_chunk_timeout`. If we don't get chunks
            // before then, we assume the stream is dead. This can only happen if there's severe
            // packet loss or the peer stops sending for whatever reason.
            let n_chunks = match tokio::select! {
                chunk = tokio::time::timeout(
                    server_params.wait_for_chunk_timeout,
                    stream.read_chunks(&mut chunks)) => chunk,

                // If the peer gets disconnected stop the task right away.
                _ = cancel.cancelled() => break,
            } {
                // read_chunk returned success
                Ok(Ok(chunk)) => chunk.unwrap_or(0),
                // read_chunk returned error
                Ok(Err(e)) => {
                    debug!("Received stream error: {e:?}");
                    stats
                        .total_stream_read_errors
                        .fetch_add(1, Ordering::Relaxed);
                    break;
                }
                // timeout elapsed
                Err(_) => {
                    debug!("Timeout in receiving on stream");
                    stats
                        .total_stream_read_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                    break;
                }
            };

            match handle_chunks(
                // Move the chunks out, so the read buffer does not keep their datagrams pinned until
                // the slot is overwritten or the stream ends.
                chunks.iter_mut().take(n_chunks).map(std::mem::take),
                &mut accum,
                rtt,
                &packet_sender,
                &stats,
                peer_type,
                server_params.max_stream_data_bytes,
                &large_transaction_limiter,
            ) {
                // The stream is finished, break out of the loop and close the stream.
                Ok(StreamState::Finished) => {
                    qos.on_stream_finished(&context);
                    break;
                }
                // The stream is still active, continue reading.
                Ok(StreamState::Receiving) => {}
                // Too many large transactions in flight on this connection:
                // drop this stream (and the transaction in it) and keep the
                // connection. The peer gets STOP_SENDING with code 6
                // (`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`) and must resend.
                Err(StreamError::LargeTransactionLimit) => {
                    let _ = stream.stop(STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT.into());
                    break;
                }
                Err(StreamError::Invalid) => {
                    // Disconnect peers that send invalid streams.
                    connection.close(
                        CONNECTION_CLOSE_CODE_INVALID_STREAM.into(),
                        CONNECTION_CLOSE_REASON_INVALID_STREAM,
                    );
                    stats.active_streams.fetch_sub(1, Ordering::Relaxed);
                    qos.on_stream_error(&context);
                    break 'conn;
                }
            }
        }

        stats.active_streams.fetch_sub(1, Ordering::Relaxed);
        qos.on_stream_closed(&context);
    }

    let removed_connection_count = qos.remove_connection(&context, connection).await;
    if removed_connection_count > 0 {
        stats
            .connection_removed
            .fetch_add(removed_connection_count, Ordering::Relaxed);
    } else {
        stats
            .connection_remove_failed
            .fetch_add(1, Ordering::Relaxed);
    }
    stats.total_connections.fetch_sub(1, Ordering::Relaxed);
}

#[derive(Debug)]
enum StreamState {
    // Stream is not finished, keep receiving chunks
    Receiving,
    // Stream is finished
    Finished,
}

#[derive(Debug, PartialEq, Eq)]
enum StreamError {
    // The stream is invalid (too large or empty); the peer is disconnected.
    Invalid,
    // The connection is at its large-transaction in-flight limit; only this
    // stream is dropped.
    LargeTransactionLimit,
}

// Handle the chunks received from the stream. If the stream is finished, send the packet to the
// packet sender.
//
// Returns Err(StreamError::Invalid) if the stream is invalid and
// Err(StreamError::LargeTransactionLimit) if it grew beyond PACKET_DATA_SIZE
// while its connection was at the large-transaction in-flight limit.
#[allow(clippy::too_many_arguments)]
fn handle_chunks(
    chunks: impl ExactSizeIterator<Item = Bytes>,
    accum: &mut PacketAccumulator,
    rtt: Duration,
    packet_sender: &impl ChannelSend<PacketBatch>,
    stats: &StreamerStats,
    peer_type: ConnectionPeerType,
    max_stream_data_bytes: u32,
    large_transaction_limiter: &LargeTransactionLimiter,
) -> Result<StreamState, StreamError> {
    let n_chunks = chunks.len();
    for chunk in chunks {
        accum.meta.size += chunk.len();
        if accum.meta.size > max_stream_data_bytes as usize {
            // A peer can send multiple chunks that together exceed the
            // configured maximum data bytes receivable over one stream; reject the stream in that case.
            stats.invalid_stream_size.fetch_add(1, Ordering::Relaxed);
            debug!("invalid stream size {}", accum.meta.size);
            return Err(StreamError::Invalid);
        }
        if accum.meta.size > PACKET_DATA_SIZE && accum.large_transaction_guard.is_none() {
            let Some(guard) = large_transaction_limiter.try_acquire() else {
                stats
                    .large_transaction_in_flight_limit_exceeded
                    .fetch_add(1, Ordering::Relaxed);
                debug!("too many large transactions in flight, dropping stream");
                return Err(StreamError::LargeTransactionLimit);
            };
            stats
                .total_large_transaction_streams
                .fetch_add(1, Ordering::Relaxed);
            accum.large_transaction_guard = Some(guard);
        }
        accum.push(chunk, max_stream_data_bytes as usize);
        if peer_type.is_staked() {
            stats
                .total_staked_chunks_received
                .fetch_add(1, Ordering::Relaxed);
        } else {
            stats
                .total_unstaked_chunks_received
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    // n_chunks == 0 marks the end of a stream
    if n_chunks != 0 {
        return Ok(StreamState::Receiving);
    }

    // A coalesced stream buffered more than MAX_EXPECTED_TRANSACTION_CHUNKS chunks, so it
    // qualifies even though they have been folded into a single owned buffer.
    if accum.coalesced.is_some() || accum.chunks.len() >= MAX_EXPECTED_TRANSACTION_CHUNKS {
        stats
            .total_packets_at_or_above_chunk_capacity
            .fetch_add(1, Ordering::Relaxed);
    }

    // If the stream switched to coalescing mode, its single owned buffer is the whole
    // packet; fold it back so the single-chunk (no extra copy) path below handles it.
    if let Some(buf) = accum.coalesced.take() {
        accum.chunks.push(buf.freeze());
    }

    if accum.chunks.is_empty() {
        debug!("stream is empty");
        stats
            .total_packet_batches_none
            .fetch_add(1, Ordering::Relaxed);
        return Err(StreamError::Invalid);
    }

    // done receiving chunks
    let bytes_sent = accum.meta.size;

    // 86% of transactions/packets come in one chunk. In that case,
    // we can just move the chunk to the `Packet` and no copy is
    // made.
    // 14% of them come in multiple chunks. In that case, we copy
    // them into one `Bytes` buffer. We make a copy once, with
    // intention to not do it again.
    let bytes = if accum.chunks.len() == 1 {
        accum.chunks.pop().expect("expected one chunk")
    } else {
        let mut buf = BytesMut::with_capacity(bytes_sent);
        for chunk in &accum.chunks {
            buf.put_slice(chunk);
        }
        buf.freeze()
    };
    // A large transaction keeps its in-flight slot until the validator drops
    // the last reference to these bytes.
    let bytes = match accum.large_transaction_guard.take() {
        Some(guard) => Bytes::from_owner(GuardedBytes {
            bytes,
            _guard: guard,
        }),
        None => bytes,
    };
    let packet = BytesPacket::new(bytes, accum.meta.clone());

    let packet_size = packet.meta().size;
    let total_latency = accum.start_time.elapsed();
    if total_latency > rtt.mul_f32(LATE_REASSEMBLY_THRESHOLD) {
        debug!("Stream reassembly delayed {}", total_latency.as_millis());
        stats
            .reassembly_delayed_streams
            .fetch_add(1, Ordering::Relaxed);
        stats
            .reassembly_delayed_streams_cumulative_delay_us
            .fetch_add(total_latency.as_micros() as usize, Ordering::Relaxed);
    }
    let packet_batch = PacketBatch::Single(packet);

    if let Err(err) = packet_sender.try_send(packet_batch) {
        stats
            .total_handle_chunk_to_packet_send_err
            .fetch_add(1, Ordering::Relaxed);
        match err {
            TrySendError::Full(_) => {
                stats
                    .total_handle_chunk_to_packet_send_full_err
                    .fetch_add(1, Ordering::Relaxed);
            }
            TrySendError::Disconnected(_) => {
                stats
                    .total_handle_chunk_to_packet_send_disconnected_err
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        trace!("packet batch send error {err:?}");
    } else {
        stats
            .total_bytes_sent_to_consumer
            .fetch_add(packet_size, Ordering::Relaxed);
        stats
            .total_packets_sent_to_consumer
            .fetch_add(1, Ordering::Relaxed);

        match peer_type {
            ConnectionPeerType::Unstaked => {
                stats
                    .total_unstaked_packets_sent_for_batching
                    .fetch_add(1, Ordering::Relaxed);
            }
            ConnectionPeerType::Staked(_) => {
                stats
                    .total_staked_packets_sent_for_batching
                    .fetch_add(1, Ordering::Relaxed);
            }
        }

        trace!("sent {bytes_sent} byte packet for batching");
    }

    Ok(StreamState::Finished)
}

struct ConnectionEntry<S: OpaqueStreamerCounter> {
    cancel: CancellationToken,
    peer_type: ConnectionPeerType,
    last_update: Arc<AtomicU64>,
    port: u16,
    // We do not explicitly use it, but its drop is triggered when ConnectionEntry is dropped.
    _client_connection_tracker: ClientConnectionTracker,
    connection: Option<Connection>,
    stream_counter: Arc<S>,
}

impl<S: OpaqueStreamerCounter> ConnectionEntry<S> {
    fn new(
        cancel: CancellationToken,
        peer_type: ConnectionPeerType,
        last_update: Arc<AtomicU64>,
        port: u16,
        client_connection_tracker: ClientConnectionTracker,
        connection: Option<Connection>,
        stream_counter: Arc<S>,
    ) -> Self {
        Self {
            cancel,
            peer_type,
            last_update,
            port,
            _client_connection_tracker: client_connection_tracker,
            connection,
            stream_counter,
        }
    }

    fn last_update(&self) -> u64 {
        self.last_update.load(Ordering::Relaxed)
    }

    fn stake(&self) -> u64 {
        match self.peer_type {
            ConnectionPeerType::Unstaked => 0,
            ConnectionPeerType::Staked(stake) => stake,
        }
    }
}

impl<S: OpaqueStreamerCounter> Drop for ConnectionEntry<S> {
    fn drop(&mut self) {
        if let Some(conn) = self.connection.take() {
            conn.close(
                CONNECTION_CLOSE_CODE_DROPPED_ENTRY.into(),
                CONNECTION_CLOSE_REASON_DROPPED_ENTRY,
            );
        }
        self.cancel.cancel();
    }
}

#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) enum ConnectionTableKey {
    IP(IpAddr),
    Pubkey(Pubkey),
}

impl ConnectionTableKey {
    pub(crate) fn new(ip: IpAddr, maybe_pubkey: Option<Pubkey>) -> Self {
        maybe_pubkey.map_or(ConnectionTableKey::IP(ip), |pubkey| {
            ConnectionTableKey::Pubkey(pubkey)
        })
    }
}

pub(crate) enum ConnectionTableType {
    Staked,
    Unstaked,
}

// Map of IP to list of connection entries
pub(crate) struct ConnectionTable<S: OpaqueStreamerCounter> {
    table: IndexMap<ConnectionTableKey, Vec<ConnectionEntry<S>>>,
    pub(crate) total_size: usize,
    table_type: ConnectionTableType,
    cancel: CancellationToken,
}

/// Prune the connection which has the oldest update
///
/// Return number pruned
impl<S: OpaqueStreamerCounter> ConnectionTable<S> {
    pub(crate) fn new(table_type: ConnectionTableType, cancel: CancellationToken) -> Self {
        Self {
            table: IndexMap::default(),
            total_size: 0,
            table_type,
            cancel,
        }
    }

    fn table_size(&self) -> usize {
        self.total_size
    }

    fn is_staked(&self) -> bool {
        matches!(self.table_type, ConnectionTableType::Staked)
    }

    pub(crate) fn prune_oldest(&mut self, max_size: usize) -> usize {
        let mut num_pruned = 0;
        let key = |(_, connections): &(_, &Vec<_>)| {
            connections.iter().map(ConnectionEntry::last_update).min()
        };
        while self.total_size.saturating_sub(num_pruned) > max_size {
            match self.table.values().enumerate().min_by_key(key) {
                None => break,
                Some((index, connections)) => {
                    num_pruned += connections.len();
                    self.table.swap_remove_index(index);
                }
            }
        }
        self.total_size = self.total_size.saturating_sub(num_pruned);
        num_pruned
    }

    // Randomly selects sample_size many connections, evicts the one with the
    // lowest stake, and returns the number of pruned connections.
    // If the stakes of all the sampled connections are higher than the
    // threshold_stake, rejects the pruning attempt, and returns 0.
    pub(crate) fn prune_random(&mut self, sample_size: usize, threshold_stake: u64) -> usize {
        let num_pruned = std::iter::once(self.table.len())
            .filter(|&size| size > 0)
            .flat_map(|size| {
                let mut rng = rng();
                repeat_with(move || rng.random_range(0..size))
            })
            .map(|index| {
                let connection = self.table[index].first();
                let stake = connection.map(|connection: &ConnectionEntry<S>| connection.stake());
                (index, stake)
            })
            .take(sample_size)
            .min_by_key(|&(_, stake)| stake)
            .filter(|&(_, stake)| stake < Some(threshold_stake))
            .and_then(|(index, _)| self.table.swap_remove_index(index))
            .map(|(_, connections)| connections.len())
            .unwrap_or_default();
        self.total_size = self.total_size.saturating_sub(num_pruned);
        num_pruned
    }

    pub(crate) fn try_add_connection<F: FnOnce() -> Arc<S>>(
        &mut self,
        key: ConnectionTableKey,
        port: u16,
        client_connection_tracker: ClientConnectionTracker,
        connection: Option<Connection>,
        peer_type: ConnectionPeerType,
        last_update: Arc<AtomicU64>,
        max_connections_per_peer: usize,
        stream_counter_factory: F,
    ) -> Option<(Arc<AtomicU64>, CancellationToken, Arc<S>)> {
        let connection_entry = self.table.entry(key).or_default();
        let has_connection_capacity = connection_entry
            .len()
            .checked_add(1)
            .map(|c| c <= max_connections_per_peer)
            .unwrap_or(false);
        if has_connection_capacity {
            let cancel = self.cancel.child_token();
            let stream_counter = connection_entry
                .first()
                .map(|entry| entry.stream_counter.clone())
                .unwrap_or_else(stream_counter_factory);
            connection_entry.push(ConnectionEntry::new(
                cancel.clone(),
                peer_type,
                last_update.clone(),
                port,
                client_connection_tracker,
                connection,
                stream_counter.clone(),
            ));
            self.total_size += 1;
            Some((last_update, cancel, stream_counter))
        } else {
            if let Some(connection) = connection {
                connection.close(
                    CONNECTION_CLOSE_CODE_TOO_MANY.into(),
                    CONNECTION_CLOSE_REASON_TOO_MANY,
                );
            }
            None
        }
    }

    // Returns number of connections that were removed
    pub(crate) fn remove_connection(
        &mut self,
        key: ConnectionTableKey,
        port: u16,
        stable_id: usize,
    ) -> usize {
        if let Entry::Occupied(mut e) = self.table.entry(key) {
            let e_ref = e.get_mut();
            let old_size = e_ref.len();

            e_ref.retain(|connection_entry| {
                // Retain the connection entry if the port is different, or if the connection's
                // stable_id doesn't match the provided stable_id.
                // (Some unit tests do not fill in a valid connection in the table. To support that,
                // if the connection is none, the stable_id check is ignored. i.e. if the port matches,
                // the connection gets removed)
                connection_entry.port != port
                    || connection_entry
                        .connection
                        .as_ref()
                        .and_then(|connection| (connection.stable_id() != stable_id).then_some(0))
                        .is_some()
            });
            let new_size = e_ref.len();
            if e_ref.is_empty() {
                e.swap_remove_entry();
            }
            let connections_removed = old_size.saturating_sub(new_size);
            self.total_size = self.total_size.saturating_sub(connections_removed);
            connections_removed
        } else {
            0
        }
    }

    /// Removes all connections associated with `key`.
    ///
    /// Returns the number of removed connections.
    pub(crate) fn remove_connections_by_key(&mut self, key: ConnectionTableKey) -> usize {
        self.table
            .swap_remove(&key)
            .map(|connections| {
                let num_removed = connections.len();
                debug_assert!(
                    self.total_size >= num_removed,
                    "connection table size underflow while removing by key; total_size={}, \
                     removed={}",
                    self.total_size,
                    num_removed
                );
                self.total_size = self.total_size.saturating_sub(num_removed);
                num_removed
            })
            .unwrap_or_default()
    }
}

struct EndpointAccept<'a> {
    endpoint: usize,
    accept: Accept<'a>,
}

impl Future for EndpointAccept<'_> {
    type Output = (Option<quinn::Incoming>, usize);

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context) -> Poll<Self::Output> {
        let i = self.endpoint;
        // Safety:
        // self is pinned and accept is a field so it can't get moved out. See safety docs of
        // map_unchecked_mut.
        unsafe { self.map_unchecked_mut(|this| &mut this.accept) }
            .poll(cx)
            .map(|r| (r, i))
    }
}

#[cfg(test)]
pub mod test {
    use {
        super::*,
        crate::nonblocking::{
            qos::NullStreamerCounter,
            stream_throttle::{MAX_UNSTAKED_TPS, streams_per_throttling_interval},
            swqos::SwQosConfig,
            testing_utilities::{
                SpawnTestServerResult, check_multiple_streams, create_quic_server_sockets,
                get_client_config, make_client_endpoint, setup_quic_server,
                spawn_stake_weighted_qos_server,
            },
        },
        crossbeam_channel::{Receiver, bounded, unbounded},
        quinn::{ApplicationClose, ConnectionError, EndpointConfig, TokioRuntime},
        solana_keypair::Keypair,
        solana_message::v1::MAX_TRANSACTION_SIZE,
        solana_net_utils::sockets::bind_to_localhost_unique,
        solana_packet::PACKET_DATA_SIZE,
        solana_signer::Signer,
        std::{assert_matches, collections::HashMap},
        tokio::time::sleep,
    };

    pub async fn check_timeout(receiver: Receiver<PacketBatch>, server_address: SocketAddr) {
        let conn1 = make_client_endpoint(&server_address, None).await;
        let total = 30;
        for i in 0..total {
            let mut s1 = conn1.open_uni().await.unwrap();
            s1.write_all(&[0u8]).await.unwrap();
            s1.finish().unwrap();
            info!("done {i}");
            sleep(Duration::from_millis(1000)).await;
        }
        let mut received = 0;
        loop {
            if let Ok(_x) = receiver.try_recv() {
                received += 1;
                info!("got {received}");
            } else {
                sleep(Duration::from_millis(500)).await;
            }
            if received >= total {
                break;
            }
        }
    }

    pub async fn check_block_multiple_connections(server_address: SocketAddr) {
        let conn1 = make_client_endpoint(&server_address, None).await;
        let conn2 = make_client_endpoint(&server_address, None).await;

        async fn open_and_write(conn: &Connection) -> Result<(), ConnectionError> {
            for _ in 0..3 {
                let mut stream = conn.open_uni().await?;
                stream
                    .write_all(&[0u8; PACKET_DATA_SIZE])
                    .await
                    .map_err(|err| match err {
                        quinn::WriteError::ConnectionLost(err) => err,
                        err => panic!("unexpected write error on an admitted connection: {err:?}"),
                    })?;
                stream.finish().unwrap();
            }
            Ok(())
        }

        let (res1, res2) = tokio::join!(open_and_write(&conn1), open_and_write(&conn2));
        let rejected = match (res1, res2) {
            (Ok(()), Err(err)) | (Err(err), Ok(())) => err,
            other => {
                panic!("expected exactly one of the two connections to be admitted, got {other:?}")
            }
        };
        assert_matches!(
            rejected,
            ConnectionError::ApplicationClosed(_),
            "rejected connection should be closed due to exceeding the per-peer connection limit"
        );
    }

    pub async fn check_multiple_writes(
        receiver: Receiver<PacketBatch>,
        server_address: SocketAddr,
        client_keypair: Option<&Keypair>,
    ) {
        let conn1 = Arc::new(make_client_endpoint(&server_address, client_keypair).await);

        // Send a full size packet with single byte writes.
        let num_bytes = PACKET_DATA_SIZE;
        let num_expected_packets = 1;
        let mut s1 = conn1.open_uni().await.unwrap();
        for _ in 0..num_bytes {
            s1.write_all(&[0u8]).await.unwrap();
        }
        s1.finish().unwrap();

        check_received_packets(receiver, num_expected_packets, num_bytes).await;
    }

    pub async fn check_multiple_packets(
        receiver: Receiver<PacketBatch>,
        server_address: SocketAddr,
        client_keypair: Option<&Keypair>,
        num_expected_packets: usize,
    ) {
        let conn1 = Arc::new(make_client_endpoint(&server_address, client_keypair).await);

        // Send a full size packet with single byte writes.
        let num_bytes = PACKET_DATA_SIZE;
        let packet = vec![1u8; num_bytes];
        for _ in 0..num_expected_packets {
            let mut s1 = conn1.open_uni().await.unwrap();
            s1.write_all(&packet).await.unwrap();
            s1.finish().unwrap();
        }

        check_received_packets(receiver, num_expected_packets, num_bytes).await;
    }

    async fn check_received_packets(
        receiver: Receiver<PacketBatch>,
        num_expected_packets: usize,
        num_bytes: usize,
    ) {
        let mut all_packets = vec![];
        let now = Instant::now();
        let mut total_packets = 0;
        while now.elapsed().as_secs() < 5 {
            // We're running in an async environment, we (almost) never
            // want to block
            if let Ok(packets) = receiver.try_recv() {
                total_packets += packets.len();
                all_packets.push(packets)
            } else {
                sleep(Duration::from_secs(1)).await;
            }
            if total_packets >= num_expected_packets {
                break;
            }
        }
        for batch in all_packets {
            for p in batch.iter() {
                assert_eq!(p.meta().size, num_bytes);
            }
        }
        assert_eq!(total_packets, num_expected_packets);
    }

    pub async fn check_unstaked_node_connect_failure(server_address: SocketAddr) {
        let conn1 = Arc::new(make_client_endpoint(&server_address, None).await);

        // Send a full size packet with single byte writes.
        if let Ok(mut s1) = conn1.open_uni().await {
            for _ in 0..PACKET_DATA_SIZE {
                // Ignoring any errors here. s1.finish() will test the error condition
                s1.write_all(&[0u8]).await.unwrap_or_default();
            }
            s1.finish().unwrap_or_default();
            s1.stopped().await.unwrap_err();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_exit_on_cancel() {
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address: _,
            stats: _,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );
        cancel.cancel();
        join_handle.await.unwrap();
        // test that it is stopped by cancel, not due to receiver
        // dropped.
        drop(receiver);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_timeout() {
        agave_logger::setup();
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats: _,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );

        check_timeout(receiver, server_address).await;
        cancel.cancel();
        join_handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_stream_timeout() {
        agave_logger::setup();
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );

        let conn1 = make_client_endpoint(&server_address, None).await;
        assert_eq!(stats.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(stats.total_stream_read_timeouts.load(Ordering::Relaxed), 0);

        // Send one byte to start the stream
        let mut s1 = conn1.open_uni().await.unwrap();
        s1.write_all(&[0u8]).await.unwrap_or_default();

        // Wait long enough for the stream to timeout in receiving chunks
        let sleep_time = DEFAULT_WAIT_FOR_CHUNK_TIMEOUT * 2;
        sleep(sleep_time).await;

        // Test that the stream was created, but timed out in read
        assert_eq!(stats.active_streams.load(Ordering::Relaxed), 0);
        assert_ne!(stats.total_stream_read_timeouts.load(Ordering::Relaxed), 0);

        // Test that more writes to the stream will fail (i.e. the stream is no longer writable
        // after the timeouts)
        assert!(s1.write_all(&[0u8]).await.is_err());

        cancel.cancel();
        drop(receiver);
        join_handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_block_multiple_connections() {
        agave_logger::setup();
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats: _,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default_for_tests(),
        );
        check_block_multiple_connections(server_address).await;
        cancel.cancel();
        drop(receiver);
        join_handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_multiple_connections_on_single_client_endpoint() {
        agave_logger::setup();

        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig {
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig {
                max_connections_per_unstaked_peer: 2,
                ..SwQosConfig::default_for_tests()
            },
        );

        let client_socket = bind_to_localhost_unique().expect("should bind - client");
        let mut endpoint = quinn::Endpoint::new(
            EndpointConfig::default(),
            None,
            client_socket,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let default_keypair = Keypair::new();
        endpoint.set_default_client_config(get_client_config(&default_keypair));
        let conn1 = endpoint
            .connect(server_address, "localhost")
            .expect("Failed in connecting")
            .await
            .expect("Failed in waiting");

        let conn2 = endpoint
            .connect(server_address, "localhost")
            .expect("Failed in connecting")
            .await
            .expect("Failed in waiting");

        let mut s1 = conn1.open_uni().await.unwrap();
        s1.write_all(&[0u8]).await.unwrap();
        s1.finish().unwrap();

        let mut s2 = conn2.open_uni().await.unwrap();
        conn1.close(
            CONNECTION_CLOSE_CODE_DROPPED_ENTRY.into(),
            CONNECTION_CLOSE_REASON_DROPPED_ENTRY,
        );

        let start = Instant::now();
        while stats.connection_removed.load(Ordering::Relaxed) != 1 && start.elapsed().as_secs() < 1
        {
            debug!("First connection not removed yet");
            sleep(Duration::from_millis(10)).await;
        }
        assert!(start.elapsed().as_secs() < 1);

        s2.write_all(&[0u8]).await.unwrap();
        s2.finish().unwrap();

        conn2.close(
            CONNECTION_CLOSE_CODE_DROPPED_ENTRY.into(),
            CONNECTION_CLOSE_REASON_DROPPED_ENTRY,
        );

        let start = Instant::now();
        while stats.connection_removed.load(Ordering::Relaxed) != 2 && start.elapsed().as_secs() < 1
        {
            debug!("Second connection not removed yet");
            sleep(Duration::from_millis(10)).await;
        }
        assert!(start.elapsed().as_secs() < 1);

        cancel.cancel();
        // Explicitly drop receiver here so that it doesn't get implicitly
        // dropped earlier. This is necessary to ensure the server stays alive
        // and doesn't issue a cancel to kill the connection earlier than
        // expected.
        drop(receiver);
        join_handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_multiple_writes() {
        agave_logger::setup();
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats: _,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );
        check_multiple_writes(receiver, server_address, None).await;
        cancel.cancel();
        join_handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_staked_connection_removal() {
        agave_logger::setup();

        let client_keypair = Keypair::new();
        let stakes = HashMap::from([(client_keypair.pubkey(), 100_000)]);
        let staked_nodes = StakedNodes::new(
            Arc::new(stakes),
            HashMap::<Pubkey, u64>::default(), // overrides
        );
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            Some(staked_nodes),
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );
        check_multiple_writes(receiver, server_address, Some(&client_keypair)).await;
        cancel.cancel();
        join_handle.await.unwrap();

        assert_eq!(
            stats
                .connection_added_from_staked_peer
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(stats.connection_removed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.connection_remove_failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_evicts_destaked_connection() {
        agave_logger::setup();

        let client_keypair = Keypair::new();
        let initial_stake = 100_000;
        let set_stake = |staked_nodes: &RwLock<StakedNodes>, stake: u64| {
            *staked_nodes.write().unwrap() = StakedNodes::new(
                Arc::new(HashMap::from([(client_keypair.pubkey(), stake)])),
                HashMap::default(),
            );
        };
        let staked_nodes = Arc::new(RwLock::new(StakedNodes::default()));
        set_stake(&staked_nodes, initial_stake);

        let sockets = create_quic_server_sockets();
        let server_address = sockets[0].local_addr().unwrap();
        let (sender, receiver) = bounded(1024);
        let cancel = CancellationToken::new();
        let SpawnNonBlockingServerResult {
            endpoints: _,
            stats,
            thread,
            max_concurrent_connections: _,
        } = spawn_stake_weighted_qos_server(
            "quic_streamer_test",
            sockets,
            &Keypair::new(),
            sender,
            staked_nodes.clone(),
            QuicStreamerConfig {
                stake_revalidation_interval: Duration::from_millis(50)..=Duration::from_millis(100),
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
            cancel.clone(),
        )
        .unwrap();

        let connection = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        // Send one packet to make sure the connection is fully established.
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(&[0u8]).await.unwrap();
        stream.finish().unwrap();
        receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("packet from the staked client should be received");
        assert_eq!(
            stats
                .connection_added_from_staked_peer
                .load(Ordering::Relaxed),
            1
        );

        // A reduction down to half of the stake cached at handshake is tolerated.
        set_stake(&staked_nodes, initial_stake / 2);
        assert!(
            timeout(Duration::from_millis(500), connection.closed())
                .await
                .is_err(),
            "connection should survive a reduction to half of the cached stake"
        );

        // A reduction below half of the cached stake evicts the connection.
        set_stake(&staked_nodes, initial_stake / 2 - 1);
        let reason = timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("connection should be closed after the stake dropped");
        assert_matches!(
            reason,
            ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. })
                if error_code == CONNECTION_CLOSE_CODE_DROPPED_ENTRY.into()
        );
        assert_eq!(stats.connection_removed.load(Ordering::Relaxed), 1);

        cancel.cancel();
        thread.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_zero_staked_connection_removal() {
        // In this test, the client has a pubkey, but is not in stake table.
        agave_logger::setup();

        let client_keypair = Keypair::new();
        let stakes = HashMap::from([(client_keypair.pubkey(), 0)]);
        let staked_nodes = StakedNodes::new(
            Arc::new(stakes),
            HashMap::<Pubkey, u64>::default(), // overrides
        );
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            Some(staked_nodes),
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );
        check_multiple_writes(receiver, server_address, Some(&client_keypair)).await;
        cancel.cancel();
        join_handle.await.unwrap();

        assert_eq!(
            stats
                .connection_added_from_staked_peer
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(stats.connection_removed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.connection_remove_failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_unstaked_connection_removal() {
        agave_logger::setup();
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );
        check_multiple_writes(receiver, server_address, None).await;
        cancel.cancel();
        join_handle.await.unwrap();

        assert_eq!(
            stats
                .connection_added_from_staked_peer
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(stats.connection_removed.load(Ordering::Relaxed), 1);
        assert_eq!(stats.connection_remove_failed.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_unstaked_node_connect_failure() {
        agave_logger::setup();
        let s = bind_to_localhost_unique().expect("should bind");
        let (sender, _) = bounded(1024);
        let keypair = Keypair::new();
        let server_address = s.local_addr().unwrap();
        let staked_nodes = Arc::new(RwLock::new(StakedNodes::default()));
        let cancel = CancellationToken::new();
        let SpawnNonBlockingServerResult {
            endpoints: _,
            stats: _,
            thread: t,
            max_concurrent_connections: _,
        } = spawn_stake_weighted_qos_server(
            "quic_streamer_test",
            [s.into()],
            &keypair,
            sender,
            staked_nodes,
            QuicStreamerConfig {
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig {
                max_unstaked_connections: 0, // Do not allow any connection from unstaked clients/nodes
                ..Default::default()
            },
            cancel.clone(),
        )
        .unwrap();

        check_unstaked_node_connect_failure(server_address).await;
        cancel.cancel();
        t.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_multiple_streams() {
        agave_logger::setup();
        let s = bind_to_localhost_unique().expect("should bind");
        let (sender, receiver) = bounded(1024);
        let keypair = Keypair::new();
        let server_address = s.local_addr().unwrap();
        let staked_nodes = Arc::new(RwLock::new(StakedNodes::default()));
        let cancel = CancellationToken::new();
        let SpawnNonBlockingServerResult {
            endpoints: _,
            stats,
            thread: t,
            max_concurrent_connections: _,
        } = spawn_stake_weighted_qos_server(
            "quic_streamer_test",
            [s.into()],
            &keypair,
            sender,
            staked_nodes,
            QuicStreamerConfig {
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig {
                max_connections_per_unstaked_peer: 2,
                ..Default::default()
            },
            cancel.clone(),
        )
        .unwrap();

        check_multiple_streams(receiver, server_address, None).await;
        assert_eq!(stats.active_streams.load(Ordering::Relaxed), 0);
        assert_eq!(stats.total_new_streams.load(Ordering::Relaxed), 20);
        assert_eq!(stats.total_connections.load(Ordering::Relaxed), 2);
        assert_eq!(stats.total_new_connections.load(Ordering::Relaxed), 2);
        cancel.cancel();
        t.await.unwrap();

        assert_eq!(stats.total_connections.load(Ordering::Relaxed), 0);
        assert_eq!(stats.total_new_connections.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_prune_table_with_ip() {
        use std::net::Ipv4Addr;
        agave_logger::setup();
        let cancel = CancellationToken::new();
        let mut table = ConnectionTable::new(ConnectionTableType::Unstaked, cancel);
        let mut num_entries = 5;
        let max_connections_per_peer = 10;
        let sockets: Vec<_> = (0..num_entries)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(i, 0, 0, 0)), 0))
            .collect();
        let stats = Arc::new(StreamerStats::default());
        for (i, socket) in sockets.iter().enumerate() {
            table
                .try_add_connection(
                    ConnectionTableKey::IP(socket.ip()),
                    socket.port(),
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new(i as u64)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();
        }
        num_entries += 1;
        table
            .try_add_connection(
                ConnectionTableKey::IP(sockets[0].ip()),
                sockets[0].port(),
                ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                None,
                ConnectionPeerType::Unstaked,
                Arc::new(AtomicU64::new(5)),
                max_connections_per_peer,
                || Arc::new(NullStreamerCounter {}),
            )
            .unwrap();

        let new_size = 3;
        let pruned = table.prune_oldest(new_size);
        assert_eq!(pruned, num_entries as usize - new_size);
        for v in table.table.values() {
            for x in v {
                assert!((x.last_update() + 1) >= (num_entries as u64 - new_size as u64));
            }
        }
        assert_eq!(table.table.len(), new_size);
        assert_eq!(table.total_size, new_size);
        for socket in sockets.iter().take(num_entries as usize).skip(new_size - 1) {
            table.remove_connection(ConnectionTableKey::IP(socket.ip()), socket.port(), 0);
        }
        assert_eq!(table.total_size, 0);
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_prune_table_with_unique_pubkeys() {
        agave_logger::setup();
        let cancel = CancellationToken::new();
        let mut table = ConnectionTable::new(ConnectionTableType::Unstaked, cancel);

        // We should be able to add more entries than max_connections_per_peer, since each entry is
        // from a different peer pubkey.
        let num_entries = 15;
        let max_connections_per_peer = 10;
        let stats = Arc::new(StreamerStats::default());

        let pubkeys: Vec<_> = (0..num_entries).map(|_| Pubkey::new_unique()).collect();
        for (i, pubkey) in pubkeys.iter().enumerate() {
            table
                .try_add_connection(
                    ConnectionTableKey::Pubkey(*pubkey),
                    0,
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new(i as u64)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();
        }

        let new_size = 3;
        let pruned = table.prune_oldest(new_size);
        assert_eq!(pruned, num_entries as usize - new_size);
        assert_eq!(table.table.len(), new_size);
        assert_eq!(table.total_size, new_size);
        for pubkey in pubkeys.iter().take(num_entries as usize).skip(new_size - 1) {
            table.remove_connection(ConnectionTableKey::Pubkey(*pubkey), 0, 0);
        }
        assert_eq!(table.total_size, 0);
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_remove_connections_by_key() {
        agave_logger::setup();
        let cancel = CancellationToken::new();
        let mut table = ConnectionTable::new(ConnectionTableType::Unstaked, cancel);
        let pubkey1 = Pubkey::new_unique();
        let pubkey2 = Pubkey::new_unique();
        let max_connections_per_peer = 10;
        let stats = Arc::new(StreamerStats::default());

        (0..2).for_each(|i| {
            table
                .try_add_connection(
                    ConnectionTableKey::Pubkey(pubkey1),
                    0,
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new(i)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();
        });
        table
            .try_add_connection(
                ConnectionTableKey::Pubkey(pubkey2),
                0,
                ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                None,
                ConnectionPeerType::Unstaked,
                Arc::new(AtomicU64::new(2)),
                max_connections_per_peer,
                || Arc::new(NullStreamerCounter {}),
            )
            .unwrap();

        assert_eq!(table.total_size, 3);
        let removed = table.remove_connections_by_key(ConnectionTableKey::Pubkey(pubkey1));
        assert_eq!(removed, 2);
        assert_eq!(table.total_size, 1);
        assert_eq!(table.table.len(), 1);
        assert!(
            table
                .table
                .contains_key(&ConnectionTableKey::Pubkey(pubkey2))
        );
    }

    #[test]
    fn test_prune_table_with_non_unique_pubkeys() {
        agave_logger::setup();
        let cancel = CancellationToken::new();
        let mut table = ConnectionTable::new(ConnectionTableType::Unstaked, cancel);

        let max_connections_per_peer = 10;
        let pubkey = Pubkey::new_unique();
        let stats: Arc<StreamerStats> = Arc::new(StreamerStats::default());

        (0..max_connections_per_peer).for_each(|i| {
            table
                .try_add_connection(
                    ConnectionTableKey::Pubkey(pubkey),
                    0,
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new(i as u64)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();
        });

        // We should NOT be able to add more entries than max_connections_per_peer, since we are
        // using the same peer pubkey.
        assert!(
            table
                .try_add_connection(
                    ConnectionTableKey::Pubkey(pubkey),
                    0,
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new(10)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {})
                )
                .is_none()
        );

        // We should be able to add an entry from another peer pubkey
        let num_entries = max_connections_per_peer + 1;
        let pubkey2 = Pubkey::new_unique();
        assert!(
            table
                .try_add_connection(
                    ConnectionTableKey::Pubkey(pubkey2),
                    0,
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new(10)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {})
                )
                .is_some()
        );

        assert_eq!(table.total_size, num_entries);

        let new_max_size = 3;
        let pruned = table.prune_oldest(new_max_size);
        assert!(pruned >= num_entries - new_max_size);
        assert!(table.table.len() <= new_max_size);
        assert!(table.total_size <= new_max_size);

        table.remove_connection(ConnectionTableKey::Pubkey(pubkey2), 0, 0);
        assert_eq!(table.total_size, 0);
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_prune_table_random() {
        use std::net::Ipv4Addr;
        agave_logger::setup();
        let cancel = CancellationToken::new();
        let mut table = ConnectionTable::new(ConnectionTableType::Unstaked, cancel);

        let num_entries = 5;
        let max_connections_per_peer = 10;
        let sockets: Vec<_> = (0..num_entries)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(i, 0, 0, 0)), 0))
            .collect();
        let stats: Arc<StreamerStats> = Arc::new(StreamerStats::default());

        for (i, socket) in sockets.iter().enumerate() {
            table
                .try_add_connection(
                    ConnectionTableKey::IP(socket.ip()),
                    socket.port(),
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Staked((i + 1) as u64),
                    Arc::new(AtomicU64::new(i as u64)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();
        }

        // Try pruninng with threshold stake less than all the entries in the table
        // It should fail to prune (i.e. return 0 number of pruned entries)
        let pruned = table.prune_random(/*sample_size:*/ 2, /*threshold_stake:*/ 0);
        assert_eq!(pruned, 0);

        // Try pruninng with threshold stake higher than all the entries in the table
        // It should succeed to prune (i.e. return 1 number of pruned entries)
        let pruned = table.prune_random(
            2,                      // sample_size
            num_entries as u64 + 1, // threshold_stake
        );
        assert_eq!(pruned, 1);
        // We had 5 connections and pruned 1, we should have 4 left
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn test_remove_connections() {
        use std::net::Ipv4Addr;
        agave_logger::setup();
        let cancel = CancellationToken::new();
        let mut table = ConnectionTable::new(ConnectionTableType::Unstaked, cancel);

        let num_ips = 5;
        let max_connections_per_peer = 10;
        let mut sockets: Vec<_> = (0..num_ips)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(i, 0, 0, 0)), 0))
            .collect();
        let stats: Arc<StreamerStats> = Arc::new(StreamerStats::default());

        for (i, socket) in sockets.iter().enumerate() {
            table
                .try_add_connection(
                    ConnectionTableKey::IP(socket.ip()),
                    socket.port(),
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new((i * 2) as u64)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();

            table
                .try_add_connection(
                    ConnectionTableKey::IP(socket.ip()),
                    socket.port(),
                    ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                    None,
                    ConnectionPeerType::Unstaked,
                    Arc::new(AtomicU64::new((i * 2 + 1) as u64)),
                    max_connections_per_peer,
                    || Arc::new(NullStreamerCounter {}),
                )
                .unwrap();
        }

        let single_connection_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(num_ips, 0, 0, 0)), 0);
        table
            .try_add_connection(
                ConnectionTableKey::IP(single_connection_addr.ip()),
                single_connection_addr.port(),
                ClientConnectionTracker::new(stats.clone(), 1000).unwrap(),
                None,
                ConnectionPeerType::Unstaked,
                Arc::new(AtomicU64::new((num_ips * 2) as u64)),
                max_connections_per_peer,
                || Arc::new(NullStreamerCounter {}),
            )
            .unwrap();

        let zero_connection_addr =
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(num_ips + 1, 0, 0, 0)), 0);

        sockets.push(single_connection_addr);
        sockets.push(zero_connection_addr);

        for socket in sockets.iter() {
            table.remove_connection(ConnectionTableKey::IP(socket.ip()), socket.port(), 0);
        }
        assert_eq!(table.total_size, 0);
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_throttling_check_no_packet_drop() {
        agave_logger::setup_with_default_filter();

        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );

        let client_connection = make_client_endpoint(&server_address, None).await;

        // Send twice the maximum unstaked quota per throttling window so the
        // excess streams are throttled. All must still be delivered.
        let expected_num_txs = 2 * streams_per_throttling_interval(MAX_UNSTAKED_TPS) as usize;
        let start_time = tokio::time::Instant::now();
        for i in 0..expected_num_txs {
            let mut send_stream = client_connection.open_uni().await.unwrap();
            let data = format!("{i}").into_bytes();
            send_stream.write_all(&data).await.unwrap();
            send_stream.finish().unwrap();
        }
        let elapsed_sending: f64 = start_time.elapsed().as_secs_f64();
        info!("Elapsed sending: {elapsed_sending}");

        // check that delivered all of them
        let start_time = tokio::time::Instant::now();
        let mut num_txs_received = 0;
        while num_txs_received < expected_num_txs && start_time.elapsed() < Duration::from_secs(2) {
            if let Ok(packets) = receiver.try_recv() {
                num_txs_received += packets.len();
            } else {
                sleep(Duration::from_millis(100)).await;
            }
        }
        assert_eq!(expected_num_txs, num_txs_received);

        cancel.cancel();
        join_handle.await.unwrap();

        assert_eq!(
            stats.total_new_streams.load(Ordering::Relaxed),
            expected_num_txs
        );
        assert!(stats.throttled_unstaked_streams.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn test_client_connection_tracker() {
        let stats = Arc::new(StreamerStats::default());
        let tracker_1 = ClientConnectionTracker::new(stats.clone(), 1);
        assert!(tracker_1.is_ok());
        assert!(ClientConnectionTracker::new(stats.clone(), 1).is_err());
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 1);
        // dropping the connection, concurrent connections should become 0
        drop(tracker_1);
        assert_eq!(stats.open_connections.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_packets_at_or_above_chunk_capacity_metric() {
        let (sender, receiver) = bounded(1);
        let stats = StreamerStats::default();
        let mut accum = PacketAccumulator::new(Meta::default());
        let chunks = (0..MAX_EXPECTED_TRANSACTION_CHUNKS)
            .map(|byte| Bytes::from(vec![byte as u8]))
            .collect::<Vec<_>>();

        let state = handle_chunks(
            chunks.into_iter(),
            &mut accum,
            Duration::from_millis(50),
            &sender,
            &stats,
            ConnectionPeerType::Unstaked,
            MAX_TRANSACTION_SIZE as u32,
            &LargeTransactionLimiter::new(usize::MAX),
        )
        .unwrap();
        assert!(matches!(state, StreamState::Receiving));
        assert_eq!(
            stats
                .total_packets_at_or_above_chunk_capacity
                .load(Ordering::Relaxed),
            0
        );

        let state = handle_chunks(
            std::iter::empty(),
            &mut accum,
            Duration::from_millis(50),
            &sender,
            &stats,
            ConnectionPeerType::Unstaked,
            MAX_TRANSACTION_SIZE as u32,
            &LargeTransactionLimiter::new(usize::MAX),
        )
        .unwrap();
        assert!(matches!(state, StreamState::Finished));
        assert_eq!(
            stats
                .total_packets_at_or_above_chunk_capacity
                .load(Ordering::Relaxed),
            1
        );
        assert!(receiver.try_recv().is_ok());
    }

    #[test]
    fn test_packet_accumulator_coalesces_and_releases_datagram_pins() {
        // `origin` represents shared datagram memory retained by chunk slices.
        let total_chunks = MAX_EXPECTED_TRANSACTION_CHUNKS + 1;
        let origin = Bytes::from((0..total_chunks as u8).collect::<Vec<u8>>());
        let mut accum = PacketAccumulator::new(Meta::default());

        // Retain slices inline up to the expected chunk count.
        for i in 0..MAX_EXPECTED_TRANSACTION_CHUNKS {
            accum.meta.size += 1;
            accum.push(origin.slice(i..i + 1), origin.len());
        }
        assert_eq!(accum.chunks.len(), MAX_EXPECTED_TRANSACTION_CHUNKS);
        assert!(!accum.chunks.spilled());
        assert!(accum.coalesced.is_none());

        // The next chunk triggers coalescing before `chunks` spills to the heap.
        let last = MAX_EXPECTED_TRANSACTION_CHUNKS;
        accum.meta.size += 1;
        accum.push(origin.slice(last..last + 1), origin.len());
        assert!(accum.chunks.is_empty());
        assert!(!accum.chunks.spilled());
        let buf = accum.coalesced.take().expect("should have coalesced");
        assert_eq!(&buf[..], &origin[..]);
        // Prove the buffer is a distinct allocation, not an alias to the `origin`.
        assert!(buf.freeze().try_into_mut().is_ok());
    }

    // Drive `handle_chunks` over a grid of stream sizes, chunk counts and batch sizes and
    // check the invariants that hold across the single-chunk, multi-chunk and coalesced
    // paths alike. Each stream is cut into exactly `n_chunks` near-equal chunks and handed
    // over `batch_size` at a time, the way read_chunks() delivers them. Everything is
    // deterministic.
    #[test]
    fn test_handle_chunks_stream_sizes_and_chunk_counts() {
        const CAP: usize = MAX_TRANSACTION_SIZE;
        const STREAM_SIZES: [usize; 13] = [
            0,
            1,
            128,
            193,
            254,
            511,
            786,
            965,
            1024,
            1224,
            CAP - 1,
            CAP,
            CAP + 10,
        ];
        const CHUNK_COUNTS: [usize; 8] = [
            1,
            4,
            MAX_EXPECTED_TRANSACTION_CHUNKS - 1,
            MAX_EXPECTED_TRANSACTION_CHUNKS,
            MAX_EXPECTED_TRANSACTION_CHUNKS + 1,
            16,
            64,
            128,
        ];
        // Chunks per read_chunks() call. 1 is the paced sender that coalescing targets, 3
        // and 4 are the datagrams a full-size transaction spans, 8 fills the read array.
        // Together with 5 they also place the chunk that triggers coalescing at every
        // position within a batch: alone, first, last and in the middle with both inline
        // pushes before it and copies after it in the same call.
        const BATCH_SIZES: [usize; 5] = [1, 3, 4, 5, MAX_EXPECTED_TRANSACTION_CHUNKS];

        for &total in &STREAM_SIZES {
            // A stream cannot be cut into more non-empty chunks than it has bytes, and the
            // empty stream is delivered as zero chunks exactly once.
            for &n_chunks in CHUNK_COUNTS.iter().filter(|&&n| n <= total.max(1)) {
                for &batch_size in &BATCH_SIZES {
                    check_stream(total, n_chunks, batch_size);
                }
            }
        }
    }

    // Feed one stream of `total` bytes to `handle_chunks` as `n_chunks` near-equal chunks
    // (zero chunks when `total` is 0), `batch_size` chunks per call, checking the invariants
    // after every batch and the outcome at EOF.
    fn check_stream(total: usize, n_chunks: usize, batch_size: usize) {
        let shape = format!("total={total} n_chunks={n_chunks} batch_size={batch_size}");
        let max_stream_data_bytes = MAX_TRANSACTION_SIZE as u32;
        let cap = max_stream_data_bytes as usize;
        let rtt = Duration::from_millis(50);
        let (sender, receiver) = bounded(1);
        let stats = StreamerStats::default();
        let mut accum = PacketAccumulator::new(Meta::default());

        // One shared buffer stands in for datagram memory; chunks are slices of it.
        let payload = Bytes::from((0..total).map(|i| i as u8).collect::<Vec<_>>());
        let n_chunks = if total == 0 { 0 } else { n_chunks };
        let mut chunks = Vec::with_capacity(n_chunks);
        let mut offset = 0;
        for i in 0..n_chunks {
            // Spread the remainder over the leading chunks so every chunk is non-empty.
            let len = total / n_chunks + usize::from(i < total % n_chunks);
            chunks.push(payload.slice(offset..offset + len));
            offset += len;
        }
        assert_eq!(offset, total, "{shape}");

        let mut delivered_bytes = 0;
        let mut delivered_chunks = 0;
        let mut remaining = chunks.as_slice();
        while !remaining.is_empty() {
            let batch_len = batch_size.min(remaining.len());
            let (batch, rest) = remaining.split_at(batch_len);
            remaining = rest;
            let batch_bytes: usize = batch.iter().map(Bytes::len).sum();

            let result = handle_chunks(
                batch.iter().cloned(),
                &mut accum,
                rtt,
                &sender,
                &stats,
                ConnectionPeerType::Unstaked,
                max_stream_data_bytes,
                &LargeTransactionLimiter::new(usize::MAX),
            );

            // Buffered chunks are bounded and never spill, whatever the shape.
            assert!(
                accum.chunks.len() <= MAX_EXPECTED_TRANSACTION_CHUNKS,
                "{shape}"
            );
            assert!(!accum.chunks.spilled(), "{shape}");

            if delivered_bytes + batch_bytes > cap {
                assert!(
                    result.is_err(),
                    "{shape}: stream over the cap must be rejected"
                );
                assert_eq!(
                    stats.invalid_stream_size.load(Ordering::Relaxed),
                    1,
                    "{shape}"
                );
                assert!(
                    receiver.try_recv().is_err(),
                    "{shape}: rejected stream must not emit a packet"
                );
                return;
            }
            assert!(matches!(result, Ok(StreamState::Receiving)), "{shape}");
            delivered_bytes += batch_bytes;
            delivered_chunks += batch_len;

            // Coalescing starts exactly when the expected chunk count is exceeded, and
            // the coalesced buffer is allocated once at the cap and never regrown.
            let coalesced = delivered_chunks > MAX_EXPECTED_TRANSACTION_CHUNKS;
            assert_eq!(accum.coalesced.is_some(), coalesced, "{shape}");
            if let Some(buf) = &accum.coalesced {
                assert!(accum.chunks.is_empty(), "{shape}");
                assert_eq!(buf.len(), delivered_bytes, "{shape}");
                assert_eq!(buf.capacity(), cap, "{shape}");
            }
        }

        let result = handle_chunks(
            std::iter::empty(), // EOF
            &mut accum,
            rtt,
            &sender,
            &stats,
            ConnectionPeerType::Unstaked,
            max_stream_data_bytes,
            &LargeTransactionLimiter::new(usize::MAX),
        );
        if total == 0 {
            assert!(result.is_err(), "{shape}: empty stream must be rejected");
            assert_eq!(
                stats.total_packet_batches_none.load(Ordering::Relaxed),
                1,
                "{shape}"
            );
            assert!(receiver.try_recv().is_err(), "{shape}");
            return;
        }
        assert!(matches!(result, Ok(StreamState::Finished)), "{shape}");
        let PacketBatch::Single(packet) = receiver.try_recv().expect("a packet should be sent")
        else {
            panic!("{shape}: expected a single-packet batch");
        };
        assert_eq!(packet.meta().size, total, "{shape}");
        assert_eq!(
            packet.data(..).expect("packet data"),
            &payload[..],
            "{shape}"
        );
        assert_eq!(
            stats
                .total_packets_at_or_above_chunk_capacity
                .load(Ordering::Relaxed),
            usize::from(chunks.len() >= MAX_EXPECTED_TRANSACTION_CHUNKS),
            "{shape}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_client_connection_close_invalid_stream() {
        let SpawnTestServerResult {
            join_handle,
            server_address,
            stats,
            cancel,
            ..
        } = setup_quic_server(
            None,
            QuicStreamerConfig::default_for_tests(),
            SwQosConfig::default(),
        );

        let client_connection = make_client_endpoint(&server_address, None).await;

        let mut send_stream = client_connection.open_uni().await.unwrap();
        send_stream
            .write_all(&[42; PACKET_DATA_SIZE + 1])
            .await
            .unwrap();
        match client_connection.closed().await {
            ConnectionError::ApplicationClosed(ApplicationClose { error_code, reason }) => {
                assert_eq!(error_code, CONNECTION_CLOSE_CODE_INVALID_STREAM.into());
                assert_eq!(reason, CONNECTION_CLOSE_REASON_INVALID_STREAM);
            }
            _ => panic!("unexpected close"),
        }
        assert_eq!(stats.invalid_stream_size.load(Ordering::Relaxed), 1);
        cancel.cancel();
        join_handle.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_client_connection_accepts_packet_up_to_configured_max_stream_data_bytes() {
        let max_stream_data_bytes = MAX_TRANSACTION_SIZE as u32;
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig {
                stream_receive_window_size: max_stream_data_bytes,
                max_stream_data_bytes,
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
        );

        let client_connection = make_client_endpoint(&server_address, None).await;
        let mut send_stream = client_connection.open_uni().await.unwrap();

        let num_bytes = max_stream_data_bytes - 1;
        send_stream
            .write_all(&vec![42; num_bytes as usize])
            .await
            .unwrap();
        send_stream.finish().unwrap();

        check_received_packets(receiver, 1, num_bytes as usize).await;
        assert_eq!(stats.invalid_stream_size.load(Ordering::Relaxed), 0);

        cancel.cancel();
        join_handle.await.unwrap();
    }

    /// The validator's TPU configuration (the audit's finding 8): a stream of
    /// up to the cap (12,288 bytes) completes with a 4,096-byte per-stream
    /// receive window, since the window is extended as the server reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_client_connection_accepts_stream_over_4096_window_8192() {
        run_client_connection_accepts_stream_over_4096_window(8192).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_client_connection_accepts_stream_over_4096_window_12288() {
        run_client_connection_accepts_stream_over_4096_window(12_288).await;
    }

    async fn run_client_connection_accepts_stream_over_4096_window(size: usize) {
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig {
                stream_receive_window_size: 4096,
                max_stream_data_bytes: size as u32,
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
        );

        let client_connection = make_client_endpoint(&server_address, None).await;
        let mut send_stream = client_connection.open_uni().await.unwrap();
        send_stream.write_all(&vec![42; size]).await.unwrap();
        send_stream.finish().unwrap();

        check_received_packets(receiver, 1, size).await;
        assert_eq!(stats.invalid_stream_size.load(Ordering::Relaxed), 0);

        cancel.cancel();
        join_handle.await.unwrap();
    }

    /// Feed one complete stream of `len` bytes (in ~1200-byte chunks, as QUIC
    /// delivers them) through `handle_chunks`.
    fn feed_stream(
        len: usize,
        sender: &crossbeam_channel::Sender<PacketBatch>,
        stats: &StreamerStats,
        limiter: &LargeTransactionLimiter,
    ) -> Result<StreamState, StreamError> {
        feed_stream_with_max(len, 12_288, sender, stats, limiter)
    }

    fn feed_stream_with_max(
        len: usize,
        max_stream_data_bytes: u32,
        sender: &crossbeam_channel::Sender<PacketBatch>,
        stats: &StreamerStats,
        limiter: &LargeTransactionLimiter,
    ) -> Result<StreamState, StreamError> {
        let mut accum = PacketAccumulator::new(Meta::default());
        let data = vec![7u8; len];
        for chunk in data.chunks(1200) {
            handle_chunks(
                std::iter::once(Bytes::copy_from_slice(chunk)),
                &mut accum,
                Duration::from_millis(10),
                sender,
                stats,
                ConnectionPeerType::Unstaked,
                max_stream_data_bytes,
                limiter,
            )?;
        }
        handle_chunks(
            std::iter::empty(),
            &mut accum,
            Duration::from_millis(10),
            sender,
            stats,
            ConnectionPeerType::Unstaked,
            max_stream_data_bytes,
            limiter,
        )
    }

    #[test]
    fn test_large_transaction_in_flight_limit_8192() {
        run_large_transaction_in_flight_limit(8192);
    }

    #[test]
    fn test_large_transaction_in_flight_limit_12288() {
        run_large_transaction_in_flight_limit(12_288);
    }

    fn run_large_transaction_in_flight_limit(size: usize) {
        let (sender, receiver) = unbounded();
        let stats = StreamerStats::default();
        let limiter = LargeTransactionLimiter::new(2);

        // Two large transactions are admitted and stay in flight while the
        // packets are held downstream.
        assert_matches!(
            feed_stream(size, &sender, &stats, &limiter),
            Ok(StreamState::Finished)
        );
        assert_matches!(
            feed_stream(4097, &sender, &stats, &limiter),
            Ok(StreamState::Finished)
        );
        assert_eq!(limiter.in_flight(), 2);

        // A third large one is dropped ...
        assert_eq!(
            feed_stream(size, &sender, &stats, &limiter).err(),
            Some(StreamError::LargeTransactionLimit)
        );
        assert_eq!(
            stats
                .large_transaction_in_flight_limit_exceeded
                .load(Ordering::Relaxed),
            1
        );
        // ... but small transactions (<= PACKET_DATA_SIZE) are never limited.
        for _ in 0..10 {
            assert_matches!(
                feed_stream(PACKET_DATA_SIZE, &sender, &stats, &limiter),
                Ok(StreamState::Finished)
            );
        }
        assert_eq!(limiter.in_flight(), 2);

        // Received packets keep their slot until the packet bytes are dropped.
        let first = receiver.try_recv().unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first.first().unwrap().meta().size, size);
        let first_bytes = first.first().unwrap().data(..).unwrap().to_vec();
        assert_eq!(first_bytes, vec![7u8; size]);
        assert_eq!(limiter.in_flight(), 2);
        drop(first);
        assert_eq!(limiter.in_flight(), 1);

        // The freed slot admits the next large transaction.
        assert_matches!(
            feed_stream(size, &sender, &stats, &limiter),
            Ok(StreamState::Finished)
        );
        assert_eq!(limiter.in_flight(), 2);
        assert_eq!(
            stats
                .total_large_transaction_streams
                .load(Ordering::Relaxed),
            3
        );

        // Dropping everything downstream releases every slot.
        drop(receiver);
        assert_eq!(limiter.in_flight(), 0);
    }

    /// The 1233..=4096-byte v1 class (the only large class while both
    /// `enable_tx_v1_8k` and `enable_tx_v1_12k` are off) goes through the same
    /// in-flight limit as 12 KiB transactions, with a 4096-byte stream limit as
    /// well as with 8192 or 12,288.
    #[test]
    fn test_large_transaction_limit_covers_1233_to_4096_bytes_max_stream_4096() {
        run_large_transaction_limit_covers_1233_to_4096_bytes(4096);
    }

    #[test]
    fn test_large_transaction_limit_covers_1233_to_4096_bytes_max_stream_8192() {
        run_large_transaction_limit_covers_1233_to_4096_bytes(8192);
    }

    #[test]
    fn test_large_transaction_limit_covers_1233_to_4096_bytes_max_stream_12288() {
        run_large_transaction_limit_covers_1233_to_4096_bytes(12_288);
    }

    fn run_large_transaction_limit_covers_1233_to_4096_bytes(max_stream_data_bytes: u32) {
        let (sender, receiver) = unbounded();
        let stats = StreamerStats::default();
        let limiter = LargeTransactionLimiter::new(3);
        let feed =
            |len| feed_stream_with_max(len, max_stream_data_bytes, &sender, &stats, &limiter);

        // PACKET_DATA_SIZE + 1, a mid-size and a 4096-byte transaction each
        // take a slot.
        for len in [PACKET_DATA_SIZE + 1, 2048, 4096] {
            assert_matches!(feed(len), Ok(StreamState::Finished));
        }
        assert_eq!(limiter.in_flight(), 3);
        assert_eq!(
            stats
                .total_large_transaction_streams
                .load(Ordering::Relaxed),
            3
        );

        // At the limit, the next one in this class is dropped (stop code 6 on
        // the wire) even though it is only one byte over PACKET_DATA_SIZE ...
        assert_eq!(
            feed(PACKET_DATA_SIZE + 1).err(),
            Some(StreamError::LargeTransactionLimit)
        );
        assert_eq!(
            stats
                .large_transaction_in_flight_limit_exceeded
                .load(Ordering::Relaxed),
            1
        );
        // ... while PACKET_DATA_SIZE and smaller still pass.
        assert_matches!(feed(PACKET_DATA_SIZE), Ok(StreamState::Finished));
        assert_eq!(limiter.in_flight(), 3);

        // Releasing one packet downstream frees one slot for this class.
        drop(receiver.try_recv().unwrap());
        assert_eq!(limiter.in_flight(), 2);
        if max_stream_data_bytes == 4096 {
            // With a 4096-byte stream limit a 4097-byte stream is invalid
            // (closes the connection), not a limiter drop, and the slot it
            // took while growing is given back.
            assert_eq!(feed(4097).err(), Some(StreamError::Invalid));
            assert_eq!(limiter.in_flight(), 2);
        }
        assert_matches!(feed(4096), Ok(StreamState::Finished));
        assert_eq!(limiter.in_flight(), 3);

        // Dropping everything downstream releases every slot.
        drop(receiver);
        assert_eq!(limiter.in_flight(), 0);
    }

    /// The audit's finding 2: with the default limit, 64 large transactions
    /// whose packets stay alive downstream (as a banking or forwarding buffer
    /// would keep them) get the 65th large stream on the connection stopped.
    /// Taking the bytes through `detach_large_packet_bytes` at the handoff, as
    /// the banking and forwarding stages do, releases every slot once the
    /// received batches are dropped, while the copies stay readable.
    #[test]
    fn test_large_transaction_slots_released_at_handoff() {
        use crate::quic::DEFAULT_MAX_LARGE_TRANSACTIONS_IN_FLIGHT_PER_CONNECTION as LIMIT;

        let (sender, receiver) = unbounded();
        let stats = StreamerStats::default();
        let limiter = LargeTransactionLimiter::new(LIMIT);
        let feed = |len| feed_stream(len, &sender, &stats, &limiter);

        // Without the copy: the held packets pin every slot.
        for _ in 0..LIMIT {
            assert_matches!(feed(12_288), Ok(StreamState::Finished));
        }
        let held: Vec<PacketBatch> = receiver.try_iter().collect();
        assert_eq!(held.len(), LIMIT);
        assert_eq!(limiter.in_flight(), LIMIT);
        assert_eq!(feed(12_288).err(), Some(StreamError::LargeTransactionLimit));
        assert_eq!(
            feed(PACKET_DATA_SIZE + 1).err(),
            Some(StreamError::LargeTransactionLimit)
        );
        drop(held);
        assert_eq!(limiter.in_flight(), 0);

        // With the copy at the handoff: the downstream buffer owns its bytes,
        // so the slots come back as soon as the received batches are dropped.
        let mut downstream = Vec::new();
        for round in 0..3 {
            for _ in 0..LIMIT {
                assert_matches!(feed(12_288), Ok(StreamState::Finished));
            }
            assert_matches!(feed(PACKET_DATA_SIZE), Ok(StreamState::Finished));
            for batch in receiver.try_iter() {
                for packet in batch.iter() {
                    let detached = detach_large_packet_bytes(packet.buffer());
                    if packet.buffer().len() > PACKET_DATA_SIZE {
                        assert_ne!(detached.as_ptr(), packet.buffer().as_ptr());
                    } else {
                        // Small payloads stay zero-copy.
                        assert_eq!(detached.as_ptr(), packet.buffer().as_ptr());
                    }
                    downstream.push(detached);
                }
            }
            assert_eq!(limiter.in_flight(), 0, "round {round}");
            assert_eq!(downstream.len(), (LIMIT + 1) * (round + 1));
        }
        assert!(
            downstream
                .iter()
                .all(|bytes| bytes.iter().all(|byte| *byte == 7))
        );
        assert_eq!(
            stats
                .large_transaction_in_flight_limit_exceeded
                .load(Ordering::Relaxed),
            2
        );
    }

    #[test]
    fn test_large_transaction_guard_released_on_stream_error() {
        let (sender, _receiver) = unbounded();
        let stats = StreamerStats::default();
        let limiter = LargeTransactionLimiter::new(1);
        // A stream that crosses PACKET_DATA_SIZE and then exceeds
        // max_stream_data_bytes takes a slot and gives it back when the
        // accumulator is dropped.
        assert_eq!(
            feed_stream(12_289, &sender, &stats, &limiter).err(),
            Some(StreamError::Invalid)
        );
        assert_eq!(limiter.in_flight(), 0);
        // Limit 0 disables large transactions on the connection entirely.
        let limiter = LargeTransactionLimiter::new(0);
        assert_eq!(
            feed_stream(PACKET_DATA_SIZE + 1, &sender, &stats, &limiter).err(),
            Some(StreamError::LargeTransactionLimit)
        );
        assert_matches!(
            feed_stream(PACKET_DATA_SIZE, &sender, &stats, &limiter),
            Ok(StreamState::Finished)
        );
    }

    /// A coalesced stream (more than `MAX_EXPECTED_TRANSACTION_CHUNKS`
    /// chunks) keeps its slot through the packet buffer as well.
    #[test]
    fn test_large_transaction_guard_held_by_coalesced_stream_8192() {
        run_large_transaction_guard_held_by_coalesced_stream(8192);
    }

    #[test]
    fn test_large_transaction_guard_held_by_coalesced_stream_12288() {
        run_large_transaction_guard_held_by_coalesced_stream(12_288);
    }

    fn run_large_transaction_guard_held_by_coalesced_stream(size: usize) {
        let (sender, receiver) = unbounded();
        let stats = StreamerStats::default();
        let limiter = LargeTransactionLimiter::new(1);
        let mut accum = PacketAccumulator::new(Meta::default());
        let data = vec![5u8; size];
        for chunk in data.chunks(256) {
            assert_matches!(
                handle_chunks(
                    std::iter::once(Bytes::copy_from_slice(chunk)),
                    &mut accum,
                    Duration::from_millis(10),
                    &sender,
                    &stats,
                    ConnectionPeerType::Unstaked,
                    size as u32,
                    &limiter,
                ),
                Ok(StreamState::Receiving)
            );
        }
        assert!(accum.coalesced.is_some());
        assert_matches!(
            handle_chunks(
                std::iter::empty(),
                &mut accum,
                Duration::from_millis(10),
                &sender,
                &stats,
                ConnectionPeerType::Unstaked,
                size as u32,
                &limiter,
            ),
            Ok(StreamState::Finished)
        );
        assert_eq!(limiter.in_flight(), 1);
        let batch = receiver.try_recv().unwrap();
        assert_eq!(batch.first().unwrap().data(..).unwrap(), &data[..]);
        drop(batch);
        assert_eq!(limiter.in_flight(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_quic_large_transaction_in_flight_limit_8192() {
        run_quic_large_transaction_in_flight_limit(8192).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_quic_large_transaction_in_flight_limit_12288() {
        run_quic_large_transaction_in_flight_limit(12_288).await;
    }

    async fn run_quic_large_transaction_in_flight_limit(size: usize) {
        let max_stream_data_bytes = size as u32;
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            None,
            QuicStreamerConfig {
                stream_receive_window_size: 4096,
                max_stream_data_bytes,
                max_large_transactions_in_flight_per_connection: 2,
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
        );
        let client_connection = make_client_endpoint(&server_address, None).await;

        // The packets are left in the channel, i.e. in flight.
        let send = |len: usize| {
            let client_connection = client_connection.clone();
            async move {
                let mut send_stream = client_connection.open_uni().await.unwrap();
                // A stopped stream may fail mid-write; that is expected.
                let _ = send_stream.write_all(&vec![42u8; len]).await;
                let _ = send_stream.finish();
            }
        };
        async fn wait_for(what: impl Fn() -> bool) {
            let now = Instant::now();
            while !what() {
                assert!(now.elapsed() < Duration::from_secs(10), "timed out");
                sleep(Duration::from_millis(10)).await;
            }
        }
        let limited = || {
            stats
                .large_transaction_in_flight_limit_exceeded
                .load(Ordering::Relaxed)
        };
        let admitted = || {
            stats
                .total_large_transaction_streams
                .load(Ordering::Relaxed)
        };

        send(size).await;
        send(size).await;
        wait_for(|| admitted() == 2).await;
        // Third large stream: dropped, connection kept.
        send(size).await;
        wait_for(|| limited() == 1).await;
        // Small transactions still flow.
        send(PACKET_DATA_SIZE).await;

        // Drain (and drop) what the server delivered; this frees both slots.
        let mut sizes = vec![];
        let now = Instant::now();
        while sizes.len() < 3 && now.elapsed() < Duration::from_secs(10) {
            match receiver.try_recv() {
                Ok(batch) => sizes.extend(batch.iter().map(|p| p.meta().size)),
                Err(_) => sleep(Duration::from_millis(10)).await,
            }
        }
        sizes.sort_unstable();
        assert_eq!(sizes, vec![PACKET_DATA_SIZE, size, size]);
        assert!(client_connection.close_reason().is_none());

        // Large transactions are admitted again on the same connection.
        send(size).await;
        wait_for(|| admitted() == 3).await;
        let now = Instant::now();
        let batch = loop {
            if let Ok(batch) = receiver.try_recv() {
                break batch;
            }
            assert!(now.elapsed() < Duration::from_secs(10), "timed out");
            sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(batch.first().unwrap().meta().size, size);
        assert_eq!(limited(), 1);
        assert_eq!(stats.invalid_stream_size.load(Ordering::Relaxed), 0);
        assert!(client_connection.close_reason().is_none());

        cancel.cancel();
        join_handle.await.unwrap();
    }

    /// X1 gap 8, phase 3 (`enable_mldsa_server_attestation`): the TPU
    /// server sends a staked client its ML-DSA attestation of the session on
    /// a stream it opens; the client verifies it against the server's
    /// anchored key. Another key (a forged Ed25519 certificate) or an
    /// unstaked client: nothing valid, the client refuses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_mldsa_server_attestation() {
        use {
            solana_tls_utils::get_remote_pubkey,
            std::collections::HashSet,
            x1_mldsa_identity::{Level, MlDsaIdentityKeypair, anchor, cache::AnchoredKey},
            x1_mldsa_pq::{
                committee::Committee,
                peer_attestation::{
                    MlDsaPeerAttestation, PeerAttestationConfig, PeerAttestationOutcome,
                    ServerAttestationConfig, quic::receive_server_attestation,
                },
            },
        };
        agave_logger::setup();
        let client_keypair = Keypair::new();
        let client = client_keypair.pubkey();
        let staked_nodes = StakedNodes::new(
            Arc::new(HashMap::from([(client, 100_000)])),
            HashMap::<Pubkey, u64>::default(),
        );
        let handle = Arc::new(MlDsaPeerAttestation::default());
        let SpawnTestServerResult {
            join_handle,
            receiver: _receiver,
            server_address,
            stats: _stats,
            cancel,
        } = setup_quic_server(
            Some(staked_nodes),
            QuicStreamerConfig {
                mldsa_peer_attestation: Some(handle.clone()),
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
        );
        // Gate off: nothing sent (and learn the server's identity).
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        let server = get_remote_pubkey(&conn).unwrap();
        conn.close(0u32.into(), b"done");

        let key = |seed: u8| {
            Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap())
        };
        let (server_key, client_key) = (key(1), key(2));
        let mut committee = Committee::new(200_000);
        for (identity, key) in [(server, &server_key), (client, &client_key)] {
            let vote = Pubkey::new_unique();
            committee
                .insert_anchored(
                    identity,
                    100_000,
                    &AnchoredKey {
                        vote_account: vote,
                        level: key.level().as_u8(),
                        commitment: anchor::anchor_commitment(key, &identity, &vote),
                    },
                    key.level(),
                    Arc::new(key.public_key().to_vec()),
                )
                .unwrap();
        }
        let genesis_hash = [5u8; 32];
        let config = |identity, key| ServerAttestationConfig {
            peer: PeerAttestationConfig {
                genesis_hash,
                identity,
                key: Some(key),
                committee: committee.clone(),
            },
            attested_clients: HashSet::from([client]),
            enforce: true,
        };
        handle.set_server(Some(config(server, server_key.clone())));
        let client_handle = MlDsaPeerAttestation::default();
        client_handle.set_server(Some(config(client, client_key.clone())));

        // Verified, and the connection carries a transaction afterwards.
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        assert_eq!(
            receive_server_attestation(&client_handle, &conn, &server).await,
            PeerAttestationOutcome::Verified
        );
        assert_eq!(handle.num_server_sent.load(Ordering::Relaxed), 1);
        let mut stream = conn.open_uni().await.unwrap();
        stream.write_all(&[7u8; 200]).await.unwrap();
        stream.finish().unwrap();
        conn.close(0u32.into(), b"done");

        // The server signs with another ML-DSA key: refused.
        handle.set_server(Some(config(server, key(3))));
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        assert_eq!(
            receive_server_attestation(&client_handle, &conn, &server).await,
            PeerAttestationOutcome::Refused("invalid")
        );
        conn.close(0u32.into(), b"done");

        // No attestation for an unstaked client (bounded signing), and an
        // anchored but unstaked client does not require one, so it does not
        // refuse the honest server (review 3 S2).
        handle.set_server(Some(config(server, server_key.clone())));
        let other_keypair = Keypair::new();
        let other_handle = MlDsaPeerAttestation::default();
        other_handle.set_server(Some(config(other_keypair.pubkey(), client_key)));
        let conn = make_client_endpoint(&server_address, Some(&other_keypair)).await;
        assert_eq!(
            receive_server_attestation(&other_handle, &conn, &server).await,
            PeerAttestationOutcome::NotRequired
        );
        assert_eq!(handle.num_server_sent.load(Ordering::Relaxed), 2);
        conn.close(0u32.into(), b"done");
        assert_eq!(client_handle.num_server_verified.load(Ordering::Relaxed), 1);
        assert_eq!(client_handle.num_server_refused.load(Ordering::Relaxed), 1);

        cancel.cancel();
        join_handle.await.unwrap();
    }

    /// X1 gap 8: an anchored client's connection gets its stake only with a
    /// valid ML-DSA client attestation on the first stream; without one, or
    /// with one by another key, it is unstaked. The attestation stream is not
    /// delivered as a transaction.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_mldsa_peer_attestation() {
        use {
            solana_tls_utils::get_remote_pubkey,
            x1_mldsa_identity::{Level, MlDsaIdentityKeypair, anchor, cache::AnchoredKey},
            x1_mldsa_pq::{
                committee::Committee,
                peer_attestation::{
                    MlDsaPeerAttestation, PeerAttestationConfig, quic::send_client_attestation,
                },
            },
        };
        agave_logger::setup();
        let client_keypair = Keypair::new();
        let client = client_keypair.pubkey();
        let staked_nodes = StakedNodes::new(
            Arc::new(HashMap::from([(client, 100_000)])),
            HashMap::<Pubkey, u64>::default(),
        );
        let handle = Arc::new(MlDsaPeerAttestation::default());
        let SpawnTestServerResult {
            join_handle,
            receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            Some(staked_nodes),
            QuicStreamerConfig {
                mldsa_peer_attestation: Some(handle.clone()),
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
        );
        let staked = || {
            stats
                .connection_added_from_staked_peer
                .load(Ordering::Relaxed)
        };
        let unstaked = || {
            stats
                .connection_added_from_unstaked_peer
                .load(Ordering::Relaxed)
        };
        async fn wait_for(what: impl Fn() -> bool) {
            for _ in 0..100 {
                if what() {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
            panic!("timed out");
        }

        // Gate off: as upstream (and learn the server's identity).
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        let server = get_remote_pubkey(&conn).unwrap();
        wait_for(|| staked() == 1).await;
        conn.close(0u32.into(), b"done");

        // The client's anchored ML-DSA key, and the server's committee.
        let vote = Pubkey::new_unique();
        let key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap());
        let mut committee = Committee::new(100_000);
        committee
            .insert_anchored(
                client,
                100_000,
                &AnchoredKey {
                    vote_account: vote,
                    level: key.level().as_u8(),
                    commitment: anchor::anchor_commitment(&key, &client, &vote),
                },
                key.level(),
                Arc::new(key.public_key().to_vec()),
            )
            .unwrap();
        let genesis_hash = [5u8; 32];
        handle.set(Some(PeerAttestationConfig {
            genesis_hash,
            identity: server,
            key: None,
            committee,
        }));
        let client_handle = |key: Arc<MlDsaIdentityKeypair>| {
            let h = MlDsaPeerAttestation::default();
            h.set(Some(PeerAttestationConfig {
                genesis_hash,
                identity: client,
                key: Some(key),
                committee: Committee::default(),
            }));
            h
        };

        // Attested: staked, and the transaction after it is delivered alone.
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        assert!(send_client_attestation(&client_handle(key.clone()), &conn, &server).await);
        let mut stream = conn.open_uni().await.unwrap();
        stream.write_all(&[7u8; 200]).await.unwrap();
        stream.finish().unwrap();
        wait_for(|| staked() == 2).await;
        let batch = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch.first().unwrap().meta().size, 200);
        assert_eq!(handle.num_verified.load(Ordering::Relaxed), 1);
        conn.close(0u32.into(), b"done");

        // No attestation (times out): unstaked.
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        wait_for(|| unstaked() == 1).await;
        assert_eq!(staked(), 2);
        conn.close(0u32.into(), b"done");

        // Attested by another ML-DSA key (a quantum attacker holding the
        // Ed25519 key): unstaked.
        let other = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[2; 32]).unwrap());
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        assert!(send_client_attestation(&client_handle(other), &conn, &server).await);
        wait_for(|| unstaked() == 2).await;
        assert_eq!(staked(), 2);
        assert_eq!(handle.num_refused.load(Ordering::Relaxed), 2);
        conn.close(0u32.into(), b"done");

        // Unanchored clients are not asked for one.
        let conn = make_client_endpoint(&server_address, None).await;
        wait_for(|| unstaked() == 3).await;
        assert_eq!(handle.num_refused.load(Ordering::Relaxed), 2);
        conn.close(0u32.into(), b"done");

        // Review 2 S1: an anchored client that is not wired (sends no
        // attestation) has its first stream, a transaction, read as the
        // attestation: refused, unstaked, and that transaction is lost
        // (doc 08 section 5).
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        let mut stream = conn.open_uni().await.unwrap();
        stream.write_all(&[7u8; 200]).await.unwrap();
        stream.finish().unwrap();
        wait_for(|| unstaked() == 4).await;
        assert_eq!(staked(), 2);
        assert_eq!(handle.num_refused.load(Ordering::Relaxed), 3);
        assert!(receiver.recv_timeout(Duration::from_millis(500)).is_err());
        conn.close(0u32.into(), b"done");

        cancel.cancel();
        join_handle.await.unwrap();
    }

    /// MF-2: a staked client anchored on chain whose gossip binding the
    /// server does not hold yet (fresh node, lost bindings file, a forger
    /// delaying the Ed25519-signed binding chunks) gets its stake only once
    /// its attestation can be verified: a forger presenting its Ed25519
    /// certificate without an attestation is unstaked, and so is the honest
    /// client until the binding arrives (fail closed, as gossip, SIGAUDIT
    /// GD5). Once the binding arrives the honest client is staked again
    /// (cold start recovers).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_quic_server_mldsa_unknown_binding_fails_closed() {
        use {
            solana_tls_utils::get_remote_pubkey,
            x1_mldsa_identity::{
                Level, MlDsaIdentityBinding, MlDsaIdentityCache, MlDsaIdentityKeypair, anchor,
                cache::AnchoredKey,
            },
            x1_mldsa_pq::{
                committee::Committee,
                peer_attestation::{
                    MlDsaPeerAttestation, PeerAttestationConfig, quic::send_client_attestation,
                },
            },
        };
        agave_logger::setup();
        let client_keypair = Keypair::new();
        let client = client_keypair.pubkey();
        let staked_nodes = StakedNodes::new(
            Arc::new(HashMap::from([(client, 100_000)])),
            HashMap::<Pubkey, u64>::default(),
        );
        let handle = Arc::new(MlDsaPeerAttestation::default());
        let SpawnTestServerResult {
            join_handle,
            receiver: _receiver,
            server_address,
            stats,
            cancel,
        } = setup_quic_server(
            Some(staked_nodes),
            QuicStreamerConfig {
                mldsa_peer_attestation: Some(handle.clone()),
                ..QuicStreamerConfig::default_for_tests()
            },
            SwQosConfig::default(),
        );
        let staked = || {
            stats
                .connection_added_from_staked_peer
                .load(Ordering::Relaxed)
        };
        let unstaked = || {
            stats
                .connection_added_from_unstaked_peer
                .load(Ordering::Relaxed)
        };
        async fn wait_for(what: impl Fn() -> bool) {
            for _ in 0..100 {
                if what() {
                    return;
                }
                sleep(Duration::from_millis(50)).await;
            }
            panic!("timed out");
        }

        // Learn the server's identity (gate off).
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        let server = get_remote_pubkey(&conn).unwrap();
        wait_for(|| staked() == 1).await;
        conn.close(0u32.into(), b"done");

        // The client's key is anchored on chain; the server's identity
        // cache holds the anchor but not (yet) the client's gossip binding.
        let key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap());
        let vote = Pubkey::new_unique();
        let mut cache = MlDsaIdentityCache::new();
        cache.set_onchain_anchors(HashMap::from([(
            client,
            vec![AnchoredKey {
                vote_account: vote,
                level: key.level().as_u8(),
                commitment: anchor::anchor_commitment(&key, &client, &vote),
            }],
        )]));
        let genesis_hash = [5u8; 32];
        let server_config = |cache: &MlDsaIdentityCache| PeerAttestationConfig {
            genesis_hash,
            identity: server,
            key: None,
            committee: Committee::from_identity_cache([(client, 100_000)], cache),
        };
        handle.set(Some(server_config(&cache)));
        let client_handle = MlDsaPeerAttestation::default();
        client_handle.set(Some(PeerAttestationConfig {
            genesis_hash,
            identity: client,
            key: Some(key.clone()),
            committee: Committee::default(),
        }));

        // The forger: the client's Ed25519 certificate, no attestation.
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        wait_for(|| staked() + unstaked() == 2).await;
        assert_eq!(staked(), 1, "an unattested connection got the stake");
        assert_eq!(unstaked(), 1);
        conn.close(0u32.into(), b"done");

        // The honest client attests, but its key is not known here yet:
        // unstaked too (fail closed).
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        assert!(send_client_attestation(&client_handle, &conn, &server).await);
        wait_for(|| staked() + unstaked() == 3).await;
        assert_eq!(staked(), 1);
        assert_eq!(unstaked(), 2);
        assert!(handle.num_refused.load(Ordering::Relaxed) >= 2);
        conn.close(0u32.into(), b"done");

        // The binding arrives (identity service refresh): verified, staked.
        cache
            .insert(&client, &MlDsaIdentityBinding::new(client, &key, 1))
            .unwrap();
        handle.set(Some(server_config(&cache)));
        let conn = make_client_endpoint(&server_address, Some(&client_keypair)).await;
        assert!(send_client_attestation(&client_handle, &conn, &server).await);
        wait_for(|| staked() == 2).await;
        assert_eq!(handle.num_verified.load(Ordering::Relaxed), 1);
        conn.close(0u32.into(), b"done");

        cancel.cancel();
        join_handle.await.unwrap();
    }
}
