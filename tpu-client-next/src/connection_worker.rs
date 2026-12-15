//! This module defines [`ConnectionWorker`] which encapsulates the functionality
//! needed to handle one connection within the scope of task.

use {
    super::SendTransactionStats,
    crate::{
        QuicError, WireTransaction,
        logging::{debug, error, trace, warn},
        quic_networking::send_data_over_stream,
        send_transaction_stats::record_error,
    },
    quinn::{ConnectError, Connection, ConnectionError, Endpoint, VarInt, WriteError},
    solana_clock::DEFAULT_MS_PER_SLOT,
    solana_leader_schedule::NUM_CONSECUTIVE_LEADER_SLOTS,
    solana_measure::measure::Measure,
    solana_streamer::nonblocking::quic::STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT,
    solana_tls_utils::{get_remote_pubkey, socket_addr_to_quic_server_name},
    std::{
        net::SocketAddr,
        sync::{Arc, atomic::Ordering},
    },
    tokio::{
        sync::mpsc,
        time::{Duration, sleep, timeout},
    },
    tokio_util::sync::CancellationToken,
    x1_mldsa_pq::peer_attestation::{
        MlDsaPeerAttestation,
        quic::{receive_server_attestation, send_client_attestation},
    },
};

/// The maximum connection handshake timeout for QUIC connections.
/// This is set to 2 seconds, which was the earlier shorter connection idle timeout
/// which was also used by QUINN to timeout connection handshake.
pub(crate) const DEFAULT_MAX_CONNECTION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Interval between retry attempts for creating a new connection. This value is
/// a best-effort estimate, based on current network conditions.
const RETRY_SLEEP_INTERVAL: Duration =
    Duration::from_millis(NUM_CONSECUTIVE_LEADER_SLOTS.get() as u64 * DEFAULT_MS_PER_SLOT);

/// How many times a transaction is resent after the server stopped its stream
/// with [`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`].
const MAX_LARGE_TRANSACTION_LIMIT_RESENDS: usize = 5;

/// Back-off before the first resend of a transaction stopped with
/// [`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`]; doubled for every further
/// resend (10, 20, 40, 80, 160 ms). The server frees its large-transaction
/// slots once sigverify hands the packets on, so a short wait is enough.
const LARGE_TRANSACTION_LIMIT_BACKOFF: Duration = Duration::from_millis(10);

/// Most resends a worker holds at once, waiting out their back-off or queued
/// to be sent. Further stopped transactions are dropped and counted in
/// `large_transaction_limit_dropped`, so a server that stops every large
/// stream cannot make the worker's memory grow.
const MAX_PENDING_LARGE_TRANSACTION_RESENDS: usize = 64;

/// A transaction to send again on this worker's connection.
struct Resend {
    transaction: WireTransaction,
    /// Number of resends already made for this transaction (1 for the first).
    attempt: usize,
}

/// Whether a stream stop code is the server's large-transaction in-flight
/// limit: back-pressure on a healthy connection, not a connection error.
fn is_large_transaction_limit(code: VarInt) -> bool {
    code == VarInt::from_u32(STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT)
}

/// Handles one [`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`] stop of
/// `transaction` after `attempt` resends: reserves a place in the bounded
/// resend queue, then waits the back-off and queues the transaction for
/// another send on the same connection. The transaction is dropped once
/// [`MAX_LARGE_TRANSACTION_LIMIT_RESENDS`] resends were stopped too, or when
/// [`MAX_PENDING_LARGE_TRANSACTION_RESENDS`] resends are already pending.
fn schedule_large_transaction_resend(
    transaction: WireTransaction,
    attempt: usize,
    resend_sender: &mpsc::Sender<Resend>,
    stats: &SendTransactionStats,
) {
    stats
        .large_transaction_limit_stopped
        .fetch_add(1, Ordering::Relaxed);
    if attempt >= MAX_LARGE_TRANSACTION_LIMIT_RESENDS {
        stats
            .large_transaction_limit_dropped
            .fetch_add(1, Ordering::Relaxed);
        debug!("Large transaction stopped {attempt} times, dropping it");
        return;
    }
    // The permit holds a place in the channel during the back-off, so
    // sleeping and queued resends together stay within the bound.
    let Ok(permit) = resend_sender.clone().try_reserve_owned() else {
        stats
            .large_transaction_limit_dropped
            .fetch_add(1, Ordering::Relaxed);
        debug!("Resend queue full (or worker gone), dropping a stopped large transaction");
        return;
    };
    let backoff = LARGE_TRANSACTION_LIMIT_BACKOFF.saturating_mul(1u32 << attempt.min(16));
    tokio::spawn(async move {
        sleep(backoff).await;
        // Dropped with the transaction if the worker is gone.
        permit.send(Resend {
            transaction,
            attempt: attempt.saturating_add(1),
        });
    });
}

/// Resends that have reserved a place in the resend queue and not been taken
/// by the worker yet: waiting out their back-off, or queued.
fn pending_resends(resend_sender: &mpsc::Sender<Resend>) -> usize {
    resend_sender
        .max_capacity()
        .saturating_sub(resend_sender.capacity())
}

/// [`ConnectionState`] represents the current state of a quic connection.
///
/// It tracks the lifecycle of connection from initial setup to closing phase.
/// The transition function between states is defined in `ConnectionWorker`
/// implementation.
enum ConnectionState {
    NotSetup,
    Active(Connection),
    Retry(usize),
    Closing,
}

impl Drop for ConnectionState {
    /// When [`ConnectionState`] is dropped, underlying connection is closed
    /// which means that there is no guarantee that the open streams will
    /// finish.
    fn drop(&mut self) {
        if let Self::Active(connection) = self {
            debug!(
                "Close connection with {:?}, stats: {:?}. All pending streams will be dropped.",
                connection.remote_address(),
                connection.stats()
            );
            connection.close(0u32.into(), b"done");
        }
    }
}

/// [`ConnectionWorker`] holds connection to the validator with address `peer`.
///
/// The worker proactively monitors connection health while processing
/// transactions, detecting connection closures immediately rather than waiting
/// for send failures.
/// If connection has been closed, [`ConnectionWorker`] tries to reconnect
/// `max_reconnect_attempts` times. If connection is in `Active` state, it sends
/// transactions received from `transaction_receiver`. Additionally, it
/// accumulates statistics about connections and streams failures.
pub(crate) struct ConnectionWorker {
    endpoint: Endpoint,
    peer: SocketAddr,
    transaction_receiver: mpsc::Receiver<WireTransaction>,
    connection: ConnectionState,
    last_congestion_events: u64,
    max_reconnect_attempts: usize,
    send_transaction_stats: Arc<SendTransactionStats>,
    handshake_timeout: Duration,
    cancel: CancellationToken,
    /// Transactions the server stopped with
    /// [`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`], queued for another send
    /// once their back-off has passed.
    resend_sender: mpsc::Sender<Resend>,
    resend_receiver: mpsc::Receiver<Resend>,
    /// X1 gap 8: the node's ML-DSA peer attestation state; with an anchored
    /// key, each new connection first carries this node's client attestation.
    mldsa_peer_attestation: Option<Arc<MlDsaPeerAttestation>>,
}

impl Drop for ConnectionWorker {
    /// Resends still pending when the worker goes away are lost with it;
    /// count them as dropped.
    fn drop(&mut self) {
        let pending = pending_resends(&self.resend_sender);
        if pending > 0 {
            self.send_transaction_stats
                .large_transaction_limit_dropped
                .fetch_add(pending as u64, Ordering::Relaxed);
        }
    }
}

impl ConnectionWorker {
    /// Constructs a [`ConnectionWorker`].
    ///
    /// [`ConnectionWorker`] maintains a connection to a `peer` and processes
    /// transactions from `transaction_receiver`. The `max_reconnect_attempts`
    /// parameter controls how many times the worker will attempt to reconnect
    /// in case of connection failure. Returns the created `ConnectionWorker`
    /// along with a cancellation token that can be used by the caller to stop
    /// the worker.
    pub fn new(
        endpoint: Endpoint,
        peer: SocketAddr,
        transaction_receiver: mpsc::Receiver<WireTransaction>,
        max_reconnect_attempts: usize,
        send_transaction_stats: Arc<SendTransactionStats>,
        handshake_timeout: Duration,
    ) -> (Self, CancellationToken) {
        let cancel = CancellationToken::new();
        let (resend_sender, resend_receiver) = mpsc::channel(MAX_PENDING_LARGE_TRANSACTION_RESENDS);
        let this = Self {
            endpoint,
            peer,
            transaction_receiver,
            connection: ConnectionState::NotSetup,
            last_congestion_events: 0,
            max_reconnect_attempts,
            send_transaction_stats,
            handshake_timeout,
            cancel: cancel.clone(),
            resend_sender,
            resend_receiver,
            mldsa_peer_attestation: None,
        };

        (this, cancel)
    }

    /// X1 gap 8: attest new connections with the node's ML-DSA key.
    pub(crate) fn set_mldsa_peer_attestation(
        &mut self,
        mldsa_peer_attestation: Option<Arc<MlDsaPeerAttestation>>,
    ) {
        self.mldsa_peer_attestation = mldsa_peer_attestation;
    }

    /// Starts the main loop of the [`ConnectionWorker`].
    ///
    /// This method manages the connection to the peer and handles state
    /// transitions. It runs indefinitely until the connection is closed or an
    /// unrecoverable error occurs. The worker monitors both incoming transactions
    /// and connection health simultaneously when in the Active state.
    pub async fn run(&mut self) {
        let cancel = self.cancel.clone();

        let main_loop = async move {
            loop {
                match &self.connection {
                    ConnectionState::Closing => {
                        break;
                    }
                    ConnectionState::NotSetup => {
                        self.create_connection(0).await;
                    }
                    ConnectionState::Active(connection) => {
                        tokio::select! {
                            // Process incoming transactions
                            transaction = self.transaction_receiver.recv() => {
                                match transaction {
                                    Some(transaction) => {
                                        self
                                            .send_transaction(connection.clone(), transaction, 0)
                                            .await;
                                    }
                                    None => {
                                        debug!(
                                            "Transaction sender has been dropped for peer: {}",
                                            self.peer
                                        );
                                        self.connection = ConnectionState::Closing;
                                        continue;
                                    }
                                }
                            }

                            // Resend transactions the server stopped with the
                            // large-transaction limit (back-pressure).
                            Some(resend) = self.resend_receiver.recv() => {
                                self
                                    .send_transaction(
                                        connection.clone(),
                                        resend.transaction,
                                        resend.attempt,
                                    )
                                    .await;
                            }

                            // Monitor connection health proactively
                            close_reason = connection.closed() => {
                                self.handle_connection_closed(close_reason);
                                continue;
                            }
                        }
                    }
                    ConnectionState::Retry(num_reconnects) => {
                        if *num_reconnects > self.max_reconnect_attempts {
                            error!(
                                "Failed to establish connection to {}: reached max reconnect \
                                 attempts",
                                self.peer
                            );
                            self.connection = ConnectionState::Closing;
                            continue;
                        }
                        sleep(RETRY_SLEEP_INTERVAL).await;
                        self.reconnect(*num_reconnects).await;
                    }
                }
            }
        };

        tokio::select! {
            () = main_loop => (),
            () = cancel.cancelled() => (),
        }
        // Cancel it additionally here so that in WorkerInfo we can check if
        // this worker is active.
        cancel.cancel();
    }

    /// Handles connection closure events detected by the connection monitor.
    ///
    /// This method logs the close reason with appropriate severity based on
    /// the type of closure, records statistics, and determines whether to
    /// attempt reconnection based on the error type.
    fn handle_connection_closed(&mut self, close_reason: ConnectionError) {
        match &close_reason {
            ConnectionError::ConnectionClosed(close) => {
                debug!(
                    "Connection to {} closed by peer: code={} reason={:?}",
                    self.peer,
                    close.error_code,
                    String::from_utf8_lossy(&close.reason)
                );
            }
            ConnectionError::ApplicationClosed(close) => {
                debug!(
                    "Connection to {} closed by application: code={} reason={:?}",
                    self.peer,
                    close.error_code,
                    String::from_utf8_lossy(&close.reason)
                );
            }
            ConnectionError::LocallyClosed => {
                debug!("Connection to {} closed locally", self.peer);
            }
            ConnectionError::TimedOut => {
                warn!("Connection to {} timed out", self.peer);
            }
            ConnectionError::Reset => {
                warn!("Connection to {} reset", self.peer);
            }
            ConnectionError::TransportError(e) => {
                warn!(
                    "Connection to {} encountered transport error: {}",
                    self.peer, e
                );
            }
            ConnectionError::VersionMismatch => {
                error!("Connection to {} failed: version mismatch", self.peer);
            }
            ConnectionError::CidsExhausted => {
                warn!(
                    "Connection to {} closed: connection IDs exhausted",
                    self.peer
                );
            }
        }

        record_error(close_reason.clone().into(), &self.send_transaction_stats);

        // Determine next state based on close reason
        // Fatal errors transition to Closing, recoverable errors transition to Retry
        self.connection = match close_reason {
            ConnectionError::VersionMismatch | ConnectionError::LocallyClosed => {
                ConnectionState::Closing
            }
            _ => ConnectionState::Retry(1),
        };
    }

    /// Sends a transaction using the provided `connection`.
    ///
    /// `attempt` is the number of times this transaction was already resent
    /// after a [`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`] stop.
    ///
    /// A stream the server stops with
    /// [`STREAM_STOP_CODE_LARGE_TRANSACTION_LIMIT`] is back-pressure: the
    /// connection is kept and the transaction is resent after a back-off (see
    /// [`schedule_large_transaction_resend`]).
    ///
    /// The client only learns of the stop while the write is still in
    /// progress, i.e. for a transaction larger than the server's stream
    /// receive window (4,096 bytes on validators). A transaction that fits in
    /// the window is written, finished and acknowledged by the transport
    /// before the server reads far enough to stop it; QUIC then drops the
    /// stream's send state and the later STOP_SENDING is not reported.
    ///
    /// In case of any other error, it doesn't retry to send the same
    /// transaction again but transitions to retry state.
    async fn send_transaction(
        &mut self,
        connection: Connection,
        transaction: WireTransaction,
        attempt: usize,
    ) {
        let mut measure_send = Measure::start("send transaction");
        // `WireTransaction` is `Bytes`: the clone kept for a resend is cheap.
        let result = send_data_over_stream(&connection, transaction.clone()).await;

        if let Err(error) = result {
            if let QuicError::StreamWrite(WriteError::Stopped(code)) = &error
                && is_large_transaction_limit(*code)
            {
                debug!(
                    "{} is at its large-transaction limit, resending later",
                    self.peer
                );
                schedule_large_transaction_resend(
                    transaction,
                    attempt,
                    &self.resend_sender,
                    &self.send_transaction_stats,
                );
                return;
            }
            trace!(
                "Failed to send transaction to {} over stream with error: {error}",
                self.peer
            );
            record_error(error, &self.send_transaction_stats);
            self.connection = ConnectionState::Retry(1);
            // Exit early since connection is likely broken
            return;
        } else {
            let events = connection.stats().path.congestion_events;
            self.send_transaction_stats
                .transport_congestion_events
                .fetch_add(
                    events.saturating_sub(self.last_congestion_events),
                    Ordering::Relaxed,
                );
            self.last_congestion_events = events;

            self.send_transaction_stats
                .successfully_sent
                .fetch_add(1, Ordering::Relaxed);
        }
        measure_send.stop();
        debug!(
            "Time to send transaction to {}: {} us",
            self.peer,
            measure_send.as_us()
        );
    }

    /// Attempts to create a new connection to the specified `peer` address.
    ///
    /// If the connection is successful, the state is updated to `Active`.
    ///
    /// If an error occurs, the state may transition to `Retry` or `Closing`,
    /// depending on the nature of the error.
    async fn create_connection(&mut self, retries_attempt: usize) {
        let server_name = socket_addr_to_quic_server_name(self.peer);
        let connecting = self.endpoint.connect(self.peer, &server_name);
        match connecting {
            Ok(connecting) => {
                let mut measure_connection = Measure::start("establish connection");
                let res = timeout(self.handshake_timeout, connecting).await;
                measure_connection.stop();
                debug!(
                    "Establishing connection with {} took: {} us",
                    self.peer,
                    measure_connection.as_us()
                );
                match res {
                    Ok(Ok(connection)) => {
                        // X1 SIGAUDIT GD7 (`require_mldsa_tpu_identity`): at
                        // an anchored validator's TPU address, only its
                        // identity (whose ML-DSA server attestation is then
                        // checked below) is accepted.
                        if let Some(handle) = &self.mldsa_peer_attestation
                            && !handle.identity_matches(
                                &self.peer,
                                get_remote_pubkey(&connection).as_ref(),
                            )
                        {
                            // Review 16 nit 7: retries repeat this; warn at
                            // most every ten seconds per process (the count
                            // is `num_identity_mismatch`).
                            static LAST_WARN_SECS: std::sync::atomic::AtomicU64 =
                                std::sync::atomic::AtomicU64::new(0);
                            let now_secs = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs());
                            let last = LAST_WARN_SECS.load(std::sync::atomic::Ordering::Relaxed);
                            if now_secs.saturating_sub(last) >= 10
                                && LAST_WARN_SECS
                                    .compare_exchange(
                                        last,
                                        now_secs,
                                        std::sync::atomic::Ordering::Relaxed,
                                        std::sync::atomic::Ordering::Relaxed,
                                    )
                                    .is_ok()
                            {
                                warn!(
                                    "{} presented another identity than the anchored validator \
                                     advertising this address: refused (further mismatches for 10 \
                                     s not logged)",
                                    self.peer
                                );
                            } else {
                                debug!(
                                    "{} presented another identity than the anchored validator \
                                     advertising this address: refused",
                                    self.peer
                                );
                            }
                            connection.close(0u32.into(), b"x1_identity_mismatch");
                            self.connection =
                                ConnectionState::Retry(retries_attempt.saturating_add(1));
                            return;
                        }
                        // X1 gap 8: this node's attestation goes on the first
                        // stream, and an anchored leader's ML-DSA attestation
                        // of this session is checked, both before any
                        // transaction. They run together (review 3 nit): the
                        // server's wait for ours started at the handshake and
                        // must not also wait out ours for the server's.
                        if let Some(handle) = &self.mldsa_peer_attestation
                            && let Some(server) = get_remote_pubkey(&connection)
                        {
                            let (sent, outcome) = tokio::join!(
                                send_client_attestation(handle, &connection, &server),
                                receive_server_attestation(handle, &connection, &server),
                            );
                            if outcome.is_refused() {
                                // MF-2 review N3: `key unknown` repeats with
                                // every retry.
                                if outcome.warn_worthy() {
                                    warn!(
                                        "ML-DSA server attestation of {} ({server}) refused: \
                                         {outcome:?}",
                                        self.peer
                                    );
                                } else {
                                    debug!(
                                        "ML-DSA server attestation of {} ({server}) refused: \
                                         {outcome:?}",
                                        self.peer
                                    );
                                }
                                connection.close(0u32.into(), b"x1_server_attestation");
                                self.connection =
                                    ConnectionState::Retry(retries_attempt.saturating_add(1));
                                return;
                            }
                            if !sent && handle.is_active() {
                                debug!("ML-DSA peer attestation not sent to {}", self.peer);
                            }
                        }
                        self.last_congestion_events = 0;
                        self.connection = ConnectionState::Active(connection);
                    }
                    Ok(Err(err)) => {
                        warn!("Connection error {}: {}", self.peer, err);
                        record_error(err.into(), &self.send_transaction_stats);
                        self.connection = ConnectionState::Retry(retries_attempt.saturating_add(1));
                    }
                    Err(_) => {
                        debug!(
                            "Connection to {} timed out after {:?}",
                            self.peer, self.handshake_timeout
                        );
                        record_error(QuicError::HandshakeTimeout, &self.send_transaction_stats);
                        self.connection = ConnectionState::Retry(retries_attempt.saturating_add(1));
                    }
                }
            }
            Err(connecting_error) => {
                record_error(
                    connecting_error.clone().into(),
                    &self.send_transaction_stats,
                );
                match connecting_error {
                    ConnectError::EndpointStopping => {
                        debug!(
                            "Endpoint stopping, exit connection worker for peer: {}",
                            self.peer
                        );
                        self.connection = ConnectionState::Closing;
                    }
                    ConnectError::InvalidRemoteAddress(_) => {
                        warn!(
                            "Invalid remote address for peer: {}, attempt: {}",
                            self.peer, retries_attempt
                        );
                        self.connection = ConnectionState::Closing;
                    }
                    e => {
                        error!(
                            "Unexpected error has happened while trying to create connection to \
                             {}: {e}",
                            self.peer
                        );
                        self.connection = ConnectionState::Closing;
                    }
                }
            }
        }
    }

    /// Attempts to reconnect to the peer after a connection failure.
    async fn reconnect(&mut self, num_reconnects: usize) {
        debug!(
            "Trying to reconnect to {}. Reopen connection, 0rtt is not implemented yet.",
            self.peer
        );
        // We can reconnect using 0rtt, but not a priority for now. Check if we
        // need to call config.enable_0rtt() on the client side and where
        // session tickets are stored.
        self.create_connection(num_reconnects).await;
    }
}

#[cfg(test)]
mod tests {
    use {super::*, bytes::Bytes};

    #[tokio::test]
    async fn test_large_transaction_resend_queue_is_bounded() {
        let stats = SendTransactionStats::default();
        let (sender, mut receiver) = mpsc::channel(2);
        let transaction: WireTransaction = Bytes::from(vec![7u8; 5_000]);

        // Two resends fit; the third finds the queue full and is dropped.
        for _ in 0..3 {
            schedule_large_transaction_resend(transaction.clone(), 0, &sender, &stats);
        }
        assert_eq!(pending_resends(&sender), 2);
        assert_eq!(
            stats
                .large_transaction_limit_stopped
                .load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            stats
                .large_transaction_limit_dropped
                .load(Ordering::Relaxed),
            1
        );

        for _ in 0..2 {
            let resend = timeout(Duration::from_secs(5), receiver.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resend.attempt, 1);
            assert_eq!(resend.transaction, transaction);
        }
        assert!(receiver.try_recv().is_err());

        // Places free up once the queued resends are taken.
        assert_eq!(pending_resends(&sender), 0);
        schedule_large_transaction_resend(transaction.clone(), 1, &sender, &stats);
        // Reserved during the back-off: pending, and lost if the worker ends.
        assert_eq!(pending_resends(&sender), 1);
        let resend = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resend.attempt, 2);
        assert_eq!(pending_resends(&sender), 0);
        assert_eq!(
            stats
                .large_transaction_limit_dropped
                .load(Ordering::Relaxed),
            1
        );

        // After the last allowed resend the transaction is dropped.
        schedule_large_transaction_resend(
            transaction,
            MAX_LARGE_TRANSACTION_LIMIT_RESENDS,
            &sender,
            &stats,
        );
        assert_eq!(
            stats
                .large_transaction_limit_stopped
                .load(Ordering::Relaxed),
            5
        );
        assert_eq!(
            stats
                .large_transaction_limit_dropped
                .load(Ordering::Relaxed),
            2
        );
        assert!(receiver.try_recv().is_err());
    }
}
