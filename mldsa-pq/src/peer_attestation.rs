//! Gap 8 (`enable_mldsa_peer_attestation`): ML-DSA attestations of QUIC
//! connections, as the validator's QUIC servers and clients use them.
//!
//! After the TLS 1.3 handshake, a client whose ML-DSA identity key is
//! anchored on chain opens one unidirectional stream, writes its
//! [`PeerAttestation`] (role `Client`, its identity, the server's identity,
//! signed over the session's TLS exporter and the genesis hash) and
//! finishes the stream, before anything else. A server that knows the
//! client's identity as anchored (from the on-chain anchors, MF-2:
//! [`Committee::is_anchored`], whether or not its key is known here) reads
//! that first stream, within [`PEER_ATTESTATION_TIMEOUT`], and verifies it; a
//! connection whose attestation is missing or invalid is not given the
//! identity's stake (TPU, TPU-forward: unstaked QoS; TPU-vote and the
//! Votor transport: refused). Peers that are not anchored are unchanged.
//!
//! MF-2: "anchored" is decided from the on-chain anchors, not from the
//! gossip bindings this node holds ([`Committee::is_anchored`]). A staked
//! peer whose anchor is known but whose binding has not arrived (a fresh
//! node, a lost bindings file, a validator that just joined or rotated its
//! key, or a forger delaying the Ed25519-signed binding chunks) must still
//! attest, and its attestation cannot be verified until the binding
//! arrives: its connections get no stake (refused as `key unknown`), the
//! way gossip holds its values since SIGAUDIT GD5. Before, such a peer was
//! not asked for an attestation and kept its stake on its Ed25519
//! certificate alone.
//!
//! The state ([`PeerAttestationConfig`]: gate, genesis hash, own identity
//! and anchored key, committee of anchored peers) is refreshed by the ML-DSA
//! identity service from the root bank and read by every connection through
//! a shared [`MlDsaPeerAttestation`]. `None` means the gate is off: nothing
//! is sent or expected.
//!
//! Phase 3 (`enable_mldsa_server_attestation`, its own gate): the other
//! direction ([`ServerAttestationConfig`]). Right after the handshake, a
//! server whose key is anchored opens one unidirectional stream to each
//! staked client and writes its attestation (role `Server`, its identity,
//! the client's identity, the session's exporter). A client whose own key is
//! anchored, connected to an anchored server, grants that one stream, reads
//! it within [`PEER_ATTESTATION_TIMEOUT`] and verifies it against the
//! server's anchored key **before it sends anything**; without it, it
//! closes the connection. A quantum attacker who forges the server's
//! Ed25519 certificate thus receives no transaction and no vote.

use {
    crate::{
        attestation::{AttestationError, PeerAttestation, PeerRole},
        committee::Committee,
    },
    solana_pubkey::Pubkey,
    std::{
        collections::{HashMap, HashSet},
        net::SocketAddr,
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::Duration,
    },
    x1_mldsa_identity::{Level, MlDsaIdentityKeypair},
};

/// The largest attestation (ML-DSA-87): a server reads no more.
pub const MAX_PEER_ATTESTATION_SIZE: usize = PeerAttestation::encoded_size(Level::MlDsa87);
/// How long a server waits for the attestation of an anchored client.
pub const PEER_ATTESTATION_TIMEOUT: Duration = Duration::from_secs(2);

/// What the QUIC paths need to send and check peer attestations, while
/// `enable_mldsa_peer_attestation` is active.
#[derive(Clone, Debug)]
pub struct PeerAttestationConfig {
    pub genesis_hash: [u8; 32],
    /// This node's identity (the Ed25519 key of its certificates).
    pub identity: Pubkey,
    /// This node's ML-DSA identity key, if it is the one anchored on chain
    /// for `identity`; without it nothing is sent.
    pub key: Option<Arc<MlDsaIdentityKeypair>>,
    /// The anchored peers whose connections must be attested.
    pub committee: Committee,
}

impl PeerAttestationConfig {
    /// Whether a connection from `peer` must carry an attestation: `peer`
    /// is anchored on chain, whether or not its key is known here (MF-2:
    /// fail closed).
    pub fn expects(&self, peer: &Pubkey) -> bool {
        self.committee.is_anchored(peer)
    }

    /// Whether `peer`'s anchored key is known here (its gossip binding
    /// opens its anchor), so its attestations can be verified: a member, or
    /// (review M2) an identity staked in the previous or next epoch
    /// ([`Committee::peer_key`]).
    pub fn knows_key(&self, peer: &Pubkey) -> bool {
        self.committee.peer_key(peer).is_some()
    }

    /// Whether `peer` is a member of this epoch's committee (anchored, key
    /// known, staked this epoch). Repair sessions need it: their grants and
    /// ML-DSA pongs are checked against members only.
    pub fn is_member(&self, peer: &Pubkey) -> bool {
        self.committee.get(peer).is_some()
    }

    /// This node's client attestation of the session with `server` whose
    /// exporter value is `exporter`, if it has an anchored key.
    pub fn client_attestation(&self, server: &Pubkey, exporter: &[u8; 32]) -> Option<Vec<u8>> {
        let key = self.key.as_ref()?;
        Some(
            PeerAttestation::sign(
                key,
                &self.genesis_hash,
                PeerRole::Client,
                self.identity,
                *server,
                exporter,
            )
            .encode(),
        )
    }

    /// Check the client attestation `bytes` received from `client` (the
    /// identity of its certificate) on the session with `exporter`.
    pub fn check_client_attestation(
        &self,
        client: &Pubkey,
        exporter: &[u8; 32],
        bytes: &[u8],
    ) -> Result<(), AttestationError> {
        PeerAttestation::decode(bytes)?.verify(
            &self.genesis_hash,
            PeerRole::Client,
            client,
            &self.identity,
            exporter,
            &self.committee,
        )
    }
}

/// Clients start to require server attestations this many epochs after the
/// epoch `enable_mldsa_server_attestation` activates in (features activate
/// at an epoch's first slot), so that a server whose root lags the client's
/// by up to an epoch (catching up, restarted from an older snapshot)
/// already sends them. Review 3 S2: the first version waited 150 slots,
/// which refused honest servers a minute behind.
pub const SERVER_ATTESTATION_GRACE_EPOCHS: u64 = 1;

/// What the QUIC paths need to send and check server attestations, while
/// `enable_mldsa_server_attestation` is active.
#[derive(Clone, Debug)]
pub struct ServerAttestationConfig {
    pub peer: PeerAttestationConfig,
    /// The clients a server attests to: the staked identities of the
    /// current and the next epoch. A superset of every client that checks
    /// (those are anchored, so staked), so a client is not refused because
    /// the server has not seen its gossip binding yet; and a bound on the
    /// server's signing work (an unstaked client gets nothing).
    pub attested_clients: HashSet<Pubkey>,
    /// Whether this node, as a client, requires the attestations of anchored
    /// servers (false during [`SERVER_ATTESTATION_GRACE_EPOCHS`]).
    pub enforce: bool,
}

impl ServerAttestationConfig {
    /// This node's attestation, as the server of the session with `client`
    /// whose exporter value is `exporter`: if `client` is staked and this
    /// node's key is anchored.
    pub fn server_attestation(&self, client: &Pubkey, exporter: &[u8; 32]) -> Option<Vec<u8>> {
        if !self.attested_clients.contains(client) {
            return None;
        }
        let key = self.peer.key.as_ref()?;
        Some(
            PeerAttestation::sign(
                key,
                &self.peer.genesis_hash,
                PeerRole::Server,
                self.peer.identity,
                *client,
                exporter,
            )
            .encode(),
        )
    }

    /// Whether this node, as a client, must check `server`'s attestation:
    /// past the grace period, this node's key is anchored, so is the
    /// server's, and this node is one of the clients servers attest to (a
    /// staked identity of this epoch or the next): an anchored but unstaked
    /// client gets no attestation from an honest server (review 3 S2).
    pub fn requires_server_attestation(&self, server: &Pubkey) -> bool {
        self.enforce
            && self.peer.key.is_some()
            && self.attested_clients.contains(&self.peer.identity)
            && self.peer.expects(server)
    }

    /// Check the server attestation `bytes` received from `server` (the
    /// identity of its certificate) on the session with `exporter`.
    pub fn check_server_attestation(
        &self,
        server: &Pubkey,
        exporter: &[u8; 32],
        bytes: &[u8],
    ) -> Result<(), AttestationError> {
        PeerAttestation::decode(bytes)?.verify(
            &self.peer.genesis_hash,
            PeerRole::Server,
            server,
            &self.peer.identity,
            exporter,
            &self.peer.committee,
        )
    }
}

/// MF-2: the reason a peer that is anchored on chain, but whose anchored
/// key is not known here, is refused.
pub const REFUSED_KEY_UNKNOWN: &str = "key unknown";
/// MF-2 review N3: `key unknown` refusals are warned at most this often
/// (per process); see [`PeerAttestationOutcome::warn_worthy`].
pub const KEY_UNKNOWN_WARN_INTERVAL_SECS: u64 = 10;

/// The result of waiting for a client's attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerAttestationOutcome {
    /// The gate is off or the client is not anchored: as upstream.
    NotRequired,
    Verified,
    /// Missing (timed out, stream error), malformed or invalid: the
    /// connection does not get the identity's stake.
    Refused(&'static str),
}

impl PeerAttestationOutcome {
    pub fn is_refused(&self) -> bool {
        matches!(self, Self::Refused(_))
    }

    /// MF-2 review N3: whether this refusal is worth a `warn` log. A
    /// `key unknown` refusal repeats with every retry (the Votor client
    /// retries every second) for as long as a binding is missing, so it is
    /// warned at most every [`KEY_UNKNOWN_WARN_INTERVAL_SECS`] per process
    /// (the counters have them all); callers log the rest at `debug`.
    /// Other refusals are always warned.
    pub fn warn_worthy(&self) -> bool {
        use std::sync::atomic::Ordering;
        static LAST_WARN_SECS: AtomicU64 = AtomicU64::new(0);
        if *self != Self::Refused(REFUSED_KEY_UNKNOWN) {
            return self.is_refused();
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let last = LAST_WARN_SECS.load(Ordering::Relaxed);
        now_secs.saturating_sub(last) >= KEY_UNKNOWN_WARN_INTERVAL_SECS
            && LAST_WARN_SECS
                .compare_exchange(last, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

/// The shared peer attestation state of a node.
#[derive(Debug, Default)]
pub struct MlDsaPeerAttestation {
    config: RwLock<Option<Arc<PeerAttestationConfig>>>,
    pub num_sent: AtomicU64,
    pub num_verified: AtomicU64,
    pub num_refused: AtomicU64,
    /// Phase 3: server attestations (`enable_mldsa_server_attestation`).
    server: RwLock<Option<Arc<ServerAttestationConfig>>>,
    pub num_server_sent: AtomicU64,
    pub num_server_verified: AtomicU64,
    pub num_server_refused: AtomicU64,
    /// SIGAUDIT GD7 (`require_mldsa_tpu_identity`): the identity expected at
    /// each TPU address of a staked anchored validator; `None` while the
    /// gate is off.
    expected_identities: RwLock<Option<Arc<HashMap<SocketAddr, Pubkey>>>>,
    /// Connections closed: the certificate named another identity.
    pub num_identity_mismatch: AtomicU64,
    /// MF-2: refusals (counted in `num_refused` / `num_server_refused`
    /// too) of anchored peers whose key is not known here.
    pub num_refused_key_unknown: AtomicU64,
    pub num_server_refused_key_unknown: AtomicU64,
    /// Section 3 item 2 (R2-M3): set while the stake that shows it can
    /// attest (a verified CRDS attestation) is under the readiness
    /// threshold the ML-DSA identity service measures. A refusal is then
    /// counted (in `num_refused` / `num_server_refused` too) and the
    /// connection goes on as upstream (`NotRequired`). Not set (the
    /// default): refusals are enforced.
    readiness_pending: AtomicBool,
    /// Refusals let through while the readiness is pending.
    pub num_not_enforced: AtomicU64,
    pub num_server_not_enforced: AtomicU64,
}

impl MlDsaPeerAttestation {
    /// SIGAUDIT GD7: set the pinned identities, from `(identity, address)`
    /// pairs; `None` while the gate is off. An address claimed by more
    /// than one identity is not pinned (a member cannot make another's
    /// connections fail by advertising its address).
    pub fn set_expected_identities(
        &self,
        pairs: Option<impl IntoIterator<Item = (Pubkey, SocketAddr)>>,
    ) {
        let map = pairs.map(|pairs| {
            let mut map: HashMap<SocketAddr, Option<Pubkey>> = HashMap::new();
            for (identity, addr) in pairs {
                map.entry(addr)
                    .and_modify(|pinned| {
                        if *pinned != Some(identity) {
                            *pinned = None;
                        }
                    })
                    .or_insert(Some(identity));
            }
            Arc::new(
                map.into_iter()
                    .filter_map(|(addr, identity)| Some((addr, identity?)))
                    .collect(),
            )
        });
        *self.expected_identities.write().unwrap() = map;
    }

    /// SIGAUDIT GD7: the identity a connection to `addr` must present, if
    /// pinned.
    pub fn expected_identity(&self, addr: &SocketAddr) -> Option<Pubkey> {
        self.expected_identities
            .read()
            .unwrap()
            .as_ref()?
            .get(addr)
            .copied()
    }

    /// SIGAUDIT GD7: whether a connection to `addr` whose certificate names
    /// `presented` may be used (counts a mismatch).
    pub fn identity_matches(&self, addr: &SocketAddr, presented: Option<&Pubkey>) -> bool {
        let Some(expected) = self.expected_identity(addr) else {
            return true;
        };
        let ok = presented == Some(&expected);
        if !ok {
            self.num_identity_mismatch.fetch_add(1, Ordering::Relaxed);
        }
        ok
    }

    /// Section 3 item 2: whether refusals wait for readiness (see
    /// [`Self::is_readiness_pending`]). Set before [`Self::set`].
    pub fn set_readiness_pending(&self, pending: bool) {
        self.readiness_pending.store(pending, Ordering::Relaxed);
    }

    /// Section 3 item 2: whether a refusal is let through (counted, the
    /// connection served as upstream) because too little stake shows it can
    /// attest.
    pub fn is_readiness_pending(&self) -> bool {
        self.readiness_pending.load(Ordering::Relaxed)
    }

    /// Section 3 item 2: `outcome`, or `NotRequired` for a refusal while the
    /// readiness is pending (counted in `not_enforced`).
    pub fn enforced(
        &self,
        outcome: PeerAttestationOutcome,
        not_enforced: &AtomicU64,
    ) -> PeerAttestationOutcome {
        if outcome.is_refused() && self.is_readiness_pending() {
            not_enforced.fetch_add(1, Ordering::Relaxed);
            return PeerAttestationOutcome::NotRequired;
        }
        outcome
    }

    /// Set the state; `None` while the gate is off.
    pub fn set(&self, config: Option<PeerAttestationConfig>) {
        *self.config.write().unwrap() = config.map(Arc::new);
    }

    /// The current state; `None` while the gate is off.
    pub fn config(&self) -> Option<Arc<PeerAttestationConfig>> {
        self.config.read().unwrap().clone()
    }

    pub fn is_active(&self) -> bool {
        self.config.read().unwrap().is_some()
    }

    /// Set the server attestation state; `None` while
    /// `enable_mldsa_server_attestation` is off.
    pub fn set_server(&self, config: Option<ServerAttestationConfig>) {
        *self.server.write().unwrap() = config.map(Arc::new);
    }

    /// The server attestation state; `None` while its gate is off.
    pub fn server_config(&self) -> Option<Arc<ServerAttestationConfig>> {
        self.server.read().unwrap().clone()
    }

    #[cfg(feature = "quic")]
    fn count(&self, outcome: &PeerAttestationOutcome) {
        use std::sync::atomic::Ordering;
        match outcome {
            PeerAttestationOutcome::NotRequired => {}
            PeerAttestationOutcome::Verified => {
                self.num_verified.fetch_add(1, Ordering::Relaxed);
            }
            PeerAttestationOutcome::Refused(reason) => {
                self.num_refused.fetch_add(1, Ordering::Relaxed);
                if *reason == REFUSED_KEY_UNKNOWN {
                    self.num_refused_key_unknown.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    #[cfg(feature = "quic")]
    fn count_server(&self, outcome: &PeerAttestationOutcome) {
        use std::sync::atomic::Ordering;
        match outcome {
            PeerAttestationOutcome::NotRequired => {}
            PeerAttestationOutcome::Verified => {
                self.num_server_verified.fetch_add(1, Ordering::Relaxed);
            }
            PeerAttestationOutcome::Refused(reason) => {
                self.num_server_refused.fetch_add(1, Ordering::Relaxed);
                if *reason == REFUSED_KEY_UNKNOWN {
                    self.num_server_refused_key_unknown
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

/// The quinn side: exporter, sending and receiving.
#[cfg(feature = "quic")]
pub mod quic {
    use {
        super::*,
        crate::attestation::PEER_EXPORTER_LABEL,
        quinn::{Connection, VarInt},
        std::sync::atomic::Ordering,
        tokio::time::timeout,
    };

    /// The session's exporter value (label [`PEER_EXPORTER_LABEL`], no
    /// context, 32 bytes). Both sides of one session derive the same.
    pub fn exporter(connection: &Connection) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        connection
            .export_keying_material(&mut out, PEER_EXPORTER_LABEL, b"")
            .ok()?;
        Some(out)
    }

    /// Client side, right after the handshake and before any other stream:
    /// send this node's attestation to `server` (the identity of the
    /// server's certificate) if the gate is active and this node's key is
    /// anchored. Returns whether it was sent. Bounded by
    /// [`PEER_ATTESTATION_TIMEOUT`] (a server that grants no stream).
    pub async fn send_client_attestation(
        handle: &MlDsaPeerAttestation,
        connection: &Connection,
        server: &Pubkey,
    ) -> bool {
        let Some(config) = handle.config() else {
            return false;
        };
        if crate::test_hooks::skip_client_attestation() {
            return false;
        }
        let Some(exporter) = exporter(connection) else {
            return false;
        };
        let Some(bytes) = config.client_attestation(server, &exporter) else {
            return false;
        };
        let send = async {
            let mut stream = connection.open_uni().await.ok()?;
            stream.write_all(&bytes).await.ok()?;
            stream.finish().ok()
        };
        let sent = matches!(timeout(PEER_ATTESTATION_TIMEOUT, send).await, Ok(Some(())));
        if sent {
            handle.num_sent.fetch_add(1, Ordering::Relaxed);
        }
        sent
    }

    /// Server side, right after the handshake: if the gate is active and
    /// `client` (the identity of the client's certificate) is anchored,
    /// read the first unidirectional stream (at most
    /// [`MAX_PEER_ATTESTATION_SIZE`] bytes, within
    /// [`PEER_ATTESTATION_TIMEOUT`]) and verify it. `grant_stream`: raise
    /// the connection's unidirectional stream limit to one first (servers
    /// that accept no streams otherwise, such as the Votor transport).
    pub async fn receive_client_attestation(
        handle: &MlDsaPeerAttestation,
        connection: &Connection,
        client: &Pubkey,
        grant_stream: bool,
    ) -> PeerAttestationOutcome {
        let outcome = receive(handle, connection, client, grant_stream).await;
        handle.count(&outcome);
        // Section 3 item 2: the stream was read either way.
        handle.enforced(outcome, &handle.num_not_enforced)
    }

    /// Server side (phase 3), right after the handshake and spawned off the
    /// connection's path: send this node's server attestation to `client`
    /// (the identity of the client's certificate) on one unidirectional
    /// stream, if `enable_mldsa_server_attestation` is active, this node's
    /// key is anchored and the client is staked. Bounded by
    /// [`PEER_ATTESTATION_TIMEOUT`] (a client that grants no stream).
    pub async fn send_server_attestation(
        handle: &MlDsaPeerAttestation,
        connection: &Connection,
        client: &Pubkey,
    ) -> bool {
        let Some(config) = handle.server_config() else {
            return false;
        };
        if !config.attested_clients.contains(client) || config.peer.key.is_none() {
            return false;
        }
        let Some(exporter) = exporter(connection) else {
            return false;
        };
        let Some(bytes) = config.server_attestation(client, &exporter) else {
            return false;
        };
        let send = async {
            let mut stream = connection.open_uni().await.ok()?;
            stream.write_all(&bytes).await.ok()?;
            stream.finish().ok()
        };
        let sent = matches!(timeout(PEER_ATTESTATION_TIMEOUT, send).await, Ok(Some(())));
        if sent {
            handle.num_server_sent.fetch_add(1, Ordering::Relaxed);
        }
        sent
    }

    /// Client side (phase 3), right after the handshake and **before
    /// anything is sent**: if this node must check `server` (see
    /// [`ServerAttestationConfig::requires_server_attestation`]), grant the
    /// server one unidirectional stream, read it (at most
    /// [`MAX_PEER_ATTESTATION_SIZE`] bytes, within
    /// [`PEER_ATTESTATION_TIMEOUT`]) and verify it. On `Refused` the caller
    /// closes the connection and sends nothing.
    pub async fn receive_server_attestation(
        handle: &MlDsaPeerAttestation,
        connection: &Connection,
        server: &Pubkey,
    ) -> PeerAttestationOutcome {
        let outcome = receive_server(handle, connection, server).await;
        handle.count_server(&outcome);
        handle.enforced(outcome, &handle.num_server_not_enforced)
    }

    async fn receive_server(
        handle: &MlDsaPeerAttestation,
        connection: &Connection,
        server: &Pubkey,
    ) -> PeerAttestationOutcome {
        let Some(config) = handle.server_config() else {
            return PeerAttestationOutcome::NotRequired;
        };
        if !config.requires_server_attestation(server) {
            return PeerAttestationOutcome::NotRequired;
        }
        // MF-2: the server is anchored but its key is not known here (its
        // binding has not arrived): its attestation cannot be verified, so
        // send it nothing (the client retries; the binding comes by gossip).
        if !config.peer.knows_key(server) {
            return PeerAttestationOutcome::Refused(REFUSED_KEY_UNKNOWN);
        }
        let Some(exporter) = exporter(connection) else {
            return PeerAttestationOutcome::Refused("exporter");
        };
        // Clients accept no streams otherwise: grant the attestation's.
        connection.set_max_concurrent_uni_streams(VarInt::from_u32(1));
        let read = async {
            let mut stream = connection.accept_uni().await.ok()?;
            stream.read_to_end(MAX_PEER_ATTESTATION_SIZE).await.ok()
        };
        let bytes = timeout(PEER_ATTESTATION_TIMEOUT, read).await;
        connection.set_max_concurrent_uni_streams(VarInt::from_u32(0));
        let Ok(Some(bytes)) = bytes else {
            return PeerAttestationOutcome::Refused("missing");
        };
        match config.check_server_attestation(server, &exporter, &bytes) {
            Ok(()) => PeerAttestationOutcome::Verified,
            Err(AttestationError::Malformed(_)) => PeerAttestationOutcome::Refused("malformed"),
            Err(_) => PeerAttestationOutcome::Refused("invalid"),
        }
    }

    async fn receive(
        handle: &MlDsaPeerAttestation,
        connection: &Connection,
        client: &Pubkey,
        grant_stream: bool,
    ) -> PeerAttestationOutcome {
        let Some(config) = handle.config() else {
            return PeerAttestationOutcome::NotRequired;
        };
        if !config.expects(client) {
            return PeerAttestationOutcome::NotRequired;
        }
        let Some(exporter) = exporter(connection) else {
            return PeerAttestationOutcome::Refused("exporter");
        };
        if grant_stream {
            connection.set_max_concurrent_uni_streams(VarInt::from_u32(1));
        }
        let read = async {
            let mut stream = connection.accept_uni().await.ok()?;
            stream.read_to_end(MAX_PEER_ATTESTATION_SIZE).await.ok()
        };
        let bytes = timeout(PEER_ATTESTATION_TIMEOUT, read).await;
        if grant_stream {
            connection.set_max_concurrent_uni_streams(VarInt::from_u32(0));
        }
        // MF-2: anchored, but its key is not known here (its binding has
        // not arrived): nothing to verify against, so no stake, whether an
        // attestation came or not. The stream was read all the same, so
        // that it is not taken for a transaction.
        if !config.knows_key(client) {
            return PeerAttestationOutcome::Refused(REFUSED_KEY_UNKNOWN);
        }
        let Ok(Some(bytes)) = bytes else {
            return PeerAttestationOutcome::Refused("missing");
        };
        match config.check_client_attestation(client, &exporter, &bytes) {
            Ok(()) => PeerAttestationOutcome::Verified,
            Err(AttestationError::Malformed(_)) => PeerAttestationOutcome::Refused("malformed"),
            Err(_) => PeerAttestationOutcome::Refused("invalid"),
        }
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::committee::tests::make_committee};

    const G: [u8; 32] = [0x6e; 32];

    /// Section 3 item 2: while the readiness is pending a refusal is let
    /// through (counted), other outcomes are unchanged; by default, and
    /// once ready, refusals are enforced.
    #[test]
    fn refusals_wait_for_readiness() {
        let handle = MlDsaPeerAttestation::default();
        let refused = PeerAttestationOutcome::Refused("missing");
        assert!(!handle.is_readiness_pending());
        assert_eq!(
            handle.enforced(refused.clone(), &handle.num_not_enforced),
            refused
        );
        handle.set_readiness_pending(true);
        for counter in [&handle.num_not_enforced, &handle.num_server_not_enforced] {
            assert_eq!(
                handle.enforced(refused.clone(), counter),
                PeerAttestationOutcome::NotRequired
            );
            assert_eq!(
                handle.enforced(PeerAttestationOutcome::Verified, counter),
                PeerAttestationOutcome::Verified
            );
        }
        assert_eq!(handle.num_not_enforced.load(Ordering::Relaxed), 1);
        assert_eq!(handle.num_server_not_enforced.load(Ordering::Relaxed), 1);
        handle.set_readiness_pending(false);
        assert_eq!(
            handle.enforced(refused.clone(), &handle.num_not_enforced),
            refused
        );
    }

    /// SIGAUDIT GD7: a pinned address takes only its identity; an address
    /// two identities claim, or an unknown one, is not pinned; the gate
    /// off pins nothing.
    #[test]
    fn expected_identities_pin_tpu_addresses() {
        let handle = MlDsaPeerAttestation::default();
        let (a, b, c) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let addr = |port| SocketAddr::from(([10, 0, 0, 1], port));
        handle.set_expected_identities(Some([
            (a, addr(1)),
            (a, addr(2)),
            (b, addr(3)),
            (c, addr(3)),
            (a, addr(1)),
        ]));
        assert_eq!(handle.expected_identity(&addr(1)), Some(a));
        assert!(handle.identity_matches(&addr(1), Some(&a)));
        assert!(handle.identity_matches(&addr(2), Some(&a)));
        assert!(!handle.identity_matches(&addr(1), Some(&b)));
        assert!(!handle.identity_matches(&addr(1), None));
        assert_eq!(handle.num_identity_mismatch.load(Ordering::Relaxed), 2);
        // Claimed by two identities: not pinned.
        assert_eq!(handle.expected_identity(&addr(3)), None);
        assert!(handle.identity_matches(&addr(3), Some(&b)));
        assert!(handle.identity_matches(&addr(4), Some(&c)));
        handle.set_expected_identities(None::<Vec<(Pubkey, SocketAddr)>>);
        assert!(handle.identity_matches(&addr(1), Some(&b)));
    }

    #[test]
    fn config_signs_and_checks_client_attestations() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 10]);
        let (server, _) = keys.pop().unwrap();
        let (client, client_key) = keys.pop().unwrap();
        let (client, server) = (&client, &server);
        let session = [3u8; 32];
        let client_config = PeerAttestationConfig {
            genesis_hash: G,
            identity: *client,
            key: Some(Arc::new(client_key)),
            committee: committee.clone(),
        };
        let server_config = PeerAttestationConfig {
            genesis_hash: G,
            identity: *server,
            key: None,
            committee,
        };
        assert!(server_config.expects(client));
        assert!(!server_config.expects(&Pubkey::new_unique()));
        // No anchored key: nothing to send.
        assert_eq!(server_config.client_attestation(client, &session), None);
        let bytes = client_config.client_attestation(server, &session).unwrap();
        assert_eq!(bytes.len(), 2487);
        assert!(bytes.len() <= MAX_PEER_ATTESTATION_SIZE);
        assert_eq!(MAX_PEER_ATTESTATION_SIZE, 4694);
        server_config
            .check_client_attestation(client, &session, &bytes)
            .unwrap();
        // Another session (a man in the middle), another claimed client,
        // another cluster, truncated: refused.
        assert!(
            server_config
                .check_client_attestation(client, &[4; 32], &bytes)
                .is_err()
        );
        assert!(
            server_config
                .check_client_attestation(server, &session, &bytes)
                .is_err()
        );
        let other_cluster = PeerAttestationConfig {
            genesis_hash: [1; 32],
            ..server_config.clone()
        };
        assert!(
            other_cluster
                .check_client_attestation(client, &session, &bytes)
                .is_err()
        );
        assert_eq!(
            server_config.check_client_attestation(client, &session, &bytes[..100]),
            Err(AttestationError::Malformed("length"))
        );
        // Decode round trip.
        assert_eq!(
            PeerAttestation::decode(&bytes).unwrap().encode(),
            bytes.to_vec()
        );
    }

    #[test]
    fn server_attestations_signed_for_staked_clients_and_checked() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 10]);
        let (server, server_key) = keys.pop().unwrap();
        let (client, client_key) = keys.pop().unwrap();
        let session = [9u8; 32];
        let config = |identity: Pubkey, key, enforce| ServerAttestationConfig {
            peer: PeerAttestationConfig {
                genesis_hash: G,
                identity,
                key,
                committee: committee.clone(),
            },
            attested_clients: HashSet::from([client, server]),
            enforce,
        };
        let server_config = config(server, Some(Arc::new(server_key)), true);
        let client_config = config(client, Some(Arc::new(client_key)), true);
        // Signed for a staked client only.
        assert_eq!(
            server_config.server_attestation(&Pubkey::new_unique(), &session),
            None
        );
        let bytes = server_config.server_attestation(&client, &session).unwrap();
        assert_eq!(bytes.len(), 2487);
        assert!(client_config.requires_server_attestation(&server));
        client_config
            .check_server_attestation(&server, &session, &bytes)
            .unwrap();
        // Another session, another server, a client attestation in its place,
        // another cluster: refused.
        assert!(
            client_config
                .check_server_attestation(&server, &[1; 32], &bytes)
                .is_err()
        );
        assert!(
            client_config
                .check_server_attestation(&client, &session, &bytes)
                .is_err()
        );
        let client_attestation = client_config
            .peer
            .client_attestation(&server, &session)
            .unwrap();
        assert!(
            server_config
                .check_server_attestation(&client, &session, &client_attestation)
                .is_err()
        );
        let mut other_cluster = client_config.clone();
        other_cluster.peer.genesis_hash = [2; 32];
        assert!(
            other_cluster
                .check_server_attestation(&server, &session, &bytes)
                .is_err()
        );
        // Not required: during the grace period, of an unanchored server, by
        // a client without an anchored key, or by an anchored client that is
        // not staked (honest servers do not attest to it, review 3 S2).
        assert!(
            !config(client, client_config.peer.key.clone(), false)
                .requires_server_attestation(&server)
        );
        assert!(!client_config.requires_server_attestation(&Pubkey::new_unique()));
        assert!(!config(client, None, true).requires_server_attestation(&server));
        let mut unstaked = client_config.clone();
        unstaked.attested_clients.remove(&client);
        assert!(!unstaked.requires_server_attestation(&server));
        assert!(client_config.requires_server_attestation(&server));
        // An unanchored server signs nothing.
        assert_eq!(
            config(server, None, true).server_attestation(&client, &session),
            None
        );
    }

    /// MF-2: a staked validator anchored on chain whose gossip binding has
    /// not arrived here (fresh node, lost bindings file, a forger delaying
    /// the Ed25519-signed binding chunks) must still attest: a server
    /// expects its attestation (and cannot verify one, so the connection
    /// gets no stake), and a client requires its server attestation (and
    /// refuses the server). Once the binding arrives the honest peer is
    /// verified (cold start recovers). Unanchored peers are unchanged.
    #[test]
    fn mf2_unknown_binding_of_anchored_peer_fails_closed() {
        use crate::committee::tests::anchored_cache;
        let key = |seed: u8| {
            Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap())
        };
        let (server, client, unanchored) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (server_key, client_key) = (key(1), key(2));
        let stakes = [(server, 10), (client, 10), (unanchored, 10)];
        let session = [5u8; 32];
        let config = |identity, key: &Arc<MlDsaIdentityKeypair>, bound: bool| {
            let cache =
                anchored_cache(&[(server, &*server_key, bound), (client, &*client_key, bound)]);
            ServerAttestationConfig {
                peer: PeerAttestationConfig {
                    genesis_hash: G,
                    identity,
                    key: Some(key.clone()),
                    committee: Committee::from_identity_cache(stakes, &cache),
                },
                attested_clients: HashSet::from([server, client, unanchored]),
                enforce: true,
            }
        };
        // The peers' bindings are unknown here.
        let server_config = config(server, &server_key, false);
        let client_config = config(client, &client_key, false);
        // Server side: the anchored client must attest ...
        assert!(server_config.peer.expects(&client));
        assert!(!server_config.peer.expects(&unanchored));
        // ... and even its genuine attestation cannot be verified yet.
        let bytes = config(client, &client_key, true)
            .peer
            .client_attestation(&server, &session)
            .unwrap();
        assert!(
            server_config
                .peer
                .check_client_attestation(&client, &session, &bytes)
                .is_err()
        );
        // Client side: the anchored server's attestation is required.
        assert!(client_config.requires_server_attestation(&server));
        assert!(!client_config.requires_server_attestation(&unanchored));
        // Cold start: once the bindings have arrived, honest peers verify.
        let server_config = config(server, &server_key, true);
        let client_config = config(client, &client_key, true);
        assert!(server_config.peer.expects(&client));
        server_config
            .peer
            .check_client_attestation(&client, &session, &bytes)
            .unwrap();
        let bytes = server_config.server_attestation(&client, &session).unwrap();
        client_config
            .check_server_attestation(&server, &session, &bytes)
            .unwrap();
    }

    #[test]
    fn handle_is_off_by_default() {
        let handle = MlDsaPeerAttestation::default();
        assert!(!handle.is_active());
        let (committee, keys) = make_committee(Level::MlDsa87, &[1]);
        handle.set(Some(PeerAttestationConfig {
            genesis_hash: G,
            identity: keys[0].0,
            key: None,
            committee,
        }));
        assert!(handle.is_active());
        handle.set(None);
        assert!(handle.config().is_none());
        assert!(handle.server_config().is_none());
    }
}
