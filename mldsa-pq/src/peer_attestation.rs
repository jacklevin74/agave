//! Gap 8 (`enable_mldsa_peer_attestation`): ML-DSA attestations of QUIC
//! connections, as the validator's QUIC servers and clients use them.
//!
//! After the TLS 1.3 handshake, a client whose ML-DSA identity key is
//! anchored on chain opens one unidirectional stream, writes its
//! [`PeerAttestation`] (role `Client`, its identity, the server's identity,
//! signed over the session's TLS exporter and the genesis hash) and
//! finishes the stream, before anything else. A server that knows the
//! client's identity as anchored (a member of the committee) reads that
//! first stream, within [`PEER_ATTESTATION_TIMEOUT`], and verifies it; a
//! connection whose attestation is missing or invalid is not given the
//! identity's stake (TPU, TPU-forward: unstaked QoS; TPU-vote and the
//! Votor transport: refused). Peers that are not anchored are unchanged.
//!
//! The state ([`PeerAttestationConfig`]: gate, genesis hash, own identity
//! and anchored key, committee of anchored peers) is refreshed by the ML-DSA
//! identity service from the root bank and read by every connection through
//! a shared [`MlDsaPeerAttestation`]. `None` means the gate is off: nothing
//! is sent or expected.

use {
    crate::{
        attestation::{AttestationError, PeerAttestation, PeerRole},
        committee::Committee,
    },
    solana_pubkey::Pubkey,
    std::{
        sync::{Arc, RwLock, atomic::AtomicU64},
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
    /// Whether a connection from `peer` must carry an attestation.
    pub fn expects(&self, peer: &Pubkey) -> bool {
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
}

/// The shared peer attestation state of a node.
#[derive(Debug, Default)]
pub struct MlDsaPeerAttestation {
    config: RwLock<Option<Arc<PeerAttestationConfig>>>,
    pub num_sent: AtomicU64,
    pub num_verified: AtomicU64,
    pub num_refused: AtomicU64,
}

impl MlDsaPeerAttestation {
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

    #[cfg(feature = "quic")]
    fn count(&self, outcome: &PeerAttestationOutcome) {
        use std::sync::atomic::Ordering;
        match outcome {
            PeerAttestationOutcome::NotRequired => {}
            PeerAttestationOutcome::Verified => {
                self.num_verified.fetch_add(1, Ordering::Relaxed);
            }
            PeerAttestationOutcome::Refused(_) => {
                self.num_refused.fetch_add(1, Ordering::Relaxed);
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
        outcome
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
    }
}
