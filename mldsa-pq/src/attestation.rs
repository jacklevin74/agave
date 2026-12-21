//! Gaps 7 and 8: ML-DSA attestations of classical (Ed25519) objects.
//!
//! A gossip value (gap 7) and a QUIC/TLS session (gap 8) keep their Ed25519
//! signatures, which every existing node checks, and gain a second,
//! post-quantum statement by the origin's **anchored** ML-DSA identity key
//! that names exactly what it vouches for. A consumer that runs in PQ mode
//! accepts the classical object only together with a valid attestation; a
//! quantum attacker who forges the Ed25519 half cannot produce it.
//!
//! * [`CrdsAttestation`] (gap 7, `enable_mldsa_crds_attestation`): the origin
//!   signs `(origin, kind, wallclock, SHA-256 of the value's data)`. It
//!   travels as its own chunked gossip value (like the identity binding,
//!   2,495 bytes at ML-DSA-44 → 3 chunks), keyed by (origin, kind), and is
//!   refreshed with the value. Consumers: ContactInfo (turbine, repair, TPU
//!   forwards, the Votor peer list) and SnapshotHashes (bootstrap).
//! * [`PeerAttestation`] (gap 8, `enable_mldsa_peer_attestation`): after the
//!   TLS 1.3 handshake each side sends, on the first stream, its ML-DSA
//!   signature over the TLS exporter value (RFC 8446 §7.5; label
//!   `EXPORTER-x1-mldsa-peer-v1`, 32 bytes) and both identities. The
//!   exporter is unique to the session, so an attestation cannot be
//!   replayed on another connection, and a man in the middle, which has two
//!   sessions with two exporters, cannot forward one.
//!
//! Both verify against a [`Committee`] (anchored keys only) or, for
//! unstaked peers, against an explicitly supplied key. Both sign the
//! cluster's genesis hash in front of their message, so an attestation from
//! one cluster (a testnet sharing keys with mainnet) never verifies on
//! another. The genesis hash is not on the wire: each side supplies its own.

use {
    crate::committee::Committee,
    solana_pubkey::Pubkey,
    solana_sha256_hasher::hashv,
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_CRDS_ATTESTATION_CONTEXT, PQ_PEER_ATTESTATION_CONTEXT,
        identity_level, verify_protocol_message,
    },
};

/// Attestation format version.
pub const ATTESTATION_VERSION: u8 = 1;
/// The TLS exporter label of a [`PeerAttestation`].
pub const PEER_EXPORTER_LABEL: &[u8] = b"EXPORTER-x1-mldsa-peer-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationError {
    Malformed(&'static str),
    /// The signer has no anchored key in the committee.
    UnknownSigner(Pubkey),
    LevelMismatch,
    InvalidSignature,
    /// The attestation is for another value, kind, origin or wallclock.
    Mismatch,
}

/// Which gossip value a [`CrdsAttestation`] vouches for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CrdsKind {
    ContactInfo = 1,
    SnapshotHashes = 2,
}

impl CrdsKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ContactInfo),
            2 => Some(Self::SnapshotHashes),
            _ => None,
        }
    }
}

/// SHA-256 of a gossip value's data, as the attestation commits to it.
pub fn crds_value_hash(kind: CrdsKind, serialized_data: &[u8]) -> [u8; 32] {
    hashv(&[b"x1-pq-crds-value-v1", &[kind as u8], serialized_data]).to_bytes()
}

/// External audit L4: gossip chunks an encoded [`CrdsAttestation`] takes at
/// most (ML-DSA-87: 75 + 4,627 bytes in 1,000-byte chunks); ML-DSA-44
/// takes 3. A chunk that claims more is never part of an attestation.
pub const MAX_CRDS_ATTESTATION_CHUNKS: u8 = 5;

/// An ML-DSA attestation of one gossip value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrdsAttestation {
    pub origin: Pubkey,
    pub kind: CrdsKind,
    pub wallclock: u64,
    pub value_hash: [u8; 32],
    pub level: Level,
    pub signature: Vec<u8>,
}

/// `genesis hash || body`: the bytes an attestation signs.
fn with_genesis(genesis_hash: &[u8; 32], body: &[u8]) -> Vec<u8> {
    [genesis_hash.as_slice(), body].concat()
}

impl CrdsAttestation {
    /// The 74-byte body (also the head of the encoding).
    fn body(origin: &Pubkey, kind: CrdsKind, wallclock: u64, value_hash: &[u8; 32]) -> [u8; 74] {
        let mut out = [0u8; 74];
        out[0] = ATTESTATION_VERSION;
        out[1] = kind as u8;
        out[2..34].copy_from_slice(origin.as_ref());
        out[34..42].copy_from_slice(&wallclock.to_le_bytes());
        out[42..74].copy_from_slice(value_hash);
        out
    }

    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        origin: Pubkey,
        kind: CrdsKind,
        wallclock: u64,
        serialized_data: &[u8],
    ) -> Self {
        let value_hash = crds_value_hash(kind, serialized_data);
        let signature = key
            .sign_protocol_message(
                &with_genesis(
                    genesis_hash,
                    &Self::body(&origin, kind, wallclock, &value_hash),
                ),
                PQ_CRDS_ATTESTATION_CONTEXT,
            )
            .expect("protocol context");
        Self {
            origin,
            kind,
            wallclock,
            value_hash,
            level: key.level(),
            signature,
        }
    }

    /// `body (74) || level || signature`: 2,495 bytes at ML-DSA-44 (the
    /// signed genesis hash is not sent).
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Self::body(&self.origin, self.kind, self.wallclock, &self.value_hash).to_vec();
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AttestationError> {
        if bytes.len() < 75 || bytes[0] != ATTESTATION_VERSION {
            return Err(AttestationError::Malformed("header"));
        }
        let kind = CrdsKind::from_u8(bytes[1]).ok_or(AttestationError::Malformed("kind"))?;
        let level = identity_level(bytes[74]).ok_or(AttestationError::Malformed("level"))?;
        if bytes.len() != 75usize.saturating_add(level.signature_size()) {
            return Err(AttestationError::Malformed("length"));
        }
        Ok(Self {
            origin: Pubkey::try_from(&bytes[2..34])
                .map_err(|_| AttestationError::Malformed("origin"))?,
            kind,
            wallclock: u64::from_le_bytes(bytes[34..42].try_into().unwrap()),
            value_hash: bytes[42..74].try_into().unwrap(),
            level,
            signature: bytes[75..].to_vec(),
        })
    }

    /// Verify that this attests `serialized_data` of `kind` by `origin` at
    /// `wallclock`, signed by `origin`'s anchored key in `committee`.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        origin: &Pubkey,
        kind: CrdsKind,
        wallclock: u64,
        serialized_data: &[u8],
        committee: &Committee,
    ) -> Result<(), AttestationError> {
        if self.origin != *origin
            || self.kind != kind
            || self.wallclock != wallclock
            || self.value_hash != crds_value_hash(kind, serialized_data)
        {
            return Err(AttestationError::Mismatch);
        }
        let member = committee
            .get(origin)
            .ok_or(AttestationError::UnknownSigner(*origin))?;
        if member.level != self.level {
            return Err(AttestationError::LevelMismatch);
        }
        verify_protocol_message(
            self.level,
            &member.public_key,
            &with_genesis(
                genesis_hash,
                &Self::body(&self.origin, self.kind, self.wallclock, &self.value_hash),
            ),
            PQ_CRDS_ATTESTATION_CONTEXT,
            &self.signature,
        )
        .then_some(())
        .ok_or(AttestationError::InvalidSignature)
    }
}

impl CrdsAttestation {
    /// Verify the signature alone against `origin`'s key (`level`,
    /// `public_key`, already checked to be its anchored key by the caller):
    /// the gossip consumer records the attested (kind, wallclock, value
    /// hash) and later matches values against it.
    pub fn verify_signature(
        &self,
        genesis_hash: &[u8; 32],
        level: Level,
        public_key: &[u8],
    ) -> Result<(), AttestationError> {
        if level != self.level {
            return Err(AttestationError::LevelMismatch);
        }
        verify_protocol_message(
            self.level,
            public_key,
            &with_genesis(
                genesis_hash,
                &Self::body(&self.origin, self.kind, self.wallclock, &self.value_hash),
            ),
            PQ_CRDS_ATTESTATION_CONTEXT,
            &self.signature,
        )
        .then_some(())
        .ok_or(AttestationError::InvalidSignature)
    }
}

impl CrdsKind {
    /// The kind of a wire tag.
    pub fn from_tag(tag: u8) -> Option<Self> {
        Self::from_u8(tag)
    }
}

/// Role of the attesting side of a QUIC connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerRole {
    Client = 1,
    Server = 2,
}

/// An ML-DSA attestation of one TLS session by one side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerAttestation {
    pub role: PeerRole,
    /// The attesting node identity (the Ed25519 key of its certificate).
    pub identity: Pubkey,
    /// The other side's identity as the attesting side saw it.
    pub peer: Pubkey,
    pub level: Level,
    pub signature: Vec<u8>,
}

impl PeerAttestation {
    fn body(role: PeerRole, identity: &Pubkey, peer: &Pubkey, exporter: &[u8; 32]) -> [u8; 98] {
        let mut out = [0u8; 98];
        out[0] = ATTESTATION_VERSION;
        out[1] = role as u8;
        out[2..34].copy_from_slice(identity.as_ref());
        out[34..66].copy_from_slice(peer.as_ref());
        out[66..98].copy_from_slice(exporter);
        out
    }

    /// Sign the session whose TLS exporter value (label
    /// [`PEER_EXPORTER_LABEL`], no context, 32 bytes) is `exporter`.
    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        role: PeerRole,
        identity: Pubkey,
        peer: Pubkey,
        exporter: &[u8; 32],
    ) -> Self {
        let signature = key
            .sign_protocol_message(
                &with_genesis(genesis_hash, &Self::body(role, &identity, &peer, exporter)),
                PQ_PEER_ATTESTATION_CONTEXT,
            )
            .expect("protocol context");
        Self {
            role,
            identity,
            peer,
            level: key.level(),
            signature,
        }
    }

    /// Wire size of an attestation at `level`: `version || role || identity
    /// || peer || level || signature` (2,487 bytes at ML-DSA-44, 4,694 at
    /// ML-DSA-87; the signed exporter and genesis hash are not sent).
    pub const fn encoded_size(level: Level) -> usize {
        67usize.saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_size(self.level));
        out.push(ATTESTATION_VERSION);
        out.push(self.role as u8);
        out.extend_from_slice(self.identity.as_ref());
        out.extend_from_slice(self.peer.as_ref());
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AttestationError> {
        if bytes.len() < 67 || bytes[0] != ATTESTATION_VERSION {
            return Err(AttestationError::Malformed("header"));
        }
        let role = match bytes[1] {
            1 => PeerRole::Client,
            2 => PeerRole::Server,
            _ => return Err(AttestationError::Malformed("role")),
        };
        let level = identity_level(bytes[66]).ok_or(AttestationError::Malformed("level"))?;
        if bytes.len() != Self::encoded_size(level) {
            return Err(AttestationError::Malformed("length"));
        }
        Ok(Self {
            role,
            identity: Pubkey::try_from(&bytes[2..34])
                .map_err(|_| AttestationError::Malformed("identity"))?,
            peer: Pubkey::try_from(&bytes[34..66])
                .map_err(|_| AttestationError::Malformed("peer"))?,
            level,
            signature: bytes[67..].to_vec(),
        })
    }

    /// Verify on the receiving side: `expected_identity` is the identity in
    /// the peer's TLS certificate, `me` this node's identity, `exporter`
    /// this side's exporter value of the same session.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        role: PeerRole,
        expected_identity: &Pubkey,
        me: &Pubkey,
        exporter: &[u8; 32],
        committee: &Committee,
    ) -> Result<(), AttestationError> {
        if self.role != role || self.identity != *expected_identity || self.peer != *me {
            return Err(AttestationError::Mismatch);
        }
        // MF-2 review M2: a member's key, or the key of an identity staked
        // in the previous or next epoch (not a member).
        let member = committee
            .peer_key(expected_identity)
            .ok_or(AttestationError::UnknownSigner(*expected_identity))?;
        if member.level != self.level {
            return Err(AttestationError::LevelMismatch);
        }
        verify_protocol_message(
            self.level,
            &member.public_key,
            &with_genesis(
                genesis_hash,
                &Self::body(self.role, &self.identity, &self.peer, exporter),
            ),
            PQ_PEER_ATTESTATION_CONTEXT,
            &self.signature,
        )
        .then_some(())
        .ok_or(AttestationError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{committee::tests::make_committee, fragment},
    };

    const G: [u8; 32] = [0x6e; 32];

    #[test]
    fn crds_attestation_binds_value_kind_and_wallclock() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 10]);
        let (origin, key) = &keys[0];
        let contact_info = b"contact-info bytes: tvu 1.2.3.4:8001";
        let att =
            CrdsAttestation::sign(key, &G, *origin, CrdsKind::ContactInfo, 1_000, contact_info);
        let bytes = att.encode();
        assert_eq!(bytes.len(), 75 + 2_420);
        assert_eq!(CrdsAttestation::decode(&bytes).unwrap(), att);
        // External audit L4: the chunk cap fits the largest level.
        let att87 = CrdsAttestation::sign(
            &MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[7; 32]).unwrap(),
            &G,
            *origin,
            CrdsKind::ContactInfo,
            1_000,
            contact_info,
        );
        assert_eq!(
            att87.encode().len().div_ceil(1_000),
            usize::from(MAX_CRDS_ATTESTATION_CHUNKS)
        );
        // Three gossip-sized chunks (the binding chunk budget is 1,000 B).
        assert_eq!(
            fragment::fragment(&bytes, 1_000 + fragment::HEADER_SIZE)
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            att.verify(
                &G,
                origin,
                CrdsKind::ContactInfo,
                1_000,
                contact_info,
                &committee
            ),
            Ok(())
        );
        // A forged ContactInfo (other sockets), another kind, an older
        // wallclock or another origin: all refused.
        assert_eq!(
            att.verify(
                &G,
                origin,
                CrdsKind::ContactInfo,
                1_000,
                b"tvu 6.6.6.6:8001",
                &committee
            ),
            Err(AttestationError::Mismatch)
        );
        assert_eq!(
            att.verify(
                &G,
                origin,
                CrdsKind::SnapshotHashes,
                1_000,
                contact_info,
                &committee
            ),
            Err(AttestationError::Mismatch)
        );
        assert_eq!(
            att.verify(
                &G,
                origin,
                CrdsKind::ContactInfo,
                999,
                contact_info,
                &committee
            ),
            Err(AttestationError::Mismatch)
        );
        assert_eq!(
            att.verify(
                &G,
                &keys[1].0,
                CrdsKind::ContactInfo,
                1_000,
                contact_info,
                &committee
            ),
            Err(AttestationError::Mismatch)
        );
        // Signed by another validator's key for this origin.
        let forged = CrdsAttestation::sign(
            &keys[1].1,
            &G,
            *origin,
            CrdsKind::ContactInfo,
            1_000,
            contact_info,
        );
        assert_eq!(
            forged.verify(
                &G,
                origin,
                CrdsKind::ContactInfo,
                1_000,
                contact_info,
                &committee
            ),
            Err(AttestationError::InvalidSignature)
        );
        // Unanchored origin.
        let stranger = Pubkey::new_unique();
        let att2 = CrdsAttestation::sign(key, &G, stranger, CrdsKind::ContactInfo, 1, contact_info);
        assert_eq!(
            att2.verify(
                &G,
                &stranger,
                CrdsKind::ContactInfo,
                1,
                contact_info,
                &committee
            ),
            Err(AttestationError::UnknownSigner(stranger))
        );
        assert!(CrdsAttestation::decode(&bytes[..bytes.len() - 1]).is_err());
        // Review S4: another cluster (genesis hash) refuses it.
        assert_eq!(
            att.verify(
                &[0; 32],
                origin,
                CrdsKind::ContactInfo,
                1_000,
                contact_info,
                &committee
            ),
            Err(AttestationError::InvalidSignature)
        );
    }

    #[test]
    fn peer_attestation_binds_the_session() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 10, 10]);
        let (client, client_key) = &keys[0];
        let (server, _) = &keys[1];
        let (mitm, mitm_key) = &keys[2];
        let session = [7u8; 32];
        let att =
            PeerAttestation::sign(client_key, &G, PeerRole::Client, *client, *server, &session);
        assert_eq!(
            att.verify(&G, PeerRole::Client, client, server, &session, &committee),
            Ok(())
        );
        // Relayed by a man in the middle: the server's session with the MITM
        // has another exporter value.
        assert_eq!(
            att.verify(&G, PeerRole::Client, client, server, &[8u8; 32], &committee),
            Err(AttestationError::InvalidSignature)
        );
        // Reflected back as the server's attestation, or presented to
        // another node.
        assert_eq!(
            att.verify(&G, PeerRole::Server, client, server, &session, &committee),
            Err(AttestationError::Mismatch)
        );
        assert_eq!(
            att.verify(&G, PeerRole::Client, client, mitm, &session, &committee),
            Err(AttestationError::Mismatch)
        );
        // Review S4: the same session values on another cluster.
        assert_eq!(
            att.verify(
                &[0; 32],
                PeerRole::Client,
                client,
                server,
                &session,
                &committee
            ),
            Err(AttestationError::InvalidSignature)
        );
        // The MITM's own key cannot attest the client's identity.
        let forged =
            PeerAttestation::sign(mitm_key, &G, PeerRole::Client, *client, *server, &session);
        assert_eq!(
            forged.verify(&G, PeerRole::Client, client, server, &session, &committee),
            Err(AttestationError::InvalidSignature)
        );
    }
}
