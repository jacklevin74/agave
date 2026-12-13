//! Gap 9, phase 3 (`enable_mldsa_repair_ping`): the ML-DSA repair ping and
//! pong, and what they are for: a repair server verifies a session grant
//! ([`crate::repair_session::SessionGrant`], one ML-DSA verification) only
//! from an address that has answered a repair ping for the grant's
//! requester (review 2 S3).
//!
//! The upstream repair ping (Ed25519, `RepairResponse::Ping` and
//! `RepairProtocol::Pong`) proves that the requester's identity receives at
//! an address, but a quantum attacker can forge the Ed25519 pong. The ML-DSA
//! pair proves it with the anchored keys:
//!
//! * [`RepairPing`]: the server, to an anchored requester whose grant came
//!   from an address without a pong: a fresh random token, signed by the
//!   server's anchored key over the cluster (genesis hash), the server, the
//!   requester and the token.
//! * [`RepairPong`]: the requester's answer, signed by its anchored key over
//!   the cluster, the requester, the server and the same token.
//!
//! Both travel as fragments of at most 1,232 bytes (3 packets each at
//! ML-DSA-44, 4 at ML-DSA-87), on the grant path (requester grant socket to
//! the server's repair socket and back). The first byte of the reassembled
//! message is its kind ([`KIND_PING`], [`KIND_PONG`]); a grant starts with 1.

use {
    solana_pubkey::Pubkey,
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_REPAIR_PING_CONTEXT, PQ_REPAIR_PONG_CONTEXT,
        identity_level, verify_protocol_message,
    },
};

/// The first byte of an encoded [`RepairPing`].
pub const KIND_PING: u8 = 0xa1;
/// The first byte of an encoded [`RepairPong`].
pub const KIND_PONG: u8 = 0xa2;
const VERSION: u8 = 1;
/// Kind, server, requester, token, issued, level.
const PING_HEADER: usize = 1 + 32 + 32 + 32 + 8 + 1;
/// Kind, requester, server, token, level.
const PONG_HEADER: usize = 1 + 32 + 32 + 32 + 1;

/// A repair server's ML-DSA ping to a requester.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPing {
    pub server: Pubkey,
    pub requester: Pubkey,
    pub token: [u8; 32],
    /// Wallclock (ms) when the server sent it.
    pub issued_ms: u64,
    pub level: Level,
    pub signature: Vec<u8>,
}

impl RepairPing {
    fn message(
        genesis_hash: &[u8; 32],
        server: &Pubkey,
        requester: &Pubkey,
        token: &[u8; 32],
        issued_ms: u64,
    ) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend_from_slice(genesis_hash);
        out.extend_from_slice(server.as_ref());
        out.extend_from_slice(requester.as_ref());
        out.extend_from_slice(token);
        out.extend_from_slice(&issued_ms.to_le_bytes());
        out
    }

    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        server: Pubkey,
        requester: Pubkey,
        token: [u8; 32],
        issued_ms: u64,
    ) -> Self {
        let signature = key
            .sign_protocol_message(
                &Self::message(genesis_hash, &server, &requester, &token, issued_ms),
                PQ_REPAIR_PING_CONTEXT,
            )
            .expect("protocol context");
        Self {
            server,
            requester,
            token,
            issued_ms,
            level: key.level(),
            signature,
        }
    }

    /// Verify against the server's anchored key (`level`, `public_key`).
    pub fn verify(&self, genesis_hash: &[u8; 32], level: Level, public_key: &[u8]) -> bool {
        self.level == level
            && verify_protocol_message(
                level,
                public_key,
                &Self::message(
                    genesis_hash,
                    &self.server,
                    &self.requester,
                    &self.token,
                    self.issued_ms,
                ),
                PQ_REPAIR_PING_CONTEXT,
                &self.signature,
            )
    }

    /// 2,526 bytes at ML-DSA-44, 4,733 at ML-DSA-87.
    pub const fn encoded_size(level: Level) -> usize {
        PING_HEADER.saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_size(self.level));
        out.push(KIND_PING);
        out.extend_from_slice(self.server.as_ref());
        out.extend_from_slice(self.requester.as_ref());
        out.extend_from_slice(&self.token);
        out.extend_from_slice(&self.issued_ms.to_le_bytes());
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PING_HEADER || bytes[0] != KIND_PING {
            return None;
        }
        let level = identity_level(bytes[PING_HEADER - 1])?;
        if bytes.len() != Self::encoded_size(level) {
            return None;
        }
        Some(Self {
            server: Pubkey::try_from(&bytes[1..33]).ok()?,
            requester: Pubkey::try_from(&bytes[33..65]).ok()?,
            token: bytes[65..97].try_into().ok()?,
            issued_ms: u64::from_le_bytes(bytes[97..105].try_into().ok()?),
            level,
            signature: bytes[PING_HEADER..].to_vec(),
        })
    }
}

/// A requester's ML-DSA pong to a repair server's ping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPong {
    pub requester: Pubkey,
    pub server: Pubkey,
    pub token: [u8; 32],
    pub level: Level,
    pub signature: Vec<u8>,
}

impl RepairPong {
    fn message(
        genesis_hash: &[u8; 32],
        requester: &Pubkey,
        server: &Pubkey,
        token: &[u8; 32],
    ) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend_from_slice(genesis_hash);
        out.extend_from_slice(requester.as_ref());
        out.extend_from_slice(server.as_ref());
        out.extend_from_slice(token);
        out
    }

    /// The pong to `ping`, signed by the requester's anchored key.
    pub fn sign(key: &MlDsaIdentityKeypair, genesis_hash: &[u8; 32], ping: &RepairPing) -> Self {
        let signature = key
            .sign_protocol_message(
                &Self::message(genesis_hash, &ping.requester, &ping.server, &ping.token),
                PQ_REPAIR_PONG_CONTEXT,
            )
            .expect("protocol context");
        Self {
            requester: ping.requester,
            server: ping.server,
            token: ping.token,
            level: key.level(),
            signature,
        }
    }

    /// Verify against the requester's anchored key (`level`, `public_key`).
    pub fn verify(&self, genesis_hash: &[u8; 32], level: Level, public_key: &[u8]) -> bool {
        self.level == level
            && verify_protocol_message(
                level,
                public_key,
                &Self::message(genesis_hash, &self.requester, &self.server, &self.token),
                PQ_REPAIR_PONG_CONTEXT,
                &self.signature,
            )
    }

    /// 2,518 bytes at ML-DSA-44, 4,725 at ML-DSA-87.
    pub const fn encoded_size(level: Level) -> usize {
        PONG_HEADER.saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_size(self.level));
        out.push(KIND_PONG);
        out.extend_from_slice(self.requester.as_ref());
        out.extend_from_slice(self.server.as_ref());
        out.extend_from_slice(&self.token);
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < PONG_HEADER || bytes[0] != KIND_PONG {
            return None;
        }
        let level = identity_level(bytes[PONG_HEADER - 1])?;
        if bytes.len() != Self::encoded_size(level) {
            return None;
        }
        Some(Self {
            requester: Pubkey::try_from(&bytes[1..33]).ok()?,
            server: Pubkey::try_from(&bytes[33..65]).ok()?,
            token: bytes[65..97].try_into().ok()?,
            level,
            signature: bytes[PONG_HEADER..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            fragment::{self, PACKET_MTU},
            repair_session::SessionGrant,
        },
    };

    const G: [u8; 32] = [0x6e; 32];

    #[test]
    fn ping_pong_bound_to_cluster_identities_and_token_and_fit_packets() {
        for (level, ping_size, pong_size, packets) in [
            (Level::MlDsa44, 2_526, 2_518, 3),
            (Level::MlDsa87, 4_733, 4_725, 4),
        ] {
            let server_key = MlDsaIdentityKeypair::from_seed(level, &[1; 32]).unwrap();
            let requester_key = MlDsaIdentityKeypair::from_seed(level, &[2; 32]).unwrap();
            let (server, requester) = (Pubkey::new_unique(), Pubkey::new_unique());
            let ping = RepairPing::sign(&server_key, &G, server, requester, [7; 32], 1_000);
            let bytes = ping.encode();
            assert_eq!(bytes.len(), ping_size);
            assert_eq!(RepairPing::encoded_size(level), ping_size);
            assert_eq!(RepairPing::decode(&bytes).unwrap(), ping);
            assert!(ping.verify(&G, level, server_key.public_key()));
            // Another cluster, another key, another token: refused.
            assert!(!ping.verify(&[0; 32], level, server_key.public_key()));
            assert!(!ping.verify(&G, level, requester_key.public_key()));
            let mut other = ping.clone();
            other.token = [8; 32];
            assert!(!other.verify(&G, level, server_key.public_key()));
            let mut other = ping.clone();
            other.requester = Pubkey::new_unique();
            assert!(!other.verify(&G, level, server_key.public_key()));

            let pong = RepairPong::sign(&requester_key, &G, &ping);
            let pong_bytes = pong.encode();
            assert_eq!(pong_bytes.len(), pong_size);
            assert_eq!(RepairPong::decode(&pong_bytes).unwrap(), pong);
            assert!(pong.verify(&G, level, requester_key.public_key()));
            assert!(!pong.verify(&[0; 32], level, requester_key.public_key()));
            assert!(!pong.verify(&G, level, server_key.public_key()));
            let mut other = pong.clone();
            other.server = Pubkey::new_unique();
            assert!(!other.verify(&G, level, requester_key.public_key()));
            // A ping's signature is not a pong's (separate contexts).
            let reflected = RepairPong {
                requester: server,
                server: requester,
                token: ping.token,
                level,
                signature: ping.signature.clone(),
            };
            assert!(!reflected.verify(&G, level, server_key.public_key()));

            // The kinds never decode as each other or as a grant.
            assert!(RepairPong::decode(&bytes).is_none());
            assert!(RepairPing::decode(&pong_bytes).is_none());
            assert!(SessionGrant::decode(&bytes).is_none());
            assert!(SessionGrant::decode(&pong_bytes).is_none());

            // Packet limit: every fragment fits 1,232 bytes.
            for message in [&bytes, &pong_bytes] {
                let fragments = fragment::fragment(message, PACKET_MTU).unwrap();
                assert_eq!(fragments.len(), packets);
                assert!(fragments.iter().all(|f| f.len() <= 1_232));
            }
        }
        assert!(RepairPing::decode(&[KIND_PING; 50]).is_none());
        assert!(RepairPong::decode(&[]).is_none());
    }
}
