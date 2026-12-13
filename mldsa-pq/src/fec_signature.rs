//! X1 gap 6 step 2 (`enable_mldsa_fec_signatures`): a leader's ML-DSA
//! signature over the merkle root of one shred FEC set.
//!
//! Every merkle shred carries its FEC set's merkle root, signed with
//! Ed25519 by the leader, and the chained merkle root of the FEC set before
//! it (covered by the merkle proof). The leader also signs each FEC set's
//! root with its anchored ML-DSA identity key; the signature travels next
//! to the shreds (Votor QUIC datagrams, in fragments of at most
//! `VOTOR_FRAGMENT_MTU` bytes) because it is larger than a shred. A node
//! that verified it knows the leader's root for that FEC set, and through
//! the chained roots for the FEC sets before it, and drops any shred of
//! those sets with another root at ingest (`solana_ledger::mldsa_fec_roots`).
//!
//! The signed message is `version || genesis hash || slot || FEC set index
//! || merkle root || leader`, context [`PQ_FEC_ROOT_CONTEXT`]: bound to the
//! cluster, the position in the block and the leader the schedule names.

use {
    crate::committee::Committee,
    solana_pubkey::Pubkey,
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_FEC_ROOT_CONTEXT, identity_level, verify_protocol_message,
    },
};

pub const FEC_SIGNATURE_VERSION: u8 = 1;
/// `version || slot || FEC set index || merkle root || leader || level`.
const HEADER_SIZE: usize = 1 + 8 + 4 + 32 + 32 + 1;
const MESSAGE_SIZE: usize = 1 + 32 + 8 + 4 + 32 + 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FecSignatureError {
    Malformed(&'static str),
    /// The leader has no anchored key in the committee.
    UnknownLeader(Pubkey),
    LevelMismatch(Pubkey),
    InvalidSignature(Pubkey),
}

/// A leader's ML-DSA signature over one FEC set's merkle root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FecSetSignature {
    pub slot: u64,
    pub fec_set_index: u32,
    pub merkle_root: [u8; 32],
    pub leader: Pubkey,
    pub level: Level,
    pub signature: Vec<u8>,
}

impl FecSetSignature {
    pub fn message(
        genesis_hash: &[u8; 32],
        slot: u64,
        fec_set_index: u32,
        merkle_root: &[u8; 32],
        leader: &Pubkey,
    ) -> [u8; MESSAGE_SIZE] {
        let mut out = [0u8; MESSAGE_SIZE];
        out[0] = FEC_SIGNATURE_VERSION;
        out[1..33].copy_from_slice(genesis_hash);
        out[33..41].copy_from_slice(&slot.to_le_bytes());
        out[41..45].copy_from_slice(&fec_set_index.to_le_bytes());
        out[45..77].copy_from_slice(merkle_root);
        out[77..109].copy_from_slice(leader.as_ref());
        out
    }

    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        slot: u64,
        fec_set_index: u32,
        merkle_root: [u8; 32],
        leader: Pubkey,
    ) -> Self {
        let message = Self::message(genesis_hash, slot, fec_set_index, &merkle_root, &leader);
        let signature = key
            .sign_protocol_message(&message, PQ_FEC_ROOT_CONTEXT)
            .expect("the FEC root context is a protocol context");
        Self {
            slot,
            fec_set_index,
            merkle_root,
            leader,
            level: key.level(),
            signature,
        }
    }

    /// 2,498 bytes at ML-DSA-44, 4,705 at ML-DSA-87.
    pub const fn encoded_len(level: Level) -> usize {
        HEADER_SIZE.saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.level));
        out.push(FEC_SIGNATURE_VERSION);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.fec_set_index.to_le_bytes());
        out.extend_from_slice(&self.merkle_root);
        out.extend_from_slice(self.leader.as_ref());
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FecSignatureError> {
        if bytes.first() != Some(&FEC_SIGNATURE_VERSION) || bytes.len() < HEADER_SIZE {
            return Err(FecSignatureError::Malformed("header"));
        }
        let level =
            identity_level(bytes[HEADER_SIZE - 1]).ok_or(FecSignatureError::Malformed("level"))?;
        if bytes.len() != Self::encoded_len(level) {
            return Err(FecSignatureError::Malformed("length"));
        }
        let field = |range: std::ops::Range<usize>| -> &[u8] { &bytes[range] };
        Ok(Self {
            slot: u64::from_le_bytes(field(1..9).try_into().unwrap()),
            fec_set_index: u32::from_le_bytes(field(9..13).try_into().unwrap()),
            merkle_root: field(13..45).try_into().unwrap(),
            leader: Pubkey::try_from(field(45..77))
                .map_err(|_| FecSignatureError::Malformed("leader"))?,
            level,
            signature: bytes[HEADER_SIZE..].to_vec(),
        })
    }

    /// Verify against the leader's anchored key in `committee`.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        committee: &Committee,
    ) -> Result<(), FecSignatureError> {
        let member = committee
            .get(&self.leader)
            .ok_or(FecSignatureError::UnknownLeader(self.leader))?;
        if member.level != self.level {
            return Err(FecSignatureError::LevelMismatch(self.leader));
        }
        let message = Self::message(
            genesis_hash,
            self.slot,
            self.fec_set_index,
            &self.merkle_root,
            &self.leader,
        );
        if !verify_protocol_message(
            self.level,
            &member.public_key,
            &message,
            PQ_FEC_ROOT_CONTEXT,
            &self.signature,
        ) {
            return Err(FecSignatureError::InvalidSignature(self.leader));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::fragment::{self, PACKET_MTU, VOTOR_FRAGMENT_MTU},
        std::sync::Arc,
        x1_mldsa_identity::cache::AnchoredKey,
    };

    const GENESIS: [u8; 32] = [7; 32];

    fn committee_of(leader: Pubkey, vote: Pubkey, key: &MlDsaIdentityKeypair) -> Committee {
        let mut committee = Committee::new(100);
        let anchor = AnchoredKey {
            vote_account: vote,
            level: key.level().as_u8(),
            commitment: x1_mldsa_program::identity_anchor::commitment(
                key.level().as_u8(),
                key.public_key(),
                &leader,
                &vote,
            ),
        };
        committee
            .insert_anchored(
                leader,
                100,
                &anchor,
                key.level(),
                Arc::new(key.public_key().to_vec()),
            )
            .unwrap();
        committee
    }

    #[test]
    fn sign_verify_encode_and_fit_fragments() {
        let leader = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        for (level, len, fragments) in [(Level::MlDsa44, 2_498, 3), (Level::MlDsa87, 4_705, 5)] {
            let key = MlDsaIdentityKeypair::from_seed(level, &[3; 32]).unwrap();
            let committee = committee_of(leader, vote, &key);
            let signature = FecSetSignature::sign(&key, &GENESIS, 42, 96, [5; 32], leader);
            assert_eq!(signature.verify(&GENESIS, &committee), Ok(()));
            let bytes = signature.encode();
            assert_eq!(bytes.len(), len);
            assert_eq!(FecSetSignature::encoded_len(level), len);
            assert_eq!(FecSetSignature::decode(&bytes).unwrap(), signature);
            // With the Votor object kind byte, in fragments under the MTU.
            let mut object = vec![4u8];
            object.extend_from_slice(&bytes);
            let packets = fragment::fragment(&object, VOTOR_FRAGMENT_MTU).unwrap();
            assert_eq!(packets.len(), fragments, "{level:?}");
            assert!(
                packets
                    .iter()
                    .all(|p| p.len() <= VOTOR_FRAGMENT_MTU && p.len() < PACKET_MTU)
            );

            // Bound to the cluster, the slot, the FEC set, the root and the
            // leader.
            assert!(signature.verify(&[8; 32], &committee).is_err());
            for tampered in [
                FecSetSignature {
                    slot: 43,
                    ..signature.clone()
                },
                FecSetSignature {
                    fec_set_index: 128,
                    ..signature.clone()
                },
                FecSetSignature {
                    merkle_root: [6; 32],
                    ..signature.clone()
                },
            ] {
                assert_eq!(
                    tampered.verify(&GENESIS, &committee),
                    Err(FecSignatureError::InvalidSignature(leader))
                );
            }
            let other = Pubkey::new_unique();
            assert_eq!(
                FecSetSignature {
                    leader: other,
                    ..signature.clone()
                }
                .verify(&GENESIS, &committee),
                Err(FecSignatureError::UnknownLeader(other))
            );
            // Another key for the same leader is not the anchored one.
            let forger = MlDsaIdentityKeypair::from_seed(level, &[4; 32]).unwrap();
            assert_eq!(
                FecSetSignature::sign(&forger, &GENESIS, 42, 96, [5; 32], leader)
                    .verify(&GENESIS, &committee),
                Err(FecSignatureError::InvalidSignature(leader))
            );
            assert!(FecSetSignature::decode(&bytes[..bytes.len() - 1]).is_err());
        }
    }
}
