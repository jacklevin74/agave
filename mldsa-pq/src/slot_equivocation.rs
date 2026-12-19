//! Gap 6 (`enable_mldsa_shred_equivocation_proofs`): leader equivocation
//! proven with ML-DSA instead of Ed25519.
//!
//! Today a node marks an Alpenglow slot dead as soon as it holds two
//! shreds of one FEC set with different merkle roots
//! (`core/src/window_service.rs:123-128` → `Blockstore::store_duplicate_slot`).
//! Both shreds only carry the leader's Ed25519 signature, so a quantum
//! attacker who forges one conflicting shred kills the slot on every node it
//! reaches, and the "proof" it leaves (`gossip/src/duplicate_shred.rs`) is
//! forgeable too.
//!
//! For an anchored leader a forgery-proof equivocation proof exists: two
//! slot signatures ([`x1_mldsa_identity::SlotRootSignature`], carried in the
//! trailing FEC set of each version of the block) by the anchored ML-DSA key
//! over **different roots of the same slot** ([`MlDsaEquivocationProof`]).
//! An honest leader signs one root per slot; nobody else can sign at all.
//!
//! [`DuplicateDecision`] is the rule the window service applies under the
//! gate: for an anchored leader an Ed25519-only conflict no longer kills
//! the slot (the conflicting shred is kept as a *suspect* and the block is
//! completed by repair by block id once a certificate names it); only an
//! ML-DSA proof does. Unanchored leaders keep the upstream rule (they have
//! no PQ key to prove anything with).

use {
    solana_pubkey::Pubkey,
    x1_mldsa_identity::{IdentityError, Level, SlotRootSignature},
    x1_mldsa_program::identity_anchor::commitment,
};

/// The leader's anchored key, as replay pins it (vote account, level,
/// commitment), with the public key the commitment opens to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchoredLeaderKey {
    pub vote_account: Pubkey,
    pub level: Level,
    pub commitment: [u8; 32],
    pub public_key: Vec<u8>,
}

impl AnchoredLeaderKey {
    /// Whether `public_key` opens the anchored commitment for `leader`.
    pub fn opens(&self, leader: &Pubkey) -> bool {
        commitment(
            self.level.as_u8(),
            &self.public_key,
            leader,
            &self.vote_account,
        ) == self.commitment
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EquivocationError {
    /// Not two signatures by one leader for one slot over two roots.
    NotConflicting,
    /// The public key does not open the leader's anchor.
    NotAnchoredKey,
    Signature(IdentityError),
}

/// Two ML-DSA slot signatures by one leader over two roots of one slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaEquivocationProof {
    pub first: SlotRootSignature,
    pub second: SlotRootSignature,
}

impl MlDsaEquivocationProof {
    /// Verify against the leader's anchored key: same leader and slot,
    /// different signed payloads (root or root kind), both signatures valid
    /// under a key that opens the anchor. Returns the equivocating leader.
    pub fn verify(&self, anchored: &AnchoredLeaderKey) -> Result<Pubkey, EquivocationError> {
        let (a, b) = (&self.first, &self.second);
        if a.leader != b.leader || a.slot != b.slot || a.signing_payload() == b.signing_payload() {
            return Err(EquivocationError::NotConflicting);
        }
        if !anchored.opens(&a.leader) {
            return Err(EquivocationError::NotAnchoredKey);
        }
        for signature in [a, b] {
            signature
                .verify_with_key(anchored.level, &anchored.public_key)
                .map_err(EquivocationError::Signature)?;
        }
        Ok(a.leader)
    }

    /// `first || second` (each [`SlotRootSignature::encode`], u16 LE length
    /// prefixed): 9,410 bytes at ML-DSA-87, as gossip chunks or a repair
    /// response.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![];
        for s in [&self.first, &self.second] {
            let bytes = s.encode();
            out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&bytes);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut rest = bytes;
        let mut take = || {
            let len = usize::from(u16::from_le_bytes(rest.get(..2)?.try_into().ok()?));
            let item = SlotRootSignature::decode(rest.get(2..2usize.checked_add(len)?)?).ok()?;
            rest = &rest[2usize.saturating_add(len)..];
            Some(item)
        };
        let first = take()?;
        let second = take()?;
        rest.is_empty().then_some(Self { first, second })
    }
}

/// What the window service does when it finds two shreds of one FEC set
/// with different merkle roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DuplicateDecision {
    /// Upstream: store the duplicate proof and mark the slot dead.
    MarkDead,
    /// Gate active, leader anchored, no ML-DSA proof: keep the first shreds,
    /// store the pair as suspect evidence, do not mark the slot dead; replay
    /// and repair by certified block id decide.
    KeepAsSuspect,
}

/// The rule under `enable_mldsa_shred_equivocation_proofs`.
/// `leader_anchored`: the slot leader has an active anchor on the parent
/// bank; `mldsa_proof_verified`: a verified [`MlDsaEquivocationProof`] for
/// the slot is held.
pub fn duplicate_decision(
    gate_active: bool,
    leader_anchored: bool,
    mldsa_proof_verified: bool,
) -> DuplicateDecision {
    if !gate_active || !leader_anchored || mldsa_proof_verified {
        DuplicateDecision::MarkDead
    } else {
        DuplicateDecision::KeepAsSuspect
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        x1_mldsa_identity::{MlDsaIdentityKeypair, SlotRootKind},
    };

    fn anchored(key: &MlDsaIdentityKeypair, leader: &Pubkey, vote: Pubkey) -> AnchoredLeaderKey {
        AnchoredLeaderKey {
            vote_account: vote,
            level: key.level(),
            commitment: commitment(key.level().as_u8(), key.public_key(), leader, &vote),
            public_key: key.public_key().to_vec(),
        }
    }

    #[test]
    fn proof_needs_two_roots_of_one_slot_by_the_anchored_key() {
        let leader = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap();
        let other = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[2; 32]).unwrap();
        let anchor = anchored(&key, &leader, vote);
        let sign = |k: &MlDsaIdentityKeypair, slot, root: u8| {
            SlotRootSignature::sign(k, SlotRootKind::EntryBlockId, leader, slot, [root; 32])
        };
        let proof = MlDsaEquivocationProof {
            first: sign(&key, 10, 1),
            second: sign(&key, 10, 2),
        };
        assert_eq!(proof.verify(&anchor), Ok(leader));
        assert_eq!(
            MlDsaEquivocationProof::decode(&proof.encode()),
            Some(proof.clone())
        );
        // Same root twice: no equivocation.
        let same = MlDsaEquivocationProof {
            first: sign(&key, 10, 1),
            second: sign(&key, 10, 1),
        };
        assert_eq!(same.verify(&anchor), Err(EquivocationError::NotConflicting));
        // Two slots: no equivocation.
        let slots = MlDsaEquivocationProof {
            first: sign(&key, 10, 1),
            second: sign(&key, 11, 2),
        };
        assert_eq!(
            slots.verify(&anchor),
            Err(EquivocationError::NotConflicting)
        );
        // Forged by another key (what an Ed25519 forger could produce at
        // best): rejected, so it cannot frame the leader.
        let forged = MlDsaEquivocationProof {
            first: sign(&key, 10, 1),
            second: sign(&other, 10, 2),
        };
        assert!(matches!(
            forged.verify(&anchor),
            Err(EquivocationError::Signature(_))
        ));
        // A proof checked against a key that does not open the anchor.
        let mut wrong = anchor.clone();
        wrong.public_key = other.public_key().to_vec();
        assert_eq!(proof.verify(&wrong), Err(EquivocationError::NotAnchoredKey));
        // Root kinds differ: still two different signed payloads.
        let kinds = MlDsaEquivocationProof {
            first: SlotRootSignature::sign(&key, SlotRootKind::EntryBlockId, leader, 10, [1; 32]),
            second: SlotRootSignature::sign(
                &key,
                SlotRootKind::LastEntryFecSet,
                leader,
                10,
                [1; 32],
            ),
        };
        assert_eq!(kinds.verify(&anchor), Ok(leader));
        assert!(MlDsaEquivocationProof::decode(&proof.encode()[1..]).is_none());
    }

    #[test]
    fn duplicate_rule() {
        use DuplicateDecision::*;
        // Gate off: upstream.
        assert_eq!(duplicate_decision(false, true, false), MarkDead);
        // Unanchored leader: upstream (nothing to prove with).
        assert_eq!(duplicate_decision(true, false, false), MarkDead);
        // Anchored leader: only an ML-DSA proof kills the slot.
        assert_eq!(duplicate_decision(true, true, false), KeepAsSuspect);
        assert_eq!(duplicate_decision(true, true, true), MarkDead);
    }
}
