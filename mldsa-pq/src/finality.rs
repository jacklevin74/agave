//! Gap 1 (`enable_mldsa_finality_checkpoints`): post-quantum finality
//! checkpoints next to Votor's BLS certificates.
//!
//! BLS12-381 aggregates: a Votor certificate is one 96-byte signature and a
//! stake bitmap, whatever the number of signers. ML-DSA does not aggregate,
//! so an ML-DSA certificate is one signature per signer (2,420 bytes at
//! ML-DSA-44, 4,627 at ML-DSA-87), and one vote no longer fits a 1,280-byte
//! Votor datagram. Replacing every Votor certificate one for one is not
//! workable at 400 ms slots (`docs/x1-pq/01-votor-certificates.md` weighs
//! the options). This module is the chosen hybrid:
//!
//! * BLS keeps notarizing and finalizing every slot (liveness, latency and
//!   bandwidth unchanged);
//! * every [`DEFAULT_CHECKPOINT_INTERVAL`] slots each staked validator signs
//!   the *finalized* block at that slot ([`Checkpoint`]: slot, block id, bank
//!   hash) with its anchored ML-DSA identity key ([`CheckpointVote`]);
//! * a [`CheckpointCertificate`] is the sorted list of those signatures,
//!   valid for a [`Committee`] once the signers hold at least
//!   [`CHECKPOINT_THRESHOLD_BPS`] of all the epoch stake;
//! * a node treats a BLS finalization as final against a quantum attacker
//!   only once a checkpoint certificate covers it ([`PqFinalityTracker`]),
//!   and two certificates for different blocks at one checkpoint slot, or
//!   two checkpoint votes by one validator for one slot
//!   ([`CheckpointEquivocation`]), are evidence that halts it.
//!
//! The message every voter signs for one checkpoint is the same bytes
//! ([`Checkpoint::message`]), so a future aggregation (a STARK over the
//! signatures, or a lattice aggregate) can replace the list without changing
//! the votes.

use {
    crate::committee::Committee,
    solana_pubkey::Pubkey,
    std::collections::{BTreeMap, HashMap},
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_FINALITY_CONTEXT, identity_level, verify_protocol_message,
    },
};

/// Version of the checkpoint message and encodings.
pub const CHECKPOINT_VERSION: u8 = 1;
/// Slots between two checkpoints (900 slots: 6 minutes at 400 ms).
pub const DEFAULT_CHECKPOINT_INTERVAL: u64 = 900;
/// Stake a certificate needs, in basis points of all the epoch stake: the
/// Votor finalization threshold (60 %), so that two conflicting checkpoint
/// certificates need the same 20 % of equivocating stake as two conflicting
/// BLS finalizations.
pub const CHECKPOINT_THRESHOLD_BPS: u16 = 6_000;
/// Size of the signed message.
pub const MESSAGE_SIZE: usize = 1 + 32 + 8 + 32 + 32;
/// Encoded checkpoint: slot, block id, bank hash.
const CHECKPOINT_SIZE: usize = 8 + 32 + 32;
/// Upper bound on the signers of one certificate (Votor's rank space).
pub const MAX_SIGNERS: usize = u16::MAX as usize;

/// A finalized block at a checkpoint slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Checkpoint {
    pub slot: u64,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
}

impl Checkpoint {
    /// Whether `slot` is a checkpoint slot.
    pub fn is_checkpoint_slot(slot: u64, interval: u64) -> bool {
        interval != 0 && slot != 0 && slot.checked_rem(interval) == Some(0)
    }

    /// The signed message: `version || genesis hash || slot || block id ||
    /// bank hash`. The genesis hash binds it to one cluster.
    pub fn message(&self, genesis_hash: &[u8; 32]) -> [u8; MESSAGE_SIZE] {
        let mut out = [0u8; MESSAGE_SIZE];
        out[0] = CHECKPOINT_VERSION;
        out[1..33].copy_from_slice(genesis_hash);
        out[33..].copy_from_slice(&self.encode());
        out
    }

    fn encode(&self) -> [u8; CHECKPOINT_SIZE] {
        let mut out = [0u8; CHECKPOINT_SIZE];
        out[0..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..40].copy_from_slice(&self.block_id);
        out[40..72].copy_from_slice(&self.bank_hash);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; CHECKPOINT_SIZE] = bytes.try_into().ok()?;
        Some(Self {
            slot: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            block_id: bytes[8..40].try_into().ok()?,
            bank_hash: bytes[40..72].try_into().ok()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinalityError {
    Malformed(&'static str),
    /// The signer is not in the committee (no anchored key, or no stake).
    UnknownSigner(Pubkey),
    /// The signature's level is not the anchored key's level.
    LevelMismatch(Pubkey),
    InvalidSignature(Pubkey),
    /// The signers hold less than the threshold.
    InsufficientStake {
        signed: u64,
        total: u64,
    },
    /// Votes for more than one checkpoint.
    MixedCheckpoints,
    /// A certificate for another block at a slot that already has one.
    ConflictingCertificate {
        slot: u64,
    },
    /// Not evidence: same checkpoint, other voters, or invalid signatures.
    NotEquivocation,
}

/// One validator's ML-DSA vote for a checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointVote {
    pub checkpoint: Checkpoint,
    /// The voter's node identity (the committee key).
    pub voter: Pubkey,
    pub level: Level,
    pub signature: Vec<u8>,
}

impl CheckpointVote {
    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        checkpoint: Checkpoint,
        voter: Pubkey,
    ) -> Self {
        let signature = key
            .sign_protocol_message(&checkpoint.message(genesis_hash), PQ_FINALITY_CONTEXT)
            .expect("the finality context is a protocol context");
        Self {
            checkpoint,
            voter,
            level: key.level(),
            signature,
        }
    }

    /// `version || checkpoint || voter || level || signature`: 2,526 bytes
    /// at ML-DSA-44, 4,733 at ML-DSA-87.
    pub const fn encoded_len(level: Level) -> usize {
        (1 + CHECKPOINT_SIZE + 32 + 1).saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_len(self.level));
        out.push(CHECKPOINT_VERSION);
        out.extend_from_slice(&self.checkpoint.encode());
        out.extend_from_slice(self.voter.as_ref());
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, FinalityError> {
        const HEADER: usize = 1 + CHECKPOINT_SIZE + 32 + 1;
        if bytes.first() != Some(&CHECKPOINT_VERSION) || bytes.len() < HEADER {
            return Err(FinalityError::Malformed("vote header"));
        }
        let level = identity_level(bytes[HEADER - 1]).ok_or(FinalityError::Malformed("level"))?;
        if bytes.len() != Self::encoded_len(level) {
            return Err(FinalityError::Malformed("vote length"));
        }
        Ok(Self {
            checkpoint: Checkpoint::decode(&bytes[1..1 + CHECKPOINT_SIZE])
                .ok_or(FinalityError::Malformed("checkpoint"))?,
            voter: Pubkey::try_from(&bytes[1 + CHECKPOINT_SIZE..HEADER - 1])
                .map_err(|_| FinalityError::Malformed("voter"))?,
            level,
            signature: bytes[HEADER..].to_vec(),
        })
    }

    /// Verify against the voter's anchored key in `committee`; returns its
    /// stake.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        committee: &Committee,
    ) -> Result<u64, FinalityError> {
        verify_signature(
            &self.checkpoint.message(genesis_hash),
            &self.voter,
            self.level,
            &self.signature,
            committee,
        )
    }
}

fn verify_signature(
    message: &[u8],
    voter: &Pubkey,
    level: Level,
    signature: &[u8],
    committee: &Committee,
) -> Result<u64, FinalityError> {
    let member = committee
        .get(voter)
        .ok_or(FinalityError::UnknownSigner(*voter))?;
    if member.level != level {
        return Err(FinalityError::LevelMismatch(*voter));
    }
    if !verify_protocol_message(
        level,
        &member.public_key,
        message,
        PQ_FINALITY_CONTEXT,
        signature,
    ) {
        return Err(FinalityError::InvalidSignature(*voter));
    }
    Ok(member.stake)
}

/// A checkpoint certificate: the votes of one checkpoint, sorted by voter,
/// one per voter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointCertificate {
    pub checkpoint: Checkpoint,
    /// (voter, level, signature), strictly increasing by voter.
    pub signatures: Vec<(Pubkey, Level, Vec<u8>)>,
}

impl CheckpointCertificate {
    /// Build from votes for one checkpoint (one per voter; a repeated voter
    /// keeps its first vote).
    pub fn from_votes(
        votes: impl IntoIterator<Item = CheckpointVote>,
    ) -> Result<Self, FinalityError> {
        let mut checkpoint = None;
        let mut by_voter = BTreeMap::new();
        for vote in votes {
            match checkpoint {
                None => checkpoint = Some(vote.checkpoint),
                Some(c) if c != vote.checkpoint => return Err(FinalityError::MixedCheckpoints),
                Some(_) => (),
            }
            by_voter
                .entry(vote.voter)
                .or_insert((vote.level, vote.signature));
        }
        let checkpoint = checkpoint.ok_or(FinalityError::Malformed("no votes"))?;
        if by_voter.len() > MAX_SIGNERS {
            return Err(FinalityError::Malformed("too many signers"));
        }
        Ok(Self {
            checkpoint,
            signatures: by_voter
                .into_iter()
                .map(|(voter, (level, sig))| (voter, level, sig))
                .collect(),
        })
    }

    /// `version || checkpoint || count (u16 LE) || (voter || level ||
    /// signature)*`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![CHECKPOINT_VERSION];
        out.extend_from_slice(&self.checkpoint.encode());
        out.extend_from_slice(&(self.signatures.len() as u16).to_le_bytes());
        for (voter, level, signature) in &self.signatures {
            out.extend_from_slice(voter.as_ref());
            out.push(level.as_u8());
            out.extend_from_slice(signature);
        }
        out
    }

    /// Encoded size of a certificate with `signers` signatures at `level`.
    pub const fn encoded_len(level: Level, signers: usize) -> usize {
        (1 + CHECKPOINT_SIZE + 2)
            .saturating_add(signers.saturating_mul(33usize.saturating_add(level.signature_size())))
    }

    /// Strict decode: known levels, exact lengths, voters strictly
    /// increasing (no duplicates), no trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, FinalityError> {
        const HEADER: usize = 1 + CHECKPOINT_SIZE + 2;
        if bytes.first() != Some(&CHECKPOINT_VERSION) || bytes.len() < HEADER {
            return Err(FinalityError::Malformed("certificate header"));
        }
        let checkpoint = Checkpoint::decode(&bytes[1..1 + CHECKPOINT_SIZE])
            .ok_or(FinalityError::Malformed("checkpoint"))?;
        let count = usize::from(u16::from_le_bytes([bytes[HEADER - 2], bytes[HEADER - 1]]));
        let mut rest = &bytes[HEADER..];
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            if rest.len() < 33 {
                return Err(FinalityError::Malformed("truncated"));
            }
            let voter =
                Pubkey::try_from(&rest[..32]).map_err(|_| FinalityError::Malformed("voter"))?;
            let level = identity_level(rest[32]).ok_or(FinalityError::Malformed("level"))?;
            let end = 33usize.saturating_add(level.signature_size());
            if rest.len() < end {
                return Err(FinalityError::Malformed("truncated"));
            }
            if signatures
                .last()
                .is_some_and(|(prev, _, _): &(Pubkey, Level, Vec<u8>)| *prev >= voter)
            {
                return Err(FinalityError::Malformed("voters not strictly increasing"));
            }
            signatures.push((voter, level, rest[33..end].to_vec()));
            rest = &rest[end..];
        }
        if !rest.is_empty() {
            return Err(FinalityError::Malformed("trailing bytes"));
        }
        Ok(Self {
            checkpoint,
            signatures,
        })
    }

    /// Verify every signature against `committee` and the stake threshold
    /// (`threshold_bps` of all the epoch stake). Returns the signed stake.
    /// Cheap checks (membership, levels, stake) run before any ML-DSA
    /// verification, so an under-threshold certificate costs no verify.
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        committee: &Committee,
        threshold_bps: u16,
    ) -> Result<u64, FinalityError> {
        let mut signed = 0u64;
        for (voter, level, _) in &self.signatures {
            let member = committee
                .get(voter)
                .ok_or(FinalityError::UnknownSigner(*voter))?;
            if member.level != *level {
                return Err(FinalityError::LevelMismatch(*voter));
            }
            signed = signed.saturating_add(member.stake);
        }
        if !committee.reaches(signed, threshold_bps) {
            return Err(FinalityError::InsufficientStake {
                signed,
                total: committee.total_stake(),
            });
        }
        let message = self.checkpoint.message(genesis_hash);
        for (voter, level, signature) in &self.signatures {
            verify_signature(&message, voter, *level, signature, committee)?;
        }
        Ok(signed)
    }
}

/// Collects checkpoint votes into certificates.
#[derive(Debug, Default)]
pub struct CheckpointAggregator {
    votes: HashMap<Checkpoint, (u64, Vec<CheckpointVote>)>,
    /// voter -> checkpoint it voted for, per slot (equivocation detection).
    voted: HashMap<(u64, Pubkey), CheckpointVote>,
}

/// What [`CheckpointAggregator::add_vote`] did with a vote.
#[derive(Debug, PartialEq, Eq)]
pub enum AggregatorEvent {
    /// Verified and counted; not at the threshold yet.
    Counted,
    /// Already had this voter's vote for this checkpoint.
    Duplicate,
    /// The vote completed a certificate.
    Certificate(CheckpointCertificate),
    /// The voter signed two checkpoints for one slot.
    Equivocation(Box<CheckpointEquivocation>),
}

impl CheckpointAggregator {
    pub fn add_vote(
        &mut self,
        vote: CheckpointVote,
        genesis_hash: &[u8; 32],
        committee: &Committee,
        threshold_bps: u16,
    ) -> Result<AggregatorEvent, FinalityError> {
        let stake = vote.verify(genesis_hash, committee)?;
        let key = (vote.checkpoint.slot, vote.voter);
        if let Some(previous) = self.voted.get(&key) {
            return Ok(if previous.checkpoint == vote.checkpoint {
                AggregatorEvent::Duplicate
            } else {
                AggregatorEvent::Equivocation(Box::new(CheckpointEquivocation {
                    first: previous.clone(),
                    second: vote,
                }))
            });
        }
        self.voted.insert(key, vote.clone());
        let entry = self.votes.entry(vote.checkpoint).or_default();
        let was_complete = committee.reaches(entry.0, threshold_bps);
        entry.0 = entry.0.saturating_add(stake);
        entry.1.push(vote);
        if !was_complete && committee.reaches(entry.0, threshold_bps) {
            return CheckpointCertificate::from_votes(entry.1.iter().cloned())
                .map(AggregatorEvent::Certificate);
        }
        Ok(AggregatorEvent::Counted)
    }

    /// Forget checkpoints below `slot`.
    pub fn purge_below(&mut self, slot: u64) {
        self.votes.retain(|c, _| c.slot >= slot);
        self.voted.retain(|(s, _), _| *s >= slot);
    }
}

/// Two valid checkpoint votes by one validator for two checkpoints of one
/// slot: slashable evidence that needs no BLS and no Ed25519.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointEquivocation {
    pub first: CheckpointVote,
    pub second: CheckpointVote,
}

impl CheckpointEquivocation {
    pub fn verify(
        &self,
        genesis_hash: &[u8; 32],
        committee: &Committee,
    ) -> Result<Pubkey, FinalityError> {
        if self.first.voter != self.second.voter
            || self.first.checkpoint.slot != self.second.checkpoint.slot
            || self.first.checkpoint == self.second.checkpoint
        {
            return Err(FinalityError::NotEquivocation);
        }
        self.first.verify(genesis_hash, committee)?;
        self.second.verify(genesis_hash, committee)?;
        Ok(self.first.voter)
    }
}

/// The highest checkpoint covered by a verified certificate.
#[derive(Debug, Default)]
pub struct PqFinalityTracker {
    certified: BTreeMap<u64, Checkpoint>,
}

impl PqFinalityTracker {
    /// Record a verified certificate. A certificate for another block at a
    /// slot that already has one means at least 20 % of the stake signed
    /// two checkpoints (or ML-DSA is broken): the node must halt and alert.
    pub fn apply(&mut self, certificate: &CheckpointCertificate) -> Result<(), FinalityError> {
        let checkpoint = certificate.checkpoint;
        match self.certified.get(&checkpoint.slot) {
            Some(existing) if *existing != checkpoint => {
                Err(FinalityError::ConflictingCertificate {
                    slot: checkpoint.slot,
                })
            }
            _ => {
                self.certified.insert(checkpoint.slot, checkpoint);
                Ok(())
            }
        }
    }

    /// The latest PQ-certified checkpoint.
    pub fn latest(&self) -> Option<&Checkpoint> {
        self.certified.values().next_back()
    }

    /// Whether a BLS finalization of (`slot`, `block_id`) is final against
    /// a quantum attacker: a certified checkpoint at or after `slot` exists
    /// (the caller checks that it descends from `block_id`), or this is the
    /// certified checkpoint itself.
    pub fn covers(&self, slot: u64, block_id: &[u8; 32]) -> bool {
        match self.certified.get(&slot) {
            Some(c) => c.block_id == *block_id,
            None => self.certified.range(slot..).next().is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{committee::tests::make_committee, fragment},
    };

    const GENESIS: [u8; 32] = [0x6e; 32];

    fn checkpoint(slot: u64, tag: u8) -> Checkpoint {
        Checkpoint {
            slot,
            block_id: [tag; 32],
            bank_hash: [tag.wrapping_add(1); 32],
        }
    }

    #[test]
    fn checkpoint_slots() {
        assert!(!Checkpoint::is_checkpoint_slot(0, 900));
        assert!(Checkpoint::is_checkpoint_slot(900, 900));
        assert!(!Checkpoint::is_checkpoint_slot(901, 900));
        assert!(!Checkpoint::is_checkpoint_slot(900, 0));
    }

    #[test]
    fn vote_roundtrip_and_sizes() {
        for (level, size) in [(Level::MlDsa44, 2_526), (Level::MlDsa87, 4_733)] {
            let (committee, keys) = make_committee(level, &[10]);
            let (voter, key) = &keys[0];
            let vote = CheckpointVote::sign(key, &GENESIS, checkpoint(900, 1), *voter);
            let bytes = vote.encode();
            assert_eq!(bytes.len(), size);
            assert_eq!(CheckpointVote::encoded_len(level), size);
            // One vote is larger than one packet (1,232) and one Votor
            // datagram (1,280).
            assert!(size > 1_280);
            assert_eq!(CheckpointVote::decode(&bytes).unwrap(), vote);
            assert_eq!(vote.verify(&GENESIS, &committee), Ok(10));
            // Another cluster.
            assert_eq!(
                vote.verify(&[0; 32], &committee),
                Err(FinalityError::InvalidSignature(*voter))
            );
            // Truncated / bad level.
            assert!(CheckpointVote::decode(&bytes[..bytes.len() - 1]).is_err());
            let mut bad = bytes.clone();
            bad[1 + CHECKPOINT_SIZE + 32] = 65;
            assert!(CheckpointVote::decode(&bad).is_err());
        }
    }

    #[test]
    fn vote_travels_in_fragments() {
        let (committee, keys) = make_committee(Level::MlDsa87, &[10]);
        let (voter, key) = &keys[0];
        let vote = CheckpointVote::sign(key, &GENESIS, checkpoint(900, 1), *voter);
        let packets = fragment::fragment(&vote.encode(), fragment::PACKET_MTU).unwrap();
        assert_eq!(packets.len(), 4);
        let mut reassembler = fragment::Reassembler::new(8);
        let mut out = None;
        for packet in packets.iter().rev() {
            assert!(packet.len() <= fragment::PACKET_MTU);
            out = reassembler.insert(packet).unwrap();
        }
        let vote2 = CheckpointVote::decode(&out.unwrap()).unwrap();
        assert_eq!(vote2.verify(&GENESIS, &committee), Ok(10));
    }

    #[test]
    fn certificate_threshold_and_verify() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[30, 25, 20, 15, 10]);
        let cp = checkpoint(1_800, 7);
        let votes: Vec<_> = keys
            .iter()
            .map(|(voter, key)| CheckpointVote::sign(key, &GENESIS, cp, *voter))
            .collect();
        // 30 + 25 = 55 % < 60 %.
        let cert = CheckpointCertificate::from_votes(votes[..2].iter().cloned()).unwrap();
        assert_eq!(
            cert.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS),
            Err(FinalityError::InsufficientStake {
                signed: 55,
                total: 100
            })
        );
        // + 20 = 75 %.
        let cert = CheckpointCertificate::from_votes(votes[..3].iter().cloned()).unwrap();
        assert_eq!(
            cert.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS),
            Ok(75)
        );
        let bytes = cert.encode();
        assert_eq!(
            bytes.len(),
            CheckpointCertificate::encoded_len(Level::MlDsa44, 3)
        );
        assert_eq!(CheckpointCertificate::decode(&bytes).unwrap(), cert);
        // A forged signature fails even above the threshold.
        let mut forged = cert.clone();
        forged.signatures[1].2[100] ^= 1;
        assert!(matches!(
            forged.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS),
            Err(FinalityError::InvalidSignature(_))
        ));
        // Unknown signer.
        let mut unknown = cert.clone();
        unknown.signatures[0].0 = Pubkey::new_unique();
        unknown.signatures.sort_by_key(|s| s.0);
        assert!(matches!(
            unknown.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS),
            Err(FinalityError::UnknownSigner(_))
        ));
        // Duplicate voters are refused on decode.
        let mut dup = cert.clone();
        dup.signatures[1] = dup.signatures[0].clone();
        assert!(CheckpointCertificate::decode(&dup.encode()).is_err());
        // Mixed checkpoints.
        let other = CheckpointVote::sign(&keys[4].1, &GENESIS, checkpoint(1_800, 8), keys[4].0);
        assert_eq!(
            CheckpointCertificate::from_votes([votes[0].clone(), other]),
            Err(FinalityError::MixedCheckpoints)
        );
    }

    #[test]
    fn aggregator_builds_certificate_and_catches_equivocation() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[30, 25, 20, 15, 10]);
        let cp = checkpoint(900, 1);
        let mut agg = CheckpointAggregator::default();
        let vote =
            |i: usize, c: Checkpoint| CheckpointVote::sign(&keys[i].1, &GENESIS, c, keys[i].0);
        let add = |agg: &mut CheckpointAggregator, v| {
            agg.add_vote(v, &GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS)
        };
        assert_eq!(add(&mut agg, vote(0, cp)), Ok(AggregatorEvent::Counted));
        assert_eq!(add(&mut agg, vote(0, cp)), Ok(AggregatorEvent::Duplicate));
        assert_eq!(add(&mut agg, vote(1, cp)), Ok(AggregatorEvent::Counted));
        let Ok(AggregatorEvent::Certificate(cert)) = add(&mut agg, vote(2, cp)) else {
            panic!("expected a certificate");
        };
        assert_eq!(
            cert.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS),
            Ok(75)
        );
        // Later votes do not produce a second certificate.
        assert_eq!(add(&mut agg, vote(3, cp)), Ok(AggregatorEvent::Counted));
        // Equivocation.
        let Ok(AggregatorEvent::Equivocation(evidence)) =
            add(&mut agg, vote(4, cp)).and_then(|_| add(&mut agg, vote(4, checkpoint(900, 2))))
        else {
            panic!("expected equivocation");
        };
        assert_eq!(evidence.verify(&GENESIS, &committee), Ok(keys[4].0));
        // Not evidence: one checkpoint twice.
        let same = CheckpointEquivocation {
            first: vote(4, cp),
            second: vote(4, cp),
        };
        assert_eq!(
            same.verify(&GENESIS, &committee),
            Err(FinalityError::NotEquivocation)
        );
        // A vote that does not verify is refused before it is counted.
        let mut bad = vote(3, checkpoint(1_800, 3));
        bad.signature[0] ^= 1;
        assert!(add(&mut agg, bad).is_err());
        agg.purge_below(1_000);
        assert!(agg.votes.is_empty() && agg.voted.is_empty());
    }

    #[test]
    fn tracker_detects_conflicting_finality() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[40, 40, 20]);
        let sign_all = |c: Checkpoint, who: &[usize]| {
            CheckpointCertificate::from_votes(
                who.iter()
                    .map(|i| CheckpointVote::sign(&keys[*i].1, &GENESIS, c, keys[*i].0)),
            )
            .unwrap()
        };
        let a = sign_all(checkpoint(900, 1), &[0, 1]);
        a.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS)
            .unwrap();
        let mut tracker = PqFinalityTracker::default();
        tracker.apply(&a).unwrap();
        tracker.apply(&a).unwrap();
        assert!(tracker.covers(900, &[1; 32]));
        assert!(!tracker.covers(900, &[2; 32]));
        assert!(tracker.covers(899, &[9; 32]));
        assert!(!tracker.covers(901, &[9; 32]));
        // Conflicting finality at a checkpoint (needs 20 % double signers:
        // validator 1 signs both).
        let b = sign_all(checkpoint(900, 2), &[1, 2]);
        b.verify(&GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS)
            .unwrap();
        assert_eq!(
            tracker.apply(&b),
            Err(FinalityError::ConflictingCertificate { slot: 900 })
        );
        assert_eq!(tracker.latest(), Some(&checkpoint(900, 1)));
    }

    #[test]
    fn certificate_sizes() {
        // Sizes quoted in docs/x1-pq/01-votor-certificates.md.
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa44, 1),
            75 + 2_453
        );
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa44, 100),
            245_375
        );
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa87, 100),
            466_075
        );
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa44, 400),
            981_275
        );
    }
}
