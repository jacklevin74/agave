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
//! * the slots are cut into intervals of [`DEFAULT_CHECKPOINT_INTERVAL`];
//!   the checkpoint of interval `k >= 1` is the **first finalized block with
//!   slot >= k * interval** (a skipped boundary slot moves it to the next
//!   finalized block instead of losing the interval), and each staked
//!   validator signs it ([`Checkpoint`]: interval, slot, block id, bank hash)
//!   with its anchored ML-DSA identity key ([`CheckpointVote`]);
//! * a [`CheckpointCertificate`] is the sorted list of those signatures,
//!   valid for a [`Committee`] once the signers hold at least
//!   [`CHECKPOINT_THRESHOLD_BPS`] of all the epoch stake;
//! * a node treats a BLS finalization as final against a quantum attacker
//!   only once a checkpoint certificate covers it ([`PqFinalityTracker`]),
//!   and two certificates for different checkpoints of one interval, or
//!   two checkpoint votes by one validator for one interval
//!   ([`CheckpointEquivocation`]), are evidence that halts it.
//!
//! The message every voter signs for one checkpoint is the same bytes
//! ([`Checkpoint::message`]), so a future aggregation (a STARK over the
//! signatures, or a lattice aggregate) can replace the list without changing
//! the votes.

use {
    crate::committee::Committee,
    solana_pubkey::Pubkey,
    std::collections::{BTreeMap, HashMap, HashSet},
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_FINALITY_CONTEXT, identity_level, verify_protocol_message,
    },
};

/// Version of the checkpoint message and encodings. Version 2 (external
/// audit M4) binds the message to a [`CheckpointDomain`]: genesis hash,
/// shred version and interval length.
pub const CHECKPOINT_VERSION: u8 = 2;
/// Slots between two checkpoints (900 slots: 6 minutes at 400 ms).
pub const DEFAULT_CHECKPOINT_INTERVAL: u64 = 900;
/// Stake a certificate needs, in basis points of all the epoch stake: the
/// Votor finalization threshold (60 %), so that two conflicting checkpoint
/// certificates need the same 20 % of equivocating stake as two conflicting
/// BLS finalizations.
pub const CHECKPOINT_THRESHOLD_BPS: u16 = 6_000;
/// Size of the signed message.
pub const MESSAGE_SIZE: usize = 1 + DOMAIN_SIZE + CHECKPOINT_SIZE;
/// Encoded [`CheckpointDomain`]: genesis hash, shred version, interval.
const DOMAIN_SIZE: usize = 32 + 2 + 8;

/// What a checkpoint vote is valid for (external audit M4): one cluster
/// (genesis hash), one restart of it (shred version, which changes with every
/// hard fork, so votes and certificates from before a rollback restart do
/// not verify after it), and one interval length (votes cut with another
/// interval never count).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CheckpointDomain {
    pub genesis_hash: [u8; 32],
    pub shred_version: u16,
    pub interval: u64,
}

impl CheckpointDomain {
    fn encode(&self) -> [u8; DOMAIN_SIZE] {
        let mut out = [0u8; DOMAIN_SIZE];
        out[0..32].copy_from_slice(&self.genesis_hash);
        out[32..34].copy_from_slice(&self.shred_version.to_le_bytes());
        out[34..42].copy_from_slice(&self.interval.to_le_bytes());
        out
    }
}
/// Encoded checkpoint: interval index, slot, block id, bank hash.
const CHECKPOINT_SIZE: usize = 8 + 8 + 32 + 32;
/// Upper bound on the signers of one certificate (Votor's rank space).
pub const MAX_SIGNERS: usize = u16::MAX as usize;

/// The checkpoint of one interval: the first finalized block with slot
/// `>= interval_index * interval`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Checkpoint {
    /// `k >= 1`: the interval this is the checkpoint of.
    pub interval_index: u64,
    pub slot: u64,
    pub block_id: [u8; 32],
    pub bank_hash: [u8; 32],
}

impl Checkpoint {
    /// The interval `slot` falls in (`None` for a zero interval).
    pub fn interval_of(slot: u64, interval: u64) -> Option<u64> {
        slot.checked_div(interval)
    }

    /// Whether this is a well-formed checkpoint for `interval`: `k >= 1` and
    /// its block at or after the interval's first slot. That it is the
    /// *first* finalized block there is the voter's local check against its
    /// finalized chain; two different checkpoints of one interval by one
    /// voter are equivocation.
    pub fn is_valid_for(&self, interval: u64) -> bool {
        self.interval_index != 0
            && self
                .interval_index
                .checked_mul(interval)
                .is_some_and(|start| interval != 0 && self.slot >= start)
    }

    /// The signed message: `version || genesis hash || shred version ||
    /// interval || interval index || slot || block id || bank hash`. The
    /// domain binds it to one cluster, one restart and one interval length.
    pub fn message(&self, domain: &CheckpointDomain) -> [u8; MESSAGE_SIZE] {
        let mut out = [0u8; MESSAGE_SIZE];
        out[0] = CHECKPOINT_VERSION;
        out[1..1 + DOMAIN_SIZE].copy_from_slice(&domain.encode());
        out[1 + DOMAIN_SIZE..].copy_from_slice(&self.encode());
        out
    }

    fn encode(&self) -> [u8; CHECKPOINT_SIZE] {
        let mut out = [0u8; CHECKPOINT_SIZE];
        out[0..8].copy_from_slice(&self.interval_index.to_le_bytes());
        out[8..16].copy_from_slice(&self.slot.to_le_bytes());
        out[16..48].copy_from_slice(&self.block_id);
        out[48..80].copy_from_slice(&self.bank_hash);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; CHECKPOINT_SIZE] = bytes.try_into().ok()?;
        Some(Self {
            interval_index: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            slot: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            block_id: bytes[16..48].try_into().ok()?,
            bank_hash: bytes[48..80].try_into().ok()?,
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
    /// A certificate for another checkpoint of an interval that already has
    /// one.
    ConflictingCertificate {
        interval_index: u64,
    },
    /// Not a well-formed checkpoint for the aggregator's interval.
    NotACheckpoint,
    /// An interval outside the aggregator's window (purged, or too far
    /// ahead).
    OutOfWindow {
        interval_index: u64,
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
        domain: &CheckpointDomain,
        checkpoint: Checkpoint,
        voter: Pubkey,
    ) -> Self {
        let signature = key
            .sign_protocol_message(&checkpoint.message(domain), PQ_FINALITY_CONTEXT)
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
        domain: &CheckpointDomain,
        committee: &Committee,
    ) -> Result<u64, FinalityError> {
        verify_signature(
            &self.checkpoint.message(domain),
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
        // External audit I6: no allocation beyond what the bytes can hold.
        let mut signatures = Vec::with_capacity(count.min(rest.len() / 33));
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
        domain: &CheckpointDomain,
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
        let message = self.checkpoint.message(domain);
        for (voter, level, signature) in &self.signatures {
            verify_signature(&message, voter, *level, signature, committee)?;
        }
        Ok(signed)
    }

    /// SIGAUDIT NC3 (bootstrap): verify the signatures of the `pinned`
    /// validators (node identity → level and public key, opened against the
    /// operator's pinned commitments) that this certificate carries, and
    /// return their voters. A pinned signer whose signature does not verify
    /// fails the whole certificate; signers without a pin are not checked (a
    /// booting node has no trusted stake view; the checkpoint service
    /// re-verifies the certificate against the full committee once running).
    pub fn verify_pinned(
        &self,
        domain: &CheckpointDomain,
        pinned: &HashMap<Pubkey, (Level, Vec<u8>)>,
    ) -> Result<Vec<Pubkey>, FinalityError> {
        let message = self.checkpoint.message(domain);
        let mut signers = vec![];
        for (voter, level, signature) in &self.signatures {
            let Some((pinned_level, public_key)) = pinned.get(voter) else {
                continue;
            };
            if pinned_level != level {
                return Err(FinalityError::LevelMismatch(*voter));
            }
            if !verify_protocol_message(
                *level,
                public_key,
                &message,
                PQ_FINALITY_CONTEXT,
                signature,
            ) {
                return Err(FinalityError::InvalidSignature(*voter));
            }
            signers.push(*voter);
        }
        Ok(signers)
    }
}

/// Collects checkpoint votes into certificates. Bounded: it only accepts
/// votes for well-formed checkpoints of the intervals in its window
/// (`lowest ..= lowest + window - 1`).
#[derive(Debug)]
pub struct CheckpointAggregator {
    interval: u64,
    window: u64,
    /// The lowest interval accepted (everything below is purged).
    lowest: u64,
    votes: HashMap<Checkpoint, (u64, Vec<CheckpointVote>)>,
    /// voter -> checkpoint it voted for, per interval (equivocation
    /// detection).
    voted: HashMap<(u64, Pubkey), CheckpointVote>,
    /// (interval, voter) already reported as equivocating (external audit
    /// L12): further conflicting votes are dropped unverified and
    /// unreported.
    equivocated: HashSet<(u64, Pubkey)>,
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
    /// An aggregator for checkpoints every `interval` slots that accepts the
    /// `window` intervals from interval 1 on (see [`Self::purge_below`]).
    pub fn new(interval: u64, window: u64) -> Self {
        Self {
            interval,
            window,
            lowest: 1,
            votes: HashMap::new(),
            voted: HashMap::new(),
            equivocated: HashSet::new(),
        }
    }

    pub fn add_vote(
        &mut self,
        vote: CheckpointVote,
        domain: &CheckpointDomain,
        committee: &Committee,
        threshold_bps: u16,
    ) -> Result<AggregatorEvent, FinalityError> {
        // Cheap checks first: shape, window, then a vote already held for
        // this interval and voter (no ML-DSA verify for a replayed vote).
        if !vote.checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        let interval_index = vote.checkpoint.interval_index;
        if interval_index < self.lowest || interval_index >= self.lowest.saturating_add(self.window)
        {
            return Err(FinalityError::OutOfWindow { interval_index });
        }
        let key = (interval_index, vote.voter);
        if let Some(previous) = self.voted.get(&key) {
            // External audit L12: once the voter is reported for the
            // interval, a replayed (or further) conflicting vote costs no
            // ML-DSA verify and is not reported again.
            if previous.checkpoint == vote.checkpoint || self.equivocated.contains(&key) {
                return Ok(AggregatorEvent::Duplicate);
            }
            // A second checkpoint for the interval: evidence only if it
            // verifies (the held one did).
            vote.verify(domain, committee)?;
            self.equivocated.insert(key);
            return Ok(AggregatorEvent::Equivocation(Box::new(
                CheckpointEquivocation {
                    first: previous.clone(),
                    second: vote,
                },
            )));
        }
        let stake = vote.verify(domain, committee)?;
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

    /// Forget the intervals below `interval_index` and move the window up
    /// (call with the interval of the latest PQ-certified checkpoint).
    pub fn purge_below(&mut self, interval_index: u64) {
        self.lowest = self.lowest.max(interval_index);
        let lowest = self.lowest;
        self.votes.retain(|c, _| c.interval_index >= lowest);
        self.voted.retain(|(k, _), _| *k >= lowest);
        self.equivocated.retain(|(k, _)| *k >= lowest);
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
        domain: &CheckpointDomain,
        committee: &Committee,
    ) -> Result<Pubkey, FinalityError> {
        if self.first.voter != self.second.voter
            || self.first.checkpoint.interval_index != self.second.checkpoint.interval_index
            || self.first.checkpoint == self.second.checkpoint
        {
            return Err(FinalityError::NotEquivocation);
        }
        self.first.verify(domain, committee)?;
        self.second.verify(domain, committee)?;
        Ok(self.first.voter)
    }
}

/// The highest checkpoint covered by a verified certificate.
#[derive(Debug, Default)]
pub struct PqFinalityTracker {
    /// Interval index -> its certified checkpoint.
    certified: BTreeMap<u64, Checkpoint>,
    /// Review 15 nit 10 (b): intervals below this are no longer kept
    /// ([`Self::purge_below`]).
    floor: u64,
}

impl PqFinalityTracker {
    /// Record a verified certificate. A certificate for another checkpoint
    /// of an interval that already has one means at least 20 % of the stake
    /// signed two checkpoints (or ML-DSA is broken): the node must halt and
    /// alert.
    pub fn apply(&mut self, certificate: &CheckpointCertificate) -> Result<(), FinalityError> {
        let checkpoint = certificate.checkpoint;
        // Review 15 nit 10 (b): an interval below the floor is behind the
        // root (the aggregator drops its votes too): not kept again.
        if checkpoint.interval_index < self.floor {
            return Ok(());
        }
        match self.certified.get(&checkpoint.interval_index) {
            Some(existing) if *existing != checkpoint => {
                Err(FinalityError::ConflictingCertificate {
                    interval_index: checkpoint.interval_index,
                })
            }
            _ => {
                self.certified.insert(checkpoint.interval_index, checkpoint);
                Ok(())
            }
        }
    }

    /// Review 15 nit 10 (b): forget the certified checkpoints of intervals
    /// below `lowest` (called with the aggregator's purge, as the root
    /// advances), except the latest one.
    pub fn purge_below(&mut self, lowest: u64) {
        self.floor = self.floor.max(lowest);
        let latest = self.certified.keys().next_back().copied();
        self.certified
            .retain(|k, _| *k >= lowest || Some(*k) == latest);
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
        match self.certified.values().find(|c| c.slot == slot) {
            Some(c) => c.block_id == *block_id,
            None => self.certified.values().any(|c| c.slot > slot),
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{committee::tests::make_committee, fragment},
    };

    const GENESIS: CheckpointDomain = CheckpointDomain {
        genesis_hash: [0x6e; 32],
        shred_version: 7,
        interval: DEFAULT_CHECKPOINT_INTERVAL,
    };

    fn checkpoint(slot: u64, tag: u8) -> Checkpoint {
        Checkpoint {
            interval_index: slot / DEFAULT_CHECKPOINT_INTERVAL,
            slot,
            block_id: [tag; 32],
            bank_hash: [tag.wrapping_add(1); 32],
        }
    }

    #[test]
    fn checkpoint_rule() {
        let at = |interval_index, slot| Checkpoint {
            interval_index,
            slot,
            block_id: [1; 32],
            bank_hash: [2; 32],
        };
        assert_eq!(Checkpoint::interval_of(1_799, 900), Some(1));
        assert_eq!(Checkpoint::interval_of(1, 0), None);
        assert!(at(1, 900).is_valid_for(900));
        // Boundary slot skipped: the first finalized block after it is the
        // checkpoint of the interval (review S5).
        assert!(at(1, 903).is_valid_for(900));
        assert!(!at(1, 899).is_valid_for(900));
        assert!(!at(0, 0).is_valid_for(900));
        assert!(!at(1, 900).is_valid_for(0));
        assert!(!at(u64::MAX, u64::MAX).is_valid_for(900));
    }

    #[test]
    fn vote_roundtrip_and_sizes() {
        for (level, size) in [(Level::MlDsa44, 2_534), (Level::MlDsa87, 4_741)] {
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
            // Another cluster, another restart of this one (external audit
            // M4: shred version), another interval length.
            for other in [
                CheckpointDomain {
                    genesis_hash: [0; 32],
                    ..GENESIS
                },
                CheckpointDomain {
                    shred_version: GENESIS.shred_version + 1,
                    ..GENESIS
                },
                CheckpointDomain {
                    interval: 64,
                    ..GENESIS
                },
            ] {
                assert_eq!(
                    vote.verify(&other, &committee),
                    Err(FinalityError::InvalidSignature(*voter))
                );
            }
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

    /// SIGAUDIT NC3: a certificate checked against pinned keys only returns
    /// the pinned signers; a pinned signer's bad signature, or another
    /// domain, fails it; unpinned signers are not checked.
    #[test]
    fn certificate_verify_pinned() {
        let (_, keys) = make_committee(Level::MlDsa44, &[30, 25, 20, 15, 10]);
        let cp = checkpoint(1_800, 7);
        let votes: Vec<_> = keys
            .iter()
            .map(|(voter, key)| CheckpointVote::sign(key, &GENESIS, cp, *voter))
            .collect();
        let cert = CheckpointCertificate::from_votes(votes[..3].iter().cloned()).unwrap();
        let pin = |i: usize| (keys[i].0, (Level::MlDsa44, keys[i].1.public_key().to_vec()));
        let pinned: HashMap<_, _> = [pin(0), pin(2), pin(4)].into_iter().collect();
        let mut signers = cert.verify_pinned(&GENESIS, &pinned).unwrap();
        signers.sort();
        let mut expected = vec![keys[0].0, keys[2].0];
        expected.sort();
        assert_eq!(signers, expected);
        // Another restart of the cluster.
        let restarted = CheckpointDomain {
            shred_version: GENESIS.shred_version + 1,
            ..GENESIS
        };
        assert!(cert.verify_pinned(&restarted, &pinned).is_err());
        // A pinned signer's forged signature fails the certificate; an
        // unpinned one's is not looked at.
        let position = |voter| {
            cert.signatures
                .iter()
                .position(|(v, _, _)| *v == voter)
                .unwrap()
        };
        let mut forged = cert.clone();
        forged.signatures[position(keys[2].0)].2[100] ^= 1;
        assert_eq!(
            forged.verify_pinned(&GENESIS, &pinned),
            Err(FinalityError::InvalidSignature(keys[2].0))
        );
        let mut forged = cert.clone();
        forged.signatures[position(keys[1].0)].2[100] ^= 1;
        assert_eq!(forged.verify_pinned(&GENESIS, &pinned).unwrap().len(), 2);
    }

    #[test]
    fn aggregator_builds_certificate_and_catches_equivocation() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[30, 25, 20, 15, 10]);
        let cp = checkpoint(900, 1);
        let mut agg = CheckpointAggregator::new(DEFAULT_CHECKPOINT_INTERVAL, 4);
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
        // External audit L12: replayed, or a third checkpoint, or bytes that
        // would not even verify: no second report (and no verify).
        assert_eq!(
            add(&mut agg, vote(4, checkpoint(900, 2))),
            Ok(AggregatorEvent::Duplicate)
        );
        assert_eq!(
            add(&mut agg, vote(4, checkpoint(900, 3))),
            Ok(AggregatorEvent::Duplicate)
        );
        let mut unverifiable = vote(4, checkpoint(900, 4));
        unverifiable.signature[0] ^= 1;
        assert_eq!(add(&mut agg, unverifiable), Ok(AggregatorEvent::Duplicate));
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
        agg.purge_below(2);
        assert!(agg.votes.is_empty() && agg.voted.is_empty() && agg.equivocated.is_empty());
    }

    /// Review S9: the aggregator checks shape, window and held votes before
    /// any ML-DSA verification, and stays bounded.
    #[test]
    fn aggregator_is_bounded_and_cheap_on_replays() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[30, 25, 20, 15, 10]);
        let mut agg = CheckpointAggregator::new(DEFAULT_CHECKPOINT_INTERVAL, 2);
        let vote =
            |i: usize, c: Checkpoint| CheckpointVote::sign(&keys[i].1, &GENESIS, c, keys[i].0);
        let add = |agg: &mut CheckpointAggregator, v| {
            agg.add_vote(v, &GENESIS, &committee, CHECKPOINT_THRESHOLD_BPS)
        };
        // Not a checkpoint: block before its interval's first slot.
        let mut early = checkpoint(900, 1);
        early.slot = 899;
        assert_eq!(
            add(&mut agg, vote(0, early)),
            Err(FinalityError::NotACheckpoint)
        );
        // Window: intervals 1 and 2 only.
        assert_eq!(
            add(&mut agg, vote(0, checkpoint(2_700, 1))),
            Err(FinalityError::OutOfWindow { interval_index: 3 })
        );
        assert_eq!(
            add(&mut agg, vote(0, checkpoint(1_800, 1))),
            Ok(AggregatorEvent::Counted)
        );
        // A replayed vote is a duplicate before any verification: even with
        // a corrupted signature it costs a lookup, not a verify.
        let mut replay = vote(0, checkpoint(1_800, 1));
        replay.signature[0] ^= 1;
        assert_eq!(add(&mut agg, replay), Ok(AggregatorEvent::Duplicate));
        // A conflicting vote must verify to be evidence.
        let mut forged = vote(0, checkpoint(1_800, 2));
        forged.signature[0] ^= 1;
        assert!(matches!(
            add(&mut agg, forged),
            Err(FinalityError::InvalidSignature(_))
        ));
        // A skipped boundary slot: the interval's checkpoint is a later block.
        let mut late = checkpoint(900, 3);
        late.slot = 904;
        assert_eq!(add(&mut agg, vote(1, late)), Ok(AggregatorEvent::Counted));
        // Purging moves the window.
        agg.purge_below(2);
        assert_eq!(
            add(&mut agg, vote(2, late)),
            Err(FinalityError::OutOfWindow { interval_index: 1 })
        );
        assert_eq!(
            add(&mut agg, vote(2, checkpoint(2_700, 1))),
            Ok(AggregatorEvent::Counted)
        );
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
            Err(FinalityError::ConflictingCertificate { interval_index: 1 })
        );
        assert_eq!(tracker.latest(), Some(&checkpoint(900, 1)));
        // Review 15 nit 10 (b): pruned as the root advances, keeping the
        // latest; an interval below the floor is not kept again.
        let c = sign_all(checkpoint(1_800, 3), &[0, 1]);
        tracker.apply(&c).unwrap();
        tracker.purge_below(2);
        assert_eq!(tracker.certified.len(), 1);
        assert_eq!(tracker.latest(), Some(&checkpoint(1_800, 3)));
        tracker.apply(&a).unwrap();
        assert_eq!(tracker.certified.len(), 1);
        assert!(tracker.covers(900, &[9; 32]));
        tracker.purge_below(5);
        assert_eq!(tracker.latest(), Some(&checkpoint(1_800, 3)));
    }

    #[test]
    fn certificate_sizes() {
        // Sizes quoted in docs/x1-pq/01-votor-certificates.md.
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa44, 1),
            83 + 2_453
        );
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa44, 100),
            245_383
        );
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa87, 100),
            466_083
        );
        assert_eq!(
            CheckpointCertificate::encoded_len(Level::MlDsa44, 400),
            981_283
        );
    }
}
