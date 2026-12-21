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
//!   valid for a [`CheckpointCommittee`] once the signers' vote accounts,
//!   admitted under the same node identity in the block's epoch `E` and in
//!   `E + 1`, hold at least 60 % of all the admitted stake of **both**
//!   epochs. Signatures are checked against `E`'s anchored keys; a key
//!   rotated in `E + 1` does not take the account out of the tally
//!   (SIMD-0772; [`crate::checkpoint_committee`]);
//! * a node treats a BLS finalization as final against a quantum attacker
//!   only once a checkpoint certificate covers it ([`PqFinalityTracker`]),
//!   and two certificates for different checkpoints of one interval, or
//!   two checkpoint votes by one validator for one interval
//!   ([`CheckpointEquivocation`]), are evidence that halts it.
//!
//! The signed message names its voter ([`Checkpoint::message`]): two node
//! identities may anchor the same ML-DSA key, and a signature made for one of
//! them must not count for the other. Everything else in it is the same for
//! every voter of a checkpoint, so a future aggregation (a STARK over the
//! signatures, with the voters as public input) can replace the list without
//! changing the votes.

use {
    crate::checkpoint_committee::{CheckpointCommittee, SignerKey, add_weights},
    solana_pubkey::Pubkey,
    std::collections::{BTreeMap, HashMap, HashSet},
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_FINALITY_CONTEXT, identity_level, verify_protocol_message,
    },
};

/// Version of the checkpoint message and encodings. Version 2 (external
/// audit M4) binds the message to a [`CheckpointDomain`]: genesis hash,
/// shred version and interval length. Version 3 binds it to the voter's node
/// identity too. The version is the first signed byte, so no signature of
/// one version verifies under another.
pub const CHECKPOINT_VERSION: u8 = 3;
/// Slots between two checkpoints (900 slots: 6 minutes at 400 ms).
pub const DEFAULT_CHECKPOINT_INTERVAL: u64 = 900;
/// Stake a certificate needs, in basis points of all the admitted stake of
/// the block's epoch and, separately, of the next one (SIMD-0772): the
/// Votor finalization threshold (60 %), so that two conflicting checkpoint
/// certificates need the same 20 % of equivocating stake as two conflicting
/// BLS finalizations. [`CheckpointCommittee::reaches`] applies it as
/// `5 * stake >= 3 * total` in each epoch.
pub const CHECKPOINT_THRESHOLD_BPS: u16 = 6_000;
/// Size of the signed message.
pub const MESSAGE_SIZE: usize = 1 + DOMAIN_SIZE + VOTER_SIZE + CHECKPOINT_SIZE;
/// Encoded [`CheckpointDomain`]: genesis hash, shred version, interval.
const DOMAIN_SIZE: usize = 32 + 2 + 8;
/// The voter's node identity.
const VOTER_SIZE: usize = 32;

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

    /// The message `voter` signs: `version || genesis hash || shred version
    /// || interval || voter || interval index || slot || block id || bank
    /// hash`, every field of fixed size. The domain binds it to one cluster,
    /// one restart and one interval length; `voter` (the node identity,
    /// [`CheckpointVote::voter`]) to one validator, so a signature does not
    /// verify for another identity that anchors the same key.
    pub fn message(&self, domain: &CheckpointDomain, voter: &Pubkey) -> [u8; MESSAGE_SIZE] {
        const VOTER: usize = 1 + DOMAIN_SIZE;
        const CHECKPOINT: usize = VOTER + VOTER_SIZE;
        let mut out = [0u8; MESSAGE_SIZE];
        out[0] = CHECKPOINT_VERSION;
        out[1..VOTER].copy_from_slice(&domain.encode());
        out[VOTER..CHECKPOINT].copy_from_slice(voter.as_ref());
        out[CHECKPOINT..].copy_from_slice(&self.encode());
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
    /// SIMD-0772: the record of the checkpoint's epoch or of the next one is
    /// not available on this node yet. Not the sender's failure: the object
    /// is kept or asked for again once the record exists.
    AwaitingEpoch {
        epoch: u64,
    },
    /// The signature's level is not the anchored key's level.
    LevelMismatch(Pubkey),
    InvalidSignature(Pubkey),
    /// The signers hold less than the threshold in the block's epoch or in
    /// the next (`[E, E + 1]`).
    InsufficientStake {
        signed: [u64; 2],
        total: [u64; 2],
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
            .sign_protocol_message(&checkpoint.message(domain, &voter), PQ_FINALITY_CONTEXT)
            .expect("the finality context is a protocol context");
        Self {
            checkpoint,
            voter,
            level: key.level(),
            signature,
        }
    }

    /// `version || checkpoint || voter || level || signature`: 2,534 bytes
    /// at ML-DSA-44, 4,741 at ML-DSA-87.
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
    /// weights in the block's epoch and the next (zero if none of its vote
    /// accounts is admitted in both). A voter without a known key of its
    /// level is refused (a vote that cannot be checked is not kept).
    pub fn verify(
        &self,
        domain: &CheckpointDomain,
        committee: &CheckpointCommittee,
    ) -> Result<[u64; 2], FinalityError> {
        self.verify_key(domain, committee).map(|key| key.weights)
    }

    /// [`Self::verify`], returning the key it verifies under (with both its
    /// weights).
    pub fn verify_key<'a>(
        &self,
        domain: &CheckpointDomain,
        committee: &'a CheckpointCommittee,
    ) -> Result<&'a SignerKey, FinalityError> {
        match verify_signature(
            &self.checkpoint,
            domain,
            &self.voter,
            self.level,
            &self.signature,
            committee,
        )? {
            Some(key) => Ok(key),
            None if committee.contains(&self.voter) => {
                Err(FinalityError::LevelMismatch(self.voter))
            }
            None => Err(FinalityError::UnknownSigner(self.voter)),
        }
    }
}

/// The key `voter`'s signature of `checkpoint` verifies under (with its
/// weights): `None` if `committee` holds no key of `level` for it (nothing to
/// check against: it weighs zero), or an error if it verifies under none.
fn verify_signature<'a>(
    checkpoint: &Checkpoint,
    domain: &CheckpointDomain,
    voter: &Pubkey,
    level: Level,
    signature: &[u8],
    committee: &'a CheckpointCommittee,
) -> Result<Option<&'a SignerKey>, FinalityError> {
    let mut keys = committee
        .signer_keys(voter)
        .iter()
        .filter(|key| key.level == level)
        .peekable();
    if keys.peek().is_none() {
        return Ok(None);
    }
    let message = checkpoint.message(domain, voter);
    keys.find(|key| {
        verify_protocol_message(
            level,
            &key.public_key,
            &message,
            PQ_FINALITY_CONTEXT,
            signature,
        )
    })
    .map(Some)
    .ok_or(FinalityError::InvalidSignature(*voter))
}

/// Owner decision 4: the most `voter` can weigh at `level` in `E`'s own
/// record ([`SignerKey::current`]).
fn current_bound(committee: &CheckpointCommittee, voter: &Pubkey, level: Level) -> u64 {
    committee
        .signer_keys(voter)
        .iter()
        .filter(|key| key.level == level)
        .map(|key| key.current)
        .max()
        .unwrap_or_default()
}

/// The most `voter` can weigh at `level` (component-wise, over its keys):
/// the cheap bound checked before any ML-DSA verification.
fn weight_bound(committee: &CheckpointCommittee, voter: &Pubkey, level: Level) -> [u64; 2] {
    committee
        .signer_keys(voter)
        .iter()
        .filter(|key| key.level == level)
        .fold([0, 0], |bound, key| {
            [bound[0].max(key.weights[0]), bound[1].max(key.weights[1])]
        })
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

    /// SIMD-0772: verify the certificate against the two-epoch
    /// `committee` of its block's epoch. Every signature this node can check
    /// (a known key of its level) must verify; it then weighs what its key
    /// weighs: zero if no vote account of it is admitted in both epochs,
    /// which does not fail the certificate. A signature without a known key
    /// is not checked and weighs zero. The weighed signatures must reach 60 %
    /// of all the admitted stake of both epochs
    /// ([`CheckpointCommittee::reaches`]). Voters must be strictly increasing
    /// (unique), whatever built the certificate. Returns the signed stake
    /// (`[E, E + 1]`). Cheap checks (order, the stake bound) run before any
    /// ML-DSA verification, so an under-threshold certificate costs no verify.
    pub fn verify(
        &self,
        domain: &CheckpointDomain,
        committee: &CheckpointCommittee,
    ) -> Result<[u64; 2], FinalityError> {
        if self.signatures.is_empty() {
            return Err(FinalityError::Malformed("no signatures"));
        }
        if self
            .signatures
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(FinalityError::Malformed("voters not strictly increasing"));
        }
        let bound = self
            .signatures
            .iter()
            .fold([0, 0], |bound, (voter, level, _)| {
                add_weights(bound, weight_bound(committee, voter, *level))
            });
        if !committee.reaches(bound) {
            return Err(FinalityError::InsufficientStake {
                signed: bound,
                total: committee.totals(),
            });
        }
        let mut signed = [0, 0];
        for (voter, level, signature) in &self.signatures {
            if let Some(key) = verify_signature(
                &self.checkpoint,
                domain,
                voter,
                *level,
                signature,
                committee,
            )? {
                signed = add_weights(signed, key.weights);
            }
        }
        if !committee.reaches(signed) {
            return Err(FinalityError::InsufficientStake {
                signed,
                total: committee.totals(),
            });
        }
        Ok(signed)
    }

    /// Review r1 S8: this certificate without the signatures [`Self::verify`]
    /// did not check (no known key of their level in `committee`): what a
    /// node stores and serves after verifying it, so a bootstrapping node
    /// that pins such a signer is not handed an unchecked signature.
    pub fn checked_only(&self, committee: &CheckpointCommittee) -> Self {
        Self {
            checkpoint: self.checkpoint,
            signatures: self
                .signatures
                .iter()
                .filter(|(voter, level, _)| {
                    committee
                        .signer_keys(voter)
                        .iter()
                        .any(|key| key.level == *level)
                })
                .cloned()
                .collect(),
        }
    }

    /// Owner decision 4: [`Self::verify`] at the consensus level only: the
    /// weighed signatures reach 60 % of `E`'s admitted stake in `E`'s own
    /// record ([`CheckpointCommittee::reaches_current`]), whatever `E + 1`
    /// says. Not PQ finality: the consensus binding's rooting cap and fork
    /// choice use it, so the two-epoch rule never stops rooting. Returns the
    /// signed stake of `E`.
    pub fn verify_consensus(
        &self,
        domain: &CheckpointDomain,
        committee: &CheckpointCommittee,
    ) -> Result<u64, FinalityError> {
        if self.signatures.is_empty() {
            return Err(FinalityError::Malformed("no signatures"));
        }
        if self
            .signatures
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(FinalityError::Malformed("voters not strictly increasing"));
        }
        let insufficient = |signed: u64| FinalityError::InsufficientStake {
            signed: [signed, 0],
            total: committee.totals(),
        };
        let bound = self
            .signatures
            .iter()
            .fold(0u64, |bound, (voter, level, _)| {
                bound.saturating_add(current_bound(committee, voter, *level))
            });
        if !committee.reaches_current(bound) {
            return Err(insufficient(bound));
        }
        let mut signed = 0u64;
        for (voter, level, signature) in &self.signatures {
            if let Some(key) = verify_signature(
                &self.checkpoint,
                domain,
                voter,
                *level,
                signature,
                committee,
            )? {
                signed = signed.saturating_add(key.current);
            }
        }
        if !committee.reaches_current(signed) {
            return Err(insufficient(signed));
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
                &self.checkpoint.message(domain, voter),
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

/// At most this many intervals outside the window are accepted
/// ([`CheckpointAggregator::set_extra_intervals`]).
pub const MAX_EXTRA_INTERVALS: usize = 64;

/// Collects checkpoint votes into certificates. Bounded: it only accepts
/// votes for well-formed checkpoints of the intervals in its window
/// (`lowest ..= lowest + window - 1`), and of at most
/// [`MAX_EXTRA_INTERVALS`] older intervals the caller still needs
/// (SIMD-0772 epoch gaps: the checkpoints of epochs without a proof yet).
#[derive(Debug)]
pub struct CheckpointAggregator {
    interval: u64,
    window: u64,
    /// The lowest interval accepted (everything below is purged).
    lowest: u64,
    /// Intervals below the window still accepted.
    extra: std::collections::BTreeSet<u64>,
    /// Checkpoint -> the signed stake (`[E, E + 1]`, and of `E`'s own
    /// record) and its votes.
    votes: HashMap<Checkpoint, (SignedStake, Vec<CheckpointVote>)>,
    /// voter -> checkpoint it voted for, per interval (equivocation
    /// detection).
    voted: HashMap<(u64, Pubkey), CheckpointVote>,
    /// (interval, voter) already reported as equivocating (external audit
    /// L12): further conflicting votes are dropped unverified and
    /// unreported.
    equivocated: HashSet<(u64, Pubkey)>,
}

/// The stake a checkpoint's votes signed: `[E, E + 1]` (of the vote accounts
/// both epochs admit under the same node identity) and of `E`'s own record
/// (owner decision 4).
type SignedStake = ([u64; 2], u64);

/// What [`CheckpointAggregator::add_vote`] did with a vote.
#[derive(Debug, PartialEq, Eq)]
pub enum AggregatorEvent {
    /// Verified and counted; not at the threshold yet.
    Counted,
    /// Already had this voter's vote for this checkpoint.
    Duplicate,
    /// The vote completed a certificate.
    Certificate(CheckpointCertificate),
    /// Owner decision 4: the vote completed a certificate at the consensus
    /// level only ([`CheckpointCertificate::verify_consensus`]): not PQ
    /// finality; the consensus binding's rooting cap counts from it.
    ConsensusCertificate(CheckpointCertificate),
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
            extra: std::collections::BTreeSet::new(),
            votes: HashMap::new(),
            voted: HashMap::new(),
            equivocated: HashSet::new(),
        }
    }

    /// Accept votes for `intervals` (below the window) too, until the next
    /// call replaces them; at most [`MAX_EXTRA_INTERVALS`], the newest.
    /// Votes held for intervals no longer accepted are dropped.
    pub fn set_extra_intervals(&mut self, intervals: impl IntoIterator<Item = u64>) {
        let mut extra: std::collections::BTreeSet<u64> =
            intervals.into_iter().filter(|k| *k < self.lowest).collect();
        while extra.len() > MAX_EXTRA_INTERVALS {
            extra.pop_first();
        }
        self.extra = extra;
        self.retain_accepted();
    }

    /// Whether a vote for `interval_index` is in the window or an extra
    /// interval.
    /// S1: whether a vote for `checkpoint` is refused below the window
    /// whatever its committee: [`Self::add_vote`]'s shape check and a
    /// below-window interval (not an extra one). Callers run it before the
    /// committee lookup, which may rebuild a committee of an old epoch.
    pub fn precheck_old_vote(&self, checkpoint: &Checkpoint) -> Result<(), FinalityError> {
        if !checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        let interval_index = checkpoint.interval_index;
        if interval_index < self.lowest && !self.extra.contains(&interval_index) {
            return Err(FinalityError::OutOfWindow { interval_index });
        }
        Ok(())
    }

    /// The lowest interval of the window (everything below is purged,
    /// except the extra intervals).
    pub fn lowest(&self) -> u64 {
        self.lowest
    }

    pub fn accepts(&self, interval_index: u64) -> bool {
        (interval_index >= self.lowest && interval_index < self.lowest.saturating_add(self.window))
            || self.extra.contains(&interval_index)
    }

    fn retain_accepted(&mut self) {
        let (lowest, extra) = (self.lowest, &self.extra);
        let keep = |k: u64| k >= lowest || extra.contains(&k);
        self.votes.retain(|c, _| keep(c.interval_index));
        self.voted.retain(|(k, _), _| keep(*k));
        self.equivocated.retain(|(k, _)| keep(*k));
    }

    pub fn add_vote(
        &mut self,
        vote: CheckpointVote,
        domain: &CheckpointDomain,
        committee: &CheckpointCommittee,
    ) -> Result<AggregatorEvent, FinalityError> {
        // Cheap checks first: shape, window, then a vote already held for
        // this interval and voter (no ML-DSA verify for a replayed vote).
        if !vote.checkpoint.is_valid_for(self.interval) {
            return Err(FinalityError::NotACheckpoint);
        }
        let interval_index = vote.checkpoint.interval_index;
        if !self.accepts(interval_index) {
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
        let signer = vote.verify_key(domain, committee)?;
        let (weights, current) = (signer.weights, signer.current);
        self.voted.insert(key, vote.clone());
        let entry = self.votes.entry(vote.checkpoint).or_default();
        let was_complete = committee.reaches(entry.0.0);
        let was_consensus = committee.reaches_current(entry.0.1);
        entry.0 = (
            add_weights(entry.0.0, weights),
            entry.0.1.saturating_add(current),
        );
        entry.1.push(vote);
        if !was_complete && committee.reaches(entry.0.0) {
            return CheckpointCertificate::from_votes(entry.1.iter().cloned())
                .map(AggregatorEvent::Certificate);
        }
        if !was_consensus && committee.reaches_current(entry.0.1) && !committee.reaches(entry.0.0) {
            return CheckpointCertificate::from_votes(entry.1.iter().cloned())
                .map(AggregatorEvent::ConsensusCertificate);
        }
        Ok(AggregatorEvent::Counted)
    }

    /// Forget the intervals below `interval_index` and move the window up
    /// (call with the interval of the latest PQ-certified checkpoint).
    pub fn purge_below(&mut self, interval_index: u64) {
        self.lowest = self.lowest.max(interval_index);
        self.retain_accepted();
    }

    /// [`Self::purge_below`] `lowest` and [`Self::set_extra_intervals`]
    /// `extra` at once: an interval that leaves the window and is listed in
    /// `extra` keeps its votes.
    pub fn move_window(&mut self, lowest: u64, extra: impl IntoIterator<Item = u64>) {
        self.lowest = self.lowest.max(lowest);
        self.set_extra_intervals(extra);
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
        committee: &CheckpointCommittee,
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
        crate::{
            checkpoint_committee::tests::make_checkpoint_committee as make_committee, fragment,
        },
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
            assert_eq!(vote.verify(&GENESIS, &committee), Ok([10, 10]));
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

    /// The signed bytes, field by field: a change of the layout must come
    /// with a new [`CHECKPOINT_VERSION`].
    #[test]
    fn message_layout() {
        let domain = CheckpointDomain {
            genesis_hash: [0xa1; 32],
            shred_version: 0x0b02,
            interval: 0x0c0d_0e0f_1011_1213,
        };
        let voter = Pubkey::new_from_array([0xd4; 32]);
        let checkpoint = Checkpoint {
            interval_index: 0x2122_2324_2526_2728,
            slot: 0x3132_3334_3536_3738,
            block_id: [0xe5; 32],
            bank_hash: [0xf6; 32],
        };
        let message = checkpoint.message(&domain, &voter);
        assert_eq!((message.len(), MESSAGE_SIZE), (155, 155));
        assert_eq!(message[0], 3);
        assert_eq!(message[1..33], [0xa1; 32]);
        assert_eq!(message[33..35], [0x02, 0x0b]);
        assert_eq!(
            message[35..43],
            [0x13, 0x12, 0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c]
        );
        assert_eq!(message[43..75], [0xd4; 32]);
        assert_eq!(
            message[75..83],
            [0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]
        );
        assert_eq!(
            message[83..91],
            [0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31]
        );
        assert_eq!(message[91..123], [0xe5; 32]);
        assert_eq!(message[123..155], [0xf6; 32]);
    }

    /// Votes and certificates of version 2 (whose message does not name the
    /// voter) are refused at decode.
    #[test]
    fn version_2_objects_are_refused_at_decode() {
        let (_, keys) = make_committee(Level::MlDsa44, &[10]);
        let (voter, key) = &keys[0];
        let vote = CheckpointVote::sign(key, &GENESIS, checkpoint(900, 1), *voter);
        let certificate = CheckpointCertificate::from_votes([vote.clone()]).unwrap();
        let (mut vote, mut certificate) = (vote.encode(), certificate.encode());
        assert_eq!((vote[0], certificate[0]), (3, 3));
        assert!(CheckpointVote::decode(&vote).is_ok());
        assert!(CheckpointCertificate::decode(&certificate).is_ok());
        vote[0] = 2;
        certificate[0] = 2;
        assert_eq!(
            CheckpointVote::decode(&vote),
            Err(FinalityError::Malformed("vote header"))
        );
        assert_eq!(
            CheckpointCertificate::decode(&certificate),
            Err(FinalityError::Malformed("certificate header"))
        );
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
        assert_eq!(vote2.verify(&GENESIS, &committee), Ok([10, 10]));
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
            cert.verify(&GENESIS, &committee),
            Err(FinalityError::InsufficientStake {
                signed: [55, 55],
                total: [100, 100]
            })
        );
        // + 20 = 75 %.
        let cert = CheckpointCertificate::from_votes(votes[..3].iter().cloned()).unwrap();
        assert_eq!(cert.verify(&GENESIS, &committee), Ok([75, 75]));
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
            forged.verify(&GENESIS, &committee),
            Err(FinalityError::InvalidSignature(_))
        ));
        // SIMD-0772: an unknown signer (no key for it here) is not checked
        // and weighs zero: it does not fail the certificate, nor count.
        let mut unknown = CheckpointCertificate::from_votes(votes[..4].iter().cloned()).unwrap();
        let position = unknown
            .signatures
            .iter()
            .position(|(voter, _, _)| *voter == keys[3].0)
            .unwrap();
        unknown.signatures[position].0 = Pubkey::new_unique();
        unknown.signatures.sort_by_key(|s| s.0);
        assert_eq!(unknown.verify(&GENESIS, &committee), Ok([75, 75]));
        unknown
            .signatures
            .retain(|(voter, _, _)| *voter != keys[2].0);
        assert!(matches!(
            unknown.verify(&GENESIS, &committee),
            Err(FinalityError::InsufficientStake { .. })
        ));
        // Duplicate voters are refused on decode, and by `verify` itself
        // (a certificate built some other way).
        let mut dup = cert.clone();
        dup.signatures[1] = dup.signatures[0].clone();
        assert!(CheckpointCertificate::decode(&dup.encode()).is_err());
        assert_eq!(
            dup.verify(&GENESIS, &committee),
            Err(FinalityError::Malformed("voters not strictly increasing"))
        );
        let mut unsorted = cert.clone();
        unsorted.signatures.swap(0, 2);
        assert!(unsorted.verify(&GENESIS, &committee).is_err());
        let empty = CheckpointCertificate {
            checkpoint: cp,
            signatures: vec![],
        };
        assert!(empty.verify(&GENESIS, &committee).is_err());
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
        let add = |agg: &mut CheckpointAggregator, v| agg.add_vote(v, &GENESIS, &committee);
        assert_eq!(add(&mut agg, vote(0, cp)), Ok(AggregatorEvent::Counted));
        assert_eq!(add(&mut agg, vote(0, cp)), Ok(AggregatorEvent::Duplicate));
        assert_eq!(add(&mut agg, vote(1, cp)), Ok(AggregatorEvent::Counted));
        let Ok(AggregatorEvent::Certificate(cert)) = add(&mut agg, vote(2, cp)) else {
            panic!("expected a certificate");
        };
        assert_eq!(cert.verify(&GENESIS, &committee), Ok([75, 75]));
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
        let add = |agg: &mut CheckpointAggregator, v| agg.add_vote(v, &GENESIS, &committee);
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
        a.verify(&GENESIS, &committee).unwrap();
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
        b.verify(&GENESIS, &committee).unwrap();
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

    /// SIMD-0772: the signers admitted in both records must hold 60 % of all
    /// the admitted stake of the block's epoch **and** of the next. Exactly
    /// 60 passes and 59 fails, in each epoch; an account that leaves is out
    /// of the tally, one that rotates its key is not; a valid signature of a
    /// signer not admitted in both weighs zero and does not fail the
    /// certificate.
    #[test]
    fn two_epoch_threshold() {
        use {
            crate::checkpoint_committee::{
                CheckpointCommittee, EpochRecord,
                tests::{Signer, account, signer},
            },
            std::sync::Arc,
        };
        let v: Vec<_> = (0..5).map(|i| signer(i, Level::MlDsa44)).collect();
        let rotated = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[77; 32]).unwrap();
        let record = |epoch, stakes: &[(usize, u64)], total| {
            let mut record = EpochRecord::new(epoch, total);
            for (i, stake) in stakes {
                record.insert(v[*i].vote, account(&v[*i], &v[*i].key, *stake));
            }
            record
        };
        let committee = |current: &EpochRecord, next: &EpochRecord| {
            CheckpointCommittee::from_records(current, next, |identity| {
                v.iter()
                    .filter(|s| s.identity == *identity)
                    .flat_map(|s| [&s.key, &rotated])
                    .map(|k| (k.level(), Arc::new(k.public_key().to_vec())))
                    .collect()
            })
        };
        let cp = checkpoint(900, 1);
        let cert = |who: &[usize]| {
            CheckpointCertificate::from_votes(
                who.iter()
                    .map(|i| CheckpointVote::sign(&v[*i].key, &GENESIS, cp, v[*i].identity)),
            )
            .unwrap()
        };
        let insufficient = |result: Result<[u64; 2], FinalityError>| {
            matches!(result, Err(FinalityError::InsufficientStake { .. }))
        };

        // Exactly 60 of 100 in both epochs (stake 4 has no key at all and
        // still counts in the totals).
        let e = record(5, &[(0, 30), (1, 30), (2, 20), (3, 10)], 100);
        let next = record(6, &[(0, 30), (1, 30), (2, 20), (3, 10)], 100);
        assert_eq!(
            cert(&[0, 1]).verify(&GENESIS, &committee(&e, &next)),
            Ok([60, 60])
        );
        // 59 in E + 1 (60 in E): fails.
        let next59 = record(6, &[(0, 30), (1, 29), (2, 21), (3, 10)], 100);
        assert!(insufficient(
            cert(&[0, 1]).verify(&GENESIS, &committee(&e, &next59))
        ));
        // 59 in E (60 in E + 1): fails.
        let e59 = record(5, &[(0, 30), (1, 29), (2, 21), (3, 10)], 100);
        assert!(insufficient(
            cert(&[0, 1]).verify(&GENESIS, &committee(&e59, &next))
        ));
        // 60 in each with different weights: passes.
        let next_other = record(6, &[(0, 40), (1, 20), (2, 30), (3, 10)], 100);
        assert_eq!(
            cert(&[0, 1]).verify(&GENESIS, &committee(&e, &next_other)),
            Ok([60, 60])
        );

        // Stake churn: 1 leaves the set at E + 1 (4 joins). E alone would
        // pass with 0 and 1; only 0 is admitted in both.
        let churned = record(6, &[(0, 30), (2, 20), (3, 10), (4, 40)], 100);
        assert_eq!(
            cert(&[0, 1]).verify(&GENESIS, &committee(&e, &e)),
            Ok([60, 60])
        );
        let result = cert(&[0, 1]).verify(&GENESIS, &committee(&e, &churned));
        assert_eq!(
            result,
            Err(FinalityError::InsufficientStake {
                signed: [30, 30],
                total: [100, 100]
            })
        );

        // A key change between the epochs: 1's account anchors another key
        // in E + 1 and still counts in both, by its E key.
        let mut rekeyed = next.clone();
        rekeyed.insert(v[1].vote, account(&v[1], &rotated, 30));
        let rekeyed_committee = committee(&e, &rekeyed);
        assert_eq!(
            cert(&[0, 1]).verify(&GENESIS, &rekeyed_committee),
            Ok([60, 60])
        );
        // A signature by its E + 1 key fails the certificate.
        let by_next_key = CheckpointVote::sign(&rotated, &GENESIS, cp, v[1].identity);
        assert_eq!(
            by_next_key.verify(&GENESIS, &rekeyed_committee),
            Err(FinalityError::InvalidSignature(v[1].identity))
        );
        let mixed = CheckpointCertificate::from_votes([
            CheckpointVote::sign(&v[0].key, &GENESIS, cp, v[0].identity),
            by_next_key,
        ])
        .unwrap();
        assert_eq!(
            mixed.verify(&GENESIS, &rekeyed_committee),
            Err(FinalityError::InvalidSignature(v[1].identity))
        );

        // 1 left the set, so it is not admitted in both epochs. Its
        // signature is valid: checked, weighs zero, and does not fail a
        // certificate the others carry.
        let churned_committee = committee(&e, &churned);
        assert_eq!(
            cert(&[0, 1, 2, 3]).verify(&GENESIS, &churned_committee),
            Ok([60, 60])
        );
        // But a forged signature by it still fails the certificate.
        let mut forged = cert(&[0, 1, 2, 3]);
        let position = forged
            .signatures
            .iter()
            .position(|(voter, _, _)| *voter == v[1].identity)
            .unwrap();
        forged.signatures[position].2[7] ^= 1;
        assert_eq!(
            forged.verify(&GENESIS, &churned_committee),
            Err(FinalityError::InvalidSignature(v[1].identity))
        );
        // A vote of a signer not admitted in both has zero weight.
        let vote = CheckpointVote::sign(&v[1].key, &GENESIS, cp, v[1].identity);
        assert_eq!(vote.verify(&GENESIS, &churned_committee), Ok([0, 0]));
        let mut agg = CheckpointAggregator::new(DEFAULT_CHECKPOINT_INTERVAL, 4);
        let add = |agg: &mut CheckpointAggregator, i: usize| {
            agg.add_vote(
                CheckpointVote::sign(&v[i].key, &GENESIS, cp, v[i].identity),
                &GENESIS,
                &churned_committee,
            )
        };
        assert_eq!(add(&mut agg, 1), Ok(AggregatorEvent::Counted));
        // Owner decision 4: 60 % of E's own record (1's 30 counts there):
        // a consensus-level certificate, not PQ finality.
        let Ok(AggregatorEvent::ConsensusCertificate(consensus)) = add(&mut agg, 0) else {
            panic!("expected a consensus-level certificate");
        };
        assert_eq!(
            consensus.verify_consensus(&GENESIS, &churned_committee),
            Ok(60)
        );
        assert!(insufficient(consensus.verify(&GENESIS, &churned_committee)));
        assert_eq!(add(&mut agg, 2), Ok(AggregatorEvent::Counted));
        let Ok(AggregatorEvent::Certificate(built)) = agg.add_vote(
            CheckpointVote::sign(&v[3].key, &GENESIS, cp, v[3].identity),
            &GENESIS,
            &churned_committee,
        ) else {
            panic!("expected a certificate");
        };
        assert_eq!(built.verify(&GENESIS, &churned_committee), Ok([60, 60]));

        // 1's account is staked in E + 1 but no longer admitted for 1: it
        // names another node identity there (anchored for it with the same
        // key), or it has no anchor. Either way it weighs zero in both
        // epochs, E + 1 still counts it in the total, and 1's signature does
        // not fail a certificate the others carry.
        let mut renamed = next.clone();
        let other = Signer {
            identity: Pubkey::new_unique(),
            vote: v[1].vote,
            key: MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap(),
        };
        assert_eq!(other.key.public_key(), v[1].key.public_key());
        renamed.insert(other.vote, account(&other, &other.key, 30));
        let mut unanchored = record(6, &[(0, 30), (2, 20), (3, 10)], 100);
        unanchored.insert_vote_account(v[1].vote, v[1].identity, 30, &[]);
        assert_eq!(unanchored.accounts.len(), 3);
        for next in [&renamed, &unanchored] {
            let committee = committee(&e, next);
            assert_eq!(
                cert(&[0, 1]).verify(&GENESIS, &committee),
                Err(FinalityError::InsufficientStake {
                    signed: [30, 30],
                    total: [100, 100]
                })
            );
            assert_eq!(cert(&[0, 1]).verify_consensus(&GENESIS, &committee), Ok(60));
            assert_eq!(
                cert(&[0, 1, 2, 3]).verify(&GENESIS, &committee),
                Ok([60, 60])
            );
        }
        // Nor does the identity it names in E + 1 vote with it in E.
        let by_other = CheckpointVote::sign(&other.key, &GENESIS, cp, other.identity);
        assert_eq!(
            by_other.verify(&GENESIS, &committee(&e, &renamed)),
            Err(FinalityError::UnknownSigner(other.identity))
        );

        // Owner decision 4: the consensus level counts E's own record only.
        assert_eq!(
            cert(&[0, 1]).verify_consensus(&GENESIS, &committee(&e, &churned)),
            Ok(60)
        );
        assert_eq!(
            cert(&[0, 1]).verify_consensus(&GENESIS, &rekeyed_committee),
            Ok(60)
        );
        assert!(matches!(
            cert(&[0, 1]).verify_consensus(&GENESIS, &committee(&e59, &next)),
            Err(FinalityError::InsufficientStake { .. })
        ));
        let mut forged = cert(&[0, 1]);
        forged.signatures[0].2[7] ^= 1;
        assert!(matches!(
            forged.verify_consensus(&GENESIS, &rekeyed_committee),
            Err(FinalityError::InvalidSignature(_))
        ));
    }

    /// SIMD-0772 verifier cases published by qavvi on the proposal
    /// (qavvi-agent-kit `tests/fixtures/simd0772`, revision 2d40958), with
    /// their records and expected tallies, over this crate's own message
    /// format and keys. Epoch N covers slots 100N to 100N + 99; only B votes;
    /// A and C only add to the denominators. The seventh case
    /// (late-proof-across-rotation) is replayed here for its proofs, and with
    /// the epoch-gap rule in `agave-votor`
    /// (`pq_checkpoint::tests::simd0772_late_proof_across_rotation`).
    #[test]
    fn simd0772_fixtures() {
        use {
            crate::checkpoint_committee::{
                CheckpointCommittee, EpochRecord,
                tests::{Signer, account, signer},
            },
            std::sync::Arc,
        };
        const DOMAIN: CheckpointDomain = CheckpointDomain {
            interval: 4,
            ..GENESIS
        };
        type Record<'a> = &'a [(&'a str, &'a str, u64)];
        type Tally = [(u64, u64); 2];
        struct Case<'a> {
            name: &'a str,
            /// The records of epochs `first`, `first + 1`, ...
            first: u64,
            records: &'a [Record<'a>],
            /// (epoch, key B signs with, [current, next] as (signed, total),
            /// direct proof).
            steps: &'a [(u64, &'a str, Tally, bool)],
        }
        let cases = [
            Case {
                name: "rotation-at-threshold",
                first: 11,
                records: &[
                    &[("B", "B0", 60), ("A", "A", 40)],
                    &[("B", "B1", 60), ("C", "C", 40)],
                ],
                steps: &[(11, "B0", [(60, 100), (60, 100)], true)],
            },
            Case {
                name: "first-tally-short",
                first: 11,
                records: &[
                    &[("B", "B0", 59), ("A", "A", 41)],
                    &[("B", "B1", 60), ("C", "C", 40)],
                ],
                steps: &[(11, "B0", [(59, 100), (60, 100)], false)],
            },
            Case {
                name: "second-tally-short-and-repeated-vote",
                first: 11,
                records: &[
                    &[("B", "B0", 60), ("A", "A", 40)],
                    &[("B", "B1", 59), ("C", "C", 41)],
                ],
                steps: &[
                    (11, "B0", [(60, 100), (59, 100)], false),
                    (11, "B0", [(60, 100), (59, 100)], false),
                ],
            },
            Case {
                name: "larger-next-denominator",
                first: 11,
                records: &[
                    &[("B", "B0", 60), ("A", "A", 40)],
                    &[("B", "B1", 60), ("C", "C", 41)],
                ],
                steps: &[(11, "B0", [(60, 100), (60, 101)], false)],
            },
            Case {
                name: "signature-only-valid-with-next-key",
                first: 11,
                records: &[
                    &[("B", "B1", 60), ("A", "A", 40)],
                    &[("B", "B0", 60), ("C", "C", 40)],
                ],
                steps: &[(11, "B0", [(0, 100), (0, 100)], false)],
            },
            Case {
                name: "voter-leaves",
                first: 11,
                records: &[&[("B", "B0", 60), ("A", "A", 40)], &[("C", "C", 100)]],
                steps: &[(11, "B0", [(0, 100), (0, 100)], false)],
            },
            Case {
                name: "late-proof-across-rotation",
                first: 10,
                records: &[
                    &[("B", "B0", 60), ("A", "A", 40)],
                    &[("B", "B0", 65), ("A", "A", 35)],
                    &[("B", "B1", 63), ("C", "C", 37)],
                    &[("B", "B1", 62), ("C", "C", 38)],
                ],
                steps: &[
                    (10, "B0", [(60, 100), (65, 100)], true),
                    (12, "B1", [(63, 100), (62, 100)], true),
                    (11, "B0", [(65, 100), (63, 100)], true),
                ],
            },
        ];

        let (a, b, c) = (
            signer(1, Level::MlDsa44),
            signer(2, Level::MlDsa44),
            signer(3, Level::MlDsa44),
        );
        let b1 = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[4; 32]).unwrap();
        let account_of = |alias: &str| -> &Signer {
            match alias {
                "A" => &a,
                "B" => &b,
                "C" => &c,
                _ => unreachable!(),
            }
        };
        let key_of = |alias: &str| match alias {
            "B0" => &b.key,
            "B1" => &b1,
            other => &account_of(other).key,
        };
        // Every key is known for every identity: the records decide.
        let candidates = |_: &Pubkey| {
            [&a.key, &b.key, &b1, &c.key]
                .map(|k| (k.level(), Arc::new(k.public_key().to_vec())))
                .to_vec()
        };
        for Case {
            name,
            first,
            records,
            steps,
        } in cases
        {
            let records: Vec<_> = (first..)
                .zip(records)
                .map(|(epoch, rows)| {
                    let total = rows.iter().map(|(_, _, stake)| stake).sum();
                    let mut record = EpochRecord::new(epoch, total);
                    for (who, key, stake) in *rows {
                        let who = account_of(who);
                        record.insert(who.vote, account(who, key_of(key), *stake));
                    }
                    record
                })
                .collect();
            let mut agg = CheckpointAggregator::new(DOMAIN.interval, 1_000);
            let mut seen = HashSet::new();
            for (epoch, key, tally, direct) in steps {
                let slot = match epoch {
                    10 => 1_050,
                    11 => 1_199,
                    _ => 1_204,
                };
                let cp = Checkpoint {
                    interval_index: slot / DOMAIN.interval,
                    slot,
                    block_id: [*epoch as u8; 32],
                    bank_hash: [0; 32],
                };
                let e = usize::try_from(epoch - first).unwrap();
                let committee =
                    CheckpointCommittee::from_records(&records[e], &records[e + 1], candidates);
                let signed = tally.map(|(signed, _)| signed);
                assert_eq!(committee.totals(), tally.map(|(_, total)| total), "{name}");
                assert_eq!(committee.reaches(signed), *direct, "{name}");

                let vote = CheckpointVote::sign(key_of(key), &DOMAIN, cp, b.identity);
                let certificate = CheckpointCertificate::from_votes([vote.clone()]).unwrap();
                let checked = vote.verify(&DOMAIN, &committee);
                let proof = certificate.verify(&DOMAIN, &committee);
                let event = agg.add_vote(vote, &DOMAIN, &committee);
                let repeated = !seen.insert(*epoch);
                if name == "signature-only-valid-with-next-key" {
                    let invalid = FinalityError::InvalidSignature(b.identity);
                    assert_eq!(checked, Err(invalid.clone()));
                    assert_eq!(proof, Err(invalid.clone()));
                    assert_eq!(event, Err(invalid));
                    assert!(agg.votes.is_empty() && agg.voted.is_empty());
                    continue;
                }
                assert_eq!(checked, Ok(signed), "{name}");
                assert_eq!(proof.is_ok(), *direct, "{name}");
                if *direct {
                    assert_eq!(
                        event,
                        Ok(AggregatorEvent::Certificate(certificate)),
                        "{name}"
                    );
                } else {
                    assert_eq!(
                        proof,
                        Err(FinalityError::InsufficientStake {
                            signed,
                            total: committee.totals()
                        }),
                        "{name}"
                    );
                    if repeated {
                        assert_eq!(event, Ok(AggregatorEvent::Duplicate), "{name}");
                    } else {
                        assert!(
                            matches!(
                                event,
                                Ok(AggregatorEvent::Counted
                                    | AggregatorEvent::ConsensusCertificate(_))
                            ),
                            "{name}"
                        );
                    }
                }
                // Counted once, repeated or not.
                assert_eq!(agg.votes[&cp].0.0, signed, "{name}");
                assert_eq!(agg.votes[&cp].1.len(), 1, "{name}");
            }
        }
    }

    /// The signed message names the voter: with one ML-DSA key anchored by
    /// two node identities, a signature made for one is refused for the
    /// other, on every verification path, so it cannot count twice.
    #[test]
    fn signature_is_bound_to_the_voter() {
        use {
            crate::checkpoint_committee::{
                CheckpointCommittee, EpochRecord,
                tests::{account, signer},
            },
            std::sync::Arc,
        };
        // The same seed: the same key under two identities, 30 % each.
        let (a, b) = (signer(1, Level::MlDsa44), signer(1, Level::MlDsa44));
        assert_eq!(a.key.public_key(), b.key.public_key());
        assert_ne!(a.identity, b.identity);
        let record = |epoch| {
            let mut record = EpochRecord::new(epoch, 100);
            record.insert(a.vote, account(&a, &a.key, 30));
            record.insert(b.vote, account(&b, &b.key, 30));
            record
        };
        let committee = CheckpointCommittee::from_records(&record(5), &record(6), |_| {
            vec![(a.key.level(), Arc::new(a.key.public_key().to_vec()))]
        });
        let cp = checkpoint(900, 1);
        assert_ne!(
            cp.message(&GENESIS, &a.identity),
            cp.message(&GENESIS, &b.identity)
        );
        assert_eq!(cp.message(&GENESIS, &a.identity).len(), 155);
        assert_eq!(cp.message(&GENESIS, &a.identity)[0], CHECKPOINT_VERSION);

        let for_a = CheckpointVote::sign(&a.key, &GENESIS, cp, a.identity);
        assert_eq!(for_a.verify(&GENESIS, &committee), Ok([30, 30]));
        let replayed = CheckpointVote {
            voter: b.identity,
            ..for_a.clone()
        };
        let invalid = FinalityError::InvalidSignature(b.identity);
        assert_eq!(replayed.verify(&GENESIS, &committee), Err(invalid.clone()));

        // The aggregator counts it once.
        let mut agg = CheckpointAggregator::new(DEFAULT_CHECKPOINT_INTERVAL, 4);
        assert_eq!(
            agg.add_vote(for_a.clone(), &GENESIS, &committee),
            Ok(AggregatorEvent::Counted)
        );
        assert_eq!(
            agg.add_vote(replayed.clone(), &GENESIS, &committee),
            Err(invalid.clone())
        );
        assert_eq!(agg.votes[&cp].0, ([30, 30], 30));

        // Nor does a certificate that lists it for both, at either level or
        // against pinned keys.
        let twice = CheckpointCertificate::from_votes([for_a.clone(), replayed]).unwrap();
        assert_eq!(twice.verify(&GENESIS, &committee), Err(invalid.clone()));
        assert_eq!(
            twice.verify_consensus(&GENESIS, &committee),
            Err(invalid.clone())
        );
        let pinned: HashMap<_, _> = [a.identity, b.identity]
            .map(|id| (id, (Level::MlDsa44, a.key.public_key().to_vec())))
            .into_iter()
            .collect();
        assert_eq!(twice.verify_pinned(&GENESIS, &pinned), Err(invalid));

        // Signed for each identity, both count.
        let for_b = CheckpointVote::sign(&b.key, &GENESIS, cp, b.identity);
        let both = CheckpointCertificate::from_votes([for_a, for_b]).unwrap();
        assert_eq!(both.verify(&GENESIS, &committee), Ok([60, 60]));
        assert_eq!(both.verify_pinned(&GENESIS, &pinned).unwrap().len(), 2);
    }

    /// Epoch gaps: the aggregator accepts the intervals the caller still
    /// needs below its window, at most MAX_EXTRA_INTERVALS of them.
    #[test]
    fn aggregator_extra_intervals() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[30, 25, 20, 15, 10]);
        let mut agg = CheckpointAggregator::new(DEFAULT_CHECKPOINT_INTERVAL, 2);
        let vote =
            |i: usize, c: Checkpoint| CheckpointVote::sign(&keys[i].1, &GENESIS, c, keys[i].0);
        agg.purge_below(5);
        assert_eq!(
            agg.add_vote(vote(0, checkpoint(1_800, 1)), &GENESIS, &committee),
            Err(FinalityError::OutOfWindow { interval_index: 2 })
        );
        agg.set_extra_intervals([2, 9]);
        assert_eq!(agg.extra.iter().copied().collect::<Vec<_>>(), vec![2]);
        assert_eq!(
            agg.add_vote(vote(0, checkpoint(1_800, 1)), &GENESIS, &committee),
            Ok(AggregatorEvent::Counted)
        );
        agg.purge_below(6);
        assert_eq!(agg.votes.len(), 1);
        agg.set_extra_intervals([]);
        assert!(agg.votes.is_empty() && agg.voted.is_empty());
        agg.purge_below(500);
        agg.set_extra_intervals(0..1_000);
        assert_eq!(agg.extra.len(), MAX_EXTRA_INTERVALS);
        assert_eq!(agg.extra.last(), Some(&499));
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
