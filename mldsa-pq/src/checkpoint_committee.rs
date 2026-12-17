//! SIMD-0772 safety rules for the ML-DSA finality checkpoints
//! (`enable_mldsa_finality_checkpoints`): the frozen per-epoch record and the
//! two-epoch committee a checkpoint certificate is checked against.
//!
//! * [`EpochRecord`]: one epoch's admitted stake, taken **only** from that
//!   epoch's stakes (the epoch snapshot): every staked vote account with its
//!   node identity, its stake and the anchor (level and key commitment) its
//!   data held when the snapshot was taken, and the total of all the admitted
//!   stake (`EpochStakes::total_stake`, keyed or not). Every node on one
//!   chain builds the same record for an epoch, and a key change counts only
//!   once an epoch snapshot holds it (a change made in epoch `E` is in the
//!   record of `E + 2`).
//! * [`CheckpointCommittee`]: the committee for a block in epoch `E`, built
//!   from the records of `E` and `E + 1`. A signer's key carries two weights:
//!   the stake, in `E` and in `E + 1`, of the vote accounts whose anchor the
//!   key opens **in both records** (same node identity, same level, same
//!   commitment: the commitment binds key, identity and vote account). A key
//!   that opens an account of `E` but not the same account in `E + 1` is
//!   still known (its signatures are checked) but weighs zero. Stake is
//!   tallied per vote account: an account whose own anchor does not open to
//!   the signing key adds nothing, whatever identity it names.
//! * [`CheckpointCommittee::reaches`]: `5 * s0 >= 3 * t0` **and**
//!   `5 * s1 >= 3 * t1` (`u128`), `t` all the admitted stake of the epoch.
//!
//! The public keys themselves (1,312 or 2,592 bytes) are not in the records:
//! the caller supplies candidate keys per identity (gossip bindings, this
//! node's own keys, keys seen earlier), and a key counts only where it opens
//! the record's commitment. A key this node does not know counts as no key:
//! safe, at a cost to liveness only.

use {
    solana_pubkey::Pubkey,
    std::{collections::HashMap, sync::Arc},
    x1_mldsa_identity::Level,
};

/// At most this many distinct keys are kept per signer (an identity whose
/// vote accounts anchor different keys).
pub const MAX_KEYS_PER_SIGNER: usize = 8;

/// One staked vote account with an active anchor for its node identity, as
/// an epoch's stakes hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordAccount {
    pub node_identity: Pubkey,
    pub stake: u64,
    pub level: u8,
    pub commitment: [u8; 32],
}

/// One epoch's frozen record (see the module documentation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpochRecord {
    pub epoch: u64,
    /// All the admitted stake of the epoch, anchored or not.
    pub total_stake: u64,
    /// Vote account -> its anchored entry (staked, anchored accounts only).
    pub accounts: HashMap<Pubkey, RecordAccount>,
}

impl EpochRecord {
    pub fn new(epoch: u64, total_stake: u64) -> Self {
        Self {
            epoch,
            total_stake,
            accounts: HashMap::new(),
        }
    }

    /// The record of `epoch` from its stakes: `total_stake` (all the admitted
    /// stake) and each staked vote account (address, node identity, stake,
    /// account data as the epoch's stakes hold it). An account enters if its
    /// data holds an active anchor for its node identity
    /// (`AnchorRecord::for_identity`).
    pub fn from_vote_accounts<'a>(
        epoch: u64,
        total_stake: u64,
        accounts: impl IntoIterator<Item = (Pubkey, Pubkey, u64, &'a [u8])>,
    ) -> Self {
        let mut record = Self::new(epoch, total_stake);
        for (vote_account, node_identity, stake, data) in accounts {
            record.insert_vote_account(vote_account, node_identity, stake, data);
        }
        record
    }

    /// Add a staked vote account from its data (see
    /// [`Self::from_vote_accounts`]): only if it holds an active anchor for
    /// `node_identity`.
    pub fn insert_vote_account(
        &mut self,
        vote_account: Pubkey,
        node_identity: Pubkey,
        stake: u64,
        data: &[u8],
    ) {
        if let Some(anchor) =
            x1_mldsa_program::identity_anchor::AnchorRecord::for_identity(data, &node_identity)
        {
            self.insert(
                vote_account,
                RecordAccount {
                    node_identity,
                    stake,
                    level: anchor.level,
                    commitment: anchor.commitment,
                },
            );
        }
    }

    /// Add `vote_account` (ignored without stake).
    pub fn insert(&mut self, vote_account: Pubkey, account: RecordAccount) {
        if account.stake > 0 {
            self.accounts.insert(vote_account, account);
        }
    }

    /// Whether the anchor of `vote_account` in this record opens to
    /// `public_key` at `level` for `identity`.
    pub fn opens(
        &self,
        vote_account: &Pubkey,
        identity: &Pubkey,
        level: Level,
        public_key: &[u8],
    ) -> bool {
        self.accounts.get(vote_account).is_some_and(|account| {
            account.node_identity == *identity
                && account.level == level.as_u8()
                && x1_mldsa_program::identity_anchor::commitment(
                    account.level,
                    public_key,
                    identity,
                    vote_account,
                ) == account.commitment
        })
    }

    /// Whether some account of `identity` in this record opens to
    /// `public_key` at `level`.
    pub fn identity_opens(&self, identity: &Pubkey, level: Level, public_key: &[u8]) -> bool {
        self.accounts.iter().any(|(vote, account)| {
            account.node_identity == *identity && self.opens(vote, identity, level, public_key)
        })
    }

    /// The node identities with an anchored account in this record.
    pub fn identities(&self) -> impl Iterator<Item = &Pubkey> {
        self.accounts.values().map(|account| &account.node_identity)
    }
}

/// A signer's key in a [`CheckpointCommittee`], with its weights in the
/// block's epoch and the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerKey {
    pub level: Level,
    pub public_key: Arc<Vec<u8>>,
    /// Stake in `E` and in `E + 1` of the vote accounts this key opens in
    /// both records (zero for a key outside the intersection).
    pub weights: [u64; 2],
    /// Owner decision 4: stake in `E` of the vote accounts this key opens
    /// in `E`'s record, whatever `E + 1` says. Only the consensus binding's
    /// rooting cap uses it ([`CheckpointCommittee::reaches_current`]), so
    /// the two-epoch rule never stops rooting.
    pub current: u64,
}

/// The committee a checkpoint of a block in epoch `E` is checked against
/// (see the module documentation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointCommittee {
    epoch: u64,
    /// All the admitted stake of `E` and of `E + 1`.
    totals: [u64; 2],
    signers: HashMap<Pubkey, Vec<SignerKey>>,
}

impl CheckpointCommittee {
    /// An empty committee for epoch `epoch` over `totals` (all the admitted
    /// stake of the epoch and of the next).
    pub fn new(epoch: u64, totals: [u64; 2]) -> Self {
        Self {
            epoch,
            totals,
            signers: HashMap::new(),
        }
    }

    /// The committee of `current` (epoch `E`) and `next` (`E + 1`). `keys`
    /// lists the candidate (level, public key) of a node identity; each
    /// candidate that opens at least one of the identity's accounts in
    /// `current` becomes a signer key, weighted by the accounts it opens in
    /// both records.
    pub fn from_records(
        current: &EpochRecord,
        next: &EpochRecord,
        mut keys: impl FnMut(&Pubkey) -> Vec<(Level, Arc<Vec<u8>>)>,
    ) -> Self {
        let mut committee = Self::new(current.epoch, [current.total_stake, next.total_stake]);
        let mut by_identity: HashMap<Pubkey, Vec<(&Pubkey, &RecordAccount)>> = HashMap::new();
        for (vote, account) in &current.accounts {
            by_identity
                .entry(account.node_identity)
                .or_default()
                .push((vote, account));
        }
        for (identity, accounts) in by_identity {
            for (level, public_key) in keys(&identity) {
                let mut opens = false;
                let mut weights = [0u64; 2];
                let mut own = 0u64;
                for (vote, account) in &accounts {
                    if !current.opens(vote, &identity, level, &public_key) {
                        continue;
                    }
                    opens = true;
                    own = own.saturating_add(account.stake);
                    // Same key in E + 1: the same commitment for the same
                    // vote account and identity.
                    if let Some(next_account) = next.accounts.get(*vote).filter(|next_account| {
                        next_account.node_identity == identity
                            && next_account.level == account.level
                            && next_account.commitment == account.commitment
                    }) {
                        weights[0] = weights[0].saturating_add(account.stake);
                        weights[1] = weights[1].saturating_add(next_account.stake);
                    }
                }
                if opens {
                    committee.insert_key(
                        identity,
                        SignerKey {
                            level,
                            public_key,
                            weights,
                            current: own,
                        },
                    );
                }
            }
        }
        committee
    }

    /// Add a key for `identity` (a key already held, or past
    /// [`MAX_KEYS_PER_SIGNER`], is ignored). Returns whether it was added.
    pub fn insert_key(&mut self, identity: Pubkey, key: SignerKey) -> bool {
        let keys = self.signers.entry(identity).or_default();
        if keys.len() >= MAX_KEYS_PER_SIGNER
            || keys
                .iter()
                .any(|held| held.level == key.level && held.public_key == key.public_key)
        {
            return false;
        }
        keys.push(key);
        true
    }

    /// The block's epoch `E`.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// All the admitted stake of `E` and of `E + 1`.
    pub fn totals(&self) -> [u64; 2] {
        self.totals
    }

    /// The keys `identity` may sign with (empty if none is known).
    pub fn signer_keys(&self, identity: &Pubkey) -> &[SignerKey] {
        self.signers.get(identity).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Whether `identity` has a known key here.
    pub fn contains(&self, identity: &Pubkey) -> bool {
        !self.signer_keys(identity).is_empty()
    }

    /// The signers with a known key.
    pub fn len(&self) -> usize {
        self.signers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.signers.is_empty()
    }

    /// SIMD-0772: whether `signed` (the stake in `E` and in `E + 1`)
    /// reaches 60 % of all the admitted stake of **both** epochs:
    /// `5 * s0 >= 3 * t0` and `5 * s1 >= 3 * t1`, in `u128`.
    pub fn reaches(&self, signed: [u64; 2]) -> bool {
        signed.iter().zip(self.totals).all(|(signed, total)| {
            total > 0
                && u128::from(*signed).saturating_mul(5) >= u128::from(total).saturating_mul(3)
        })
    }
}

impl CheckpointCommittee {
    /// Owner decision 4: whether `signed` stake of `E`'s own record
    /// ([`SignerKey::current`]) reaches 60 % of all of `E`'s admitted stake.
    /// Not PQ finality: only the consensus binding's rooting cap and fork
    /// choice use it.
    pub fn reaches_current(&self, signed: u64) -> bool {
        self.totals[0] > 0
            && u128::from(signed).saturating_mul(5) >= u128::from(self.totals[0]).saturating_mul(3)
    }
}

/// Component-wise sum.
pub fn add_weights(a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
    [a[0].saturating_add(b[0]), a[1].saturating_add(b[1])]
}

#[cfg(test)]
pub(crate) mod tests {
    use {super::*, x1_mldsa_identity::MlDsaIdentityKeypair};

    /// A validator: identity, vote account, key.
    pub(crate) struct Signer {
        pub identity: Pubkey,
        pub vote: Pubkey,
        pub key: MlDsaIdentityKeypair,
    }

    pub(crate) fn signer(seed: u8, level: Level) -> Signer {
        Signer {
            identity: Pubkey::new_unique(),
            vote: Pubkey::new_unique(),
            key: MlDsaIdentityKeypair::from_seed(level, &[seed; 32]).unwrap(),
        }
    }

    pub(crate) fn account(s: &Signer, key: &MlDsaIdentityKeypair, stake: u64) -> RecordAccount {
        RecordAccount {
            node_identity: s.identity,
            stake,
            level: key.level().as_u8(),
            commitment: x1_mldsa_program::identity_anchor::commitment(
                key.level().as_u8(),
                key.public_key(),
                &s.identity,
                &s.vote,
            ),
        }
    }

    /// `n` validators with ML-DSA keys of `level` and the same `stakes` in
    /// `E` and `E + 1` (totals: the sums).
    pub(crate) fn make_checkpoint_committee(
        level: Level,
        stakes: &[u64],
    ) -> (CheckpointCommittee, Vec<(Pubkey, MlDsaIdentityKeypair)>) {
        let signers: Vec<_> = (0..stakes.len()).map(|i| signer(i as u8, level)).collect();
        let total = stakes.iter().sum();
        let mut current = EpochRecord::new(3, total);
        let mut next = EpochRecord::new(4, total);
        for (s, stake) in signers.iter().zip(stakes) {
            current.insert(s.vote, account(s, &s.key, *stake));
            next.insert(s.vote, account(s, &s.key, *stake));
        }
        let committee = CheckpointCommittee::from_records(&current, &next, |identity| {
            signers
                .iter()
                .filter(|s| s.identity == *identity)
                .map(|s| (s.key.level(), Arc::new(s.key.public_key().to_vec())))
                .collect()
        });
        (
            committee,
            signers.into_iter().map(|s| (s.identity, s.key)).collect(),
        )
    }

    /// The tally is per vote account and needs the same key in both
    /// records; the denominator is all the admitted stake of each epoch.
    #[test]
    fn two_epoch_weights() {
        let a = signer(1, Level::MlDsa44);
        let b = signer(2, Level::MlDsa44);
        let rotated = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap();
        // A second vote account of `a`'s identity, anchored to another key.
        let a2 = Signer {
            identity: a.identity,
            vote: Pubkey::new_unique(),
            key: MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[3; 32]).unwrap(),
        };
        let mut current = EpochRecord::new(7, 1_000);
        current.insert(a.vote, account(&a, &a.key, 300));
        current.insert(a2.vote, account(&a2, &a2.key, 100));
        current.insert(b.vote, account(&b, &b.key, 200));
        // Stake changes between the epochs; b's key changes.
        let mut next = EpochRecord::new(8, 900);
        next.insert(a.vote, account(&a, &a.key, 250));
        next.insert(a2.vote, account(&a2, &a2.key, 100));
        next.insert(b.vote, account(&b, &rotated, 200));
        let all_keys = |identity: &Pubkey| {
            [&a.key, &a2.key, &b.key, &rotated]
                .into_iter()
                .map(|k| (k.level(), Arc::new(k.public_key().to_vec())))
                .filter(|_| *identity == a.identity || *identity == b.identity)
                .collect::<Vec<_>>()
        };
        let committee = CheckpointCommittee::from_records(&current, &next, all_keys);
        assert_eq!(committee.epoch(), 7);
        assert_eq!(committee.totals(), [1_000, 900]);
        let weights = |identity: &Pubkey, key: &MlDsaIdentityKeypair| {
            committee
                .signer_keys(identity)
                .iter()
                .find(|k| k.public_key.as_slice() == key.public_key())
                .map(|k| k.weights)
        };
        // Each of a's accounts counts with its own key only.
        assert_eq!(weights(&a.identity, &a.key), Some([300, 250]));
        assert_eq!(weights(&a.identity, &a2.key), Some([100, 100]));
        // b's key changed: known (checked) but weighs zero; the new key opens
        // nothing in E.
        assert_eq!(weights(&b.identity, &b.key), Some([0, 0]));
        assert_eq!(weights(&b.identity, &rotated), None);
        assert_eq!(committee.signer_keys(&b.identity).len(), 1);
        // A key that opens nothing is not a signer key.
        assert!(!committee.contains(&Pubkey::new_unique()));
        // An account renamed to another identity in E + 1 is outside.
        let mut renamed = next.clone();
        renamed.accounts.get_mut(&a.vote).unwrap().node_identity = b.identity;
        let committee = CheckpointCommittee::from_records(&current, &renamed, all_keys);
        assert_eq!(
            committee
                .signer_keys(&a.identity)
                .iter()
                .find(|k| k.public_key.as_slice() == a.key.public_key())
                .unwrap()
                .weights,
            [0, 0]
        );
    }

    /// 60 % exactly passes, one unit less fails, in either epoch.
    #[test]
    fn threshold_in_both_epochs() {
        let committee = CheckpointCommittee::new(1, [100, 100]);
        assert!(committee.reaches([60, 60]));
        assert!(!committee.reaches([59, 60]));
        assert!(!committee.reaches([60, 59]));
        assert!(!committee.reaches([100, 0]));
        assert!(!CheckpointCommittee::new(1, [0, 100]).reaches([0, 100]));
        // u128: no overflow at the top.
        let big = CheckpointCommittee::new(1, [u64::MAX, u64::MAX]);
        assert!(big.reaches([u64::MAX, u64::MAX]));
        assert!(!big.reaches([u64::MAX / 5 * 3 - 1, u64::MAX]));
        // Keys per signer are bounded and not repeated.
        let mut committee = CheckpointCommittee::new(1, [1, 1]);
        let identity = Pubkey::new_unique();
        let key = |i: u8| SignerKey {
            level: Level::MlDsa44,
            public_key: Arc::new(vec![i; 4]),
            weights: [1, 1],
            current: 1,
        };
        assert!(committee.insert_key(identity, key(0)));
        assert!(!committee.insert_key(identity, key(0)));
        for i in 1..MAX_KEYS_PER_SIGNER as u8 {
            assert!(committee.insert_key(identity, key(i)));
        }
        assert!(!committee.insert_key(identity, key(99)));
    }
}
