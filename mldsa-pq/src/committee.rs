//! The stake-weighted committee of anchored ML-DSA keys.
//!
//! A committee maps a node identity to its stake and to the ML-DSA public
//! key its vote account's identity anchor commits to
//! (`x1_mldsa_program::identity_anchor`). The on-chain anchor holds only a
//! commitment (32 bytes per validator); the public key itself (1,312 or
//! 2,592 bytes) comes from wherever the node learned it: the gossip identity
//! binding ([`x1_mldsa_identity::MlDsaIdentityCache`], gap A of
//! `docs/x1-pq`) or a slot signature record. A key counts only if its
//! commitment is the anchored one, so a key learned from gossip (Ed25519
//! signed, trust on first use) never enters a committee on its own.
//!
//! `total_stake` is all the stake of the epoch, keyed or not: stake without
//! an anchored key can never sign, so it counts against every threshold.

use {
    solana_pubkey::Pubkey,
    std::{collections::HashMap, sync::Arc},
    x1_mldsa_identity::{Level, MlDsaIdentityCache, cache::AnchoredKey},
};

/// A committee member: an anchored ML-DSA key and the stake behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub stake: u64,
    pub vote_account: Pubkey,
    pub level: Level,
    pub public_key: Arc<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitteeError {
    /// The key's commitment is not the anchored one.
    NotAnchoredKey,
    /// The level is not an identity level (44 or 87).
    UnsupportedLevel(u8),
    /// The identity is already a member.
    Duplicate,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Committee {
    members: HashMap<Pubkey, Member>,
    total_stake: u64,
}

impl Committee {
    /// An empty committee over `total_stake` (all the stake of the epoch).
    pub fn new(total_stake: u64) -> Self {
        Self {
            members: HashMap::new(),
            total_stake,
        }
    }

    /// Add `identity` with `stake`, if `public_key` at `level` is the key
    /// `anchor` commits to for it.
    pub fn insert_anchored(
        &mut self,
        identity: Pubkey,
        stake: u64,
        anchor: &AnchoredKey,
        level: Level,
        public_key: Arc<Vec<u8>>,
    ) -> Result<(), CommitteeError> {
        if x1_mldsa_identity::identity_level(level.as_u8()).is_none() {
            return Err(CommitteeError::UnsupportedLevel(level.as_u8()));
        }
        if !anchor.matches(&identity, level, &public_key) {
            return Err(CommitteeError::NotAnchoredKey);
        }
        if self.members.contains_key(&identity) {
            return Err(CommitteeError::Duplicate);
        }
        self.members.insert(
            identity,
            Member {
                stake,
                vote_account: anchor.vote_account,
                level,
                public_key,
            },
        );
        Ok(())
    }

    /// The committee of `stakes` (node identity, stake; all the stake of the
    /// epoch) whose keys `cache` holds *and* whose on-chain anchors (loaded
    /// into `cache` from the root bank) commit to them. Identities with a
    /// gossip binding but no anchor are left out.
    ///
    /// `stakes` must list each identity **once**, with its stake already
    /// summed over its vote accounts (as `EpochStakes::node_id_to_stake`
    /// does): a repeated identity is counted in the total but its second
    /// insert is refused (`insert_anchored` errors, ignored below), so its
    /// later stake would count against the threshold only.
    pub fn from_identity_cache(
        stakes: impl IntoIterator<Item = (Pubkey, u64)>,
        cache: &MlDsaIdentityCache,
    ) -> Self {
        let mut committee = Self::new(0);
        for (identity, stake) in stakes {
            committee.total_stake = committee.total_stake.saturating_add(stake);
            let Some(bound) = cache.get(&identity) else {
                continue;
            };
            let Some(anchor) = cache
                .anchors(&identity)
                .iter()
                .find(|a| a.matches(&identity, bound.level, &bound.public_key))
            else {
                continue;
            };
            let _ = committee.insert_anchored(
                identity,
                stake,
                anchor,
                bound.level,
                bound.public_key.clone(),
            );
        }
        committee
    }

    pub fn get(&self, identity: &Pubkey) -> Option<&Member> {
        self.members.get(identity)
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// All the stake of the epoch.
    pub fn total_stake(&self) -> u64 {
        self.total_stake
    }

    /// The stake that has an anchored key in this committee.
    pub fn keyed_stake(&self) -> u64 {
        self.members
            .values()
            .fold(0u64, |acc, m| acc.saturating_add(m.stake))
    }

    /// Whether `stake` reaches `threshold_bps` (basis points) of the total.
    pub fn reaches(&self, stake: u64, threshold_bps: u16) -> bool {
        u128::from(stake).saturating_mul(10_000)
            >= u128::from(self.total_stake).saturating_mul(u128::from(threshold_bps))
            && self.total_stake > 0
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use {
        super::*,
        x1_mldsa_identity::{MlDsaIdentityBinding, MlDsaIdentityKeypair},
    };

    /// `n` validators with ML-DSA keys of `level`, anchored, with `stakes`.
    pub(crate) fn make_committee(
        level: Level,
        stakes: &[u64],
    ) -> (Committee, Vec<(Pubkey, MlDsaIdentityKeypair)>) {
        let mut committee = Committee::new(stakes.iter().sum());
        let mut keys = vec![];
        for (i, stake) in stakes.iter().enumerate() {
            let identity = Pubkey::new_unique();
            let vote = Pubkey::new_unique();
            let key = MlDsaIdentityKeypair::from_seed(level, &[i as u8; 32]).unwrap();
            let anchor = AnchoredKey {
                vote_account: vote,
                level: level.as_u8(),
                commitment: x1_mldsa_program::identity_anchor::commitment(
                    level.as_u8(),
                    key.public_key(),
                    &identity,
                    &vote,
                ),
            };
            committee
                .insert_anchored(
                    identity,
                    *stake,
                    &anchor,
                    level,
                    Arc::new(key.public_key().to_vec()),
                )
                .unwrap();
            keys.push((identity, key));
        }
        (committee, keys)
    }

    #[test]
    fn only_anchored_keys_enter() {
        let identity = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap();
        let other = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[2; 32]).unwrap();
        let anchor = AnchoredKey {
            vote_account: vote,
            level: 44,
            commitment: x1_mldsa_program::identity_anchor::commitment(
                44,
                key.public_key(),
                &identity,
                &vote,
            ),
        };
        let mut committee = Committee::new(100);
        assert_eq!(
            committee.insert_anchored(
                identity,
                10,
                &anchor,
                Level::MlDsa44,
                Arc::new(other.public_key().to_vec())
            ),
            Err(CommitteeError::NotAnchoredKey)
        );
        // Wrong identity for the same key.
        assert_eq!(
            committee.insert_anchored(
                Pubkey::new_unique(),
                10,
                &anchor,
                Level::MlDsa44,
                Arc::new(key.public_key().to_vec())
            ),
            Err(CommitteeError::NotAnchoredKey)
        );
        committee
            .insert_anchored(
                identity,
                10,
                &anchor,
                Level::MlDsa44,
                Arc::new(key.public_key().to_vec()),
            )
            .unwrap();
        assert_eq!(
            committee.insert_anchored(
                identity,
                10,
                &anchor,
                Level::MlDsa44,
                Arc::new(key.public_key().to_vec())
            ),
            Err(CommitteeError::Duplicate)
        );
        assert_eq!(committee.keyed_stake(), 10);
        assert_eq!(committee.total_stake(), 100);
    }

    #[test]
    fn from_identity_cache_needs_the_anchor() {
        let anchored = Pubkey::new_unique();
        let unanchored = Pubkey::new_unique();
        let vote = Pubkey::new_unique();
        let key_a = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap();
        let key_b = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[2; 32]).unwrap();
        let mut cache = MlDsaIdentityCache::new();
        cache.set_onchain_anchors(HashMap::from([(
            anchored,
            vec![AnchoredKey {
                vote_account: vote,
                level: 44,
                commitment: x1_mldsa_program::identity_anchor::commitment(
                    44,
                    key_a.public_key(),
                    &anchored,
                    &vote,
                ),
            }],
        )]));
        cache
            .insert(&anchored, &MlDsaIdentityBinding::new(anchored, &key_a, 1))
            .unwrap();
        cache
            .insert(
                &unanchored,
                &MlDsaIdentityBinding::new(unanchored, &key_b, 1),
            )
            .unwrap();
        let committee = Committee::from_identity_cache(
            [(anchored, 70), (unanchored, 20), (Pubkey::new_unique(), 10)],
            &cache,
        );
        assert_eq!(committee.total_stake(), 100);
        assert_eq!(committee.keyed_stake(), 70);
        assert!(committee.get(&anchored).is_some());
        assert!(committee.get(&unanchored).is_none());
        assert!(committee.reaches(60, 6000));
        assert!(!committee.reaches(59, 6000));
        assert!(!Committee::new(0).reaches(0, 6000));
    }
}
