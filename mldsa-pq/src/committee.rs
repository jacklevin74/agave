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
//!
//! MF-2: a committee also remembers the identities that are anchored on
//! chain but whose key it does not hold (their gossip binding has not
//! arrived, or does not open the anchor): [`Committee::is_anchored`]. The
//! QUIC, Votor and repair paths require an attestation of every anchored
//! identity, so such a peer is refused (fail closed, as gossip since
//! SIGAUDIT GD5) instead of being trusted on its Ed25519 key alone.

use {
    solana_pubkey::Pubkey,
    std::{
        collections::{HashMap, HashSet},
        sync::Arc,
    },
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
    /// MF-2: identities with an on-chain anchor whose anchored key this
    /// committee does not hold (never members).
    unkeyed: HashSet<Pubkey>,
    /// Review R2-M3 readiness: this epoch's stake of the `unkeyed`
    /// identities staked in this epoch.
    unkeyed_stakes: HashMap<Pubkey, u64>,
    /// MF-2 review M2: the anchored keys of identities staked in another
    /// epoch the Votor transport admits (the previous or the next one),
    /// whose binding opens their anchor. Not members: they count in no
    /// stake and no threshold, and only peer attestations are checked
    /// against them ([`Self::peer_key`]).
    others: HashMap<Pubkey, Member>,
}

impl Committee {
    /// An empty committee over `total_stake` (all the stake of the epoch).
    pub fn new(total_stake: u64) -> Self {
        Self {
            members: HashMap::new(),
            total_stake,
            unkeyed: HashSet::new(),
            unkeyed_stakes: HashMap::new(),
            others: HashMap::new(),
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
        self.unkeyed.remove(&identity);
        self.unkeyed_stakes.remove(&identity);
        self.others.remove(&identity);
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
    /// gossip binding but no anchor are left out. MF-2: staked identities
    /// with an anchor but no binding that opens it are recorded as anchored
    /// without a key ([`Self::is_anchored`]).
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
        Self::from_identity_cache_hiding(stakes, cache, &[])
    }

    /// [`Self::from_identity_cache`] as if the gossip bindings of `hidden`
    /// had not arrived (review S2: the MF-2 test hook,
    /// [`crate::test_hooks::unknown_bindings`], hides them here so that the
    /// decision from the on-chain anchors is the one exercised; production
    /// passes no identity).
    pub fn from_identity_cache_hiding(
        stakes: impl IntoIterator<Item = (Pubkey, u64)>,
        cache: &MlDsaIdentityCache,
        hidden: &[Pubkey],
    ) -> Self {
        let mut committee = Self::new(0);
        for (identity, stake) in stakes {
            committee.total_stake = committee.total_stake.saturating_add(stake);
            let anchors = cache.anchors(&identity);
            if anchors.is_empty() {
                continue;
            }
            let bound = cache.get(&identity).filter(|_| !hidden.contains(&identity));
            let Some((bound, anchor)) = bound.and_then(|bound| {
                anchors
                    .iter()
                    .find(|a| a.matches(&identity, bound.level, &bound.public_key))
                    .map(|anchor| (bound, anchor))
            }) else {
                // Only with stake (Review 15 M1, as the CRDS attestations of
                // GD5): an unstaked identity's binding is not kept by
                // staked-only gossip, so it would never arrive. (Gossip also
                // drops the bindings of identities below its minimum stake
                // once the cluster is large, MF-2 review N1: such an
                // anchored validator stays unkeyed, doc 08 §5.1.)
                if stake > 0 && committee.get(&identity).is_none() {
                    committee.unkeyed.insert(identity);
                    committee.unkeyed_stakes.insert(identity, stake);
                }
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

    /// MF-2: whether `identity` is anchored on chain: a member, or anchored
    /// without its key being known here. Such a peer must prove its
    /// anchored key; while the key is unknown it cannot, and is refused.
    pub fn is_anchored(&self, identity: &Pubkey) -> bool {
        self.members.contains_key(identity)
            || self.others.contains_key(identity)
            || self.unkeyed.contains(identity)
    }

    /// MF-2: how many anchored identities (staked this epoch, or the
    /// previous or next one) have no known key here (review N6: not 0 while
    /// some never publish a binding or gossip does not keep it).
    pub fn num_unkeyed(&self) -> usize {
        self.unkeyed.len()
    }

    /// Review R2-M3 readiness: the stake of this epoch's anchored
    /// identities whose key is not known here. Their Votor votes and TPU
    /// votes are refused (MF-2) until their binding arrives; an anchored
    /// validator that runs without `--mldsa-identity` never publishes one.
    pub fn unkeyed_stake(&self) -> u64 {
        self.unkeyed_stakes
            .values()
            .fold(0u64, |acc, stake| acc.saturating_add(*stake))
    }

    /// MF-2 review M1, M2: the anchored key `identity`'s peer attestations
    /// are checked against: its member key, or the key it has as an
    /// identity staked in another epoch ([`Self::record_other_epoch`]).
    /// Never used for stake or thresholds.
    pub fn peer_key(&self, identity: &Pubkey) -> Option<&Member> {
        self.members
            .get(identity)
            .or_else(|| self.others.get(identity))
    }

    /// MF-2 review M1, M2: record the identities of `stakes` (another
    /// epoch's staked nodes: the next epoch's, or the previous one's, which
    /// the Votor transport admits too) that have stake there and an
    /// on-chain anchor, and are not members, as anchored: they must attest.
    /// If their gossip binding (not in `hidden`, the test hook) opens their
    /// anchor, their key is kept beside the members ([`Self::peer_key`]), so
    /// a genuine attestation verifies before the root reaches their epoch
    /// (review M2: refusing them until then could keep their votes from
    /// ever finalizing that epoch's first slot); otherwise they are refused
    /// as `key unknown`. Members, `total_stake` and `keyed_stake` are
    /// unchanged (the committee stays the current epoch's).
    pub fn record_other_epoch(
        &mut self,
        stakes: impl IntoIterator<Item = (Pubkey, u64)>,
        cache: &MlDsaIdentityCache,
        hidden: &[Pubkey],
    ) {
        for (identity, stake) in stakes {
            if stake == 0
                || self.members.contains_key(&identity)
                || self.others.contains_key(&identity)
            {
                continue;
            }
            let anchors = cache.anchors(&identity);
            if anchors.is_empty() {
                continue;
            }
            let keyed = cache
                .get(&identity)
                .filter(|_| !hidden.contains(&identity))
                .and_then(|bound| {
                    anchors
                        .iter()
                        .find(|a| a.matches(&identity, bound.level, &bound.public_key))
                        .map(|anchor| Member {
                            stake,
                            vote_account: anchor.vote_account,
                            level: bound.level,
                            public_key: bound.public_key.clone(),
                        })
                });
            match keyed {
                Some(member) => {
                    self.unkeyed.remove(&identity);
                    self.others.insert(identity, member);
                }
                None => {
                    self.unkeyed.insert(identity);
                }
            }
        }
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

    /// MF-2 tests: an identity cache whose on-chain anchors name each of
    /// `nodes` (identity, ML-DSA key); only the ones marked `true` have
    /// their gossip binding in the cache (the others' binding has not
    /// arrived: a fresh node, a lost bindings file, a forger delaying it).
    pub(crate) fn anchored_cache(
        nodes: &[(Pubkey, &MlDsaIdentityKeypair, bool)],
    ) -> MlDsaIdentityCache {
        let mut cache = MlDsaIdentityCache::new();
        cache.set_onchain_anchors(
            nodes
                .iter()
                .map(|(identity, key, _)| {
                    let vote = Pubkey::new_unique();
                    let anchor = AnchoredKey {
                        vote_account: vote,
                        level: key.level().as_u8(),
                        commitment: x1_mldsa_program::identity_anchor::commitment(
                            key.level().as_u8(),
                            key.public_key(),
                            identity,
                            &vote,
                        ),
                    };
                    (*identity, vec![anchor])
                })
                .collect(),
        );
        for (identity, key, bound) in nodes {
            if *bound {
                cache
                    .insert(identity, &MlDsaIdentityBinding::new(*identity, key, 1))
                    .unwrap();
            }
        }
        cache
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

    /// MF-2: a staked identity with an anchor but no binding (or a binding
    /// that does not open the anchor) is anchored without a key; without
    /// stake it is not (its binding would never arrive by staked-only
    /// gossip); without an anchor it is not.
    #[test]
    fn from_identity_cache_records_anchored_identities_without_keys() {
        let key = |seed: u8| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let (known, unknown, unstaked, wrong, unanchored) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (k1, k2, k3, k4, k5) = (key(1), key(2), key(3), key(4), key(5));
        let mut cache = anchored_cache(&[
            (known, &k1, true),
            (unknown, &k2, false),
            (unstaked, &k3, false),
            (wrong, &k4, false),
        ]);
        // A binding to another key than the anchored one (the cache may
        // refuse it; either way it does not open the anchor).
        let _ = cache.insert(&wrong, &MlDsaIdentityBinding::new(wrong, &k5, 1));
        let committee = Committee::from_identity_cache(
            [
                (known, 10),
                (unknown, 10),
                (unstaked, 0),
                (wrong, 10),
                (unanchored, 10),
            ],
            &cache,
        );
        assert!(committee.get(&known).is_some() && committee.is_anchored(&known));
        assert!(committee.get(&unknown).is_none() && committee.is_anchored(&unknown));
        assert!(committee.get(&wrong).is_none() && committee.is_anchored(&wrong));
        assert!(!committee.is_anchored(&unstaked));
        assert!(!committee.is_anchored(&unanchored));
        assert_eq!(committee.num_unkeyed(), 2);
        assert_eq!(committee.keyed_stake(), 10);
        // Review R2-M3 readiness: the stake whose votes MF-2 refuses.
        assert_eq!(committee.unkeyed_stake(), 20);
        assert_eq!(committee.total_stake(), 40);
    }

    /// MF-2 review M1, M2 and S2: identities anchored and staked only in
    /// another epoch (the next one) are anchored, without a key if their
    /// binding is unknown, with a peer key (not a member) if it is held;
    /// the members and total stake stay the current epoch's; a hidden
    /// binding (the test hook) makes its identity unkeyed through the same
    /// decision, and hiding an unanchored or unstaked identity changes
    /// nothing.
    #[test]
    fn other_epoch_anchors_and_hidden_bindings() {
        let key = |seed: u8| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let (current, hidden, next, next_unstaked, unanchored, next_bound, next_hidden) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (k1, k2, k3, k4, k6, k7) = (key(1), key(2), key(3), key(4), key(6), key(7));
        let cache = anchored_cache(&[
            (current, &k1, true),
            (hidden, &k2, true),
            (next, &k3, false),
            (next_unstaked, &k4, false),
            (next_bound, &k6, true),
            (next_hidden, &k7, true),
        ]);
        let mut committee = Committee::from_identity_cache_hiding(
            [(current, 10), (hidden, 10), (unanchored, 10)],
            &cache,
            &[hidden, unanchored],
        );
        assert!(committee.get(&current).is_some());
        assert!(committee.get(&hidden).is_none() && committee.is_anchored(&hidden));
        assert!(!committee.is_anchored(&unanchored));
        let before = (
            committee.total_stake(),
            committee.keyed_stake(),
            committee.len(),
        );
        committee.record_other_epoch(
            [
                (next, 5),
                (next_unstaked, 0),
                (unanchored, 5),
                (current, 5),
                (next_bound, 5),
                (next_hidden, 5),
            ],
            &cache,
            &[next_hidden],
        );
        assert!(committee.get(&next).is_none() && committee.is_anchored(&next));
        assert!(committee.peer_key(&next).is_none());
        // Review M2: a held binding gives a peer key, not membership.
        assert!(committee.get(&next_bound).is_none() && committee.is_anchored(&next_bound));
        assert_eq!(
            committee
                .peer_key(&next_bound)
                .unwrap()
                .public_key
                .as_slice(),
            k6.public_key()
        );
        assert!(committee.peer_key(&next_hidden).is_none() && committee.is_anchored(&next_hidden));
        assert!(committee.peer_key(&current).is_some());
        assert!(!committee.is_anchored(&next_unstaked));
        assert!(!committee.is_anchored(&unanchored));
        assert!(committee.get(&current).is_some());
        assert_eq!(
            (
                committee.total_stake(),
                committee.keyed_stake(),
                committee.len()
            ),
            before
        );
        assert_eq!(committee.num_unkeyed(), 3);
    }
}
