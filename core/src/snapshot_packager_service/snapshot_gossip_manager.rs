use {
    agave_snapshots::{
        SnapshotArchiveKind, SnapshotKind,
        snapshot_hash::{
            FullSnapshotHash, IncrementalSnapshotHash, SnapshotHash, StartingSnapshotHashes,
        },
    },
    solana_clock::Slot,
    solana_gossip::cluster_info::ClusterInfo,
    solana_hash::Hash,
    solana_runtime::x1_pq_finality::PqFinalityStatus,
    std::{
        collections::{HashSet, VecDeque},
        sync::Arc,
    },
};

/// Manage pushing snapshot hash information to gossip
pub struct SnapshotGossipManager {
    cluster_info: Arc<ClusterInfo>,
    latest_snapshot_hashes: Option<LatestSnapshotHashes>,
    /// X1 gap 1: SnapshotHashes held at the PQ-finalized slot.
    x1_hold: Option<X1SnapshotHold>,
}

/// The snapshot archives on disk: full slots, and (base slot, slot) of the
/// incremental ones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetainedArchives {
    pub full: HashSet<Slot>,
    pub incremental: HashSet<(Slot, Slot)>,
}

pub type RetainedArchivesFn = Box<dyn Fn() -> RetainedArchives + Send>;

/// Full snapshots held back, at most.
const MAX_HELD_FULL: usize = 8;
/// Incremental snapshots held back, at most.
const MAX_HELD_INCREMENTAL: usize = 64;

/// X1 gap 1 (`enable_mldsa_finality_checkpoints`, enforced): while PQ
/// finality is enforced, the node advertises only snapshots at or below the
/// slot `finalized` stands at (the latest PQ-final checkpoint), and only
/// while their archive is still on disk. Newer snapshots are held until PQ
/// finality reaches them; while PQ finality is halted nothing newer is
/// advertised. A held incremental whose archive was purged
/// (`--maximum-incremental-snapshots-to-retain`) is skipped, and the full
/// snapshot alone is advertised.
struct X1SnapshotHold {
    pq_finality: Arc<PqFinalityStatus>,
    retained: RetainedArchivesFn,
    full: VecDeque<FullSnapshotHash>,
    /// (base slot, hash)
    incremental: VecDeque<(Slot, IncrementalSnapshotHash)>,
    /// The cap last reported as having no archive on disk (review 3 nit:
    /// logged once per cap).
    reported_no_archive: Option<Slot>,
    /// Review 15 nit 10 (c): the advertised full slot whose archive the
    /// last listing did not show. It is withdrawn only if the next listing
    /// does not show it either, so one empty or partial listing does not
    /// withdraw a good hash. (Review r1 N8: two listings, not a time span:
    /// the next one may come milliseconds later, when a new snapshot is
    /// pushed, so a gap longer than that is not covered.)
    missing_full: Option<Slot>,
}

impl SnapshotGossipManager {
    /// Construct a new SnapshotGossipManager and push any
    /// starting snapshot hashes to the cluster via CRDS.
    ///
    /// X1 gap 1: with `pq_finality`, SnapshotHashes are held at the
    /// PQ-finalized slot while it is enforced. The starting snapshot (the
    /// node's own) is advertised as before, unless enforcement is already
    /// on (SIMD-0772: PQ finality restored from the ledger directory, with
    /// `finalized` at the saved slot): then it is held like any other.
    #[must_use]
    pub fn new_with_pq_finality(
        cluster_info: Arc<ClusterInfo>,
        starting_snapshot_hashes: Option<StartingSnapshotHashes>,
        pq_finality: Option<(Arc<PqFinalityStatus>, RetainedArchivesFn)>,
    ) -> Self {
        let mut this = SnapshotGossipManager {
            cluster_info,
            latest_snapshot_hashes: None,
            x1_hold: pq_finality.map(|(pq_finality, retained)| X1SnapshotHold {
                pq_finality,
                retained,
                full: VecDeque::new(),
                incremental: VecDeque::new(),
                reported_no_archive: None,
                missing_full: None,
            }),
        };
        if let Some(starting_snapshot_hashes) = starting_snapshot_hashes {
            this.push_starting_snapshot_hashes(starting_snapshot_hashes);
        }
        this
    }

    /// Push starting snapshot hashes to the cluster via CRDS
    fn push_starting_snapshot_hashes(&mut self, starting_snapshot_hashes: StartingSnapshotHashes) {
        // SIMD-0772: not advertised past the restored cap.
        if let Some(hold) = self.x1_hold.as_mut()
            && hold.pq_finality.is_enforced()
        {
            hold.full.push_back(starting_snapshot_hashes.full);
            if let Some(incremental) = starting_snapshot_hashes.incremental {
                hold.incremental
                    .push_back((starting_snapshot_hashes.full.0.0, incremental));
            }
            self.x1_refresh();
            return;
        }
        self.update_latest_full_snapshot_hash(starting_snapshot_hashes.full);
        if let Some(starting_incremental_snapshot_hash) = starting_snapshot_hashes.incremental {
            self.update_latest_incremental_snapshot_hash(
                starting_incremental_snapshot_hash,
                starting_snapshot_hashes.full.0.0,
            );
        }
        self.push_latest_snapshot_hashes_to_cluster();
    }

    /// Push new snapshot hash to the cluster via CRDS
    pub fn push_snapshot_hash(
        &mut self,
        snapshot_kind: SnapshotKind,
        snapshot_hash: (Slot, SnapshotHash),
    ) {
        match snapshot_kind {
            SnapshotKind::Archive(SnapshotArchiveKind::Full) => {
                self.push_full_snapshot_hash(FullSnapshotHash(snapshot_hash));
            }
            SnapshotKind::Archive(SnapshotArchiveKind::Incremental(base_slot)) => {
                self.push_incremental_snapshot_hash(
                    IncrementalSnapshotHash(snapshot_hash),
                    base_slot,
                );
            }
            SnapshotKind::Fastboot => {
                // Fastboot snapshots are not gossiped
            }
        }
    }

    /// Push new full snapshot hash to the cluster via CRDS
    fn push_full_snapshot_hash(&mut self, full_snapshot_hash: FullSnapshotHash) {
        if let Some(hold) = self.x1_hold.as_mut()
            && hold.pq_finality.is_enforced()
        {
            if hold.full.len() >= MAX_HELD_FULL {
                hold.full.pop_front();
            }
            hold.full.push_back(full_snapshot_hash);
            self.x1_refresh();
            return;
        }
        self.update_latest_full_snapshot_hash(full_snapshot_hash);
        self.push_latest_snapshot_hashes_to_cluster();
    }

    /// X1 gap 1: advertise the newest held snapshot that PQ finality now
    /// covers and whose archive is on disk (or, once enforcement ends, the
    /// newest held one). Called after every new snapshot and periodically.
    pub fn x1_refresh(&mut self) {
        let Some(hold) = self.x1_hold.as_mut() else {
            return;
        };
        let current = self.latest_snapshot_hashes;
        let Some(cap) = hold.pq_finality.finalized_slot() else {
            // Not enforced (any more): advertise what is held, as upstream.
            if hold.full.is_empty() && hold.incremental.is_empty() {
                return;
            }
            let Some(full) = hold.full.back().copied().or(current.map(|c| c.full)) else {
                return;
            };
            let incremental = hold
                .incremental
                .iter()
                .rev()
                .find(|(base, _)| *base == full.0.0)
                .map(|(_, hash)| *hash);
            hold.full.clear();
            hold.incremental.clear();
            let latest = LatestSnapshotHashes { full, incremental };
            if current != Some(latest) {
                self.latest_snapshot_hashes = Some(latest);
                self.push_latest_snapshot_hashes_to_cluster();
            }
            return;
        };
        if hold.full.is_empty() && hold.incremental.is_empty() && current.is_none() {
            return;
        }
        let retained = (hold.retained)();
        let fulls = current
            .map(|c| c.full)
            .into_iter()
            .chain(hold.full.iter().copied());
        let Some(full) = fulls
            .filter(|f| f.0.0 <= cap && retained.full.contains(&f.0.0))
            .max_by_key(|f| f.0.0)
        else {
            // External audit M5: never keep advertising a snapshot whose
            // archive is gone (a node fetching it would fail); withdraw it
            // and alert.
            if let Some(gone) = current
                .map(|c| c.full.0.0)
                .filter(|slot| !retained.full.contains(slot))
            {
                if hold.missing_full != Some(gone) {
                    hold.missing_full = Some(gone);
                    return;
                }
                hold.missing_full = None;
                self.latest_snapshot_hashes = None;
                self.cluster_info.withdraw_snapshot_hashes();
                error!(
                    "X1 PQ finality: the advertised full snapshot {gone}'s archive is gone and \
                     none at or below the PQ-finalized slot {cap} is on disk: SnapshotHashes \
                     withdrawn. Keep more full snapshot archives (doc 01 section 6, item 8)"
                );
                solana_metrics::datapoint_error!(
                    "x1-pq-snapshot-hashes-withdrawn",
                    ("full_slot", gone, i64),
                    ("pq_finalized_slot", cap, i64),
                );
                return;
            }
            hold.missing_full = None;
            if hold.reported_no_archive != Some(cap) {
                hold.reported_no_archive = Some(cap);
                warn!(
                    "X1 PQ finality: no full snapshot archive at or below the PQ-finalized slot \
                     {cap} is on disk; advertised SnapshotHashes stay at {:?}. Keep more full \
                     snapshot archives (doc 01 section 6, item 8)",
                    current.map(|c| c.full.0.0)
                );
            }
            return;
        };
        let incrementals = current
            .and_then(|c| c.incremental.map(|i| (c.full.0.0, i)))
            .into_iter()
            .chain(hold.incremental.iter().copied());
        let incremental = incrementals
            .filter(|(base, i)| {
                *base == full.0.0 && i.0.0 <= cap && retained.incremental.contains(&(*base, i.0.0))
            })
            .max_by_key(|(_, i)| i.0.0)
            .map(|(_, i)| i);
        let chosen = LatestSnapshotHashes { full, incremental };
        hold.missing_full = None;
        // Forget what can no longer be chosen.
        hold.full.retain(|f| f.0.0 > full.0.0);
        let chosen_incremental = incremental.map_or(0, |i| i.0.0);
        hold.incremental.retain(|(base, i)| {
            *base > full.0.0 || (*base == full.0.0 && i.0.0 > chosen_incremental)
        });
        if current != Some(chosen) {
            self.latest_snapshot_hashes = Some(chosen);
            self.push_latest_snapshot_hashes_to_cluster();
        }
    }

    /// Push new incremental snapshot hash to the cluster via CRDS
    fn push_incremental_snapshot_hash(
        &mut self,
        incremental_snapshot_hash: IncrementalSnapshotHash,
        base_slot: Slot,
    ) {
        if let Some(hold) = self.x1_hold.as_mut()
            && (hold.pq_finality.is_enforced() || !hold.full.is_empty())
        {
            if hold.incremental.len() >= MAX_HELD_INCREMENTAL {
                hold.incremental.pop_front();
            }
            hold.incremental
                .push_back((base_slot, incremental_snapshot_hash));
            self.x1_refresh();
            return;
        }
        // External audit M5: after a withdrawal the base full snapshot may no
        // longer be advertised; never advertise an incremental without it.
        if self.x1_hold.is_some()
            && self
                .latest_snapshot_hashes
                .is_none_or(|latest| latest.full.0.0 != base_slot)
        {
            warn!(
                "X1 PQ finality: incremental snapshot {} not advertised: its base {base_slot} is \
                 not the advertised full snapshot",
                incremental_snapshot_hash.0.0
            );
            return;
        }
        self.update_latest_incremental_snapshot_hash(incremental_snapshot_hash, base_slot);
        self.push_latest_snapshot_hashes_to_cluster();
    }

    /// Update the latest snapshot hashes with a new full snapshot
    fn update_latest_full_snapshot_hash(&mut self, full_snapshot_hash: FullSnapshotHash) {
        self.latest_snapshot_hashes = Some(LatestSnapshotHashes {
            full: full_snapshot_hash,
            // If we've gotten a new full snapshot, we know there cannot be any
            // incremental snapshots yet (based on this full snapshot).
            incremental: None,
        });
    }

    /// Update the latest snapshot hashes with a new incremental snapshot
    fn update_latest_incremental_snapshot_hash(
        &mut self,
        incremental_snapshot_hash: IncrementalSnapshotHash,
        base_slot: Slot,
    ) {
        let latest_snapshot_hashes = self
            .latest_snapshot_hashes
            .as_mut()
            .expect("there must already be a full snapshot hash");
        assert_eq!(
            base_slot, latest_snapshot_hashes.full.0.0,
            "the incremental snapshot's base slot ({}) must match the latest full snapshot's slot \
             ({})",
            base_slot, latest_snapshot_hashes.full.0.0,
        );
        latest_snapshot_hashes.incremental = Some(incremental_snapshot_hash);
    }

    /// Push the latest snapshot hashes to the cluster via CRDS
    fn push_latest_snapshot_hashes_to_cluster(&self) {
        let Some(latest_snapshot_hashes) = self.latest_snapshot_hashes.as_ref() else {
            return;
        };

        // Pushing snapshot hashes to the cluster should never fail.  The only error case is when
        // the length of the incremental hashes is too big, (and we send a maximum of one here).
        // If this call ever does error, it's a programmer bug!  Check to see what changed in
        // `push_snapshot_hashes()` and handle the new error condition here.
        self.cluster_info
            .push_snapshot_hashes(
                latest_snapshot_hashes.full.clone_for_crds(),
                latest_snapshot_hashes
                    .incremental
                    .iter()
                    .map(AsSnapshotHash::clone_for_crds)
                    .collect(),
            )
            .expect(
                "Bug! The programmer contract has changed for push_snapshot_hashes() and a new \
                 error case has been added that has not been handled here.",
            );
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
struct LatestSnapshotHashes {
    full: FullSnapshotHash,
    incremental: Option<IncrementalSnapshotHash>,
}

trait AsSnapshotHash {
    fn as_snapshot_hash(&self) -> &(Slot, SnapshotHash);

    /// Clones and maps a into what CRDS expects
    fn clone_for_crds(&self) -> (Slot, Hash) {
        let (slot, snapshot_hash) = self.as_snapshot_hash();
        (*slot, snapshot_hash.0)
    }
}

impl AsSnapshotHash for FullSnapshotHash {
    fn as_snapshot_hash(&self) -> &(Slot, SnapshotHash) {
        &self.0
    }
}

impl AsSnapshotHash for IncrementalSnapshotHash {
    fn as_snapshot_hash(&self) -> &(Slot, SnapshotHash) {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_gossip::contact_info::ContactInfo,
        solana_keypair::Keypair,
        solana_net_utils::SocketAddrSpace,
        solana_runtime::{bank::Bank, genesis_utils::create_genesis_config},
        solana_signer::Signer,
        solana_time_utils::timestamp,
        std::sync::Mutex,
    };

    fn full(slot: Slot) -> (Slot, SnapshotHash) {
        (slot, SnapshotHash(Hash::new_from_array([slot as u8; 32])))
    }

    /// X1 gap 1: while PQ finality is enforced, the node advertises the
    /// newest snapshot at or below the PQ-finalized slot whose archive is
    /// on disk; newer ones wait for PQ finality; a halt holds them.
    #[test]
    fn x1_snapshot_hashes_held_at_pq_finality() {
        let keypair = Arc::new(Keypair::new());
        let me = keypair.pubkey();
        let cluster_info = Arc::new(ClusterInfo::new(
            ContactInfo::new_localhost(&me, timestamp()),
            keypair,
            SocketAddrSpace::Unspecified,
        ));
        let advertised = |manager: &SnapshotGossipManager| {
            manager.latest_snapshot_hashes.map(|latest| {
                (
                    latest.full.0.0,
                    latest.incremental.iter().map(|i| i.0.0).collect::<Vec<_>>(),
                )
            })
        };
        let pq = Arc::new(PqFinalityStatus::default());
        let retained = Arc::new(Mutex::new(RetainedArchives::default()));
        let on_disk = retained.clone();
        let mut manager = SnapshotGossipManager::new_with_pq_finality(
            cluster_info.clone(),
            None,
            Some((
                pq.clone(),
                Box::new(move || on_disk.lock().unwrap().clone()),
            )),
        );
        let incremental = SnapshotKind::Archive(SnapshotArchiveKind::Incremental(100));
        let full_kind = SnapshotKind::Archive(SnapshotArchiveKind::Full);
        let keep = |full: &[Slot], incremental: &[(Slot, Slot)]| {
            *retained.lock().unwrap() = RetainedArchives {
                full: full.iter().copied().collect(),
                incremental: incremental.iter().copied().collect(),
            };
        };
        // Not enforced: as upstream.
        keep(&[100], &[]);
        manager.push_snapshot_hash(full_kind, full(100));
        assert_eq!(advertised(&manager), Some((100, vec![])));

        // Enforced from root 120 (finalized = 120).
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let bank = |slot| {
            Arc::new(Bank::new_from_parent(
                bank0.clone(),
                solana_runtime::bank::SlotLeader::default(),
                slot,
            ))
        };
        assert!(pq.start_enforcing(&bank(120)));
        keep(&[100], &[(100, 110), (100, 150), (100, 200)]);
        manager.push_snapshot_hash(incremental, full(110));
        assert_eq!(advertised(&manager), Some((100, vec![110])));
        // Above the PQ-finalized slot: held.
        manager.push_snapshot_hash(incremental, full(150));
        manager.push_snapshot_hash(incremental, full(200));
        assert_eq!(advertised(&manager), Some((100, vec![110])));
        // PQ finality reaches 160: 150 is advertised, 200 still held.
        assert!(pq.record_pq_final(160));
        assert!(pq.advance(bank(160)));
        manager.x1_refresh();
        assert_eq!(advertised(&manager), Some((100, vec![150])));
        // A new full snapshot above the PQ-finalized slot waits too.
        keep(&[100, 300], &[(100, 150), (100, 200)]);
        manager.push_snapshot_hash(full_kind, full(300));
        assert_eq!(advertised(&manager), Some((100, vec![150])));
        // 150's archive is purged before PQ finality moves: the full alone.
        keep(&[100, 300], &[(100, 200)]);
        manager.x1_refresh();
        assert_eq!(advertised(&manager), Some((100, vec![])));
        // Halted: nothing newer is advertised.
        pq.halt();
        assert!(!pq.advance(bank(400)));
        manager.x1_refresh();
        assert_eq!(advertised(&manager), Some((100, vec![])));
        // Enforcement ends (gate off): the newest held, as upstream.
        pq.stop_enforcing();
        manager.x1_refresh();
        assert_eq!(advertised(&manager), Some((300, vec![])));
        // And it reached CRDS.
        cluster_info.flush_push_queue();
        assert_eq!(
            cluster_info
                .get_snapshot_hashes_for_node(&me)
                .unwrap()
                .full
                .0,
            300
        );
    }

    /// SIMD-0772: a node restarted with saved PQ finality progress does not
    /// advertise its starting snapshot past the restored `finalized` slot;
    /// gate off, the starting snapshot is advertised at once, as upstream.
    #[test]
    fn x1_starting_snapshot_held_at_restored_cap() {
        let keypair = Arc::new(Keypair::new());
        let me = keypair.pubkey();
        let cluster_info = Arc::new(ClusterInfo::new(
            ContactInfo::new_localhost(&me, timestamp()),
            keypair,
            SocketAddrSpace::Unspecified,
        ));
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let bank120 = Arc::new(Bank::new_from_parent(
            bank0.clone(),
            solana_runtime::bank::SlotLeader::default(),
            120,
        ));
        let genesis_hash = bank0.genesis_hash().to_bytes();
        let ledger = tempfile::tempdir().unwrap();
        // Before the restart: enforcement started at 120 (and saved).
        let before = PqFinalityStatus::with_ledger(ledger.path(), genesis_hash, 7);
        assert!(before.start_enforcing(&bank120));
        drop(before);
        let in_crds = || {
            cluster_info.flush_push_queue();
            cluster_info
                .get_snapshot_hashes_for_node(&me)
                .map(|hashes| hashes.full.0)
        };
        let starting = StartingSnapshotHashes {
            full: FullSnapshotHash(full(300)),
            incremental: None,
        };
        let retained: RetainedArchivesFn = Box::new(|| RetainedArchives {
            full: HashSet::from([100, 300]),
            incremental: HashSet::default(),
        });
        // Restored: enforced, `finalized` at 120; the starting snapshot at
        // 300 is held.
        let pq = Arc::new(PqFinalityStatus::with_ledger(
            ledger.path(),
            genesis_hash,
            7,
        ));
        assert!(pq.is_enforced());
        assert_eq!(pq.finalized_unavailable(), Some(120));
        assert_eq!(pq.cap_finalized(400), 120);
        let mut manager = SnapshotGossipManager::new_with_pq_finality(
            cluster_info.clone(),
            Some(starting),
            Some((pq.clone(), retained)),
        );
        assert_eq!(in_crds(), None);
        // Enforcement ends (gate off): advertised.
        pq.stop_enforcing();
        manager.x1_refresh();
        assert_eq!(in_crds(), Some(300));

        // Another cluster restart (shred version) or gate off: no restored
        // progress, the starting snapshot is advertised at once.
        let keypair = Arc::new(Keypair::new());
        let other = keypair.pubkey();
        let cluster_info = Arc::new(ClusterInfo::new(
            ContactInfo::new_localhost(&other, timestamp()),
            keypair,
            SocketAddrSpace::Unspecified,
        ));
        let pq = Arc::new(PqFinalityStatus::with_ledger(
            ledger.path(),
            genesis_hash,
            8,
        ));
        assert!(!pq.is_enforced());
        let _manager = SnapshotGossipManager::new_with_pq_finality(
            cluster_info.clone(),
            Some(starting),
            Some((
                pq,
                Box::new(|| RetainedArchives {
                    full: HashSet::from([300]),
                    incremental: HashSet::default(),
                }),
            )),
        );
        cluster_info.flush_push_queue();
        assert_eq!(
            cluster_info
                .get_snapshot_hashes_for_node(&other)
                .map(|hashes| hashes.full.0),
            Some(300)
        );
    }

    /// External audit M5: while enforced, an advertised snapshot whose
    /// archive is purged, with none at or below the PQ-finalized slot on
    /// disk, is withdrawn (not left advertised); the next one PQ finality
    /// covers is advertised again.
    #[test]
    fn x1_withdraws_snapshot_hashes_whose_archive_is_gone() {
        let keypair = Arc::new(Keypair::new());
        let me = keypair.pubkey();
        let cluster_info = Arc::new(ClusterInfo::new(
            ContactInfo::new_localhost(&me, timestamp()),
            keypair,
            SocketAddrSpace::Unspecified,
        ));
        let pq = Arc::new(PqFinalityStatus::default());
        let retained = Arc::new(Mutex::new(RetainedArchives::default()));
        let on_disk = retained.clone();
        let mut manager = SnapshotGossipManager::new_with_pq_finality(
            cluster_info.clone(),
            None,
            Some((
                pq.clone(),
                Box::new(move || on_disk.lock().unwrap().clone()),
            )),
        );
        let full_kind = SnapshotKind::Archive(SnapshotArchiveKind::Full);
        let keep = |full: &[Slot]| {
            *retained.lock().unwrap() = RetainedArchives {
                full: full.iter().copied().collect(),
                incremental: HashSet::default(),
            };
        };
        let in_crds = || {
            cluster_info.flush_push_queue();
            cluster_info
                .get_snapshot_hashes_for_node(&me)
                .map(|hashes| hashes.full.0)
        };
        keep(&[100]);
        manager.push_snapshot_hash(full_kind, full(100));
        assert_eq!(in_crds(), Some(100));
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let bank = |slot| {
            Arc::new(Bank::new_from_parent(
                bank0.clone(),
                solana_runtime::bank::SlotLeader::default(),
                slot,
            ))
        };
        assert!(pq.start_enforcing(&bank(120)));
        // Review 15 nit 10 (c): one listing without 100's archive (empty,
        // or partial) does not withdraw it; the archive is there again at
        // the next one.
        keep(&[]);
        manager.x1_refresh();
        assert_eq!(in_crds(), Some(100));
        keep(&[100]);
        manager.x1_refresh();
        keep(&[]);
        manager.x1_refresh();
        assert_eq!(in_crds(), Some(100));
        keep(&[100]);
        manager.x1_refresh();
        // A newer full snapshot is held; 100's archive is purged meanwhile:
        // withdrawn at the second listing without it.
        keep(&[300]);
        manager.push_snapshot_hash(full_kind, full(300));
        assert_eq!(in_crds(), Some(100));
        manager.x1_refresh();
        assert!(manager.latest_snapshot_hashes.is_none());
        assert_eq!(in_crds(), None);
        // PQ finality reaches 300: advertised again.
        assert!(pq.record_pq_final(300));
        assert!(pq.advance(bank(300)));
        manager.x1_refresh();
        assert_eq!(in_crds(), Some(300));
    }
}
