//! X1 gap 6 (`docs/x1-pq/06-shreds.md`, gate
//! `enable_mldsa_shred_equivocation_proofs`): an Ed25519-only conflict no
//! longer kills an anchored leader's slot.
//!
//! Upstream marks a slot dead at shred insertion as soon as it holds an
//! invalid shred of it, two conflicting shreds (a duplicate) included
//! (`Blockstore::mark_slot_dead_if_not_full`, and the window service's
//! `set_dead_slot_if_duplicate_and_not_full`). Every shred only carries the
//! leader's Ed25519 signature, so a quantum attacker who forges it kills any
//! slot with one shred.
//!
//! Under the gate, for a slot whose leader is anchored on the root bank (the
//! vote account the leader schedule keyed the slot by holds an ML-DSA
//! identity anchor for the leader, [`anchored_vote_accounts`]),
//! [`MlDsaShredGuard::keeps_alive`] is true and
//! insertion does not mark the slot dead: the first shreds stay, the
//! duplicate proof is still stored (and gossiped where upstream does), and
//! replay decides. Replay verifies the ML-DSA slot signature of the version
//! it holds; a forged version fails it, the slot is dead then, and
//! Alpenglow repairs the certified block by block id.
//!
//! A slot kept alive is recorded as **suspect** ([`MlDsaShredGuard::is_suspect`]).
//! Block-id repair treats a suspect slot like a dead one (review 2 M1):
//! when a forged shred was stored first, the honest shreds of its FEC set
//! are refused, so the slot never becomes full and replay never reaches the
//! slot signature check; without this, upstream's invariant that turbine
//! plus eager repair either fills the slot or marks it dead would not hold,
//! and `FetchBlock` for the certified block would wait forever.
//!
//! The rule is lifted for a slot once an **ML-DSA equivocation proof**
//! (`x1_mldsa_pq::slot_equivocation::MlDsaEquivocationProof`) is held:
//! two slot signatures by the anchored key over different roots of the
//! slot. Replay records every slot signature it verifies
//! ([`MlDsaShredGuard::observe`]); a second version of the slot (block id
//! repair) with a different signed root completes a proof.
//!
//! Unanchored leaders keep the upstream rule (no PQ key to prove anything
//! with). Ingest stays Ed25519 (doc 06, option D): there is no per-shred
//! ML-DSA signature to check before retransmit in this step.

use {
    crate::leader_schedule_cache::LeaderScheduleCache,
    log::*,
    solana_account::ReadableAccount,
    solana_clock::Slot,
    solana_pubkey::Pubkey,
    solana_runtime::bank::Bank,
    std::{
        collections::{BTreeMap, BTreeSet, HashMap},
        sync::{
            Arc, Mutex, RwLock,
            atomic::{AtomicU64, Ordering},
        },
    },
    x1_mldsa_identity::SlotRootSignature,
    x1_mldsa_pq::slot_equivocation::{
        AnchoredLeaderKey, DuplicateDecision, MlDsaEquivocationProof, duplicate_decision,
    },
    x1_mldsa_program::identity_anchor::AnchorRecord,
};

/// Bound on the slots with recorded slot signatures (the oldest are
/// dropped; the root prunes them anyway).
pub const MAX_TRACKED_SLOTS: usize = 4_096;

/// Whether `enable_mldsa_shred_equivocation_proofs` is active on `bank`.
pub fn is_active(bank: &Bank) -> bool {
    bank.feature_set
        .is_active(&agave_feature_set::enable_mldsa_shred_equivocation_proofs::id())
}

/// The vote accounts on `bank` that anchor their slots, with the node
/// identity they anchor: the identity of an active record (the account's
/// node identity), or, under `require_mldsa_identity_anchor`, the identity a
/// retired record was made for. A slot is anchored when the vote account
/// the leader schedule keyed it by is here for the slot's leader, the pin
/// replay uses (`blockstore_processor::leader_identity_anchors`; artifact
/// T1/T2: an anchor on another vote account of the same node identity does
/// not count).
pub fn anchored_vote_accounts(bank: &Bank) -> HashMap<Pubkey, Pubkey> {
    let with_retired = bank
        .feature_set
        .is_active(&agave_feature_set::require_mldsa_identity_anchor::id());
    bank.vote_accounts()
        .iter()
        .filter_map(|(address, (_, account))| {
            let data = account.account().data();
            let node = account.node_pubkey();
            if AnchorRecord::for_identity(data, node).is_some() {
                return Some((*address, *node));
            }
            AnchorRecord::from_vote_account_data(data)
                .filter(|record| with_retired && record.retired)
                .map(|record| (*address, record.node_identity))
        })
        .collect()
}

struct GuardContext {
    root_bank: Arc<Bank>,
    leader_schedule: Arc<LeaderScheduleCache>,
    /// Anchored vote account → the node identity it anchors
    /// ([`anchored_vote_accounts`]).
    anchored: HashMap<Pubkey, Pubkey>,
    /// SIGAUDIT GD6: `require_mldsa_fec_signatures` is active.
    required: bool,
}

#[derive(Default)]
struct SlotEvidence {
    first: Option<(SlotRootSignature, AnchoredLeaderKey)>,
    proof: Option<MlDsaEquivocationProof>,
}

/// See the module documentation. One per blockstore
/// (`Blockstore::mldsa_shred_guard`), in memory only.
#[derive(Default)]
pub struct MlDsaShredGuard {
    /// `Some` while the gate is active on the latest root bank.
    context: RwLock<Option<GuardContext>>,
    /// Root slot + 1 of the last [`Self::set_root`] (0: never).
    last_root: AtomicU64,
    evidence: Mutex<BTreeMap<Slot, SlotEvidence>>,
    /// Slots kept alive at least once (see [`Self::is_suspect`]).
    suspect: Mutex<BTreeSet<Slot>>,
    num_kept_alive: AtomicU64,
    /// Gap 6 step 2 (`enable_mldsa_fec_signatures`): ML-DSA-verified FEC set
    /// roots, checked at shred ingest.
    fec_roots: Arc<crate::mldsa_fec_roots::MlDsaFecRoots>,
}

impl MlDsaShredGuard {
    /// Follow the root bank (called per insertion batch; cheap while the
    /// root does not move). Reads the gate and the anchored leaders on the
    /// root bank, and drops evidence below the root.
    pub fn set_root(&self, root_bank: &Arc<Bank>, leader_schedule: &Arc<LeaderScheduleCache>) {
        let root = root_bank.slot();
        if self
            .last_root
            .swap(root.saturating_add(1), Ordering::AcqRel)
            == root.saturating_add(1)
        {
            return;
        }
        let required = crate::mldsa_fec_roots::is_required_on(root_bank);
        let context = is_active(root_bank).then(|| GuardContext {
            root_bank: root_bank.clone(),
            leader_schedule: leader_schedule.clone(),
            anchored: anchored_vote_accounts(root_bank),
            required,
        });
        *self.context.write().unwrap() = context;
        self.fec_roots
            .set_root(root, crate::mldsa_fec_roots::is_gate_active(root_bank));
        self.fec_roots.set_required(required);
        let mut evidence = self.evidence.lock().unwrap();
        *evidence = evidence.split_off(&root);
        drop(evidence);
        let mut suspect = self.suspect.lock().unwrap();
        *suspect = suspect.split_off(&root.saturating_add(1));
        let num_suspect = suspect.len();
        drop(suspect);
        datapoint_info!(
            "x1_mldsa_shred_guard",
            ("root", root, i64),
            (
                "num_kept_alive",
                self.num_kept_alive.swap(0, Ordering::Relaxed),
                i64
            ),
            ("num_suspect", num_suspect, i64),
        );
        if self.fec_roots.is_active() {
            let (dropped, verified, equivocations, sign_queue_full) =
                self.fec_roots.take_counters();
            let (sign_stale, sign_send_failed) = self.fec_roots.take_sign_failures();
            datapoint_info!(
                "x1_mldsa_fec_roots",
                ("root", root, i64),
                ("num_dropped", dropped, i64),
                ("num_verified", verified, i64),
                ("num_equivocations", equivocations, i64),
                ("num_sign_queue_full", sign_queue_full, i64),
                ("num_released", self.fec_roots.take_num_released(), i64),
                (
                    "num_sign_skipped",
                    self.fec_roots.take_num_sign_skipped(),
                    i64
                ),
                ("num_sign_stale", sign_stale, i64),
                (
                    "num_sign_stale_last_kept",
                    self.fec_roots.take_num_sign_stale_last_kept(),
                    i64
                ),
                (
                    "num_sign_coalesced",
                    self.fec_roots.take_num_sign_coalesced(),
                    i64
                ),
                ("num_sign_send_failed", sign_send_failed, i64),
            );
        }
    }

    /// Gap 6 step 2: the ML-DSA-verified FEC set roots (shared with shred
    /// sigverify, the broadcast stage, its FEC signer and the Votor
    /// checkpoint service, which publishes the committees).
    pub fn fec_roots(&self) -> &Arc<crate::mldsa_fec_roots::MlDsaFecRoots> {
        &self.fec_roots
    }

    /// Whether insertion must **not** mark `slot` dead for an invalid or
    /// conflicting shred: the gate is active, the slot's leader is anchored
    /// and no ML-DSA equivocation proof is held for the slot.
    pub fn keeps_alive(&self, slot: Slot) -> bool {
        let context = self.context.read().unwrap();
        let Some(context) = context.as_ref() else {
            return false;
        };
        if slot <= context.root_bank.slot() {
            return false;
        }
        let leader_anchored = context
            .leader_schedule
            .slot_leader_at(slot, Some(&context.root_bank))
            .is_some_and(|leader| context.anchored.get(&leader.vote_address) == Some(&leader.id));
        let keep = duplicate_decision(true, leader_anchored, self.has_proof(slot))
            == DuplicateDecision::KeepAsSuspect;
        if keep {
            self.num_kept_alive.fetch_add(1, Ordering::Relaxed);
            let mut suspect = self.suspect.lock().unwrap();
            suspect.insert(slot);
            while suspect.len() > MAX_TRACKED_SLOTS {
                suspect.pop_first();
            }
        }
        keep
    }

    /// SIGAUDIT GD6: whether an invalid or conflicting parent marker
    /// (block header or `UpdateParent`) must **not** mark `slot` dead:
    /// [`Self::keeps_alive`], with `require_mldsa_fec_signatures` active.
    pub fn keeps_alive_on_parent_marker(&self, slot: Slot) -> bool {
        let required = self
            .context
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|context| context.required);
        required && self.keeps_alive(slot)
    }

    /// Whether insertion kept `slot` alive at least once (an invalid or
    /// conflicting shred of it was not allowed to mark it dead) since the
    /// root passed below it. Block-id repair starts repair of the certified
    /// block for a suspect slot as it does for a dead one: the version held
    /// may never complete.
    pub fn is_suspect(&self, slot: Slot) -> bool {
        self.suspect.lock().unwrap().contains(&slot)
    }

    /// Record a slot signature replay **verified** against the leader's
    /// anchored key `anchored`. Returns the ML-DSA equivocation proof once
    /// a second signature over a different root of the slot is recorded.
    pub fn observe(
        &self,
        signature: SlotRootSignature,
        anchored: AnchoredLeaderKey,
    ) -> Option<MlDsaEquivocationProof> {
        let slot = signature.slot;
        let mut evidence = self.evidence.lock().unwrap();
        let entry = evidence.entry(slot).or_default();
        if entry.proof.is_some() {
            return None;
        }
        let Some((first, first_key)) = &entry.first else {
            entry.first = Some((signature, anchored));
            while evidence.len() > MAX_TRACKED_SLOTS {
                evidence.pop_first();
            }
            return None;
        };
        if first.signing_payload() == signature.signing_payload() || *first_key != anchored {
            return None;
        }
        let proof = MlDsaEquivocationProof {
            first: first.clone(),
            second: signature,
        };
        match proof.verify(&anchored) {
            Ok(leader) => {
                warn!("slot {slot}: ML-DSA equivocation proof against leader {leader}");
                entry.proof = Some(proof.clone());
                Some(proof)
            }
            Err(err) => {
                warn!("slot {slot}: inconsistent ML-DSA slot signatures: {err:?}");
                None
            }
        }
    }

    /// Whether an ML-DSA equivocation proof is held for `slot`.
    pub fn has_proof(&self, slot: Slot) -> bool {
        self.evidence
            .lock()
            .unwrap()
            .get(&slot)
            .is_some_and(|entry| entry.proof.is_some())
    }

    /// The ML-DSA equivocation proof held for `slot` (evidence).
    pub fn proof(&self, slot: Slot) -> Option<MlDsaEquivocationProof> {
        self.evidence
            .lock()
            .unwrap()
            .get(&slot)
            .and_then(|entry| entry.proof.clone())
    }

    /// Number of insert-time dead markings skipped since the last root
    /// update (reported then as a datapoint).
    pub fn num_kept_alive(&self) -> u64 {
        self.num_kept_alive.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            blockstore::{Blockstore, BlockstoreInsertionMetrics, make_many_slot_entries},
            shred::filter::{ShredRecoveryContext, new_dummy_retransmit_sender},
        },
        solana_runtime::genesis_utils::{
            GenesisConfigInfo, activate_feature, anchor_genesis_vote_account,
            create_genesis_config_with_leader,
        },
        solana_signer::Signer,
        std::borrow::Cow,
        test_case::test_case,
        x1_mldsa_identity::{Level, MlDsaIdentityKeypair, SlotRootKind},
    };

    struct Fixture {
        bank: Arc<Bank>,
        cache: Arc<LeaderScheduleCache>,
        leader: Pubkey,
        vote: Pubkey,
        key: MlDsaIdentityKeypair,
    }

    fn fixture(gate: bool, anchored: bool) -> Fixture {
        fixture_with(gate, anchored, false)
    }

    fn fixture_with(gate: bool, anchored: bool, required: bool) -> Fixture {
        fixture_full(gate, anchored, required, false, false)
    }

    /// With `thief`: a second, unstaked vote account naming the leader,
    /// anchored with another key (artifact T1). With `require_anchor`:
    /// `require_mldsa_identity_anchor` active.
    fn fixture_full(
        gate: bool,
        anchored: bool,
        required: bool,
        thief: bool,
        require_anchor: bool,
    ) -> Fixture {
        let leader = Pubkey::new_unique();
        let GenesisConfigInfo {
            mut genesis_config,
            voting_keypair,
            ..
        } = create_genesis_config_with_leader(1_000_000_000_000, &leader, 1_000_000_000);
        let vote = voting_keypair.pubkey();
        let key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[7; 32]).unwrap();
        if anchored {
            anchor_genesis_vote_account(&mut genesis_config, &vote, 44, key.public_key()).unwrap();
        }
        if thief {
            let thief_vote = Pubkey::new_unique();
            genesis_config.add_account(
                thief_vote,
                solana_vote_program::vote_state::create_v4_account_with_authorized(
                    &leader,
                    &thief_vote,
                    [0; solana_bls_signatures::pubkey::BLS_PUBLIC_KEY_COMPRESSED_SIZE],
                    &thief_vote,
                    0,
                    &thief_vote,
                    0,
                    &leader,
                    1_000_000_000,
                ),
            );
            let thief_key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[66; 32]).unwrap();
            anchor_genesis_vote_account(
                &mut genesis_config,
                &thief_vote,
                44,
                thief_key.public_key(),
            )
            .unwrap();
        }
        if gate {
            activate_feature(
                &mut genesis_config,
                agave_feature_set::enable_mldsa_shred_equivocation_proofs::id(),
            );
        }
        if required {
            activate_feature(
                &mut genesis_config,
                agave_feature_set::require_mldsa_fec_signatures::id(),
            );
        }
        if require_anchor {
            activate_feature(
                &mut genesis_config,
                agave_feature_set::require_mldsa_identity_anchor::id(),
            );
        }
        let bank = Arc::new(Bank::new_for_tests(&genesis_config));
        let cache = Arc::new(LeaderScheduleCache::new_from_bank(&bank));
        Fixture {
            bank,
            cache,
            leader,
            vote,
            key,
        }
    }

    fn anchored_key(f: &Fixture) -> AnchoredLeaderKey {
        AnchoredLeaderKey {
            vote_account: f.vote,
            level: f.key.level(),
            commitment: x1_mldsa_program::identity_anchor::commitment(
                44,
                f.key.public_key(),
                &f.leader,
                &f.vote,
            ),
            public_key: f.key.public_key().to_vec(),
        }
    }

    /// SIGAUDIT GD6: a bad parent marker keeps an anchored leader's slot
    /// alive only under `require_mldsa_fec_signatures` (with the guard's
    /// gate); `MlDsaFecRoots` follows the require gate.
    #[test_case(true, true, false, false ; "require gate off")]
    #[test_case(true, false, true, false ; "unanchored leader")]
    #[test_case(false, true, true, false ; "guard gate off")]
    #[test_case(true, true, true, true ; "anchored leader")]
    fn parent_marker_dead_mark_guard(gate: bool, anchored: bool, required: bool, keep: bool) {
        let f = fixture_with(gate, anchored, required);
        let guard = MlDsaShredGuard::default();
        guard.set_root(&f.bank, &f.cache);
        assert_eq!(guard.keeps_alive_on_parent_marker(5), keep);
        assert!(!guard.keeps_alive_on_parent_marker(0));
        // `is_required` also needs `enable_mldsa_fec_signatures` (off here).
        assert!(!guard.fec_roots().is_required());
        guard.fec_roots().set_root(1, true);
        assert_eq!(guard.fec_roots().is_required(), required);
    }

    #[test_case(false, true, false ; "gate off")]
    #[test_case(true, false, false ; "unanchored leader")]
    #[test_case(true, true, true ; "anchored leader")]
    fn keeps_alive_only_anchored_leaders_under_the_gate(gate: bool, anchored: bool, keep: bool) {
        let f = fixture(gate, anchored);
        let guard = MlDsaShredGuard::default();
        assert!(!guard.keeps_alive(5), "nothing before the first root");
        guard.set_root(&f.bank, &f.cache);
        assert_eq!(
            anchored_vote_accounts(&f.bank).get(&f.vote) == Some(&f.leader),
            anchored
        );
        assert_eq!(guard.keeps_alive(5), keep);
        // The root itself and older slots: never.
        assert!(!guard.keeps_alive(0));
        assert_eq!(guard.num_kept_alive(), u64::from(keep));
        assert_eq!(guard.is_suspect(5), keep);
        assert!(!guard.is_suspect(0));
    }

    /// Artifact T1: an anchor on a second, unstaked vote account naming the
    /// leader does not make the leader's slots anchored (the slots are keyed
    /// by the staked account); with the staked account anchored too, they
    /// are.
    #[test_case(false ; "only the second account anchored")]
    #[test_case(true ; "staked account anchored too")]
    fn keeps_alive_only_for_the_slots_vote_account(staked_anchored: bool) {
        let f = fixture_full(true, staked_anchored, false, true, false);
        let anchored = anchored_vote_accounts(&f.bank);
        assert_eq!(
            anchored.values().filter(|node| **node == f.leader).count(),
            1 + usize::from(staked_anchored)
        );
        let guard = MlDsaShredGuard::default();
        guard.set_root(&f.bank, &f.cache);
        assert_eq!(guard.keeps_alive(5), staked_anchored);
    }

    /// artifact T1/T2 review r1 N1: the guard's retired-record branch. The leader's
    /// scheduled vote account changes its node identity (the anchored key
    /// authorized it; the record is retired). Its remaining slots for the
    /// old identity are kept alive only under
    /// `require_mldsa_identity_anchor`, as replay anchors them then.
    #[test_case(true ; "require gate on")]
    #[test_case(false ; "require gate off")]
    fn keeps_alive_with_a_retired_record_only_under_the_require_gate(require: bool) {
        use {
            solana_account::WritableAccount, solana_leader_schedule::SlotLeader,
            x1_mldsa_program::identity_anchor::RECORD_OFFSET,
        };
        let f = fixture_full(true, true, false, false, require);
        assert_eq!(
            f.bank
                .feature_set
                .is_active(&agave_feature_set::require_mldsa_identity_anchor::id()),
            require
        );
        let bank1 = Bank::new_from_parent(f.bank.clone(), SlotLeader::default(), 1);
        let mut account = bank1.get_account(&f.vote).unwrap();
        let retired = AnchorRecord::from_vote_account_data(account.data())
            .unwrap()
            .retire();
        account.data_as_mut_slice()[4..36].copy_from_slice(Pubkey::new_unique().as_ref());
        account.data_as_mut_slice()[RECORD_OFFSET..].copy_from_slice(&retired.encode());
        bank1.store_account(&f.vote, &account);
        bank1.freeze();
        let bank1 = Arc::new(bank1);
        assert_eq!(
            anchored_vote_accounts(&bank1).get(&f.vote),
            require.then_some(&f.leader)
        );
        let guard = MlDsaShredGuard::default();
        guard.set_root(&bank1, &f.cache);
        assert_eq!(guard.keeps_alive(5), require);
    }

    #[test]
    fn equivocation_proof_lifts_the_rule() {
        let f = fixture(true, true);
        let guard = MlDsaShredGuard::default();
        guard.set_root(&f.bank, &f.cache);
        assert!(guard.keeps_alive(5));
        let sign = |key: &MlDsaIdentityKeypair, slot, root: u8| {
            SlotRootSignature::sign(key, SlotRootKind::EntryBlockId, f.leader, slot, [root; 32])
        };
        let anchored = anchored_key(&f);
        assert!(anchored.opens(&f.leader));
        // One version, then the same version again: no proof.
        assert!(
            guard
                .observe(sign(&f.key, 5, 1), anchored.clone())
                .is_none()
        );
        assert!(
            guard
                .observe(sign(&f.key, 5, 1), anchored.clone())
                .is_none()
        );
        // A signature by another key (what a forger has at best) never
        // completes a proof.
        let other = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[8; 32]).unwrap();
        let mut forged_key = anchored.clone();
        forged_key.public_key = other.public_key().to_vec();
        assert!(guard.observe(sign(&other, 5, 2), forged_key).is_none());
        assert!(!guard.has_proof(5));
        assert!(guard.keeps_alive(5));
        // A second version signed by the anchored key over another root.
        let proof = guard.observe(sign(&f.key, 5, 2), anchored.clone()).unwrap();
        assert_eq!(proof.verify(&anchored), Ok(f.leader));
        assert_eq!(guard.proof(5), Some(proof));
        assert!(!guard.keeps_alive(5));
        // Other slots are unaffected.
        assert!(guard.keeps_alive(6));
        // Evidence below a new root is dropped.
        let child = Arc::new(Bank::new_from_parent(
            f.bank.clone(),
            f.cache.slot_leader_at(6, Some(&f.bank)).unwrap(),
            6,
        ));
        assert!(guard.is_suspect(5) && guard.is_suspect(6));
        guard.set_root(&child, &f.cache);
        assert!(!guard.has_proof(5));
        // Suspect slots at or below the root are dropped.
        assert!(!guard.is_suspect(5) && !guard.is_suspect(6));
    }

    /// Insertion: a conflicting shred for an anchored leader's slot stores
    /// the duplicate proof but does not mark the slot dead under the gate;
    /// without the gate (or with an ML-DSA proof) it does, as upstream.
    #[test_case(false ; "gate off")]
    #[test_case(true ; "gate on")]
    fn conflicting_shred_of_an_anchored_leader(gate: bool) {
        let f = fixture(gate, true);
        let ledger_path = crate::get_tmp_ledger_path_auto_delete!();
        let blockstore = Blockstore::open(ledger_path.path()).unwrap();
        blockstore.mldsa_shred_guard().set_root(&f.bank, &f.cache);
        let (shreds, _) = make_many_slot_entries(5, 1, 10);
        let original = shreds[0].clone();
        let duplicate = make_many_slot_entries(5, 1, 10).0.swap_remove(0);
        let slot = original.slot();
        blockstore.insert_shreds(vec![original], false).unwrap();
        let duplicates = std::cell::RefCell::new(vec![]);
        blockstore
            .insert_shreds_handle_duplicate(
                [(Cow::Borrowed(&duplicate), /*is_repaired:*/ false)],
                false, // is_trusted
                &mut ShredRecoveryContext::new(new_dummy_retransmit_sender(), f.bank.clone(), 0),
                &|shred| duplicates.borrow_mut().push(shred),
                &mut BlockstoreInsertionMetrics::default(),
            )
            .unwrap();
        assert_eq!(duplicates.borrow().len(), 1);
        assert!(blockstore.has_duplicate_shreds_in_slot(slot));
        assert_eq!(blockstore.is_dead(slot), !gate);
        // The window service's check keeps it alive too.
        blockstore
            .set_dead_slot_if_duplicate_and_not_full(slot)
            .unwrap();
        assert_eq!(blockstore.is_dead(slot), !gate);
        if gate {
            // An ML-DSA equivocation proof restores the upstream rule.
            let anchored = anchored_key(&f);
            for root in [1, 2] {
                blockstore.mldsa_shred_guard().observe(
                    SlotRootSignature::sign(
                        &f.key,
                        SlotRootKind::EntryBlockId,
                        f.leader,
                        slot,
                        [root; 32],
                    ),
                    anchored.clone(),
                );
            }
            blockstore
                .set_dead_slot_if_duplicate_and_not_full(slot)
                .unwrap();
            assert!(blockstore.is_dead(slot));
        }
    }
}
