//! X1 gap 1, enforced (phase 3, `enable_mldsa_finality_checkpoints`): the
//! node's post-quantum finality, shared by
//!
//! * Votor's checkpoint service, which advances it when a certified ML-DSA
//!   checkpoint is a checkpoint of the node's own rooted chain and halts it
//!   when a certified checkpoint contradicts that chain;
//! * the commitment service, which caps the `finalized` commitment
//!   (`BlockCommitmentCache::highest_super_majority_root`, hence RPC
//!   `finalized`, signature statuses and subscriptions) at it;
//! * RPC, which serves `finalized` state from [`PqFinalityStatus::finalized_bank`];
//! * snapshot gossip, which holds SnapshotHashes above it.
//!
//! Rooting keeps following BLS finality (liveness). While enforcement is on,
//! the `finalized` slot only ever moves to the bank of a PQ-final
//! checkpoint: it never passes the PQ-finalized slot, never moves while
//! halted, and never goes back. The starting point is the root when
//! enforcement starts (gate activation, or node start with the gate
//! active): the node's own replayed ledger or snapshot, which it trusts as
//! it trusts its starting state in every other respect.
//!
//! The bank below the root: the PQ-finalized slot trails the root by up to
//! an interval plus the certification time, and `BankForks` prunes every
//! bank below its root. The checkpoint service therefore keeps the bank of
//! each recent rooted checkpoint (one bank per interval, not the range up
//! to the root) and hands the certified one here. Reads through a bank
//! below the root follow upstream's rules for such banks (RPC already
//! serves banks between the cluster-confirmed root and the node's root):
//! the slot, its block, hash, blockhash and status-cache entries are exact;
//! account reads may reflect later rooted writes. See
//! `docs/x1-pq/01-votor-certificates.md` section 6.

use {
    crate::bank::Bank,
    solana_clock::Slot,
    std::sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

/// See the module documentation. Off (not enforced) by default: every
/// consumer then behaves as upstream.
#[derive(Debug, Default)]
pub struct PqFinalityStatus {
    enforced: AtomicBool,
    /// 0 until the first checkpoint is PQ-final.
    pq_finalized_slot: AtomicU64,
    halted: AtomicBool,
    evidence: AtomicU64,
    /// While enforced: the bank `finalized` stands at (the latest PQ-final
    /// checkpoint bank this node holds, or the root when enforcement
    /// started).
    finalized_bank: RwLock<Option<Arc<Bank>>>,
}

impl PqFinalityStatus {
    /// The highest slot that is final against a quantum attacker: a
    /// certified checkpoint of this node's rooted chain.
    pub fn pq_finalized_slot(&self) -> Option<Slot> {
        Some(self.pq_finalized_slot.load(Ordering::Acquire)).filter(|s| *s != 0)
    }

    /// Whether a certified checkpoint conflicted with the rooted chain (or
    /// with another certificate): PQ finality has stopped for good.
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    /// Checkpoint equivocations seen (slashable evidence).
    pub fn evidence_count(&self) -> u64 {
        self.evidence.load(Ordering::Relaxed)
    }

    /// Whether `finalized` is capped (the gate is active and Votor roots).
    pub fn is_enforced(&self) -> bool {
        self.enforced.load(Ordering::Acquire)
    }

    /// While enforced: the bank `finalized` stands at.
    pub fn finalized_bank(&self) -> Option<Arc<Bank>> {
        if !self.is_enforced() {
            return None;
        }
        self.finalized_bank.read().unwrap().clone()
    }

    /// While enforced: the slot `finalized` stands at.
    pub fn finalized_slot(&self) -> Option<Slot> {
        self.finalized_bank().map(|bank| bank.slot())
    }

    /// The `finalized` slot to report once `root` is rooted: `root` while
    /// not enforced; otherwise the finalized bank's slot (never above
    /// `root`).
    pub fn cap_finalized(&self, root: Slot) -> Slot {
        self.finalized_slot()
            .map_or(root, |finalized| finalized.min(root))
    }

    /// Start (or keep) enforcing. The first time, `finalized` starts at
    /// `root_bank`. Returns whether enforcement started now.
    pub fn start_enforcing(&self, root_bank: &Arc<Bank>) -> bool {
        if self.is_enforced() {
            return false;
        }
        let mut finalized_bank = self.finalized_bank.write().unwrap();
        if finalized_bank.is_none() {
            *finalized_bank = Some(root_bank.clone());
        }
        self.enforced.store(true, Ordering::Release);
        true
    }

    /// Stop enforcing (the gate is no longer active): `finalized` follows
    /// the root again.
    pub fn stop_enforcing(&self) {
        self.enforced.store(false, Ordering::Release);
        *self.finalized_bank.write().unwrap() = None;
    }

    /// A checkpoint at `slot` is PQ-final. Returns whether the PQ-finalized
    /// slot advanced (never while halted).
    pub fn record_pq_final(&self, slot: Slot) -> bool {
        if self.is_halted() {
            return false;
        }
        self.pq_finalized_slot.fetch_max(slot, Ordering::AcqRel) < slot
    }

    /// The bank of a PQ-final checkpoint: `finalized` moves to it if it is
    /// newer (never while halted, never back).
    pub fn advance(&self, bank: Arc<Bank>) -> bool {
        if self.is_halted() || !self.is_enforced() {
            return false;
        }
        let mut finalized_bank = self.finalized_bank.write().unwrap();
        if finalized_bank
            .as_ref()
            .is_some_and(|held| held.slot() >= bank.slot())
        {
            return false;
        }
        *finalized_bank = Some(bank);
        true
    }

    /// Halt PQ finality. Returns whether this call halted it.
    pub fn halt(&self) -> bool {
        !self.halted.swap(true, Ordering::AcqRel)
    }

    /// Count one piece of equivocation evidence.
    pub fn add_evidence(&self) {
        self.evidence.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{bank::SlotLeader, genesis_utils::create_genesis_config},
    };

    #[test]
    fn caps_finalized_only_while_enforced() {
        let genesis = create_genesis_config(1_000_000_000);
        let bank0 = Arc::new(Bank::new_for_tests(&genesis.genesis_config));
        let child = |parent: &Arc<Bank>, slot| {
            Arc::new(Bank::new_from_parent(
                parent.clone(),
                SlotLeader::default(),
                slot,
            ))
        };
        let pq = PqFinalityStatus::default();
        // Off: as upstream.
        assert!(!pq.is_enforced());
        assert_eq!(pq.cap_finalized(10), 10);
        assert!(pq.finalized_bank().is_none());
        assert!(!pq.advance(child(&bank0, 3)));
        // Enforcing from root 5: finalized stays there until a PQ-final
        // checkpoint bank arrives.
        let bank5 = child(&bank0, 5);
        assert!(pq.start_enforcing(&bank5));
        assert!(!pq.start_enforcing(&child(&bank5, 6)));
        assert_eq!(pq.cap_finalized(40), 5);
        assert_eq!(pq.cap_finalized(4), 4);
        assert!(pq.record_pq_final(9));
        assert!(!pq.record_pq_final(8));
        assert_eq!(pq.pq_finalized_slot(), Some(9));
        let bank9 = child(&bank5, 9);
        assert!(pq.advance(bank9.clone()));
        assert_eq!(pq.cap_finalized(40), 9);
        assert_eq!(pq.finalized_bank().unwrap().slot(), 9);
        // Never back.
        assert!(!pq.advance(child(&bank5, 7)));
        assert_eq!(pq.cap_finalized(40), 9);
        // Halted: nothing moves any more.
        assert!(pq.halt());
        assert!(!pq.halt());
        assert!(!pq.record_pq_final(20));
        assert!(!pq.advance(child(&bank9, 20)));
        assert_eq!(pq.cap_finalized(40), 9);
        assert_eq!(pq.pq_finalized_slot(), Some(9));
        // Gate off again: follows the root.
        pq.stop_enforcing();
        assert_eq!(pq.cap_finalized(40), 40);
        pq.add_evidence();
        assert_eq!(pq.evidence_count(), 1);
    }
}
