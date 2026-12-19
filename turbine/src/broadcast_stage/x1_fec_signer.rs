//! X1 gap 6 step 2, phase 4 (`enable_mldsa_fec_signatures`): the leader
//! signs the merkle root of every FEC set it broadcasts with its anchored
//! ML-DSA identity key and sends the signature on the shred path.
//!
//! `StandardBroadcastRun` queues every data FEC set root it broadcasts
//! (`MlDsaFecRoots::queue_own`). This thread signs each one, off the
//! broadcast thread, and sends the signature's packets
//! (`x1_mldsa_pq::fec_signature::shred_path`, at most 1,232 bytes each) to
//! the TVU port of the root of the FEC set's two turbine trees (those of
//! the data and the coding shred id at the FEC set index; for the slot's
//! last FEC set also those at the FEC set index + 1), from where every node
//! relays them to its children after verifying them, as for shreds, and to
//! the next leader, which `broadcast_shreds` sends the shreds to directly
//! as well. A tree whose root has no usable TVU address gets the packets
//! at the next node of its shuffle. Roots whose slot is more than one slot
//! behind the working bank are dropped, not signed late (review 4 S3).
//! Under `require_mldsa_fec_signatures` (artifact T5) a signer that has
//! fallen behind takes its whole backlog at once and signs only the latest
//! root of each slot in it, and every last-in-slot root: a later root's
//! verified shreds chain back to the earlier sets, so receivers decide them
//! as soon as it catches up, instead of after it has signed each in turn.
//! A leader that does not sign at all (no committee, or no matching key)
//! still loses its slots under that gate (doc 06 "Rollout"; accepted).
//! Nothing goes through Votor.

use {
    super::{CLUSTER_NODES_CACHE_NUM_EPOCH_CAP, CLUSTER_NODES_CACHE_TTL},
    crate::cluster_nodes::ClusterNodesCache,
    crossbeam_channel::RecvTimeoutError,
    solana_clock::Slot,
    solana_gossip::{cluster_info::ClusterInfo, contact_info::Protocol},
    solana_ledger::{
        leader_schedule_cache::LeaderScheduleCache,
        mldsa_fec_roots::{self, MlDsaFecRoots, OwnFecRoot},
        shred::{ShredId, ShredType},
    },
    solana_runtime::bank_forks::BankForks,
    std::{
        net::{SocketAddr, UdpSocket},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{Builder, JoinHandle},
        time::Duration,
    },
    x1_mldsa_identity::MlDsaIdentityKeypair,
    x1_mldsa_pq::{
        committee::Committee,
        fec_signature::{
            FecSetSignature,
            shred_path::{self, TREE_CODE, TREE_CODE_NEXT, TREE_DATA, TREE_DATA_NEXT, tree_shred},
        },
    },
};

/// The signature packets of `own` and where they go: `(packet, address)`,
/// for each tree (two, or four for the slot's last FEC set) whose peer
/// `tree_root` knows, and the data tree's packets to `next_leader` too.
/// `None` unless `identity`'s anchored committee key is among `keys`.
pub fn signature_packets(
    own: &OwnFecRoot,
    identity: &solana_pubkey::Pubkey,
    keys: &[Arc<MlDsaIdentityKeypair>],
    committee: &Committee,
    genesis_hash: &[u8; 32],
    mut tree_root: impl FnMut(&ShredId) -> Option<SocketAddr>,
    next_leader: Option<SocketAddr>,
) -> Option<Vec<(Vec<u8>, SocketAddr)>> {
    let member = committee.get(identity)?;
    let key = keys.iter().find(|key| {
        key.level() == member.level && key.public_key() == member.public_key.as_slice()
    })?;
    let signature = FecSetSignature::sign(
        key,
        genesis_hash,
        own.slot,
        own.fec_set_index,
        own.merkle_root.to_bytes(),
        *identity,
    );
    let mut out = Vec::new();
    let trees: &[u8] = if own.last_in_slot {
        &[TREE_DATA, TREE_CODE, TREE_DATA_NEXT, TREE_CODE_NEXT]
    } else {
        &[TREE_DATA, TREE_CODE]
    };
    for &tree in trees {
        let (offset, coding) = tree_shred(tree)?;
        let shred_type = if coding {
            ShredType::Code
        } else {
            ShredType::Data
        };
        let index = own.fec_set_index.checked_add(offset)?;
        let root = tree_root(&ShredId::new(own.slot, index, shred_type));
        let next = next_leader.filter(|addr| tree == TREE_DATA && Some(*addr) != root);
        let packets = shred_path::packets(&signature, tree);
        for addr in root.into_iter().chain(next) {
            out.extend(packets.iter().map(|packet| (packet.clone(), addr)));
        }
    }
    Some(out)
}

/// Whether the signer drops `own` as stale with the working bank at
/// `working_slot` (review 4 S3: a backlog is not signed late). Review 16
/// S10: under `require_mldsa_fec_signatures` (`required`) a slot's last
/// root is signed anyway, since gated nodes drop every set past the last
/// signed one and nobody else could complete the slot.
pub(crate) fn drops_as_stale(own: &OwnFecRoot, working_slot: Slot, required: bool) -> bool {
    own.slot.saturating_add(1) < working_slot && !(required && own.last_in_slot)
}

/// Artifact T5: own roots a signer takes at once when it is behind (under
/// `require_mldsa_fec_signatures`).
pub const MAX_SIGN_BACKLOG: usize = 256;
/// Artifact T5: a backlog of at least this many own roots (the one taken
/// and those still queued) means the signer is behind (about 4 ms of
/// signing; a broadcast batch is assumed to make fewer FEC sets at once,
/// not measured: watch `num_sign_coalesced`), and only then does it take
/// the backlog and coalesce it. A shorter one stays in the queue for both
/// signer threads, as before (review r1 S4).
pub const SIGN_BACKLOG_LAG: usize = 8;

/// Artifact T5: the own roots to sign next, `first` just taken from the
/// queue. Under `require_mldsa_fec_signatures`, with at least
/// [`SIGN_BACKLOG_LAG`] roots waiting, the backlog (up to
/// [`MAX_SIGN_BACKLOG`]) is taken and coalesced ([`coalesce_backlog`]; the
/// roots left out are counted); otherwise only `first`.
pub(crate) fn take_own(fec_roots: &MlDsaFecRoots, first: OwnFecRoot) -> Vec<OwnFecRoot> {
    if !fec_roots.is_required() || fec_roots.num_own_queued().saturating_add(1) < SIGN_BACKLOG_LAG {
        return vec![first];
    }
    let mut batch = vec![first];
    while batch.len() < MAX_SIGN_BACKLOG {
        let Ok(more) = fec_roots.next_own(Duration::ZERO) else {
            break;
        };
        batch.push(more);
    }
    let (kept, skipped) = coalesce_backlog(batch);
    if skipped > 0 {
        fec_roots.note_sign_coalesced(skipped as u64);
    }
    kept
}

/// Artifact T5: of a signer's backlog `batch` (arrival order), the roots to
/// sign, in that order: every last-in-slot root, and the latest root of each
/// slot; and how many are left out. A left-out root is earlier in its slot
/// than a signed one, whose shreds chain back to it.
pub(crate) fn coalesce_backlog(batch: Vec<OwnFecRoot>) -> (Vec<OwnFecRoot>, usize) {
    let mut latest: std::collections::HashMap<Slot, u32> = std::collections::HashMap::new();
    for own in &batch {
        let index = latest.entry(own.slot).or_insert(own.fec_set_index);
        *index = (*index).max(own.fec_set_index);
    }
    let total = batch.len();
    let kept: Vec<OwnFecRoot> = batch
        .into_iter()
        .filter(|own| own.last_in_slot || latest.get(&own.slot) == Some(&own.fec_set_index))
        .collect();
    let skipped = total.saturating_sub(kept.len());
    (kept, skipped)
}

/// Signer threads sharing the queue. Measured in a release build (review 4
/// S3): about 0.5 ms per signature with its packets at ML-DSA-44 and 0.8 ms
/// at ML-DSA-87, so a 200-FEC-set slot at 200 ms (1,000 signatures per
/// second) takes 50 % or 80 % of one thread; two leave headroom.
pub const NUM_SIGNER_THREADS: usize = 2;

pub(crate) fn spawn(
    socket: UdpSocket,
    cluster_info: Arc<ClusterInfo>,
    bank_forks: Arc<RwLock<BankForks>>,
    leader_schedule_cache: Arc<LeaderScheduleCache>,
    fec_roots: Arc<MlDsaFecRoots>,
    exit: Arc<AtomicBool>,
) -> JoinHandle<()> {
    Builder::new()
        .name("solX1FecSign".to_string())
        .spawn(move || {
            let cluster_nodes_cache = ClusterNodesCache::<super::BroadcastStage>::new(
                CLUSTER_NODES_CACHE_NUM_EPOCH_CAP,
                CLUSTER_NODES_CACHE_TTL,
            );
            let mut backlog = std::collections::VecDeque::new();
            while !exit.load(Ordering::Relaxed) {
                let own = match backlog.pop_front() {
                    Some(own) => own,
                    None => {
                        let own = match fec_roots.next_own(Duration::from_secs(1)) {
                            Ok(own) => own,
                            Err(RecvTimeoutError::Timeout) => continue,
                            Err(RecvTimeoutError::Disconnected) => break,
                        };
                        // Artifact T5: a signer behind takes its backlog
                        // and signs the latest root of each slot in it (and
                        // every last-in-slot root).
                        backlog.extend(take_own(&fec_roots, own));
                        let Some(own) = backlog.pop_front() else {
                            continue;
                        };
                        own
                    }
                };
                let (root_bank, working_bank) = {
                    let bank_forks = bank_forks.read().unwrap();
                    (bank_forks.root_bank(), bank_forks.working_bank())
                };
                if !mldsa_fec_roots::is_gate_active(&root_bank) {
                    // Queued under the gate on the working bank, before the
                    // root bank has it.
                    fec_roots.note_sign_skipped();
                    continue;
                }
                if drops_as_stale(&own, working_bank.slot(), fec_roots.is_required()) {
                    fec_roots.note_sign_stale();
                    continue;
                }
                if own.slot.saturating_add(1) < working_bank.slot() {
                    fec_roots.note_sign_stale_last_kept();
                }
                let keys = cluster_info
                    .mldsa_slot_signer()
                    .read()
                    .unwrap()
                    .as_ref()
                    .map(|signer| signer.keys.clone())
                    .unwrap_or_default();
                let Some(committee) =
                    fec_roots.committee(root_bank.epoch_schedule().get_epoch(own.slot))
                else {
                    fec_roots.note_sign_skipped();
                    continue;
                };
                let cluster_nodes =
                    cluster_nodes_cache.get(own.slot, &root_bank, &working_bank, &cluster_info);
                let socket_addr_space = cluster_info.socket_addr_space();
                let next_leader = super::next_broadcast_leader_pubkey(
                    &leader_schedule_cache,
                    &working_bank,
                    &cluster_info.id(),
                    own.slot,
                )
                .and_then(|leader| {
                    cluster_info
                        .lookup_contact_info(&leader, |node| {
                            node.tvu(Protocol::UDP)
                                .filter(|addr| !addr.is_ipv6() && socket_addr_space.check(addr))
                        })
                        .flatten()
                });
                let Some(packets) = signature_packets(
                    &own,
                    &cluster_info.id(),
                    &keys,
                    &committee,
                    &root_bank.genesis_hash().to_bytes(),
                    |shred_id| {
                        cluster_nodes.x1_get_signature_peer(shred_id, |addr| {
                            !addr.is_ipv6() && socket_addr_space.check(addr)
                        })
                    },
                    next_leader,
                ) else {
                    fec_roots.note_sign_skipped();
                    continue;
                };
                for (packet, addr) in packets {
                    if let Err(err) = socket.send_to(&packet, addr) {
                        fec_roots.note_sign_send_failed();
                        debug!("X1 FEC set signature packet to {addr} not sent: {err}");
                    }
                }
            }
        })
        .unwrap()
}

#[cfg(test)]
mod tests {
    use {super::*, solana_hash::Hash};

    /// Review 16 S10: a backlog is dropped, except a slot's last root while
    /// signatures are required.
    #[test]
    fn stale_last_roots_are_kept_when_required() {
        let own = |slot, last_in_slot| OwnFecRoot {
            slot,
            fec_set_index: 0,
            merkle_root: Hash::default(),
            last_in_slot,
        };
        assert!(!drops_as_stale(&own(10, false), 11, false));
        assert!(drops_as_stale(&own(10, false), 12, false));
        assert!(drops_as_stale(&own(10, false), 12, true));
        assert!(drops_as_stale(&own(10, true), 12, false));
        assert!(!drops_as_stale(&own(10, true), 12, true));
    }

    /// Artifact T5: a lagging signer's backlog keeps every last-in-slot
    /// root and the latest root of each slot, in arrival order; a backlog of
    /// one is unchanged.
    #[test]
    fn lagging_signer_signs_the_latest_root_of_each_slot() {
        let own = |slot, fec_set_index, last_in_slot| OwnFecRoot {
            slot,
            fec_set_index,
            merkle_root: Hash::new_from_array([fec_set_index as u8; 32]),
            last_in_slot,
        };
        let key = |own: &OwnFecRoot| (own.slot, own.fec_set_index, own.last_in_slot);
        let (kept, skipped) = coalesce_backlog(vec![own(10, 0, false)]);
        assert_eq!(
            (kept.iter().map(key).collect::<Vec<_>>(), skipped),
            (vec![(10, 0, false)], 0)
        );
        // Slot 10's last root came first (its own queue), then the rest of
        // slot 10's backlog and slot 11's.
        let batch = vec![
            own(10, 160, true),
            own(10, 64, false),
            own(10, 96, false),
            own(10, 128, false),
            own(11, 0, false),
            own(11, 32, false),
            own(11, 64, false),
        ];
        let (kept, skipped) = coalesce_backlog(batch);
        assert_eq!(
            kept.iter().map(key).collect::<Vec<_>>(),
            vec![(10, 160, true), (11, 64, false)]
        );
        assert_eq!(skipped, 5);
    }

    /// Review r1 S4: a signer takes its backlog only when it is behind and
    /// signatures are required; a shorter queue stays for the other signer
    /// thread, and without the gate it takes one root at a time.
    #[test]
    fn short_queue_is_left_for_the_other_signer() {
        let own = |fec_set_index| OwnFecRoot {
            slot: 10,
            fec_set_index,
            merkle_root: Hash::new_from_array([fec_set_index as u8; 32]),
            last_in_slot: false,
        };
        let roots = MlDsaFecRoots::default();
        let queue = |from: u32, count: u32| {
            for i in from..from + count {
                roots.queue_own(own(32 * i));
            }
        };
        // Gate off: one at a time, however long the queue.
        queue(0, 12);
        let first = roots.next_own(Duration::ZERO).unwrap();
        assert_eq!(take_own(&roots, first).len(), 1);
        assert_eq!(roots.num_own_queued(), 11);
        while roots.next_own(Duration::ZERO).is_ok() {}
        roots.set_root(1, true);
        roots.set_required(true);
        assert!(roots.is_required());
        // A short backlog: left in the queue.
        queue(0, SIGN_BACKLOG_LAG as u32 - 1);
        let first = roots.next_own(Duration::ZERO).unwrap();
        assert_eq!(take_own(&roots, first).len(), 1);
        assert_eq!(roots.num_own_queued(), SIGN_BACKLOG_LAG - 2);
        // Behind: the backlog is taken and coalesced to its latest root.
        queue(SIGN_BACKLOG_LAG as u32, 6);
        let first = roots.next_own(Duration::ZERO).unwrap();
        let kept = take_own(&roots, first);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].fec_set_index, 32 * (SIGN_BACKLOG_LAG as u32 + 5));
        assert_eq!(roots.num_own_queued(), 0);
        // (SIGN_BACKLOG_LAG - 2) + 6 queued, all but the latest left out.
        assert_eq!(roots.take_num_sign_coalesced(), SIGN_BACKLOG_LAG as u64 + 3);
    }
}
