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
            while !exit.load(Ordering::Relaxed) {
                let own = match fec_roots.next_own(Duration::from_secs(1)) {
                    Ok(own) => own,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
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
}
