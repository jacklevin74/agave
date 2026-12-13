//! X1 gap 6 step 2, phase 4 (`enable_mldsa_fec_signatures`): the leader
//! signs the merkle root of every FEC set it broadcasts with its anchored
//! ML-DSA identity key and sends the signature on the shred path.
//!
//! `StandardBroadcastRun` queues every data FEC set root it broadcasts
//! (`MlDsaFecRoots::queue_own`). This thread signs each one, off the
//! broadcast thread, and sends the signature's packets
//! (`x1_mldsa_pq::fec_signature::shred_path`, at most 1,232 bytes each) to
//! the TVU port of the root of the FEC set's two turbine trees (those of
//! the data and the coding shred id at the FEC set index), from where every
//! node relays them to its children after verifying them, as for shreds,
//! and to the next leader, which `broadcast_shreds` sends the shreds to
//! directly as well. Nothing goes through Votor.

use {
    super::{CLUSTER_NODES_CACHE_NUM_EPOCH_CAP, CLUSTER_NODES_CACHE_TTL},
    crate::cluster_nodes::ClusterNodesCache,
    crossbeam_channel::RecvTimeoutError,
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
            shred_path::{self, TREE_CODE, TREE_DATA},
        },
    },
};

/// The signature packets of `own` and where they go: `(packet, address)`,
/// for each tree whose root `tree_root` knows, and the data tree's packets
/// to `next_leader` too. `None` unless `identity`'s anchored committee key
/// is among `keys`.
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
    for (tree, shred_type) in [(TREE_DATA, ShredType::Data), (TREE_CODE, ShredType::Code)] {
        let root = tree_root(&ShredId::new(own.slot, own.fec_set_index, shred_type));
        let next = next_leader.filter(|addr| tree == TREE_DATA && Some(*addr) != root);
        let packets = shred_path::packets(&signature, tree);
        for addr in root.into_iter().chain(next) {
            out.extend(packets.iter().map(|packet| (packet.clone(), addr)));
        }
    }
    Some(out)
}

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
            let receiver = fec_roots.sign_receiver();
            let cluster_nodes_cache = ClusterNodesCache::<super::BroadcastStage>::new(
                CLUSTER_NODES_CACHE_NUM_EPOCH_CAP,
                CLUSTER_NODES_CACHE_TTL,
            );
            while !exit.load(Ordering::Relaxed) {
                let own = match receiver.recv_timeout(Duration::from_secs(1)) {
                    Ok(own) => own,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                let (root_bank, working_bank) = {
                    let bank_forks = bank_forks.read().unwrap();
                    (bank_forks.root_bank(), bank_forks.working_bank())
                };
                if !mldsa_fec_roots::is_gate_active(&root_bank) {
                    continue;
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
                        cluster_nodes
                            .get_broadcast_peer(shred_id)
                            .and_then(|node| node.tvu(Protocol::UDP))
                            .filter(|addr| !addr.is_ipv6() && socket_addr_space.check(addr))
                    },
                    next_leader,
                ) else {
                    fec_roots.note_sign_skipped();
                    continue;
                };
                for (packet, addr) in packets {
                    if let Err(err) = socket.send_to(&packet, addr) {
                        debug!("X1 FEC set signature packet to {addr} not sent: {err}");
                    }
                }
            }
        })
        .unwrap()
}
