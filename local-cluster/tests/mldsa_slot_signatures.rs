//! X1: ML-DSA identity anchors (`enable_mldsa_identity_anchor`) and per-slot
//! ML-DSA leader signatures in a trailing FEC set
//! (`enable_mldsa_slot_signatures`) on a three-node cluster (every feature
//! active from genesis; the gate-off variant leaves
//! `enable_mldsa_slot_signatures` inactive).
//!
//! * node 0 and node 1 run with `--mldsa-identity` (ValidatorConfig::
//!   mldsa_identity) and anchor that key on chain: each produces signed
//!   slots, which the other replays, verifies and roots. Node 0 also runs
//!   with a next key (`--mldsa-identity-next`) and later rotates its anchor
//!   to it: its slots after the rotation are signed with the new key and keep
//!   being rooted;
//! * node 2 (the smallest stake) runs without an ML-DSA key. Before it is
//!   anchored its unsigned slots are accepted (leaders without an anchor are
//!   not required to sign). Then a key is anchored for it on chain MID-EPOCH
//!   (both signatures, via the vote program), in block `a`. Activation delay
//!   D = 1 block: every node 2 slot built on `a` or a descendant carries no
//!   signature and is dead on the other nodes, within the same epoch (no
//!   epoch stake snapshot involved); none after `a` is rooted, its slots
//!   before `a` were. The cluster keeps rooting on node 0 and node 1.
//! * an identity change of node 1's anchored vote account is refused
//!   without the anchored key's ML-DSA signature and accepted with it
//!   (simulated: nothing changes on chain);
//! * gate off: the same anchors land, but no node produces or requires a
//!   signature set; node 2's slots keep being rooted.
//!
//! Agave v4.5 (Alpenglow port): a local cluster runs Alpenglow from genesis
//! (every feature active), so the two tests above check the Alpenglow rule:
//! each record signs the slot's entry block id (`SlotRootKind::EntryBlockId`),
//! which this test re-derives from node 0's blockstore for every signed
//! rooted slot. `test_mldsa_slot_signatures_three_nodes_tower` (and its
//! gate-off baseline) run the same scenario with `alpenglow` inactive
//! (TowerBFT, `LastEntryFecSet`); they are ignored because v4.5.0 no longer
//! runs a TowerBFT cluster (Tower-only local-cluster setup, TPU and gossip
//! vote ingestion removed upstream: agave#16242, #16429, #16460, #16453). Run
//! that way, neither ever roots a slot (six fresh clusters each, with and
//! without slot signatures). The TowerBFT rule is covered by the ledger and
//! broadcast unit tests.
//!
//! A fresh three-node cluster sometimes never roots a slot (no
//! confirmation at all); this also happens with `enable_mldsa_slot_signatures`
//! inactive and no ML-DSA key on any node, so it is a property of the local
//! cluster harness, not of this feature. The test then starts a fresh cluster
//! (at most six attempts).

#![allow(clippy::arithmetic_side_effects)]

use {
    agave_feature_set::{alpenglow, enable_mldsa_slot_signatures},
    log::info,
    serial_test::serial,
    solana_commitment_config::CommitmentConfig,
    solana_core::validator::ValidatorConfig,
    solana_keypair::Keypair,
    solana_ledger::{
        blockstore::Blockstore,
        shred::mldsa_slot_root::{SlotSignatureRecord, signed_slot_roots},
    },
    solana_local_cluster::{
        integration_tests::{DEFAULT_NODE_STAKE, ValidatorKeys},
        local_cluster::{ClusterConfig, DEFAULT_MINT_LAMPORTS, LocalCluster},
        validator_configs::make_identical_validator_configs,
    },
    solana_message::{Instruction, VersionedMessage, v1},
    solana_net_utils::SocketAddrSpace,
    solana_pubkey::Pubkey,
    solana_rpc_client::rpc_client::RpcClient,
    solana_rpc_client_api::config::{RpcSendTransactionConfig, RpcSimulateTransactionConfig},
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
    std::{
        collections::HashMap,
        sync::Arc,
        thread::sleep,
        time::{Duration, Instant},
    },
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, SlotRootKind,
        anchor::{
            AnchorRecord, AnchorTarget, RecordPosition, identity_change_authorization,
            rotate_anchor_instructions, set_anchor_instructions,
        },
    },
};

const RUST_LOG_FILTER: &str =
    "error,solana_local_cluster=info,mldsa_slot_signatures=info,\
     solana_ledger::blockstore_processor=warn,solana_send_transaction_service=warn,\
     solana_core::replay_stage=warn,solana_turbine::broadcast_stage::standard_broadcast_run=info";

fn wait_for_root(rpc: &RpcClient, at_least: u64, timeout: Duration) -> u64 {
    try_wait_for_root(rpc, at_least, timeout)
        .unwrap_or_else(|| panic!("root did not reach {at_least}"))
}

fn try_wait_for_root(rpc: &RpcClient, at_least: u64, timeout: Duration) -> Option<u64> {
    let deadline = Instant::now() + timeout;
    let mut last_log = Instant::now();
    loop {
        let root = rpc
            .get_slot_with_commitment(CommitmentConfig::finalized())
            .unwrap_or(0);
        if root >= at_least {
            return Some(root);
        }
        if last_log.elapsed() > Duration::from_secs(15) {
            info!(
                "waiting for root {at_least}: finalized {root}, confirmed {:?}, processed {:?}",
                rpc.get_slot_with_commitment(CommitmentConfig::confirmed()),
                rpc.get_slot_with_commitment(CommitmentConfig::processed())
            );
            last_log = Instant::now();
        }
        if Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(500));
    }
}

/// The v1 message of an anchor transaction (fee payer `node`).
macro_rules! anchor_message {
    ($rpc:expr, $node:expr, $ixs:expr) => {
        v1::Message::try_compile_with_config(
            &$node.pubkey(),
            $ixs,
            $rpc.get_latest_blockhash().unwrap(),
            v1::TransactionConfig {
                compute_unit_limit: Some(45_000),
                loaded_accounts_data_size_limit: Some(64 * 1024),
                ..v1::TransactionConfig::empty()
            },
        )
        .unwrap()
    };
}

/// The position (sequence, anchored slot) of the record stored in `vote`.
fn position(rpc: &RpcClient, vote: &Pubkey) -> RecordPosition {
    RecordPosition::of(
        AnchorRecord::from_vote_account_data(&rpc.get_account(vote).unwrap().data).as_ref(),
    )
}

/// The set instructions of `key` on `vote`.
fn set_instructions(
    rpc: &RpcClient,
    node: &Keypair,
    withdrawer: &Keypair,
    vote: &Pubkey,
    key: &MlDsaIdentityKeypair,
) -> [Instruction; 2] {
    let genesis = rpc.get_genesis_hash().unwrap().to_bytes();
    set_anchor_instructions(
        key,
        &genesis,
        AnchorTarget {
            vote_account: vote,
            node_identity: &node.pubkey(),
            withdrawer: &withdrawer.pubkey(),
        },
        position(rpc, vote),
    )
    .unwrap()
}

/// Set the anchor of `vote` to `key`, signed by the node identity `node`
/// (also the fee payer) and the vote account's authorized `withdrawer`;
/// returns the slot it landed in (finalized).
fn set_anchor(
    rpc: &RpcClient,
    node: &Keypair,
    withdrawer: &Keypair,
    vote: &Pubkey,
    key: &MlDsaIdentityKeypair,
) -> u64 {
    let ixs = set_instructions(rpc, node, withdrawer, vote, key);
    send_anchor(rpc, node, withdrawer, anchor_message!(rpc, node, &ixs))
}

/// Rotate the anchor of `vote` from `old` to `new`.
fn rotate_anchor(
    rpc: &RpcClient,
    node: &Keypair,
    withdrawer: &Keypair,
    vote: &Pubkey,
    old: &MlDsaIdentityKeypair,
    new: &MlDsaIdentityKeypair,
) -> u64 {
    let genesis = rpc.get_genesis_hash().unwrap().to_bytes();
    let ixs = rotate_anchor_instructions(
        old,
        new,
        &genesis,
        AnchorTarget {
            vote_account: vote,
            node_identity: &node.pubkey(),
            withdrawer: &withdrawer.pubkey(),
        },
        position(rpc, vote),
    )
    .unwrap();
    send_anchor(rpc, node, withdrawer, anchor_message!(rpc, node, &ixs))
}

/// Send an anchor transaction (fee payer `node`, signed by `node` and
/// `withdrawer`); returns the slot it landed in (finalized).
fn send_anchor(rpc: &RpcClient, node: &Keypair, withdrawer: &Keypair, message: v1::Message) -> u64 {
    let tx =
        VersionedTransaction::try_new(VersionedMessage::V1(message), &[node, withdrawer]).unwrap();
    let simulated = rpc
        .simulate_transaction_with_config(
            &tx,
            RpcSimulateTransactionConfig {
                sig_verify: true,
                commitment: Some(CommitmentConfig::confirmed()),
                ..RpcSimulateTransactionConfig::default()
            },
        )
        .unwrap()
        .value;
    info!(
        "anchor transaction simulated: err {:?}, units {:?}, logs {:?}",
        simulated.err, simulated.units_consumed, simulated.logs
    );
    let signature = rpc.send_transaction(&tx).unwrap();
    info!("anchor transaction {signature} sent");
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last_send = Instant::now();
    loop {
        let status = rpc
            .get_signature_statuses(&[signature])
            .unwrap()
            .value
            .pop()
            .flatten();
        match &status {
            Some(status) => {
                assert_eq!(status.err, None, "anchor transaction failed");
                if status.satisfies_commitment(CommitmentConfig::finalized()) {
                    return status.slot;
                }
            }
            // Not seen yet: resend (the RPC forwards to the current leader;
            // a leader change can drop it), as an RPC client normally does.
            None if last_send.elapsed() > Duration::from_secs(2) => {
                let _ = rpc.send_transaction_with_config(
                    &tx,
                    RpcSendTransactionConfig {
                        skip_preflight: true,
                        ..RpcSendTransactionConfig::default()
                    },
                );
                last_send = Instant::now();
            }
            None => (),
        }
        assert!(
            Instant::now() < deadline,
            "anchor transaction {signature} not finalized: {status:?}"
        );
        sleep(Duration::from_millis(500));
    }
}

/// Start the cluster; returns it with its node keys. Restarts a cluster that
/// does not root within a minute (see the module comment).
fn start_cluster(
    slot_signatures: bool,
    alpenglow_active: bool,
    id_keys: &[Arc<MlDsaIdentityKeypair>],
    next_key: &Arc<MlDsaIdentityKeypair>,
) -> (LocalCluster, Vec<ValidatorKeys>) {
    for attempt in 1..=6 {
        let keys: Vec<ValidatorKeys> = (0..3).map(|_| ValidatorKeys::new()).collect();
        let mut validator_configs =
            make_identical_validator_configs(&ValidatorConfig::default_for_test(), 3);
        validator_configs[0].mldsa_identity = Some(id_keys[0].clone());
        validator_configs[0].mldsa_identity_next = Some(next_key.clone());
        validator_configs[1].mldsa_identity = Some(id_keys[1].clone());
        // Node 2 runs without an ML-DSA key.
        let mut config = ClusterConfig {
            validator_configs,
            validator_keys: Some(keys.iter().map(|k| (k.clone(), true)).collect()),
            node_stakes: vec![
                DEFAULT_NODE_STAKE * 4,
                DEFAULT_NODE_STAKE * 4,
                DEFAULT_NODE_STAKE * 2,
            ],
            mint_lamports: DEFAULT_MINT_LAMPORTS,
            deactivated_features: [
                (!slot_signatures).then(enable_mldsa_slot_signatures::id),
                (!alpenglow_active).then(alpenglow::id),
            ]
            .into_iter()
            .flatten()
            .collect(),
            ..ClusterConfig::default()
        };
        let mut cluster = LocalCluster::new(&mut config, SocketAddrSpace::Unspecified);
        let rpc = RpcClient::new_socket_with_commitment(
            cluster.entry_point_info.rpc().unwrap(),
            CommitmentConfig::confirmed(),
        );
        if try_wait_for_root(&rpc, 8, Duration::from_secs(60)).is_some() {
            return (cluster, keys);
        }
        info!("attempt {attempt}: the cluster did not root a slot in 60 s; starting a new one");
        let ledgers: Vec<_> = keys
            .iter()
            .map(|k| cluster.ledger_path(&k.node_keypair.pubkey()))
            .collect();
        cluster.close_preserve_ledgers();
        for ledger in ledgers {
            let _ = std::fs::remove_dir_all(ledger);
        }
    }
    panic!("no cluster rooted a slot in six attempts");
}

fn run(slot_signatures: bool, alpenglow_active: bool) {
    agave_logger::setup_with_default(RUST_LOG_FILTER);
    let id_keys: Vec<Arc<MlDsaIdentityKeypair>> = (0..3u8)
        .map(|i| Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[i + 1; 32]).unwrap()))
        .collect();
    // Node 0's next key (rotation), ML-DSA-44 to tell the two apart.
    let next_key = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[9; 32]).unwrap());
    let (mut cluster, keys) = start_cluster(slot_signatures, alpenglow_active, &id_keys, &next_key);
    let rpc = RpcClient::new_socket_with_commitment(
        cluster.entry_point_info.rpc().unwrap(),
        CommitmentConfig::confirmed(),
    );
    let nodes: Vec<Pubkey> = keys.iter().map(|k| k.node_keypair.pubkey()).collect();
    let votes: Vec<Pubkey> = keys.iter().map(|k| k.vote_keypair.pubkey()).collect();
    let name = |leader: &Pubkey| nodes.iter().position(|n| n == leader).unwrap();
    // Report rows (mldsa-tests/two-node-report.sh --nodes 3), for the
    // Alpenglow scenario with the gate on; recorded before the assertions
    // that check the same facts, which stay as they are.
    let started = Instant::now();
    let mut checks = if slot_signatures && alpenglow_active {
        Checks::new("three-node", "X1_THREE_NODE_REPORT")
    } else {
        Checks::off()
    };
    let node_rpcs: Vec<RpcClient> = nodes
        .iter()
        .map(|n| {
            RpcClient::new_socket_with_commitment(
                cluster.validators[n].info.contact_info.rpc().unwrap(),
                CommitmentConfig::confirmed(),
            )
        })
        .collect();
    let finalized_all = || {
        node_rpcs
            .iter()
            .map(|r| {
                r.get_slot_with_commitment(CommitmentConfig::finalized())
                    .unwrap_or(0)
            })
            .collect::<Vec<u64>>()
    };
    if checks.enabled {
        checks.meta("expected", "G1,C1,A2,A1,I1,C2,R1,R2,R3,H1,K1,F1,F2,K2");
        for (i, n) in nodes.iter().enumerate() {
            checks.meta(&format!("node{i}"), &n.to_string());
        }
        checks.meta("faulted", "node 2");
        checks.meta(
            "setup",
            "LocalCluster, 3 validators (stake 40% / 40% / 20%), every feature active from \
             genesis (Alpenglow; upstream slot-time reductions on: 200 ms slots); node 0: \
             --mldsa-identity K1 --mldsa-identity-next K2, node 1: --mldsa-identity, node 2: no \
             ML-DSA key",
        );
        cluster_gates_row(&mut checks, &rpc, false);
    }

    // Phase 1: no anchors. Every leader's slots are rooted (node 2's are
    // unsigned and accepted; with the gate on, nodes 0 and 1 sign).
    let mut root = wait_for_root(&rpc, 40, Duration::from_secs(240));
    // Node 2 has the smallest stake and may lead no slot in the first 40:
    // keep going until one of its slots is rooted, so the "before the
    // anchors" checks below have a node 2 slot to look at.
    let phase1_deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let blocks = rpc.get_blocks(1, Some(root)).unwrap();
        let leaders = rpc.get_slot_leaders(1, root).unwrap();
        if blocks
            .iter()
            .any(|slot| leaders[(*slot - 1) as usize] == nodes[2])
        {
            break;
        }
        assert!(
            Instant::now() < phase1_deadline,
            "no node 2 slot rooted by {root}"
        );
        root = wait_for_root(&rpc, root + 8, Duration::from_secs(120));
    }
    info!(
        "slot signatures gate {slot_signatures}, alpenglow {alpenglow_active}: phase 1 root {root}"
    );
    if checks.enabled {
        let by = rooted_by_leader(&rpc, &nodes, 1, root);
        let f_a = finalized_all();
        sleep(Duration::from_secs(4));
        let f_b = finalized_all();
        let counts: Vec<usize> = (0..3).map(|n| by.get(&n).map_or(0, Vec::len)).collect();
        checks.check(
            "C1",
            "three-node cluster finalizes under Alpenglow; all three nodes lead rooted slots \
             (before any anchor: node 2's unsigned blocks accepted)",
            counts.iter().all(|c| *c > 0) && f_a.iter().zip(&f_b).all(|(a, b)| b > a),
            format!(
                "finalized root {root} (node 0 RPC); rooted slots led by node 0 / 1 / 2: \
                 {counts:?}; each node's own RPC finalized {f_a:?} -> {f_b:?} in 4 s"
            ),
        );
    }

    // Anchor nodes 0 and 1 to the keys they run with, node 2 to a key it
    // does not have.
    // R8: the node identity alone (without the authorized withdrawer, the
    // vote keypair in genesis) cannot set an anchor (simulated; nothing
    // lands): the withdrawer's account present but not signing, and (R9)
    // absent from the instruction.
    let mut no_withdrawer_refusals = vec![];
    for absent in [false, true] {
        let mut no_withdrawer = set_instructions(
            &rpc,
            &keys[0].node_keypair,
            &keys[0].vote_keypair,
            &votes[0],
            &id_keys[0],
        );
        if absent {
            no_withdrawer[1].accounts.truncate(2);
        } else {
            no_withdrawer[1].accounts[2].is_signer = false;
        }
        let tx = VersionedTransaction::try_new(
            VersionedMessage::V1(anchor_message!(rpc, keys[0].node_keypair, &no_withdrawer)),
            &[&keys[0].node_keypair],
        )
        .unwrap();
        let refused = rpc
            .simulate_transaction_with_config(
                &tx,
                RpcSimulateTransactionConfig {
                    sig_verify: true,
                    commitment: Some(CommitmentConfig::confirmed()),
                    ..RpcSimulateTransactionConfig::default()
                },
            )
            .unwrap()
            .value
            .err;
        info!("anchor set without the withdrawer (account absent: {absent}): {refused:?}");
        let refused = format!("{refused:?}");
        no_withdrawer_refusals.push(refused.clone());
        assert!(
            refused.contains("InstructionError(1, MissingRequiredSignature)"),
            "{refused}"
        );
    }
    checks.check(
        "A2",
        "anchor set without the vote account's withdrawer refused (simulated)",
        no_withdrawer_refusals
            .iter()
            .all(|r| r.contains("InstructionError(1, MissingRequiredSignature)")),
        format!(
            "withdrawer account present but not signing / absent: {}",
            no_withdrawer_refusals.join(" / ")
        ),
    );
    // Mid-epoch enforcement needs a node 2 leader slot after its anchor in
    // the anchor's epoch: anchor only while node 2 still has one well ahead
    // (the three anchors land within a few slots), else in the next epoch.
    wait_for_leader_slot_ahead_in_epoch(&rpc, &nodes[2], 24);
    let mut anchor_slots = vec![];
    let mut anchor_records = vec![];
    for i in 0..3 {
        let slot = set_anchor(
            &rpc,
            &keys[i].node_keypair,
            &keys[i].vote_keypair,
            &votes[i],
            &id_keys[i],
        );
        let data = rpc.get_account(&votes[i]).unwrap().data;
        let record = AnchorRecord::for_identity(&data, &nodes[i]).unwrap();
        anchor_records.push((record.sequence, record.anchored_slot));
        assert_eq!(record.sequence, 1);
        // The record names the block that executed it: anchor_slot.
        assert_eq!(record.anchored_slot, slot);
        info!("node {i} anchored in slot {slot}");
        anchor_slots.push(slot);
    }
    let anchored = *anchor_slots.iter().max().unwrap();
    // Mid-epoch: node 2's anchor and the slots it is enforced on share an
    // epoch whose stake snapshot (taken before the epoch) has no anchor.
    let epoch_schedule = rpc.get_epoch_schedule().unwrap();
    let anchor_epoch = epoch_schedule.get_epoch(anchor_slots[2]);
    let epoch_first = epoch_schedule.get_first_slot_in_epoch(anchor_epoch);
    checks.check(
        "A1",
        "anchors land: nodes 0 and 1 the key they run with, node 2 a key it does not have \
         (mid-epoch)",
        anchor_records
            .iter()
            .zip(&anchor_slots)
            .all(|((seq, at), slot)| *seq == 1 && at == slot)
            && anchor_slots[2] > epoch_first,
        format!(
            "anchored in slots {anchor_slots:?} (records: sequence, anchored slot \
             {anchor_records:?}); node 2's anchor in epoch {anchor_epoch} which starts at slot \
             {epoch_first}"
        ),
    );
    let votes_before: Vec<_> = votes.iter().map(|v| vote_status(&rpc, v)).collect();
    assert!(anchor_slots[2] > epoch_schedule.get_first_slot_in_epoch(anchor_epoch));

    // Node 0 rotates to its next key (it runs with both).
    let rotated = rotate_anchor(
        &rpc,
        &keys[0].node_keypair,
        &keys[0].vote_keypair,
        &votes[0],
        &id_keys[0],
        &next_key,
    );
    info!("node 0 rotated in slot {rotated}");
    // A rotation keeps the anchored slot (the pin).
    let record0 =
        AnchorRecord::for_identity(&rpc.get_account(&votes[0]).unwrap().data, &nodes[0]).unwrap();
    assert_eq!(
        (record0.sequence, record0.anchored_slot),
        (2, anchor_slots[0])
    );

    // R7 owner decision: node 1's vote account is anchored, so changing its
    // node identity needs the anchored key's ML-DSA signature (simulated
    // against the cluster; nothing lands). The withdrawer is the vote
    // keypair (genesis), the new identity signs too.
    let new_identity = Keypair::new();
    let update = solana_vote_interface::instruction::update_validator_identity(
        &votes[1],
        &keys[1].vote_keypair.pubkey(),
        &new_identity.pubkey(),
    );
    let record =
        AnchorRecord::for_identity(&rpc.get_account(&votes[1]).unwrap().data, &nodes[1]).unwrap();
    let authorization = identity_change_authorization(
        &id_keys[1],
        &rpc.get_genesis_hash().unwrap().to_bytes(),
        &votes[1],
        &record,
        &new_identity.pubkey(),
    )
    .unwrap();
    let simulate = |ixs: &[_]| {
        let message = anchor_message!(rpc, keys[1].node_keypair, ixs);
        let tx = VersionedTransaction::try_new(
            VersionedMessage::V1(message),
            &[&keys[1].node_keypair, &keys[1].vote_keypair, &new_identity],
        )
        .unwrap();
        rpc.simulate_transaction_with_config(
            &tx,
            RpcSimulateTransactionConfig {
                sig_verify: true,
                commitment: Some(CommitmentConfig::confirmed()),
                ..RpcSimulateTransactionConfig::default()
            },
        )
        .unwrap()
        .value
        .err
    };
    let without = simulate(std::slice::from_ref(&update));
    let with = simulate(&[authorization, update]);
    info!("identity change of an anchored vote account: without ML-DSA {without:?}, with {with:?}");
    checks.check(
        "I1",
        "identity change of an anchored vote account: refused without the anchored key's ML-DSA \
         signature, accepted with it (simulated)",
        format!("{without:?}").contains("InstructionError(0, MissingRequiredSignature)")
            && with.is_none(),
        format!("without: {without:?}; with: {with:?}"),
    );
    let without = format!("{without:?}");
    assert!(
        without.contains("InstructionError(0, MissingRequiredSignature)"),
        "{without}"
    );
    assert_eq!(with, None);

    // Phase 2: wait for enough rooted slots after the anchors.
    let root = wait_for_root(&rpc, rotated.max(anchored) + 80, Duration::from_secs(300));
    let phase1: Vec<u64> = rpc.get_blocks(1, Some(anchor_slots[2])).unwrap();
    let phase2: Vec<u64> = rpc.get_blocks(anchored + 1, Some(root)).unwrap();
    let leaders_of = |slots: &[u64]| {
        let first = *slots.first().unwrap();
        let last = *slots.last().unwrap();
        let leaders = rpc.get_slot_leaders(first, last - first + 1).unwrap();
        let mut by_node: HashMap<usize, Vec<u64>> = HashMap::new();
        for slot in slots {
            by_node
                .entry(name(&leaders[(slot - first) as usize]))
                .or_default()
                .push(*slot);
        }
        by_node
    };
    let rooted1 = leaders_of(&phase1);
    let rooted2 = leaders_of(&phase2);
    let scheduled = rpc.get_slot_leaders(anchored + 1, root - anchored).unwrap();
    let node2_scheduled: Vec<u64> = scheduled
        .iter()
        .enumerate()
        .filter(|(_, l)| **l == nodes[2])
        .map(|(i, _)| anchored + 1 + i as u64)
        .collect();
    let count = |m: &HashMap<usize, Vec<u64>>, n: usize| m.get(&n).map_or(0, Vec::len);
    info!(
        "rooted before the anchors: node0 {} node1 {} node2 {}; after: node0 {} node1 {} node2 {} \
         (node2 scheduled {})",
        count(&rooted1, 0),
        count(&rooted1, 1),
        count(&rooted1, 2),
        count(&rooted2, 0),
        count(&rooted2, 1),
        count(&rooted2, 2),
        node2_scheduled.len()
    );
    // Report: vote accounts, each node's finalized slot, every rooted slot
    // and the leader schedule up to `root`, before the cluster stops.
    let report_state = checks.enabled.then(|| {
        let votes_after: Vec<_> = votes.iter().map(|v| vote_status(&rpc, v)).collect();
        let finalized_end = finalized_all();
        let rooted_all = rooted_by_leader(&rpc, &nodes, 1, root);
        let leaders = slot_leaders_map(&rpc, root);
        (votes_after, finalized_end, rooted_all, leaders)
    });
    // Before: every leader, node 2's unsigned slots included.
    assert!(count(&rooted1, 0) > 0 && count(&rooted1, 1) > 0 && count(&rooted1, 2) > 0);
    // After: nodes 0 and 1 keep producing rooted slots ...
    assert!(count(&rooted2, 0) > 0 && count(&rooted2, 1) > 0);
    assert!(!node2_scheduled.is_empty());

    // Inspect node 0's blockstore (the report: every node's).
    let ledgers: Vec<_> = nodes.iter().map(|n| cluster.ledger_path(n)).collect();
    cluster.close_preserve_ledgers();
    let blockstores: Vec<Blockstore> = ledgers
        .iter()
        .map(|l| Blockstore::open(l).unwrap())
        .collect();
    let blockstore = &blockstores[0];
    let has_record = |slot: u64| {
        blockstore
            .get_slot_component_views_with_shred_info_and_slot_signature(slot, 0, true, true)
            .unwrap()
            .3
            .is_some()
    };
    let signed = |m: &HashMap<usize, Vec<u64>>, n: usize| {
        m.get(&n)
            .map_or(0, |slots| slots.iter().filter(|s| has_record(**s)).count())
    };
    // The key a slot was signed with (ML-DSA public key), if any.
    let signed_with = |slot: u64| {
        blockstore
            .get_slot_component_views_with_shred_info_and_slot_signature(slot, 0, true, true)
            .unwrap()
            .3
            .map(|(_, payload)| SlotSignatureRecord::decode(&payload).unwrap().public_key)
    };
    let full: Vec<u64> = node2_scheduled
        .iter()
        .copied()
        .filter(|s| blockstore.is_full(*s))
        .collect();
    // D = 1 block: node 2's slots whose parent is node 2's anchor block or a
    // rooted descendant of it (every rooted slot >= the anchor block is one)
    // must sign.
    let a2 = anchor_slots[2];
    let enforced: Vec<u64> = full
        .iter()
        .copied()
        .filter(|s| {
            let parent = blockstore.meta(*s).unwrap().unwrap().parent_slot.unwrap();
            parent >= a2 && blockstore.is_root(parent)
        })
        .collect();
    let dead: Vec<u64> = full
        .iter()
        .copied()
        .filter(|s| blockstore.is_dead(*s))
        .collect();
    info!(
        "rooted slots with a signature set: before node0 {} node1 {} node2 {}, after node0 {} \
         node1 {} node2 {}; node 2 slots after its anchor: scheduled {}, full on node 0 {}, dead \
         on node 0 {}",
        signed(&rooted1, 0),
        signed(&rooted1, 1),
        signed(&rooted1, 2),
        signed(&rooted2, 0),
        signed(&rooted2, 1),
        signed(&rooted2, 2),
        node2_scheduled.len(),
        full.len(),
        dead.len()
    );
    // Node 0: rooted slots before its rotation block signed with the first
    // key, those built after it (parent >= rotation block) with the next key.
    let (mut node0_old, mut node0_new) = (0, 0);
    for slot in rooted1.get(&0).into_iter().chain(rooted2.get(&0)).flatten() {
        let parent = blockstore
            .meta(*slot)
            .unwrap()
            .unwrap()
            .parent_slot
            .unwrap();
        match signed_with(*slot) {
            Some(key) if parent >= rotated => {
                assert_eq!(key, next_key.public_key(), "slot {slot}");
                node0_new += 1;
            }
            Some(key) => {
                assert_eq!(key, id_keys[0].public_key(), "slot {slot}");
                node0_old += 1;
            }
            None => (),
        }
    }
    info!(
        "node 2 anchored in slot {a2} (epoch {anchor_epoch}); enforced node 2 slots (full, parent \
         at or after it): {enforced:?}, of which dead {}; node 0 rotated in slot {rotated}: \
         rooted slots signed with the first key {node0_old}, with the next key {node0_new}",
        enforced.iter().filter(|s| blockstore.is_dead(**s)).count()
    );
    // Every record in a rooted slot signs the root of the block's kind:
    // the entry block id under Alpenglow, the last entry FEC set root under
    // TowerBFT (and never the other one).
    let (kind, other_kind) = if alpenglow_active {
        (SlotRootKind::EntryBlockId, SlotRootKind::LastEntryFecSet)
    } else {
        (SlotRootKind::LastEntryFecSet, SlotRootKind::EntryBlockId)
    };
    let mut checked_kind = 0;
    for (n, rooted) in [(0, &rooted1), (1, &rooted1), (0, &rooted2), (1, &rooted2)] {
        for slot in rooted.get(&n).into_iter().flatten() {
            let Some((_, payload)) = blockstore
                .get_slot_component_views_with_shred_info_and_slot_signature(*slot, 0, true, true)
                .unwrap()
                .3
            else {
                continue;
            };
            let record = SlotSignatureRecord::decode(&payload).unwrap();
            let roots = signed_slot_roots(
                &blockstore.get_data_shreds_for_slot(*slot, 0).unwrap(),
                false,
            )
            .unwrap();
            let parent = blockstore.get_double_merkle_parent(*slot).unwrap();
            let leader = nodes[n];
            let root = roots.root(kind, parent).unwrap();
            assert_eq!(
                record.verify_signature_with_kind(kind, *slot, &leader, &root),
                Ok(()),
                "slot {slot}"
            );
            // (A TowerBFT slot may have no double-merkle parent.)
            if let Some(other_root) = roots.root(other_kind, parent) {
                assert!(
                    record
                        .verify_signature_with_kind(other_kind, *slot, &leader, &other_root)
                        .is_err(),
                    "slot {slot}"
                );
            }
            checked_kind += 1;
        }
    }
    info!("rooted signed slots checked against the {kind:?} root: {checked_kind}");
    if let Some((votes_after, finalized_end, rooted_all, leaders)) = report_state {
        three_node_rows(
            &mut checks,
            &ThreeNodeRun {
                nodes: &nodes,
                id_keys: &id_keys,
                next_key: &next_key,
                blockstores: &blockstores,
                anchor_slots: &anchor_slots,
                rotated,
                root,
                rotation_record: (record0.sequence, record0.anchored_slot),
                votes_before: &votes_before,
                votes_after: &votes_after,
                finalized_end: &finalized_end,
                rooted_all: &rooted_all,
                leaders: &leaders,
                node2_scheduled: &node2_scheduled,
                epoch_schedule: &epoch_schedule,
                anchor_epoch,
            },
        );
        checks.meta("final_root", &root.to_string());
        checks.meta("fault_slot", &anchor_slots[2].to_string());
        checks.meta("elapsed_s", &started.elapsed().as_secs().to_string());
    }
    if slot_signatures {
        assert!(checked_kind > 0);
        // Every rooted slot of nodes 0 and 1 carries a signature set; node 2
        // never signs.
        for (n, rooted) in [(0, &rooted1), (1, &rooted1), (0, &rooted2), (1, &rooted2)] {
            assert_eq!(signed(rooted, n), count(rooted, n));
        }
        // Node 0 signed with the anchored key on both sides of its rotation
        // and kept rooting after it.
        assert!(node0_old > 0 && node0_new > 0);
        // D = 1 block, mid-epoch: every node 2 slot built on its anchor block
        // or later is dead, the first of them in the anchor's epoch.
        assert!(!enforced.is_empty());
        for slot in &enforced {
            assert!(blockstore.is_dead(*slot), "node 2 slot {slot} not dead");
        }
        assert_eq!(epoch_schedule.get_epoch(enforced[0]), anchor_epoch);
        // Node 2's slots before its anchor were rooted.
        assert!(
            rooted1
                .get(&2)
                .is_some_and(|slots| slots.iter().any(|s| *s < a2))
        );
        assert_eq!(signed(&rooted1, 2), 0);
        // Node 2 had leader slots after its anchor, none was rooted, and
        // those that arrived complete are dead (missing ML-DSA slot
        // signature). A node 2 slot on a fork from before its anchor landed
        // is not required to sign, so `dead` may be a subset of `full`.
        assert_eq!(count(&rooted2, 2), 0);
        assert!(!dead.is_empty());
    } else {
        // Gate off: no signature set anywhere, node 2's slots keep being
        // rooted after its anchor, nothing is dead for it.
        assert_eq!(node0_old + node0_new, 0);
        for rooted in [&rooted1, &rooted2] {
            for n in 0..3 {
                assert_eq!(signed(rooted, n), 0);
            }
        }
        assert!(count(&rooted2, 2) > 0);
        assert!(dead.is_empty());
    }
}

#[test]
#[serial]
fn test_mldsa_slot_signatures_three_nodes() {
    run(true, true);
}

#[test]
#[serial]
fn test_mldsa_slot_signatures_three_nodes_gate_off() {
    run(false, true);
}

/// The same scenario on TowerBFT (`alpenglow` inactive in genesis).
#[test]
#[serial]
#[ignore = "v4.5.0 no longer runs a TowerBFT cluster: agave#16242, #16429, #16460, #16453 \
            (ALPENGLOW-PORT.md Q9)"]
fn test_mldsa_slot_signatures_three_nodes_tower() {
    run(true, false);
}

/// TowerBFT with `enable_mldsa_slot_signatures` inactive (the baseline for
/// the TowerBFT variant above).
#[test]
#[serial]
#[ignore = "v4.5.0 no longer runs a TowerBFT cluster: agave#16242, #16429, #16460, #16453 \
            (ALPENGLOW-PORT.md Q9)"]
fn test_mldsa_slot_signatures_three_nodes_tower_gate_off() {
    run(false, false);
}

// ---------------------------------------------------------------------------
// Report rows (mldsa-tests/two-node-report.sh, --nodes 2 / 3) and the
// two-node cluster.
// ---------------------------------------------------------------------------

/// Report rows of a cluster test: logged (`<tag> PASS|FAIL|SKIP ...`), and
/// appended as JSON lines to the file named by an environment variable (if
/// set) as they are decided, so a run that stops early still reports what
/// it checked. A disabled recorder (`Checks::off`) records nothing.
struct Checks {
    tag: &'static str,
    enabled: bool,
    out: Option<std::fs::File>,
    failed: Vec<String>,
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl Checks {
    fn new(tag: &'static str, env_var: &str) -> Self {
        let out = std::env::var(env_var).ok().map(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap()
        });
        Self {
            tag,
            enabled: true,
            out,
            failed: vec![],
        }
    }

    fn off() -> Self {
        Self {
            tag: "",
            enabled: false,
            out: None,
            failed: vec![],
        }
    }

    fn line(&mut self, line: String) {
        use std::io::Write;
        if !self.enabled {
            return;
        }
        if let Some(out) = self.out.as_mut() {
            writeln!(out, "{line}").unwrap();
            out.flush().unwrap();
        }
    }

    fn row(&mut self, id: &str, feature: &str, status: &str, detail: &str) {
        if !self.enabled {
            return;
        }
        info!("{} {status} {id} {feature}: {detail}", self.tag);
        if status == "FAIL" {
            self.failed.push(id.to_string());
        }
        self.line(format!(
            "{{\"id\":{},\"feature\":{},\"status\":{},\"detail\":{}}}",
            json_str(id),
            json_str(feature),
            json_str(status),
            json_str(detail)
        ));
    }

    fn check(&mut self, id: &str, feature: &str, ok: bool, detail: String) {
        self.row(id, feature, if ok { "PASS" } else { "FAIL" }, &detail);
    }

    fn meta(&mut self, key: &str, value: &str) {
        self.line(format!(
            "{{\"meta\":{},\"value\":{}}}",
            json_str(key),
            json_str(value)
        ));
    }
}

/// Start a two-node cluster: node 0 (85% of the stake) with `--mldsa-identity
/// key0 --mldsa-identity-next key0_next`, node 1 (15%) with `--mldsa-identity
/// key1`. Node 1 stays under 20% so that, once its blocks are rejected,
/// node 0 alone skips them and finalizes its own (Alpenglow: 80% fast
/// finalization, 60% skip certificate). Restarts a cluster that does not
/// root within a minute (see the module comment).
fn start_two_node_cluster(
    key0: &Arc<MlDsaIdentityKeypair>,
    key0_next: &Arc<MlDsaIdentityKeypair>,
    key1: &Arc<MlDsaIdentityKeypair>,
) -> (LocalCluster, Vec<ValidatorKeys>, u32) {
    use solana_ledger::blockstore_options::BlockstoreCleanupStrategy;
    // --limit-ledger-size equivalent; well above what one run writes, so
    // nothing the checks read is purged.
    let max_shreds = std::env::var("X1_TWO_NODE_MAX_SHREDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(300_000);
    // Slot time = 64 ticks x tick_us. These are debug builds: the ML-DSA
    // code is unoptimized, and a follower must replay the previous leader's
    // last block (and check its slot signature) before its own window
    // starts, or it skips the window (ReplayIsBehind). At 200 ms slots the
    // 15% node led almost no block, so slots default to 64 x 9.375 ms =
    // 600 ms here.
    let tick_us = std::env::var("X1_TWO_NODE_TICK_US")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9_375u64);
    for attempt in 1..=6 {
        let keys: Vec<ValidatorKeys> = (0..2).map(|_| ValidatorKeys::new()).collect();
        let mut validator_configs =
            make_identical_validator_configs(&ValidatorConfig::default_for_test(), 2);
        validator_configs[0].mldsa_identity = Some(key0.clone());
        validator_configs[0].mldsa_identity_next = Some(key0_next.clone());
        validator_configs[1].mldsa_identity = Some(key1.clone());
        for config in &mut validator_configs {
            config.blockstore_cleanup_strategy =
                BlockstoreCleanupStrategy::CountDataShreds(max_shreds);
        }
        let mut config = ClusterConfig {
            validator_configs,
            validator_keys: Some(keys.iter().map(|k| (k.clone(), true)).collect()),
            node_stakes: vec![DEFAULT_NODE_STAKE * 17, DEFAULT_NODE_STAKE * 3],
            poh_config: solana_poh_config::PohConfig::new_sleep(Duration::from_micros(tick_us)),
            mint_lamports: DEFAULT_MINT_LAMPORTS,
            // Every feature active from genesis (the X1 gates and alpenglow)
            // except upstream's slot-time reductions, which would override
            // the genesis slot time below with 200 ms slots.
            deactivated_features: slot_time_features().to_vec(),
            ..ClusterConfig::default()
        };
        let mut cluster = LocalCluster::new(&mut config, SocketAddrSpace::Unspecified);
        let rpc = RpcClient::new_socket_with_commitment(
            cluster.entry_point_info.rpc().unwrap(),
            CommitmentConfig::confirmed(),
        );
        if try_wait_for_root(&rpc, 8, Duration::from_secs(60)).is_some() {
            info!(
                "two-node cluster: {} us ticks, {} ms slots",
                tick_us,
                tick_us * 64 / 1000
            );
            return (cluster, keys, attempt);
        }
        info!("attempt {attempt}: the cluster did not root a slot in 60 s; starting a new one");
        let ledgers: Vec<_> = keys
            .iter()
            .map(|k| cluster.ledger_path(&k.node_keypair.pubkey()))
            .collect();
        cluster.close_preserve_ledgers();
        for ledger in ledgers {
            let _ = std::fs::remove_dir_all(ledger);
        }
    }
    panic!("no two-node cluster rooted a slot in six attempts");
}

/// Upstream's slot-time reduction features (not X1 gates).
fn slot_time_features() -> [Pubkey; 4] {
    [
        agave_feature_set::reduce_slot_time_to_350ms::id(),
        agave_feature_set::reduce_slot_time_to_300ms::id(),
        agave_feature_set::reduce_slot_time_to_250ms::id(),
        agave_feature_set::reduce_slot_time_to_200ms::id(),
    ]
}

/// Rooted slots (as `rpc` sees them) in `[first, last]`, by leader index.
fn rooted_by_leader(
    rpc: &RpcClient,
    nodes: &[Pubkey],
    first: u64,
    last: u64,
) -> HashMap<usize, Vec<u64>> {
    let mut by_node: HashMap<usize, Vec<u64>> = HashMap::new();
    if last < first {
        return by_node;
    }
    let blocks = rpc.get_blocks(first, Some(last)).unwrap();
    let leaders = rpc.get_slot_leaders(first, last - first + 1).unwrap();
    for slot in blocks {
        let leader = leaders[(slot - first) as usize];
        if let Some(n) = nodes.iter().position(|p| *p == leader) {
            by_node.entry(n).or_default().push(slot);
        }
    }
    by_node
}

/// `(last_vote, root_slot, credits)` of `vote` from `getVoteAccounts`, and
/// whether it is listed as current (not delinquent).
fn vote_status(rpc: &RpcClient, vote: &Pubkey) -> Option<(u64, u64, u64, bool)> {
    let accounts = rpc.get_vote_accounts().ok()?;
    let find = |list: &[solana_rpc_client_api::response::RpcVoteAccountInfo], current: bool| {
        list.iter()
            .find(|a| a.vote_pubkey == vote.to_string())
            .map(|a| {
                let credits = a.epoch_credits.last().map_or(0, |c| c.1);
                (a.last_vote, a.root_slot, credits, current)
            })
    };
    find(&accounts.current, true).or_else(|| find(&accounts.delinquent, false))
}

/// What a node's blockstore holds for `slot`, led by `leader`: whether it is
/// rooted / dead / full, its parent, and the slot signature record's public
/// key with the result of verifying it against the slot's entry block id
/// (Alpenglow) re-derived from this blockstore.
struct SlotView {
    rooted: bool,
    dead: bool,
    full: bool,
    parent: Option<u64>,
    record_key: Option<Vec<u8>>,
    record_valid: bool,
}

fn slot_view(blockstore: &Blockstore, slot: u64, leader: &Pubkey) -> SlotView {
    let parent = blockstore
        .meta(slot)
        .ok()
        .flatten()
        .and_then(|m| m.parent_slot);
    let record = blockstore
        .get_slot_component_views_with_shred_info_and_slot_signature(slot, 0, true, true)
        .ok()
        .and_then(|v| v.3)
        .and_then(|(_, payload)| SlotSignatureRecord::decode(&payload).ok());
    let record_valid = record.as_ref().is_some_and(|record| {
        let Ok(shreds) = blockstore.get_data_shreds_for_slot(slot, 0) else {
            return false;
        };
        let Ok(roots) = signed_slot_roots(&shreds, false) else {
            return false;
        };
        let parent = blockstore.get_double_merkle_parent(slot).ok().flatten();
        roots
            .root(SlotRootKind::EntryBlockId, parent)
            .is_some_and(|root| {
                record
                    .verify_signature_with_kind(SlotRootKind::EntryBlockId, slot, leader, &root)
                    .is_ok()
            })
    });
    SlotView {
        rooted: blockstore.is_root(slot),
        dead: blockstore.is_dead(slot),
        full: blockstore.is_full(slot),
        parent,
        record_key: record.map(|r| r.public_key),
        record_valid,
    }
}

/// Compact sequence of the block components of `slot` as stored, e.g.
/// `H E3 F T1 +sig` (header, entry batch of 3 entries, footer, entry batch of
/// 1 tick, trailing ML-DSA slot signature range), for dead-slot diagnostics.
fn components_summary(blockstore: &Blockstore, slot: u64) -> String {
    use solana_entry::block_component::{
        BlockMarkerV1, ParsedBlockComponent, VersionedBlockMarker,
    };
    let (components, full, signature) = match blockstore
        .get_slot_component_views_with_shred_info_and_slot_signature(slot, 0, true, true)
    {
        Ok((components, _, full, signature)) => (components, full, signature),
        Err(err) => return format!("unreadable: {err}"),
    };
    let mut out: Vec<String> = components
        .iter()
        .map(|c| match c {
            ParsedBlockComponent::EntryBatch(entries) => {
                if !entries.is_empty() && entries.iter().all(|e| e.is_tick()) {
                    format!("T{}", entries.len())
                } else {
                    format!("E{}", entries.len())
                }
            }
            ParsedBlockComponent::BlockMarker(VersionedBlockMarker::V1(m)) => match m {
                BlockMarkerV1::BlockHeader(_) => "H".to_string(),
                BlockMarkerV1::BlockFooter(_) => "F".to_string(),
                BlockMarkerV1::UpdateParent(_) => "U".to_string(),
                BlockMarkerV1::GenesisCertificate(_) => "G".to_string(),
            },
        })
        .collect();
    if signature.is_some() {
        out.push("+sig".to_string());
    }
    if !full {
        out.push("(not full)".to_string());
    }
    out.join(" ")
}

/// Dead slots of `blockstore` (node `me`) up to `last`, described.
fn dead_slots(
    blockstore: &Blockstore,
    me: usize,
    nodes: &[Pubkey],
    leaders: &HashMap<u64, Pubkey>,
    last: u64,
) -> Vec<(u64, Option<usize>, String)> {
    blockstore
        .dead_slots_iterator(0)
        .unwrap()
        .filter(|s| *s <= last)
        .map(|slot| {
            let leader = leaders.get(&slot).copied();
            let leader_ix = leader.and_then(|l| nodes.iter().position(|p| *p == l));
            let v = leader.map(|l| slot_view(blockstore, slot, &l));
            let desc = format!(
                "slot {slot} (window index {}) dead on node {me}, led by node {}: {}, parent \
                 {:?}, signature record {}, components [{}]",
                slot % 4,
                leader_ix.map_or("?".to_string(), |n| n.to_string()),
                if v.as_ref().is_some_and(|v| v.full) {
                    "complete block"
                } else {
                    "incomplete block"
                },
                v.as_ref().and_then(|v| v.parent),
                match &v {
                    Some(v) if v.record_valid => "valid",
                    Some(v) if v.record_key.is_some() => "INVALID",
                    _ => "absent",
                },
                components_summary(blockstore, slot)
            );
            info!("cluster-report dead: {desc}");
            (slot, leader_ix, desc)
        })
        .collect()
}

fn short_key(key: &[u8]) -> String {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}..{}", &hex[..8], &hex[hex.len() - 8..])
}

/// G1: every X1 gate and `alpenglow` active (feature accounts), and how
/// many of upstream's slot-time reductions are.
fn cluster_gates_row(checks: &mut Checks, rpc: &RpcClient, slot_time_off: bool) {
    let gates = [
        ("enable_tx_v1", agave_feature_set::enable_tx_v1::id()),
        (
            "enable_x1_tx_v1_fees",
            agave_feature_set::enable_x1_tx_v1_fees::id(),
        ),
        ("enable_tx_v1_8k", agave_feature_set::enable_tx_v1_8k::id()),
        (
            "enable_tx_v1_12k",
            agave_feature_set::enable_tx_v1_12k::id(),
        ),
        (
            "enable_mldsa_precompile",
            agave_feature_set::enable_mldsa_precompile::id(),
        ),
        (
            "enable_mldsa_verify_syscall",
            agave_feature_set::enable_mldsa_verify_syscall::id(),
        ),
        (
            "enable_mldsa_fee_model",
            agave_feature_set::enable_mldsa_fee_model::id(),
        ),
        (
            "enable_mldsa_accounts",
            agave_feature_set::enable_mldsa_accounts::id(),
        ),
        ("enable_mldsa_87", agave_feature_set::enable_mldsa_87::id()),
        (
            "enable_mldsa_identity_binding",
            agave_feature_set::enable_mldsa_identity_binding::id(),
        ),
        (
            "enable_mldsa_identity_anchor",
            agave_feature_set::enable_mldsa_identity_anchor::id(),
        ),
        (
            "enable_mldsa_slot_signatures",
            enable_mldsa_slot_signatures::id(),
        ),
        (
            "validate_fee_vote_transaction_instructions",
            agave_feature_set::validate_fee_vote_transaction_instructions::id(),
        ),
        (
            "enforce_minimum_transaction_fee",
            agave_feature_set::enforce_minimum_transaction_fee::id(),
        ),
        (
            "require_vote_submission_for_fee_exemption",
            agave_feature_set::require_vote_submission_for_fee_exemption::id(),
        ),
        ("alpenglow", alpenglow::id()),
    ];
    let ids: Vec<Pubkey> = gates.iter().map(|(_, id)| *id).collect();
    let accounts = rpc.get_multiple_accounts(&ids).unwrap();
    let inactive: Vec<&str> = gates
        .iter()
        .zip(&accounts)
        .filter(|(_, a)| !a.as_ref().is_some_and(|a| a.data.first() == Some(&1)))
        .map(|((name, _), _)| *name)
        .collect();
    let slot_time_active = rpc
        .get_multiple_accounts(&slot_time_features())
        .unwrap()
        .iter()
        .filter(|a| a.is_some())
        .count();
    checks.check(
        "G1",
        "every X1 gate and alpenglow active from genesis (every node runs the same genesis)",
        inactive.is_empty(),
        format!(
            "{} gates checked via getMultipleAccounts; inactive: {}; upstream slot-time \
             reductions (350..200 ms, not X1 gates): {} of 4 present{}",
            gates.len(),
            if inactive.is_empty() {
                "none".to_string()
            } else {
                inactive.join(", ")
            },
            slot_time_active,
            if slot_time_off {
                " (left off for genesis-defined slots)"
            } else {
                " (on: 200 ms slots)"
            }
        ),
    );
}

/// Wait (at most 5 min) until `leader` has a leader slot at least `margin`
/// slots ahead of the current slot in the current epoch, and the current
/// slot is past the epoch's first slot.
fn wait_for_leader_slot_ahead_in_epoch(rpc: &RpcClient, leader: &Pubkey, margin: u64) {
    let schedule = rpc.get_epoch_schedule().unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let current = rpc
            .get_slot_with_commitment(CommitmentConfig::processed())
            .unwrap();
        let epoch = schedule.get_epoch(current);
        let first = schedule.get_first_slot_in_epoch(epoch);
        let last = schedule.get_last_slot_in_epoch(epoch);
        let from = current + margin;
        if current > first && from <= last {
            let ahead = rpc.get_slot_leaders(from, last - from + 1).unwrap();
            if let Some(i) = ahead.iter().position(|l| l == leader) {
                info!(
                    "slot {current} (epoch {epoch}, {first}..={last}): {leader} leads slot {} \
                     later in this epoch",
                    from + i as u64
                );
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "{leader} has no leader slot {margin} slots ahead in an epoch"
        );
        sleep(Duration::from_millis(400));
    }
}

/// Leader of every slot in `[1, last]`.
fn slot_leaders_map(rpc: &RpcClient, last: u64) -> HashMap<u64, Pubkey> {
    let mut leaders = HashMap::new();
    let mut first = 1;
    while first <= last {
        let n = (last - first + 1).min(4000);
        for (i, leader) in rpc
            .get_slot_leaders(first, n)
            .unwrap()
            .into_iter()
            .enumerate()
        {
            leaders.insert(first + i as u64, leader);
        }
        first += n;
    }
    leaders
}

fn run_two_nodes() {
    agave_logger::setup_with_default(RUST_LOG_FILTER);
    let started = Instant::now();
    let mut checks = Checks::new("two-node", "X1_TWO_NODE_REPORT");
    let key0 = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[21; 32]).unwrap());
    let key0_next = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[22; 32]).unwrap());
    let key1 = Arc::new(MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[23; 32]).unwrap());
    // Node 1's anchor is later rotated to this key, which node 1 never has.
    let key_x = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[24; 32]).unwrap();
    let (mut cluster, keys, attempt) = start_two_node_cluster(&key0, &key0_next, &key1);
    let rpc = RpcClient::new_socket_with_commitment(
        cluster.entry_point_info.rpc().unwrap(),
        CommitmentConfig::confirmed(),
    );
    let nodes: Vec<Pubkey> = keys.iter().map(|k| k.node_keypair.pubkey()).collect();
    let votes: Vec<Pubkey> = keys.iter().map(|k| k.vote_keypair.pubkey()).collect();
    let rpc1 = RpcClient::new_socket_with_commitment(
        cluster.validators[&nodes[1]]
            .info
            .contact_info
            .rpc()
            .unwrap(),
        CommitmentConfig::confirmed(),
    );
    checks.meta("node0", &nodes[0].to_string());
    checks.meta("node1", &nodes[1].to_string());
    checks.meta("cluster_attempt", &attempt.to_string());
    let finalized = |rpc: &RpcClient| {
        rpc.get_slot_with_commitment(CommitmentConfig::finalized())
            .unwrap_or(0)
    };

    cluster_gates_row(&mut checks, &rpc, true);

    // Phase 1 (unanchored): both nodes lead rooted slots; node 1 follows.
    let mut root = wait_for_root(&rpc, 24, Duration::from_secs(180));
    let deadline = Instant::now() + Duration::from_secs(240);
    let rooted0 = loop {
        let by = rooted_by_leader(&rpc, &nodes, 1, root);
        if by.contains_key(&0) && by.contains_key(&1) || Instant::now() > deadline {
            break by;
        }
        root = wait_for_root(&rpc, root + 8, Duration::from_secs(120));
    };
    let f1a = finalized(&rpc1);
    sleep(Duration::from_secs(4));
    let f1b = finalized(&rpc1);
    let count = |m: &HashMap<usize, Vec<u64>>, n: usize| m.get(&n).map_or(0, Vec::len);
    checks.check(
        "C1",
        "two-node cluster finalizes under Alpenglow; both nodes lead rooted slots",
        count(&rooted0, 0) > 0 && count(&rooted0, 1) > 0 && f1b > f1a,
        format!(
            "cluster attempt {attempt}; finalized root {root} (node 0 RPC); rooted slots led by \
             node 0: {}, node 1: {}; node 1's own RPC finalized {f1a} -> {f1b} in 4 s; stakes 85% \
             / 15%",
            count(&rooted0, 0),
            count(&rooted0, 1)
        ),
    );

    // Anchors: node 0 -> key0, node 1 -> key1 (the keys they run with).
    let a0 = set_anchor(
        &rpc,
        &keys[0].node_keypair,
        &keys[0].vote_keypair,
        &votes[0],
        &key0,
    );
    let a1 = set_anchor(
        &rpc,
        &keys[1].node_keypair,
        &keys[1].vote_keypair,
        &votes[1],
        &key1,
    );
    let rec0 =
        AnchorRecord::for_identity(&rpc.get_account(&votes[0]).unwrap().data, &nodes[0]).unwrap();
    let rec1 =
        AnchorRecord::for_identity(&rpc.get_account(&votes[1]).unwrap().data, &nodes[1]).unwrap();
    checks.check(
        "A1",
        "both nodes anchor the ML-DSA-87 key they run with",
        rec0.anchored_slot == a0
            && rec1.anchored_slot == a1
            && rec0.sequence == 1
            && rec1.sequence == 1,
        format!(
            "node 0 anchored in slot {a0} (key {}), node 1 in slot {a1} (key {}); sequence 1 each",
            short_key(key0.public_key()),
            short_key(key1.public_key())
        ),
    );
    let anchored = a0.max(a1);
    let votes_before = (vote_status(&rpc, &votes[0]), vote_status(&rpc, &votes[1]));

    // Phase 2: both nodes lead rooted slots after both anchors (enforced).
    let mut root = wait_for_root(&rpc, anchored + 16, Duration::from_secs(180));
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        let by = rooted_by_leader(&rpc, &nodes, anchored + 2, root);
        if count(&by, 0) >= 4 && count(&by, 1) >= 2 || Instant::now() > deadline {
            break;
        }
        root = wait_for_root(&rpc, root + 8, Duration::from_secs(120));
    }

    // Rotation of node 0: key0 -> key0_next (node 0 runs with both).
    let r0 = rotate_anchor(
        &rpc,
        &keys[0].node_keypair,
        &keys[0].vote_keypair,
        &votes[0],
        &key0,
        &key0_next,
    );
    let rec0 =
        AnchorRecord::for_identity(&rpc.get_account(&votes[0]).unwrap().data, &nodes[0]).unwrap();
    let mut root = wait_for_root(&rpc, r0 + 24, Duration::from_secs(180));
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let by = rooted_by_leader(&rpc, &nodes, r0 + 2, root);
        if count(&by, 0) >= 4 && count(&by, 1) >= 1 || Instant::now() > deadline {
            break;
        }
        root = wait_for_root(&rpc, root + 8, Duration::from_secs(120));
    }
    let votes_after = (vote_status(&rpc, &votes[0]), vote_status(&rpc, &votes[1]));
    let advanced = |before: Option<(u64, u64, u64, bool)>, after: Option<(u64, u64, u64, bool)>| matches!((before, after), (Some(b), Some(a)) if a.0 > b.0 && a.2 > b.2 && a.3);
    checks.check(
        "C2",
        "both nodes' votes recorded on chain (Alpenglow vote rewards: last vote and credits \
         advance, listed current)",
        advanced(votes_before.0, votes_after.0) && advanced(votes_before.1, votes_after.1),
        format!(
            "getVoteAccounts (last_vote, root_slot, credits, current): node 0 {:?} -> {:?}; node \
             1 {:?} -> {:?}",
            votes_before.0, votes_after.0, votes_before.1, votes_after.1
        ),
    );

    // Fault: rotate node 1's anchor to key_x, which node 1 does not have:
    // from the next block on its leader slots carry no valid signature (the
    // leader has no anchored key to sign with and omits the record), and
    // node 0 must reject them.
    let r1 = rotate_anchor(
        &rpc,
        &keys[1].node_keypair,
        &keys[1].vote_keypair,
        &votes[1],
        &key1,
        &key_x,
    );
    let rec1 =
        AnchorRecord::for_identity(&rpc.get_account(&votes[1]).unwrap().data, &nodes[1]).unwrap();
    checks.meta("fault_slot", &r1.to_string());
    let f1_fault = finalized(&rpc1);
    let mut root = wait_for_root(&rpc, r1 + 40, Duration::from_secs(240));
    let deadline = Instant::now() + Duration::from_secs(300);
    let node1_scheduled = loop {
        let leaders = rpc.get_slot_leaders(r1 + 1, root - r1).unwrap();
        let scheduled: Vec<u64> = leaders
            .iter()
            .enumerate()
            .filter(|(_, l)| **l == nodes[1])
            .map(|(i, _)| r1 + 1 + i as u64)
            .collect();
        if scheduled.len() >= 8 || Instant::now() > deadline {
            break scheduled;
        }
        root = wait_for_root(&rpc, root + 8, Duration::from_secs(120));
    };
    // Let the last scheduled window be replayed and judged.
    let root = wait_for_root(&rpc, root + 12, Duration::from_secs(120));
    let f1_end = finalized(&rpc1);
    let rooted_all = rooted_by_leader(&rpc, &nodes, 1, root);
    let mut leaders: HashMap<u64, Pubkey> = HashMap::new();
    let mut first = 1;
    while first <= root {
        let n = (root - first + 1).min(4000);
        for (i, leader) in rpc
            .get_slot_leaders(first, n)
            .unwrap()
            .into_iter()
            .enumerate()
        {
            leaders.insert(first + i as u64, leader);
        }
        first += n;
    }
    info!(
        "two-node: final root {root}; node 1 scheduled after its fault rotation: \
         {node1_scheduled:?}"
    );
    checks.meta("final_root", &root.to_string());

    // Inspect both blockstores.
    let ledger0 = cluster.ledger_path(&nodes[0]);
    let ledger1 = cluster.ledger_path(&nodes[1]);
    cluster.close_preserve_ledgers();
    let bs0 = Blockstore::open(&ledger0).unwrap();
    let bs1 = Blockstore::open(&ledger1).unwrap();
    let node0_rooted: Vec<u64> = rooted_all.get(&0).cloned().unwrap_or_default();
    let node1_rooted: Vec<u64> = rooted_all.get(&1).cloned().unwrap_or_default();

    // Every dead slot on both nodes, described (window index, leader,
    // signature record, component sequence).
    let dead0 = dead_slots(&bs0, 0, &nodes, &leaders, root);
    let dead1 = dead_slots(&bs1, 1, &nodes, &leaders, root);
    // A complete dead block of the other node with no valid signature
    // record is an ML-DSA rejection (missing or invalid); a complete dead
    // block with a valid record died for another reason (H1). Incomplete
    // dead blocks (a leader that abandoned its window after its first
    // shreds) are listed, not judged. two-node-report.sh also counts the
    // replay log's rejections by leader and reason.
    let mldsa_rejected =
        |dead: &[(u64, Option<usize>, String)], leader: usize, from: u64, to: u64| {
            dead.iter()
                .filter(|(s, l, d)| {
                    *l == Some(leader)
                        && *s > from
                        && *s <= to
                        && d.contains("complete block")
                        && !d.contains("incomplete block")
                        && !d.contains("signature record valid")
                })
                .map(|(s, _, _)| *s)
                .collect::<Vec<u64>>()
        };

    // R1: node 1 replayed node 0's anchored blocks: rooted on node 1 with a
    // valid record by the anchored key over the entry block id; no block of
    // node 0 rejected on node 1 for its slot signature. Bounded by node 1's
    // own finalized slot when sampled (the newest roots may not have reached
    // it when the cluster stopped).
    let node0_checked: Vec<u64> = node0_rooted
        .iter()
        .copied()
        .filter(|s| *s > a0 && *s <= f1_end)
        .collect();
    let mut r1_ok = 0;
    let mut r1_bad = vec![];
    for slot in &node0_checked {
        let v = slot_view(&bs1, *slot, &nodes[0]);
        if v.rooted && !v.dead && v.record_valid {
            r1_ok += 1;
        } else {
            r1_bad.push(*slot);
        }
    }
    let r1_rejected = mldsa_rejected(&dead1, 0, a0, root);
    checks.check(
        "R1",
        "node 1 replays node 0's anchored blocks: every one rooted with a valid ML-DSA slot \
         signature, 0 invalid / 0 rejected for the slot signature",
        r1_ok > 0 && r1_bad.is_empty() && r1_rejected.is_empty(),
        format!(
            "node 0 slots rooted after its anchor ({a0}) up to node 1's finalized {f1_end}: {}; \
             on node 1's blockstore rooted + signature verified against the entry block id: \
             {r1_ok}; not: {r1_bad:?}; node 0 blocks dead on node 1 without a valid signature \
             record: {r1_rejected:?}",
            node0_checked.len()
        ),
    );

    // R2: node 0 replayed node 1's anchored blocks (before the fault).
    let mut r2_ok = 0;
    let mut r2_bad = vec![];
    for slot in node1_rooted.iter().filter(|s| **s > a1 && **s <= r1) {
        let v = slot_view(&bs0, *slot, &nodes[1]);
        if v.rooted
            && !v.dead
            && v.record_valid
            && v.record_key.as_deref() == Some(key1.public_key())
        {
            r2_ok += 1;
        } else {
            r2_bad.push(*slot);
        }
    }
    // Blocks built on the fault rotation block (parent >= r1) are F1's; the
    // slot after r1 may still be built on an earlier parent.
    let r2_rejected = mldsa_rejected(&dead0, 1, a1, r1);
    checks.check(
        "R2",
        "node 0 replays node 1's anchored blocks: every one rooted with a valid ML-DSA slot \
         signature, 0 invalid / 0 rejected for the slot signature",
        r2_ok > 0 && r2_bad.is_empty() && r2_rejected.is_empty(),
        format!(
            "node 1 slots between its anchor ({a1}) and its fault rotation ({r1}) rooted: {}; on \
             node 0's blockstore rooted + verified with key1: {r2_ok}; not: {r2_bad:?}; node 1 \
             blocks up to {r1} dead on node 0 without a valid signature record: {r2_rejected:?}",
            node1_rooted
                .iter()
                .filter(|s| **s > a1 && **s <= r1)
                .count()
        ),
    );

    // H1: no honest block marked dead for any other reason either (node 1's
    // blocks after its fault rotation excluded: F1).
    let other_dead: Vec<&String> = dead0
        .iter()
        .filter(|(s, l, _)| !(*l == Some(1) && *s > r1))
        .chain(dead1.iter())
        .filter(|(_, _, d)| d.contains("signature record valid") && !d.contains("incomplete block"))
        .map(|(_, _, d)| d)
        .collect();
    checks.check(
        "H1",
        "no complete, correctly signed block marked dead on its peer (cluster health)",
        other_dead.is_empty(),
        format!(
            "{} complete block(s) with a valid slot signature dead on the peer{}{}",
            other_dead.len(),
            if other_dead.is_empty() { "" } else { ": " },
            other_dead
                .iter()
                .map(|d| d.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        ),
    );

    // K1: node 0's rotation key0 -> key0_next, seen from node 1: slots built
    // on the rotation block or later (parent >= r0) signed with key0_next,
    // earlier anchored slots with key0; all rooted and valid on node 1.
    let (mut old_ok, mut new_ok, mut wrong) = (0, 0, vec![]);
    let mut first_new: Option<(u64, u64)> = None;
    for slot in &node0_checked {
        let v = slot_view(&bs1, *slot, &nodes[0]);
        let Some(parent) = v.parent else {
            wrong.push(*slot);
            continue;
        };
        let want: &[u8] = if parent >= r0 {
            key0_next.public_key()
        } else {
            key0.public_key()
        };
        if v.record_valid && v.rooted && v.record_key.as_deref() == Some(want) {
            if parent >= r0 {
                new_ok += 1;
                if first_new.is_none_or(|(s, _)| *slot < s) {
                    first_new = Some((*slot, parent));
                }
            } else {
                old_ok += 1;
            }
        } else {
            wrong.push(*slot);
        }
    }
    checks.check(
        "K1",
        "anchor rotation K1 -> K2 on node 0: the peer accepts its blocks signed with K2 from the \
         block after the rotation's block (one-block switch)",
        rec0.sequence == 2
            && rec0.anchored_slot == a0
            && old_ok > 0
            && new_ok > 0
            && wrong.is_empty(),
        format!(
            "rotated in slot {r0} (record sequence {}, anchored slot kept {}); node 0 rooted \
             slots on node 1: {old_ok} signed with K1 {} (parent < {r0}), {new_ok} with K2 {} \
             (parent >= {r0}), first K2 slot {:?} (slot, parent); wrong key / invalid / not \
             rooted: {wrong:?}",
            rec0.sequence,
            rec0.anchored_slot,
            short_key(key0.public_key()),
            short_key(key0_next.public_key()),
            first_new
        ),
    );

    // F1: node 1's slots built on its fault rotation block or later carry no
    // valid signature and are rejected (dead) by node 0; none is rooted.
    let mut enforced = vec![];
    let mut not_dead = vec![];
    let mut with_record = vec![];
    for slot in &node1_scheduled {
        let v0 = slot_view(&bs0, *slot, &nodes[1]);
        let Some(parent) = v0.parent else { continue };
        if !v0.full || parent < r1 || !bs0.is_root(parent) {
            continue;
        }
        enforced.push(*slot);
        if !v0.dead {
            not_dead.push(*slot);
        }
        if slot_view(&bs1, *slot, &nodes[1]).record_key.is_some() {
            with_record.push(*slot);
        }
    }
    let node1_rooted_after: Vec<u64> = node1_rooted.iter().copied().filter(|s| *s > r1).collect();
    checks.check(
        "F1",
        "anchored leader without a valid slot signature: the peer rejects its blocks (dead), none \
         rooted",
        rec1.sequence == 2
            && !enforced.is_empty()
            && not_dead.is_empty()
            && node1_rooted_after.is_empty(),
        format!(
            "node 1's anchor rotated to a key it does not run with in slot {r1}; node 1 scheduled \
             after it: {} slots; full on node 0 with parent >= {r1}: {enforced:?}; dead on node \
             0: {} (not dead: {not_dead:?}); node 1 slots rooted after {r1}: \
             {node1_rooted_after:?}; those blocks as node 1 stored them carry a signature record: \
             {with_record:?} (the leader omits it: missing signature)",
            node1_scheduled.len(),
            enforced.len() - not_dead.len()
        ),
    );
    let node0_after: usize = node0_rooted.iter().filter(|s| **s > r1).count();
    checks.check(
        "F2",
        "cluster keeps finalizing on node 0's blocks while node 1's are rejected; node 1 follows",
        node0_after > 0 && f1_end > f1_fault,
        format!(
            "node 0 slots rooted after {r1}: {node0_after}; final root {root}; node 1's RPC \
             finalized {f1_fault} -> {f1_end}"
        ),
    );
    checks.row(
        "K2",
        "blocks signed with the OLD key after the switch rejected (live)",
        "SKIP",
        "cannot be produced live without a new fault switch: a leader signs only with a key \
         anchored for the slot (select_slot_signing_key) and otherwise omits the record, which F1 \
         shows rejected as missing; a record by another key is covered by the ledger replay unit \
         test test_process_blockstore_mldsa_slot_signature::on_anchored_other_key \
         (two-node-report.sh runs it as a supporting row)",
    );
    checks.meta("elapsed_s", &started.elapsed().as_secs().to_string());
    drop(bs0);
    drop(bs1);
    for ledger in [ledger0, ledger1] {
        let _ = std::fs::remove_dir_all(ledger);
    }
    assert!(checks.failed.is_empty(), "failed: {:?}", checks.failed);
}

/// Two nodes, every gate on: mutual replay of anchored signed blocks, node
/// 0's key rotation with the one-block switch, node 1 faulted (its anchor
/// rotated away from the key it runs with) and its blocks rejected.
#[test]
#[serial]
fn test_mldsa_slot_signatures_two_nodes() {
    run_two_nodes();
}

// ---------------------------------------------------------------------------
// Three-node report rows (mldsa-tests/two-node-report.sh --nodes 3), decided
// from the state `run` collected and every node's blockstore.
// ---------------------------------------------------------------------------

type VoteStatus = Option<(u64, u64, u64, bool)>;

struct ThreeNodeRun<'a> {
    nodes: &'a [Pubkey],
    id_keys: &'a [Arc<MlDsaIdentityKeypair>],
    next_key: &'a Arc<MlDsaIdentityKeypair>,
    blockstores: &'a [Blockstore],
    anchor_slots: &'a [u64],
    rotated: u64,
    root: u64,
    /// Node 0's anchor record after its rotation: (sequence, anchored slot).
    rotation_record: (u64, u64),
    votes_before: &'a [VoteStatus],
    votes_after: &'a [VoteStatus],
    /// Each node's own finalized slot (its RPC) when the cluster stopped.
    finalized_end: &'a [u64],
    rooted_all: &'a HashMap<usize, Vec<u64>>,
    leaders: &'a HashMap<u64, Pubkey>,
    node2_scheduled: &'a [u64],
    epoch_schedule: &'a solana_epoch_schedule::EpochSchedule,
    anchor_epoch: u64,
}

fn three_node_rows(checks: &mut Checks, r: &ThreeNodeRun) {
    let rooted = |n: usize| r.rooted_all.get(&n).cloned().unwrap_or_default();
    let peers = |n: usize| (0..3).filter(move |p| *p != n);
    let (a0, a1, a2) = (r.anchor_slots[0], r.anchor_slots[1], r.anchor_slots[2]);

    // C2: every vote account's last vote and credits advance; listed current.
    let advanced = |before: VoteStatus, after: VoteStatus| matches!((before, after), (Some(b), Some(a)) if a.0 > b.0 && a.2 > b.2 && a.3);
    checks.check(
        "C2",
        "all three nodes' votes recorded on chain (Alpenglow vote rewards: last vote and credits \
         advance, listed current)",
        (0..3).all(|n| advanced(r.votes_before[n], r.votes_after[n])),
        format!(
            "getVoteAccounts (last_vote, root_slot, credits, current), after the anchors -> at \
             the end: node 0 {:?} -> {:?}; node 1 {:?} -> {:?}; node 2 {:?} -> {:?}",
            r.votes_before[0],
            r.votes_after[0],
            r.votes_before[1],
            r.votes_after[1],
            r.votes_before[2],
            r.votes_after[2]
        ),
    );

    // Every dead slot on every node, described.
    let dead: Vec<Vec<(u64, Option<usize>, String)>> = r
        .blockstores
        .iter()
        .enumerate()
        .map(|(me, bs)| dead_slots(bs, me, r.nodes, r.leaders, r.root))
        .collect();
    // Complete dead blocks of `leader` on `peer` in (from, to] without a
    // valid signature record: ML-DSA rejections (see run_two_nodes).
    let mldsa_rejected = |peer: usize, leader: usize, from: u64, to: u64| {
        dead[peer]
            .iter()
            .filter(|(s, l, d)| {
                *l == Some(leader)
                    && *s > from
                    && *s <= to
                    && d.contains("complete block")
                    && !d.contains("incomplete block")
                    && !d.contains("signature record valid")
            })
            .map(|(s, _, _)| *s)
            .collect::<Vec<u64>>()
    };

    // R1 / R2: the anchored, signing nodes' blocks on both peers: rooted,
    // a valid record over the entry block id, none rejected. Bounded by
    // each peer's own finalized slot when the cluster stopped.
    for (id, n, anchor) in [("R1", 0usize, a0), ("R2", 1usize, a1)] {
        let mut ok = true;
        let mut parts = vec![];
        for p in peers(n) {
            let slots: Vec<u64> = rooted(n)
                .into_iter()
                .filter(|s| *s > anchor && *s <= r.finalized_end[p])
                .collect();
            let bad: Vec<u64> = slots
                .iter()
                .copied()
                .filter(|s| {
                    let v = slot_view(&r.blockstores[p], *s, &r.nodes[n]);
                    !(v.rooted && !v.dead && v.record_valid)
                })
                .collect();
            let rejected = mldsa_rejected(p, n, anchor, r.root);
            ok &= !slots.is_empty() && bad.is_empty() && rejected.is_empty();
            parts.push(format!(
                "on node {p} (finalized {}): {} rooted + verified, not: {bad:?}, dead without a \
                 valid record: {rejected:?}",
                r.finalized_end[p],
                slots.len() - bad.len()
            ));
        }
        checks.check(
            id,
            &format!(
                "both peers replay node {n}'s anchored blocks: every one rooted with a valid \
                 ML-DSA slot signature, 0 invalid / 0 rejected for the slot signature"
            ),
            ok,
            format!(
                "node {n} slots rooted after its anchor ({anchor}): {}; {}",
                rooted(n).iter().filter(|s| **s > anchor).count(),
                parts.join("; ")
            ),
        );
    }

    // R3: node 2 (no ML-DSA key) before its anchor: unsigned blocks rooted
    // on both peers (an unanchored leader need not sign).
    let node2_before: Vec<u64> = rooted(2).into_iter().filter(|s| *s < a2).collect();
    let mut r3_bad = vec![];
    for p in peers(2) {
        for s in node2_before.iter().filter(|s| **s <= r.finalized_end[p]) {
            let v = slot_view(&r.blockstores[p], *s, &r.nodes[2]);
            if !v.rooted || v.dead || v.record_key.is_some() {
                r3_bad.push((p, *s));
            }
        }
    }
    checks.check(
        "R3",
        "unanchored leader (node 2, no ML-DSA key): its unsigned blocks before its anchor are \
         rooted on both peers",
        !node2_before.is_empty() && r3_bad.is_empty(),
        format!(
            "node 2 slots rooted before its anchor ({a2}): {node2_before:?}; on nodes 0 and 1 \
             rooted, not dead, no signature record, except (node, slot): {r3_bad:?}"
        ),
    );

    // H1: no complete, validly signed block dead on any node.
    let other_dead: Vec<&String> = dead
        .iter()
        .flatten()
        .filter(|(_, _, d)| d.contains("signature record valid") && !d.contains("incomplete block"))
        .map(|(_, _, d)| d)
        .collect();
    checks.check(
        "H1",
        "no complete, correctly signed block marked dead on a peer (cluster health; the \
         EntryBatchAfterBlockFooter race fixed in bd572be3a7)",
        other_dead.is_empty(),
        format!(
            "{} complete block(s) with a valid slot signature dead on a peer{}{}; dead slots on \
             nodes 0 / 1 / 2 in all: {} / {} / {} (listed in the report)",
            other_dead.len(),
            if other_dead.is_empty() { "" } else { ": " },
            other_dead
                .iter()
                .map(|d| d.as_str())
                .collect::<Vec<_>>()
                .join("; "),
            dead[0].len(),
            dead[1].len(),
            dead[2].len()
        ),
    );

    // K1: node 0's rotation K1 -> K2 seen from both peers.
    let (mut old_ok, mut new_ok, mut wrong) = (0, 0, vec![]);
    let mut first_new: Option<(u64, u64)> = None;
    for p in peers(0) {
        for slot in rooted(0)
            .into_iter()
            .filter(|s| *s > a0 && *s <= r.finalized_end[p])
        {
            let v = slot_view(&r.blockstores[p], slot, &r.nodes[0]);
            let Some(parent) = v.parent else {
                wrong.push((p, slot));
                continue;
            };
            let new = parent >= r.rotated;
            let want: &[u8] = if new {
                r.next_key.public_key()
            } else {
                r.id_keys[0].public_key()
            };
            if v.rooted && v.record_valid && v.record_key.as_deref() == Some(want) {
                if new {
                    new_ok += 1;
                    if first_new.is_none_or(|(s, _)| slot < s) {
                        first_new = Some((slot, parent));
                    }
                } else {
                    old_ok += 1;
                }
            } else {
                wrong.push((p, slot));
            }
        }
    }
    checks.check(
        "K1",
        "anchor rotation K1 -> K2 on node 0: both peers accept its blocks signed with K2 from the \
         block after the rotation's block (one-block switch)",
        r.rotation_record == (2, a0) && old_ok > 0 && new_ok > 0 && wrong.is_empty(),
        format!(
            "rotated in slot {} (record sequence, anchored slot {:?}); node 0 rooted slots \
             checked on nodes 1 and 2: {old_ok} signed with K1 {} (parent < {}), {new_ok} with K2 \
             (ML-DSA-44) {} (parent >= {}), first K2 slot {:?} (slot, parent); wrong key / \
             invalid / not rooted (node, slot): {wrong:?}",
            r.rotated,
            r.rotation_record,
            short_key(r.id_keys[0].public_key()),
            r.rotated,
            short_key(r.next_key.public_key()),
            r.rotated,
            first_new
        ),
    );

    // F1: node 2 anchored to a key it does not have: its slots built on the
    // anchor block or later carry no signature and are dead on both peers.
    let mut enforced: Vec<(usize, u64)> = vec![];
    let mut not_dead = vec![];
    for slot in r.node2_scheduled {
        for p in peers(2) {
            let bs = &r.blockstores[p];
            let v = slot_view(bs, *slot, &r.nodes[2]);
            let Some(parent) = v.parent else { continue };
            if !v.full || parent < a2 || !bs.is_root(parent) {
                continue;
            }
            enforced.push((p, *slot));
            if !v.dead {
                not_dead.push((p, *slot));
            }
        }
    }
    let with_record: Vec<u64> = r
        .node2_scheduled
        .iter()
        .copied()
        .filter(|s| {
            slot_view(&r.blockstores[2], *s, &r.nodes[2])
                .record_key
                .is_some()
        })
        .collect();
    let rooted_after: Vec<u64> = rooted(2).into_iter().filter(|s| *s > a2).collect();
    let first_epoch = enforced
        .iter()
        .map(|(_, s)| *s)
        .min()
        .map(|s| r.epoch_schedule.get_epoch(s));
    checks.check(
        "F1",
        "anchored leader without a valid slot signature (node 2): both peers reject its blocks \
         (dead), none rooted, from the block after its anchor, in the anchor's epoch",
        !enforced.is_empty()
            && not_dead.is_empty()
            && rooted_after.is_empty()
            && with_record.is_empty()
            && first_epoch == Some(r.anchor_epoch),
        format!(
            "node 2 anchored in slot {a2} (epoch {}); node 2 scheduled after the anchors: {} \
             slots; full on a peer with parent >= {a2} (node, slot): {enforced:?}; not dead: \
             {not_dead:?}; first enforced slot's epoch {first_epoch:?}; node 2 slots rooted after \
             {a2}: {rooted_after:?}; node 2's own copies carrying a signature record: \
             {with_record:?} (it has no key: missing signature)",
            r.anchor_epoch,
            r.node2_scheduled.len()
        ),
    );
    let after = |n: usize| rooted(n).into_iter().filter(|s| *s > a2).count();
    checks.check(
        "F2",
        "cluster keeps finalizing on nodes 0 and 1 while node 2's blocks are rejected; node 2 \
         follows",
        after(0) > 0 && after(1) > 0 && r.finalized_end.iter().all(|f| *f > a2),
        format!(
            "slots rooted after {a2}: node 0 {}, node 1 {}, node 2 {}; final root {}; each node's \
             finalized slot at the end: {:?}",
            after(0),
            after(1),
            after(2),
            r.root,
            r.finalized_end
        ),
    );
    checks.row(
        "K2",
        "blocks signed with the OLD key after the switch rejected (live)",
        "SKIP",
        "cannot be produced live without a new fault switch: a leader signs only with a key \
         anchored for the slot (select_slot_signing_key) and otherwise omits the record, which F1 \
         shows rejected as missing; a record by another key is covered by the ledger replay unit \
         test test_process_blockstore_mldsa_slot_signature::on_anchored_other_key (supporting row \
         U1)",
    );
}
