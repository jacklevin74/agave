# Gap 6: shreds are Ed25519 at ingest; ML-DSA only at replay

Status: **steps 1 and 2 implemented.**
* Step 1 (§6): an Ed25519-only conflict no longer kills an anchored leader's slot at shred insertion; ML-DSA
  equivocation proofs come from replay. Gate `enable_mldsa_shred_equivocation_proofs`
  (`ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4`), opt-in.
* Step 2 (§7, phase 3, reworked in phase 4): every FEC set's ML-DSA signature, sent on the shred path and checked
  at ingest before retransmit and insertion. Gate
  `enable_mldsa_fec_signatures` (`GCdSzhd1UpJp1UXbv8bdGbxwN3gv12hSyo9RPPQTpKvt`), opt-in.

## 1. What is open

* **Ingest.** Every FEC set is Ed25519-signed by the leader over its merkle root (`ledger/src/shred/merkle.rs:1357`).
  `turbine/src/sigverify_shreds.rs:149` checks only that signature, then retransmits at once (`:373`).
* **ML-DSA.** The per-slot ML-DSA signature (trailing FEC set) is checked only at replay, once the slot is full
  (`blockstore_processor.rs:1637`).
* **What a quantum attacker who forges the leader's Ed25519 signature can do:**
  1. **forge whole blocks for unanchored leaders.** This is fixed by gap 4 (anchoring mandatory);
  2. **send a conflicting FEC set for an anchored leader.** It passes sigverify, is retransmitted down the tree, and
     wins the first-shred race in blockstore on the nodes it reaches first;
  3. **kill the slot with one shred.** Under Alpenglow a detected duplicate marks the slot dead locally
     (`core/src/window_service.rs:123-128` → `blockstore.rs:5690`), with no ML-DSA check.

For anchored leaders this is a **liveness** attack. The forged block fails replay (no valid ML-DSA record over its
root). It is still costly: the node retransmits and executes it, and the honest block may be unrecoverable locally.

## 2. Sizes

| item | bytes |
|---|---|
| shred payload | ≤ 1,228 B (packet 1,232 B) |
| Ed25519 signature per FEC set | 64 B (in every shred of the set) |
| ML-DSA-44 / -87 signature | 2,420 / 4,627 B |
| slot signature record (trailing set) | 3,776 B (ML-DSA-44) / 7,263 B (ML-DSA-87) |
| FEC sets per full slot (32k data shreds / 32) | ~ 1,000 |

* **Per-FEC-set ML-DSA** in every shred (like Ed25519 today) is impossible: the signature is larger than the shred.
* **One ML-DSA signature per FEC set** carried in extra shreds costs about 2–4 extra shreds per 32-shred set (+6–12 %)
  plus about 1,000 ML-DSA signs per slot at the leader. ML-DSA-44 signing takes ~ 0.1–0.3 ms, so 0.1–0.3 s per slot
  per core. That is too slow for a 400 ms slot without parallel signing.

## 3. Options

| option | ingest security | cost | assessment |
|---|---|---|---|
| A. ML-DSA per FEC set | full | +6–12 % shreds, ~1,000 signs/slot | too heavy now |
| B. ML-DSA every k FEC sets ("checkpoints" in the chain) | a forged set is detected within k sets | +k⁻¹ of A | good middle ground: chained merkle roots let one signature cover the k sets before it |
| C. Stream signature: sign the *first* FEC set's root with ML-DSA and a hash chain of the next roots (TESLA-like) | ingest can verify each set on arrival | needs roots to be known in advance (not possible while the block is being produced) | not applicable to streaming production |
| **D. Keep ingest Ed25519, but stop letting Ed25519-only evidence kill slots** (chosen first step) | ingest unchanged; equivocation needs ML-DSA proof | none on the wire | removes the one-shred kill; repair by certified block id recovers the honest block |
| E. Signed trailing record first (move the slot signature to the front) | n/a | — | impossible: the root is known only at the end |

## 4. Plan

**Step 1 (implemented, gate `enable_mldsa_shred_equivocation_proofs`; see §6):**

* `MlDsaEquivocationProof`: two `SlotRootSignature`s by the leader for one slot over different signed payloads, both
  valid under a key that opens the leader's on-chain anchor. An honest leader signs one root per slot, and nobody else
  can sign, so this is PQ-sound evidence (9.4 KB at ML-DSA-87; gossiped in chunks or served over repair).
* `duplicate_decision(gate, leader_anchored, mldsa_proof)`: for an anchored leader an Ed25519-only conflict no longer
  marks the slot dead (`KeepAsSuspect`). Only an ML-DSA proof does. Unanchored leaders keep the upstream rule.
* **Wiring (as planned; §6 has what landed):**
  * `window_service.rs:123-128` calls `duplicate_decision` with `leader_identity_anchors(parent bank)`;
  * blockstore keeps the conflicting shred as a suspect (the existing duplicate column) instead of marking the slot
    dead;
  * replay runs on the first version; if that fails the ML-DSA check, the node repairs by the **certified block id**
    (Alpenglow block-id repair, `serve_repair.rs:316-380`).

**Step 2 (implemented, §7):** option A/B without a shred wire-format change. The leader signs every FEC set root and
sends the signature next to the shreds, on the shred path: separate packets down the FEC set's turbine trees, outside
the Votor budget. Nodes hold a signing leader's FEC set until its signature is verified. A verified root also covers
the FEC sets before it through the chained merkle roots (option B's coverage, for sets whose signature was lost).

## 5. Feature gates

* `enable_mldsa_shred_equivocation_proofs`: step 1 (equivocation rule). Requires gap 4 (`require_mldsa_identity_anchor`)
  so every leader is anchored.
* `enable_mldsa_fec_signatures`: step 2 (per-FEC-set ML-DSA signatures at ingest). Independent of step 1.

## 6. Implementation (phase 2, step 1)

`solana_ledger::mldsa_shred_guard::MlDsaShredGuard`, one per blockstore (`Blockstore::mldsa_shred_guard`), in memory.

* **Root.** The window service's insert thread moves it to the root bank once per batch (`set_root`):
  * it reads the gate and the node identities with an active identity anchor (earliest anchored vote account, as
    replay picks it);
  * it prunes evidence below the root.
* **Insertion.** `keeps_alive(slot)` is true under the gate for a slot past the root whose leader (`LeaderScheduleCache`,
  root bank) is anchored, while no ML-DSA proof is held for the slot. Then none of these marks the slot dead:
  * `Blockstore::mark_slot_dead_if_not_full` (invalid or conflicting data / coding shred, bad erasure config);
  * `mark_slot_dead_if_not_full_before_batch` (failed recovery checks);
  * `set_dead_slot_if_duplicate_and_not_full` (the window service's duplicate check).

  Unchanged:
  * the duplicate proof is still stored (and pushed to gossip where upstream does);
  * the first shreds stay;
  * replay's own `set_dead_slot` on a failed block;
  * block-id repair;
  * the parent-marker rule (`mark_invalid_parent_info_dead`, kept for determinism).
* **Proofs.** `check_mldsa_slot_signature` (replay) passes every verified slot signature of an anchored leader to
  `observe`.
  * A second signature over another root of the same slot completes an `MlDsaEquivocationProof`. The proof is
    re-verified against the anchored key and stored; a `x1_mldsa_equivocation_proof` datapoint is emitted.
  * From then on `keeps_alive` is false for the slot (the upstream rule applies).
  * A signature by another key never completes a proof. A forger cannot frame the leader.
* **Ingest / retransmit.** Ingest stays Ed25519 (option D). A shred carries no ML-DSA signature, and the slot
  signature covers the root of the whole block, known only at its end. So there is no per-shred ML-DSA check at ingest,
  and nothing to stop retransmitting in this step. Dropping unverified shreds before retransmit is step 2
  (checkpointed per-FEC-set signatures). It needs a shred wire-format change and its own gate.
* **Suspect slots and block-id repair** (review 2 M1).
  * Upstream relies on an invariant: turbine plus eager repair either fills a slot or marks it dead, and `FetchBlock`
    starts block-id repair only for a dead slot or a full slot with another block id.
  * Under the gate a forged shred stored first makes the honest shreds of its FEC set invalid. The slot then never
    fills, and replay never reaches the ML-DSA slot signature check.
  * So every slot that `keeps_alive` spares is recorded as **suspect** (`MlDsaShredGuard::is_suspect`; bounded, pruned
    at the root). `BlockIdRepairService` starts repair of the certified block for a suspect slot as for a dead one.
    Replay then switches to the repaired version (`switch_block_from_alternate`), which purges the forged shreds.
  * Replay still does not treat a suspect slot as dead.
  * A `x1_mldsa_shred_guard` datapoint per root reports the dead marks skipped and the suspect slots held.

**Not done.**
* Proofs are not transported. Gossip would need about 9.4 KB at ML-DSA-87, more than a CRDS value, so chunking is
  needed; repair does not serve them either. A node builds a proof only from versions it replays itself (for example
  after block-id repair of the certified version).
* No slashing submission.

**Liveness trade-off.** A leader that really equivocates with Ed25519-signed shreds no longer gets its slot marked dead
at insertion. Votor's timeouts skip the slot instead, or the certified version is repaired by block id (the slot is
suspect). That is slower than upstream's immediate dead mark, but a forger can no longer kill any slot with one shred.

**Tests.**
* `solana-ledger`, `mldsa_shred_guard::tests`:
  * only anchored leaders, only under the gate, only past the root;
  * proof lifecycle (same root, a forger's key, a second root, pruning);
  * insertion of a conflicting shred: proof stored, slot alive under the gate, dead without it, dead once an ML-DSA
    proof is held.
* `blockstore_processor::tests::test_x1_replay_records_slot_signatures_for_equivocation_proofs`: replay records the
  verified signature (gate on, anchored), and nothing without the gate or for an unanchored leader.
* `solana-core` `window_service` tests pass unchanged.
* `solana-core` `block_id_repair_service::tests::test_x1_suspect_slot_starts_block_id_repair` (review 2 M1):
  * gate on, anchored leader, forged shred inserted first and the honest slot after it: the slot is neither dead nor
    full but suspect, and `FetchBlock` for the certified block yields `StartRepair`;
  * a partial slot without a conflict stays `KeepPending`.

## 7. Implementation (step 2: phase 3, reworked in phase 4)

Gate `enable_mldsa_fec_signatures`, opt-in, read on the root bank. Inactive, nothing is signed, sent, held or
dropped, and a node without the change behaves exactly as upstream (it drops the signature packets: below).

Phase 3 signed one root per slot (the last data FEC set's) and sent it over Votor within 10 datagrams per second
(review 3 M3). That left most FEC sets of a slot unchecked while the slot streamed, and at 200 ms slots skipped up to
two slots in three. Phase 4 signs **every** FEC set, moves the signatures off Votor onto the shred path, and checks
each FEC set before its shreds are retransmitted or inserted.

* **Signing (leader).** `StandardBroadcastRun` queues the merkle root of every data FEC set it broadcasts
  (`MlDsaFecRoots::queue_own`, bounded at 8,192). The broadcast stage's FEC signer thread
  (`turbine/src/broadcast_stage/x1_fec_signer.rs`, `solX1FecSign`) signs each one with the node's anchored ML-DSA
  identity key (`x1_mldsa_pq::fec_signature::FecSetSignature`, context `x1-mldsa-fec-root-v1`, over version, genesis
  hash, slot, FEC set index, merkle root and leader), off the broadcast thread. It uses the committee the Votor
  checkpoint service publishes (`MlDsaFecRoots::set_committee`, the root's epoch and the next, every 5 s) to pick
  the key the cluster anchors. A slot without a committee or key is skipped and counted (`num_sign_skipped`).
* **Transport: the shred path, not Votor.** A signature (2,498 B at ML-DSA-44, 4,705 B at ML-DSA-87) is cut into
  packets of at most 1,232 B (`x1_mldsa_pq::fec_signature::shred_path`). Each packet has a 145 B header: magic
  `X1FS`, version, tree, index, count, slot, FEC set index, merkle root, and a 16 B hash per chunk. Byte 64, a shred's
  variant byte, is 0, which is no shred variant. That is 3 packets (2,933 B) per tree at ML-DSA-44 and 5 (5,430 B)
  at ML-DSA-87. The leader sends:
  * one copy to the root of the FEC set's **data** turbine tree (shred id `(slot, fec_set_index, Data)`);
  * one to the root of its **coding** tree (`(slot, fec_set_index, Code)`);
  * the data tree's copy to the next leader, which `broadcast_shreds` also sends the shreds to directly.

  Every node's shred fetch passes these packets from the turbine port (never from the repair port, and not while
  turbine is disabled). Shred sigverify takes them out before the Ed25519 workers. The retransmit stage sends a
  verified packet to the node's children in that tree, like a shred of that shred id (no deduper: each node relays a
  signature once per tree), ahead of the shreds of the same batch. A node is in both trees with two independent
  parents, so a signature reaches it twice, over two different paths. The shred wire format is unchanged: a shred
  cannot hold an ML-DSA signature, and an in-band signature set would change every block's entry stream and block
  id. Nodes without the change drop the packets in their shred filter (variant 0).
* **The Votor budget is untouched.** No FEC signature uses Votor any more. `PqObject::FecSignature`, the
  `FecSendBudget` and `MAX_FEC_SIGNATURE_DATAGRAMS_PER_SECOND` are gone, and the BLS sigverifier routes fragments to
  the checkpoint service only under gap 1's gate. Votor carries BLS and checkpoint traffic exactly as before.
* **Ingest** (`turbine/src/x1_fec_ingest.rs`, `FecSignatureIngest`, on the shred sigverify thread).
  * Signature packets are reassembled per (slot, FEC set, root, chunk hashes, tree), every chunk is checked against
    its hash, and the signature is verified **once per signature** against the anchored key of the slot's leader in
    the root bank's schedule. The second tree's copy (same chunk hashes) is not verified again. Other bytes for the
    same root are verified, never accepted on the cached result.
  * A verified root is recorded (`MlDsaFecRoots::record_verified`) and its packets are relayed.
  * Then every shred that passed its Ed25519 check is classified (`MlDsaFecRoots::classify`, one lock per batch):
    * **dropped**: a shred of a FEC set whose verified root is another, or of a FEC set past the leader's verified
      last set (the set of its LAST_SHRED_IN_SLOT data shred);
    * **verified**: its root is the leader's, directly or through the chained merkle root of a later verified set.
      It goes on to retransmit and insertion;
    * **unverified**: if the slot's leader signs, the shred arrived by turbine, and the slot is still filtered, it
      is **held**. "The leader signs" means a signature of this slot has been verified, or one of a recent slot of
      that leader. Otherwise it passes as before.
  * Held FEC sets are released when their signature is verified: the leader's shreds go on, the others are dropped
    and never retransmitted. The receive timeout follows the next hold deadline.
* **Liveness.**
  * A held set goes on unchecked after `HOLD_TIMEOUT` = 100 ms: a signature lost in both trees, or a leader that
    stopped signing.
  * After `MAX_TIMEOUTS_PER_SLOT` = 3 timeouts the slot is no longer held.
  * A leader with no verified signature in a slot that timed out is no longer treated as signing.
  * At most 32,768 shreds are held, then shreds pass (counted); at most 8,192 reassemblies.
  * A leader that signs two roots for one FEC set, or a signature past its own last set, stops the filtering for
    that slot (its own equivocation); step 1 and replay then apply.
  * Turning the gate off releases everything held.
* **The certified block always gets through (review 3 M2, kept).** The block-id repair service calls
  `MlDsaFecRoots::stop_filtering(slot)` as soon as it is asked for a certified block of a slot the node does not
  hold (`RepairEvent::FetchBlock`). From then on nothing of that slot is dropped or held, and what was held goes on
  at once. Shreds that block-id repair fetches into the alternate column (`BlockLocation::Alternate`) are never held
  or filtered. Repaired shreds of the original column are filtered, never held. So the filter only acts before the
  cluster has certified a block for the slot. This guards against the phase 3 attack where a leader signs root A,
  sends that signature to chosen nodes, and broadcasts block B.
* **Bounds.** 1,024 slots past the root, 4,096 roots per slot, slots at most 4,096 ahead of the root; committees for
  4 epochs; pruned at every root. Datapoints:
  * `x1_mldsa_fec_roots`, per root: drops, verified roots, leader equivocations, a full signing queue;
  * `shred_sigverify` counters: signature packets, bad packets, verified and invalid signatures, relayed packets,
    held, released verified, hold timeouts, hold full.

**Per-slot cost.** Per FEC set at ML-DSA-44:
* the leader signs once and sends 9 packets (6 into the trees and 3 to the next leader);
* every node receives 6 packets (5,866 B), verifies one signature, and relays 3 packets per tree to its children in
  that tree.

A FEC set's 64 shreds are 77,792 B (32 data × 1,203 B and 32 coding × 1,228 B), so the signatures add **9.4 % packets
and 7.5 % bytes** to turbine traffic. At ML-DSA-87 it is 10 packets (10,860 B) per set: 15.6 % packets and 14.0 %
bytes.

A full slot of 200 FEC sets at a 200 ms slot time (one FEC set per millisecond) costs:

| | ML-DSA-44 | ML-DSA-87 |
|---|---|---|
| Leader, signatures (signer thread) | 200 | 200 |
| Leader, packets sent | 1,800 | 3,000 |
| Each node, packets received | 1,200 (1.17 MB) | 2,000 (2.17 MB) |
| Each node, verifications (sigverify thread) | 200 | 200 |
| Shreds, for comparison | 12,800 (15.6 MB) | 12,800 (15.6 MB) |

Measured: 200 ML-DSA-44 verifications take 64 ms in the unoptimised test build (the ML-DSA crate at opt-level 0), on
the shred sigverify coordinator thread. A release build is faster; it has not been measured here.

Latency: a signing leader's FEC set waits at each hop until its signature is verified there. The signature leaves
the leader as soon as it is signed and is relayed ahead of shreds, so the added delay is about one signature
verification per hop. The cost when the signature does not come is bounded by the 100 ms timeout.

**Remaining exposure.** Here the attacker forges a signing leader's Ed25519 shred signature (quantum) and the gate is
active. A forged FEC set still goes on (is retransmitted, and may be inserted) at a node only in these cases:
1. **Before the node knows the leader signs.** For a leader with no verified signature at this node in the current
   slot or the previous 100,000 slots (its first signed slot, or a node that just restarted), shreds that arrive
   before the slot's first verified signature are not held. From the first verified signature of the slot on,
   every later set is held.
2. **After a timeout.** The set's signature did not reach the node within 100 ms over either tree. Causes are
   loss, a slow or withholding parent in **both** trees for that set, or a node that does not relay (an old binary).
   After 3 such timeouts in a slot, the node holds nothing more of that slot. Sets whose signature arrives before
   their shreds are still checked, and forged shreds arriving after the signature are still dropped. An attacker
   that sits upstream of a node in both trees for 3 FEC sets of a slot can turn the hold off for that node and
   slot; it still has to forge and deliver the shreds.
3. **Original-column repair.** Shreds repaired into the original column are filtered, not held: a forged set
   repaired before its signature arrives is inserted.
4. **Released slots.** A slot released by block-id repair (review 3 M2) or by the leader's own equivocation is not
   filtered. Block-id repair into the alternate column fetches the certified block by its id.
5. **Unsigned leaders.** A leader that does not sign is never filtered: no `--mldsa-identity`, an unanchored key, no
   published committee (for example in the first seconds after a restart), or the gate inactive.

In every case step 1 (suspect slot, block-id repair of the certified block) recovers the node as before.

**Tests (phase 4).**
* `x1-mldsa-pq`, `fec_signature::shred_path_packets`:
  * 3 / 5 packets per tree, every one ≤ 1,232 B with byte 64 = 0;
  * 2,933 / 5,430 B per tree;
  * reassembly; a tampered chunk, a missing chunk or another version is refused.
* `solana-ledger`, `mldsa_fec_roots::tests::verdicts_and_last_fec_set`: verdicts; FEC sets past the leader's last
  set dropped; a signature past it is equivocation. The phase 3 filter tests still pass.
* `solana-turbine`, `x1_fec_ingest::tests`:
  * `two_hundred_fec_sets_verified_set_by_set`: a 200-FEC-set slot of real merkle shreds at one FEC set per
    millisecond.
    * Every set is verified as its signature arrives, and every honest shred goes on in order, once.
    * A forged set arriving **before** its signature is held, then dropped, and never passed on.
    * 200 verifications, 1,200 relayed packets, no timeouts.
    * A set past the last is dropped.
  * `two_hundred_fec_set_signatures_over_udp`: the signer's packets for 200 sets, sent over real UDP sockets at one
    set per millisecond, all arrive and all 200 sets verify.
  * `hold_times_out_and_unsigned_leaders_are_not_held`: the 100 ms timeout, three timeouts end holding for the
    slot, and an unsigned slot's leader stops being held.
  * `certified_block_shreds_are_never_held` (review 3 M2):
    * alternate-column repair shreds pass;
    * original-column repair shreds are not held;
    * `stop_filtering` releases held shreds at once and ends holding.
  * `bad_signatures_are_refused`: a tampered chunk, another key, or another slot leader; and another key's bytes down
    the second tree after the first verified.
  * `signer_targets_tree_roots_and_next_leader`: the leader's packet targets; an unanchored key signs nothing.
* `solana-turbine`, `retransmit_stage::tests::test_x1_fec_signature_packets_follow_the_fec_set_tree`: a signature
  packet goes to the same children as its tree's shred id, twice when relayed twice, and never touches the shred
  deduper (the FEC set's real shreds still go on).
* `solana-turbine`, `test_x1_fec_roots_queued_for_mldsa_signing`: with the gate and a key, every data FEC set's root
  is queued; without either, nothing.
* `solana-turbine`, `test_x1_fec_root_filter_skips_alternate_column`, and `solana-core`,
  `test_x1_fetch_block_releases_fec_root_filter` (review 3 M2): the certified block still completes through
  block-id repair.
* `solana-core`, `shred_fetch_stage::tests::test_x1_fec_signature_packets_pass_turbine_ingress`: signature packets
  pass turbine ingress, other non-shred packets do not, and nothing passes with turbine disabled.
* `agave-votor-transport`, `test_x1_bls_traffic_at_production_rate`: a real endpoint pair at the production rate
  with 200 ms slots. Every BLS datagram arrives, nothing is rate-limited, and the connection stays up. FEC
  signatures are not on this path.
* `agave-votor`, `test_x1_votor_rate_limit_is_the_transport_test_rate`.
* `agave-bls-sigverify`, `test_x1_pq_checkpoint_fragments_are_routed`: fragments are routed under gap 1's gate only,
  not `enable_mldsa_fec_signatures`.
