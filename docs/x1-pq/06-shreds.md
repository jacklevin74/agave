# Gap 6: shreds are Ed25519 at ingest; ML-DSA only at replay

Status: **step 1 implemented** (§6). An Ed25519-only conflict no longer kills an anchored leader's slot at shred
insertion; ML-DSA equivocation proofs come from replay. Step 2 (ML-DSA at ingest) is design only.
Gate: `enable_mldsa_shred_equivocation_proofs` (`ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4`), opt-in.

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

**Step 2 (later):** option B with k ≈ 8 (one ML-DSA-44 signature per 8 FEC sets ≈ 125 per slot, ~1 % extra shreds).
Sigverify at ingest checks the k-set checkpoint signature against the anchored key, which the gossip binding provides
(gap A). Sets between checkpoints are retransmitted provisionally and dropped if the next checkpoint does not cover
them. This needs a wire-format change (a new shred variant or a payload type in the data stream) and its own gate.

## 5. Feature gates

* `enable_mldsa_shred_equivocation_proofs`: step 1 (equivocation rule). Requires gap 4 (`require_mldsa_identity_anchor`)
  so every leader is anchored.
* A later gate for step 2 (checkpointed per-FEC-set signatures).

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
