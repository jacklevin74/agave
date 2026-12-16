# Correction A: the gossip ML-DSA binding is wired into consensus

Status: **implemented** behind `enforce_mldsa_identity_binding` (`FfQwGNwncEPGCZ3Pytv7y8U4T3WnmVeJboTh6AZD2HTJ`).
It is an **opt-in gate** (`X1_OPT_IN_FEATURES`).

## 1. What was open

`MlDsaIdentityService` assembles, verifies and caches the ML-DSA identity bindings published in gossip
(`core/src/mldsa_identity_service.rs`, `MlDsaIdentityCache`). Nothing in consensus read the cache. Replay checks slot
signatures against the **on-chain** anchor only. For an unanchored leader, replay accepts any record, or none.

## 2. Rule (gate active)

When a replayed slot (one this node did not lead) is complete, replay checks the slot signature against the leader's
gossip binding:

* **Leader anchored on chain:** no extra check. Replay's anchor rule already applies, and the cache's anchors win
  over bindings.
* **Leader unanchored, no binding cached:** no check.
* **Leader unanchored, binding pinned:** the slot must carry a valid slot signature record (verified by replay as
  before) **by the bound key**.
  * The rule is `MlDsaIdentityCache::check_slot_signer`.
  * Replay records the verified record's signer in `ConfirmationProgress::mldsa_slot_signer`.

**What a mismatch does** (revised after review M3): the slot is **not** marked dead.
* The bank is frozen as usual and stays in bank forks. Only this node's **notarize vote is withheld**: replay does not
  hand the block to votor (`VotorEvent::Block`).
* Votor treats the slot like a block it never received:
  * it votes skip on timeout;
  * it can still vote notarize-fallback when the pool shows `SafeToNotar`. If that `SafeToNotar` came before the
    freeze, the block is held, and the vote follows within one retry tick of votor's event loop
    (`X1_HELD_RETRY_INTERVAL`, 100 ms) or at the next Block, Timeout or Standstill event (doc 01, "SafeToNotar is
    held").
* If the cluster finalizes the block anyway, votor roots it, or the first finalized descendant it voted on, which
  roots it as an ancestor. Rooting needs a vote on the slot (skip counts) and the frozen bank with the certified block
  id; the bank exists, because nothing marked it dead. The node therefore follows the chain: a mismatch does not
  stall it beyond that retry delay.
* The leader's later slots in the same window carry the same signer, so they are withheld too. A child of a withheld
  block cannot be notarized by this node before the parent is certified anyway (votor's parent rule).
* Once a withheld slot is rooted (`Blockstore::is_root`), the pin is proven wrong: the leader changed its key without
  a rotation binding, or it gossiped different bindings to different nodes. `release_mldsa_binding_pins` then drops
  the pin, so the leader's next binding is pinned afresh. Withheld slots below the root that were skipped are simply
  forgotten.
* Under TowerBFT (before the Alpenglow migration) votes do not go through votor, so a mismatch only logs. The gate is
  meant for the Alpenglow cluster.

## 3. Determinism and why this is acceptable

Gossip bindings are **local state**, so two nodes can decide differently about the same slot:
* a node that has not received a binding notarizes;
* a node that pinned a forged binding by trust on first use withholds its notarize vote from honest slots.

Because a mismatch only withholds one vote and never kills a bank, disagreement between nodes costs at most
notarization weight for the affected leader's blocks, and delays a notarize-fallback vote by at most one retry tick
(100 ms). It is never a safety problem and never a stall by itself.

* **Split-binding attack** (review M3): a staked, unanchored leader gossips binding A to some nodes and binding B to
  the others, then signs with B.
  * The A-pinned nodes withhold their notarize votes from that leader's own blocks. If they hold enough stake, its
    blocks are skipped: the attacker hurts only its own slots.
  * If its blocks are finalized anyway, the A-pinned nodes root them and drop the A pin.
* **Key change without a rotation binding** (operator error): the same as above. The leader's first slots under the
  new key lose the pinned nodes' notarize votes until one of them is rooted.

That is why the gate is:

1. **opt-in and transitional.** It protects unanchored leaders who publish a binding before anchoring is mandatory.
   Once `require_mldsa_identity_anchor` (gap 4) is active every leader is anchored and this rule never fires.
2. **narrow.** It refuses only slots whose *own* ML-DSA record disagrees with a key that the leader itself published
   and that the cache pinned. The protection is that an honest majority with the right pin does not notarize a block
   forged for an unanchored leader with an Ed25519-only forgery.
3. **limited by trust on first use** (audit §G6). An attacker who forges the leader's Ed25519 key can race the first
   binding to freshly started nodes and pin its own key there, which makes those nodes withhold their votes from the
   honest leader's slots until one is rooted. Mitigation: anchor. Anchors override pins (`set_onchain_anchors` drops
   pins that contradict the anchor).

The cache is now shared with:

* replay: this check;
* the `x1-mldsa-pq` committee (gaps 1, 7, 8, 9): `Committee::from_identity_cache` takes anchored keys from the cache.

## 4. Tests

* `x1-mldsa-identity`: `cache::tests::slot_signer_is_checked_against_the_binding_of_unanchored_leaders`.
* `solana-core`: `replay_stage::tests::test_mldsa_binding_slot_signer_check`. It covers the decision (gate, own slot,
  anchored leader, no cache) and the pin release: a withheld slot that is rooted drops the pin, a skipped one does
  not, and slots above the root wait.
* Not covered by a test: a full replay run in which a withheld block later receives a finalization certificate. The
  argument that it is rooted rests on votor's rooting rule (`check_rootable_blocks_and_bank_hash_mismatches`: voted
  slot, frozen bank, matching block id), which this change does not touch.

## 5. Limits that stay (SIGAUDIT GD11, phase 16)

The audit's GD11 lists three limits of this check: the pin is trust on first use over Ed25519 gossip, a leader
without a cached binding is not checked, and a mismatch only withholds this node's vote (the slot is not marked dead).
There is no code change, as the audit recommends: the check is a stopgap for unanchored leaders. Once
`require_mldsa_identity_anchor` is active, an unanchored leader's slots are dead, every remaining leader is anchored
on chain, and replay checks each slot signature against the on-chain anchor, which wins over any gossip pin (§3).
Activate the anchor gate (README, activation order) rather than relying on this one.

**The binding names no cluster (section-3 item 19).** The binding payload (`x1_mldsa_identity::binding`) signs the
identity, the key and a wallclock, not a genesis hash, so a binding made on one cluster verifies on any other where
the same Ed25519 identity and ML-DSA key are used. The anchor decides what a binding opens (an anchored key on this
cluster's chain), so a foreign binding only matters for the same identity with the same key. **Never reuse an ML-DSA
identity key, or an Ed25519 identity, across clusters** (testnet and mainnet): use separate keys per cluster. The CRDS
and peer attestations, the checkpoint votes and the repair grants do sign the genesis hash.
