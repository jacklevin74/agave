# Correction A: the gossip ML-DSA binding is wired into consensus

Status: **implemented** behind `enforce_mldsa_identity_binding` (`FfQwGNwncEPGCZ3Pytv7y8U4T3WnmVeJboTh6AZD2HTJ`).
It is an **opt-in gate** (`X1_OPT_IN_FEATURES`).

## 1. What was open

`MlDsaIdentityService` assembles, verifies and caches the ML-DSA identity bindings published in gossip
(`core/src/mldsa_identity_service.rs`, `MlDsaIdentityCache`). Nothing in consensus read the cache. Replay checks slot
signatures against the **on-chain** anchor only. For an unanchored leader, replay accepts any record, or none.

## 2. Rule (gate active)

When a replayed slot (one this node did not lead) is complete, replay checks, before it freezes the bank, the slot
signature against the leader's gossip binding:

* **Leader anchored on chain:** no extra check. Replay's anchor rule already applies, and the cache's anchors win
  over bindings.
* **Leader unanchored, no binding cached:** no check.
* **Leader unanchored, binding pinned:** the slot must carry a valid slot signature record (verified by replay as
  before) **by the bound key**. Otherwise the slot is marked dead (`BlockError::MlDsaBindingMismatch`).
  * The rule is `MlDsaIdentityCache::check_slot_signer`.
  * Replay records the verified record's signer in `ConfirmationProgress::mldsa_slot_signer`.

## 3. Determinism and why this is acceptable

Gossip bindings are **local state**, so two nodes can decide differently about the same slot:
* a node that has not received a binding accepts;
* a node that pinned a forged binding by trust on first use refuses honest slots.

That is why the gate is:

1. **opt-in and transitional.** It protects unanchored leaders who publish a binding before anchoring is mandatory.
   Once `require_mldsa_identity_anchor` (gap 4) is active every leader is anchored and this rule never fires.
2. **narrow.** It refuses only slots whose *own* ML-DSA record disagrees with a key that the leader itself published
   and that the cache pinned. A node refusing a slot is a local liveness event: under Alpenglow it does not vote for
   the block, and it repairs the certified block if the cluster finalizes it. It is never a safety violation.
3. **trust-on-first-use limitations** (audit §G6). An attacker who forges the leader's Ed25519 key can race the first
   binding to freshly started nodes and pin its own key there, which makes those nodes refuse the honest leader's
   slots. Mitigation: anchor. Anchors override pins (`set_onchain_anchors` drops pins that contradict the anchor).

The cache is now shared with:

* replay: this check;
* the `x1-mldsa-pq` committee (gaps 1, 7, 8, 9): `Committee::from_identity_cache` takes anchored keys from the cache.

## 4. Tests

* `x1-mldsa-identity`: `cache::tests::slot_signer_is_checked_against_the_binding_of_unanchored_leaders`.
* `solana-core`: `replay_stage::tests::test_mldsa_binding_slot_signer_check` covers the gate decision function on
  replay inputs.
