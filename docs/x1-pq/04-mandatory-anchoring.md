# Gap 4: optional anchoring and the anchor-first lockout

Status: **implemented** behind `require_mldsa_identity_anchor` (`Hot6kgo7tgx7eKVo9XCpoddXvebBgb4mcJx99bQgRuai`).
It is an **opt-in gate** (`agave_feature_set::X1_OPT_IN_FEATURES`): it is not in `FeatureSet::all_enabled`, and dev
genesis leaves it off.

## 1. What was open

* **Unanchored leaders.** For a leader with no ML-DSA identity anchor, replay accepts a slot with no ML-DSA record
  (`ledger/src/shred/mldsa_slot_root.rs`, `check_slot_signature_with_kind`: "no record and no anchor → accept").
  An Ed25519 forger can therefore produce complete, valid blocks for that leader.
* **Anchor first.** On an unanchored vote account, `OP_SET` needs the Ed25519 node identity, the Ed25519 withdrawer,
  and the *new* ML-DSA key. A forger supplies the first two and its own key. From then on the honest leader's slots
  are dead, and only the attacker's key can rotate the anchor.

## 2. Rule (gate active)

1. **Replay.** In `blockstore_processor::check_mldsa_slot_signature`, `check_leader_anchored` runs before the record
   check. If the slot's leader has no active anchor in the parent bank's vote accounts, the slot is invalid
   (`BlockError::UnanchoredMlDsaLeader`, dead), whatever the slot carries. Every node reads the same parent bank, so
   the decision is the same everywhere.
2. **Vote program, `OP_SET`.** The vote account's authorized withdrawer must be an **ML-DSA account**: an off-curve
   address, signing at transaction level.
   * At transaction level, the only way an off-curve address can sign is the ML-DSA account-auth precompile; no
     Ed25519 key exists for it.
   * Through CPI an off-curve signer is a PDA. Its security is that of the program's upgrade authority, so it is
     refused (`IncorrectAuthority`).
   * `OP_ROTATE`, `OP_CHANGE_IDENTITY` and `OP_CLOSE` already need the anchored ML-DSA key, so they are unchanged.

Together: every block needs a valid ML-DSA record by an anchored key, and no anchor can be created by Ed25519 alone.

## 3. Requirements and migration

The gate needs `enable_mldsa_slot_signatures` and `enable_mldsa_identity_anchor`, plus `enable_mldsa_accounts` for
the ML-DSA withdrawer.
* **The replay half runs only under `enable_mldsa_slot_signatures`**: `check_mldsa_slot_signature` returns early
  without it.
* Activating this gate without slot signatures silently enforces only the `OP_SET` half. Never activate it alone.

Steps in order:

1. Each validator moves its vote account's withdrawer to a native ML-DSA account (`VoteAuthorize::Withdrawer`, Ed25519,
   **before** a quantum adversary exists). After that, with `enable_mldsa_anchor_authority` (gap 2) and an anchor,
   further withdrawer changes also need the anchored key.
2. Each validator anchors its ML-DSA identity key (`OP_SET`, signed by the new ML-DSA withdrawer plus the node
   identity).
3. Each validator runs with `--mldsa-identity` so that it signs its slots.
4. **Activation check.** Every vote account that holds a slot in the leader schedules of the activation epoch and the
   epoch after must be anchored. A leader without an anchor produces dead slots from activation on: a liveness loss
   for that leader, not a safety problem.
   * Tool (TODO, operational): `solana-ledger-tool` / RPC scan that lists staked vote accounts without an active
     record (`AnchorRecord::for_identity`).
5. Activate `require_mldsa_identity_anchor` at an epoch boundary.

Existing clusters see no change until the gate is activated. Dev clusters and the upstream test suites keep the
unanchored behaviour (opt-in gate).

**Genesis activation is not supported yet** (review S1).
* `activate_x1_pq_features` only creates the feature accounts. Nothing in `solana-genesis` or `genesis_utils` writes
  an `AnchorRecord` into a genesis vote account or sets an ML-DSA withdrawer.
* An anchor can otherwise only be written by a transaction in a block. With this gate active at genesis, every slot
  is then dead from slot 1 on, and the cluster never starts.
* Until a genesis anchor writer exists (an `AnchorRecord` with anchored slot 0 for a given ML-DSA public key, plus a
  `solana-genesis` option and a test that slot 1 passes `check_leader_anchored`), a new cluster starts without this
  gate and activates it at an epoch boundary once its leaders have anchored.
* `activate_x1_pq_features` remains usable for the other opt-in gates and for tests.

**Identity changes forfeit leader slots** (review S2).
* Replay looks the anchor up by the vote account's **current** node identity in the parent bank. The slot's leader,
  however, comes from the epoch's fixed leader schedule.
* `UpdateValidatorIdentity`, authorized by the anchored key (`OP_CHANGE_IDENTITY`), retires the record. From then on
  no vote account has the old identity with an active anchor, so the old identity's remaining scheduled slots are
  dead under the gate. That is the rest of the epoch and, as the schedule is fixed one epoch ahead, possibly the next.
* The new identity has no slots until the schedule picks it up, and needs a new anchor (`OP_SET`) before then.
* Before this gate the same case only fell back to "any valid record accepted".
* Operator procedure:
  * change identity right after an epoch boundary, and expect to lose the leader slots of that epoch and the next;
  * anchor the new identity (`OP_SET`) immediately after the change.
  * For a hot-standby failover, keep the identity: move the same identity and ML-DSA key files to the standby. Do not
    switch to a second identity.
* Keeping a retired record valid for the old identity's already-scheduled slots would remove this cost. It is a
  follow-up and is not implemented.

## 4. Residual risks

* **Before activation, the anchor-first race is still open** for accounts whose withdrawer is Ed25519. Operators
  should move to an ML-DSA withdrawer and anchor early.
* **Identity change:** the forfeited leader slots of §3 above.
* **A cluster restart** with `ledger-tool create-snapshot --remove-account/...` that rebuilds vote accounts erases
  anchors (audit X5). With this gate active the restarted cluster would halt until leaders re-anchor. Procedure:
  keep vote accounts (do not wipe), or deactivate the gate in the restart snapshot.

## 5. Tests

* `ledger`: `shred::mldsa_slot_root::tests::require_anchor_rejects_unanchored_leaders`.
* `runtime`: `test_require_mldsa_identity_anchor_set_needs_mldsa_withdrawer`, gate on and off:
  * an Ed25519 withdrawer is refused (`IncorrectAuthority`) with the gate, accepted without it;
  * an ML-DSA account withdrawer (fee payer, v1 8 KB transaction with the ML-DSA-44 anchor signature) anchors;
  * `FeatureSet::all_enabled` leaves the gate off.
