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

3. **Vote weight (SIGAUDIT GD4).** The SIMD-0357 VAT filter that builds epoch stakes (`Bank::x1_filter_for_vat`, at
   both call sites: `get_top_epoch_stakes` and the reward distribution) also drops every vote account without an
   active record for its node identity. An unanchored account therefore has no vote weight: it is not in the BLS
   rank map or the total stake, gets no leader slots and no vote rewards, and pays no VAT. The set is sampled at the
   epoch boundary like the rest of the filter, so an `OP_SET` in epoch N counts from the epoch stakes computed after
   it. If **no** staked account is anchored (the gate activated against the precondition below) the filter is not
   applied and a warning is logged, so the cluster keeps a committee instead of panicking on zero total stake.
   Epoch stakes computed before the gate activated are not filtered (Review 15 nit 2): an unanchored account keeps
   its weight for up to two epochs after activation, and loses that epoch's vote rewards at the first boundary.
4. **Unanchored accounts are frozen (SIGAUDIT GD4).** With the gate (and `enable_mldsa_identity_anchor`), on a vote
   account without an active record every authority change (`Authorize*`, commission and collector updates),
   `UpdateValidatorIdentity` and every `Withdraw` fail with `MissingRequiredSignature`
   (`mldsa_identity_anchor::require_anchored`). Its withdrawer, voter, BLS key and funds would otherwise answer to
   Ed25519 signatures alone. It can still vote (with no weight) and be anchored with `OP_SET`, which needs an
   ML-DSA withdrawer; an unanchored account whose withdrawer is an Ed25519 key stays frozen. So that no anchored
   account falls into that state, **an anchored account whose withdrawer is an Ed25519 (on-curve) key cannot change
   its node identity** under the gate (`IncorrectAuthority`, Review 15 M2): the change would retire the record and
   leave an unanchored account with an Ed25519 withdrawer. Move the withdrawer to an ML-DSA account first (while
   anchored, that needs the anchored key under `enable_mldsa_anchor_authority`).
5. **New vote accounts.** A vote account is created and anchored in **two** transactions. With the ML-DSA
   withdrawer `OP_SET` needs, `InitializeAccount` plus `OP_SET` carry two ML-DSA-44 signatures (the anchor key's
   precompile instruction and the withdrawer's auth entry, about 3.7 KB each): over 8,192
   bytes, and within the 12,288-byte cap of `enable_tx_v1_12k`, but a single combined transaction is not processed by any test.
   A new account is created and initialized in one transaction and anchored in the next; in between rules 3 and 4
   make it inert (no weight, no authority change), so nothing depends on the two being atomic.

Together: every block needs a valid ML-DSA record by an anchored key, no anchor can be created by Ed25519 alone, and
an unanchored account neither weighs in consensus nor moves its authorities or funds.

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
5. Activate `require_mldsa_identity_anchor` at an epoch boundary. **Enforced** (external audit R2-M2,
   `Bank::x1_anchored_stake_suffices`): a pending feature account for the gate, at its original id or at its
   reissued (governance-derived) id (Review 15 M3), stays pending, epoch after epoch, until at least 95 %
   (`X1_REQUIRE_ANCHOR_MIN_PERCENT`) of the delegated stake of the current epoch's epoch stakes and of the stakes
   cache (what the next epochs' stakes are taken from: at the boundary's feature activation the next epoch's stakes
   do not exist yet; Review 15 S3) sits on vote accounts whose current data holds an active anchor for their current
   node identity. It is evaluated at the epoch boundary's activation only (forecasts, such as the program cache's,
   leave the gate pending without the stake scan). The check reads bank state only, so every node decides the same. Without it, activating with no anchors made every
   block dead, and (after GD4) an unanchored account with an Ed25519 withdrawer could never anchor again. Activation
   at genesis (`activated_at: 0`) is not pending and is unaffected; it has its own check (`solana-genesis`).

Existing clusters see no change until the gate is activated. Dev clusters and the upstream test suites keep the
unanchored behaviour (opt-in gate).

**Genesis activation** (review S1, implemented in phase 2). Without anchors in genesis, every slot would be dead from
slot 1 on, because an anchor can otherwise only be written by a transaction in a block. Genesis therefore writes the
anchors itself:
* `x1_mldsa_program::identity_anchor::AnchorRecord::genesis` builds the record: active, sequence 1, anchored slot 0.
  `write_to_vote_account_data` writes it at offset 3,634 of a V4 vote account.
* `solana_runtime::genesis_utils::anchor_genesis_vote_account` anchors a key in a genesis vote account for that
  account's node identity.
* `solana-genesis`:
  * `--mldsa-identity-anchor VOTE_PUBKEY:PUBLIC_KEY_FILE` (repeatable) anchors a key. The file is an identity
    **public**-key file (`mldsa-cli pubkey --key KEY --out FILE`, kind `x1-mldsa-public-key`). Secret key files are
    refused, so the genesis creator never handles validators' seeds.
  * `--activate-x1-pq-features` activates the opt-in gates. It refuses to build a genesis in which any vote account
    lacks an active anchor.
* Only genesis writes a record outside the vote program. There is no earlier state for an attacker to race.
* Genesis vote accounts keep their Ed25519 withdrawer. With `enable_mldsa_anchor_authority` (gap 2), changing it
  already needs the anchored key; operators should still move it to a native ML-DSA address.
* Tests:
  * `x1-mldsa-program`: `genesis_record_round_trips_through_a_vote_account`;
  * runtime: `genesis_utils::tests::test_anchor_genesis_vote_account`;
  * `solana-genesis`: `mldsa_anchors::tests::anchors_from_public_key_files`;
  * ledger: `test_x1_genesis_anchor_writer_anchors_slot_one`. On a genesis with the anchor and the opt-in gates,
    the slot-1 bank finds the leader anchored and `check_leader_anchored` passes; another leader is refused.

**Identity changes keep the scheduled leader slots** (review S2, closed in phase 2).
* Replay looks the anchor up by the vote account's **current** node identity in the parent bank. The slot's leader,
  however, comes from the epoch's fixed leader schedule.
* `UpdateValidatorIdentity`, authorized by the anchored key (`OP_CHANGE_IDENTITY`), retires the record. Afterwards no
  vote account has the old identity with an active anchor, but the old identity keeps scheduled slots for the rest of
  the epoch and, as the schedule is fixed one epoch ahead, possibly the next.
* **Rule** (`blockstore_processor::leader_identity_anchors`, under this gate only): when the vote account the leader
  schedule keyed the slot by holds no active anchor for the leader, its *retired* record made for the leader anchors
  the slot (`AnchorRecord::retired_for_identity`). Records on other vote accounts never count (artifact T1/T2).
  * The retired record keeps its key, level and commitment. The commitment binds that key to the old identity and the
    vote account, so only the holder of the same ML-DSA key can produce those slots. The broadcast signer picks it up
    through the same lookup.
  * The old identity's slots stay producible until the schedule turns over, instead of being dead.
  * An active record on the same account takes precedence. A record another vote account holds for the old identity,
    active or retired, never takes these slots (artifact T2).
  * Without this gate the leader stays unanchored after the change, as before.
* **Bounded by the schedule:** the old identity has slots only while stake still points to it. A retired record never
  gives anyone else a slot: an attacker can only produce slots for which it holds the anchored ML-DSA key.
* **Operator procedure** (rewritten for the gate, Review 15 M2):
  * move the vote account's withdrawer to an ML-DSA account **before** the change (with an Ed25519 withdrawer the
    change is refused under the gate);
  * `UpdateValidatorIdentity` (authorized by the anchored key) and the new identity's `OP_SET` do not fit one
    transaction (two ML-DSA signatures). In between, the account is unanchored: under rule 3 it has no vote weight
    in any epoch whose boundary it crosses unanchored, and under rule 4 its authorities are frozen. Send the
    `OP_SET` in the next transaction, within the same epoch;
  * that `OP_SET` overwrites the retired record, which ends the fallback above: the old identity's remaining
    scheduled slots are then dead. So either accept missing them, or anchor the new identity on **another** vote
    account and move the stake there, keeping a node running as the old identity (same `--mldsa-identity` key) until
    the schedule turns over;
  * for a hot-standby failover, keep the identity: move the same identity and ML-DSA key files to the standby. This
    is the only change without a gap in vote weight.
* Identity-keyed users follow the same rule under this gate: the identity service's on-chain anchors
  (`onchain_anchors`; gossip binding and gaps 7, 8, 9) and the shred guard of gap 6 (`anchored_vote_accounts`) count
  a retired record for the identity it was made for, on the identity's most staked vote account (gap 6: on the
  slot's vote account).
* Tests: ledger `test_x1_identity_change_keeps_scheduled_slots_under_the_gate`:
  * with the gate, the retired record anchors the old identity and `check_leader_anchored` passes;
  * without the gate, the old identity is unanchored;
  * an active record on another vote account anchors only the slots keyed by that account.
  Ledger `test_x1_anchor_later_anchor_does_not_take_over_a_retired_pin` and core
  `onchain_anchors_later_anchor_does_not_take_over_a_retired_record` (a thief's later, unstaked anchor for the old
  identity never takes over).

## 4. Residual risks

* **Before activation, the anchor-first race is still open** for accounts whose withdrawer is Ed25519. Operators
  should move to an ML-DSA withdrawer and anchor early.
* **Identities that are not anchored yet (SIGAUDIT GD4; artifact T1/T2).** Replay reads the anchor of the vote
  account the leader schedule keyed the slot by, the one that holds the leader's stake, and the identity-keyed users
  take the identity's most staked account. A vote account someone else creates for the identity is never consulted
  while it has no stake; one with more stake than the validator's takes over the identity-keyed side
  ([`KNOWN-LIMITS.md`](../mldsa/KNOWN-LIMITS.md), "Moving stake moves the pin"), though never the validator's slots
  in replay.
  Until the T1/T2 fix replay took the earliest anchor among all vote accounts naming the identity, so a thief of the
  node identity key alone (no forgery needed: creating a vote account needs only the node identity's signature, and
  the creator chooses the withdrawer) could anchor its own key first. What remains is the validator's own account
  before it is anchored: whoever holds its node identity and its withdrawer can anchor it first. Forging an Ed25519
  withdrawer works only before this gate is active; under the gate a set needs an off-curve (ML-DSA account)
  withdrawer signing at top level (rule 2), so the attacker must hold its ML-DSA key. Anchoring before activation
  closes this for genesis validators. A validator that joins later is exposed from the time its vote account exists
  until it is anchored, to an attacker who holds its withdrawer key (or, before the gate, forges an Ed25519 one).
  Create and anchor the vote account before its keys are on an online machine. Already-anchored identities are safe
  in replay; for the identity-keyed side see [`KNOWN-LIMITS.md`](../mldsa/KNOWN-LIMITS.md), "Moving stake moves the
  pin".
* **Identity change:** the old identity's remaining slots need a node still running it with the same ML-DSA key (§3).
* **A cluster restart** with `ledger-tool create-snapshot --bootstrap-validator` rebuilds every vote account. Since
  SIGAUDIT NC7 a kept validator (the same node identity at the same vote address) keeps its BLS key and its anchor
  record and (Review 15 S11) its withdrawer; one given a new vote address must anchor again (the record's
  commitment binds the vote address), and `ledger-tool` warns about it. With `require_mldsa_identity_anchor` active
  in the bank, `create-snapshot` refuses a bootstrap validator it cannot keep anchored: the recreated account's
  withdrawer would be the Ed25519 node identity, so it could never anchor again.

## 5. Tests

* `ledger`: `shred::mldsa_slot_root::tests::require_anchor_rejects_unanchored_leaders`.
* `runtime`: `test_require_mldsa_identity_anchor_set_needs_mldsa_withdrawer`, gate on and off:
  * an Ed25519 withdrawer is refused (`IncorrectAuthority`) with the gate, accepted without it;
  * an ML-DSA account withdrawer (fee payer, v1 transaction over 4,096 bytes with the ML-DSA-44 anchor signature) anchors;
  * `FeatureSet::all_enabled` leaves the gate off;
  * SIGAUDIT GD4: under the gate the unanchored account's Ed25519 withdrawer cannot `Authorize`; a new vote account
    with an ML-DSA withdrawer is created and initialized, then anchored (`InitializeAccount` plus `OP_SET` in one
    v1 transaction is checked to be over 8,192 bytes and within 12,288).
* `runtime`: `test_require_mldsa_identity_anchor_vote_weight` (SIGAUDIT GD4), gate on and off: three staked
  validators, two anchored in genesis; under the gate the top epoch stakes hold only the two (fails without the
  filter); with none anchored nothing is dropped.
* `runtime`: `test_require_mldsa_identity_anchor_activation_guard` (external audit R2-M2, Review 15 M3, S3): stakes
  94 / 5 / 1 %; the gate stays pending with 0 %, 94 % and 6 % anchored and activates with 99 % and 100 %, both at
  the original and at the reissued id (fails at the reissued id without M3); a forecast never activates it; the
  threshold function at 94 % / 94.99 % / 95 %.
* `vote program`: `require_gate_freezes_unanchored_accounts` (SIGAUDIT GD4): `Authorize` (voter, withdrawer),
  `UpdateCommission`, partial and full `Withdraw` and `UpdateValidatorIdentity` are refused on an unanchored or
  retired-record account under the gate; anchored accounts, the gate off and votes are unaffected. Review 15 M2: an
  anchored account with an on-curve withdrawer cannot change identity (`IncorrectAuthority`); with an off-curve
  withdrawer the change goes on to need the anchored key.
