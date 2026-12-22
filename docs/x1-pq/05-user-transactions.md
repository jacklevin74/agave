# Gap 5: user transactions and fee payers on Ed25519 addresses

Status: **implemented** (phase 2, §7): the re-key program, re-key auth entries in signature verification, and the
sunset check in the bank. Both gates are opt-in.
Gates:
* `enable_mldsa_account_rekey` (`DUknCRDU52VjBJjT4dBhJbGcV7ciAyL3cVHME6ypEqC9`): registration phase;
* `require_mldsa_rekey_signature` (`BjWf6tnYETv5X6ohbpVLFuTtL51VnntniWTZkEiXVX7X`): the sunset.

## 1. What is open

* **Native ML-DSA accounts are post-quantum end to end** (`mldsa-account/src/lib.rs:615-708`). An off-curve address
  `sha256("x1-mldsa-account-v2" || level || pk || bump)` has no Ed25519 key. Its signature slot holds a marker that is
  never a valid Ed25519 signature. The ML-DSA signature travels in the auth instruction. Fee payers can be ML-DSA
  accounts.
* **Every on-curve address is still an Ed25519 public key.** A quantum attacker recovers the secret key from the
  address alone (no signature needed) and can:
  * drain the account;
  * act as any authority it holds: nonce, upgrade, mint/freeze, token owner, stake, vote;
  * pay fees from it.
* Moving to safety today means moving funds and re-pointing every authority to a new ML-DSA address, one by one.

## 2. Sizes

| transaction | bytes | limit |
|---|---|---|
| legacy / v0, one Ed25519 signer | ≥ 64 B signature + message | 1,232 B (packet) |
| v1, one ML-DSA-44 signer | auth entry 3,734 B + message | 4,096 B (v1), 8,192 B with `enable_tx_v1_8k` |
| v1, one ML-DSA-87 signer | auth entry 7,221 B + message | 8,192 B (`enable_tx_v1_8k`) |

* Limits: one ML-DSA signer per transaction (`MAX_AUTH_ENTRIES = 1`), v1 only, no address lookup tables.
* TPU QUIC streams already carry 8 KB transactions. Gossip and the UDP packet path do not, and do not need to.

## 3. Threat model and goals

1. Funds and authorities on Ed25519 addresses must be movable to PQ control **before** a quantum attacker shows up,
   without a race against it.
2. After a cut-off ("quantum sunset"), an Ed25519 signature alone must no longer move value out of an address whose
   owner opted in. An attacker who forges Ed25519 must not be able to opt in, or change the opt-in, for the owner.
3. Addresses nobody re-keys stay as they are (no confiscation). After the sunset they are at the mercy of whoever
   breaks Ed25519 first. That is a policy decision for X1 governance, listed in `README.md`.

## 4. Design: re-key commitments

**Phase 1 (now, gate `enable_mldsa_account_rekey`).** An owner can pre-register a *re-key commitment* for an on-curve
address A:
* `RekeyRecord { address: A, level, commitment = SHA-256(domain || level || ML-DSA pk), registered_slot }`;
* it is stored in a PDA of a new native "re-key" program;
* registering needs A's Ed25519 signature **and** an ML-DSA signature by the committed key over (domain, A,
  genesis hash, parameter set, public key), as a proof of possession;
* the record is write-once. It can only be replaced by a message signed by the committed ML-DSA key.

The record is registered while Ed25519 is still safe, so it is trustworthy.

**Phase 2 (quantum sunset, a separate later gate).** Sigverify gets the record of every on-curve signer:
* **record present** → the Ed25519 signature is **not enough**. The transaction must also carry an ML-DSA auth entry
  for A, verified against the commitment (same auth instruction format, scheme tag + key, which opens the
  commitment);
* **record absent** → governance policy: unchanged, or refused after a long notice period.
* **Registration closes at the sunset.**
  * Registering a re-key record needs A's Ed25519 signature. After the sunset that signature is forgeable, so a forger
    could register its own commitment for every unprotected address and take it over.
  * The sunset gate therefore also refuses new `RekeyRecord` registrations.
  * Replacing an existing record by its committed ML-DSA key stays allowed.

`x1_mldsa_pq::rekey::authorize_ed25519_signer` is the rule, prototyped as a pure function with tests:

| phase | record | ML-DSA proof for A | Ed25519 signature for A | decision |
|---|---|---|---|---|
| before sunset | any | any | valid | allowed (today) |
| after sunset | present | valid (opens commitment) | valid | allowed |
| after sunset | present | missing / wrong key | valid | **refused** |
| after sunset | absent | n/a | valid | policy: allowed (default) or refused |

**Why not "just migrate".** Moving to a native ML-DSA address changes the address. That breaks every program that
stores the old address as an authority, token accounts derived from it (ATAs), and off-chain references. Re-key keeps
the address.

**Engineering cost.**
* Sigverify stays stateless (`perf/src/sigverify.rs`): it verifies every auth entry's ML-DSA signature, but does not
  know whether the key is the committed one. The bank does that check (§7), with the record read from accounts.
* The auth instruction format already carries (signer index, scheme, public key, signature). The signer index may now
  point at an **on-curve** signer, in addition to native addresses.
* Size: a re-keyed Ed25519 signer pays 64 B (Ed25519) + 3,734 B (ML-DSA-44 entry). With one ML-DSA signer per
  transaction, multi-sig flows with several re-keyed signers need `MAX_AUTH_ENTRIES > 1`, which needs 8 KB
  transactions.

## 5. Migration plan

1. Ship native ML-DSA accounts (done, gated) and wallet support (JS SDK in tree; no hardware wallets yet).
2. Activate `enable_mldsa_account_rekey` with the re-key program. Wallets offer "protect this address": one v1
   transaction carrying both signatures.
3. Publish dashboards for protected value (re-key records by lamports and by authority role).
4. Pick a sunset date with long notice. Activate the sunset gate. Refusing unprotected addresses is a separate
   decision.
5. **The final gate** (SIGAUDIT GD2 step 2, `require_mldsa_transaction_signers`, opt-in, see §7). Once active, no
   transaction is authorized by Ed25519 alone: every Ed25519 signer needs a re-key record and its committed ML-DSA
   key. Activation note:
   * **What breaks.** Every Ed25519 keypair without a record, at its first transaction after activation: user
     wallets, fee payers of services (faucets, bots, relayers, bridges, oracles), program upgrade and mint
     authorities, durable-nonce authorities and multisig members that sign with Ed25519. Also (Review 15 nit 3)
     **validator node identities** (they sign `OP_SET`, vote-account creation and `UpdateValidatorIdentity`) and
     **feature-id keypairs** (no feature account at an on-curve id can be created once the gate is on; X1 gates use
     governance-derived ids). Registration is closed under the sunset, so such an address can never transact again;
     its funds and authorities are frozen for good. Program-derived signers (CPI `invoke_signed`) are not transaction
     signers and are unaffected.
   * **Migrate first.** Before the sunset (registration window): register a record for every Ed25519 address that
     must keep working, or move its funds and authorities to a native ML-DSA account. Publish the share of value
     held by addresses without a record (step 3) and pick the date only when it is negligible.
   * **Order.** `enable_mldsa_accounts` and `enable_mldsa_account_rekey` (registration window) → the sunset
     `require_mldsa_rekey_signature` (in a later epoch) → this gate. It does nothing without the sunset (the runtime
     ANDs them) and genesis never activates it (`activate_x1_pq_features` leaves it out).
   * Activate it with its governance-derived id (SIGAUDIT NC1), by the governance key.

## 6. Verified: native addresses as owners and authorities

A native (off-curve) ML-DSA-44 or ML-DSA-87 address works as an owner and authority in the flows below. No runtime or
program change was needed. Each case signs with real ML-DSA keys, passes `Bank::verify_transaction`
(`FullVerification`) and then runs in a `Bank` against the program binaries of `solana-program-binaries`. The tests are
in `runtime/tests/mldsa_offcurve_compat.rs` unless another file is named.

| flow | result | covered | tests |
|---|---|---|---|
| ML-DSA transfer and fee payer | works | transfer, fee | `bank::tests::test_mldsa_native_account_fee_payer_and_transfer` |
| durable nonce | works | create + initialize, durable transaction, replay refused, authorize, old authority refused, withdraw; authority that is not the fee payer | `test_offcurve_durable_nonce_authority`, `test_offcurve_nonce_authority_not_fee_payer` |
| stake (core-BPF 5.1.0), `require_mldsa_stake_authority` off and on | works | seed account of a native base, initialize, delegate, deactivate, authorize staker and withdrawer, old authority refused, withdraw; `AuthorizeChecked` from Ed25519 to ML-DSA (gate off only: under it an Ed25519 authority cannot sign) | `test_offcurve_stake_authorities`, `test_offcurve_stake_authorize_checked` |
| BPF Loader Upgradeable | works | `SetAuthorityChecked` from Ed25519 to ML-DSA, buffer create and write, `Upgrade`, invoke, `SetAuthority`, old authority refused, `Close` | `test_offcurve_upgrade_authority` |
| SPL Token (`p-token` 1.0.0) and Token-2022 (10.0.0), base instructions | works | token account owner, mint authority, freeze authority, delegate, transfer, burn, close account, `SetAuthority` of the mint | `test_offcurve_spl_token_and_ata` |
| Associated Token Account (1.1.1) | works; `@solana/spl-token` derivation **needs `allowOwnerOffCurve = true`** | derivation, `Create`, `CreateIdempotent`, use | `test_offcurve_spl_token_and_ata`, `test_offcurve_ata_derivation_vector`, `tools/mldsa-js/test/offcurve.test.js` |
| re-keyed Ed25519 address under the sunset | works | durable nonce authority; Ed25519 alone refused | `test_rekeyed_address_durable_nonce_authority_under_sunset` |

**ATA derivation.** The ATA is a program-derived address whose seeds include the owner; the derivation accepts any 32
bytes (`Pubkey::find_program_address`, `get_associated_token_address_with_program_id`,
`PublicKey.findProgramAddressSync`). `getAssociatedTokenAddress[Sync]` of `@solana/spl-token` checks the owner itself
and throws `TokenOwnerOffCurveError` unless `allowOwnerOffCurve` is true (checked by hand with 0.4.15; that package is
not a dependency of this repository).

**Constraints.**
* **One ML-DSA signer per transaction.** An instruction that needs the current **and** the new authority to sign cannot
  move control from one ML-DSA key to a different one. This is tested with stake `AuthorizeChecked`
  (`test_offcurve_stake_authorize_checked`). By the same one-entry rule, not tested separately, it applies to loader
  `SetAuthorityChecked` and the other `*Checked` forms, and a token multisig cannot collect two ML-DSA members'
  signatures in one transaction. To hand over control, use the unchecked instruction.
* **Re-keyed signers under the sunset.** Every transaction such an address signs must list its re-key record among the
  account keys (§7), for example by adding a `prove(A)` instruction. In a durable-nonce transaction,
  `advance_nonce_account` stays first and `prove(A)` comes after it.
* **`solana-program-test`.** By code reading, not tested: `BanksClient` verifies with `SanitizedTransaction::verify`
  (`banks-server/src/banks_server.rs`), which is Ed25519 only, so it cannot process native ML-DSA transactions. Use a
  `Bank` as the tests above do, or a test validator.

**Not covered.** Token-2022 extensions; program binaries other than the versions above (a cluster runs what its genesis
and upgrades put there); a multi-node or localnet run of these flows; wallets.

## 7. Implementation (phase 2)

**Re-key program** (`programs/mldsa-rekey`, crate `x1-mldsa-rekey-program`, id
`FnhkPUWq4cLw2VrXyxdjDM5p7i4WF5446rCShCyLEfQc`). A builtin added by `enable_mldsa_account_rekey` (`solana-builtins`).
* Record: PDA `["x1-rekey", A]`, 82 bytes:
  `version || parameter set || A || commitment || registered slot || sequence`.
  `commitment = x1_mldsa_pq::rekey::rekey_commitment(parameter set, pk)`.
* Both ML-DSA messages (`register_message`, `replace_message`) include the cluster's genesis hash
  (`InvokeContext::get_genesis_hash`; review 2 S4). An owner who uses one address and key on two X1 clusters cannot
  have a replacement from one replayed on the other.
* `register`: A signs (Ed25519). The data carries the key and a proof of possession (ML-DSA signature with FIPS 204
  context `x1-mldsa-rekey-v1`, which no transaction signature uses). Only on-curve A. Write-once. Lamports sent to the
  PDA beforehand do not block it. Refused (`RegistrationClosed`) under `require_mldsa_rekey_signature`. Top-level
  only (external audit L2, `NotTopLevel`): a program that forwards A's signer flag through CPI cannot register for A.
* `replace`: the committed key signs (new parameter set, new commitment, sequence). No Ed25519 signature: any fee
  payer may submit it. The sequence prevents replay.
* `prove`: references the record read-only; fails unless it is a record.
* ML-DSA-87 keys need `enable_mldsa_87`. The program charges the ML-DSA verify compute units.
* No close instruction: records are permanent (the sunset check relies on that).
* No entry in `solana-builtins-default-costs` (that table must not grow). The cost model prices the program like any
  non-builtin instruction.

**Re-key auth entries** (`x1_mldsa_account::AccountFeatures::enable_rekey_auth`, set while `enable_mldsa_accounts` and
`enable_mldsa_account_rekey` are active: `Bank::mldsa_account_features`, `SigverifyFeatures`).
* An auth entry may name an Ed25519 signer. Its slot is verified as Ed25519 over the final message, and its ML-DSA
  signature over the signing payload, as for native accounts.
* An Ed25519-only transaction with an auth instruction is now verified too. The bank's old rejection of such
  transactions (`check_mldsa_account_transaction`) is lifted under the gate.
* Fees and cost: the entry is priced like a native ML-DSA signer (the fee and cost models count auth entries).
* Client: `x1_mldsa_account::builder::build_v1_rekeyed_transaction`.
* Replay (SIGAUDIT GD2) routes such transactions to the same verifier, so a block never holds one whose entry was not
  verified.
* **Dedup (S16).** The second status-cache key (`mldsa_signing_payload_hash`, a hash of the signing payload) covers
  native ML-DSA signers only. A re-keyed transaction is deduplicated by its message hash and signature, as any
  Ed25519 transaction: the ML-DSA signature is inside the message, so the same payload signed again (a randomized
  ML-DSA signature, then a new Ed25519 signature over the new message) is a different transaction and executes
  again. Only the holder of both keys can produce it, and it is deterministic. Clients retry by resending the same
  wire bytes, never by re-signing (as for native accounts); a recent blockhash bounds the window, as for Ed25519.
* **Activation boundary** (external audit M3). While re-key auth is off, sigverify drops an Ed25519-only v1
  transaction with an auth instruction (the bank refuses it too, but only while `enable_mldsa_accounts` is active).
  This is leader policy only, and it also drops that shape while `enable_mldsa_accounts` is off, where only the TPU
  drops it and the bank used to process it (the instruction failed and the fee was paid; Review 15 nit 5). Banking
  re-checks a transaction sanitized in an earlier epoch (`resanitize_transaction_minimally`): if re-key auth activated
  since, an Ed25519-only v1 transaction with an auth instruction is refused, because its entry was never verified and
  replay would mark the block dead. Tests: `solana-perf` `test_verify_packet_drops_unverified_rekey_auth`,
  `solana-runtime` `test_resanitize_refuses_unverified_rekey_auth_across_activation`.

**The sunset** (`require_mldsa_rekey_signature`, `Bank::check_rekeyed_signers` in `check_transactions`, before fees).
For every Ed25519 signer with a record, the transaction is refused (`SignatureFailure`: not processed, **no fee**, fee
payer included) unless:
* it carries an auth entry for that signer index whose key opens the commitment (its signature was verified by
  sigverify);
* the record is among its static account keys (add `x1_mldsa_rekey_program::prove(A)`). The record is then read under
  the transaction's account lock, so a `replace` in a parallel batch cannot race the check.
* the transaction is v1 (external audit I3): entries of legacy and v0 transactions are never counted, since only v1
  entries are verified by sigverify and replay.

**The final gate** (SIGAUDIT GD2 step 2, `require_mldsa_transaction_signers`, opt-in; effective only together with
the sunset, its prerequisite). In the same check, an Ed25519 signer **without** a record is refused too
(`SignatureFailure`, not processed, no fee, fee payer included), for every transaction version. With the sunset every
Ed25519 signer then needs an auth entry by its committed ML-DSA key: no transaction is authorized by Ed25519 alone.
Native ML-DSA signers (marker slots) are unaffected. Test: `solana-runtime` `test_require_mldsa_transaction_signers`
(with and without the sunset: a plain v1 and a legacy Ed25519 transaction refused, no fee; re-keyed and native
ML-DSA signers accepted; inert without the sunset).

Whether a signer *has* a record is read without a lock. That is deterministic because records are created only
before the sunset and never closed. Signers without a record are unaffected (the "policy: allowed" row).

**Per-bank cache** (phase 3, review 2 nit; `check_transactions::X1RekeyRecordCache`). Under the sunset the set of
records cannot change within a bank (registration is closed in that bank, `RegistrationClosed`, and no instruction
closes a record), so each bank caches, per signer, whether it has a record and where. Only existence is cached: a
record's content can change in the same block (`replace`), so it is read again every time, under the transaction's
lock. Without the sunset nothing is cached (a registration in the bank could create a record). Each bank starts with
an empty cache (a child does not inherit it), and it holds at most 65,536 signers. The cache is not part of any hash.
Cost while the gate is active: one PDA derivation and one account lookup the first time a bank sees an Ed25519 signer,
then nothing for a signer without a record and one account read for a signer with one.
Test: `solana-runtime` `test_mldsa_rekey_commitments` (cached existence under the sunset, nothing before it; a
`replace` in the same bank is seen; a child bank starts empty).

**Limits.**
* One ML-DSA entry per transaction (`MAX_AUTH_ENTRIES = 1`): at most one re-keyed signer per transaction.
* Sizes (asserted in the tests):
  * a re-keyed ML-DSA-44 transfer and an ML-DSA-44 `register` both fit 4,096-byte v1;
  * ML-DSA-87 needs `enable_tx_v1_8k`.
* Stake accounts with Ed25519 authorities stay frozen under `require_mldsa_stake_authority` (gap 2, which looks at the
  authority's key type, not at re-key records).
* Dev clusters that activated the old (then unread) `enable_mldsa_account_rekey` at genesis get the builtin at the
  binary upgrade. Real clusters must not have activated it (README, activation step 7).

**Tests.**
* `x1-mldsa-account`: `tests::rekey_auth::*`. Accepted only with the flag; both signatures needed; ML-DSA-87 needs its
  gate.
* `x1-mldsa-rekey-program`: record layout and proof context.
* `solana-perf`: `test_rekey_auth_entries_are_verified_with_the_gate`.
* `solana-runtime`: `test_mldsa_rekey_commitments` (before / under the sunset), end to end through full signature
  verification and the bank:
  * register, write-once, wrong proof;
  * re-keyed transactions with and without the record or the right key;
  * corrupted ML-DSA signature;
  * fee payer not charged;
  * bystander unaffected;
  * `replace` by the committed key only, with the sequence, and not with a signature made for another cluster;
  * registration closed under the sunset.
