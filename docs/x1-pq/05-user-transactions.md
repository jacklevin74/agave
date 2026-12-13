# Gap 5: user transactions and fee payers on Ed25519 addresses

Status: **design**, plus a **prototype of the re-key rule** (`x1_mldsa_pq::rekey`, tests).
Gate: `enable_mldsa_account_rekey` (`DUknCRDU52VjBJjT4dBhJbGcV7ciAyL3cVHME6ypEqC9`). Declared, not read.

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
* registering needs A's Ed25519 signature **and** an ML-DSA signature by the committed key over (A, genesis hash), as a
  proof of possession;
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

**Engineering cost (why this is L).**
* Sigverify is stateless today (`perf/src/sigverify.rs`). Phase 2 needs a read-only lookup of re-key records in TPU
  sigverify and replay: an in-memory map from the root bank, updated per slot, plus a re-check at execution (the same
  pattern as `check_transactions.rs:421` re-checking X1 gates).
* The auth instruction format already carries (signer index, scheme, public key, signature). Phase 2 lets the signer
  index point at an **on-curve** signer whose record opens the key, in addition to native addresses.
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

## 6. Verified already / open

* Verified in tree: ML-DSA transfer and ML-DSA fee payer (`runtime/src/bank/tests.rs:14094`).
* Open (tests to add): native ML-DSA address as durable-nonce authority, stake authority (core-BPF stake), upgrade
  authority, SPL token owner. These programs only check the signer flag, so they should work, but this is UNVERIFIED.
