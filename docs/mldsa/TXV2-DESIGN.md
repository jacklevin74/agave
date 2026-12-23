# X1 Solana TxV2 Compatibility Design (SIMD-0759)

## 1. Authoritative Specification Sources

- **SIMD-0759 (Typed Transaction Signers):**
  `https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0759-typed-transaction-signers.md`
- **SIMD-0385 (Transaction V1):** Base message format extended by SIMD-0759 (identical message layout, differing only in `VersionByte` and `TypedSignatures`).
- **SIMD-0742 (8,192 B Transaction Size Cap):** X1 `enable_tx_v1_8k`.
- **SIMD-0784 (12 KB Transaction Size Cap, proposed):** X1 `enable_tx_v1_12k`, 12,288 B.
- **@solana/kit experimental/tx-v2 reference:**
  `https://raw.githubusercontent.com/anza-xyz/kit/experimental/tx-v2/examples/v2-transactions/src/example.ts`

## 2. Wire Format (SIMD-0759)

A v2 transaction is identical to a SIMD-0385 v1 transaction except:

1. **VersionByte:** `130` (`0x82`, i.e., `MESSAGE_VERSION_PREFIX | 2`) instead of `129` (`0x81`).
2. **Message:** Identical to v1 (header, config mask, static account keys, lifetime/blockhash, instructions). Every field is encoded and sanitized identically to v1.
3. **TypedSignatures:** Replaces v1's fixed-size `[Signature; num_required_signatures]` tail with `num_required_signatures` concatenated typed signatures ending at the exact end of the transaction buffer:

```text
typed_signature = scheme       (1 byte)
               || bump         (BUMP_LEN bytes)
               || public_key   (PK_LEN bytes)
               || signature    (SIG_LEN bytes)
```

### Signature Schemes

| Scheme | Algorithm | BUMP_LEN | PK_LEN | SIG_LEN | Total | Activation |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `0x00` | Ed25519 | 0 B | 0 B | 64 B | 65 B | `enable_tx_v2` (SIMD-0759) |
| `0x01` | ML-DSA-44 | 1 B | 1,312 B | 2,420 B | 3,734 B | `enable_tx_v2` (SIMD-0759) |
| `0x80` | ML-DSA-87 (X1 extension, experimental range) | 1 B | 2,592 B | 4,627 B | 7,221 B | `enable_tx_v2` + `enable_mldsa_87` |

`0x02` is reserved (ML-DSA-65 / future Solana schemes) and rejected. `0x03` is unknown in v2 and rejected like any other unknown scheme; custom v1 keeps its own ML-DSA-87 byte, 3.

### Typed Signer Address Derivation (SIMD-0759)

For non-Ed25519 schemes (`0x01`, `0x80`):

```text
address = sha256(
    "typed-signer" ||
    scheme ||
    sha256(public_key) ||
    bump ||
    SYSTEM_PROGRAM_ID ||
    "ProgramDerivedAddress"
)
```

- `address` MUST be off-curve (fails Ed25519 point decompression, identical to `Pubkey::create_program_address`).
- Validators MUST accept any bump in `0..=255` that yields an off-curve address equal to `Addresses[i]` (canonical bump is NOT enforced on-chain, though wallets SHOULD use `find_program_address`).

### Signing Context (SIMD-0759)

Pure ML-DSA (FIPS 204 Algorithm 3, `ML-DSA.Verify`) over the exact serialized message bytes (starting with `0x82`, prior to `TypedSignatures`), with the 32-byte signer address `Addresses[i]` as the FIPS 204 context string `ctx`. Verified through X1's single consensus verifier (`x1-mldsa-verify` / AWS-LC).

### Entry Merkle Hashing (SIMD-0759)

In `Entry::hash_transactions` / PoH Merkle tree construction, each typed signature contributes **only its raw `signature` field bytes** as a leaf (64 B for Ed25519, 2,420 B for ML-DSA-44, 4,627 B for ML-DSA-87). `scheme`, `bump`, and `public_key` are NOT hashed.

### Transaction ID and Replay Deduplication

- Because `TypedSignatures` sit outside the signed message, `message_hash = VersionedMessage::hash_raw_message(message_bytes)` is invariant under hedged re-signing by any signer. Standard status-cache `message_hash` deduplication prevents replay for **any number of ML-DSA signers** (removing the custom v1 `MAX_AUTH_ENTRIES = 1` restriction).
- For internal 64-byte `Signature` maps (status cache, RPC `getSignatureStatuses`, `SVMTransaction::signature()`), an Ed25519 typed signature uses its 64-byte signature directly, and an ML-DSA typed signature derives a deterministic 64-byte representative ID `sha256(sig) || sha256(0x01 || sig)` (high entropy in every 20-byte window).

## 3. X1 Integration & Coexistence

- **Feature gate:** `enable_tx_v2` in `agave-feature-set`, gated alongside `enable_x1_tx_v1_fees` so v2 transactions are always priced under v1/v2 fee rules.
- **Size limits:** legacy / v0 1,232 B; v1 and v2 4,096 B by default, 8,192 B with `enable_tx_v1_8k` and **12,288 B** with `enable_tx_v1_12k`. Static limits match v1 (12 signatures, 96 accounts). 12,288 B fits 3x ML-DSA-44 (11,202 B of typed signatures) or 1x ML-DSA-87 (7,221 B) plus a message, but not 2x ML-DSA-87 (14,442 B).
- **Two cap gates:** the 12,288 B cap has its own gate, `enable_tx_v1_12k` (`H1pGZU7CKRx4aBFUB1a9WKUNXtZf8YHRQNFgeBhb5RGG`), so it changes only when that gate activates, never because a node was upgraded. `enable_tx_v1_8k` keeps its 8,192 B meaning. The new gate lists `enable_tx_v1_8k` as its prerequisite (`X1_GATE_PREREQUISITES`: checked by the genesis and activation tools, not by the runtime). If it is active alone, the cap is 12,288 B and the size surcharge applies.
- **Limits that are not gated (accepted):** the QUIC stream limit (12,288 B, up to 768 KiB of large-transaction data per connection), the RPC base64 input limit (16,384 characters) and the static size ceiling (12,288 B) apply as soon as the binary runs, with every gate off, because those layers cannot see the feature set. The bank and sigverify enforce the gated cap, so consensus is unaffected; the extra cost of junk traffic is accepted.
- **Transport and buffers:** TPU and TPU-forward QUIC streams take 12,288 B whatever the gates (the per-stream receive window stays 4,096 B, so a full-size stream needs more round trips); at 64 large transactions in flight, one connection holds at most 768 KiB. RPC accepts 16,384 base64 characters; base58 stays capped at 1,232 raw bytes. The greedy scheduler's entry target (about 4.6 KB) is below one full-size transaction, which is then sent on its own.
- **Cannot carry 12,288 B:** the external scheduler bridge (`--enable-scheduler-bindings`) is limited to 4,096 B by its shared-memory allocator and drops larger packets (`tpu_to_pack` `dropped_oversize`).
- **Numbers at 12,288 B (fee and cost rules unchanged):** the size surcharge is at most (12,288 - 4,096) x 10 = 81,920 lamports; the 16 MiB per-block v1 / v2 byte budget (set while `enable_tx_v1`, a cap gate, or v2 acceptance is on) holds 1,365 full-size transactions (2,048 at 8,192 B); the instruction-data cost (bytes / 4) is at most about 3,072 CU.
- **Fees & cost model:** v2 transactions use header `TransactionConfig` (CU limit, priority fee, heap, loaded data) and X1's v1 fee model (`enable_x1_tx_v1_fees`, `enable_mldsa_fee_model`, per-byte large transaction surcharge, and ML-DSA-44 / ML-DSA-87 verify CU accounting populated from v2 typed signatures).
- **Deliberate deviation from SIMD-0759 (fees):** SIMD-0759 charges one signature fee per signature whatever its scheme. X1 additionally prices ML-DSA typed signers: the ML-DSA-44 / ML-DSA-87 verify compute units and the per-byte surcharge on large transactions. A fee computed from the SIMD alone is therefore too low on X1 for a transaction with ML-DSA signers.
- **Coexistence with custom v1 (`enable_mldsa_accounts`):** Kept intact; existing v1 native ML-DSA accounts and `mldsa-rekey` continue working unchanged.
- **Re-key and `require_mldsa_transaction_signers`:** Under `require_mldsa_transaction_signers`, any v2 signer using a PQ typed scheme (`0x01` or `0x80`) satisfies the requirement. Ed25519 (`0x00`) signers in v2 remain subject to `require_mldsa_rekey_signature` and `require_mldsa_transaction_signers`. Multi-signer flows (validator anchor/identity changes, vote account creation, payer != authority, `*Checked` authority handovers, 2-of-2 multisig) work natively in v2 with 2x ML-DSA-44.

### v2 in blocks

The leader records v2 transactions into entries, and they are read back from the ledger.

- **Representation:** `VersionedTransaction.signatures` holds the 64-byte identifiers. The encoded typed signatures travel as an opaque `TypedSignatureTail` (one pointer) in the second field of `VersionedMessage::V2` and `SanitizedMessage::V2`. It is not part of the message and serde skips it.
- **Wire format:** wincode writes and reads `0x82 || message || typed signatures` for `VersionedTransaction`, so `Vec<Entry>` and `BlockComponent` round trip byte for byte. Legacy, v0 and v1 encodings are unchanged. `VersionedTransactionV2` converts to and from it.
- **Fail closed:** a v2 value without its typed signatures (for example one built by hand, or passed through serde) does not sanitize or serialize. So does one whose `signatures` no longer match the typed signatures. `VersionedTransaction::verify_and_hash_message` and `SanitizedTransaction::verify` reject every v2 transaction; typed signatures are verified from transaction views.
- **Signature metadata:** the view path and the `VersionedTransaction` path both count ML-DSA signers from the typed signatures.
- **Transactions per entry:** the preallocation bound counts 152 bytes per transaction (`TRANSACTION_PREALLOC_SIZE`), the size of `VersionedTransaction` before v2, so v2 does not change which blocks are accepted.
- **PoH:** `hash_transactions` and `next_hash` hash the raw signature fields, matching replay.
- **RPC:** `binary`, `base58` and `base64` return the wire bytes. `json` and `jsonParsed` add `typedSignatures`, a list of `{scheme, signer, signature}` with a base64 signature. `scheme` is a decimal number: 0 (Ed25519), 1 (ML-DSA-44) or 128 (ML-DSA-87, `0x80`).
- **Protobuf storage:** `Message.typed_signature_tail` keeps the typed signatures through bigtable.

Remaining gaps:

- `getFeeForMessage` sees only the message, which does not name signature schemes, so it does not include ML-DSA typed signer costs or the size of their typed signatures. It under-quotes such a transaction, by 144,000 lamports or more per ML-DSA-44 signer. There is no API for the schemes; wallets must add the cost themselves.
- The `accounts` transaction detail level lists identifiers only, not typed signatures.
- `solana-cli` and `ledger-tool` display output shows identifiers only.
- Signing through `VersionedTransaction` (`try_new`, `try_partial_sign`) rejects v2.
- `banks-server` (and so `banks-client` / `program-test`) does not verify v2 signatures. Its commitment path (`process_transaction_with_commitment_and_context`) refuses every v2 transaction, including an Ed25519-only one, because it calls `SanitizedTransaction::verify`. Its metadata path (`process_transaction_with_metadata_and_context`) executes a well-formed v2 transaction without verifying its signatures, as it does for every other version. It is an in-process test server.
- Software built on the unpatched upstream `solana-transaction` crate cannot decode a block that holds a v2 transaction.

## 4. Owner Decisions

Items marked **Decided** were decided on 2026-12-22.

1. **Custom v1 (`enable_mldsa_accounts`) lifecycle. Decided: keep.** The X1 ML-DSA v1 format stays alongside TxV2. It is neither removed nor deprecated, and its own scheme byte (ML-DSA-87 = 3) is unchanged.
2. **ML-DSA-87 scheme ID. Decided: `0x80`** (experimental range, so a later Solana SIMD cannot collide with it), gated on `enable_mldsa_87`. The scheme byte is part of the typed signer address derivation, so an address derived under the earlier `0x03` is a different address.
3. **Transaction size cap. Decided: 12,288 B** for v1 and v2, behind a gate of its own, `enable_tx_v1_12k`. `enable_tx_v1_8k` stays at 8,192 B.
4. **PR #5 per-byte pricing:** Once PR #5 merges into `fix/audit-pr2-mustfix`, v2 transactions will automatically inherit every-byte pricing via the shared v1/v2 fee path.
