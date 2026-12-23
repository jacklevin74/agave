# ML-DSA feature rollout

All of the PRs named below ship together in the combined ML-DSA release (PR #71, branch `feat/mldsa-v41-combined`). Recommended activation order: below and [TECH-DESIGN-GUIDE.md](TECH-DESIGN-GUIDE.md) §16.

## Gates and keys

The single gate table (checked against `feature-set/src/lib.rs`: ids, `FEATURE_NAMES`, `FeatureSnapshot::accepts_tx_v1`). "activation step" refers to the recommended order below.

| gate | public key | what it does | requires | activation step |
|---|---|---|---|---|
| `enable_tx_v1` | `4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv` (the X1 v4.1 id; the upstream id `txv1aq4pp281…` is not used) | v1 (SIMD-0385) transactions, up to 4,096 bytes, **accepted only while `enable_x1_tx_v1_fees` is active as well** (X1); the per-block budget `MAX_BLOCK_TX_BYTES` (16 MiB) on the wire size of the v1 transactions in a block | `enable_x1_tx_v1_fees` (enforced in code: v1 is accepted only while both are active) | 1 |
| `enable_x1_tx_v1_fees` | `8oRe69f7enbEmxG4ZsKE2gSPTAK88sH7QryPARjSQQLZ` | the **v1 fee rules** (below) for every v1 message; v1 transactions are rejected (`UnsupportedVersion`) unless it is active together with `enable_tx_v1` | `enable_tx_v1` (on its own it accepts nothing) | 1 |
| `enable_tx_v1_8k` | `AXdmPqqvmpXcrnNkeXChQR25v27ntCdPqb8Cr8HuHSXf` | v1 and v2 transactions up to 8,192 bytes, 10 lamports per byte above 4,096 | `enable_tx_v1` + `enable_x1_tx_v1_fees` (the size applies to v1 and v2) | 4 |
| `enable_tx_v1_12k` | `H1pGZU7CKRx4aBFUB1a9WKUNXtZf8YHRQNFgeBhb5RGG` | v1 and v2 transactions up to 12,288 bytes, same surcharge | `enable_tx_v1_8k` (checked by the genesis and activation tools, not by the runtime) | 9 |
| `enable_tx_v2` | `5E5aQuFrE6RbbZhdyxVHnGpw4QeteEmeKhs5JGajk677` | v2 (SIMD-0759) transactions with typed signatures, accepted only while `enable_x1_tx_v1_fees` is active; the per-block byte budget then applies to v2 as well. ML-DSA-87 signers also need `enable_mldsa_87` ([TXV2-DESIGN.md](TXV2-DESIGN.md)) | `enable_x1_tx_v1_fees` (enforced in code: v2 is accepted only while both are active) | 10 |
| `enable_mldsa_precompile` | `5TBRDATkPMEhjpmD3RLsbnCwkKtFmg5Z4rFzktoZNXSP` | the ML-DSA precompile (`MLDSASigVerify1111…`) verifies signatures, in v1 transactions only (a legacy / v0 transaction with an instruction to it is rejected, `UnsupportedVersion`, no fee); block cost and the v1 fee charge 14,400 CU per ML-DSA signature (at most 8 counted per instruction); the reserved context `x1-mldsa-account-v1` is refused | v1 accepted (`enable_tx_v1` + `enable_x1_tx_v1_fees`): the precompile runs in v1 only | 2 |
| `enable_mldsa_fee_model` | `DPuiwamJ446r1iJWQ9nwnhwVWtRYnHLyLv5kuz8NBec8` | the per-signature price and the 1,500-lamport minimum fee for every message, the v1 fee rules, and the vote fee exemption for legacy messages only | – | 1 |
| `enable_mldsa_verify_syscall` | `AHanGrTupWzUi8wgUgbWUQiwuBViBcRedgMqCsCMUiE9` | the `sol_mldsa_verify` syscall (public key read from account data); refuses the reserved context (`ReservedContext`, 6) | – in code; in practice v1, since a signature carried in the transaction (2,420 / 4,627 B) does not fit a 1,232-byte legacy one | 2 or 3 (with the precompile or later) |
| `enable_mldsa_accounts` | `J8YeiSAMewRp3RNK6wZhct8TrXZZFaRdMTEDsjdSJBUh` | native ML-DSA accounts ([native-accounts.md](native-accounts.md)); a processed native ML-DSA transaction is also keyed on its signing payload in the status cache, and a batch also rejects a second transaction with the same signing payload, so a re-signed copy is `AlreadyProcessed` in a later batch and in the same batch (banking and replay agree) | v1 accepted (native signers exist only in v1) | 4 |
| `enable_mldsa_87` | `GzxqSKRLMNGVr9CL3ZezfJBoskgeQrmoQLEMx4Na8yVB` | ML-DSA-87 in the precompile, `sol_mldsa_verify` and native accounts, priced at 38,400 CU per signature ([mldsa-87.md](mldsa-87.md)) | `enable_tx_v1_8k` for every ML-DSA-87 transaction that carries a signature; acts through the precompile, the syscall and `enable_mldsa_accounts` | 5 |
| `enable_mldsa_identity_binding` | `D1MQRyXT4hVcR5JVRU5cuGQMrY4t9XQ1TNySEH8QJpdz` | validators started with `--mldsa-identity` publish the binding of their ML-DSA identity key to their node identity in gossip (`MlDsaIdentityBindingChunk` values, one per packet); every node assembles, verifies (AWS-LC) and caches the bindings ([IDENTITY-KEYS.md](IDENTITY-KEYS.md)). Not a consensus rule: no bank-hash effect. While inactive, nothing is produced, accepted or forwarded | – | 6 (any time after the release rule; independent of the others) |
| `enable_mldsa_identity_anchor` | `HpAdT1iXhao5v6XRhDAbFbTcAETmNzw7Mx64552rFpZj` | the vote program accepts the ML-DSA identity anchor instruction (tag `0x58314941`): a commitment to the validator's ML-DSA identity key in the last 128 bytes of its vote account, set by the new key (proof of possession) and rotated by the anchored key, always with the Ed25519 signatures of the node identity and of the vote account's authorized withdrawer; the ML-DSA signature is an ML-DSA precompile instruction in the same transaction; replay-safe (sequence, and the anchored slot for a re-created account) and bound to the cluster (genesis hash in the signed message). While a vote account holds an active anchor, `UpdateValidatorIdentity` to another identity and a withdraw of the whole balance (close, and so the withdraw / re-initialize reset) also need the anchored key's ML-DSA signature (decision of 2026-12-08). Before activation the instruction fails like any unknown vote instruction; vote accounts and bank hashes are unchanged. Anchors also pin the gossip binding cache ([IDENTITY-KEYS.md](IDENTITY-KEYS.md) §5) | `enable_mldsa_precompile`, v1 accepted, `enable_tx_v1_8k` (the transaction is 4.3-7.9 KB); `enable_mldsa_87` for an ML-DSA-87 key | 7 |
| `enable_mldsa_slot_signatures` | `36uSbzAU1zyGFgWkkUSeoKo1QcDsfLJfyDmgSZmCBm5u` | leaders started with `--mldsa-identity` end each slot with a trailing signature FEC set (the ML-DSA signature over the merkle root of the slot's last entry FEC set); replay (TowerBFT blocks) recomputes the signed root from the slot's FEC-set chain and marks dead a full slot whose leader has an anchor and no valid signature, or that carries an invalid one or a broken chain; the leader's anchor is that of the vote account the leader schedule keyed the slot by (the pin, artifact T1/T2), in the parent bank, so every staked vote account needs its own anchor; leaders without an anchor are accepted. Block-format change: before activation nothing is produced and a slot ending with the set is dead ([IDENTITY-KEYS.md](IDENTITY-KEYS.md) §6) | – in code; useful after `enable_mldsa_identity_anchor` (without anchors nobody is required to sign) | 8 |

The X1 dev team holds every key except `enable_tx_v1` (the X1 v4.1 id, not the upstream one). The keypairs are kept off-repo. This is dev code: rotate the keys before any public cluster (owner decision 2026-12-08, R9b: at activation, not in #71; see the activation checklist below).

### New ids in this revision

Every ML-DSA gate changed behavior between earlier heads of PR #71 and this one, so each was given a new id (and a new keypair), and nothing activated under an old id can mean the new behavior:

| gate | old id | why |
|---|---|---|
| `enable_x1_tx_v1_fees` | (new gate) | the v1 fee rules used to be switched on by `enable_tx_v1`, changing an existing gate's meaning in place |
| `enable_tx_v1_8k` | `CE7PWv…` | the block byte budget moved to `enable_tx_v1` and counts v1 bytes only |
| `enable_tx_v1_12k` | (new gate) | the 12,288-byte cap; `enable_tx_v1_8k` keeps its 8,192-byte meaning |
| `enable_mldsa_precompile` | `7SRDB3…` | v1 only; at most 8 signatures counted per instruction; reserved context |
| `enable_mldsa_fee_model` | `AEWwXh…` | at most 8 signatures counted per instruction |
| `enable_mldsa_verify_syscall` | `5co3FD…` | reserved context; level-87 gate checked before the length checks |
| `enable_mldsa_accounts` | `A27ygq…` | signing-payload status-cache key |
| `enable_mldsa_87` | `CHeGhZ…` | its -87 handling changed across PR heads |

`enable_tx_v1` keeps its id, but **its meaning changes** in this release: it also switches on the per-block v1 byte budget, and v1 transactions are accepted only while `enable_x1_tx_v1_fees` is active as well. A v4.1 binary and this binary therefore disagree once it is active (for example on a block with more than 16 MiB of v1 transactions, or on any v1 transaction while `enable_x1_tx_v1_fees` is inactive), which is why it is under the release rule below. It keeps its id because neither change can affect a block that was valid before it is active (v1 transactions cannot exist before), and because it is inactive on every X1 cluster: on 2026-12-07 its feature account did not exist on mainnet (`rpc.mainnet.x1.xyz`, v4.1.3) or testnet (`rpc.testnet.x1.xyz`, v4.2.2).

## v1 fee rules

The v1 fee rules apply to every v1 message while `enable_x1_tx_v1_fees` is active. They also apply when either ML-DSA fee gate (`enable_mldsa_fee_model`, `enable_mldsa_precompile`) is active. See `solana_fee::FeeFeatures::v1_fee_rules`. Under these rules:

- The configured `TransactionConfig.compute_unit_limit` prices the non-builtin instructions. An unset limit is 0.
- Compute-budget instructions inside the v1 message are ignored for the fee, just as they are ignored for execution limits.
- The fee is at least `MINIMUM_BASE_FEE` (1,500 lamports).
- Once `enable_mldsa_precompile` is active, each ML-DSA precompile signature costs 14,400 CU (144,000 lamports; ML-DSA-87 38,400 CU with `enable_mldsa_87`). A 0-signature instruction is charged as 1, an instruction declaring more than 8 as 8 (the precompile rejects both).

Legacy and v0 pricing is unchanged by `enable_tx_v1`, `enable_x1_tx_v1_fees` and `enable_mldsa_precompile`. Only `enable_mldsa_fee_model` changes it. ML-DSA precompile instructions never run in legacy / v0 messages (rejected while the precompile is active), so the precompile needs no builtin-cost entry for them.

## Upgrade notes for transaction v2 and the 12,288-byte cap

* **Cap.** 12,288 bytes is behind `enable_tx_v1_12k`. Installing this binary does not change what replay accepts:
  with only `enable_tx_v1_8k` active, v1 and v2 transactions over 8,192 bytes are still rejected. Activate
  `enable_tx_v1_12k` after every validator runs this release.
* **v2 ML-DSA-87 scheme.** The scheme byte is `0x80` (earlier builds of this branch used `0x03`, which v2 now
  rejects). The byte is part of the typed signer address derivation, so an address derived under `0x03` differs from
  the one derived under `0x80`. There is no migration code: anything funded at an old address cannot be signed for
  with a v2 transaction. Custom v1 addresses are not affected. On a test cluster where an earlier build already has
  `enable_tx_v2` active, upgrade every node together or reset the cluster.
* **Geyser plugins must be rebuilt** against this release before the validator loads them, even with every gate off.
  `VersionedMessage` and `SanitizedMessage` gained a `V2` variant, which changes the layout of types that the plugin
  interface passes by reference. The host checks no ABI version: a plugin built against the upstream crates can read
  wrong memory. Build it with the same `[patch.crates-io]` entries as this repository.

### Before the first v2 transaction lands

* Software built on the upstream `solana-transaction` / `solana-message` crates (indexers, explorers, bridges,
  Bigtable readers) cannot decode a block that holds a v2 transaction. Update it first.
* The RPC signature ID of an ML-DSA typed signer is a hash of the signature. Signing is deterministic in the X1 tools,
  so resending or re-signing gives the same ID. A client that uses hedged signing gets a new ID on every re-sign:
  only one copy lands, and the other IDs never confirm.
* `getFeeForMessage` sees only the message, so it under-quotes a v2 transaction with ML-DSA signers (144,000 lamports
  or more per ML-DSA-44 signer). There is no API change; add the cost on the client.
* The external scheduler bridge (`--enable-scheduler-bindings`) carries at most 4,096 bytes and drops larger
  transactions.

## Activation order

- **`enable_x1_tx_v1_fees` and `enable_tx_v1`: either order, enforced in code.** v1 transactions are accepted only while both are active (`FeatureSnapshot::accepts_tx_v1`: bank verification, `check_transactions`, sigverify, RPC). Without this a v1 transaction could execute while priced from compute-budget instructions (a `SetComputeUnitLimit(0)` instruction would buy a 1,400,000-CU transaction for 1,500 lamports). Activating `enable_tx_v1` alone therefore enables nothing but the byte budget (e2e run `tx-v1-only`).
- **Precompile on, fee model off.** v1 ML-DSA transactions pay 14,400 CU per signature plus the configured limit, the same as with the fee model; legacy / v0 transactions with a precompile instruction are rejected.
- **Block cost.** ML-DSA signatures enter block cost exactly when the precompile verifies them.

Recommended order:

1. `enable_x1_tx_v1_fees` and `enable_tx_v1` (v1 is accepted once both are active) and `enable_mldsa_fee_model`.
2. `enable_mldsa_precompile`.
3. `enable_mldsa_verify_syscall`, at the same time as the precompile or later.
4. `enable_mldsa_accounts` and `enable_tx_v1_8k`.
5. `enable_mldsa_87`, with or after `enable_mldsa_accounts` and `enable_tx_v1_8k` (before `enable_tx_v1_8k` a native ML-DSA-87 transaction is simply too large).
6. `enable_mldsa_identity_binding`, independent of steps 1-5. It changes gossip only, not bank hashes. It still waits for the release rule: a v4.1 node cannot decode a binding chunk and drops each packet that holds one (one chunk per packet, so nothing else is lost). Operators first add `--mldsa-identity <KEYFILE>` (from `mldsa-cli identity-keygen`).
7. `enable_mldsa_identity_anchor`, after steps 2, 4 and 5 (the anchor transaction is an ML-DSA precompile transaction over 4,096 bytes). A vote-program change: it changes bank hashes once used. Validators then run with `--mldsa-identity` and anchor their key (`mldsa-cli identity-anchor`, signed by the node identity and the vote account's withdrawer), early: an anchored validator cannot be locked out by an Ed25519 forger in replay (for the identity-keyed side see [KNOWN-LIMITS.md](KNOWN-LIMITS.md), "Moving stake moves the pin"), an unanchored one can until `require_mldsa_identity_anchor` (gap 4, [docs/x1-pq/04-mandatory-anchoring.md](../x1-pq/04-mandatory-anchoring.md)) is active (under that gate the withdrawer is an ML-DSA account, which a forger of Ed25519 cannot sign for). Anchor the vote account that holds the validator's stake, each one if there are several (artifact T1/T2). A test cluster on which an older build activated this gate must be reset first (the record and message layouts changed under the same id). Operators back up the anchored key: changing the vote account's node identity or closing it needs it from then on (`mldsa-cli identity-change`, `vote-close`), and a lost key cannot be replaced on that vote account. Key files must be mode 0600 (refused otherwise).
8. `enable_mldsa_slot_signatures`, after step 7 and once the validators that anchored run with their key (an anchored leader that does not sign loses its slots). A block-format change: a node without this release marks every signed slot dead. Once it is active, an anchor set or rotated later is enforced from the next block on the same fork ([IDENTITY-KEYS.md](IDENTITY-KEYS.md) §6a): operators load the key before anchoring it, and both keys (`--mldsa-identity` + `--mldsa-identity-next`) before rotating. The trailing signature set costs 77,792 B per slot, about 194 KB/s per node (decided 2026-12-08: kept as is). Votes stay Ed25519 by decision (wait for a post-quantum Alpenglow certificate, [IDENTITY-KEYS.md](IDENTITY-KEYS.md) §8).
9. `enable_tx_v1_12k`, after `enable_tx_v1_8k` (step 4), if transactions over 8,192 bytes are wanted.
10. `enable_tx_v2`, after `enable_x1_tx_v1_fees` (step 1). Activate `enable_mldsa_fee_model` (step 1) first as well.

### Activation checklist

Before the first gate is activated on any public cluster:

1. **Rotate the dev gate keys** (owner decision 2026-12-08, R9b: done at activation, not in #71): generate
   custody-held keypairs for every gate except `enable_tx_v1`, put their public keys into `feature-set/src/lib.rs`
   in a release that every validator then runs, and update the ids in these docs. Never activate a gate under a
   dev key.
2. Every validator runs that release (release rule below).
3. Re-check that `enable_tx_v1` is inactive on the cluster (command below).
4. Activate in the order above, one epoch or more apart.

## Target cluster and release plan (owner decisions, 2026-12-17)

Decided by the owner:

* **A new cluster only.** The PQ release (PR #2, #3, #4) targets a new cluster, not the existing X1 mainnet or testnet.
* **Shipping.** A fresh release branch from `alpenglow-base-v4.5.0` takes PR #2, then #3, then #4, in reviewable pieces.
  The branch is not created yet.
* **Activation bar.** No gate may be activated until a live run with the gates on reaches under 10 % skipped slots and
  a p90 confirmation latency of about 1 s. For reference, LIVE31 run C (FEC signatures off) had 15–16 % skipped and
  about 1.0 s p90; run B (gates on) had 18–39 % skipped and 0.5–14 s p90.
* **Governance key.** A new governance key is generated offline by the owner, who holds it and its backup. It is not
  generated by any tool or person working on this repository.
* **Ed25519 stake freeze (section 3 item 4).** `require_mldsa_stake_authority` freezes every Ed25519-controlled stake
  authority, stake pool users' deposits and withdrawals through their Ed25519 wallets included
  ([docs/x1-pq/02](../x1-pq/02-vote-stake-authorities.md)). This is confirmed for mainnet. **Stake pools and stake
  holders must get advance notice before the gate is activated**, with time to move their authorities to ML-DSA
  addresses.

Not decided yet: the human reviewer before mainnet is still to be named.

**Operator rules (section 3):**

* Activate `enable_mldsa_repair_ping` together with `enable_mldsa_repair_sessions`, always (item 5;
  [docs/x1-pq/09](../x1-pq/09-repair.md) §6).
* Never reuse an identity key (ML-DSA or Ed25519) across clusters: use separate keys per cluster (item 19;
  [docs/x1-pq/A](../x1-pq/A-binding-in-consensus.md)).
* Replayed ML-DSA repair pings are answered each time. Each answer costs the requester one verification, at most 32
  per second per node, about 2x amplification. This is bounded and accepted (item 17;
  [docs/x1-pq/09](../x1-pq/09-repair.md) §6).
* Peer attestation (`enable_mldsa_peer_attestation`, `enable_mldsa_server_attestation`) is enforced only once at least
  95 % of the epoch's stake has a verified CRDS attestation (`enable_mldsa_crds_attestation`) for 30 s, and no longer
  below 90 % (item 2; [docs/x1-pq/08](../x1-pq/08-quic-tls.md) §5.2). Activate the CRDS attestation gate first:
  without it peer attestation refusals are never enforced. Before activating the peer gates, check the
  `x1_mldsa_network_attestations` datapoint field `peer_attesting_stake_bps` (measured while the CRDS attestation gate
  is active), and after it `peer_refusals_enforced`. Verified attestations are kept whatever their age, so once
  enforced, refusals do not lift when attesting nodes later go offline or lose their keys: those nodes are refused.
  After a restart a node does not enforce until it is ready again (at least 30 s).

## Alpenglow: vote fees during and after the migration

Vote-program transactions keep the vote fee exemption while `alpenglow` is active **until the Alpenglow genesis certificate is reached**; after that they pay the normal fee (2,100 CU x 10 = 21,000 lamports plus any priority fee). With `alpenglow` inactive nothing changes. The rule (`solana_fee::is_vote_fee_exempt`, `FeeFeatures::alpenglow_genesis_reached`) is fixed per bank when the bank is created, from its parent's frozen state: the first Alpenglow block, which writes the certificate, still has free votes, and its children do not.

**Audit finding #1 (free vote-shaped junk transactions) is closed for banks after the Alpenglow genesis certificate, and narrowed before it under `enable_mldsa_fee_model`.** Before the certificate (TowerBFT, the pending epoch and the migration) a funded payer can still commit vote-shaped transactions (one TowerSync / Vote instruction, no vote account or stake needed) for zero fee:

* With `enable_mldsa_fee_model` active (section 3 item 6, external audit M1), only a **legacy** message is exempt. A vote-shaped v0 or v1 transaction pays the normal fee (21,000 lamports plus any priority fee). Honest votes are unchanged: validators build them as legacy messages (`ReplayStage::generate_vote_tx`), and the banking stage's vote path (upstream's simple-vote rule) admits only legacy messages. The legacy vote-shaped junk that stays free is what upstream Solana also exempts.
* With the gate inactive nothing changes: legacy, v0 and v1 vote-shaped transactions are exempt, as in PR #2.
* Bank hash: a bank differs only when the gate is active and a vote-shaped v0 or v1 transaction lands in it (it now pays). No genesis, account layout or signed-message change, and no operator action. The gate is rollout step 1 (the first group activated). On a test cluster where an older build already activated `enable_mldsa_fee_model`, upgrade every node together (or reset the cluster), since an older node would charge such a transaction nothing.

The time between deploying this binary and the certificate is still the exposure window for legacy vote-shaped transactions; keep it short (schedule `alpenglow` activation soon after the release is deployed). During vote-only mode the exposure is smaller: honest leaders admit only simple-vote-shaped transactions and drop votes from unstaked vote accounts.

What an identity pays for voting under this rule:

- **TowerBFT, the pending epoch, and the migration (including vote-only mode):** nothing, as before. An exempt vote pays no compute-unit, signature or priority fee (only the `enable_tx_v1_8k` size surcharge, 0 for every honest vote), so an identity cannot run dry by voting and the migration does not depend on identity balances.
- **After the genesis certificate:** nothing in practice. Alpenglow votes are BLS consensus messages, not transactions. A vote-program transaction sent after that point (e.g. by a node that has not switched yet) pays the normal fee, or fails `InsufficientFundsForFee` and is dropped; neither matters to consensus.

The one requirement that remains is the TowerBFT one: the identity (the vote fee payer) must exist as a system account (more than 0 lamports), or its votes fail `InvalidAccountForFee` even when they are free. Every identity that has been voting meets it.

Recommended check (not a liveness precondition): before activating `alpenglow`, and again during the pending epoch, list staked identities that hold less than a small operating balance:

```sh
scripts/mldsa/check-identity-funding.sh --url https://rpc.testnet.x1.xyz
# default threshold: rent-exempt minimum of a 0-byte system account + 10,000,000 lamports
# --margin-lamports N changes the 10,000,000; --min-lamports N sets an absolute threshold
# exit 0: none below; exit 1: some below (listed with stake share); exit 2: RPC / usage error
```

The script prints every staked vote account whose node identity is below the threshold, its stake share, and the total stake share below it. Accounts at 0 lamports cannot vote at all (`InvalidAccountForFee`); fund them before activation. `scripts/mldsa/test-check-identity-funding.sh` tests the script against mocked RPC responses.

## Release rule (fork risk)

Binaries with and without these fee, cost and verification rules disagree on bank hashes as soon as any of the gates above is active. Therefore none of them (and `enable_tx_v1`) may be activated on any cluster (mainnet, testnet, every long-lived devnet) until every validator runs a release that contains this work. All gate ids except `enable_tx_v1` are new in this revision, so no cluster can have activated them. `enable_tx_v1` was checked on 2026-12-07 (feature account absent on mainnet and testnet, so neither active nor pending); check again before the binary is deployed:

```sh
for url in https://rpc.mainnet.x1.xyz https://rpc.testnet.x1.xyz; do
  curl -s "$url" -H 'content-type: application/json' -d \
    '{"jsonrpc":"2.0","id":1,"method":"getAccountInfo","params":["4uvXM3get2DpA9KpNCXuLWvE5GAu87YYdR12mwQMQYHv",{"encoding":"base64"}]}'
done   # "value":null = not activated or pending
```

Architectures: **X1 validators are x86_64 only** (owner decision, 2026-12-07: X1 will not run ARM / aarch64 validators). The differential tests (AWS-LC against RustCrypto `ml-dsa`, ACVP, Wycheproof, random and tampered inputs) run in CI on x86_64, on AWS-LC's dispatched SIMD path and, SIMD masked, on its portable C path. As an optional extra check, not a release requirement, `ci/test-mldsa-differential.sh --aarch64-qemu` runs the same tests for aarch64 under qemu-user (run once for this release: all agree).

## Not gated: what changes with the binary

The consensus rules of this work sit behind feature gates, except the vote-fee rule below, which follows `alpenglow`
and has no X1 gate. Some local rules come with the binary, and the anchor pin changes the rule of an existing gate.
On a new cluster, the only target ("Target cluster and release plan" above), every node runs all of them from
genesis, so they cannot split it. On an existing cluster they can differ from the base binary: with all gates
inactive, this release computes the same bank hashes, fees and block costs as v4.1, **except for the vote-fee rule
below**. These changes take effect as soon as a validator runs the binary (review item #12 of PR #4):

- **The vote-fee rule (PR #3; not gated; external audit I1).** Vote-shaped transactions pay the normal fee in banks
  after the Alpenglow genesis certificate (`solana_fee::is_vote_fee_exempt`, `FeeFeatures::alpenglow_genesis_reached`,
  see "Alpenglow: vote fees" above). It is keyed on `alpenglow` and bank state, with no gate of its own, so a node on
  PR #2 or earlier and a node on PR #3 or later compute different bank hashes for any post-certificate bank that
  holds a vote-shaped transaction. **Rule: every node runs PR #3 or later before `alpenglow` activates.** Nothing in
  the code enforces it.

- TPU and TPU-forward QUIC streams accept up to 12,288 bytes (oversized transactions are dropped later in
  sigverify according to the gates), with a per-connection limit on transactions larger than 1,232 bytes in
  flight (`--tpu-max-large-transactions-in-flight-per-connection`, default 64).
- ML-DSA verification uses AWS-LC on every architecture. `x1_mldsa_verify::init` aborts start-up if the linked
  AWS-LC version or its known-answer self-check is wrong (fail-fast for a mis-built binary); an unexpected AWS-LC
  error after start-up rejects the signature and is logged, it never aborts the validator.

  **`x1-mldsa-verify: unexpected AWS-LC failure in <step> (<code>) …`** (error log; rate-limited to the first 16
  occurrences, then every power of two). Every failure is counted: the validator reports the count since start-up
  as the metrics field `mldsa_unexpected_failures_total` of the sigverify-stage datapoints (`tpu-verifier`,
  `tpu-vote-verifier`; every 2 s while packets arrive), so alert on it being non-zero. The
  node hit a node-local AWS-LC failure (allocation failure or an AWS-LC error code other than "invalid
  signature") and treated a signature as invalid that the rest of the cluster most likely accepted. Its verdict
  can then differ from the cluster's: on the native-account path its replay marks that slot dead, on the
  precompile and syscall paths it computes a different bank hash. Either way the node stops following the
  cluster's fork, not the cluster. Recovery: check the host (memory pressure, OOM-killer, hardware errors,
  `dmesg`), restart the validator (start-up re-runs the AWS-LC self-check, and replay recomputes the verdict),
  and let it repair the duplicate-confirmed block from the cluster; if the line repeats on a healthy host, keep
  the node out of the leader schedule and report the step and code with the transaction (possible AWS-LC
  regression). With every ML-DSA gate inactive no consensus path calls the verifier.
- Ed25519 signature checks run through `x1_mldsa_account::check_transaction_signatures`; for transactions without
  an ML-DSA marker slot it performs the same per-signer verification as before.
- RPC `sendTransaction` / `simulateTransaction` sanitize a transaction before verifying its signatures.
- **The anchor pin (artifact T1/T2; a consensus rule under an existing gate).** Under `enable_mldsa_slot_signatures`
  a slot's anchor is read only from the vote account the leader schedule keyed the slot by (under
  `require_mldsa_identity_anchor` also its retired record), no longer from the leader's first anchored vote
  account. No new gate: with the gates inactive nothing changes, but nodes with the old and the new rule disagree on
  which slots are dead once `enable_mldsa_slot_signatures` is active. A cluster that activated that gate under an
  older build needs every node upgraded together, or a new genesis ([`DECISIONS.md`](DECISIONS.md), accepted by the
  owner).
- **Gossip chunk filter (local).** `MlDsaIdentityBindingChunk` and `MlDsaCrdsAttestationChunk` values are kept only
  from origins staked in the previous, current or next epoch, at any cluster size; before the identity service's
  first pass, origins with stake in the stake map (all of them while that map is empty)
  ([docs/x1-pq/07](../x1-pq/07-gossip-crds.md)). Not consensus.
- **Repair responses for the node's own leader slots** are kept if they carry the repair flag and verify against
  the node's own key (the same shred over turbine is still dropped), so a node restarted from a snapshot older than
  its last leader slots can catch up ([docs/x1-pq/06](../x1-pq/06-shreds.md)).
- **TPU sigverify drops an Ed25519-only v1 transaction with an auth instruction** while re-key auth is off (external
  audit M3). The bank refuses it then too while `enable_mldsa_accounts` is active; before that only the TPU drops it.
  Only reachable once v1 transactions are accepted.
- **Startup hold of duplicate ContactInfos** (MF-1): with `--mldsa-identity`, a newer ContactInfo of the node's own
  identity that no attestation verifies is held during the snapshot fetch and until the identity service's first
  pass, instead of stopping the validator as upstream's duplicate-instance check does
  ([docs/x1-pq/07](../x1-pq/07-gossip-crds.md)). Whatever the gates; a second instance still running is detected
  after that.
- **Own-origin gossip values dropped** (PR4 e2e M3): with `--mldsa-identity` (or ML-DSA slot keys set at run time),
  received ContactInfo and SnapshotHashes whose origin is the node itself are dropped after the duplicate-instance
  check, and the node attests its own values only from local state ([docs/x1-pq/07](../x1-pq/07-gossip-crds.md)).
  Whatever the gates. Not consensus.
- **QUIC clients keep no key-exchange hint** (PR4 e2e M1): every client config of `tls_client_config_builder`
  starts each handshake with the provider's first usable group instead of the group a server last chose (session
  tickets are still kept). With the hybrid gates off that group is X25519, as before
  ([docs/x1-pq/08](../x1-pq/08-quic-tls.md)). Not consensus.
- **Refusal to start on v4.1-only features**: the validator does not start if one of the v4.1 feature ids this
  release does not implement is active on the cluster (`--x1-allow-unimplemented-v41-feature ID` overrides it;
  [docs/x1-pq/README.md](../x1-pq/README.md)). On a new cluster none is.
- **Genesis certificate layouts**: `decode_genesis_certificate` tries this release's layout first and then the
  v4.1 layout; undecodable data logs an error instead of panicking.
- **Two `solX1FecVrfy` threads**: the FEC signature verifier pool is created when shred sigverify starts; idle with
  the gate off.
