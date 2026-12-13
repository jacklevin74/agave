# X1 post-quantum gaps (PR #3 signature audit follow-up)

This index covers the ten classical-signature gaps found by the PR #3 signature audit, and two corrections:

* **A:** the gossip binding is wired into consensus;
* **B:** an activation plan for the ML-DSA gates.

Every behaviour change sits behind a **new** feature gate. Nothing changes on a cluster until a gate is activated.

Status key:
* **implemented:** wired into the validator/runtime behind its gate, with tests;
* **prototyped:** standalone, tested code (mostly the `x1-mldsa-pq` crate) and a gate that is declared but not read
  yet;
* **design:** a document only.

| # | gap | status | gate | doc | code |
|---|---|---|---|---|---|
| 1 | Votor BLS certificates | implemented (hybrid: ML-DSA finality checkpoints every 900 slots, 60 % stake; signed on rooting, fragmented over Votor QUIC datagrams, verified, PQ-finalized slot; opt-in) | `enable_mldsa_finality_checkpoints` | [01](01-votor-certificates.md) | `votor/src/pq_checkpoint.rs`, `x1_mldsa_pq::{committee, finality, fragment}` |
| 2 | Vote / stake authorities not anchor-gated | implemented: vote program (anchored key); stake (program runtime: no Ed25519 stake authority, top-level or CPI) | `enable_mldsa_anchor_authority`, `require_mldsa_stake_authority` | [02](02-vote-stake-authorities.md) | `programs/vote/src/mldsa_identity_anchor.rs`, `program-runtime/src/x1_stake_authority.rs` |
| 3 | BLS key derived from the Ed25519 voter signature | implemented (`--authorized-voter-bls-keypair`; no gate, local) | — | [03](03-bls-key-derivation.md) | `votor/src/voting_utils.rs` |
| 4 | Optional anchoring, anchor-first lockout | implemented (opt-in gate) | `require_mldsa_identity_anchor` | [04](04-mandatory-anchoring.md) | `ledger` replay rule, vote program `OP_SET` |
| 5 | User transactions / fee payers on Ed25519 | implemented: re-key program (register / replace commitments), re-key auth entries verified by sigverify, sunset check in the bank (no fee on refusal); opt-in | `enable_mldsa_account_rekey`, `require_mldsa_rekey_signature` | [05](05-user-transactions.md) | `programs/mldsa-rekey`, `x1_mldsa_account`, `Bank::check_rekeyed_signers` |
| 6 | Shreds: Ed25519 at ingest, ML-DSA at replay | step 1 implemented: no insert-time dead mark for an anchored leader's slot without an ML-DSA equivocation proof; replay builds proofs from verified slot signatures; opt-in. Step 2 (ML-DSA at ingest, retransmit filter) design only | `enable_mldsa_shred_equivocation_proofs` | [06](06-shreds.md) | `ledger/src/mldsa_shred_guard.rs`, `x1_mldsa_pq::slot_equivocation` |
| 7 | Gossip CRDS | implemented: anchored validators attest ContactInfo / SnapshotHashes (chunked gossip values); gossip inserts those values of anchored origins only with a verified attestation; opt-in (new gossip value type) | `enable_mldsa_crds_attestation` | [07](07-gossip-crds.md) | `gossip/src/mldsa_crds_attestation.rs`, `core/src/mldsa_identity_service.rs` |
| 8 | QUIC/TLS identities | implemented (client side): an anchored client attests each QUIC connection over the TLS exporter; TPU / TPU-forward give its stake, TPU-vote and the Votor transport admit it, only with a valid attestation; opt-in. Server attestation and hybrid KEM: not done | `enable_mldsa_peer_attestation` | [08](08-quic-tls.md) | `x1_mldsa_pq::peer_attestation`, `streamer/src/nonblocking/quic.rs`, `votor-transport/src/{server,client}.rs`, `tpu-client-next/src/connection_worker.rs` |
| 9 | Repair / ping-pong | implemented: anchored requesters send one ML-DSA session grant per server and a 32-byte hash-chain token with each repair request; servers give an anchored requester's request its stake and whitelisting only with a valid token; opt-in (wire envelope). Ping/pong unchanged | `enable_mldsa_repair_sessions` | [09](09-repair.md) | `x1_mldsa_pq::repair_session`, `core/src/repair/serve_repair.rs` |
| 10 | Always-on classical precompiles / syscalls | implemented (opt-in gate) | `disable_classical_signature_verifiers` | [10](10-classical-precompiles.md) | `precompiles`, `syscalls` |
| A | Gossip binding unused by consensus | implemented (replay checks unanchored leaders' slot signer against the binding) | `enforce_mldsa_identity_binding` | [A](A-binding-in-consensus.md) | `core` replay, `MlDsaIdentityCache::check_slot_signer` |
| B | Activation plan | done: this document (below), `X1_OPT_IN_FEATURES`, `genesis_utils::activate_x1_pq_features` (test `test_x1_opt_in_features_need_explicit_activation`) | — | here | `feature-set`, `runtime/src/genesis_utils.rs` |

## Gates

The new gates. Keypairs are held off-repo by the X1 dev team.

| gate | pubkey | kind |
|---|---|---|
| `enable_mldsa_finality_checkpoints` | `CtKiGvHW3wU8soDu7pduzQ8rdijwxpXZXuhR7VAjLqV5` | **opt-in** (new traffic; PQ finality tracking) |
| `enable_mldsa_anchor_authority` | `HABndsr17XaTERxUZWorQYaMUevc8mRqdzW1yyj999NC` | additive |
| `require_mldsa_identity_anchor` | `Hot6kgo7tgx7eKVo9XCpoddXvebBgb4mcJx99bQgRuai` | **opt-in** (restrictive) |
| `enable_mldsa_account_rekey` | `DUknCRDU52VjBJjT4dBhJbGcV7ciAyL3cVHME6ypEqC9` | **opt-in** (adds the re-key builtin) |
| `require_mldsa_rekey_signature` | `BjWf6tnYETv5X6ohbpVLFuTtL51VnntniWTZkEiXVX7X` | **opt-in** (restrictive: re-key sunset) |
| `enable_mldsa_shred_equivocation_proofs` | `ECRxonyvyNpTEv2NeMp3Z3P3RqzE2T2hVWLBrwQiksD4` | **opt-in** (changes when slots are marked dead) |
| `enable_mldsa_crds_attestation` | `4ZfT6SrAYp8X4Cupvz4tRgdmNntr6qmshaJNMu7Mfojt` | **opt-in** (new gossip value type; refuses unattested values) |
| `enable_mldsa_peer_attestation` | `8te86DRJ54mHGnaHWNuxqHt53on1EBHf1soHvwu7K2dE` | **opt-in** (anchored QUIC clients must attest) |
| `enable_mldsa_repair_sessions` | `9XEMQuuMpLRxEJppPR6qWzR16147nBPxxnuuKy2j3Jfr` | **opt-in** (repair request envelope; unauthenticated anchored requests served as unstaked) |
| `disable_classical_signature_verifiers` | `D1dApkwM4FkcxB49h4M75f7XLnR9sXQwiGUXVA7snQnX` | **opt-in** (breaking for programs) |
| `enforce_mldsa_identity_binding` | `FfQwGNwncEPGCZ3Pytv7y8U4T3WnmVeJboTh6AZD2HTJ` | **opt-in** (restrictive, local) |
| `require_mldsa_stake_authority` | `HbcPN9a6xAhuzt88AfvjkwR16ycFfQBP8xQqEha28PFx` | **opt-in** (restrictive: freezes Ed25519-controlled stake) |

**Opt-in gates** (`agave_feature_set::X1_OPT_IN_FEATURES`) refuse something that works today. They are left out of
`FeatureSet::all_enabled()` and of dev genesis (`solana-genesis`, `activate_all_features`), so test suites,
`solana-test-validator`, local clusters and existing dev setups keep today's behaviour. A cluster activates them
deliberately: with the feature CLI on a live cluster, or at genesis with `genesis_utils::activate_x1_pq_features`.

## Activation plan (correction B)

Existing clusters do nothing until a gate's feature account is created. Gates are activated in this order, each at an
epoch boundary, after checking its precondition.

1. **Already in PR #3:** `enable_mldsa_precompile`, `enable_mldsa_accounts`, `enable_mldsa_identity_binding`,
   `enable_mldsa_identity_anchor`, `enable_mldsa_slot_signatures`.
2. **`enable_mldsa_anchor_authority`** (gap 2). It only affects anchored vote accounts. Precondition: operator tooling
   for authority changes with the anchored key (`x1_mldsa_identity::anchor::authority_change_authorization`) has been
   released.
3. **Operator migration window**, with no gate. Each validator:
   * moves its vote withdrawer to a native ML-DSA account;
   * anchors its ML-DSA identity;
   * runs with `--mldsa-identity`;
   * runs with `--authorized-voter-bls-keypair` (gap 3).
   Track progress with a scan of staked vote accounts without an active anchor record.
4. **`enforce_mldsa_identity_binding`** (A). Optional transition step: protects unanchored leaders that publish a
   binding while anchoring is still voluntary. Precondition: most stake runs with `--mldsa-identity`. It becomes
   redundant after step 5.
5. **`require_mldsa_stake_authority`** (gap 2, stake). Precondition: stake authorities have moved to native ML-DSA
   addresses or PDAs. Scan stake accounts with on-curve authorities by stake weight; accounts left on Ed25519 are
   frozen until gap 5's re-key path (doc 02 §4).
6. **`require_mldsa_identity_anchor`** (gap 4). Preconditions:
   * `enable_mldsa_slot_signatures` is active; without it only the `OP_SET` half runs;
   * **every** leader in the schedules of the activation epoch and the next is anchored, otherwise its slots are dead.

   From then on, a validator that changes its node identity forfeits its scheduled leader slots until the schedule
   turns over (doc 04 §3, with the operator procedure).
7. **Prototype gates (1, 5, 6, 7, 8, 9).** Activated once their wiring lands, each with its own precondition (see the
   docs). None of them is read by code in this PR.
   * Their ids are already in `FEATURE_NAMES`, so dev genesis and `all_enabled` turn them on, which is harmless while
     nothing reads them.
   * **Do not activate them on a real cluster before their wiring release.** Otherwise the behaviour would switch at
     the binary upgrade rather than at an epoch boundary. If one is activated by mistake, the wiring PR must issue a
     new id.
8. **`disable_classical_signature_verifiers`** (gap 10). Last, after a long public notice and a program inventory.

New X1 clusters can start with the gates at genesis:
* `solana-genesis --mldsa-identity-anchor VOTE_PUBKEY:PUBLIC_KEY_FILE` (one per genesis vote account);
* `--activate-x1-pq-features`, which refuses an unanchored genesis vote account (doc 04 §3).

## Tests

See each document. Targeted test commands used in this branch:

* `cargo test -p x1-mldsa-pq`
* `cargo test -p x1-mldsa-identity`
* `cargo test -p x1-mldsa-program`
* `cargo test -p solana-vote-program`
* `cargo test -p solana-ledger mldsa_slot_root`
* `cargo test -p solana-runtime --features agave-unstable-api --lib -- mldsa anchor`
* `cargo test -p agave-votor voting_utils`
* `cargo test -p agave-precompiles`
* `cargo test -p solana-core mldsa`
