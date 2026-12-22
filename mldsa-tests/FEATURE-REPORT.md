# Local ML-DSA validator and the feature report

A long-running single-node validator with every X1 gate active, and a hand-run
report that checks every ported feature on chain against it (positive and
negative), as a table: feature | PASS / FAIL / SKIP | detail.

## 1. Start the validator

```sh
mldsa-tests/build.sh              # once: release binaries (or reuse an existing target/release)
mldsa-tests/start-validator.sh    # refuses if it is already running
mldsa-tests/stop-validator.sh     # stops only the validator it started (idempotent); keeps the ledger
tmux attach -t agave-validator    # the validator's status line (detach: Ctrl-b d)
```

* `solana-test-validator` from this branch, RPC `http://127.0.0.1:18899` (websocket 18900, faucet 9900,
  gossip 18000, dynamic ports 18002-18100), in the tmux session `agave-validator`.
* Every feature is active at genesis, the X1 gates included (`enable_tx_v1`, `enable_x1_tx_v1_fees`,
  `enable_tx_v1_8k`, the ML-DSA precompile / syscall / fee model / accounts / ML-DSA-87 gates, identity
  binding, identity anchor, slot signatures, the X1 fee gates) and `alpenglow`.
* The verify-example programs (`sol_mldsa_verify` consumers) are loaded at genesis, as in `e2e.sh`.
* The validator runs with an ML-DSA-87 identity key (`--mldsa-identity`), created on the first start with
  `mldsa-cli identity-keygen` (`<ledger>/keys/mldsa-identity.json`, 0600).
* Consensus: **Alpenglow (Votor) from genesis.** v4.5 removed TowerBFT cluster support upstream; a
  TowerBFT cluster on this line never roots a slot (`docs/mldsa/ALPENGLOW-PORT.md` Q9). The test validator
  finalizes every slot it makes (`getSlot` processed == finalized).
* Ledger: `<repo>/../ledger-local`, `--limit-ledger-size 100000` (about 780 slots of data shreds), a full
  snapshot every 100 slots. It holds keypairs: never publish it. Restarting resumes the ledger; delete the
  directory for a fresh chain.
* Settings: `X1_LOCAL_LEDGER`, `X1_LOCAL_TMUX`, `X1_LOCAL_RPC_PORT`, `X1_LOCAL_FAUCET_PORT`,
  `X1_LOCAL_GOSSIP_PORT`, `X1_LOCAL_DYNAMIC_PORTS`, `X1_LOCAL_LIMIT_LEDGER` (see the script header).

## 2. Run the report

```sh
mldsa-tests/feature-report.sh                 # against the local validator
mldsa-tests/feature-report.sh --rpc URL       # another validator (add --ledger DIR for the ledger checks)
```

About 6 minutes. It prints the table and a summary, saves the report as
`<repo>/../reports/feature-report-<YYYYmmdd-HHMMSS>.md` (`--out-dir` to change), and exits 0 only if no
check FAILed. Raw driver output stays in `<ledger>/report-scratch/<stamp>/` (last five runs).

Safe to re-run: each run makes fresh throwaway keys (scratch dir in the ledger, 0700, deleted at the end),
funded by airdrop. The one lasting change is the identity anchor: the first run anchors the validator's own
ML-DSA key in its vote account (set without the withdrawer refused first); later runs find it anchored.
Changes of the anchored record that could re-key the running validator (rotations, identity change, close)
are only simulated (`simulateTransaction`, sigVerify on, against the live bank), with a positive control
that simulates clean.

## 3. What it checks

The size rows follow the current 12,288-byte cap; the report has not been rerun since the cap changed from 8,192.

| group | how |
|---|---|
| feature gates | every X1 gate, `enable_tx_v1` and `alpenglow`: feature account active (`getMultipleAccounts`) |
| consensus | processed and finalized slots advance |
| native ML-DSA accounts | `mldsa_e2e_full --mode on` (93 steps): -44 and -87 accounts created, ML-DSA-signed v1 transfers confirmed with exact balance reconciliation, 12 sequential transfers per level, cross-level transfers, hybrid fee payer + Ed25519 co-signer, negatives (wrong signer / level, tampered message / signature, unsigned, insufficient funds, rent floor, replay, re-sign) |
| precompile | `mldsa-localnet-tool`: good -44 / -87 signatures verify; bad signature, wrong message, reserved context, 0 signatures, hybrid with a bad ML-DSA signature fail (and are charged) |
| syscall | verify-example (SBPF v0 and v3): register a key, `sol_mldsa_verify` good signature, hybrid; tampered signature and wrong message fail (`Custom(5)`) |
| 12 KB v1 | a v1 tx of exactly 12,288 bytes lands (both levels); 12,289 bytes refused by RPC (`base64 encoded data too large`) |
| fees | every landed tx: fee == `getFeeForMessage` == simulate fee, and equal to the X1 v1 formula where the composition is known (10 lamports per CU: 14,400 / 38,400 CU per ML-DSA signature or the v1 CU limit, builtins, + 10 lamports per byte over 4,096, minimum 1,500); compute-budget instruction ignored in v1; Ed25519 legacy transfer at the 1,500 minimum |
| RPC | base64 v1 / base64 legacy / base58 payloads over the encoded caps refused by `sendTransaction` and `simulateTransaction` with the size error; v1 transactions read back byte-identical (`getTransaction` base64 + json) |
| versions | legacy and v0 transactions with a precompile instruction refused (`UnsupportedVersion`), never land |
| identity | from the validator log: the ML-DSA-87 key loaded, the binding published in gossip and verified; a separate short-lived `solana-test-validator` (scratch ledger, other ports) refuses an Ed25519 key file as `--mldsa-identity` |
| anchor | set (first run) / present and current; set without the withdrawer refused (first run, sent); rotation without the withdrawer, replayed set, tampered rotation, rotation by a non-anchored key, wrong node identity, rotation for another anchored slot, identity change / close without, with a wrong or with a tampered key: all refused (simulated); record unchanged |
| slot signatures | the leader's log shows the signature FEC set (`EntryBlockId` root, the identity key); `agave-ledger-tool blockstore copy` of the latest slots (read-only on the live ledger, well under a second) and `verify --abort-on-invalid-block` from the latest snapshot on the copy: every block after the anchor carries a valid signature by the anchored key |

Two checks are SKIPs by design, with the reason in the report:

* anchor rotation K1 -> K2 with the one-block key switch: rotating would re-key the running validator
  (simulated only); covered by e2e `anchor-on` A3 / A5.
* a block without, or with a bad, slot signature from an anchored leader being rejected: needs a second
  leader or a forged block; covered by e2e `anchor-nokey` R1, the local-cluster test
  `test_mldsa_slot_signatures_three_nodes` and the two-node report below.

With `--rpc` pointing at another validator and no matching `--ledger`, the identity, anchor and
slot-signature checks are SKIPped (they need the validator's log, keypairs and ledger).

## 4. Two-node cluster report

`mldsa-tests/two-node-report.sh` runs a live two-validator Alpenglow cluster on this build (every X1
gate on) and covers live what the single-node report SKIPs. It is the local-cluster test
`test_mldsa_slot_signatures_two_nodes` (`local-cluster/tests/mldsa_slot_signatures.rs`, debug test
build, LocalCluster ports from 2000: it does not touch the validator on 18899) plus a judge
(`py/two_node_report.py`):

```bash
mldsa-tests/two-node-report.sh            # builds incrementally (nice -n 15, -j 4), ~6-10 min run
mldsa-tests/two-node-report.sh --no-build # use the test binaries already built
```

The table goes to stdout and to `../reports/two-node-report-<YYYYmmdd-HHMMSS>.md`; the exit status is 0
only if no row FAILed. Cluster ledgers go to `../ledger-2node/<stamp>-cluster` (deleted on exit); the
raw test log and check rows of the last 3 runs stay in `../ledger-2node/runs/`. Set
`X1_MLDSA_BUILD_ENV` to a file to source before cargo if the toolchain needs an environment.

Node 0 has 85% of the stake and runs `--mldsa-identity K1 --mldsa-identity-next K2`; node 1 has 15%
and runs `--mldsa-identity` with its own key. Every feature is active from genesis except upstream's
slot-time reductions (not X1 gates), so the debug build runs at the genesis slot time (600 ms by
default, `X1_TWO_NODE_TICK_US`).

| id | check |
|---|---|
| G1 | every X1 gate and `alpenglow` active (getMultipleAccounts) |
| C1 / C2 | the cluster finalizes; both nodes lead rooted slots; both vote accounts' last vote and credits advance (Alpenglow vote rewards) and are current |
| A1 | each node anchors the ML-DSA key it runs with (sequence 1) |
| R1 / R2 | each node's blockstore holds the other's anchored blocks rooted, each with a slot signature by the anchored key that verifies against the entry block id it re-derives; 0 rejected for the slot signature |
| H1 | no complete, validly signed block marked dead on the peer (every dead slot is listed with its component sequence) |
| K1 | node 0 rotates K1 -> K2: on node 1, its blocks built on the rotation block or later are signed with K2, earlier ones with K1, all rooted |
| F1 / F2 | node 1's anchor is rotated to a key it does not run with: its later blocks carry no signature (the leader has no anchored key and omits it) and node 0 marks them dead (`MissingMlDsaSlotSignature`), none rooted; the cluster keeps finalizing on node 0's blocks |
| L1 | replay log: the only slot-signature rejections are node 1's blocks after its fault, for a missing signature |
| K2 | SKIP: a block signed with the old key after the switch cannot be produced live (a leader signs only with a key anchored for the slot); covered by U1 |
| U1 | supporting, not live: the solana-ledger replay unit tests `*mldsa_slot_signature*` (missing, other key, bad signature, wrong parent, ...) |

## 5. Three-node cluster report

`mldsa-tests/three-node-report.sh` (= `two-node-report.sh --nodes 3`) runs the existing local-cluster
test `test_mldsa_slot_signatures_three_nodes`, which writes the same kind of rows (in addition to its
own assertions, unchanged), and judges them with the same `py/two_node_report.py`:

```bash
mldsa-tests/three-node-report.sh            # ~2 min run (+ incremental builds, unit tests)
```

Report: `../reports/three-node-report-<YYYYmmdd-HHMMSS>.md`; exit 0 only if nothing FAILed; cluster
ledgers under `../ledger-3node/<stamp>-cluster` (deleted on exit), raw output of the last 3 runs in
`../ledger-3node/runs/`.

Three validators, stake 40% / 40% / 20%, every feature active from genesis (Alpenglow, upstream
slot-time reductions on: 200 ms slots). Node 0 runs `--mldsa-identity K1 --mldsa-identity-next K2`,
node 1 `--mldsa-identity`, node 2 no ML-DSA key. The rows: G1, C1 (all three lead rooted slots before
any anchor), A2 (anchor set without the withdrawer refused), A1 (anchors: nodes 0 and 1 their own key,
node 2 a key it does not have, mid-epoch), I1 (identity change of an anchored vote account needs the
anchored key), C2 (all three vote accounts advance), R1 / R2 (node 0's and node 1's anchored blocks
rooted with a verified slot signature on both peers), R3 (node 2's unsigned blocks before its anchor
rooted on both peers), H1 (no validly signed block dead on any node), K1 (node 0's rotation K1 -> K2
accepted by both peers), F1 / F2 (node 2's blocks after its anchor dead on both peers as missing a
signature, none rooted, the first in the anchor's epoch; nodes 0 and 1 keep finalizing), K2 (SKIP, as
above), L1 (replay log: only node 2's blocks after its anchor rejected, for a missing signature), U1.

