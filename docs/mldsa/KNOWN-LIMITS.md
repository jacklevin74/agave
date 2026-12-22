# ML-DSA known limits and follow-ups

What is not done, not tested, or deliberately limited in PR #71. Items marked **before activation** must be
settled before any ML-DSA gate (or `enable_tx_v1`) is activated on a cluster. Everything here is also reflected
in the design guide (§17) or the rollout notes where it belongs.

## Before any activation

* **Release rule.** No gate, `enable_tx_v1` included, is activated on mainnet, testnet or any long-lived devnet
  until every validator runs this release ([`rollout.md`](rollout.md)). Rolling a gate back is not possible once
  it is active; rolling the binary back is only safe while every gate is inactive.
* **Re-check that `enable_tx_v1` is inactive** on every X1 cluster before the binary is deployed. It keeps its
  v4.1 id but changes meaning in this release (v1 needs `enable_x1_tx_v1_fees`; 16 MiB v1 byte budget per
  block). On 2026-12-07 its feature account did not exist on mainnet or testnet; the check (a read-only
  `getAccountInfo`, command in `rollout.md`) must be redone right before deploy.
* **Rotate the dev gate keys.** Every gate id except `enable_tx_v1` is an X1 dev-team key held off-repo; replace
  them with custody-held keys before any public cluster. **Owner decision (R9b): rotated at activation, not in
  #71** ([`rollout.md`](rollout.md), activation checklist).
* **Mixed-binary cluster not tested.** No run had v4.1 validators next to this release (all gates off). By
  design they compute the same bank hashes while every gate is off; this is covered by unit and bank tests
  and the `none` e2e run, not by a cluster test.
* **Owner decisions of 2026-12-17** ([`rollout.md`](rollout.md), "Target cluster and release plan"):
  * the PQ release targets a new cluster only, not the existing X1 mainnet or testnet;
  * it ships from a fresh release branch off `alpenglow-base-v4.5.0` (PR #2, then #3, then #4, in reviewable pieces;
    not created yet);
  * no gate is activated until a gates-on live run reaches under 10 % skipped slots and about 1 s p90 latency;
  * the owner generates the new governance key offline and holds it and its backup;
  * stake pools and stake holders get advance notice before `require_mldsa_stake_authority`, which freezes their
    Ed25519 stake authorities, pool deposits and withdrawals through Ed25519 wallets included.

  **Open:** the human reviewer before mainnet is still to be named.
* **Security audit.** A formal audit of the parsers (precompile records, native auth data, v1 messages), the
  verify path and the AWS-LC integration before any non-dev activation (a follow-up since #67) has not been
  done; the reviews so far are in [`REVIEWS.md`](REVIEWS.md).

## Protocol limits (by design, for now)

* **One ML-DSA signer per native transaction** (`MAX_AUTH_ENTRIES = 1`). More signers would need a
  signature-independent dedup key at every message-hash call site; ML-DSA multisig needs a program (syscall)
  today.
* **Resend, never re-sign.** A re-signed copy of a processed native transaction is `AlreadyProcessed` while the
  original is in the status cache or in the same batch. On a fork without the original, or after its blockhash
  expired, a re-signed copy is a new transaction. The SDKs sign deterministically only; wallets must resend the
  same bytes.
* **No in-place level change.** The same seed gives a different key and address at each level; moving from -44
  to -87 means moving funds to the new address.
* **ML-DSA-65** is verify-only (precompile, syscall); there are no native ML-DSA-65 accounts (scheme tag 2 is
  reserved).
* **Every ML-DSA-87 transaction that carries a signature needs `enable_tx_v1_8k`** (the signature alone is 4,627
  bytes; a syscall verify of a 32-byte message is 4,875 bytes). Only a program that reads a stored signature
  from account data could stay under 4,096 bytes.
* **The precompile runs only in v1 transactions**; legacy / v0 transactions referencing it are rejected once it
  is active. There is no builtins-default-costs entry for it (rejection instead of pricing).
* **Legacy / v0 transactions stay at 1,232 bytes**; v1 has no address lookup tables.
* **Consensus signatures**: votes and gossip values are still verified as Ed25519 only. Shreds keep their Ed25519
  signatures and, with `enable_mldsa_slot_signatures`, a slot carries one ML-DSA leader signature in a trailing
  FEC set, enforced for leaders with an on-chain anchor. See [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) and the next
  section.

## Validator identity keys

What is built and what is phased, with reasons and numbers: [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md). Owner
decisions of Dec 8: durable anchor yes (built), trailing signature FEC set (built), votes wait for a post-quantum
Alpenglow certificate (decided, not built); later on Dec 8: slot-signature bandwidth kept as is (decided), anchored
keys effective one block after the change (built, section 6a); at 2:08 PM: the primary vote account is pinned to the
first anchored one (built, section 6a; replaced 2026-12-16 by the pin to the slot's vote account, artifact T1/T2,
accepted by the owner) and an anchored account's identity change or close needs the anchored key
(built, section 5). Round R8: a set or rotation also needs the vote account's authorized withdrawer (built); the
lost-key and anchor-first lockouts are kept as they are (decided).

* **Slot-signature bandwidth (DECIDED 2026-12-08: kept as is).** One extra FEC set per slot: 77,792 B on the wire,
  about 194 KB/s (1.6 Mbit/s) received per node at 400 ms slots, plus retransmit fan-out. Packing the record into
  the last entry FEC set is not planned.

* **Votes stay Ed25519 (DECIDED).** Per-vote ML-DSA-87 would be about 7.5 KB and 38,400 CU per vote: 38.4 M CU per
  slot at 1,000 validators, above `MAX_VOTE_UNITS`. The owner decided to wait for a post-quantum Alpenglow
  certificate instead of building a per-node aggregate.
* **Slot signatures on the Alpenglow block path are phased.** The trailing set and the replay rule apply to
  TowerBFT blocks; once `alpenglow` is active, blocks are built from block components with a double-merkle block id,
  which would need a marker variant. From the `alpenglow` activation on (also for TowerBFT blocks before the
  migration slot) no slot signature is produced or checked; each node logs this once. (PR #71; the Alpenglow
  (v4.5) port enforces slot signatures, signing and checking the entry block id: see
  [`ALPENGLOW-PORT.md`](ALPENGLOW-PORT.md) section 3e.)
* **Leaders without an anchor are not required to sign** (by design in this phase), so their blocks stay as
  forgeable as Ed25519. There is no cutoff epoch after which an anchor is mandatory.
* **Anchor-first lockout (DECIDED R8: kept).** Whoever first anchors a key for an unanchored vote account decides
  the key; if that is not the validator, its slots are dead from the next block, with no recovery but a new identity
  and vote account. Since R8 a set needs the node identity **and the authorized withdrawer** (plus the new key's
  proof of possession). Since artifact T1/T2 (2026-12-16, accepted by the owner) only the vote account that holds
  the validator's stake counts: a slot's anchor is read from the vote account the leader schedule keyed it by, and
  identity-keyed users take the identity's most staked account. So the hot node identity key alone, stolen or
  misused, can no longer do it for the validator's slots: it lacks the withdrawer of the validator's account, and a
  vote account it creates itself (where it chooses the withdrawer) holds none of the validator's stake and is never
  consulted for them (with more stake than the validator's it does take the identity-keyed side, see "Moving stake
  moves the pin" below). Before that fix the first anchored account of any stake was the pin, and such an account
  could lock the validator out. An Ed25519 forger forges an Ed25519 withdrawer too and still can, but only before
  `require_mldsa_identity_anchor` is active: under that gate a set needs an off-curve (ML-DSA account) withdrawer
  signing at top level, so the attacker must hold its ML-DSA key. Against the quantum threat, anchoring early is the
  protection ([`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) section 5, "Lockouts").
* **Moving stake moves the pin, in a later epoch** (artifact T1/T2). A vote account that gains stake earns slots once
  that stake has activated and entered an epoch's stake snapshot, and those slots need that account's own anchor.
  The identity-keyed rule (gossip, FEC signatures, QUIC attestation, repair sessions) counts an account's stake for
  the node identity that epoch's snapshot names for it (artifact T1/T2 review r1 S1), so pointing a staked account at an
  identity changes nothing there until a snapshot names it so. From then on the most staked account wins: someone
  who holds the identity's node key (or forges it), points a vote account with more stake than the validator's at
  the identity and waits for a snapshot. "More stake" is compared in the root's epoch first, so if the validator has
  no stake in that epoch (it has just joined, or is leaving) any account with some stake that this epoch's snapshot
  names for the identity wins for that epoch, however small; the validator then has no slots of its own in that
  epoch. This works against an **already anchored** validator too (`require_mldsa_identity_anchor` does not stop it:
  the account's withdrawer is the attacker's own ML-DSA account). The earlier rule (earliest anchor wins) did not
  allow it, because a later set always ranked after the validator's anchor.
  * **If the attacker anchors the account**, its key becomes the identity's only on-chain key, and the validator's
    own key is no longer accepted for its identity: its FEC sets are dropped under `require_mldsa_fec_signatures`
    (its broadcast signs only with the committee key, and every node holds an anchored leader's unsigned sets until
    the deadline, then drops them, repaired ones too), its Votor connections are refused and its TPU connections
    lose their stake priority, or are refused by clients under `enable_mldsa_server_attestation` (it cannot attest
    with the attacker's key). Before SIMD-0772 the attacker's key also voted PQ checkpoints with the identity's
    **whole** stake, the validator's included (the committee credited an identity with the sum of its vote accounts'
    stake), so a little over 30 % of real stake could control 60 % of the checkpoint committee, and a little over
    10 % could supply the 20 % needed for two conflicting checkpoint certificates. Checkpoints now tally per vote
    account (doc 01 §6 item 13): the attacker's key weighs only the stake of the accounts whose own record it
    opens, and the validator's account, whose key the other nodes no longer hold, weighs nothing but still counts in
    the total (a liveness cost, as below). The amplification remains for FEC, QUIC and repair.
  * **If it does not anchor the account**, or ends its record after the snapshot (without
    `require_mldsa_identity_anchor` it need never anchor it; under the gate it anchors the account for the snapshot,
    then ends that record by closing the account, or by changing its node identity and anchoring it for the new
    one), the identity has **no** on-chain anchor: the binding cache then follows the gossip rules (first binding
    pinned), and everything else that asks for the anchored key no longer does so for this identity: FEC signatures,
    QUIC attestation and TPU identity pins, repair sessions, and the ContactInfo / SnapshotHashes attestations.
    Ed25519 alone is accepted there. The identity's whole stake (the attacker's and the validator's) leaves the keyed
    stake of the checkpoint committee and still counts in its total, so it counts against the 60 % threshold; with
    `enable_mldsa_checkpoint_consensus` missing 60 % also stalls rooting. The 80 % activation margin does not see
    this: it counts per vote account, so the validator's own account still counts as anchored.
  * Replay still checks the validator's slots against its own account's anchor, but under the FEC gate its blocks
    normally do not reach replay. The validator is therefore protected **in replay only**. It costs the attacker
    that stake for at least an epoch (an Ed25519 forger can redelegate other people's stake for this, the
    validator's own included, until `require_mldsa_stake_authority` is active; a test cluster made with
    `solana-genesis --activate-x1-pq-features` has that gate on from genesis), and the node key (for the 30 % and
    10 % figures above, the node keys of validators holding the rest). Whether to accept this or change the
    identity-keyed rule is part of the pending owner decision ([`DECISIONS.md`](DECISIONS.md), top row; not built).
* **Gossip pins are not used to reject blocks** (confirmed by the owner, R9b). Only on-chain anchors are
  (deterministic on every node); a gossip binding is cross-checked against the anchor and otherwise
  trust-on-first-use.
* **Anchor activation is one block** (section 6a): a set or rotation applies from the next block on the same fork,
  and a rotation revokes the old key at once. A leader that rotates must run with both keys
  (`--mldsa-identity-next` at start, or at run time `agave-validator authorized-voter set-mldsa-identity <key file>
  --next <next key file>`) or it loses its slots from that block on.
* **The anchor is pinned to the slot's vote account** (artifact T1/T2, 2026-12-16, accepted by the owner; it replaced
  "the first anchored one" of 2026-12-08). Every staked vote account needs its own anchor: a slot keyed by an
  unanchored account is unanchored (refused under `require_mldsa_identity_anchor`). After an identity change or close
  of that account no other account takes its slots over.
* **A lost anchored key cannot be recovered on its vote account** (decision of 2026-12-08: identity change and close
  need the anchored key; DECIDED R8: kept). No rotation, identity change or close is possible, and the leader's slots on it stay dead.
  Recovery: a new node identity and vote account, anchored with a new key, stake redelegated (slots from the first
  epoch whose leader schedule includes the new identity). Back up the key. A withdrawer-authorized reset is
  **deferred (owner decision R9b)** until withdrawers can be ML-DSA accounts.
* **An anchored leader that runs without its key loses its slots** (dead on every other node). Operators run with
  `--mldsa-identity` before anchoring. Before a rotation is sent, the node must hold the next key: either at start
  (`--mldsa-identity-next`) or loaded at run time, without a restart, with `agave-validator authorized-voter
  set-mldsa-identity <key file> --next <next key file>` (admin RPC `setMldsaIdentity`; refused unless a key opens
  one of the identity's anchors: the record of its most staked vote account or of any vote account staked for it in
  the current or next epoch, or, only if none of them has one, of the vote account the node is configured with;
  active, or under `require_mldsa_identity_anchor` retired). A key loaded at run time applies to the running process
  only: update the flags too. With `enable_mldsa_slot_signatures` and `enable_mldsa_identity_anchor` active,
  `set-identity` refuses to switch to an anchored identity unless the configured keys open every anchor that speaks
  for it (each vote account staked for it in the current or next epoch, its most staked account, the configured
  account); the key can be given with the switch (`--mldsa-identity`), and `--skip-mldsa-identity-check` switches
  anyway. An anchored account staked for the identity whose key the operator does not hold (another's, as in "Moving
  stake moves the pin" above) makes every switch to that identity need the override; the error names the account.
  The validator's own key is still accepted then, by `set-mldsa-identity` and with the switch (`--mldsa-identity`
  with the override), since it opens its own staked account's anchor. `setMldsaIdentity` needs only one anchor
  opened: with several staked vote accounts anchored with different keys, load a key for each (at most two).
* **A vote account's withdrawer** can no longer change the node identity of an anchored vote account or close it
  without the anchored key (decision of 2026-12-08). It can still withdraw down to the rent-exempt minimum and
  change the identity of an account that was never anchored; protecting the lamports with ML-DSA is the
  native-account path, unchanged here.
* **Identity change gap.** After a node identity change (with the anchored key): the old identity's remaining leader
  slots (current and next epoch) are unprotected, since no vote account names it any more (without
  `require_mldsa_identity_anchor`; under it the changed account's retired record still anchors them); the new identity
  is unanchored until its own set lands; and change + set do not fit in one 8 KB transaction (two self-contained
  precompile signatures, about 7.4 KB each at ML-DSA-87; built and measured: 15,236 B at -87, 8,262 B at -44 with a
  separate withdrawer, both over 8,192; at -44 with the new identity also the withdrawer it is 8,166 B and fits). Send
  the set right after the change; keep the old keys two epochs. **Owner decision (R9b): stays documented**, no combined
  instruction; a back-to-back CLI helper is optional future work ([`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) section 5).
* **Anchor messages bind one life of the vote account** (message version 3: the stored record's anchored slot), so a
  rotation, identity change or close authorized in an earlier life of a re-created account is refused. Two lives
  anchored in the same block are not told apart. **A first set is not bound to a life** (R9, third independent review,
  F-2): with no record the position is (0, 0) in every life, so a signed first set can land again on a re-created
  account; it needs the node identity's and the withdrawer's signatures again, so its impact is the anchor-first
  lockout above. **Owner decision (R9b): stays accepted, no message version 4.**
* **Multisig or program withdrawers** reach the anchor, identity change and close through CPI (the precompile
  instruction is found at the top level; not tested), but at ML-DSA-87 the ML-DSA part is about 7.3 KB of the 8 KB
  transaction, leaving under 400 bytes for the multisig program; ML-DSA-44 leaves about 3.8 KB.
* **Test clusters that activated `enable_mldsa_identity_anchor` on an older build must be reset**: record version 2
  and message versions 2 and 3 replaced earlier layouts under the same gate id.
* **The vote-state size guard is not behind the gate.** `set_vote_account_state` refuses a state that would reach the
  record of an account holding one (keyed on the record magic at the tail). With the gate off no record can be
  written, and no real instruction grows a V4 state past 2,341 B, so gate-off behaviour is unchanged in practice.
* **Replay costs per slot (review F-4, measured in a release build).** The pin lookup is one map lookup of the
  slot's vote account since artifact T1/T2 (it used to scan every vote account of the parent bank: 0.18-0.36 ms at
  10k vote accounts, 2.3-3.9 ms at 100k). A signed slot's data shreds are read a second time and its FEC-set chain is walked: on a full-size
  block (32,096 data shreds) 55-63 ms with one merkle proof per shred, 16-22 ms with one proof per FEC set; the
  rest is the second read, measured warm (right after the shreds were written, as in replay; a cold read was not
  measured). Live replay of another leader's slot uses one proof per FEC set, relying on the blockstore's rule that
  untrusted inserts keep one merkle root per FEC set; start-up replay, `agave-ledger-tool verify` and the node's own
  slots walk every shred (R9, third independent review, F-1: fail closed where trusted inserts or the rule's cleanup
  escape could be in play). Details: [`IDENTITY-KEYS.md`](IDENTITY-KEYS.md) section 6, "What binds the signature to
  the block" and "Costs".
* **An Ed25519 forger can delay an anchored leader's slot, not forge it** (R9b note). The blockstore keeps the first
  version of a FEC set that arrives, so a forger who gets one shred of another version to a node first can keep that
  node from replaying the genuine slot until the duplicate-slot handling (dump and repair) resolves it: suppression,
  a liveness effect, not a forged block. Votes are still Ed25519, which gives such a forger stronger means anyway.
* **The slot signature covers the last entry FEC set's root, not the block id** (the trailing set's root). Under
  TowerBFT a re-wrapped trailing set is a duplicate-block nuisance with the same entries; an Alpenglow port must sign
  the block id instead. (PR #71; the Alpenglow (v4.5) port enforces slot signatures, signing and checking the entry
  block id: see [`ALPENGLOW-PORT.md`](ALPENGLOW-PORT.md) section 3e.)
* **Signature set that does not fit** (`TooManyShreds`, more than 32,736 data shreds of entries): the slot ends
  without a last-in-slot shred and is skipped, while the leader keeps broadcasting it. Documented, not fixed (a fix
  reserves one FEC set in the shredder's budget).
* **Gossip values stay Ed25519.** Per-value ML-DSA does not fit a gossip packet; it needs an aggregation design.
* **An ML-DSA authorized voter** voting through v1 transactions works on chain. Fork choice and the vote listener
  do not see those votes, since the vote parsers read only the first instruction. No dedicated test.
* **QUIC TLS identity, repair requests, ping / pong** stay Ed25519.
* **The validator binary links RustCrypto `ml-dsa`** to sign with the identity key (deterministic signing). Every
  verification still goes through AWS-LC.
* **v4.1 nodes after activation** drop the gossip packets that hold a binding chunk. Each chunk travels alone, so
  nothing else is lost. After `enable_mldsa_identity_anchor` or `enable_mldsa_slot_signatures` they fork off
  (consensus gates; release rule). No mixed-binary cluster test, as for the other gates.
* **Validators are x86_64 only** (owner decision). Other architectures are not supported validator targets; the
  optional qemu aarch64 differential run is an extra check, not a validation of aarch64.

## PQ finality checkpoints (SIMD-0772)

The SIMD-0772 rules (doc 01 §6 item 13: frozen per-epoch records, a 60 % threshold in two epochs tallied per vote
account, the epoch-gap rule, and the durable last PQ vote) and the owner decisions of 2026-12-16
([`DECISIONS.md`](DECISIONS.md)) are built under `enable_mldsa_finality_checkpoints`. A vote account counts in both
tallies when the records of the block's epoch E and of E+1 both admit it under the same node identity; its signature
is checked against the key anchored in E, and the key anchored in E+1 may differ (a rotation does not cost its
stake). An account that leaves, or names another node identity in E+1, counts in neither. What is left, and what
they cost:

* **Upgrade every node before activation.** The rules are not gated separately: they change which certificates
  count, when `finalized` moves, and the signed message (`CHECKPOINT_VERSION` 3 names the voter's node identity).
  Nodes of this version and older ones refuse each other's votes and certificates, and can disagree on PQ
  finality. Every validator runs this version before `enable_mldsa_finality_checkpoints` is activated. No new
  genesis is needed.
* **A never-proven epoch stalls `finalized` for good** (owner decision 2, by design). Nothing moves past it on its
  own: the node logs an error and emits `x1-pq-epoch-gap`. A long stall also stops new SnapshotHashes, and once the
  old archives are purged the advertised ones are withdrawn, so new nodes may be unable to bootstrap from this node.
  Recovery is a deliberate **operator reset**: after checking that the node's rooted chain is the cluster's, stop it,
  delete `<ledger>/x1-pq-epoch-progress.json` and `<ledger>/x1-pq-epoch-certificates/`, restart; PQ finality starts
  again at the restart root. A cluster restart (new shred version) has the same effect on every node. A BLS
  fallback (below) also clears an unproven gap without a reset, since capping re-engages with a new chain at the
  recovery root: it bypasses the stall of decision 2, so operators should know it happened (`x1-pq-bls-fallback`).
* **A node down for longer than an epoch stalls on its own** (review r1 M5). Restarted from a newer snapshot with
  its saved progress, it holds no own checkpoint of the epoch it missed, so no proof can match there: its
  `finalized` stops for good (RPC `-32090` at `finalized` while its bank is gone) while the cluster's moves on. It
  logs the gap with `x1-pq-epoch-gap` (`own_checkpoint` = false) and `x1-pq-finality-stalled`. This is an ordinary
  event, unlike a cluster-wide gap: after a long outage, apply the operator reset above (or delete the two files
  before restarting). Restarted from a downloaded snapshot it usually cannot link its chain to its last vote either,
  and a lost or undecided record resumes only from a PQ-finalized checkpoint, which cannot come behind the gap: **it
  also casts no checkpoint votes until the reset** (review r2 S2; alert `x1-pq-vote-blocked`, once per root epoch
  and identity while a committee member cannot vote, from the first root handled as that identity: a failover's
  set-identity raises no false alert before the copied record is read, review r3 S2). During a **cluster-wide** gap under the consensus binding, each validator
  restarted from a downloaded snapshot leaves the voters the same way; past 40 % of the stake, consensus-level
  certificates stop and members stop rooting at the cap. So while such a gap lasts, a node restarted from a
  downloaded snapshot needs the operator reset of the epoch progress.
* **An epoch unproven at an interval change** (the 900 to 64 switch when `enable_mldsa_checkpoint_consensus`
  activates, warmup epochs) can be proven only by a checkpoint of the new interval in it; if it ended with
  old-interval checkpoints only, it can no longer be proven (their votes are of the old domain): a permanent gap,
  cleared by the operator reset.
* **Below the 80 % keyed-stake margin `finalized` is BLS-only** (owner decision 3). When the keyed stake of the
  root's epoch drops below the margin after PQ finality has started, `finalized` falls back to BLS finality, with
  an error, the `x1-pq-bls-fallback` datapoint and `blsFallback: true` in RPC `getX1PqFinality`. In those epochs a
  BLS forger can move `finalized` (as before PQ finality started). Capping re-engages by itself at the first root
  of an epoch back at the margin, holding `finalized` there; BLS-only epochs need no proof (the epoch-gap chain
  re-bases at the recovery root). Lowering the keyed share (adding unanchored stake, retiring anchors) is
  therefore a way to switch PQ capping off for an epoch; watch `x1_epoch_anchored_stake_bps` and the alert. A
  restart above the margin keeps the saved PQ-final cap; a halt is never turned into a fallback.
* **Rooting never stops for the two-epoch or epoch-gap rule** (owner decision 4). Under
  `enable_mldsa_checkpoint_consensus` the rooting cap counts from checkpoints certified by 60 % of their own epoch's
  record (consensus level); if less than 60 % of the stake carries over from E to E+1, rooting goes on and
  only `finalized` waits. The cap still stops rooting when certification itself stalls (fewer than 60 % of an
  epoch's stake voting; doc 01 §6 item 10, recovery from a cap stall), and the binding is off in BLS-only epochs.
  A finalization gap longer than the cap (no directly finalized block within `8 · interval` slots of the root: a
  long run of skipped or only notarized slots, or a BLS forger's Skip certificates) does not stop rooting while
  certification works (PR4 e2e M2): once the checkpoint of the root's interval is certified, the lowest finalized
  block past the cap is rooted, and the next one past it waits for that root's checkpoint. In exchange, a BLS forger
  can get that one block rooted uncertified, however many intervals its chain spans (doc 01 §6 item 10); and since
  the root a restarted node starts the binding at counts as certified, a node waiting for such a block's
  certificate can take one more such jump after each restart.
* **Key rotation.** A key counts for the epochs whose records commit to it. After a rotation, operators keep the old
  key loaded for two epochs (a node can hold two keys; it signs each checkpoint with the key of its epoch). A node
  that joins during a rotation cannot learn the old key from gossip; it does not count that validator for those
  epochs (liveness only). A rotation between E and E+1 does not lower the two-epoch tally of a checkpoint in E, so
  the retired key still speaks for the account's stake in both epochs there: keep it as protected as the new one
  until those epochs are PQ-final (SIMD-0772 assumes neither key is compromised).
* **Memory-only records and key store.** The epoch records and the key side store are not saved: after a restart a
  node can verify only epochs whose stakes its banks still hold (up to three epochs back and the next). Saving them
  like the bindings file is a follow-up.
* **Per-epoch certificates are kept, not served over RPC.** Each node keeps the certificate of each of the last 32
  proven epochs in its ledger directory and answers catch-up for them with its own vote; serving them to
  bootstrapping nodes is a follow-up.
* **Durable last PQ vote: operator duties** (SIMD-0772 rule 3, doc 01 §6 item 13). `<ledger>/x1-pq-last-vote.json`
  holds each identity's last checkpoint vote. **Failover:** copy the newest file from the instance the identity ran
  on to the one taking it over, like the vote history, **then** set-identity there (the record is read again at
  every identity change; every write and that reload merge disk and memory per identity, the higher slot winning,
  so a save on the spare does not overwrite the copy, review r2 S1); two live instances must not share one file. A spare without it does not vote checkpoints
  until it sees a PQ-finalized checkpoint of its chain (an older copy is unsafe). **A cluster created with the gate
  active** (`--activate-x1-pq-features`): a node starting at the genesis root without a record file starts from an
  empty record; a node joining later from a snapshot has none and waits for a PQ-finalized checkpoint. The node
  cannot tell a first start from a validator that voted, deleted its ledger directory and started again from genesis
  (review r2 S3): **keep (or restore) `x1-pq-last-vote.json` when clearing a ledger directory on such a cluster**,
  else the node starts from an empty record although it voted. **Upgrade with the gate already active:**
  no node has a record and none would vote; after checking that the node cast no checkpoint vote it could
  contradict, the operator creates `<ledger>/x1-pq-last-vote.reset` and restarts. A node whose rooted chain does not
  descend from its last vote stops voting checkpoints (`x1-pq-vote-off-record`) until the operator investigates and
  resets the record the same way. A restart from a downloaded snapshot cannot link the chain through the blockstore:
  the node waits for a PQ-finalized checkpoint (liveness only). Restarting from a lost record resumes from a
  PQ-finalized checkpoint (every earlier epoch proven) without proof that the earlier vote was an ancestor, as
  SIMD-0772 allows for a lost record.
* **Wire format unchanged.** No v2 envelope, no per-block votes, no on-chain (PDA) key accounts.
* **Short epochs** (test clusters, warmup epochs): the interval is a quarter of the epoch when that is shorter, so
  each warmup epoch has its own checkpoint domain. Default 432,000-slot epochs are unaffected.
* **`finalized` subscriptions miss events while enforced** (S5). Signature, logs, program and block subscriptions
  at `finalized` are evaluated on the finalized bank's own slot when `finalized` advances, and `finalized` moves a
  checkpoint interval (up to ~900 slots) at a time, so most events get no `finalized` notification, and
  `getSignatureStatuses` without `searchTransactionHistory` answers `null` once a transaction's slot has left the
  status cache before `finalized` reaches it. Subscribe at `confirmed` and check finality with
  `getSignatureStatuses` (`searchTransactionHistory: true`) or the history methods at `finalized` (doc 01 §6).
  Walking the rooted slots in (previous `finalized`, new `finalized`] on each advance is a follow-up.
* **SnapshotHashes are not withdrawn from the cluster** (S6). When the advertised full snapshot's archive is gone
  and none at or below the finalized slot is on disk, the node only removes its own copy; peers keep serving theirs
  while the node's ContactInfo is fresh, and a node without `--mldsa-identity` takes its own value back by pull and
  keeps advertising it. Keep enough full snapshot archives; superseding the value with a newer one is a follow-up.

## Economic follow-ups

* **The block byte budget is cheaper to fill than the compute budget (mitigated: ~27× dearer, still ~3.5×
  cheaper than 60M CU)** (follow-up from #63; pricing every v1 byte closed the free-prefix gap). Every
  billable v1 byte is charged 10 lamports under the v1 fee rules (or `enable_tx_v1_8k`), with no free prefix
  below 4,096 bytes. The true minimum to fill the 16 MiB budget is ~0.167-0.170 XNT (~27× the old ~0.00614
  XNT, when only bytes above 4,096 were charged): 2,043 padded 8,192-byte exempt v1 votes (fee model off,
  pre-genesis; the exemption waives the compute-unit fee, not the byte fee) at 81,920 lamports each cost
  167,362,560 lamports ≈ 0.1674 XNT, and 2,043 padded 8,192-byte minimum-CU v1 transactions at
  1,500 + 81,920 = 83,420 lamports each cost 170,427,060 lamports ≈ 0.1704 XNT (both with the cost tracker's
  +20 B config allowance). With 4,096-byte non-vote transactions it costs up to ~0.174 XNT: 4,096 of them at
  1,500 + 4,096 × 10 = 42,460 lamports each cost 173,916,160 lamports (4,076 fit with the allowance,
  173,066,960 lamports ≈ 0.1731 XNT). Filling 60M CU at 10 lamports per CU costs 0.6 XNT. Because the byte
  fee is part of `base_fee`, scheduler priority (`core/src/transaction_priority.rs`) is not a separate
  defense: it ranks by `(priority_fee + 50% * base_fee) / cost_units`, so a padded v1 transaction earns
  ~5 lamports per byte against ~0.25 cost units per byte. Excluding byte fees from priority or folding bytes
  into cost units remains a follow-up, as does a byte-full metric; a byte-full block is reported as
  `WouldExceedMaxBlockCostLimit`. The 16 MiB value itself is a policy value that may need tuning after
  measuring turbine / repair bandwidth on a multi-node cluster.
* **Per-connection large-transaction memory.** The QUIC limit of 64 in-flight transactions over 1,232 bytes per
  connection × 8 KiB bounds memory at 512 KiB per connection; with thousands of staked connections, tune
  `--tpu-max-large-transactions-in-flight-per-connection` if needed (from #69).

## Wallets and clients

* **Wallet error code 4204 `ReservedContext`** in [`WALLET_API.md`](WALLET_API.md) and
  [`WALLET-EXTENSION-GUIDE.md`](WALLET-EXTENSION-GUIDE.md) is a proposal, like the other wallet error codes
  there; no wallet implements it yet.
* **Hardware wallets** have no ML-DSA support yet.
* **`x1-mldsa-sdk` is not published** to npm.
* The SDKs sign deterministically only (see above); hedged signing exists only as a test helper
  (`resign_hedged`, behind `dev-context-only-utils`).

## Testing gaps

* **Single-gate-off e2e runs** for `enable_mldsa_precompile`, `enable_mldsa_verify_syscall` and
  `enable_x1_tx_v1_fees` are not in the localnet matrix (unit and bank tests cover them; `tx-v1-only` shows
  v1 refused without `enable_x1_tx_v1_fees`).
* **Same-batch re-sign** is tested below the e2e level only (runtime, banking consumer, `process_entries`,
  unified scheduler), because a localnet run cannot force two transactions into one batch.
* **Upstream hang in the `solana-unified-scheduler-pool` tests (not ML-DSA code).** Its lib test binary
  sometimes deadlocks at 4 test threads: the tests force an order of checkpoints between the test thread
  and the pool's cleaner / timeout threads (`sleepless_testing`, cleaner interval and timeout 1 ms), and a
  background thread that reaches a later checkpoint first (e.g. reports one expired timeout listener
  before reporting none) waits forever. Seen in `test_scheduler_active_after_stale`,
  `test_scheduler_schedule_execution_failure_{with,without}_extra_tx`, `test_scheduler_drop_overgrown` and
  `test_scheduler_drop_stale`. Same build command, interleaved, 44 runs each: 5 hangs at this branch's head,
  4 at `9dab8a22b5` (before the identity-anchor and slot-signature work), so it predates this work; each
  test passes when run alone. `mldsa-tests/unit.sh` kills only that binary after 600 s and re-runs it once;
  the hang is accepted only if the re-run passes. Not fixed here (upstream test code).
* **No nightly rustfmt and no shellcheck locally**; CI covers them.
* **Committed `.so` files.** The two `mldsa-program/verify-example/*.so` builds are checked in for the bank
  tests; the build is reproducible with the commands in `mldsa-program/verify-example/README.md`.

## CI

* **Buildkite is the CI.** The GitHub Actions workflows are guarded by `github.repository == 'anza-xyz/agave'`
  and do not run in this fork; that guard is left as is. The differential test step is in the Buildkite PR
  pipeline (`ci/test-mldsa-differential.sh`, x86_64).
