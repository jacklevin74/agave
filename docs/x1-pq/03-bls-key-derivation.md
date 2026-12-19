# Gap 3: the BLS voting key is derived from an Ed25519 signature

Status: **implemented** as an operator opt-in (`--authorized-voter-bls-keypair`), with a votor unit test. **There is no
feature gate. See "Why no feature gate".**

## 1. What was open

`votor/src/voting_utils.rs` derived the BLS secret key with
`BLSKeypair::derive_from_signer(authorized_voter, b"alpenglow")`: a KDF over the Ed25519 signature of a fixed seed.
Anyone who can forge that Ed25519 signature can compute it. Ed25519 signatures are deterministic, so a quantum attacker
who recovers the authorized voter's Ed25519 secret key from its public key (on chain in the vote account) gets the BLS
secret key with no BLS cryptanalysis at all. That is a second route into gap 1, open even if BLS12-381 itself were
safe.

## 2. Change

* New validator flag `--authorized-voter-bls-keypair <KEYFILE>`, repeatable. It takes a `solana-bls-signatures` JSON
  keypair file (`BLSKeypair::read_json_file`), checked at start-up.
* Plumbing: `ValidatorConfig.authorized_voter_bls_keypairs` → `TvuConfig` → `VotorConfig` and `ReplayStageConfig`.
* The votor `VotingContext` BLS keypair map is seeded with these keypairs (`voting_utils::bls_keypairs_with_configured`).
  They are keyed by `SHA-256("x1-configured-bls-keypair" || compressed BLS pubkey)`, so they can never collide with
  the voter-pubkey keys of derived entries.
* `generate_vote_tx` first looks for a **configured** keypair, one stored under its `configured_bls_keypair_key`,
  whose public key is the vote account's on-chain BLS key. Only then does it derive one from the current authorized
  voters, exactly as upstream does. The Alpenglow genesis vote (replay stage) uses the same map.
  * A keypair derived earlier from a voter that has since been removed is stored under that voter's pubkey and is
    never searched. A revoked voter's BLS key therefore stops signing exactly as upstream (review M2).
* Without the flag nothing changes: the map starts empty and every key is derived as before.

Test: `votor::voting_utils::tests::test_configured_bls_keypair_without_derivation`. The authorized voter is an
unrelated Ed25519 key, so derivation gives the wrong BLS key and the node is `NonVoting`. With the on-chain BLS key
configured from "a file" the node votes, and the signature verifies under that key.
`test_removed_voter_derived_bls_keypair_is_not_reused`: without a configured keypair, voter V votes, then the voter
set is replaced by W, and the node is `NonVoting` (V's cached derived key is not used).

## 3. Migration for an operator

1. Generate a fresh BLS keypair from the OS RNG, **not** from any Ed25519 key, and keep it like the vote authority:
   0600, off the box when possible: `mldsa-cli bls keygen --out <file>` (phase 16; `Keypair::new()` +
   `write_json_file_secret`; prints the public key only).
2. Register it on the vote account with `Authorize(VoterWithBLS)`, carrying the new BLS public key and its PoP over
   `"ALPENGLOW" || vote account` (the vote program's `generate_pop_message`), signed by the current authorized voter
   or withdrawer: `mldsa-cli vote authorize-bls --vote-account V --new-voter P --bls-keypair <file>
   (--authority <ed25519> | --authority-mldsa <ML-DSA key>) [--key <anchored identity key>]`. With gap 2 active,
   an anchored account also needs the anchored ML-DSA key (`authority_change_authorization`, added by the command
   when the account holds an active record). The stock `solana vote-authorize-voter-checked` still derives the BLS key
   from the new voter.
3. Load it with `--authorized-voter-bls-keypair <file>` at the next restart, or at run time with
   `agave-validator authorized-voter add-bls <file>` (admin RPC `addAuthorizedVoterBls`, SIGAUDIT NC6; used from the
   next vote on). Keep `--authorized-voter` as before: the node still needs an authorized voter to be a voting node.

**Failover with the admin RPCs.** A configured BLS keypair is not tied to any authorized voter:
* `removeAllAuthorizedVoters` stops voting, because `generate_vote_tx` returns `NonVoting` for an empty voter set.
  It leaves the configured BLS keypairs loaded, and there is no `remove-bls` (Review 16 nit 13): to drop a BLS key
  from a running node, restart it without the file.
* In `solana-test-validator` the admin RPC gets a BLS keypair list of its own, not the one the voting loop reads, so
  `add-bls` there has no effect; pass the keypair at start.
* After `addAuthorizedVoter` of **any** key, the node votes again **with the file BLS key**, whichever voter was
  added.
* So for failover, the standby must not run with the same `--authorized-voter-bls-keypair` file until it is meant to
  vote, exactly as with the identity keypair: two nodes signing with one BLS key double-vote.

## 4. Refusing derived keys (SIGAUDIT GD8, phase 16)

* **Warning.** On a cluster with `enable_mldsa_identity_anchor` active, a node whose vote is signed with a BLS key
  derived from an Ed25519 voter key logs a warning (at most once per 1,000 slots) and the datapoint
  `x1-derived-bls-vote-key`.
* **Gate `require_standalone_bls_vote_key`** (opt-in, governance-derived id, `X1_PHASE16_FEATURES`; prerequisite
  `bls_pubkey_management_in_vote_account`). With it active on the root bank, `generate_vote_tx` signs only with a
  configured keypair (file or admin RPC) whose public key is the vote account's on-chain BLS key. If only a derived
  key matches, the node does not vote (`NonVoting`) and logs an error. **A configured key equal to the key derived from
  one of the node's current authorized voters counts as derived** (Review 16 S8): the node derives from its voters and
  compares, for the gate and for the warning. A key derived from a past voter the node no longer holds cannot be told
  apart; rotate the BLS key with `mldsa-cli bls keygen` and `vote authorize-bls`, not by loading an old derived key.
* It is a node-side rule: nothing in a block changes, and a node built without it still votes.
* **When to activate** (Review 16 S8). Votes signed with a derived key stop at activation. If more than about 20 % of
  the stake still votes with derived keys, the rest cannot reach the 60 % (or 80 %) certificates and finalization
  stops. A key registered with `vote authorize-bls` reaches the rank map only once epoch stakes roll over, so register
  standalone keys at least two epochs before activation. Readiness can only be measured per node (each node's own
  `x1-derived-bls-vote-key` datapoint and warning): collect them from every staked operator, and activate only when
  the stake with derived keys is well under 20 % (ideally zero).
* Test: `votor::voting_utils::tests::test_x1_require_standalone_bls_vote_key` (gate off: every case votes; gate on: the
  derived key, also loaded from a file, is `NonVoting`; a configured key no current voter derives votes).

## 5. Why no feature gate for the flag itself

The derivation is local key management. It never enters a block, a vote's wire format or any consensus rule: the
cluster only sees the BLS public key in the vote account and BLS signatures under it. A feature gate would also not
help an operator, because switching to a new BLS key needs an on-chain `VoterWithBLS` either way. The safe default is
"off" (no flag), which is the upstream behaviour.

## 6. Limits

* This does **not** make votes post-quantum. The BLS public key is on chain and Shor recovers the BLS secret key from
  it directly. It only closes the cheaper Ed25519→BLS route and makes the BLS key independent, so it can be rotated
  without touching the Ed25519 voter. Gap 1 is the real fix.
* Genesis still writes BLS keys without a PoP (`genesis/src/main.rs:277-287`), and `solana-test-validator` still
  derives keys. Both are operator inputs.
