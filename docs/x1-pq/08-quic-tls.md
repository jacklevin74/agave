# Gap 8: QUIC/TLS identities are Ed25519 (and the key exchange is X25519)

Status: **implemented, both directions, and the hybrid key exchange** (§5, §6, §7). Opt-in, three gates.
* Client attestation (phase 2, §5): an anchored client attests each QUIC connection, and servers give an anchored
  identity's stake (or admission) only with a valid attestation. Gate `enable_mldsa_peer_attestation`
  (`8te86DRJ54mHGnaHWNuxqHt53on1EBHf1soHvwu7K2dE`).
* Server attestation (phase 3, §6): an anchored server attests each session to staked clients; an anchored client sends
  nothing to an anchored server before verifying it. Gate `enable_mldsa_server_attestation`
  (`8PndGL8YZFtv5m3gpfvqDLQkjeWnSvh49H9obXrDV5tR`).
* Hybrid key exchange X25519MLKEM768 (phase 3, §7) on every QUIC endpoint. Gate `enable_mlkem_hybrid_kex`
  (`81FBkZ99R3fULAPWFYEuejW2x8tLYkPRS32yMDfFUa23`).

## 1. What is open

* TPU, TPU-forward, TPU-vote, the Alpenglow vote transport and TPU clients authenticate peers by the Ed25519 key in a
  self-signed certificate (`tls-utils`). Key exchange is X25519 only (`tls-utils/src/crypto_provider.rs:3-9`).
* A quantum attacker can pose as any staked node:
  * take its stake-weighted QoS share;
  * be admitted to the vote transport as that node;
  * get it banned by sending invalid votes in its name (`bls-sigverify/src/bls_sigverifier.rs:514-550`).
* Traffic recorded now can be decrypted later (harvest now, decrypt later). The data is mostly public (transactions,
  votes), so confidentiality is a minor concern.

## 2. Options and sizes

| option | handshake cost | dependencies | assessment |
|---|---|---|---|
| A. ML-DSA certificates in TLS 1.3 | +2.4–4.6 KB signature, +1.3–2.6 KB key per side; ~7 KB at -87, past QUIC's 3× anti-amplification on the first flight | rustls 0.23 *ring* provider: no ML-DSA; identity extraction hard-wired to the Ed25519 SPKI; vendored quinn | L: provider and quinn changes, amplification handling |
| B. Hybrid KEM (X25519MLKEM768) | +1.2 KB per side | rustls with aws-lc-rs provider (has it) | M: only confidentiality, no authentication |
| **C. Application-layer ML-DSA attestation over the TLS exporter** | one ~2.5 KB stream message per side, once per connection | none (exporter is in rustls/quinn) | **chosen**: authentication without touching TLS |

## 3. Design (option C)

* After the handshake each side derives the exporter `EXPORTER-x1-mldsa-peer-v1` (RFC 8446 §7.5, 32 bytes). Both
  sides of one session get the same value; a different session gets a different value.
* Each side sends, on the first uni stream, `PeerAttestation { role, identity, peer, level, signature }`. The signature
  is by its anchored ML-DSA identity key (context `x1-mldsa-pq-peer-attestation-v1`) over
  `genesis_hash || version || role || identity || peer || exporter`. The genesis hash (review S4) keeps one cluster's
  attestations off another; it is not sent.
* The receiver verifies against the committee that `identity` is the Ed25519 identity of the peer's certificate,
  `peer` is itself, and the role is right.
* **What it gives:**
  * A man in the middle holds two sessions with two exporter values, so it cannot forward an attestation.
  * A reflected attestation has the wrong role or peer.
  * An attestation cannot be replayed on another connection.
* **Policy (gate active):** for an anchored identity, a connection without a valid attestation within N ms gets
  **unstaked** QoS and is not admitted to the vote transport.
  * Unanchored peers: unchanged.
  * Clients (wallets, RPC) without stake: unchanged (they get no stake QoS anyway).
* Cost: one ML-DSA-44 sign plus one verify per connection (≈ 0.3 ms). Connections are long-lived.

## 4. Plan

1. Prototype message and verification (here, tests: MITM with another exporter, reflection, wrong peer, forged key).
2. Wiring: `streamer/src/nonblocking/quic.rs` connection setup (server: expect the attestation before stake QoS is
   granted); `tpu-client-next` and the Votor transport client (send after connect). Exporter via
   `quinn::Connection::export_keying_material`.
3. Option B (hybrid KEM) as a separate step. Done in phase 3 without switching providers (§7), behind its own gate.

## 5. Implementation (phase 2)

**State.**
* `x1_mldsa_pq::peer_attestation::MlDsaPeerAttestation` is one shared handle per node.
* The ML-DSA identity service sets it from the root bank every second, while the gate and the binding gate are active.
  It holds the genesis hash, the node's identity, the node's ML-DSA key if it is the anchored one, and the committee of
  staked identities whose gossip binding opens their anchor (`Committee::from_identity_cache`).
* MF-2: the committee also lists the staked identities that are anchored on chain but whose binding this node does
  not hold (`Committee::is_anchored`). "Anchored" below means anchored on chain, not "binding held"; see §5.1.
* `None` while the gate is off: nothing is sent or expected.

**Wire.**
* The client opens one unidirectional stream right after the handshake and writes `PeerAttestation` (role `Client`): 2,487
  bytes at ML-DSA-44, 4,694 at ML-DSA-87.
* It signs the genesis hash and the 32-byte exporter `EXPORTER-x1-mldsa-peer-v1`. The exporter is never sent.
* It sends nothing else on that stream, and only if it has an anchored key.

**Servers.** If the certificate's identity is anchored (`PeerAttestationConfig::expects`, MF-2: from the on-chain
anchors), the server grants that one stream and reads it (≤ 4,694 bytes, within 2 s). The client's other streams wait: the server grants no other stream until then.
* TPU, TPU-forward (`streamer::nonblocking::quic::setup_connection`, `QuicStreamerConfig::mldsa_peer_attestation`):
  * a verified attestation keeps the normal context;
  * a missing or invalid one gives the connection the context of an unknown identity (unstaked QoS, or refused where
    unstaked connections are refused, such as TPU-forward with `--tpu-max-fwd-unstaked-connections 0`).
* TPU-vote (SimpleQos): a missing or invalid attestation is refused (staked only).
* Votor transport (`votor-transport/src/server.rs`, `wait_for_complete_handshake`): a missing or invalid attestation
  closes the connection with `INVALID_IDENTITY`; it is never admitted.
* Unanchored peers are unchanged.

**Clients.**
* `tpu-client-next` (`ConnectionWorker::create_connection`, via `ConnectionWorkersSchedulerConfig::mldsa_peer_attestation`)
  sends it before its first transaction. The forwarding stage sets it, and so does the RPC send-transaction service
  (`ClientBuilder::mldsa_peer_attestation`, `RpcTpuClientArgs`; review 2 S1).
* The Votor transport client (`connect`) sends it off the handshake path. A server that does not expect it grants no
  stream, and the send times out on its own.
* Other clients (the legacy connection cache, wallets, external RPC clients) do not send it. Nothing changes for an
  unanchored client. A client with an **anchored** identity that does not send it (review 2 S1):
  * its first unidirectional stream is read as the attestation and refused. On TPU / TPU-forward that stream (a
    transaction) is lost and the connection gets unstaked QoS;
  * on TPU-vote it is refused outright.
* **TowerBFT votes over QUIC** (`--vote-use-quic`, `VotingService` on the legacy connection cache) do not attest. With
  the gate active an anchored validator's QUIC votes are refused by TPU-vote. The default is UDP
  (`DEFAULT_VOTE_USE_QUIC = false`), and Alpenglow votes use the Votor transport, which attests. Activation
  precondition: no anchored validator runs `--vote-use-quic` (README activation plan).

**What it closes.** A quantum attacker that forges an anchored validator's Ed25519 certificate:
* no longer gets its stake-weighted QoS on TPU and TPU-forward;
* is not admitted to TPU-vote or the Votor transport, so it cannot get the validator banned by sending invalid votes in
  its name.

A man in the middle cannot forward an attestation: the two sessions have different exporters.

**Not covered (documented).**
* Server attestation (client verifies the server): phase 3, §6.
* The hybrid KEM (option B, confidentiality): phase 3, §7.
* Clients other than tpu-client-next and the Votor transport (the legacy connection cache, hence `--vote-use-quic`).
* The attestation stream is recognized by position (first stream), not by content. An unwired anchored client loses
  its first stream, as above. A self-identifying stream that the server could hand back to the packet path when it is
  not an attestation is later work.
* Views can disagree for a moment (the client sees its anchor, the server has not loaded it yet: a root behind). Then
  the attestation stream reaches the TPU as one invalid transaction and is dropped by sigverify. Since MF-2 a server
  that has the anchor but not yet the binding reads the stream and refuses it (§5.1).
* A client that does not know it is expected loses its first transaction on an expecting server. That happens only
  with an anchored identity on an outdated binary, which the activation precondition (all validators upgraded) rules
  out.
* Cost: a server holds a handshake slot (Votor: one of `max_inflight_handshakes`) for up to 2 s per anchored client that
  does not attest.

**Tests.**
* `x1-mldsa-pq` `peer_attestation::tests`: sign and check, another session, another identity, another cluster,
  truncated, sizes.
* `solana-streamer` `test_quic_server_mldsa_peer_attestation`, real QUIC:
  * gate off: staked;
  * attested: staked, and the following transaction is delivered alone;
  * missing: unstaked;
  * another ML-DSA key: unstaked;
  * unanchored client: not asked;
  * unwired anchored client (a transaction first): refused, unstaked, and the transaction is not delivered.
* `agave-votor-transport` `test_x1_pq_mldsa_peer_attestation_gates_admission`: A attests and delivers; B without and
  C with another key are refused.
* `solana-core` `mldsa_identity_service::tests::peer_attestation_config_uses_anchored_keys`.

### 5.1 Fail closed while a binding is unknown (MF-2)

**What was open** (SIG-RECHECK MF-2). Whether a peer had to attest was decided by `committee.get(peer)`, and the
committee holds only the peers whose gossip binding this node has received and that open their anchor. A staked
validator anchored on chain whose binding had not arrived was not asked for an attestation and kept its stake on its
Ed25519 certificate alone: stake-weighted TPU QoS, TPU-vote and the Votor transport as that validator. The binding
chunks are Ed25519-signed, so a quantum forger can keep them from assembling. Bindings are saved to disk (SIGAUDIT
GD5), so this mainly hit a fresh node, a lost bindings file, or a validator that just joined or rotated its key.
Gossip had the same flaw and was made to fail closed by GD5; these paths were not.

**Now** (as GD5 for gossip): the decision comes from the on-chain anchors.
* `Committee::from_identity_cache` also records each staked identity that has an anchor but no binding opening it
  (`Committee::is_anchored`, `num_unkeyed`). `PeerAttestationConfig::expects` is `is_anchored`;
  `PeerAttestationConfig::knows_key` is "its key is in the committee".
* Other epochs (MF-2 review M1, M2). The committee is the current epoch's, but the Votor peer list also admits the
  trailing epoch's stakers and, near the epoch end (`NUM_SLOTS_FOR_VERIFY`, 30,000 slots: always, with short
  epochs), the next epoch's (`votor/src/peer_list_updater.rs`). Before review M1 such a validator was neither a member
  nor unkeyed, so it was admitted on its Ed25519 certificate alone (and a forger's connection opened before the
  boundary stayed open after it). The identity service hands the previous and the next epoch's staked nodes to
  `Committee::record_other_epoch`: their anchored identities (stake > 0 there, not members) must attest.
  * Review M2: refusing all of them until the root reaches their epoch could halt the cluster: the first slots of
    epoch N+1 are finalized against N+1's stakes, so if validators new in N+1 held more than 40% of it (a vote account
    back through a filter, such as the VAT balance or the anchor requirement, returns with its whole stake), no slot of
    N+1 would finalize while they were refused. So when this node holds the binding that opens such an identity's
    anchor, its key is kept beside the members (`Committee::peer_key`, used by `knows_key` and the client and server
    attestation checks) and its genuine attestation verifies. Without the binding it is refused (`key unknown`).
    Members, `total_stake`, `keyed_stake` and the PQ checkpoint committee are unchanged. Repair sessions stay on
    members only (`PeerAttestationConfig::is_member`): such a requester is served as unstaked and keeps its Ed25519
    pong.
  * The bindings of identities staked in the previous or the next epoch are no longer evicted from the cache when the
    staked nodes change (`State::set_staked_nodes`), and (review S3) when the staked nodes of any of these epochs
    change, the bindings of anchored identities staked in them that the cache lacks are applied again from the chunks
    gossip holds (`State::update_staked_nodes`, as `update_anchors` does), instead of at the publisher's hourly
    refresh. Review S5, N13: "change" is by value (each root bank builds its own map, so a pointer comparison saw a
    change at every new root, about once a second, and re-applied and warned about a refused binding on every
    pass); in practice at an epoch boundary or when an epoch's stakes are first known. The by-value test decides
    only that re-apply.
  * Review M3: once the staked nodes are known, the bindings of identities staked in none of the previous, current
    or next epoch are not cached at all (`State::ingest`, the loop of `update_anchors`), and eviction of such
    identities runs on every pass of the service (about once a second, whether or not the root moves). In a cluster
    under 500 staked nodes gossip carries anyone's binding chunks, so without this throwaway Ed25519 identities
    (with one ML-DSA key) could fill the cache (8,192 identities, then `CacheFull`) and keep honest validators whose
    binding a node does not hold yet refused until the next stake change, or for good with a stalled root (cold
    start). Bindings of all three epochs' stakers are still cached, so the M2 boundary case stays closed. An anchored
    identity whose chunks were skipped while it had no stake is applied by the S3 re-apply when it becomes staked
    in any of the three epochs; an unanchored one (not expected to attest) at its next published refresh. Test:
    `solana-core` `unstaked_flood_does_not_keep_a_staked_binding_out_{advancing,stalled}_root`.
  * Review N7, S4 (follow-up): a not yet staked validator publishes its binding, and gossip keeps it in a cluster of
    fewer than 500 staked nodes (a new cluster). With 500 or more staked nodes gossip's staked-only filter
    (`gossip/src/crds_filter.rs`) drops the bindings of identities below 1 SOL in the current epoch, so a validator new
    in N+1 is refused (`key unknown`) until the root reaches N+1 and its binding arrives: the M2 cycle remains possible
    there. Keeping next-epoch stakers' binding chunks in that filter is not done here (gossip would need the next
    epoch's stakes). Update (external audit L4, gap-status fix): once the identity service has handed gossip the
    identities staked in the previous, current or next epoch (`ClusterInfo::set_mldsa_chunk_origins`), binding and
    attestation chunks are kept from those origins only, at any cluster size, so a validator staked only in N+1 has
    its binding chunks carried and is no longer refused for that reason; the M2 cycle remains possible only before the
    node knows N+1's stakes (doc 07 §L4).
  * Honest cost (review N8): a validator staked only in the next or previous epoch whose binding this node does not hold
    is refused on Votor, as a server by Votor clients and by tpu-client-next (transactions do not reach it as a leader
    directly), until its binding arrives.
* **Readiness before activation (review R2-M3, gap-status item 2).** MF-2 is unchanged: once
  `enable_mldsa_peer_attestation` is active, an anchored validator whose key a node does not know (no binding, or one
  run without `--mldsa-identity`) is refused on TPU-vote and the Votor transport by that node. Nothing measured
  beforehand how much stake that would refuse. Each node now reports it while the binding gate is active, whether
  the peer gate is on or not (`solana-core` `mldsa_identity_service`, every 10 s): datapoint
  `x1_mldsa_network_attestations`, fields `readiness_keyed_stake_bps` (anchored stake whose key is known here) and
  `readiness_unkeyed_stake_bps` (anchored stake whose key is not), in basis points of the epoch's stake, and a log
  line `X1 readiness: ...` when the unkeyed share changes by 1% or more, or to or from zero. **Activation rule:**
  activate `enable_mldsa_peer_attestation` only when `readiness_unkeyed_stake_bps` is 0 (or a known, small set of
  validators being fixed) on the nodes that carry most of the stake, and in any case far below 4,000 (finalization
  needs 60% of the stake: more than 40% refused on Votor halts it, as in review M2 above), **and** when
  `readiness_keyed_stake_bps` is at the anchored share expected on chain (review r1 N9: the unkeyed share is also 0
  when no anchors are loaded, with the anchor gate off or on a node that just started). The measure is per node
  (what that node would refuse); it changes no decision. Test: `readiness_shares_of_anchored_stake`.
* Server (TPU, TPU-forward, TPU-vote, Votor): an anchored client whose key is unknown here is read as before (the
  stream is consumed, so it is not taken for a transaction) and refused as `key unknown`, whether it sent an
  attestation or not: unstaked QoS on TPU / TPU-forward, refused on TPU-vote and the Votor transport.
* Client (`requires_server_attestation`: tpu-client-next and the Votor client): an anchored server whose key is
  unknown here is refused as `key unknown` at once (no stream granted, nothing sent); the client retries (Votor every
  second, `RECONCILE_INTERVAL`).
* Repair (doc 09 §5): same rule, see there.
* Counters (datapoint `x1_mldsa_network_attestations`): `peer_refused_key_unknown`, `server_refused_key_unknown`
  (also counted in `peer_refused` / `server_refused`), `repair_requests_key_unknown`, and the gauge `peer_unkeyed`:
  anchored validators (staked this epoch, or the previous or next) whose key is unknown here. Review N3: the
  `key unknown` refusal logs (Votor server and client, tpu-client-next) are `warn` at most every 10 s per process
  (`PeerAttestationOutcome::warn_worthy`), `debug` otherwise; the counters have them all.

**Cold start and honest nodes.** A fresh node (no `mldsa-identity-bindings.bin`) refuses, and is refused by, each
anchored validator until that validator's binding arrives over gossip. There is no deadlock: bindings travel only over
gossip, which does not depend on QUIC, Votor or repair (gossip's own cold start was fixed for GD5, doc 07 "Cold
start"); the identity service rebuilds the committee every second (`POLL_INTERVAL`), and both clients retry, so the
first connection after the binding arrives is verified. Meanwhile TPU traffic is served as unstaked and Votor
connections are retried every second; votes missed in that window are handled as after any short network outage
(Votor timeouts and its standstill refresh, `DELTA_STANDSTILL`). Verified by the unit and integration tests below; the
live 3-node cold start is checked separately (hooks below, and a run with no bindings file). `peer_unkeyed` falls, once
the bindings have arrived, to the number of anchored validators (this, the previous or the next epoch) that never
publish a binding or whose binding gossip does not keep (review N6: it need not reach 0 on a healthy cluster). The
difference for honest nodes:
* the window above (seconds at a cold start, as long as gossip takes to bring a new or rotated binding);
* an anchored validator that never publishes a binding (runs without `--mldsa-identity`) is now refused on Votor and
  TPU-vote and gets unstaked TPU QoS everywhere, as it already was once its binding was known, and as gossip already
  holds its ContactInfo (GD5). Activation precondition unchanged: anchored validators run their anchored key.
* A rotated key: until the new binding arrives, nodes that see the new anchor refuse the validator (fail closed).
  The identity pins of §8 now also cover staked anchored validators whose key is unknown (the pin is about the
  address, not the key).
* Review N1: gossip keeps no binding of an identity below its minimum stake once the cluster has 500 or more staked
  nodes (`gossip/src/crds_filter.rs`). An honest anchored validator in that range stays unkeyed, so it is refused on
  Votor and TPU-vote and unstaked on TPU for as long as that holds (GD5 already holds its ContactInfo in the same case).

**Limits (not closed here).**
* Review S1: attestation is checked only at the handshake. A connection admitted under an older view is never
  re-checked: the TPU revalidation looks only at stake, Votor only at the peer list. So an unattested connection keeps
  its stake or admission if it was opened before the validator's anchor was visible here (staked first, anchored
  later), before the gate activated, in the up-to-1 s window at an epoch boundary when the staked nodes are refreshed
  before the identity service's next pass, or before the service's first pass at start (config still `None`). The
  next-epoch stakers are covered by review M1 above, so the boundary case is reduced to the 1 s window. Closing an
  unattested connection when `expects` later turns true for its peer is later work.
* Review N4, N12: an identity that has stake only through `--staked-nodes-overrides`, is whitelisted for repair while
  unstaked, or is a Votor peer override (it joins the peer list regardless of stake, `votor/src/peer_list_updater.rs`),
  is not expected to attest when it has an on-chain anchor but no on-chain stake in the previous, current or next epoch
  (operator configuration; the committee is built from on-chain stake).
* Review N2 (repair, pre-existing): an Ed25519 pong accepted while a requester's key was unknown stays in the session
  table's pong record after the binding arrives; grants still need the ML-DSA signature, so it only lets that address
  use the grant verification budget.

**Tests (MF-2, reproduce first: each failed before the fix and passes after).**
* `x1-mldsa-pq` `peer_attestation::tests::mf2_unknown_binding_of_anchored_peer_fails_closed`: anchored without a
  binding: expected, a genuine attestation is not verifiable, the client requires the server's; with the binding:
  verified both ways; unanchored peers unchanged.
* `solana-streamer` `test_quic_server_mldsa_unknown_binding_fails_closed`, real QUIC: the validator's Ed25519
  certificate without an attestation gets unstaked QoS (before the fix: staked); the honest client is unstaked too
  while its binding is unknown, and staked once it arrives.
* `agave-votor-transport` `test_x1_pq_mldsa_unknown_binding_fails_closed`: a forger with the client's Ed25519 key is
  refused (before: admitted); a client that knows the server is anchored but not its key sends nothing; once both
  bindings arrive the same running client is admitted (cold start).
* `x1-mldsa-pq` `repair_session::tests::mf2_unknown_binding_requester_gets_no_stake` (doc 09).
* Review M1: `agave-votor-transport` `test_x1_pq_mldsa_next_epoch_anchored_peer_fails_closed` (a forger with the
  Ed25519 key of a validator anchored and staked only in the next epoch is refused by the Votor server, and a Votor
  client sends nothing to a server presenting that key; before: admitted / sent);
  `solana-core` `other_epoch_anchored_identities_must_attest` (the identity service's wiring);
  `x1-mldsa-pq` `committee::tests::other_epoch_anchors_and_hidden_bindings`.
* Review M2, S3: `agave-votor-transport` `test_x1_pq_mldsa_next_epoch_peer_with_binding_is_verified` (a validator
  staked only in the next epoch whose binding is held: its attestation is verified by the Votor server and it is
  verified as a server; a forger without an attestation and an impostor server with another ML-DSA key are refused);
  `solana-core` `next_epoch_bindings_are_kept_and_missing_ones_reapplied` (the binding is not evicted, `knows_key`
  without membership; an evicted binding is applied again from CRDS when its identity is staked again);
  `x1-mldsa-pq` `repair_session::tests::mf2_other_epoch_requester_is_repaired_as_unstaked`.
* `x1-mldsa-pq` `test_hooks::tests` (the hooks below are off without the feature; with it, a hidden binding is
  decided from the anchor).

**Attacker hook for live test clusters** (`x1_mldsa_pq::test_hooks`). Compiled in only with the cargo feature
`x1-test-hooks` (`cargo build --release -p agave-validator --features x1-test-hooks`); a validator built so logs a
warning at start. Without the feature the hooks are constant no-ops, whatever the environment.
* `X1_TEST_MF2_UNKNOWN_BINDINGS=<identity>[,...]` on the server under test: its QUIC, Votor and repair committee is
  built as if the bindings of those identities had not arrived (`Committee::from_identity_cache_hiding`, review S2),
  so whether they must still attest is decided from the on-chain anchors by the code under test; an identity without
  an anchor or stake is unaffected. Gossip is unaffected.
* `X1_TEST_MF2_SKIP_CLIENT_ATTESTATION=1` on the attacker: it sends no client attestation (a forger with the
  validator's Ed25519 key and not its ML-DSA key).
* Expected with the fix: the server's `peer_refused_key_unknown` rises for the attacker, its TPU connections are
  unstaked, its Votor connections are closed (`INVALID_IDENTITY`), its repair requests are unauthenticated
  (`repair_requests_key_unknown`). Without the fix the attacker would be staked and admitted.

### 5.2 Readiness before refusals are enforced (section 3 item 2, R2-M3)

**What was open** (external audit R2-M3). Once the gate is active, every anchored committee member must attest, and
the Votor server closes the connection of one that does not (TPU and TPU-forward serve it as unstaked). A member
whose node cannot attest yet (an older build, a key not loaded) loses its Votor link and the cluster can lose
liveness.

**Now:** a readiness check, not a protocol change. No new message, and no self-declared "I can attest" flag over
Ed25519 gossip.
* **Measure.** Each pass of the ML-DSA identity service (every second, on the root bank), it takes the current epoch's
  staked identities and their stake (`Bank::current_epoch_staked_nodes`, the stake the committee uses). An identity
  counts as attesting when this node holds a verified gap 7 CRDS attestation of its ContactInfo
  (`ClusterInfo::mldsa_crds_attestation(.., ContactInfo)`). That attestation is signed with the key anchored on chain,
  the key the peer attestation is checked against, so it shows the node runs a build that attests, with its key
  loaded. This node counts itself when it attests its own ContactInfo. The share is attesting stake over the whole
  epoch stake, unanchored stake included (`attesting_stake_bps`).
* The share is measured whenever `enable_mldsa_crds_attestation` is active, also before the peer gates are (review r1
  S5), so operators can read `peer_attesting_stake_bps` before activating them.
* **Hysteresis** (`PeerAttestationReadiness`, under `enable_mldsa_peer_attestation` or
  `enable_mldsa_server_attestation`). Refusals are enforced once the share has been at least 95 %
  (`PEER_ATTESTATION_READY_BPS`) for 30 s (`PEER_ATTESTATION_READY_HOLD`, about 30 measurements). They stop being
  enforced when it falls under 90 % (`PEER_ATTESTATION_UNREADY_BPS`). It starts not enforced, and starts over when
  both gates go off. Each node measures on its own; the decision is local and changes no bank state.
* **What moves the share** (review r1 S4). A verified CRDS attestation is kept whatever its age; it goes only when its
  origin loses its anchor or its stake here, or the gate goes off. So, once a node enforces, the share falls only
  through stake or anchor changes (a new epoch's stake, unattested stake joining). It does **not** fall when an
  attesting node goes offline or later loses its key, and enforcement does not lift for that: such a node's
  connections are refused as before. Ageing the records out was not done on purpose: an Ed25519 forger can keep fresh
  attestation chunks from assembling (doc 07), and could then switch a running node's refusals off.
* **After a restart** (review r1 S3; owner question). Readiness is not persisted. A restarted node starts not
  enforcing and needs fresh verified CRDS attestations for 95 % of the stake, held for 30 s. So refusals are off for
  at least 30 s after every restart. An Ed25519 forger who keeps the attestation chunks of just over 5 % of the stake
  from assembling at that node (doc 07) keeps it there. Meanwhile it accepts Ed25519 identities on Votor and TPU
  without an attestation, where MF-2 failed closed before, and `require_mldsa_tpu_identity` is weakened in the same
  window. A node that already enforces is not affected (records are sticky, above). Persisting "was enforcing" (next
  to the bindings file, tied to the genesis hash) would close this, but needs a stated way out for a stuck cluster.
  It is an owner question, not implemented.
* **Until then** (`MlDsaPeerAttestation::set_readiness_pending`). Every attestation is still requested, read and
  checked, and a refusal is counted as before (`peer_refused`, `server_refused`). The connection then goes on as with
  the gate off (`NotRequired`): stake from the certificate identity, as upstream. It is counted in
  `peer_not_enforced` / `server_not_enforced`. This covers the client attestation (gap 8) and the server attestation
  (phase 3), MF-2's `key unknown` refusals included.
* **Without `enable_mldsa_crds_attestation`** no stake shows that it can attest, so refusals are never enforced. The
  node warns when the peer gate turns on without it. Activate the CRDS attestation gate first.
* **Logs and metrics.** Transitions are logged (`X1 peer attestation readiness: ...`, info when enforced, warn when no
  longer). The `x1_mldsa_network_attestations` datapoint has `peer_attesting_stake_bps`, `peer_refusals_enforced`,
  `peer_not_enforced` and `server_not_enforced`.
* Tests: `solana-core` `mldsa_identity_service::tests::peer_attestation_readiness_below_and_above_95_percent`;
  `x1-mldsa-pq` `peer_attestation::tests::refusals_wait_for_readiness`.

## 6. Server attestation (phase 3)

Gate `enable_mldsa_server_attestation`, opt-in, read on the root bank with the binding gate.

**State.** The ML-DSA identity service also sets `MlDsaPeerAttestation::set_server(ServerAttestationConfig)`:
* the same peer state as §5 (genesis hash, identity, the node's anchored key or none, the committee);
* `attested_clients`: the staked identities of the current and the next epoch;
* `enforce`: true once the root is in the epoch after the gate's activation epoch (`SERVER_ATTESTATION_GRACE_EPOCHS`
  = 1; features activate at an epoch's first slot), so that servers whose roots lag by up to an epoch (catching up,
  restarted from an older snapshot) already send attestations when clients start to require them. Review 3 S2: the
  first version waited 150 slots, about a minute, and refused honest servers further behind.

**Wire.** Right after the handshake a server whose key is anchored opens one unidirectional stream to a client in
`attested_clients` and writes `PeerAttestation` (role `Server`, its identity, the client's identity, the session
exporter, the genesis hash): 2,487 bytes at ML-DSA-44, 4,694 at ML-DSA-87. It is sent off the connection's path
(spawned, bounded by 2 s), so it never delays the server's own handling.

**Clients.** A client whose key is anchored (`requires_server_attestation`: enforcing, own key anchored, own identity
in `attested_clients`, server anchored, MF-2: whether or not its key is known here, §5.1) grants the server one unidirectional stream (clients otherwise accept none), reads it (≤ 4,694 bytes,
within 2 s) and verifies it against the server's anchored key, **before it sends anything**:
* `tpu-client-next` (`ConnectionWorker::create_connection`): a refused attestation closes the connection
  (`x1_server_attestation`) and the worker retries (up to `max_reconnect_attempts`); no transaction is sent;
* Votor transport client (`connect`): a refused attestation closes the connection (`INVALID_IDENTITY`) and counts a
  failed connect; no vote is sent. The check runs after the handshake's own timeout.

Both clients start sending their own client attestation (§5) before, or while, they wait for the server's
(review 3 nit): the server's 2 s wait for the client's attestation starts at the handshake, so a client that first
waited up to 2 s for the server's could miss it. The client attestation binds this session only, so sending it before
the server is verified gives an impostor nothing to reuse.

**Who is never refused (review 3 S2).** An anchored client that is not staked in the current or the next epoch does
not require server attestations: honest servers attest to staked clients only (bounding their signing work), so it
would otherwise refuse every server. An unanchored client never requires them. A server more than an epoch behind
the activation (its root bank does not have the gate yet) is still refused by enforcing clients; such a server is not
serving current traffic.

**Servers that send it.** TPU, TPU-forward, TPU-vote (`streamer::nonblocking::quic::setup_connection`) and the Votor
transport server (`wait_for_complete_handshake`).

**Rules and liveness.**
* Only anchored clients check, and only anchored servers. Unanchored nodes, wallets and RPC clients are unchanged.
* Servers attest to every staked client (this epoch or the next), a superset of the anchored clients, so a client is
  not refused because the server has not yet seen its gossip binding. Signing is bounded to staked clients: an unstaked
  client (or an attacker opening connections) makes the server sign nothing. Cost: one ML-DSA sign per connection from
  a staked client (connections are long-lived).
* A refused server gets nothing from anchored clients until it attests: an anchored validator that restarted without
  `--mldsa-identity`, or whose on-chain anchor no longer matches its key, receives no transactions from anchored
  forwarders and no votes from anchored validators. That is the protection (the client cannot tell it from an
  impostor). Activation precondition: anchored validators run their anchored key (README activation plan).
* Views can still disagree for a moment (epoch boundary, a new anchor): the client retries; the next connection
  succeeds once the server's root catches up.
* The legacy connection cache (`--vote-use-quic` TowerBFT votes) does not check (never built by the validator; retired under `require_mldsa_tpu_identity`, §8).

**What it closes.** A quantum attacker that forges an anchored validator's Ed25519 certificate can no longer pose as
its server: anchored clients send it no transactions (it cannot drop or delay them as that leader) and no votes.

**Tests (phase 3).**
* `x1-mldsa-pq` `server_attestations_signed_for_staked_clients_and_checked`: signed for staked clients only; another
  session, another server, a client attestation in its place, another cluster: refused; not required during the
  grace period, of an unanchored server, without an own anchored key, or by an anchored client that is not staked
  (review 3 S2).
* `solana-streamer` `test_quic_server_mldsa_server_attestation`, real QUIC against the TPU server: verified (then a
  transaction), another ML-DSA key refused, an unstaked client gets none and, anchored, does not require one (review 3 S2).
* `agave-votor-transport` `test_x1_pq_mldsa_server_attestation_gates_sending`: the anchored server receives the
  client's datagrams (both directions attested); an impostor with the server's Ed25519 key and another ML-DSA key, and
  one that sends no attestation, receive nothing.
* `solana-tpu-client-next` `test_x1_mldsa_server_attestation_checked_before_sending`: the scheduler delivers to an
  attested leader; to a leader signing with another key it delivers no transaction.
* `solana-core` `server_attestation_config_follows_gate_and_grace`: no enforcement in the activation epoch, enforcement
  from the next (review 3 S2).

## 7. Hybrid key exchange X25519MLKEM768 (phase 3)

Gate `enable_mlkem_hybrid_kex`, opt-in. It needs no keys.

**Versions and why in-tree.** The tree pins `rustls` 0.23.46 with the `ring` provider only, `quinn` (anza-quinn)
0.11.12-vendor.2 / quinn-proto 0.11.19-vendor.2, and `aws-lc-sys` =0.47.0 (no `aws-lc-rs`). rustls 0.23.46 has
X25519MLKEM768 only in its `aws-lc-rs` provider. Enabling that would add `aws-lc-rs` (a new crate, not in the lock
file) and change every endpoint's provider. Instead `solana_tls_utils::x1_hybrid_kex` implements the group through
rustls' public `SupportedKxGroup` / `ActiveKeyExchange` traits:
* ML-KEM-768 from AWS-LC's EVP KEM API (`aws-lc-sys`, already linked for ML-DSA): `EVP_PKEY_keygen` with
  `NID_MLKEM768`, `EVP_PKEY_encapsulate`, `EVP_PKEY_decapsulate`;
* X25519 from rustls' `ring` provider;
* the draft-ietf-tls-ecdhe-mlkem layout (as rustls' own): client share `ek (1,184) || x25519 (32)`, server share
  `ciphertext (1,088) || x25519 (32)`, secret `mlkem (32) || x25519 (32)`; group `0x11EC`.

**Gate at run time.** QUIC endpoints are built once, so `crypto_provider()` lists two groups that read a process-wide
switch at every handshake (`x1_hybrid_kex::set_enabled`, set every second by the ML-DSA identity service from the root
bank):
1. `PREFERRED`: X25519MLKEM768 while on, otherwise X25519 itself;
2. `CLASSICAL_FALLBACK`: X25519, usable only while on.
* **Off** (default): one group, X25519, one X25519 key share: the upstream handshake, byte for byte.
* **On**: the client offers `[X25519MLKEM768, X25519]` with both key shares (rustls adds the X25519 component of the
  hybrid share). A server with the gate picks the hybrid (rustls servers follow the client's order); a server without
  it, or an older binary, picks X25519 from the second share, without a HelloRetryRequest (client sessions keep no
  key-exchange hint, §8, so a group an earlier session chose is not offered first). A server completes the
  share it is given by its length, so a gate turning on between the group choice and the completion cannot mismatch.
  External audit I2: a server with the gate off runs no ML-KEM; a hybrid-length share (which an off server only
  gets named X25519) is refused, so only a handshake caught by the gate turning off fails.
* The switch is process-wide: every QUIC endpoint of the node (TPU, TPU-forward, TPU-vote, Votor, tpu-client-next,
  the legacy connection cache; repair and turbine use UDP in this tree).

**Sizes and limits.** The hybrid ClientHello is about 1.5 kB (the 1,216-byte share and the 32-byte X25519 share), so
QUIC carries it in two Initial packets of 1,200 bytes; the server's flight grows by 1,088 bytes, inside QUIC's 3x
anti-amplification budget for those two packets. Nothing after the handshake changes (MTU, streams, datagrams).
Cost: one ML-KEM-768 key generation and decapsulation per client handshake, one encapsulation per server handshake
(tens of microseconds each).

**What it closes.** Harvest-now-decrypt-later of QUIC traffic between upgraded nodes (option B of §2): the session keys
also depend on ML-KEM. Authentication is §5 and §6.

**Rollout.** Safe in any order: negotiated per connection, and peers without it fall back to X25519. Activate after
most validators upgraded only to get the benefit.

**Upgrade plan.** When the tree moves to a rustls with a `ring`-independent default provider (or adds `aws-lc-rs`),
replace the in-tree group by rustls' `X25519MLKEM768` and keep the switch wrapper. Interoperability with other TLS
stacks is by construction of the draft layout; the tests check both sides of this implementation, not a foreign one.

**Tests (phase 3).**
* `solana-tls-utils` `x1_hybrid_kex::mlkem::tests::mlkem768_round_trip`: sizes, round trip, implicit rejection of a
  tampered ciphertext, a malformed encapsulation key refused (FIPS 203 modulus check).
* `x1_hybrid_kex::tests::hybrid_only_when_both_sides_enabled` (rustls in memory, both sides): off/off X25519; on/on
  X25519MLKEM768 with equal exporters; on/off and off/on X25519; the hybrid ClientHello carries the 1,216-byte share.
* `off_provider_offers_only_x25519`: off, exactly one usable group (X25519) and an X25519 initial share; on, the hybrid
  first, TLS 1.3 only.
* `off_client_hello_is_upstream_byte_for_byte` (review 3 nit): the switched-off ClientHello equals the ClientHello of
  the ring provider restricted to X25519 (upstream's `crypto_provider`) byte for byte, once the per-connection random
  values (random, session id, key share) are zeroed and the extensions sorted (rustls shuffles their order per
  connection); so does the process-wide provider; the switched-on one differs.
* `server_completes_by_share_length`: a hybrid share refused by an off server (I2); a classical share completed by an
  on server (flip on between choice and completion); a truncated server share refused; a forged ML-KEM ciphertext
  gives another secret.
* `solana-tls-utils` `tests/x1_hybrid_kex_quic.rs`, real QUIC (quinn) with the validator's TLS configuration: off,
  X25519; on, X25519MLKEM768 on both sides (counters) and a 5,000-byte stream delivered; off again, X25519.

## 8. Identity pin, hybrid only, legacy client, certificates (SIGAUDIT GD7, phase 16)

Gate **`require_mldsa_tpu_identity`** (opt-in, governance-derived, `X1_PHASE16_FEATURES`; prerequisites
`enable_mldsa_server_attestation`, `enable_mlkem_hybrid_kex`, and since Review 16 `enable_mldsa_peer_attestation`
(S13: the pins are built from the peer attestation committee, so without it the gate would turn on hybrid-only and pin
nothing, silently) and `enable_mldsa_crds_attestation` (S14, below)). Read by the ML-DSA identity service from the
root bank. It is active only while the server attestation config is (§6).

**Identity pin (tpu-client-next).**
* **The gap.** `tpu-client-next` checked a server's ML-DSA attestation against whatever identity the certificate
  named. An attacker at a leader's TPU address presenting its own, unanchored identity needs no attestation
  (`NotRequired`), and gets the transactions sent to that leader.
* **The fix.** With the gate, the identity service pins, once per root, every gossip TPU QUIC address (TPU, TPU
  forward, TPU vote) of each staked anchored validator to that validator's identity
  (`MlDsaPeerAttestation::set_expected_identities`). `ConnectionWorker::create_connection` closes a connection whose
  certificate names another identity (`x1_identity_mismatch`, `num_identity_mismatch`) and retries. At the right
  identity the server attestation of §6 is then required.
* **Shared addresses.** An address two identities claim is not pinned, so a member cannot break another's
  connections by advertising its address; it only falls back to today's behaviour. Without CRDS attestation, one
  forged Ed25519 ContactInfo of another staked anchored identity claiming leader L's TPU address would unpin it this
  way (Review 16 S14). Hence the CRDS attestation prerequisite: an anchored origin's ContactInfo is then inserted only
  with its ML-DSA attestation.
* **Forged ContactInfo.** A forged ContactInfo of an anchored validator (Ed25519 only) pins its identity to the
  forger's address, where the forger then needs that validator's ML-DSA server attestation. Refused.
* **Other paths.** The Votor transport already pinned the identity (`votor-transport/src/client.rs`). The forwarding
  stage and RPC send-transaction service use `tpu-client-next` and get the pin through the shared handle.
* **Activation checklist** (Review 16 S15). The pin closes connections from the activation slot on, with no grace
  period. Before activating, every staked anchored validator whose advertised TPU address is served by another
  process with its own identity (a relayer, a TPU proxy, a vortexor) must either advertise that process's own
  address or have it present the validator's identity and ML-DSA attestation; otherwise it receives no forwarded
  transactions. Which identity the in-tree vortexor presents has not been checked. A log-only first epoch is not
  built; watch `num_identity_mismatch` on a gated test cluster first. Mismatches are logged at most every ten seconds
  per process (nit 7).

**Hybrid only (clients).**
* With the gate, `solana_tls_utils::x1_hybrid_kex::set_required` makes every QUIC client of the process refuse plain
  X25519. The hybrid share no longer carries the free X25519 share, and a retry request for X25519 fails the
  handshake (`num_classical_refused`).
* Servers are unchanged and still accept X25519 from wallets.
* **No key-exchange hint** (PR4 e2e M1). rustls' default client session store remembers the group each server name
  last chose and starts the next handshake with it. A connection made while the hybrid was off left X25519 there;
  with the hybrid required, X25519 resolves to `CLASSICAL_FALLBACK`, whose start refuses, so the ClientHello could
  not be built and quinn panics on that error (the process exits). Every client config of
  `solana_tls_utils::tls_client_config_builder` therefore uses `NoKxHintSessionStore`: the default store (session
  tickets kept) that never returns a hint, so each handshake starts with the first usable group (the hybrid while on).
  A server that wants another group still asks with a HelloRetryRequest. Test:
  `x1_hybrid_kex::tests::required_switch_ignores_an_x25519_kx_hint` (one client config, switches off then on, same
  server name).
* With the gate active, every validator runs the hybrid group as a server, so validator-to-validator sessions,
  committee members included, are X25519MLKEM768 only. A quantum attacker in the path can no longer downgrade them
  by answering as an X25519-only server.
* The server-side variant ("refuse plain X25519 from a committee client") is not built. The vendored quinn does not
  expose the negotiated group per connection, and the client-side rule already covers every session between gated
  validators.

**Legacy client.**
* The legacy `ConnectionCache` QUIC client has no attestation, pin or hybrid-only rule. In this tree the validator
  never builds it: `--vote-use-quic` is a no-op, the TPU config hardcodes `false`, and Alpenglow votes use the Votor
  transport.
* With the gate active at start, `Validator::new` also ignores `vote_use_quic` from a library caller (UDP, with a
  warning). It is read once at start (Review 16 nit 3): a node that started before the activation keeps what it
  started with until restarted. It is retired rather than wired.
* `solana-client` users outside the validator (wallets, bots) are clients of the public TPU and are out of scope.

**ML-DSA certificates: design note (not built).**
* The TLS certificate stays an Ed25519 self-signed X.509: rustls 0.23 has no ML-DSA signature scheme.
* An ML-DSA certificate would need:
  * a `SignatureScheme` for ML-DSA-44/87 (codepoints from draft-ietf-tls-mldsa) in a custom `CryptoProvider`, plus a
    `ServerCertVerifier` / `ClientCertVerifier` that checks the ML-DSA key against the identity anchor;
  * X.509 encoding of ML-DSA keys (RFC 9881 OIDs) in the self-signed certificate generator (`tls-utils`
    `new_dummy_x509_certificate`);
  * every peer to take the new scheme before any node uses it: an all-or-nothing switch at an epoch boundary, as
    for any signature scheme.
* Size: an ML-DSA-44 CertificateVerify is 2,420 bytes plus a 1,312-byte key in the certificate (ML-DSA-87: 4,627 and
  2,592). The server's first flight grows past QUIC's 3x anti-amplification budget for a 1,200-byte Initial, so it
  costs one extra round trip unless clients pad their Initial.
* What it would buy over §5-§8: authentication inside the handshake instead of on the first stream. The
  attestations give the same binding (exporter, both identities, anchored key) one round trip later.
* Decision: keep the attestations. Revisit when rustls ships ML-DSA and the cluster has the hybrid KEX everywhere.

Tests:
* `x1-mldsa-pq` `peer_attestation::tests::expected_identities_pin_tpu_addresses`: a pinned address takes only its
  identity; addresses claimed twice, or unknown, are not pinned; the gate off pins nothing.
* `solana-tpu-client-next` `test_x1_tpu_identity_pin`, real QUIC: a server presenting another identity at the pinned
  address receives nothing; pinned to its own identity it receives the transactions.
* `solana-tls-utils` `x1_hybrid_kex::tests::required_client_refuses_plain_x25519`: hybrid with a hybrid server; an
  X25519-only server fails the handshake; servers still accept X25519 clients.
