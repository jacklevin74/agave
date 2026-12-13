# Gap 8: QUIC/TLS identities are Ed25519 (and the key exchange is X25519)

Status: **implemented for the client side** (§5). An anchored client attests each QUIC connection, and servers give an
anchored identity's stake (or admission) only with a valid attestation. Opt-in. Server attestation and the hybrid KEM
are not done.
Gate: `enable_mldsa_peer_attestation` (`8te86DRJ54mHGnaHWNuxqHt53on1EBHf1soHvwu7K2dE`).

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
3. Option B (hybrid KEM) as a separate step: switch the TLS provider to aws-lc-rs and offer X25519MLKEM768. That is a
   transport-only change: no feature gate needed (negotiated), but it must be rolled out to all nodes.

## 5. Implementation (phase 2)

**State.**
* `x1_mldsa_pq::peer_attestation::MlDsaPeerAttestation` is one shared handle per node.
* The ML-DSA identity service sets it from the root bank every second, while the gate and the binding gate are active.
  It holds the genesis hash, the node's identity, the node's ML-DSA key if it is the anchored one, and the committee of
  staked identities whose gossip binding opens their anchor (`Committee::from_identity_cache`).
* `None` while the gate is off: nothing is sent or expected.

**Wire.**
* The client opens one unidirectional stream right after the handshake and writes `PeerAttestation` (role `Client`): 2,487
  bytes at ML-DSA-44, 4,694 at ML-DSA-87.
* It signs the genesis hash and the 32-byte exporter `EXPORTER-x1-mldsa-peer-v1`. The exporter is never sent.
* It sends nothing else on that stream, and only if it has an anchored key.

**Servers.** If the certificate's identity is in the committee, the server grants that one stream and reads it (≤ 4,694
bytes, within 2 s). The client's other streams wait: the server grants no other stream until then.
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
* Server attestation (client verifies the server). A forged server can still receive a client's transactions or votes
  (drop them). It cannot impersonate the client.
* The hybrid KEM (option B, confidentiality).
* Clients other than tpu-client-next and the Votor transport (the legacy connection cache, hence `--vote-use-quic`).
* The attestation stream is recognized by position (first stream), not by content. An unwired anchored client loses
  its first stream, as above. A self-identifying stream that the server could hand back to the packet path when it is
  not an attestation is later work.
* Views can disagree for a moment (the client sees its anchor, the server has not received the binding yet). Then the
  attestation stream reaches the TPU as one invalid transaction and is dropped by sigverify.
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
