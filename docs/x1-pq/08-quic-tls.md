# Gap 8: QUIC/TLS identities are Ed25519 (and the key exchange is X25519)

Status: **design**, plus a **prototype** of an ML-DSA peer attestation over the TLS exporter
(`x1_mldsa_pq::attestation::PeerAttestation`, tests).
Gate: `enable_mldsa_peer_attestation` (`8te86DRJ54mHGnaHWNuxqHt53on1EBHf1soHvwu7K2dE`). Declared, not read.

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
