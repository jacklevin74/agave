# Gap 9: repair requests and ping/pong are Ed25519

Status: **design**, plus a **prototype** of hash-chain repair sessions (`x1_mldsa_pq::repair_session`, tests).
Gate: `enable_mldsa_repair_sessions` (`9XEMQuuMpLRxEJppPR6qWzR16147nBPxxnuuKy2j3Jfr`). Declared, not read.

## 1. What is open

* **Repair requests** carry a 64-byte Ed25519 signature by the requester (`core/src/repair/serve_repair.rs:2070-2074`).
  It is used for stake-weighted serving, the whitelist and ping verification.
* **Ping/pong** (`gossip/src/ping_pong.rs`) is Ed25519 as well.
* **What a quantum attacker can do:** request as a staked node (taking its repair bandwidth), or answer pings as it.
* **Repaired shreds** are checked like turbine shreds (gap 6). Repair authentication protects *who asks*, not the data.

## 2. Sizes

| item | bytes |
|---|---|
| repair request | ≤ 1,232 B packet; header + signature 64 B |
| ML-DSA-44 signature | 2,420 B: does not fit in a request |
| hash-chain token | 32 B |
| `SessionGrant` (ML-DSA-44) | ~2.5 KB, 3 packets, once per session |

## 3. Design

* The requester picks a random seed `s` and a session length `n` (≤ 2²⁰), and computes `head = H^n(s)`.
* It signs once, with its anchored ML-DSA identity key (context `x1-mldsa-pq-repair-session-v1`),
  `SessionGrant(genesis_hash, requester, server, head, n, expiry)`, and sends it to the server fragmented
  (`x1_mldsa_pq::fragment`; one reassembler per requester, see the module doc of `fragment.rs`). The genesis hash is
  signed but not sent.
* The expiry is at most `MAX_SESSION_LIFETIME_MS` (10 minutes) ahead.
* The server keeps its sessions in a `SessionTable`: one live session per requester, plus every accepted grant head
  until that grant expires (review S3).
  * A replayed grant is refused (`Replayed`) before any signature check. Without this, replaying the grant would
    reset the session and make its spent tokens valid again.
  * A new grant from the same requester replaces its session.
* Request *i* carries `t_i = H^(n−i)(s)` (32 B) instead of a signature. The server checks
  `H^(i − last)(t_i) = t_last`, allowing a gap of up to 64 for lost requests, then stores `t_i`. That is one SHA-256
  per request: no KEM and no shared secret.
* **Properties:**
  * only the grant signer can produce the next token;
  * a token seen on the wire is spent;
  * a stolen in-flight token buys one request, which carries no data integrity anyway (shreds are verified
    separately).
* **Ping/pong:** the pong is replaced by the token of index 0 for an existing session. New peers still use Ed25519
  ping/pong, which only grants unstaked treatment.
* **Policy (gate active):** stake-weighted serving uses the stake of the session's *anchored* requester. Ed25519-only
  requests are served with unstaked priority.

## 4. Plan

1. Prototype chain, grant, server session and session table (here, tests: token replay, gap, guess, expiry, wrong
   server, forged grant, other cluster, replayed grant, full table, lifetime cap).
2. Wiring: a new `RepairProtocol::SessionGrant` fragment message and a `RepairProtocol::*WithToken` variant set (a
   wire-format version bump), and the server side in `serve_repair.rs` (`SessionTable`, its size bounded by stake).
3. Gate the stake-priority change on `enable_mldsa_repair_sessions`.
