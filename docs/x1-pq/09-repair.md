# Gap 9: repair requests and ping/pong are Ed25519

Status: **implemented** (§5). An anchored requester's repair requests carry ML-DSA-granted session tokens, and servers
give an anchored requester's request its stake only with a valid token. Opt-in. Ping/pong is unchanged.
Gate: `enable_mldsa_repair_sessions` (`9XEMQuuMpLRxEJppPR6qWzR16147nBPxxnuuKy2j3Jfr`).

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

## 5. Implementation (phase 2)

**State.**
* `x1_mldsa_pq::repair_session::MlDsaRepairSessions` is one shared handle per node.
* The ML-DSA identity service sets it from the root bank under `enable_mldsa_repair_sessions` (and the binding gate).
  The state is the same as gap 8's: genesis hash, identity, the node's anchored key, and the committee of staked
  identities whose gossip binding opens their anchor.
* The handle reaches the requesters (`RepairInfo::mldsa_repair_sessions`: repair service, ancestor hashes service,
  block-id repair service) and the server (`ServeRepair::with_mldsa_repair_sessions`).

**Wire.** `RepairProtocol` and its frozen ABI are unchanged; the session data travels around it.
* **Grant:** `SessionGrant` (2,530 bytes at ML-DSA-44) is sent to the server's repair address as `x1_mldsa_pq::fragment`
  packets of at most 1,232 bytes (3 at ML-DSA-44), from a socket of the requester's own. The server keys sessions by the
  signed requester identity, not by address.
* **Request:** `"XT" || version || index (u32) || token (32) || signed request`: 39 bytes in front of the unchanged
  Ed25519-signed request. The largest request is still far below 1,232 bytes (test).
* A repair request starts with its 4-byte variant tag (< 256), so neither "XF" nor "XT" collides with it. Older servers
  cannot parse the envelope, hence the gate.

**Requester** (`ServeRepair::x1_wrap_request`, in `map_repair_request`, `map_block_id_repair_request` and
`ancestor_repair_request_bytes`). With an anchored key, one session per server:
* 256 requests, renewed 30 s before its 5-minute expiry. Half the server's 10-minute cap, which leaves room for clock
  skew.
* The chain is computed up front (256 × 32 bytes), so each token is O(1).
* The grant is sent with the first request, and again with request 32 in case the first copy was lost. The server
  refuses the copy as `Replayed` if it has the first; if not, the session starts there, within the 64-token gap.

**Server** (`run_listen`, `x1_intake`, `decode_requests_with_tokens`).
* Grant fragments are reassembled per source IP (bounded) and accepted into the `SessionTable`. Accepting checks the
  replay and lifetime cap, then the requester's anchored key in the committee.
* The table is rebuilt when the server's identity changes.
* Envelopes are stripped, the inner request is verified as before (Ed25519, recipient, time window), and then:
  * for a requester in the committee, the request keeps its stake and whitelisting only if its token checks (and is
    spent);
  * otherwise it is served as unstaked (`x1_unauthenticated_requests`).
* Requests of unanchored requesters are unchanged.

**What it closes.**
* A quantum attacker that forges an anchored validator's Ed25519 repair signature gets only unstaked priority. It no
  longer takes the validator's repair bandwidth or whitelisting.
* Repaired data was never authenticated by this: shreds are verified on their own.

**Grant flood** (review 2 S3). Grants arrive over unauthenticated UDP, and a forged grant naming a real anchored
requester passes every cheap check:
* the server verifies at most `MAX_GRANT_VERIFICATIONS_PER_SECOND` (128) grant signatures per second. The cheap checks
  (replay, table full, server, expiry, lifetime, committee member, level) run first and cost no verification;
* past the budget, grants are refused unverified (`num_grants_over_budget`). The repair listen thread's ML-DSA work is
  bounded;
* partial grants are reassembled per source IP, at most 1,024 sources, and the oldest source is evicted first;
* the requester signs a new session's grant without holding its session lock.

**Not covered (documented).**
* **A grant flood degrades priority, not service.** A sustained flood uses up the verification budget. Honest grants
  are then refused until a later one gets through, and their requesters are served as unstaked meanwhile. Spoofed
  sources can also evict honest partial grants. Accepting grants only from addresses that answered the repair ping
  would stop spoofing, but the grant is sent from a socket of its own (not the repair socket the ping cache knows).
  That is later work.
* Ping/pong stays Ed25519. A forged pong only lets the attacker receive responses at its own address, at unstaked
  priority.
* A lost grant (and its resend) costs at most one session of unstaked priority. Reordered requests beyond the token
  order are served as unstaked, not dropped.
* A token observed in flight buys one request at the requester's priority. It carries no data integrity.
* The server's session table holds at most 8,192 live sessions. Only anchored, staked requesters can open one.

**Tests.**
* `x1-mldsa-pq` `repair_session::tests::grant_flood_is_bounded`:
  * 138 forged grants in one second: 128 verified and refused, 10 refused unverified;
  * the honest grant in the same second is over budget, and the next second it is accepted;
  * reassemblers are evicted oldest first.
* `x1-mldsa-pq` `repair_session::tests::requester_and_server_sessions_over_the_wire`:
  * gate off;
  * no token;
  * grant of 3 packets of at most 1,232 B, envelope +39 B;
  * spent token;
  * unanchored requester;
  * lost grant with resend;
  * grant by another key;
  * session rollover;
  * malformed input.
* `solana-core` `serve_repair::tests::test_x1_mldsa_repair_sessions`:
  * a requester `ServeRepair` sends the grant over real UDP and wraps a request;
  * the server keeps stake and whitelisting with the token, and serves as unstaked a replayed token and a request
    without a token;
  * gate off on either side behaves as upstream.
