# Gap 9: repair requests and ping/pong are Ed25519

Status: **implemented** (§5, §6). Opt-in, two gates.
* Sessions (phase 2, §5): an anchored requester's repair requests carry ML-DSA-granted session tokens, and servers give
  an anchored requester's request its stake only with a valid token. Gate `enable_mldsa_repair_sessions`
  (`9XEMQuuMpLRxEJppPR6qWzR16147nBPxxnuuKy2j3Jfr`).
* ML-DSA ping/pong and ping gating (phase 3, §6): a server verifies a session grant only from an address where its
  requester answered a repair ping (the Ed25519 pong or an ML-DSA ping/pong). Gate `enable_mldsa_repair_ping`
  (`25LZQmV8Lt9QzADA9rJkw1Y3VsQomUzAVXkDLaMcaJjQ`).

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
* partial grants are reassembled per source IP, at most 1,024 sources; past that the oldest source without a live
  pong is evicted first (the oldest of all only if every source has one), so a spoofed flood cannot push out a
  ponged requester's partial grant (review 3 nit);
* the requester signs a new session's grant without holding its session lock.

**Not covered (documented).**
* **A grant flood degrades priority, not service.** A sustained flood uses up the verification budget. Honest grants
  are then refused until a later one gets through, and their requesters are served as unstaked meanwhile. Spoofed
  sources can also evict honest partial grants. Phase 3 (§6) accepts grants only from addresses that answered the
  repair ping.
* Ping/pong stays Ed25519 for requests. A forged pong only lets the attacker receive responses at its own address, at
  unstaked priority. Phase 3 (§6) adds the ML-DSA ping/pong for grants.
* A lost grant (and its resend) costs at most one session of unstaked priority. Reordered requests beyond the token
  order are served as unstaked, not dropped.
* A token observed in flight buys one request at the requester's priority. It carries no data integrity.
* The server's session table holds at most 8,192 live sessions. Only anchored, staked requesters can open one.

**Tests.**
* `x1-mldsa-pq` `repair_session::tests::grant_flood_is_bounded`:
  * 138 forged grants in one second: 128 verified and refused, 10 refused unverified;
  * the honest grant in the same second is over budget, and the next second it is accepted;
  * reassemblers are evicted oldest first;
* `repair_session::tests::reassembler_eviction_spares_ponged_sources` (review 3 nit): with the table full of new
  sources, the ponged source's partial grant survives and completes; once its pong expires it is evicted.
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

## 6. ML-DSA ping/pong and ping gating (phase 3)

Gate `enable_mldsa_repair_ping`, opt-in, with `enable_mldsa_repair_sessions` (read on the root bank by the ML-DSA
identity service: `MlDsaRepairSessions::set_ping_gating`). Review 2 S3: a forged grant from a spoofed source costs a
verification; with ping gating it costs none.

**Rule.** A server verifies a grant (one ML-DSA verification) only if the grant's requester has answered a repair ping
from the grant's source IP within `PONG_LIFETIME_MS` (20 minutes):
* the upstream Ed25519 pong: a `RepairProtocol::Pong` the server verified (`decode_requests_with_tokens` records it,
  `MlDsaRepairSessions::record_pong`), or
* the ML-DSA ping/pong below.
Otherwise the grant is refused unverified (`repair_grants_not_ponged`), after the checks that need no signature
(server, expiry, lifetime, committee member, level).

**ML-DSA ping/pong** (`x1_mldsa_pq::repair_ping`).
* `RepairPing` (server to requester): a fresh random token and the send time, signed by the server's anchored key over
  version, genesis hash, server, requester, token and time (context `x1-mldsa-repair-ping-v1`). 2,526 bytes at
  ML-DSA-44 (3 packets), 4,733 at ML-DSA-87 (4 packets).
* `RepairPong` (requester to server): signed by the requester's anchored key over version, genesis hash, requester,
  server and the same token (context `x1-mldsa-repair-pong-v1`). 2,518 / 4,725 bytes, 3 / 4 packets.
* Both are `x1_mldsa_pq::fragment` packets of at most 1,232 bytes on the grant path; the first byte of the reassembled
  message tells them apart (ping `0xa1`, pong `0xa2`, grant `1`).

**Flow.**
1. A grant arrives from an address without a pong: refused unverified. If the server's key is anchored, it signs a
   `RepairPing` to the grant's requester and queues it for the grant's source address (the requester's grant socket):
   at most one per requester and address every 2 s, within the ping budget (`MAX_PINGS_PER_SECOND`, 64 per second,
   shared with pong verifications only), at most 256 queued packets. Review 3 S3: pings first shared the 128 grant
   verifications per second, so a flood of unponged grants also starved honest, ponged requesters' grants; the
   grant budget is now spent only on grants from addresses with a pong. `run_listen` sends the queue from the repair socket.
2. The requester polls its grant socket (non-blocking) on its request path (`x1_answer_pings`, 16 packets per poll). A
   ping is answered only if it names this requester, is at most 30 s old, comes from a server the requester has a
   session with, verifies against that server's anchored key, and fits the requester's budget (32 verifications per
   second). The answer is the `RepairPong` and the session's grant, sent back to the ping's source.
3. The server checks the pong (an outstanding ping to that requester and IP, the same token, at most 10 s old, the
   ping budget, the requester's anchored key; the ping is spent by the check, so a bad pong is not replayed against
   the budget), records the pong for that IP, and then verifies the grant.

**Liveness.** A server without an anchored key sends no ML-DSA ping; the requester's Ed25519 pong (the server pings a
new requester at its first request, as upstream) lets its grants in, including the resend at request 32. Until a
grant is accepted, the requester is served as unstaked (no change to the data path). Unanchored requesters are
unchanged.

**Packet limits.** Every ping, pong and grant fragment is at most 1,232 bytes (asserted in the tests).

**What it narrows (not closes).** A grant flood from spoofed sources: without a pong of the named requester from that
address, no verification is spent; the triggered pings are bounded by the budget and the queue. It is not closed
(external audit M6): the 128 grant verifications per second are one budget shared by every requester and spent
before the signature check, and pong gating is keyed by IP address without port, so a flood from addresses that did
pong (or share an honest requester's IP) still uses up the budget and delays honest grants by seconds. Honest
requesters are served as unstaked meanwhile (priority, not service; under §7 an anchored requester is not served at
all meanwhile). Review 17 M1 narrows this further with ping gating:
* A pair that answered an ML-DSA ping is bound to that socket (address **and port**). Only grants from that socket
  reach the verification budget, so a spoofed source must also guess the requester's ephemeral grant port. A grant
  from another port of the address goes to the ping path.
* Each requester gets at most `MAX_GRANT_VERIFICATIONS_PER_REQUESTER_PER_SECOND` (4) of the 128 verifications a
  second.

A pong learned from an Ed25519 pong (no §7) has no port and still opens the whole address. The stateless cookie in
the ML-DSA ping is still left for a later decision. An attacker at its own address
must hold the requester's ML-DSA key (ML-DSA pong) or forge its Ed25519 pong to get a grant verified, and the grant
itself still needs the requester's ML-DSA signature.

**Not covered by phase 3** (closed for anchored peers by the gate in §7). The Ed25519 pong still counts for gating (a
quantum attacker can forge it for its own address, which only buys it verifications within the budget). Repair
requests themselves are still gated by the upstream Ed25519 ping cache.

**Tests (phase 3).**
* `x1-mldsa-pq` `repair_ping::tests::ping_pong_bound_to_cluster_identities_and_token_and_fit_packets`: sizes at both
  levels, binding to the cluster, both identities and the token, contexts kept apart (a ping signature is not a
  pong), kinds never decode as each other or as a grant, 3 / 4 fragments of at most 1,232 bytes.
* `repair_session::tests::grants_need_a_pong_from_their_address`: refused unverified and pinged; no re-ping within
  2 s; the requester answers with pong and grant (6 packets); a pong from another address is unmatched; pong then
  grant accepted, tokens authenticate; stray, foreign and forged pings unanswered; a pong by another key refused; a
  late pong unmatched; an Ed25519 pong lets grants in from its address only; pongs expire.
* `repair_session::tests::grant_flood_with_ping_gating_is_bounded`: 1,000 forged grants from spoofed sources: no grant
  verified, pings within the per-second ping budget, the queue bounded; during the same flood an honest requester
  with a pong from its address gets its grant verified and accepted (review 3 S3).
* `solana-core` `serve_repair::tests::test_x1_mldsa_repair_ping_gating`, real UDP sockets: the grant is refused and
  the ML-DSA ping goes to the requester's grant socket; the requester's next request answers it; the server accepts
  pong and grant; the next token keeps the stake; an Ed25519 pong verified by `decode_requests_with_tokens` lets a
  grant in.

## 7. No Ed25519 pong from anchored requesters (SIGAUDIT GD10, phase 16)

Gate **`require_mldsa_repair_pong`** (opt-in, governance-derived, `X1_PHASE16_FEATURES`; prerequisites
`enable_mldsa_repair_ping` and `enable_mldsa_repair_sessions`). It applies on a server whose ML-DSA key is anchored,
with ping gating on (otherwise it sends no ML-DSA ping and nothing changes), and only to anchored requesters:

* **Ed25519 pong refused.** An anchored requester's `RepairProtocol::Pong` (`x1_refused_ed25519_pongs`) enters
  neither the upstream ping cache nor the session table's pong record (`MlDsaRepairSessions::record_pong` also ignores
  it, `num_ed25519_pongs_refused`). Pongs in the session table from before the switch are forgotten at the switch.
  Pongs already in the upstream `PingCache` stay there until their TTL, but they no longer matter for an anchored
  requester (its requests are checked against the ML-DSA pong, below).
* **Round trip (Review 16 M2, Review 17 M1, S1, S2).** The refused pong is still checked: a matching outstanding
  ping, the pong budget, and the signature. The challenge is consumed before the verification
  (`PingCache::take_matching_ping`), so a copy of the pong is unmatched and cannot be replayed against the pong
  budget (S1). If valid, it is recorded as a *round trip* of **that requester at that IP** (`record_round_trip`,
  `x1_ed25519_pong_round_trips`, `repair_ed25519_round_trips`): proof that the requester is reachable there, nothing
  more. It lets no grant in and serves nothing.
* **Ping budgets.** ML-DSA pings have two budgets:
  * the general one (`MAX_PINGS_PER_SECOND`, 64);
  * a validated one (`MAX_VALIDATED_PINGS_PER_SECOND`, 64), only for a grant whose requester is validated at the
    grant's address: its own live round trip there, or its own ML-DSA pong there, live or lapsed at most one pong
    lifetime ago. Another requester's round trip from the same address does not count (Review 17 M1: Review 16 keyed
    it by address, so spoofed grants from an honest validator's address naming other members took its share).
  * Within the validated budget, a requester gets at most `MAX_VALIDATED_PINGS_PER_REQUESTER_PER_SECOND` (4) a second,
    except for grants from the exact socket it last answered an ML-DSA ping from.
  * Pings are rate-limited per requester and exact socket (one per 2 s), so a spoofed grant from another port does not
    hold back the ping to the real one.
* **What the flood can do now.** A grant flood from spoofed sources exhausts the general budget. A spoofed grant
  that names a validated pair at its real socket only pings the honest requester, which is what it wants. An honest
  anchored requester therefore still gets its ML-DSA ping, answers it and is served (tested end to end). A grant
  that met an empty budget is remembered (`MAX_PENDING_GRANTS`) and pinged as soon as its requester's round trip
  comes in (S2), so the requester does not wait for its next grant. Pong verifications have a budget of their own
  (`MAX_PONG_VERIFICATIONS_PER_SECOND`, 128).
* **Residuals.**
  * Before a requester has answered any ML-DSA ping from a server, its grant port is unknown. An off-path attacker
    that spoofs the requester's own address *and names that requester*, at four grants a second from other ports,
    can take its per-requester share and keep its first ping in the general budget. The same spoofed grants can also
    overwrite the remembered pending grant. This attack targets one requester-server pair and needs a continuous
    flood; the requester still repairs from other servers.
  * To empty the validated budget for everyone, an attacker needs 16 anchored identities with real round trips.
  * Closing these needs the stateless ping cookie §6 defers.
  * `round_trips` holds at most 16,384 pairs, at most 4 addresses per requester (the oldest goes), and refuses new
    pairs while full of live ones (Review 17 nit 3); only anchored requesters' verified pongs are recorded.
* **Pong refresh (Review 16 S12).** A verified grant from an address where its requester holds an ML-DSA pong
  extends that pong. Sessions are renewed every ten minutes or less and a pong lives twenty, so a live requester's
  pong does not lapse. After a server restart the first grant from each requester is pinged again (validated
  budget once its Ed25519 pong came back).
* **Address proof by ML-DSA.** Such a requester proves its address only with the §6 ML-DSA ping/pong, which is also
  what gets its grant verified.
* **Ping check.** A request of an anchored requester with a valid session token, from an IP it ML-DSA-ponged from,
  is marked `x1_ping_verified` and skips the upstream Ed25519 ping check (`handle_requests`). Without a token, or
  from another address, it goes through the upstream ping cache, which it can no longer satisfy: it is not served.
* **What is closed.** A quantum attacker who forges an anchored requester's Ed25519 pong no longer opens an address
  for its grants, nor gets requests served under that identity. Unanchored requesters, and servers without an
  anchored key, keep the upstream Ed25519 pong.
* **Rollout.** Activate once the anchored validators run a build with phase 3 (their requesters answer ML-DSA
  pings). An anchored requester on an older build keeps repairing from servers that do not have its key anchored,
  and from no others.

Tests: `x1-mldsa-pq` `repair_session::tests::ed25519_pongs_of_anchored_requesters_are_refused` (gate off, no
anchored server key or no ping gating: unchanged; on: an anchored requester's Ed25519 pong is ignored and earlier
ones forgotten, an unanchored one's counts, the ML-DSA ping/pong opens the address and the session);
`grant_flood_under_required_pong_spares_round_trip_addresses`. It covers:
* Review 16 M2/S12: a spoofed-source flood uses up the general ping budget; without a round trip the honest requester
  is not pinged. With one, the remembered grant is pinged at once (Review 17 S2); later in the flood its grant is
  pinged, ponged, accepted, and its tokens authenticate. A later grant extends the pong.
* Review 17 M1:
  * grants naming other members from the requester's validated addresses get no ping;
  * grants naming the requester from other ports get at most its share;
  * 178 forged grants from the ponged address on other ports do not keep the honest renewal from being verified in
    the same second;
  * forged grants from the exact socket use only the requester's share.

`solana-core` `serve_repair::tests::test_x1_mldsa_repair_ping_gating` runs the server with the gate, end to end over
real sockets (Review 17 S4):
1. forged grants from 80 spoofed sources use up the general ping budget;
2. the requester's first grant in the same second gets no ping;
3. its Ed25519 pong does not enter the ping cache, counts as a round trip, and makes the server ping the remembered
   grant at the requester's grant socket;
4. a copy of the pong is unmatched (S1);
5. the requester answers; pong and grant are accepted; its next request is `x1_ping_verified` with its stake.

A server without an anchored key still takes the Ed25519 pong.
