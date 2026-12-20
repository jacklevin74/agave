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
  `H^(i − last)(t_i) = t_last`, allowing `i − last` up to 64 (63 lost requests), then stores `t_i`. That is one SHA-256
  per request: no KEM and no shared secret.
* External audit L6 (a): a request that arrives after a later one (requests go out over more than one socket) is
  still served: a token up to 63 behind the newest checks as `H^(last − i)(t_last) = t_i`, and a 64-bit spent mask
  makes each token good once (`MAX_TOKEN_REORDER`; test `session_tokens_out_of_order`). Before, it was refused and the
  request lost its stake. Index 0 is the public head and never a token.
* **Properties:**
  * only the grant signer can produce the next token;
  * a token seen on the wire is spent;
  * a stolen in-flight token buys one request, which carries no data integrity anyway (shreds are verified
    separately);
  * (gap-status review r1 SF7) since L6 (a), earlier tokens being hashes of later ones, whoever sees token *i* can
    also spend the not yet spent tokens among the 63 before it (lost, or still in flight), each once: at most 63
    requests at the requester's stake priority per token seen, and nothing else (repair data is verified on its
    own). Before L6 (a) a delivered token made every earlier one useless.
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
* 16,384 requests, 20 s, or until 30 s before its 5-minute expiry, whichever comes first (a session is renewed with
  the next request after that). The expiry is half the server's 10-minute cap, which leaves room for clock skew.
  * Section 3 item 14: a catching-up node sends thousands of requests a second to one server (LIVE30 live30-2-B: the
    late joiner node1 sent 246 grants in 10 s; node0 refused 111 of them over the per-requester budget of 4 a second,
    and its unauthenticated requests went from 461 to 15,325). With 1,024 requests a session that is about 6 grants a
    second; a refused grant leaves the whole session served as unstaked. 16,384 is under one grant a second at that
    rate (test `fast_catch_up_keeps_its_stake`).
  * Review r1 SF3: 64 or more consecutive lost requests to one server (a server sheds load before it checks tokens),
    or its restart, leave the rest of the session refused, the requester served as unstaked, until the next grant;
    the requester gets no signal of it (test `lost_run_past_the_gap_ends_the_session`). The 20 s age bounds that,
    whatever the request rate (test `sessions_are_renewed_after_their_age`). It also bounds the grants: one per
    requester and server every 20 s at a low request rate.
* The chain is hashed once up front (16,384 hashes, a few milliseconds), keeping every 64th value (8 KiB for
  16,384, at most 1,024 sessions); the 64 tokens after a kept value are hashed again when the first of them is used,
  so a token costs about two hashes.
* External audit L6 (c): admin repair requests (`repair_shred_from_peer`) go through the same sessions
  (`x1_wrap_repair_request`; test `test_admin_repair_request_uses_mldsa_session`).
* The grant is sent with the first request, and again with request 32 in case the first copy was lost. The server
  refuses the copy as `Replayed` if it has the first; if not, the session starts there, within the 64-token gap.

**Server** (`run_listen`, `x1_intake`, `decode_requests_with_tokens`).
* Grant fragments are reassembled per source IP (bounded) and accepted into the `SessionTable`. Accepting checks the
  replay and lifetime cap, then the requester's anchored key in the committee.
* The table is rebuilt when the server's identity changes.
* PR4 review SF-2: each session is bound to the requester's anchored key that verified its grant. Once the committee
  no longer holds that key (a rotation, or the requester left the committee), the session is dropped at its next
  token check or the requester's next grant, so the old key's tokens stop authenticating at once and the old
  session cannot make S11 refuse the new key's grants as `Superseded`.
* Envelopes are stripped, the inner request is verified as before (Ed25519, recipient, time window), and then:
  * for an anchored requester, the request keeps its stake and whitelisting only if its token checks (and is
    spent);
  * otherwise it is served as unstaked (`x1_unauthenticated_requests`).
* Requests of unanchored requesters are unchanged.
* MF-2: "anchored" is decided from the on-chain anchors (`PeerAttestationConfig::expects`, doc 08 §5.1), not from the
  gossip bindings the server holds. Before, a staked requester anchored on chain whose binding had not reached the
  server (fresh server, lost bindings file, new or rotated key, or a forger delaying the Ed25519-signed binding
  chunks) kept its stake priority on its Ed25519 signature alone. Now such a requester never keeps its stake
  (`MlDsaRepairSessions::authenticate`; counter `repair_requests_key_unknown`, also in
  `repair_requests_unauthenticated`): it cannot have a session, whose grant is checked against its key. Since MF-2
  review M2 the same holds for an anchored requester staked only in the previous or next epoch, even if its key is
  known here (grants are checked against this epoch's members), and the counter counts it too (review N11): despite
  its name, `repair_requests_key_unknown` counts requests of anchored requesters that are not members. It is still
  served, as unstaked, and its Ed25519 pong still counts under §7 (it cannot send the ML-DSA pong without its key
  being known), so a fresh server does not refuse an honest requester outright; once the binding arrives it is the
  ordinary case. Requester side unchanged: cookies (§7) only for servers whose key is known. Test
  `x1-mldsa-pq` `repair_session::tests::mf2_unknown_binding_requester_gets_no_stake` (failed before the fix: the
  requester kept its stake). Live check: the `x1-test-hooks` hooks of doc 08 §5.1.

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

**Rule for operators (external audit M6):** always activate `enable_mldsa_repair_ping` together with
`enable_mldsa_repair_sessions`: request both at once. Sessions are its prerequisite, so the runtime activates the ping
gate one epoch after the sessions (external audit L3); there is no reason to wait longer. Without it the 128 grant
verifications per second are one budget that every source, spoofed or not, draws from, so a flood of forged grants
keeps honest requesters' grants waiting (they are then served as unstaked). With it only grants from addresses that
answered a ping are verified.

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
  message tells them apart (ping `0xa1`, pong `0xa2`, cookie `0xa3` (§7, Review 18 M1), grant `1`).
* Review 18 S1: a node sends every grant, resend, renewal, ML-DSA pong and cookie from **one** grant socket
  (`MlDsaRepairSessions::grant_socket`, bound on first use), shared by its three repair clients (repair service,
  ancestor hashes, block id repair). Each used to bind its own, so a server's port binding (below) flipped between
  them and two of the three clients' grants went to the ping path after every switch. A NAT that maps the socket to
  a new port (an idle mapping that expired) has the same effect as a requester restart: the next grant is pinged at
  the new port.
* Review 19 nit 4, Review 20 nit 4: a cookie (§7) must come from the IP the Ed25519 pong came from (the repair
  sockets'). The grant socket is therefore bound to the address its repair sockets are bound to: the node's first bind
  address (`--bind-address`), which the repair sockets took at startup (Review 21 nit 2: not the active one, which a
  multihoming switch can change before the first grant), not to the unspecified address. Behind a NAT with an address
  pool, which can map the two sockets to different public addresses, the cookie never matches; such a requester gets
  its ML-DSA pings from the general budget only, which a grant flood can use up.
* Review 20 nit 1: the per-address reassembler completes a one-fragment message (a cookie) at once, without evicting
  the pending fragments of other messages from that address (two validators behind one address, or a grant resend
  and a pong with its grant).

**Flow.**
1. A grant arrives from an address without a pong: refused unverified. If the server's key is anchored, it signs a
   `RepairPing` to the grant's requester and queues it for the grant's source address (the requester's grant socket):
   at most one per requester and exact socket every 2 s, within the general ping budget (`MAX_PINGS_PER_SECOND`, 64
   per second; §7 adds the validated and cookie budgets), at most 256 queued packets, of which pings from the general
   budget fill at most half (Review 19 S2). Review 3 S3: pings first shared the 128 grant
   verifications per second, so a flood of unponged grants also starved honest, ponged requesters' grants; the
   grant budget is now spent only on grants from addresses with a pong. `run_listen` sends the queue from the repair socket.
2. The requester polls its grant socket (non-blocking) on its request path (`x1_answer_pings`, 16 packets per poll). A
   ping is answered only if it names this requester, is at most 30 s old, comes from a server the requester has a
   session with, verifies against that server's anchored key, and fits the requester's budget (32 verifications per
   second). The answer is the `RepairPong` and the session's grant, sent back to the ping's source.
3. The server checks the pong (an outstanding ping to that requester and exact socket, the same token, at most 10 s
   old, the pong budget `MAX_PONG_VERIFICATIONS_PER_SECOND` (128), the requester's anchored key; the ping is spent by
   the check, so a bad pong is not replayed against the budget), records the pong for that IP, bound to that port
   (Review 17 M1), and then verifies the grant.

**Replayed pings (section-3 item 17).** A copy of an ML-DSA ping replayed to a requester costs that requester at most
one verification each, within its 32 verifications per second; an answer goes only to the ping's source, for a server
it has a session with, and the server spends the ping at its first pong check, so a replayed pong is refused
unverified. The cost is bounded, not avoided; nothing else depends on it. Owner decision (2026-12-17): replayed pings
stay answered each time, capped at `MAX_PING_VERIFICATIONS_PER_SECOND` (32) verifications per second per node, about
2x amplification; documented as bounded, no `(server, token)` memory.

**Reflected pings (external audit L7).** A grant needs no signature check to cause a ping, so its source address can
be spoofed and the ping sent to a third party. Pings from the general budget go to one IP address at most
`MAX_GENERAL_PINGS_PER_ADDRESS_PER_SECOND` (2) times a second per server, whatever requester the grants name (test
`grant_pings_per_address_are_capped`); validated and cookie pings go only to addresses that proved a round trip.
The global budget is checked first, so only addresses actually pinged are counted (review r1 N3). Review r1 N4: two
grants a second with a requester's spoofed source address use up that address's general pings for the second; the
requester still gets its ping through the cookie path (its cookie proves the round trip), so this delays it by at most
the cookie exchange.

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

A pong learned from an Ed25519 pong (no §7) has no port and still opens the whole address. Review 18 S2: the grant
port is not secret. Every server the requester sent a grant to, and anyone on the path, knows it. A malicious
anchored member that receives the requester's grants can spoof grants from the exact socket at other servers and
take the requester's verification share there (4 a second): it delays the requester's renewal at those servers by
seconds; it gets no grant verified (that still needs the requester's ML-DSA signature). An attacker at its own address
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
* **Repair cookie (Review 18 M1).** The verified Ed25519 pong's hash (`Pong::hash`, the hash of the server's ping
  token) is kept with the round trip as a *cookie* (at most 4 per pair). Only the server and the node that received
  its ping know it: an off-path spoofer does not.
  * **Requester (Review 19 M1).** Where it answers an Ed25519 repair ping (the shred fetch stage, the ancestor
    hashes service, block id repair: `x1_send_cookie`), right after the pong, it sends the `RepairCookie` for that
    pong (`0xa3`, version, requester, server, cookie: 98 bytes, one packet) from its grant socket to the server's
    repair address in gossip, if it has a session with the server. Review 18 kept only the latest hash per server
    and sent it with the next request. An upstream ping is signed over its token only (no recipient, no time), and
    a server pings anyone who sends it a signed request, so anyone can collect a server's pings and replay them to a
    requester's repair socket: each replaced the real cookie, which was then never sent. Now each pong's cookie
    leaves with it; a replayed ping costs the server one refused 98-byte packet and displaces nothing. Review 20 S1:
    the requester keeps each server's last 4 cookies (the server keeps as many per pair) and sends them again with its
    requests to that server, at most once every 2 s (`COOKIE_RESEND_INTERVAL_MS`), until it answers an ML-DSA ping of
    that server. Review 21 S1, Review 23 S1: apart from a list's first sent cookie, which starts the interval, only a
    resend counts toward it, not the immediate send with a pong, so a requester that keeps asking a server (a new
    Ed25519 ping, pong and cookie with each request) still resends every 2 s: the first resend comes 2 s after the
    first cookie left with its pong, and then every 2 s with every kept cookie, however often pongs come (Review 22
    had each cookie wait 2 s after its own send, so a requester with a pong more often than every 667 ms never
    resent). Review 24 nit 2, Review 25 nit 4: a cookie kept without a session (no packet built) goes with the next
    request once there is a session (within its 30 s lifetime); one that could not be sent (no serve-repair address,
    no grant socket, or a failed send) counts as sent (this is not reported back) and goes with the next due resend,
    at most 2 s later. An honest requester is ML-DSA pinged within a round trip and forgets its cookies long before,
    so a copy of a cookie the server just spent is not sent and `repair_cookies_refused` does not rise with honest
    traffic. A resend arrives after the pong was decoded, so it matches the round trip directly, without a deferred
    slot (below). Review 21 S2: a kept cookie is dropped 30 s after its pong (`COOKIE_LIFETIME_MS`; an unserved
    requester gets a new cookie with every Ed25519 ping of that server), and a server with none left is forgotten.
    Review 22 nit 5: the cookies of every server are also aged when a cookie is kept (at most every 30 s), so those of
    a server without a session, never on the resend path, do not stay until evicted. Replayed pings can only rotate
    the 4 kept cookies; the real one already left with its pong. Only servers in the committee get cookies, and only
    while `require_mldsa_repair_pong` is on (Review 19 nit 1: without it no server records round trips, and every
    cookie would be refused).
  * **Server.** It checks the cookie first (a comparison, no budget): its own identity, a live round trip of that
    requester at the source address holding that hash. If it matches, the server pings that exact socket from a
    **cookie budget** (`MAX_COOKIE_PINGS_PER_SECOND`, 64, at most `MAX_COOKIE_PINGS_PER_REQUESTER_PER_SECOND`, 4, per
    requester) that nothing else spends, and the cookie is spent. Review 19 S1: pong and cookie now travel together,
    and `run_listen` takes the grant path (cookies included) before it decodes the Ed25519 pong that records the round
    trip. A cookie that matches nothing is therefore kept to the end of the listen iteration (at most 4,096) and checked
    again after the pongs are decoded, before the outbox is sent (`recheck_cookies`); only then is it refused.
    Review 20 S1: junk cookies from spoofed sources can fill that buffer. When it is full, a random entry gives way
    (and is refused) rather than the newcomer, so a flood cannot reliably keep a real cookie out; if it is displaced
    anyway, the requester's resend 2 s later matches without a slot.
  * Counters `repair_cookies_accepted` / `repair_cookies_refused`. A server without this code reassembles the cookie,
    fails to decode it as a grant, and counts an invalid grant.
* **Ping budgets.** ML-DSA pings have three budgets:
  * the general one (`MAX_PINGS_PER_SECOND`, 64), for grants without a pong;
  * a validated one (`MAX_VALIDATED_PINGS_PER_SECOND`, 64), only for a grant from the exact socket (address and
    port) its requester last answered an ML-DSA ping from, live or lapsed at most one pong lifetime ago, at most
    `MAX_VALIDATED_PINGS_PER_REQUESTER_PER_SECOND` (4) a second per requester;
  * the cookie budget above.
  * Review 19 S2: the outbox holds 256 packets a listen iteration; pings from the general budget fill at most 128 of
    them (32 pings at ML-DSA-87), so a flood's pings in one iteration leave room for validated and cookie pings.
    Review 20 nit 2: validated pings fill at most 192, so at least 64 packets (16 pings at ML-DSA-87) stay for
    cookie pings, which are checked last in the iteration.
  * Review 18 M1: a round trip alone (address, no port) no longer gives the validated budget, and the Review 17 S2
    pending grant is gone. Grants naming 16 members with round trips from their own addresses, on any ports, emptied
    the validated budget for everyone (each port was a new pair); now they reach only the general budget.
  * Pings are rate-limited per requester and exact socket (one per 2 s), so a spoofed grant from another port does not
    hold back the ping to the real one.
* **What the flood can do now.** A grant flood from spoofed sources exhausts the general budget and nothing else.
  The validated budget is reached only by grants from a requester's ML-DSA pong socket, at 4 a second per requester;
  the cookie budget only with a pong hash. An honest anchored requester, whatever its port (after a requester or
  server restart, or a NAT remap), is pinged at its grant socket once its Ed25519 pong and the cookie sent with it
  come back, answers, and is served (tested end to end, with a replayed ping in between, and against the 16-member
  probe), within the residuals below: an attacker on the path, a requester whose cookie comes from another address
  than its pong (§6), and 16 malicious members spending the cookie budget for a second. Pong verifications have a
  budget of their own (`MAX_PONG_VERIFICATIONS_PER_SECOND`, 128).
* **Residuals.**
  * An attacker on the path between requester and server sees the Ed25519 ping, so it knows the cookie. It can show
    the cookie first, from another port of the requester's address, and spend it on a ping the requester never gets;
    the requester's next Ed25519 pong brings a new one. On-path attackers can drop the traffic anyway.
  * Review 19 M1: replayed pings of a server no longer displace a requester's cookie, but a stream of them at the
    requester's repair socket makes it answer each (an Ed25519 verification, a pong and a cookie, as upstream answers
    pings), and one that overflows its 256-ping buffer drops the real ping before it is answered, as upstream. The
    server pings again 1-2 s later. A stream of replayed pings rotates the requester's 4 kept cookies, so the real one
    may drop out of its resends; it was already sent once with its pong. Replayed pings do not postpone the resend
    (Review 21 S1). A replayed ping to a requester that is already ML-DSA ponged at that server (so gets no ML-DSA
    ping that would forget its cookies) makes it resend that cookie, refused at the server, every 2 s for at most
    30 s (Review 21 S2); keeping that up takes one replayed ping per 30 s per cookie, at most 4 cookies (98 bytes
    each) per server every 2 s.
  * Review 20 S1: a flood of more than 4,096 junk cookies a listen iteration at a server can displace a real cookie
    from the deferred buffer (each extra one displaces a random entry). It then matches only on the requester's
    resend, 2 s later; the cost is a volumetric flood, which would also make the socket drop honest packets.
  * Review 18 S2 (§6): the grant port is known to every server the requester sent grants to. A malicious anchored
    member can spoof grants from that exact socket at other servers: they draw on the validated budget and the
    verification budget within the requester's shares (4 a second each), which delays that requester's renewal by
    seconds at most; the cookie budget is out of its reach.
  * Review 19 nit 2: the validated shares are keyed by the requester a grant names, not by who sends it. One party
    that knows the grant sockets of 16 requesters whose ML-DSA pongs have lapsed can spoof grants from them and spend
    all 64 validated pings a second; those requesters then rely on their cookies (the cookie budget is out of its
    reach). The cookie budget is shared the same way (4 a second per requester), but only a requester's own pong
    hashes reach it: 16 malicious members with real round trips (each its own address) could take the whole cookie
    budget for a second, and the requester's next cookie gets its ping in the next second.
  * `round_trips` holds at most 16,384 pairs, at most 4 addresses per requester (the oldest goes), and refuses new
    pairs while full of live ones (Review 17 nit 3); only anchored requesters' verified pongs are recorded.
* **Pong refresh (Review 16 S12).** A verified grant from an address where its requester holds an ML-DSA pong
  extends that pong. Sessions are renewed every ten minutes or less and a pong lives twenty, so a live requester's
  pong does not lapse. After a server restart the first grant from each requester is pinged again (general budget,
  or the cookie budget once its Ed25519 pong came back).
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
  is not pinged, and the round trip alone pings nothing. A later grant extends the pong.
* Review 18 M1, the probe: during the flood, 120 forged grants naming six members with round trips at their own
  addresses, from those addresses on 20 ports each, get no ping; 50 forged cookies from the requester's address are
  refused before any budget (at the end of the iteration); the requester's real cookie gets it pinged at its grant
  socket in the same second, although (Review 19 M1) a replayed ping's cookie arrives just before it; it answers, is
  accepted and its tokens authenticate; the spent cookie, and the cookie from another address, are refused.

`cookie_before_round_trip_and_outbox_room_at_mldsa_87` (Review 19): no cookie without `require_mldsa_repair_pong`; a
pong answered without a session is kept and sent with the next request once there is a session, then again only
after 2 s (Review 20 S1), and forgotten once the requester answers the ML-DSA ping; 200 forged
grants with no outbox drain in between fill at most half the outbox; the cookie, arriving before its round trip, is
accepted at the iteration's recheck (a stray cookie is refused there), its 4-packet ping fits, and the requester is
accepted. `solana-core`
`ancestor_hashes_service::tests::test_x1_ancestor_ping_sends_cookie_at_once`: through
`verify_and_process_ancestor_response`, a real ping and a replayed one each send their pong and then their own
cookie to the server's repair address; both are kept and resent after 2 s, not before (Review 20 S1).
`deferred_cookie_flood_does_not_keep_the_cookie_out` (Review 20 S1): 4,196 junk cookies fill the deferred buffer
and each extra one displaces a random entry (100 refused, not the newcomers); the real cookie still gets a slot; a
further 4,096 displace it, so the iteration's recheck accepts nothing; the requester's resend 2 s later, in the middle
of another 4,096, matches the round trip at once and gets its ping. `fragment::tests::single_fragment_message_evicts_nothing`
(Review 20 nit 1): two interleaved 3-fragment messages complete around a one-fragment message.
* Review 17 M1:
  * grants naming other members from the requester's addresses get no ping;
  * grants naming the requester from other ports of an address it has a round trip at get no ping (Review 18 M1);
  * 178 forged grants from the ponged address on other ports do not keep the honest renewal from being verified in
    the same second;
  * forged grants from the exact socket use only the requester's share.

`solana-core` `serve_repair::tests::test_x1_mldsa_repair_ping_gating` runs the server with the gate, end to end over
real sockets (Review 17 S4, Review 19 M1 and S1):
1. forged grants from 80 spoofed sources use up the general ping budget;
2. the requester's first grant in the same second gets no ping;
3. the server pings the requester (Ed25519); a ping the server signed for someone else is replayed to the requester
   right after; the requester answers both through `maybe_handle_oldest_ping`, each pong followed by its cookie from
   the grant socket;
4. both cookies reach the server before the pong is decoded (one listen iteration) and are kept;
5. the pong does not enter the ping cache and counts as a round trip; a copy is unmatched (Review 17 S1);
6. at the iteration's recheck the real cookie matches and the server pings the grant socket from the cookie budget;
   the replayed ping's cookie, and a forged cookie, are refused;
7. the requester answers; pong and grant are accepted; its next request is `x1_ping_verified` with its stake.

A server without an anchored key still takes the Ed25519 pong.
