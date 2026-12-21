//! Gap 9 (`enable_mldsa_repair_sessions`): post-quantum repair requester
//! authentication that fits a 1,232-byte packet.
//!
//! A repair request carries a 64-byte Ed25519 signature by the requester
//! (`core/src/repair/serve_repair.rs:2070-2074`), used for stake-weighted
//! serving and the whitelist. An ML-DSA signature (2,420+ bytes) does not
//! fit one request packet, and repair has no shared secret to MAC with.
//!
//! Prototype: a **hash-chain session**. The requester draws a random seed
//! `s`, computes `t_n = H^n(s)` and signs once, with its anchored ML-DSA key,
//! a [`SessionGrant`] `(requester, server, t_n, n, expiry)` that it sends to
//! the server in fragments (3 packets at ML-DSA-44). Request `i` then carries
//! the 32-byte token `t_{n-i}` instead of a signature; the server checks
//! `H(t_{n-i}) == t_{n-i+1}` (it remembers the last token) — one SHA-256 per
//! request, no shared secret, no KEM. A token proves "the grant's signer
//! sent this", once: a token seen on the wire is spent, and a stolen token
//! buys at most one request whose content the thief chooses. That is enough
//! for what repair signatures are for (priority and accounting by stake,
//! not data integrity: repaired shreds are checked on their own).
//!
//! The grant names the cluster (genesis hash), the server and an expiry at
//! most [`MAX_SESSION_LIFETIME_MS`] ahead. The server keeps its sessions in a
//! [`SessionTable`], which remembers every accepted grant head until the
//! grant expires: a replayed grant is refused, so it cannot reset a session
//! and make its spent tokens valid again.
//!
//! Phase 3 (`enable_mldsa_repair_ping`, review 2 S3): ping gating. A server
//! verifies a grant only if its requester has answered a repair ping from the
//! grant's source IP: the upstream Ed25519 pong (recorded by
//! [`MlDsaRepairSessions::record_pong`]) or the ML-DSA ping/pong of
//! [`crate::repair_ping`]. A grant from an address without one is refused
//! unverified (`NotPonged`) and, if the server's key is anchored, answered
//! with an ML-DSA ping; the requester answers with its pong and the grant.

use {
    crate::{
        committee::Committee,
        fragment::{self, Reassembler},
        peer_attestation::PeerAttestationConfig,
        repair_ping::{KIND_PING, KIND_PONG, RepairPing, RepairPong},
    },
    solana_pubkey::Pubkey,
    solana_sha256_hasher::hashv,
    std::{
        collections::{HashMap, VecDeque},
        net::{IpAddr, SocketAddr, UdpSocket},
        sync::{
            Arc, Mutex, RwLock,
            atomic::{AtomicU64, Ordering},
        },
    },
    x1_mldsa_identity::{
        Level, MlDsaIdentityKeypair, PQ_REPAIR_SESSION_CONTEXT, verify_protocol_message,
    },
};

/// Upper bound on the requests of one session.
pub const MAX_SESSION_REQUESTS: u32 = 1 << 20;
/// Upper bound on a grant's lifetime (expiry - now at acceptance): 10
/// minutes. It bounds how long the server remembers accepted heads.
pub const MAX_SESSION_LIFETIME_MS: u64 = 10 * 60 * 1_000;

fn step(token: &[u8; 32]) -> [u8; 32] {
    hashv(&[b"x1-pq-repair-chain-v1", token]).to_bytes()
}

/// `H^n(seed)`.
pub fn chain_head(seed: &[u8; 32], n: u32) -> [u8; 32] {
    (0..n).fold(*seed, |t, _| step(&t))
}

/// Tokens between two kept points of a [`SessionChain`].
const CHAIN_CHECKPOINT_INTERVAL: u32 = 64;

/// The requester's side of a session. The chain is hashed once up front,
/// keeping every [`CHAIN_CHECKPOINT_INTERVAL`]-th value; the tokens between
/// two kept values are hashed again when the first of them is used (external
/// audit L6: long sessions in a few KiB, about two hashes per token).
pub struct SessionChain {
    /// `checkpoints[i] = H^(i * CHAIN_CHECKPOINT_INTERVAL)(seed)`, below
    /// `length`.
    checkpoints: Vec<[u8; 32]>,
    head: [u8; 32],
    /// The checkpoint `segment` was hashed from, and
    /// `segment[j] = H^(base * CHAIN_CHECKPOINT_INTERVAL + j)(seed)`.
    segment_base: Option<usize>,
    segment: Vec<[u8; 32]>,
    length: u32,
    used: u32,
}

impl SessionChain {
    pub fn new(seed: [u8; 32], length: u32) -> Self {
        let length = length.min(MAX_SESSION_REQUESTS);
        let mut checkpoints =
            Vec::with_capacity((length / CHAIN_CHECKPOINT_INTERVAL).saturating_add(1) as usize);
        let mut value = seed;
        for k in 0..length {
            if k % CHAIN_CHECKPOINT_INTERVAL == 0 {
                checkpoints.push(value);
            }
            value = step(&value);
        }
        Self {
            checkpoints,
            head: value,
            segment_base: None,
            segment: Vec::new(),
            length,
            used: 0,
        }
    }

    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    pub fn length(&self) -> u32 {
        self.length
    }

    /// Whether every token has been used.
    pub fn is_spent(&self) -> bool {
        self.used >= self.length
    }

    /// `H^k(seed)`, for `k < length`.
    fn value(&mut self, k: u32) -> [u8; 32] {
        let base = (k / CHAIN_CHECKPOINT_INTERVAL) as usize;
        if self.segment_base != Some(base) {
            self.segment.clear();
            let mut value = self.checkpoints[base];
            for _ in 0..CHAIN_CHECKPOINT_INTERVAL {
                self.segment.push(value);
                value = step(&value);
            }
            self.segment_base = Some(base);
        }
        self.segment[(k % CHAIN_CHECKPOINT_INTERVAL) as usize]
    }

    /// The token of the next request (`None` when the chain is spent).
    pub fn next_token(&mut self) -> Option<(u32, [u8; 32])> {
        if self.is_spent() {
            return None;
        }
        self.used = self.used.saturating_add(1);
        let token = self.value(self.length.saturating_sub(self.used));
        Some((self.used, token))
    }
}

/// The ML-DSA-signed grant of one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionGrant {
    pub requester: Pubkey,
    pub server: Pubkey,
    pub head: [u8; 32],
    pub length: u32,
    /// Wallclock (ms) after which the server drops the session.
    pub expiry_ms: u64,
    pub level: Level,
    pub signature: Vec<u8>,
}

impl SessionGrant {
    /// `version || genesis hash || requester || server || head || length ||
    /// expiry`: the genesis hash binds the grant to one cluster.
    fn message(&self, genesis_hash: &[u8; 32]) -> Vec<u8> {
        let mut out = vec![1u8];
        out.extend_from_slice(genesis_hash);
        out.extend_from_slice(self.requester.as_ref());
        out.extend_from_slice(self.server.as_ref());
        out.extend_from_slice(&self.head);
        out.extend_from_slice(&self.length.to_le_bytes());
        out.extend_from_slice(&self.expiry_ms.to_le_bytes());
        out
    }

    pub fn sign(
        key: &MlDsaIdentityKeypair,
        genesis_hash: &[u8; 32],
        requester: Pubkey,
        server: Pubkey,
        chain: &SessionChain,
        expiry_ms: u64,
    ) -> Self {
        let mut grant = Self {
            requester,
            server,
            head: chain.head(),
            length: chain.length,
            expiry_ms,
            level: key.level(),
            signature: vec![],
        };
        grant.signature = key
            .sign_protocol_message(&grant.message(genesis_hash), PQ_REPAIR_SESSION_CONTEXT)
            .expect("protocol context");
        grant
    }

    /// Wire size at `level`: `version || requester || server || head ||
    /// length || expiry || level || signature` (2,530 bytes at ML-DSA-44,
    /// 3 packets; the signed genesis hash is not sent).
    pub const fn encoded_size(level: Level) -> usize {
        110usize.saturating_add(level.signature_size())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::encoded_size(self.level));
        out.push(1u8);
        out.extend_from_slice(self.requester.as_ref());
        out.extend_from_slice(self.server.as_ref());
        out.extend_from_slice(&self.head);
        out.extend_from_slice(&self.length.to_le_bytes());
        out.extend_from_slice(&self.expiry_ms.to_le_bytes());
        out.push(self.level.as_u8());
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 110 || bytes[0] != 1 {
            return None;
        }
        let level = x1_mldsa_identity::identity_level(bytes[109])?;
        if bytes.len() != Self::encoded_size(level) {
            return None;
        }
        Some(Self {
            requester: Pubkey::try_from(&bytes[1..33]).ok()?,
            server: Pubkey::try_from(&bytes[33..65]).ok()?,
            head: bytes[65..97].try_into().ok()?,
            length: u32::from_le_bytes(bytes[97..101].try_into().ok()?),
            expiry_ms: u64::from_le_bytes(bytes[101..109].try_into().ok()?),
            level,
            signature: bytes[110..].to_vec(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    NotForThisServer,
    UnknownRequester,
    InvalidGrant,
    Expired,
    /// Token does not hash to the last accepted one (forged, replayed or
    /// out of order beyond the window).
    BadToken,
    Spent,
    /// The grant's head was already accepted (a replayed grant).
    Replayed,
    /// The expiry is further ahead than [`MAX_SESSION_LIFETIME_MS`].
    LifetimeTooLong,
    /// No session for this requester.
    NoSession,
    /// The table holds its maximum of sessions.
    Full,
    /// The server's grant verification budget is used up (review 2 S3).
    OverBudget,
    /// Phase 3: the grant's requester has not answered a repair ping from
    /// the grant's source address (refused unverified).
    NotPonged,
    /// Phase 3: an ML-DSA pong that answers no outstanding ping of this
    /// server to that requester and address.
    UnmatchedPong,
    /// Phase 3: an ML-DSA pong whose signature does not verify.
    InvalidPong,
    /// Review 18 M1: a cookie that is no live, unused pong hash of its
    /// requester at the source address.
    UnmatchedCookie,
    /// S11: the grant expires before the requester's live session (an
    /// older grant, never accepted here, replayed): it would replace the
    /// session the requester is using.
    Superseded,
}

/// The server's state for one session.
#[derive(Debug)]
pub struct ServerSession {
    pub requester: Pubkey,
    pub stake: u64,
    /// PR4 review SF-2: the requester's anchored key that verified the
    /// grant. The session lives only while the committee still holds it.
    level: Level,
    public_key: Arc<Vec<u8>>,
    expiry_ms: u64,
    last: [u8; 32],
    index: u32,
    length: u32,
    /// External audit L6 (a): bit `d` set when the token of request
    /// `index - d` is spent (bit 0: `index` itself, or nothing yet).
    spent: u64,
}

/// How far ahead (lost requests) a token may be.
pub const MAX_TOKEN_GAP: u32 = 64;
/// How far behind the newest spent token a token may still be spent once
/// (external audit L6 (a)): requests sent over more than one socket arrive
/// out of order; each token is still spent at most once. Review r1 SF7:
/// earlier tokens are hashes of later ones, so whoever sees token `i` can
/// spend the unspent ones of the 63 before it (lost or still in flight),
/// each once, at the requester's stake priority; repair data is verified
/// on its own, so this buys at most 63 requests per token seen.
pub const MAX_TOKEN_REORDER: u32 = 63;

impl ServerSession {
    /// Accept `grant` for this server (`me`) if signed by the requester's
    /// anchored key in `committee`. Stateless: use [`SessionTable::accept`],
    /// which also refuses replayed grants.
    /// The checks of [`Self::accept`] that need no signature verification.
    fn precheck(
        grant: &SessionGrant,
        me: &Pubkey,
        now_ms: u64,
        committee: &Committee,
    ) -> Result<(), SessionError> {
        if grant.server != *me {
            return Err(SessionError::NotForThisServer);
        }
        if now_ms > grant.expiry_ms {
            return Err(SessionError::Expired);
        }
        if grant.expiry_ms.saturating_sub(now_ms) > MAX_SESSION_LIFETIME_MS {
            return Err(SessionError::LifetimeTooLong);
        }
        let member = committee
            .get(&grant.requester)
            .ok_or(SessionError::UnknownRequester)?;
        if member.level != grant.level || grant.length > MAX_SESSION_REQUESTS {
            return Err(SessionError::InvalidGrant);
        }
        Ok(())
    }

    fn accept(
        grant: &SessionGrant,
        genesis_hash: &[u8; 32],
        me: &Pubkey,
        now_ms: u64,
        committee: &Committee,
    ) -> Result<Self, SessionError> {
        Self::precheck(grant, me, now_ms, committee)?;
        let member = committee
            .get(&grant.requester)
            .ok_or(SessionError::UnknownRequester)?;
        if !verify_protocol_message(
            grant.level,
            &member.public_key,
            &grant.message(genesis_hash),
            PQ_REPAIR_SESSION_CONTEXT,
            &grant.signature,
        ) {
            return Err(SessionError::InvalidGrant);
        }
        Ok(Self {
            requester: grant.requester,
            stake: member.stake,
            level: member.level,
            public_key: member.public_key.clone(),
            expiry_ms: grant.expiry_ms,
            last: grant.head,
            index: 0,
            length: grant.length,
            spent: 0,
        })
    }

    /// PR4 review SF-2: whether `committee` still holds the requester's
    /// key that accepted this session (not after a rotation, or once the
    /// requester is no longer a member).
    fn keyed_in(&self, committee: &Committee) -> bool {
        committee.get(&self.requester).is_some_and(|member| {
            member.level == self.level && *member.public_key == *self.public_key
        })
    }

    /// Check the token of request number `index` (1-based) and spend it.
    pub fn check(&mut self, index: u32, token: &[u8; 32], now_ms: u64) -> Result<(), SessionError> {
        if now_ms > self.expiry_ms {
            return Err(SessionError::Expired);
        }
        if index > self.length {
            return Err(SessionError::Spent);
        }
        if index == 0 {
            // Index 0 is the grant's head: public, never a token.
            return Err(SessionError::BadToken);
        }
        if index <= self.index {
            // External audit L6 (a): a token behind the newest spent one,
            // within the window and not spent yet. The tokens before the
            // newest are hashes of it.
            let behind = self.index.saturating_sub(index);
            if behind > MAX_TOKEN_REORDER
                || self.spent & (1 << behind) != 0
                || chain_head(&self.last, behind) != *token
            {
                return Err(SessionError::BadToken);
            }
            self.spent |= 1 << behind;
            return Ok(());
        }
        let gap = index.saturating_sub(self.index);
        if gap > MAX_TOKEN_GAP || chain_head(token, gap) != self.last {
            return Err(SessionError::BadToken);
        }
        self.last = *token;
        self.index = index;
        self.spent = self.spent.checked_shl(gap).unwrap_or(0) | 1;
        Ok(())
    }
}

/// A server's repair sessions: one live session per requester, and every
/// grant head accepted until its grant expires (so a replayed grant cannot
/// reset a session). Bounded by `max_sessions` live sessions; remembered
/// heads are bounded by the grants staked requesters sign within
/// [`MAX_SESSION_LIFETIME_MS`].
#[derive(Debug)]
pub struct SessionTable {
    me: Pubkey,
    max_sessions: usize,
    sessions: HashMap<Pubkey, ServerSession>,
    /// head -> expiry of every grant accepted and not yet expired.
    accepted_heads: HashMap<[u8; 32], u64>,
}

impl SessionTable {
    pub fn new(me: Pubkey, max_sessions: usize) -> Self {
        Self {
            me,
            max_sessions,
            sessions: HashMap::new(),
            accepted_heads: HashMap::new(),
        }
    }

    /// Accept `grant`: a new session for its requester, replacing the
    /// requester's previous one. A head already accepted is refused before
    /// any signature verification.
    pub fn accept(
        &mut self,
        grant: &SessionGrant,
        genesis_hash: &[u8; 32],
        now_ms: u64,
        committee: &Committee,
    ) -> Result<(), SessionError> {
        self.accept_within_budget(grant, genesis_hash, now_ms, committee, &mut || true)
    }

    /// [`Self::accept`], spending one unit of `budget` (`false`: used up)
    /// right before the signature verification, after every cheap check
    /// (review 2 S3).
    pub fn accept_within_budget(
        &mut self,
        grant: &SessionGrant,
        genesis_hash: &[u8; 32],
        now_ms: u64,
        committee: &Committee,
        budget: &mut dyn FnMut() -> bool,
    ) -> Result<(), SessionError> {
        self.purge_expired(now_ms);
        if self.accepted_heads.contains_key(&grant.head) {
            return Err(SessionError::Replayed);
        }
        if !self.sessions.contains_key(&grant.requester) && self.sessions.len() >= self.max_sessions
        {
            return Err(SessionError::Full);
        }
        ServerSession::precheck(grant, &self.me, now_ms, committee)?;
        // PR4 review SF-2: a session of the requester's rotated-out key is
        // void, and does not make S11 refuse the new key's grants.
        self.drop_if_rekeyed(&grant.requester, committee);
        // S11: a requester's grants expire later and later (each is cut
        // with its creation time plus a fixed lifetime); one expiring well
        // before the live session is an older grant that never reached this
        // server and is replayed now. NF2: within
        // [`SUPERSEDED_GRANT_TOLERANCE_MS`] it is taken as the requester's
        // wall clock having stepped back (or a failover to a host whose
        // clock is behind), and accepted.
        if self.sessions.get(&grant.requester).is_some_and(|session| {
            grant
                .expiry_ms
                .saturating_add(SUPERSEDED_GRANT_TOLERANCE_MS)
                < session.expiry_ms
        }) {
            return Err(SessionError::Superseded);
        }
        if !budget() {
            return Err(SessionError::OverBudget);
        }
        let session = ServerSession::accept(grant, genesis_hash, &self.me, now_ms, committee)?;
        self.accepted_heads.insert(grant.head, grant.expiry_ms);
        self.sessions.insert(grant.requester, session);
        Ok(())
    }

    /// Check and spend the token of `requester`'s request number `index`;
    /// returns the requester's stake (as when the session was accepted).
    /// PR4 review SF-2: a session whose key `committee` no longer holds is
    /// dropped first (`NoSession`).
    pub fn check(
        &mut self,
        requester: &Pubkey,
        index: u32,
        token: &[u8; 32],
        now_ms: u64,
        committee: &Committee,
    ) -> Result<u64, SessionError> {
        self.drop_if_rekeyed(requester, committee);
        let session = self
            .sessions
            .get_mut(requester)
            .ok_or(SessionError::NoSession)?;
        session.check(index, token, now_ms)?;
        Ok(session.stake)
    }

    /// PR4 review SF-2: drop `requester`'s session if `committee` no longer
    /// holds the key that accepted it: a rotation revokes the old key's
    /// session at once, not when its grant expires (up to
    /// [`MAX_SESSION_LIFETIME_MS`] later). The heads of its grants stay
    /// remembered (still no replay).
    fn drop_if_rekeyed(&mut self, requester: &Pubkey, committee: &Committee) {
        if self
            .sessions
            .get(requester)
            .is_some_and(|session| !session.keyed_in(committee))
        {
            self.sessions.remove(requester);
        }
    }

    /// Drop expired sessions and the heads of expired grants.
    pub fn purge_expired(&mut self, now_ms: u64) {
        self.sessions.retain(|_, s| s.expiry_ms >= now_ms);
        self.accepted_heads.retain(|_, expiry| *expiry >= now_ms);
    }
}

/// Size of the token envelope in front of a repair request:
/// `magic "XT" || version (1) || index (u32 LE) || token (32)`.
pub const TOKEN_ENVELOPE_SIZE: usize = 2 + 1 + 4 + 32;
const TOKEN_MAGIC: [u8; 2] = *b"XT";

/// `request` (the signed repair request, unchanged) behind the envelope of
/// session token `index`. A repair request starts with its 4-byte
/// little-endian variant tag (< 256), a grant fragment with "XF": neither
/// starts with "XT".
pub fn wrap_request(index: u32, token: &[u8; 32], request: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TOKEN_ENVELOPE_SIZE.saturating_add(request.len()));
    out.extend_from_slice(&TOKEN_MAGIC);
    out.push(1u8);
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(token);
    out.extend_from_slice(request);
    out
}

/// The token and the inner request of an enveloped packet.
pub fn unwrap_request(packet: &[u8]) -> Option<(u32, [u8; 32], &[u8])> {
    if packet.len() <= TOKEN_ENVELOPE_SIZE || packet[0..2] != TOKEN_MAGIC || packet[2] != 1 {
        return None;
    }
    Some((
        u32::from_le_bytes(packet[3..7].try_into().ok()?),
        packet[7..39].try_into().ok()?,
        &packet[TOKEN_ENVELOPE_SIZE..],
    ))
}

/// Requests per requester session: a new grant (one ML-DSA signature, three
/// packets at ML-DSA-44) every 16,384 requests to one server, after
/// [`REQUESTER_SESSION_MAX_AGE_MS`], or when the session expires, whichever
/// comes first. Section 3 item 14: a catching-up node sends thousands of
/// requests a second to one server (LIVE30: ~6,000 a second), and with
/// 1,024 its grants went past the server's budget of
/// [`MAX_GRANT_VERIFICATIONS_PER_REQUESTER_PER_SECOND`]; a refused grant
/// left the whole session served as unstaked. 16,384 is under one grant a
/// second at that rate. Review r1 SF3: [`MAX_TOKEN_GAP`] or more
/// consecutive lost requests (or a server restart) leave the rest of the
/// session refused, served as unstaked, until the next grant: the age
/// bound, not the length, now bounds that.
pub const REQUESTER_SESSION_LENGTH: u32 = 16_384;
/// Section 3 item 14: a requester session is renewed after this long (if it
/// is used: a new grant goes with the next request), so a session the
/// server no longer follows (a lost run past [`MAX_TOKEN_GAP`], a server
/// restart) costs at most this long of requests served as unstaked. One
/// grant verification per requester and server every 20 s at most from
/// this, well under the server's budgets.
pub const REQUESTER_SESSION_MAX_AGE_MS: u64 = 20_000;
/// NF2: a grant expiring up to this long before the requester's live session
/// is still accepted (S11 refuses one expiring earlier still): the
/// requester's clock may have stepped back. The renewal age: a requester's
/// grants are normally at least this far apart.
pub const SUPERSEDED_GRANT_TOLERANCE_MS: u64 = REQUESTER_SESSION_MAX_AGE_MS;
/// Lifetime of a requester session (half the server's cap, leaving room
/// for clock skew).
pub const REQUESTER_SESSION_LIFETIME_MS: u64 = MAX_SESSION_LIFETIME_MS / 2;
/// A session is renewed this long before it expires.
const REQUESTER_RENEW_MARGIN_MS: u64 = 30_000;
/// The grant is sent again with this request, in case the first copy was
/// lost (UDP). The server refuses the copy as `Replayed` if it has the
/// first; otherwise it starts the session here, within [`MAX_TOKEN_GAP`].
pub const GRANT_RESEND_INDEX: u32 = 32;
const MAX_REQUESTER_SESSIONS: usize = 1_024;

struct RequesterSession {
    identity: Pubkey,
    genesis_hash: [u8; 32],
    chain: SessionChain,
    grant: Vec<u8>,
    expiry_ms: u64,
    /// When it was made (section 3 item 14: renewed after
    /// [`REQUESTER_SESSION_MAX_AGE_MS`]).
    created_ms: u64,
}

/// A wrapped repair request, and the encoded grant to send to the server
/// before it (a new session, or the resend).
#[derive(Debug, PartialEq, Eq)]
pub struct WrappedRequest {
    pub packet: Vec<u8>,
    pub grant: Option<Vec<u8>>,
}

/// The requester's sessions, one per server.
#[derive(Default)]
pub struct RequesterSessions {
    sessions: HashMap<Pubkey, RequesterSession>,
}

impl RequesterSessions {
    /// Wrap `request` to `server` in the next token of this node's session
    /// with it, starting a session (`seed` for its chain) when there is none,
    /// it is spent, about to expire, too old, or was made for another
    /// identity or cluster. Unchanged without an anchored key.
    pub fn wrap(
        &mut self,
        config: &PeerAttestationConfig,
        server: &Pubkey,
        request: Vec<u8>,
        now_ms: u64,
        seed: impl FnOnce() -> [u8; 32],
    ) -> WrappedRequest {
        let new = self
            .needs_session(config, server, now_ms)
            .then(|| new_session(config, server, now_ms, seed()))
            .flatten();
        self.wrap_with(config, server, request, now_ms, new)
    }

    /// Whether a request to `server` needs a new session (none, spent,
    /// about to expire, older than [`REQUESTER_SESSION_MAX_AGE_MS`], or made
    /// for another identity or cluster). Always false without an anchored
    /// key.
    pub fn needs_session(
        &self,
        config: &PeerAttestationConfig,
        server: &Pubkey,
        now_ms: u64,
    ) -> bool {
        config.key.is_some()
            && !self.sessions.get(server).is_some_and(|s| {
                s.identity == config.identity
                    && s.genesis_hash == config.genesis_hash
                    && !s.chain.is_spent()
                    && now_ms.saturating_add(REQUESTER_RENEW_MARGIN_MS) < s.expiry_ms
                    && now_ms < s.created_ms.saturating_add(REQUESTER_SESSION_MAX_AGE_MS)
            })
    }

    /// Wrap `request` in the next token of the session with `server`,
    /// installing `new` (made by [`new_session`], possibly without holding
    /// `self`, so that the ML-DSA signature is not made under a lock) if a
    /// session is still needed. Unchanged without an anchored key, or if
    /// no session is live and none is given.
    fn wrap_with(
        &mut self,
        config: &PeerAttestationConfig,
        server: &Pubkey,
        request: Vec<u8>,
        now_ms: u64,
        new: Option<NewSession>,
    ) -> WrappedRequest {
        let mut grant = None;
        if self.needs_session(config, server, now_ms) {
            let Some(NewSession(session)) = new else {
                return WrappedRequest {
                    packet: request,
                    grant: None,
                };
            };
            self.sessions.retain(|_, s| s.expiry_ms > now_ms);
            if self.sessions.len() >= MAX_REQUESTER_SESSIONS
                && let Some(evict) = self.sessions.keys().next().copied()
            {
                self.sessions.remove(&evict);
            }
            grant = Some(session.grant.clone());
            self.sessions.insert(*server, session);
        }
        let Some(session) = self.sessions.get_mut(server) else {
            return WrappedRequest {
                packet: request,
                grant: None,
            };
        };
        let Some((index, token)) = session.chain.next_token() else {
            return WrappedRequest {
                packet: request,
                grant: None,
            };
        };
        if index == GRANT_RESEND_INDEX {
            grant = Some(session.grant.clone());
        }
        WrappedRequest {
            packet: wrap_request(index, &token, &request),
            grant,
        }
    }
}

/// A requester session made (and its grant signed) ahead of installing it.
pub struct NewSession(RequesterSession);

/// Make a requester session with `server`: a fresh chain from `seed`, its
/// grant signed by the node's anchored key. `None` without one.
pub fn new_session(
    config: &PeerAttestationConfig,
    server: &Pubkey,
    now_ms: u64,
    seed: [u8; 32],
) -> Option<NewSession> {
    let key = config.key.as_ref()?;
    let chain = SessionChain::new(seed, REQUESTER_SESSION_LENGTH);
    let expiry_ms = now_ms.saturating_add(REQUESTER_SESSION_LIFETIME_MS);
    let grant = SessionGrant::sign(
        key,
        &config.genesis_hash,
        config.identity,
        *server,
        &chain,
        expiry_ms,
    )
    .encode();
    Some(NewSession(RequesterSession {
        identity: config.identity,
        genesis_hash: config.genesis_hash,
        chain,
        grant,
        expiry_ms,
        created_ms: now_ms,
    }))
}

/// Live sessions a server keeps (staked requesters only can make one).
pub const MAX_SERVER_SESSIONS: usize = 8_192;
/// Source addresses with partial grants a server keeps (one reassembler
/// each, so a source can only evict its own partial grants; past the bound
/// the oldest source is evicted).
const MAX_GRANT_SOURCES: usize = 1_024;
/// Grant signature verifications a server does per second (review 2 S3):
/// grants arrive over unauthenticated UDP and a forged one naming a real
/// anchored requester passes every cheap check. Past the budget, grants
/// are refused unverified (`OverBudget`) and their requesters are served
/// as unstaked until a later grant gets through.
pub const MAX_GRANT_VERIFICATIONS_PER_SECOND: u32 = 128;

/// Review 3 S3: ML-DSA pings a server signs, plus the pongs it verifies,
/// per second. A budget of their own: grants from unverified sources
/// trigger pings, and a flood of them must not use up the verifications of
/// grants from addresses that already answered a ping.
pub const MAX_PINGS_PER_SECOND: u32 = 64;

/// Review 16 M2: ML-DSA pings per second to addresses that proved a round
/// trip (an Ed25519 pong from that address, or an ML-DSA pong there within
/// the last two pong lifetimes): a budget of their own, so a grant flood
/// from spoofed sources (no round trip) cannot starve them.
pub const MAX_VALIDATED_PINGS_PER_SECOND: u32 = 64;
/// Review 17 M1: of those, at most this many per requester and second.
/// Review 18 M1: the validated budget serves only grants from the exact
/// socket a requester last answered an ML-DSA ping from.
pub const MAX_VALIDATED_PINGS_PER_REQUESTER_PER_SECOND: u32 = 4;
/// Review 18 M1: pings answering a valid repair cookie (an Ed25519 pong
/// hash only the requester at that address knows), per second, and per
/// requester and second. Nothing else spends them.
pub const MAX_COOKIE_PINGS_PER_SECOND: u32 = 64;
pub const MAX_COOKIE_PINGS_PER_REQUESTER_PER_SECOND: u32 = 4;
/// External audit L7: pings from the general budget (grants from addresses
/// with no round trip, whose source may be spoofed) to one IP address per
/// second, whatever requester the grants name: a grant flood cannot point
/// more than this many pings a second from one server at one address.
pub const MAX_GENERAL_PINGS_PER_ADDRESS_PER_SECOND: u32 = 2;
/// Review 18 M1: Ed25519 pong hashes kept per round-trip pair (each of the
/// requester's repair sockets answers pings with its own).
const MAX_COOKIES_PER_PAIR: usize = 4;
/// Review 18 M1: the first byte of an encoded [`RepairCookie`].
pub const KIND_COOKIE: u8 = 0xa3;
/// Review 18 M1: servers whose cookie a requester keeps.
const MAX_REQUESTER_COOKIES: usize = 1_024;
/// Review 19 S1: cookies that matched no round trip when they came in, kept
/// to the end of the listen iteration (the Ed25519 pong that records the
/// round trip is decoded after the grant path) and checked again then.
const MAX_DEFERRED_COOKIES: usize = 4_096;
/// Review 19 S2: outbox packets that pings for grants from the general
/// budget may fill; the rest is room for validated and cookie pings.
const MAX_GENERAL_OUTBOX_PACKETS: usize = MAX_OUTBOX_PACKETS / 2;
/// Review 20 nit 2: outbox packets that validated pings may fill; the rest
/// is room for cookie pings.
const MAX_VALIDATED_OUTBOX_PACKETS: usize = MAX_OUTBOX_PACKETS * 3 / 4;
/// Review 20 S1: a requester sends its kept cookies for a server again at
/// most this often.
pub const COOKIE_RESEND_INTERVAL_MS: u64 = 2_000;
/// Review 21 S2: a requester drops a kept cookie this long after its pong
/// (an unserved requester gets a new one with every Ed25519 ping).
pub const COOKIE_LIFETIME_MS: u64 = 30_000;
/// Review 17 M1: addresses with a round trip kept per requester (the
/// oldest goes), so one anchored member cannot fill the table.
pub const MAX_ROUND_TRIP_ADDRESSES_PER_REQUESTER: usize = 4;
/// Review 17 M1: with ping gating, grant verifications per requester and
/// second, out of [`MAX_GRANT_VERIFICATIONS_PER_SECOND`].
pub const MAX_GRANT_VERIFICATIONS_PER_REQUESTER_PER_SECOND: u32 = 4;
/// Review 18 M1: a requester's proof that it received this server's
/// Ed25519 repair ping at its address: the hash of its Ed25519 pong (from
/// the ping's token), which an off-path spoofer never sees. Sent from the
/// requester's grant socket; a match binds that socket for one ML-DSA
/// ping from a budget nothing else spends. Unsigned: it is only as strong
/// as the round trip itself (it serves no request and lets no grant in).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepairCookie {
    pub requester: Pubkey,
    pub server: Pubkey,
    pub cookie: [u8; 32],
}

impl RepairCookie {
    const SIZE: usize = 1 + 1 + 32 + 32 + 32;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        out.push(KIND_COOKIE);
        out.push(1);
        out.extend_from_slice(self.requester.as_ref());
        out.extend_from_slice(self.server.as_ref());
        out.extend_from_slice(&self.cookie);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::SIZE || bytes[0] != KIND_COOKIE || bytes[1] != 1 {
            return None;
        }
        Some(Self {
            requester: Pubkey::try_from(&bytes[2..34]).ok()?,
            server: Pubkey::try_from(&bytes[34..66]).ok()?,
            cookie: bytes[66..98].try_into().ok()?,
        })
    }
}

/// Which budget a ping draws on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PingCause {
    /// A grant without a pong: the validated budget for the pair's ML-DSA
    /// pong socket, else the general one.
    Grant,
    /// A valid [`RepairCookie`] (Review 18 M1).
    Cookie,
}
/// Review 16 M2: ML-DSA pong verifications per second, apart from the
/// pings (a pong needs an outstanding ping, so it is bounded by them).
pub const MAX_PONG_VERIFICATIONS_PER_SECOND: u32 = 128;

/// A per-second signing or verification budget.
#[derive(Debug)]
struct GrantBudget {
    limit: u32,
    second: u64,
    used: u32,
}

impl Default for GrantBudget {
    fn default() -> Self {
        Self::with_limit(MAX_GRANT_VERIFICATIONS_PER_SECOND)
    }
}

impl GrantBudget {
    fn with_limit(limit: u32) -> Self {
        Self {
            limit,
            second: 0,
            used: 0,
        }
    }

    /// Whether [`Self::take`] would succeed now.
    fn has_room(&self, now_ms: u64) -> bool {
        now_ms / 1_000 != self.second || self.used < self.limit
    }

    fn take(&mut self, now_ms: u64) -> bool {
        let second = now_ms / 1_000;
        if second != self.second {
            self.second = second;
            self.used = 0;
        }
        if self.used >= self.limit {
            return false;
        }
        self.used = self.used.saturating_add(1);
        true
    }
}

/// The budget of pings and pongs ([`MAX_PINGS_PER_SECOND`]).
#[derive(Debug)]
struct PingBudget(GrantBudget);

impl Default for PingBudget {
    fn default() -> Self {
        Self(GrantBudget::with_limit(MAX_PINGS_PER_SECOND))
    }
}

/// A per-second budget of `LIMIT` (Review 16 M2).
#[derive(Debug)]
struct LimitBudget<const LIMIT: u32>(GrantBudget);

impl<const LIMIT: u32> Default for LimitBudget<LIMIT> {
    fn default() -> Self {
        Self(GrantBudget::with_limit(LIMIT))
    }
}

/// Per-key shares of a budget in the current second (Review 17 M1). Keys
/// are committee members (checked before), or (external audit L7) addresses
/// pinged within the budget, so the map stays small.
#[derive(Debug)]
struct Shares<K = Pubkey> {
    second: u64,
    counts: HashMap<K, u32>,
}

impl<K> Default for Shares<K> {
    fn default() -> Self {
        Self {
            second: 0,
            counts: HashMap::new(),
        }
    }
}

impl<K: Eq + std::hash::Hash> Shares<K> {
    fn take(&mut self, key: K, limit: u32, now_ms: u64) -> bool {
        let second = now_ms / 1_000;
        if second != self.second {
            self.second = second;
            self.counts.clear();
        }
        let count = self.counts.entry(key).or_default();
        if *count >= limit {
            return false;
        }
        *count = count.saturating_add(1);
        true
    }
}

/// Review 18 M1: a round trip's expiry and its unused cookies.
#[derive(Debug, Default)]
struct RoundTrip {
    expiry: u64,
    cookies: VecDeque<[u8; 32]>,
}

/// A `(requester, address)` with a pong: its expiry and (Review 17 M1) the
/// port of the socket it answered an ML-DSA ping from, if it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ponged {
    expiry: u64,
    port: Option<u16>,
}

/// Phase 3: how long a pong (Ed25519 or ML-DSA) lets a requester's grants
/// in from that address.
pub const PONG_LIFETIME_MS: u64 = 2 * MAX_SESSION_LIFETIME_MS;
/// Phase 3: an ML-DSA pong must answer a ping at most this old.
pub const PING_TIMEOUT_MS: u64 = 10_000;
/// Phase 3: at most one ML-DSA ping per requester and address this often.
pub const PING_INTERVAL_MS: u64 = 2_000;
/// Phase 3: a requester answers pings issued at most this long ago (or
/// ahead: clock skew).
pub const PING_MAX_AGE_MS: u64 = 30_000;
/// Phase 3: `(requester, address)` pairs with a pong a server keeps.
const MAX_PONGED: usize = 16_384;
/// Phase 3: outstanding ML-DSA pings a server keeps.
const MAX_PENDING_PINGS: usize = 1_024;
/// Phase 3: ping packets a server queues between two sends.
const MAX_OUTBOX_PACKETS: usize = 256;
/// Phase 3: ping signature verifications a requester does per second.
pub const MAX_PING_VERIFICATIONS_PER_SECOND: u32 = 32;

/// What a whole message on the grant path was, and its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intake {
    Grant(Result<Pubkey, SessionError>),
    Pong(Result<Pubkey, SessionError>),
    /// Review 18 M1: a [`RepairCookie`].
    Cookie(Result<Pubkey, SessionError>),
}

/// The server's sessions and the grant fragments it is assembling.
#[derive(Default)]
pub struct ServerSessions {
    table: Option<SessionTable>,
    reassemblers: HashMap<IpAddr, Reassembler>,
    /// Sources in the order their reassembler was created (oldest first).
    sources: VecDeque<IpAddr>,
    /// Verifications of grants (from ponged addresses with gating).
    budget: GrantBudget,
    /// Review 3 S3: pings signed, apart from `budget`.
    ping_budget: PingBudget,
    /// Review 16 M2: pings to validated `(requester, address)` pairs, and
    /// (Review 17 M1) their per-requester shares.
    validated_budget: LimitBudget<MAX_VALIDATED_PINGS_PER_SECOND>,
    validated_shares: Shares,
    /// Review 17 M1: per-requester shares of the grant verifications.
    verification_shares: Shares,
    /// Review 18 M1: pings answering cookies, and their shares.
    cookie_budget: LimitBudget<MAX_COOKIE_PINGS_PER_SECOND>,
    cookie_shares: Shares,
    /// External audit L7: per-address shares of the general ping budget.
    general_ping_shares: Shares<IpAddr>,
    /// Review 19 S1: see [`MAX_DEFERRED_COOKIES`].
    deferred_cookies: Vec<(RepairCookie, SocketAddr)>,
    /// Review 16 M2: pong verifications.
    pong_budget: LimitBudget<MAX_PONG_VERIFICATIONS_PER_SECOND>,
    /// Review 16 M2, Review 17 M1: `(requester, address)` pairs whose
    /// anchored requester's Ed25519 pong came from that address (a round
    /// trip; never a pong), with (Review 18 M1) the latest pong hashes, the
    /// cookies the requester can show.
    round_trips: HashMap<(Pubkey, IpAddr), RoundTrip>,
    /// Review 17 M1: each requester's round-trip addresses, oldest first.
    round_trip_ips: HashMap<Pubkey, VecDeque<IpAddr>>,
    /// Phase 3: `(requester, address)` with a pong.
    ponged: HashMap<(Pubkey, IpAddr), Ponged>,
    ponged_order: VecDeque<((Pubkey, IpAddr), u64)>,
    /// The latest pong expiry per address (any requester): reassemblers of
    /// addresses with a live pong are evicted last (review 3 nit).
    ponged_ips: HashMap<IpAddr, u64>,
    /// Phase 3: outstanding ML-DSA pings: token and send time, by
    /// requester and (Review 17 M1) the exact socket pinged.
    pings: HashMap<(Pubkey, SocketAddr), ([u8; 32], u64)>,
    pings_order: VecDeque<(Pubkey, SocketAddr)>,
    /// Phase 3: ML-DSA ping packets to send.
    outbox: Vec<(SocketAddr, Vec<u8>)>,
}

impl ServerSessions {
    fn table(&mut self, config: &PeerAttestationConfig) -> &mut SessionTable {
        if self.table.as_ref().is_none_or(|t| t.me != config.identity) {
            // A new identity: sessions granted to the old one are void.
            self.table = Some(SessionTable::new(config.identity, MAX_SERVER_SESSIONS));
        }
        self.table.as_mut().unwrap()
    }

    /// Feed one grant fragment from `source`; once a grant is whole, accept
    /// it (`Some(requester)`) or refuse it. Without ping gating.
    pub fn on_grant_fragment(
        &mut self,
        config: &PeerAttestationConfig,
        source: IpAddr,
        packet: &[u8],
        now_ms: u64,
    ) -> Option<Result<Pubkey, SessionError>> {
        match self.on_fragment(
            config,
            false,
            false,
            SocketAddr::new(source, 0),
            packet,
            now_ms,
            &mut || [0; 32],
        )? {
            Intake::Grant(result) | Intake::Pong(result) | Intake::Cookie(result) => Some(result),
        }
    }

    /// Phase 3: record that `requester` answered a repair ping from `ip`
    /// (a known grant port is kept).
    pub fn record_pong(&mut self, requester: Pubkey, ip: IpAddr, now_ms: u64) {
        self.record_pong_with_port(requester, ip, None, now_ms);
    }

    /// Review 17 M1: an ML-DSA pong from `source`: its port becomes the
    /// pair's grant port.
    fn record_mldsa_pong(&mut self, requester: Pubkey, source: SocketAddr, now_ms: u64) {
        self.record_pong_with_port(requester, source.ip(), Some(source.port()), now_ms);
    }

    fn record_pong_with_port(
        &mut self,
        requester: Pubkey,
        ip: IpAddr,
        port: Option<u16>,
        now_ms: u64,
    ) {
        let expiry = now_ms.saturating_add(PONG_LIFETIME_MS);
        let ip_expiry = self.ponged_ips.entry(ip).or_default();
        *ip_expiry = (*ip_expiry).max(expiry);
        if self.ponged_ips.len() > MAX_PONGED {
            self.ponged_ips.retain(|_, expiry| now_ms < *expiry);
        }
        let port = port.or_else(|| self.ponged.get(&(requester, ip)).and_then(|p| p.port));
        self.ponged.insert((requester, ip), Ponged { expiry, port });
        self.ponged_order.push_back(((requester, ip), expiry));
        while self.ponged.len() > MAX_PONGED || self.ponged_order.len() > 2 * MAX_PONGED {
            let Some((key, expiry)) = self.ponged_order.pop_front() else {
                break;
            };
            // Only the latest record of a key removes it.
            if self.ponged.get(&key).map(|p| p.expiry) == Some(expiry) {
                self.ponged.remove(&key);
            }
        }
    }

    /// Phase 3: whether `requester` answered a repair ping from `ip`. S12:
    /// with `mldsa_only` (SIGAUDIT GD10 refuses its Ed25519 pong), only an
    /// ML-DSA pong counts (the record has its port; an Ed25519 pong
    /// recorded before GD10 applied to it has none).
    pub fn is_ponged(&self, requester: &Pubkey, ip: IpAddr, now_ms: u64, mldsa_only: bool) -> bool {
        self.ponged
            .get(&(*requester, ip))
            .is_some_and(|ponged| now_ms < ponged.expiry && (!mldsa_only || ponged.port.is_some()))
    }

    /// Review 17 M1: whether a grant of `requester` from `source` comes from
    /// a ponged pair and, if the pair answered an ML-DSA ping, from that
    /// very socket (a spoofed source must also guess the port). S12: with
    /// `mldsa_only`, only an ML-DSA pong counts.
    fn is_ponged_socket(
        &self,
        requester: &Pubkey,
        source: SocketAddr,
        now_ms: u64,
        mldsa_only: bool,
    ) -> bool {
        self.ponged
            .get(&(*requester, source.ip()))
            .is_some_and(|ponged| {
                now_ms < ponged.expiry
                    && match ponged.port {
                        Some(port) => port == source.port(),
                        None => !mldsa_only,
                    }
            })
    }

    /// Review 17 M1: the grant port of a pair whose pong is live or lapsed
    /// at most one pong lifetime ago.
    fn known_port(&self, requester: &Pubkey, ip: IpAddr, now_ms: u64) -> Option<u16> {
        self.ponged
            .get(&(*requester, ip))
            .filter(|ponged| now_ms < ponged.expiry.saturating_add(PONG_LIFETIME_MS))
            .and_then(|ponged| ponged.port)
    }

    /// Phase 3: the ML-DSA ping packets queued since the last call.
    pub fn take_outbox(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.outbox)
    }

    /// Phase 3: ping `requester` at `source` (signed by this server's
    /// anchored key), at most once per [`PING_INTERVAL_MS`] and within the
    /// ping budget ([`MAX_PINGS_PER_SECOND`], not the grant budget).
    fn ping(
        &mut self,
        config: &PeerAttestationConfig,
        requester: Pubkey,
        source: SocketAddr,
        now_ms: u64,
        token: &mut dyn FnMut() -> [u8; 32],
        cause: PingCause,
    ) -> bool {
        let Some(key) = config.key.as_ref() else {
            return false;
        };
        let pair = (requester, source);
        if self
            .pings
            .get(&pair)
            .is_some_and(|(_, sent)| now_ms.saturating_sub(*sent) < PING_INTERVAL_MS)
        {
            return false;
        }
        // Room for a whole ping (4 packets at ML-DSA-87) first. Review 19
        // S2: general pings fill at most half the outbox, so a flood's pings
        // leave room for validated and cookie pings.
        let filled = self.outbox.len().saturating_add(4);
        if filled > MAX_OUTBOX_PACKETS {
            return false;
        }
        let budgeted = match cause {
            PingCause::Grant => {
                (filled <= MAX_VALIDATED_OUTBOX_PACKETS
                    && self.take_validated_ping(requester, source, now_ms))
                    || (filled <= MAX_GENERAL_OUTBOX_PACKETS
                        // Review r1 N3: the global budget first, so only
                        // addresses actually pinged enter the per-address
                        // shares (at most the budget's pings a second).
                        && self.ping_budget.0.has_room(now_ms)
                        && self.general_ping_shares.take(
                            source.ip(),
                            MAX_GENERAL_PINGS_PER_ADDRESS_PER_SECOND,
                            now_ms,
                        )
                        && self.ping_budget.0.take(now_ms))
            }
            PingCause::Cookie => {
                self.cookie_shares.take(
                    requester,
                    MAX_COOKIE_PINGS_PER_REQUESTER_PER_SECOND,
                    now_ms,
                ) && self.cookie_budget.0.take(now_ms)
            }
        };
        if !budgeted {
            return false;
        }
        let token = token();
        let ping = RepairPing::sign(
            key,
            &config.genesis_hash,
            config.identity,
            requester,
            token,
            now_ms,
        );
        let Ok(packets) = fragment::fragment(&ping.encode(), fragment::PACKET_MTU) else {
            return false;
        };
        self.outbox
            .extend(packets.into_iter().map(|packet| (source, packet)));
        if self.pings.insert(pair, (token, now_ms)).is_none() {
            self.pings_order.push_back(pair);
        }
        while self.pings.len() > MAX_PENDING_PINGS {
            let Some(oldest) = self.pings_order.pop_front() else {
                break;
            };
            self.pings.remove(&oldest);
        }
        // Review 18 nit 1: keys of answered pings are dropped from the
        // order too, so it stays bounded.
        if self.pings_order.len() > 2 * MAX_PENDING_PINGS {
            let pings = &self.pings;
            self.pings_order.retain(|pair| pings.contains_key(pair));
        }
        true
    }

    /// Review 16 M2, Review 17 M1, Review 18 M1: a ping to `requester` at
    /// `source` from the validated budget, only for a grant from the socket
    /// the pair last answered an ML-DSA ping from (live or lapsed at most
    /// one pong lifetime ago), within the requester's share. (Review 18 M1:
    /// a pair validated by address alone could be named by a spoofer from
    /// any port; first contact now goes through a cookie.)
    fn take_validated_ping(&mut self, requester: Pubkey, source: SocketAddr, now_ms: u64) -> bool {
        self.known_port(&requester, source.ip(), now_ms) == Some(source.port())
            && self.validated_shares.take(
                requester,
                MAX_VALIDATED_PINGS_PER_REQUESTER_PER_SECOND,
                now_ms,
            )
            && self.validated_budget.0.take(now_ms)
    }

    /// Review 16 M2, Review 17 M1: an anchored `requester` answered the
    /// upstream Ed25519 ping from `ip` with a pong whose hash is `cookie`.
    /// Not a pong (it lets no grant in and serves nothing). Review 18 M1:
    /// the hash is kept as a cookie, which the requester shows from its
    /// grant socket to get an ML-DSA ping there ([`Self::on_cookie`]).
    pub fn record_round_trip(
        &mut self,
        requester: Pubkey,
        ip: IpAddr,
        cookie: [u8; 32],
        now_ms: u64,
    ) {
        let pair = (requester, ip);
        if !self.round_trips.contains_key(&pair) {
            let ips = self.round_trip_ips.entry(requester).or_default();
            ips.retain(|ip| self.round_trips.contains_key(&(requester, *ip)));
            while ips.len() >= MAX_ROUND_TRIP_ADDRESSES_PER_REQUESTER {
                if let Some(oldest) = ips.pop_front() {
                    self.round_trips.remove(&(requester, oldest));
                }
            }
            if self.round_trips.len() >= MAX_PONGED {
                self.round_trips.retain(|_, trip| now_ms < trip.expiry);
                if self.round_trips.len() >= MAX_PONGED {
                    return;
                }
            }
            self.round_trip_ips
                .entry(requester)
                .or_default()
                .push_back(ip);
        }
        let trip = self.round_trips.entry(pair).or_default();
        trip.expiry = now_ms.saturating_add(PONG_LIFETIME_MS);
        if !trip.cookies.contains(&cookie) {
            if trip.cookies.len() >= MAX_COOKIES_PER_PAIR {
                trip.cookies.pop_front();
            }
            trip.cookies.push_back(cookie);
        }
    }

    /// Review 18 M1: a cookie from `source`. If it is a live, unused pong
    /// hash of its requester at that address, the requester is pinged at
    /// that very socket from the cookie budget, and the cookie is spent.
    /// Checked before any budget (a comparison), so a spoofer, who never
    /// sees the hash, spends nothing.
    fn on_cookie(
        &mut self,
        config: &PeerAttestationConfig,
        cookie: &RepairCookie,
        source: SocketAddr,
        now_ms: u64,
        token: &mut dyn FnMut() -> [u8; 32],
    ) -> Result<Pubkey, SessionError> {
        if cookie.server != config.identity {
            return Err(SessionError::NotForThisServer);
        }
        let pair = (cookie.requester, source.ip());
        let Some(position) = self
            .round_trips
            .get(&pair)
            .filter(|trip| now_ms < trip.expiry)
            .and_then(|trip| trip.cookies.iter().position(|c| *c == cookie.cookie))
        else {
            return Err(SessionError::UnmatchedCookie);
        };
        if !self.ping(
            config,
            cookie.requester,
            source,
            now_ms,
            token,
            PingCause::Cookie,
        ) {
            return Err(SessionError::OverBudget);
        }
        if let Some(trip) = self.round_trips.get_mut(&pair) {
            trip.cookies.remove(position);
        }
        Ok(cookie.requester)
    }

    /// Review 19 S1: check the deferred cookies again (their round trips
    /// may have come in since); each is then accepted or refused for good.
    fn recheck_cookies(
        &mut self,
        config: &PeerAttestationConfig,
        now_ms: u64,
        token: &mut dyn FnMut() -> [u8; 32],
    ) -> Vec<Result<Pubkey, SessionError>> {
        std::mem::take(&mut self.deferred_cookies)
            .into_iter()
            .map(|(cookie, source)| self.on_cookie(config, &cookie, source, now_ms, token))
            .collect()
    }

    /// Phase 3: check an ML-DSA pong from `source`.
    fn on_pong(
        &mut self,
        config: &PeerAttestationConfig,
        pong: &RepairPong,
        source: SocketAddr,
        now_ms: u64,
    ) -> Result<Pubkey, SessionError> {
        if pong.server != config.identity {
            return Err(SessionError::NotForThisServer);
        }
        let pair = (pong.requester, source);
        // Cheap checks first: an outstanding, fresh ping with this token.
        if !self.pings.get(&pair).is_some_and(|(token, sent)| {
            *token == pong.token && now_ms.saturating_sub(*sent) <= PING_TIMEOUT_MS
        }) {
            return Err(SessionError::UnmatchedPong);
        }
        let member = config
            .committee
            .get(&pong.requester)
            .ok_or(SessionError::UnknownRequester)?;
        if !self.pong_budget.0.take(now_ms) {
            return Err(SessionError::OverBudget);
        }
        // One verification per ping, whatever its outcome: a bad pong
        // cannot be replayed against the budget.
        self.pings.remove(&pair);
        if !pong.verify(&config.genesis_hash, member.level, &member.public_key) {
            return Err(SessionError::InvalidPong);
        }
        self.record_mldsa_pong(pong.requester, source, now_ms);
        Ok(pong.requester)
    }

    /// Feed one fragment from `source`; once a message is whole: a grant is
    /// accepted or refused (with `gating`, only from an address with a pong
    /// of its requester; otherwise refused unverified and the requester is
    /// pinged), an ML-DSA pong (only with `gating`) is checked. S12: with
    /// `refuse_ed25519_pong` (SIGAUDIT GD10 on this anchored server), only
    /// an ML-DSA pong opens the address of a member requester.
    pub fn on_fragment(
        &mut self,
        config: &PeerAttestationConfig,
        gating: bool,
        refuse_ed25519_pong: bool,
        source: SocketAddr,
        packet: &[u8],
        now_ms: u64,
        token: &mut dyn FnMut() -> [u8; 32],
    ) -> Option<Intake> {
        let ip = source.ip();
        let assembled = self.reassemble(ip, packet, now_ms)?;
        if assembled.first() == Some(&KIND_COOKIE) {
            if !gating {
                return Some(Intake::Cookie(Err(SessionError::UnmatchedCookie)));
            }
            let Some(cookie) = RepairCookie::decode(&assembled) else {
                return Some(Intake::Cookie(Err(SessionError::UnmatchedCookie)));
            };
            // Review 19 S1: a cookie that came before its round trip (in the
            // same listen iteration) is checked again at the iteration's end.
            // Review 20 S1: when the buffer is full, a random entry gives
            // way (and is refused), so a flood of junk cookies cannot keep
            // a real one out reliably.
            return match self.on_cookie(config, &cookie, source, now_ms, token) {
                Err(SessionError::UnmatchedCookie) => {
                    if self.deferred_cookies.len() < MAX_DEFERRED_COOKIES {
                        self.deferred_cookies.push((cookie, source));
                        None
                    } else {
                        let random = token();
                        let index = u64::from_le_bytes(random[..8].try_into().unwrap())
                            .checked_rem(MAX_DEFERRED_COOKIES as u64)
                            .unwrap_or_default();
                        let entry = &mut self.deferred_cookies[index as usize];
                        *entry = (cookie, source);
                        Some(Intake::Cookie(Err(SessionError::UnmatchedCookie)))
                    }
                }
                result => Some(Intake::Cookie(result)),
            };
        }
        if assembled.first() == Some(&KIND_PONG) {
            if !gating {
                return Some(Intake::Pong(Err(SessionError::UnmatchedPong)));
            }
            let Some(pong) = RepairPong::decode(&assembled) else {
                return Some(Intake::Pong(Err(SessionError::InvalidPong)));
            };
            return Some(Intake::Pong(self.on_pong(config, &pong, source, now_ms)));
        }
        let Some(grant) = SessionGrant::decode(&assembled) else {
            return Some(Intake::Grant(Err(SessionError::InvalidGrant)));
        };
        let requester = grant.requester;
        let mldsa_only = refuse_ed25519_pong && config.is_member(&requester);
        if gating && !self.is_ponged_socket(&requester, source, now_ms, mldsa_only) {
            // The checks that need no signature, before spending a ping.
            if let Err(err) =
                ServerSession::precheck(&grant, &config.identity, now_ms, &config.committee)
            {
                return Some(Intake::Grant(Err(err)));
            }
            self.ping(config, requester, source, now_ms, token, PingCause::Grant);
            return Some(Intake::Grant(Err(SessionError::NotPonged)));
        }
        // Review 17 M1: with gating, each requester gets a share of the
        // verifications (only grants from its ponged socket get here).
        let mut budget = std::mem::take(&mut self.budget);
        let mut shares = std::mem::take(&mut self.verification_shares);
        let result = self
            .table(config)
            .accept_within_budget(
                &grant,
                &config.genesis_hash,
                now_ms,
                &config.committee,
                &mut || {
                    (!gating
                        || shares.take(
                            requester,
                            MAX_GRANT_VERIFICATIONS_PER_REQUESTER_PER_SECOND,
                            now_ms,
                        ))
                        && budget.take(now_ms)
                },
            )
            .map(|()| requester);
        self.budget = budget;
        self.verification_shares = shares;
        // Review 16 S12: a verified grant from a ponged address extends the
        // pong (sessions are renewed well within its lifetime), so a live
        // requester is not cut off when its pong would expire.
        if gating && result.is_ok() {
            self.record_pong(requester, ip, now_ms);
        }
        Some(Intake::Grant(result))
    }

    /// One fragment into the reassembler of `source`; the message once
    /// whole. Past [`MAX_GRANT_SOURCES`] the oldest source without a live
    /// pong is evicted (the oldest of all if every source has one), so a
    /// flood from spoofed addresses cannot push out a ponged requester's
    /// partial grant (review 3 nit).
    fn reassemble(&mut self, source: IpAddr, packet: &[u8], now_ms: u64) -> Option<Vec<u8>> {
        if !self.reassemblers.contains_key(&source) {
            while self.reassemblers.len() >= MAX_GRANT_SOURCES {
                let unponged = self.sources.iter().position(|ip| {
                    !self
                        .ponged_ips
                        .get(ip)
                        .is_some_and(|expiry| now_ms < *expiry)
                });
                let Some(evicted) = unponged
                    .and_then(|index| self.sources.remove(index))
                    .or_else(|| self.sources.pop_front())
                else {
                    break;
                };
                self.reassemblers.remove(&evicted);
            }
            self.sources.push_back(source);
            self.reassemblers.insert(source, Reassembler::new(2));
        }
        self.reassemblers.get_mut(&source)?.insert(packet).ok()?
    }

    /// Check and spend `requester`'s token.
    pub fn check(
        &mut self,
        config: &PeerAttestationConfig,
        requester: &Pubkey,
        index: u32,
        token: &[u8; 32],
        now_ms: u64,
    ) -> Result<u64, SessionError> {
        self.table(config)
            .check(requester, index, token, now_ms, &config.committee)
    }
}

/// Phase 3: the requester's side of the ML-DSA ping: pings reassembled per
/// source and a verification budget.
#[derive(Default)]
struct RequesterPings {
    reassemblers: HashMap<SocketAddr, Reassembler>,
    sources: VecDeque<SocketAddr>,
    second: u64,
    verified: u32,
}

impl RequesterPings {
    const MAX_SOURCES: usize = 64;

    fn reassemble(&mut self, source: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
        if !self.reassemblers.contains_key(&source) {
            while self.reassemblers.len() >= Self::MAX_SOURCES {
                let Some(oldest) = self.sources.pop_front() else {
                    break;
                };
                self.reassemblers.remove(&oldest);
            }
            self.sources.push_back(source);
            self.reassemblers.insert(source, Reassembler::new(2));
        }
        self.reassemblers.get_mut(&source)?.insert(packet).ok()?
    }

    fn take_budget(&mut self, now_ms: u64) -> bool {
        let second = now_ms / 1_000;
        if second != self.second {
            self.second = second;
            self.verified = 0;
        }
        if self.verified >= MAX_PING_VERIFICATIONS_PER_SECOND {
            return false;
        }
        self.verified = self.verified.saturating_add(1);
        true
    }
}

/// Review 18 M1, Review 20 S1: a requester's cookies by server, in
/// insertion order.
#[derive(Default)]
struct RequesterCookies {
    map: HashMap<Pubkey, KeptCookies>,
    order: VecDeque<Pubkey>,
    /// Review 22 nit 5: when every server's cookies were last aged.
    aged_ms: u64,
}

/// Review 20 S1: a server's latest cookies, and when they were last resent.
#[derive(Default)]
struct KeptCookies {
    hashes: VecDeque<KeptCookie>,
    last_sent_ms: Option<u64>,
}

/// A kept cookie.
#[derive(Clone, Copy)]
struct KeptCookie {
    hash: [u8; 32],
    /// Review 21 S2: when its pong was answered.
    answered_ms: u64,
    /// When it was last sent (with its pong, or resent); `None` for a
    /// cookie kept without a session (no packet was built), which goes with
    /// the next request once there is a session (if within its lifetime). A
    /// cookie that could not be sent (no serve-repair address, no grant
    /// socket, or a failed send) counts as sent (the caller does not report
    /// it) and goes with the next due resend, at most 2 s later (Review 24
    /// nit 2, Review 25 nit 4).
    sent_ms: Option<u64>,
}

/// The node's repair session state (`enable_mldsa_repair_sessions`), shared
/// by its repair requesters and its repair server. The state is the same as
/// the gap 8 peer attestation's ([`PeerAttestationConfig`]: genesis hash,
/// identity, anchored key, committee of anchored peers), kept under its own
/// gate by the ML-DSA identity service; `None` while the gate is off.
#[derive(Default)]
pub struct MlDsaRepairSessions {
    config: RwLock<Option<Arc<PeerAttestationConfig>>>,
    requester: Mutex<RequesterSessions>,
    server: Mutex<ServerSessions>,
    /// Phase 3: ping gating (`enable_mldsa_repair_ping`).
    ping_gating: std::sync::atomic::AtomicBool,
    /// SIGAUDIT GD10 (`require_mldsa_repair_pong`): Ed25519 pongs of
    /// anchored requesters are refused.
    refuse_ed25519_pong: std::sync::atomic::AtomicBool,
    /// SIGAUDIT GD10: Ed25519 pongs refused.
    pub num_ed25519_pongs_refused: AtomicU64,
    /// Review 16 M2 (Review 17 nit 4: a counter of its own): verified
    /// Ed25519 pongs of anchored requesters recorded as round trips.
    pub num_ed25519_round_trips: AtomicU64,
    requester_pings: Mutex<RequesterPings>,
    /// Review 18 M1, Review 20 S1, requester side: the latest cookies
    /// (Ed25519 pong hashes) per server, until an ML-DSA ping of it is
    /// answered.
    requester_cookies: Mutex<RequesterCookies>,
    /// Review 18 S1: see [`Self::grant_socket`].
    grant_socket: std::sync::OnceLock<Option<UdpSocket>>,
    /// Review 18 M1, server side: cookies that matched (a ping was sent)
    /// and that did not.
    pub num_cookies_accepted: AtomicU64,
    pub num_cookies_refused: AtomicU64,
    /// Grants refused unverified: no pong from their address.
    pub num_grants_not_ponged: AtomicU64,
    pub num_pings_sent: AtomicU64,
    pub num_pongs_accepted: AtomicU64,
    pub num_pongs_refused: AtomicU64,
    /// Requester side: pings answered, and refused (unverified or invalid).
    pub num_pongs_sent: AtomicU64,
    pub num_pings_refused: AtomicU64,
    pub num_grants_sent: AtomicU64,
    pub num_grants_accepted: AtomicU64,
    pub num_grants_refused: AtomicU64,
    /// Grants refused unverified, over the verification budget.
    pub num_grants_over_budget: AtomicU64,
    pub num_tokens_accepted: AtomicU64,
    /// Requests of anchored requesters without a valid token (served as
    /// unstaked).
    pub num_requests_unauthenticated: AtomicU64,
    /// MF-2: of those, requests of anchored requesters that are not
    /// members of this epoch's committee: their key is not known here
    /// (their binding has not arrived), or (review M2, N11) it is known but
    /// they are staked only in the previous or next epoch. Neither can have
    /// a session.
    pub num_requests_key_unknown: AtomicU64,
}

impl MlDsaRepairSessions {
    pub fn set(&self, config: Option<PeerAttestationConfig>) {
        *self.config.write().unwrap() = config.map(Arc::new);
    }

    pub fn config(&self) -> Option<Arc<PeerAttestationConfig>> {
        self.config.read().unwrap().clone()
    }

    pub fn is_active(&self) -> bool {
        self.config.read().unwrap().is_some()
    }

    /// Phase 3: set ping gating (`enable_mldsa_repair_ping`, with the
    /// sessions' gate).
    pub fn set_ping_gating(&self, gating: bool) {
        self.ping_gating.store(gating, Ordering::Relaxed);
    }

    pub fn is_ping_gating(&self) -> bool {
        self.ping_gating.load(Ordering::Relaxed) && self.is_active()
    }

    /// SIGAUDIT GD10: set `require_mldsa_repair_pong`. Switching it on
    /// forgets the pongs recorded so far (some were Ed25519 pongs of
    /// anchored requesters); requesters pong again.
    pub fn set_refuse_ed25519_pong(&self, refuse: bool) {
        if refuse && !self.refuse_ed25519_pong.swap(refuse, Ordering::Relaxed) {
            let mut server = self.server.lock().unwrap();
            server.ponged.clear();
            server.ponged_order.clear();
            server.ponged_ips.clear();
        } else {
            self.refuse_ed25519_pong.store(refuse, Ordering::Relaxed);
        }
    }

    /// SIGAUDIT GD10, server side: whether the upstream Ed25519 pong of
    /// `requester` is refused: `require_mldsa_repair_pong` is set, ping
    /// gating is on, this server's key is anchored (so it can send the
    /// ML-DSA ping that replaces it) and `requester` is anchored.
    pub fn refuses_ed25519_pong(&self, requester: &Pubkey) -> bool {
        if !self.refuse_ed25519_pong.load(Ordering::Relaxed) || !self.is_ping_gating() {
            return false;
        }
        // MF-2: only a member (anchored key known here, staked this epoch;
        // ML-DSA pongs are checked against members) can send the ML-DSA
        // pong; any other anchored requester keeps its Ed25519 pong (served
        // as unstaked, see `authenticate`).
        self.config()
            .is_some_and(|config| config.key.is_some() && config.is_member(requester))
    }

    /// SIGAUDIT GD10, server side: whether `requester` answered a repair
    /// ping from `ip`. With [`Self::refuses_ed25519_pong`] for it, only an
    /// ML-DSA pong counts.
    pub fn is_ponged(&self, requester: &Pubkey, ip: IpAddr, now_ms: u64) -> bool {
        // S12: an Ed25519 pong recorded before GD10 applied to `requester`
        // (it was not a member yet) does not count.
        let mldsa_only = self.refuses_ed25519_pong(requester);
        self.is_active()
            && self
                .server
                .lock()
                .unwrap()
                .is_ponged(requester, ip, now_ms, mldsa_only)
    }

    /// Phase 3, server side: `requester` answered the upstream (Ed25519)
    /// repair ping from `ip`; its grants from there are then verified.
    /// Ignored (SIGAUDIT GD10) if [`Self::refuses_ed25519_pong`]. S8: only a
    /// member's pong is recorded (only members' grants are verified, and
    /// only members are checked against the pongs): free unstaked
    /// identities' pongs would push members' pongs out of the bounded
    /// table.
    pub fn record_pong(&self, requester: &Pubkey, ip: IpAddr, now_ms: u64) {
        if self.refuses_ed25519_pong(requester) {
            self.num_ed25519_pongs_refused
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self
            .config()
            .is_some_and(|config| config.is_member(requester))
        {
            self.server
                .lock()
                .unwrap()
                .record_pong(*requester, ip, now_ms);
        }
    }

    /// Review 16 M2, server side: `requester`, whose Ed25519 pong
    /// [`Self::refuses_ed25519_pong`], answered the upstream ping from `ip`
    /// (the caller verified it) with a pong of hash `pong_hash`. It counts
    /// as a round trip only, and (Review 18 M1) its hash as a cookie.
    pub fn record_round_trip(
        &self,
        requester: &Pubkey,
        ip: IpAddr,
        pong_hash: [u8; 32],
        now_ms: u64,
    ) {
        if self.refuses_ed25519_pong(requester) {
            self.num_ed25519_round_trips.fetch_add(1, Ordering::Relaxed);
            self.server
                .lock()
                .unwrap()
                .record_round_trip(*requester, ip, pong_hash, now_ms);
        }
    }

    /// Review 18 M1, Review 19 nit 1: whether this node shows cookies: it
    /// runs `require_mldsa_repair_pong` (the servers that keep round trips),
    /// ping gating, and an anchored key. The config, if so.
    fn cookie_config(&self) -> Option<Arc<PeerAttestationConfig>> {
        if !self.refuse_ed25519_pong.load(Ordering::Relaxed) || !self.is_ping_gating() {
            return None;
        }
        self.config().filter(|config| config.key.is_some())
    }

    fn cookie_packet(
        config: &PeerAttestationConfig,
        server: &Pubkey,
        cookie: [u8; 32],
    ) -> Option<Vec<u8>> {
        let message = RepairCookie {
            requester: config.identity,
            server: *server,
            cookie,
        }
        .encode();
        let mut fragments = fragment::fragment(&message, fragment::PACKET_MTU).ok()?;
        (fragments.len() == 1).then(|| fragments.remove(0))
    }

    /// Review 18 M1, Review 19 M1, Review 20 S1, requester side: this node
    /// answered `server`'s Ed25519 repair ping with a pong of hash
    /// `pong_hash`, the cookie for that pong. The cookie joins the server's
    /// last [`MAX_COOKIES_PER_PAIR`] (the server keeps as many per pair),
    /// kept until this node answers an ML-DSA ping of `server`. With a
    /// session with `server` (it answers the ML-DSA ping the cookie brings)
    /// the cookie packet is returned, to be sent at once from
    /// [`Self::grant_socket`]: each pong's cookie goes out with it, so a
    /// replayed ping of `server` (signed, but for a token `server` issued to
    /// someone else) costs one refused packet and displaces nothing
    /// already sent. The kept cookies are sent again with later requests
    /// ([`Self::take_cookie_packets`]). Only for anchored servers whose key
    /// is known here (MF-2: as before).
    pub fn on_ed25519_pong(
        &self,
        server: &Pubkey,
        pong_hash: [u8; 32],
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let config = self.cookie_config()?;
        if !config.is_member(server) {
            return None;
        }
        let session = self.requester.lock().unwrap().sessions.contains_key(server);
        let packet = session
            .then(|| Self::cookie_packet(&config, server, pong_hash))
            .flatten();
        self.keep_cookie(server, pong_hash, now_ms, packet.is_some());
        packet
    }

    /// Keep `pong_hash` for `server`, answered at `now_ms` (and sent with
    /// its pong if `sent`). Review 21 S1: the immediate send with the pong
    /// does not count as a resend, so pongs (honest or replayed) never
    /// postpone the resend. Review 23 S1: the first sent cookie of a list
    /// starts its resend interval, so the first resend comes
    /// [`COOKIE_RESEND_INTERVAL_MS`] after it, not right behind it (a copy
    /// of a cookie the server just spent would only be refused); an honest
    /// requester is ML-DSA pinged within a round trip and forgets its
    /// cookies long before. Review 22 nit 5: every server's cookies are aged
    /// here too, at most once per [`COOKIE_LIFETIME_MS`], also for servers
    /// without a session.
    fn keep_cookie(&self, server: &Pubkey, pong_hash: [u8; 32], now_ms: u64, sent: bool) {
        let mut cookies = self.requester_cookies.lock().unwrap();
        let RequesterCookies {
            map,
            order,
            aged_ms,
        } = &mut *cookies;
        if now_ms.saturating_sub(*aged_ms) >= COOKIE_LIFETIME_MS {
            *aged_ms = now_ms;
            map.retain(|_, kept| {
                kept.hashes.retain(|cookie| {
                    now_ms.saturating_sub(cookie.answered_ms) <= COOKIE_LIFETIME_MS
                });
                !kept.hashes.is_empty()
            });
            order.retain(|server| map.contains_key(server));
        }
        let kept = map.entry(*server).or_insert_with(|| {
            order.push_back(*server);
            KeptCookies::default()
        });
        kept.hashes.retain(|cookie| cookie.hash != pong_hash);
        if kept.hashes.len() >= MAX_COOKIES_PER_PAIR {
            kept.hashes.pop_front();
        }
        kept.hashes.push_back(KeptCookie {
            hash: pong_hash,
            answered_ms: now_ms,
            sent_ms: sent.then_some(now_ms),
        });
        if sent && kept.last_sent_ms.is_none() {
            kept.last_sent_ms = Some(now_ms);
        }
        while map.len() > MAX_REQUESTER_COOKIES {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            map.remove(&oldest);
        }
        if order.len() > 2 * MAX_REQUESTER_COOKIES {
            order.retain(|server| map.contains_key(server));
        }
    }

    /// Review 18 M1, Review 20 S1, requester side: the packets of the
    /// cookies kept for `server`, while this node has a session with it,
    /// at most once per [`COOKIE_RESEND_INTERVAL_MS`], whatever pings come
    /// in (Review 21 S1), and (Review 21 S2) only cookies at most
    /// [`COOKIE_LIFETIME_MS`] old: a replayed ping's cookie, which the server
    /// never accepts, is not resent for ever. A resend reaches the server
    /// after the pong that made the cookie was decoded, so it matches the
    /// round trip directly (a cookie that came with its pong needs a
    /// deferred slot, which a flood can fill). Kept until this node answers
    /// an ML-DSA ping of `server` (the cookie did its work).
    pub fn take_cookie_packets(&self, server: &Pubkey, now_ms: u64) -> Vec<Vec<u8>> {
        let Some(config) = self.cookie_config() else {
            return vec![];
        };
        if !self.requester.lock().unwrap().sessions.contains_key(server) {
            return vec![];
        }
        let mut cookies = self.requester_cookies.lock().unwrap();
        let Some(kept) = cookies.map.get_mut(server) else {
            return vec![];
        };
        kept.hashes
            .retain(|cookie| now_ms.saturating_sub(cookie.answered_ms) <= COOKIE_LIFETIME_MS);
        if kept.hashes.is_empty() {
            drop(cookies);
            self.forget_cookies(server);
            return vec![];
        }
        // Review 23 S1: the interval runs from the list's last resend (or its
        // first sent cookie), whatever pongs come in, and then every kept
        // cookie goes; a cookie kept without a session goes with the next
        // request once there is a session, as here (Review 24 nit 2, Review
        // 26 nit 3).
        let due = kept
            .last_sent_ms
            .is_none_or(|sent| now_ms.saturating_sub(sent) >= COOKIE_RESEND_INTERVAL_MS);
        let mut packets = vec![];
        for cookie in kept.hashes.iter_mut() {
            if !due && cookie.sent_ms.is_some() {
                continue;
            }
            if let Some(packet) = Self::cookie_packet(&config, server, cookie.hash) {
                cookie.sent_ms = Some(now_ms);
                packets.push(packet);
            }
        }
        if due && !packets.is_empty() {
            kept.last_sent_ms = Some(now_ms);
        }
        packets
    }

    /// Review 20 S1: this node answered an ML-DSA ping of `server`; its
    /// cookies for `server` are done. Review 21 nit 1: out of the order too.
    fn forget_cookies(&self, server: &Pubkey) {
        let mut cookies = self.requester_cookies.lock().unwrap();
        let RequesterCookies { map, order, .. } = &mut *cookies;
        if map.remove(server).is_some() {
            order.retain(|kept| kept != server);
        }
    }

    /// Review 18 S1: the node's one grant socket (non-blocking, bound on
    /// first use), shared by every repair service, so a session's grants,
    /// resends, renewals and cookies all come from the port its ML-DSA pong
    /// is bound to. `bind` makes it on first use (the caller's socket
    /// policy); it is set non-blocking here.
    pub fn grant_socket(
        &self,
        bind: impl FnOnce() -> std::io::Result<UdpSocket>,
    ) -> Option<&UdpSocket> {
        self.grant_socket
            .get_or_init(|| {
                let socket = bind().ok()?;
                socket.set_nonblocking(true).ok()?;
                Some(socket)
            })
            .as_ref()
    }

    /// Phase 3, server side: the ML-DSA ping packets to send (from the
    /// repair socket), and their destinations.
    pub fn take_outbox(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.server.lock().unwrap().take_outbox()
    }

    /// Phase 3, requester side: a packet received on the socket the grants
    /// are sent from. For an ML-DSA ping of a server this node has a session
    /// with, verified against the server's anchored key: the packets to send
    /// back to `source`, the pong and then the session's grant. Bounded by
    /// [`MAX_PING_VERIFICATIONS_PER_SECOND`].
    pub fn on_requester_packet(
        &self,
        source: SocketAddr,
        packet: &[u8],
        now_ms: u64,
    ) -> Vec<Vec<u8>> {
        let Some(config) = self.config() else {
            return vec![];
        };
        if !self.is_ping_gating() || !fragment::is_fragment(packet) {
            return vec![];
        }
        let Some(key) = config.key.as_ref() else {
            return vec![];
        };
        let mut pings = self.requester_pings.lock().unwrap();
        let Some(assembled) = pings.reassemble(source, packet) else {
            return vec![];
        };
        let refuse = || {
            self.num_pings_refused.fetch_add(1, Ordering::Relaxed);
            vec![]
        };
        if assembled.first() != Some(&KIND_PING) {
            return refuse();
        }
        let Some(ping) = RepairPing::decode(&assembled) else {
            return refuse();
        };
        if ping.requester != config.identity || now_ms.abs_diff(ping.issued_ms) > PING_MAX_AGE_MS {
            return refuse();
        }
        // Only a server this node has a session with (it sent it a grant).
        // S9: whether the chain is already `MAX_TOKEN_GAP` or more tokens
        // in (requests sent while the server refused the grant unponged).
        let Some((grant, stale)) = self
            .requester
            .lock()
            .unwrap()
            .sessions
            .get(&ping.server)
            .filter(|s| s.identity == config.identity && s.genesis_hash == config.genesis_hash)
            .map(|s| (s.grant.clone(), s.chain.used >= MAX_TOKEN_GAP))
        else {
            return refuse();
        };
        let Some(member) = config.committee.get(&ping.server) else {
            return refuse();
        };
        if !pings.take_budget(now_ms) {
            return refuse();
        }
        drop(pings);
        if !ping.verify(&config.genesis_hash, member.level, &member.public_key) {
            return refuse();
        }
        let pong = RepairPong::sign(key, &config.genesis_hash, &ping);
        // S9: the server would start a stale session at index 0, behind the
        // next token by more than `MAX_TOKEN_GAP`, and refuse every token
        // until the session's renewal (up to 20 s). Drop it instead (the
        // pong alone opens the address): the next request carries a new
        // grant, which the server then accepts.
        if stale {
            let mut requester = self.requester.lock().unwrap();
            if requester
                .sessions
                .get(&ping.server)
                .is_some_and(|s| s.grant == grant)
            {
                requester.sessions.remove(&ping.server);
            }
        }
        let Ok(mut out) = fragment::fragment(&pong.encode(), fragment::PACKET_MTU) else {
            return vec![];
        };
        if !stale {
            let Ok(grant) = fragment::fragment(&grant, fragment::PACKET_MTU) else {
                return vec![];
            };
            out.extend(grant);
        }
        self.num_pongs_sent.fetch_add(1, Ordering::Relaxed);
        self.forget_cookies(&ping.server);
        out
    }

    /// Requester side: wrap `request` to `server` (see
    /// [`RequesterSessions::wrap`]); unchanged while the gate is off.
    pub fn wrap_request(
        &self,
        server: &Pubkey,
        request: Vec<u8>,
        now_ms: u64,
        seed: impl FnOnce() -> [u8; 32],
    ) -> WrappedRequest {
        match self.config() {
            None => WrappedRequest {
                packet: request,
                grant: None,
            },
            Some(config) => {
                // The ML-DSA signature of a new session's grant is made
                // without holding the requester lock (review 2 S3). If
                // another thread installed a session meanwhile, it is used
                // and this one is dropped.
                let needed = self
                    .requester
                    .lock()
                    .unwrap()
                    .needs_session(&config, server, now_ms);
                let new = needed
                    .then(|| new_session(&config, server, now_ms, seed()))
                    .flatten();
                self.requester
                    .lock()
                    .unwrap()
                    .wrap_with(&config, server, request, now_ms, new)
            }
        }
    }

    /// Requester side: send an encoded grant to the server's repair
    /// address, in packet-sized fragments, from `socket` (any socket: the
    /// server keys sessions by the signed requester identity, not by
    /// address).
    pub fn send_grant(&self, socket: &UdpSocket, addr: SocketAddr, grant: &[u8]) -> bool {
        let Ok(fragments) = fragment::fragment(grant, fragment::PACKET_MTU) else {
            return false;
        };
        let sent = fragments
            .iter()
            .all(|packet| socket.send_to(packet, addr).is_ok());
        if sent {
            self.num_grants_sent.fetch_add(1, Ordering::Relaxed);
        }
        sent
    }

    /// Server side: whether `packet` is a grant fragment; if so, take it.
    /// Without ping gating (tests); the server uses [`Self::on_packet_from`].
    pub fn on_packet(&self, source: IpAddr, packet: &[u8], now_ms: u64) -> bool {
        self.on_packet_from(SocketAddr::new(source, 0), packet, now_ms, &mut || [0; 32])
    }

    /// Server side: whether `packet` is a fragment of the grant path
    /// (grant or, phase 3, ML-DSA pong); if so, take it. `token` draws a
    /// fresh ping token.
    pub fn on_packet_from(
        &self,
        source: SocketAddr,
        packet: &[u8],
        now_ms: u64,
        token: &mut dyn FnMut() -> [u8; 32],
    ) -> bool {
        if !fragment::is_fragment(packet) {
            return false;
        }
        if let Some(config) = self.config() {
            let gating = self.is_ping_gating();
            // S12: `refuses_ed25519_pong` but for the requester's membership
            // (checked once the grant is whole).
            let refuse_ed25519_pong =
                gating && self.refuse_ed25519_pong.load(Ordering::Relaxed) && config.key.is_some();
            let mut server = self.server.lock().unwrap();
            let pings = server.outbox.len();
            let intake = server.on_fragment(
                &config,
                gating,
                refuse_ed25519_pong,
                source,
                packet,
                now_ms,
                token,
            );
            if server.outbox.len() > pings {
                self.num_pings_sent.fetch_add(1, Ordering::Relaxed);
            }
            drop(server);
            match intake {
                Some(Intake::Grant(Ok(_))) => {
                    self.num_grants_accepted.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Grant(Err(SessionError::OverBudget))) => {
                    self.num_grants_over_budget.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Grant(Err(SessionError::NotPonged))) => {
                    self.num_grants_not_ponged.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Grant(Err(_))) => {
                    self.num_grants_refused.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Pong(Ok(_))) => {
                    self.num_pongs_accepted.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Pong(Err(_))) => {
                    self.num_pongs_refused.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Cookie(Ok(_))) => {
                    self.num_cookies_accepted.fetch_add(1, Ordering::Relaxed);
                }
                Some(Intake::Cookie(Err(_))) => {
                    self.num_cookies_refused.fetch_add(1, Ordering::Relaxed);
                }
                None => {}
            }
        }
        true
    }

    /// Review 19 S1, server side: at the end of a listen iteration (after
    /// the Ed25519 pongs are decoded, before the outbox is sent), check the
    /// cookies that came in before their round trip again.
    pub fn recheck_cookies(&self, now_ms: u64, token: &mut dyn FnMut() -> [u8; 32]) {
        let Some(config) = self.config() else {
            self.server.lock().unwrap().deferred_cookies.clear();
            return;
        };
        let results = self
            .server
            .lock()
            .unwrap()
            .recheck_cookies(&config, now_ms, token);
        for result in results {
            if result.is_ok() {
                self.num_cookies_accepted.fetch_add(1, Ordering::Relaxed);
                self.num_pings_sent.fetch_add(1, Ordering::Relaxed);
            } else {
                self.num_cookies_refused.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Server side: whether a verified request from `requester` keeps the
    /// requester's stake. Always while the gate is off or for a requester
    /// that is not anchored; for an anchored one, only with a valid token
    /// of its session (which is then spent). MF-2: anchored is decided from
    /// the on-chain anchors; a requester whose anchored key is not known
    /// here (its binding has not arrived), or that is not a member of this
    /// epoch's committee (staked only in another epoch, review M2), never
    /// keeps its stake, as it could not have opened a session (grants are
    /// checked against members).
    pub fn authenticate(
        &self,
        requester: &Pubkey,
        token: Option<(u32, [u8; 32])>,
        now_ms: u64,
    ) -> bool {
        let Some(config) = self.config() else {
            return true;
        };
        if !config.expects(requester) {
            return true;
        }
        if !config.is_member(requester) {
            self.num_requests_key_unknown
                .fetch_add(1, Ordering::Relaxed);
            self.num_requests_unauthenticated
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let ok = token.is_some_and(|(index, token)| {
            self.server
                .lock()
                .unwrap()
                .check(&config, requester, index, &token, now_ms)
                .is_ok()
        });
        if ok {
            self.num_tokens_accepted.fetch_add(1, Ordering::Relaxed);
        } else {
            self.num_requests_unauthenticated
                .fetch_add(1, Ordering::Relaxed);
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::committee::tests::make_committee};

    const GENESIS: [u8; 32] = [0x6e; 32];

    #[test]
    fn session_tokens_authenticate_without_per_request_signatures() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (requester, key) = &keys[0];
        let server = keys[1].0;
        let mut chain = SessionChain::new([9; 32], 100);
        let grant = SessionGrant::sign(key, &GENESIS, *requester, server, &chain, 1_000);
        assert_eq!(
            ServerSession::accept(&grant, &GENESIS, &Pubkey::new_unique(), 0, &committee)
                .unwrap_err(),
            SessionError::NotForThisServer
        );
        assert_eq!(
            ServerSession::accept(&grant, &GENESIS, &server, 1_001, &committee).unwrap_err(),
            SessionError::Expired
        );
        let mut forged = grant.clone();
        forged.head = [0; 32];
        assert_eq!(
            ServerSession::accept(&forged, &GENESIS, &server, 0, &committee).unwrap_err(),
            SessionError::InvalidGrant
        );
        // Another cluster's genesis hash.
        assert_eq!(
            ServerSession::accept(&grant, &[0; 32], &server, 0, &committee).unwrap_err(),
            SessionError::InvalidGrant
        );
        let mut session = ServerSession::accept(&grant, &GENESIS, &server, 0, &committee).unwrap();
        assert_eq!(session.stake, 10);
        let (i1, t1) = chain.next_token().unwrap();
        session.check(i1, &t1, 1).unwrap();
        // Replay of a spent token.
        assert_eq!(session.check(i1, &t1, 1), Err(SessionError::BadToken));
        // A lost (or late) request: the next token is two steps ahead.
        let (i2, t2) = chain.next_token().unwrap();
        let (i3, t3) = chain.next_token().unwrap();
        session.check(i3, &t3, 2).unwrap();
        // External audit L6 (a): the late one is still spent, once.
        session.check(i2, &t2, 2).unwrap();
        assert_eq!(session.check(i2, &t2, 2), Err(SessionError::BadToken));
        assert_eq!(session.check(i1, &t1, 2), Err(SessionError::BadToken));
        assert_eq!(session.check(i3, &t3, 2), Err(SessionError::BadToken));
        // Index 0 is the public head, never a token.
        assert_eq!(
            session.check(0, &grant.head, 2),
            Err(SessionError::BadToken)
        );
        // A guessed token.
        assert_eq!(
            session.check(i3 + 1, &[1; 32], 2),
            Err(SessionError::BadToken)
        );
        // Expiry.
        let (i4, t4) = chain.next_token().unwrap();
        assert_eq!(session.check(i4, &t4, 1_001), Err(SessionError::Expired));
        // A token is 32 bytes, against a 64-byte Ed25519 signature today.
        assert_eq!(t4.len(), 32);
        let mut short = SessionChain::new([1; 32], 1);
        assert!(short.next_token().is_some());
        assert!(short.next_token().is_none());
    }

    /// External audit L6: the checkpointed chain gives `H^(n-i)(seed)` for
    /// request `i`, across checkpoint boundaries and for lengths that are or
    /// are not a multiple of the interval.
    #[test]
    fn session_chain_tokens_match_the_hash_chain() {
        for length in [1, 63, 64, 65, 128, 200] {
            let seed = [length as u8; 32];
            let mut chain = SessionChain::new(seed, length);
            assert_eq!(chain.head(), chain_head(&seed, length));
            for i in 1..=length {
                assert_eq!(chain.next_token(), Some((i, chain_head(&seed, length - i))));
            }
            assert!(chain.is_spent() && chain.next_token().is_none());
        }
    }

    /// External audit L6 (a): requests that arrive out of order (sent over
    /// several sockets) are served, each token once, within
    /// `MAX_TOKEN_REORDER` behind the newest.
    #[test]
    fn session_tokens_out_of_order() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 5, 5]);
        let (requester, key) = &keys[0];
        let server = keys[1].0;
        let mut chain = SessionChain::new([9; 32], 200);
        let grant = SessionGrant::sign(key, &GENESIS, *requester, server, &chain, 1_000);
        let mut session = ServerSession::accept(&grant, &GENESIS, &server, 0, &committee).unwrap();
        let tokens: Vec<_> = (0..130).map(|_| chain.next_token().unwrap()).collect();
        // 1..=64 in reverse order: the first jumps 64 ahead, the rest are
        // behind it.
        for (index, token) in tokens[..64].iter().rev() {
            session.check(*index, token, 1).unwrap();
        }
        for (index, token) in &tokens[..64] {
            assert_eq!(session.check(*index, token, 1), Err(SessionError::BadToken));
        }
        // Interleaved: 66 before 65, then 129 (63 past 66); 66 replayed is
        // refused.
        session.check(tokens[65].0, &tokens[65].1, 1).unwrap();
        session.check(tokens[64].0, &tokens[64].1, 1).unwrap();
        session.check(tokens[128].0, &tokens[128].1, 1).unwrap();
        assert_eq!(
            session.check(tokens[65].0, &tokens[65].1, 1),
            Err(SessionError::BadToken)
        );
        // 65 is 64 behind 129: out of the window (it was spent anyway); 67
        // is 62 behind and still spendable once.
        assert_eq!(tokens[128].0 - tokens[66].0, 62);
        session.check(tokens[66].0, &tokens[66].1, 1).unwrap();
        assert_eq!(
            session.check(tokens[66].0, &tokens[66].1, 1),
            Err(SessionError::BadToken)
        );
        // A wrong token behind is refused and spends nothing.
        assert_eq!(
            session.check(tokens[67].0, &[0; 32], 1),
            Err(SessionError::BadToken)
        );
        session.check(tokens[67].0, &tokens[67].1, 1).unwrap();
        // 129 is index 129; index 65 (64 behind) is outside the window.
        let (index, token) = tokens[64];
        assert_eq!(tokens[128].0 - index, 64);
        assert_eq!(session.check(index, &token, 1), Err(SessionError::BadToken));
    }

    /// Review r1 SF3: `MAX_TOKEN_GAP` or more consecutive lost requests
    /// leave the rest of the session refused (the requester is then served
    /// as unstaked) until its next grant, so (section 3 item 14) a session
    /// lasts at most `REQUESTER_SESSION_MAX_AGE_MS` (test
    /// `sessions_are_renewed_after_their_age`); a new session is accepted.
    /// Review r2 N3: 63 lost requests are not.
    #[test]
    fn lost_run_past_the_gap_ends_the_session() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 5, 5]);
        let (requester, key) = &keys[0];
        let server = keys[1].0;
        let mut chain = SessionChain::new([9; 32], REQUESTER_SESSION_LENGTH);
        let grant = SessionGrant::sign(key, &GENESIS, *requester, server, &chain, 1_000);
        let mut session = ServerSession::accept(&grant, &GENESIS, &server, 0, &committee).unwrap();
        let (index, token) = chain.next_token().unwrap();
        session.check(index, &token, 1).unwrap();
        // 63 lost: the next is accepted.
        for _ in 1..MAX_TOKEN_GAP {
            chain.next_token().unwrap();
        }
        let (index, token) = chain.next_token().unwrap();
        session.check(index, &token, 1).unwrap();
        // 64 lost: the rest of the session is refused.
        for _ in 0..MAX_TOKEN_GAP {
            chain.next_token().unwrap();
        }
        while let Some((index, token)) = chain.next_token() {
            assert_eq!(session.check(index, &token, 1), Err(SessionError::BadToken));
        }
        let mut chain = SessionChain::new([10; 32], REQUESTER_SESSION_LENGTH);
        let grant = SessionGrant::sign(key, &GENESIS, *requester, server, &chain, 1_000);
        let mut session = ServerSession::accept(&grant, &GENESIS, &server, 0, &committee).unwrap();
        let (index, token) = chain.next_token().unwrap();
        session.check(index, &token, 1).unwrap();
    }

    /// S11: an older grant of the requester that never reached this server
    /// (it expires before the live session) cannot replace the live
    /// session; a newer one, or one expiring at the same time, can.
    #[test]
    fn s11_older_grant_does_not_replace_the_live_session() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (requester, key) = &keys[0];
        let server = keys[1].0;
        let mut table = SessionTable::new(server, 4);
        // NF2: older by more than the tolerance (a renewal age and more).
        let live_expiry = 100_000;
        let older = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([1; 32], 10),
            live_expiry - SUPERSEDED_GRANT_TOLERANCE_MS - 1,
        );
        let mut live_chain = SessionChain::new([2; 32], 10);
        let live = SessionGrant::sign(key, &GENESIS, *requester, server, &live_chain, live_expiry);
        table.accept(&live, &GENESIS, 0, &committee).unwrap();
        assert_eq!(
            table.accept(&older, &GENESIS, 1, &committee),
            Err(SessionError::Superseded)
        );
        let (index, token) = live_chain.next_token().unwrap();
        assert_eq!(table.check(requester, index, &token, 1, &committee), Ok(10));
        let same = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([3; 32], 10),
            live_expiry,
        );
        table.accept(&same, &GENESIS, 2, &committee).unwrap();
        let newer = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([4; 32], 10),
            live_expiry + 1_000,
        );
        table.accept(&newer, &GENESIS, 3, &committee).unwrap();
    }

    /// NF2: the requester's wall clock stepped back (or it failed over to a
    /// host whose clock is behind): its renewal expires before the live
    /// session, by less than the tolerance, and is accepted; its tokens are
    /// served. One expiring earlier than that is still refused (S11).
    #[test]
    fn nf2_renewal_after_a_backward_clock_step_is_accepted() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (requester, key) = &keys[0];
        let server = keys[1].0;
        let mut table = SessionTable::new(server, 4);
        let live_expiry = 100_000;
        let live = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([1; 32], 10),
            live_expiry,
        );
        table.accept(&live, &GENESIS, 0, &committee).unwrap();
        // Clock 5 s behind: accepted, and the new chain's tokens count.
        let mut stepped_chain = SessionChain::new([2; 32], 10);
        let stepped = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &stepped_chain,
            live_expiry - 5_000,
        );
        table.accept(&stepped, &GENESIS, 1, &committee).unwrap();
        let (index, token) = stepped_chain.next_token().unwrap();
        assert_eq!(table.check(requester, index, &token, 2, &committee), Ok(10));
        // At the tolerance exactly: accepted.
        let at_tolerance = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([3; 32], 10),
            live_expiry - 5_000 - SUPERSEDED_GRANT_TOLERANCE_MS,
        );
        table
            .accept(&at_tolerance, &GENESIS, 3, &committee)
            .unwrap();
        // Clearly older than the live session: refused, the live one kept.
        let live_expiry = live_expiry - 5_000 - SUPERSEDED_GRANT_TOLERANCE_MS;
        let mut kept_chain = SessionChain::new([3; 32], 10);
        let older = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([4; 32], 10),
            live_expiry - SUPERSEDED_GRANT_TOLERANCE_MS - 1,
        );
        assert_eq!(
            table.accept(&older, &GENESIS, 4, &committee),
            Err(SessionError::Superseded)
        );
        let (index, token) = kept_chain.next_token().unwrap();
        assert_eq!(table.check(requester, index, &token, 5, &committee), Ok(10));
    }

    /// PR4 review SF-2 tests: the committee of `keys` (with `stakes`), with
    /// member `rotated`'s anchored key replaced by `key` (a key rotation).
    fn rotated_committee(
        keys: &[(Pubkey, MlDsaIdentityKeypair)],
        stakes: &[u64],
        rotated: usize,
        key: &MlDsaIdentityKeypair,
    ) -> Committee {
        let mut committee = Committee::new(stakes.iter().sum());
        for (i, ((identity, old), stake)) in keys.iter().zip(stakes).enumerate() {
            let key = if i == rotated { key } else { old };
            let vote = Pubkey::new_unique();
            let anchor = x1_mldsa_identity::cache::AnchoredKey {
                vote_account: vote,
                level: key.level().as_u8(),
                commitment: x1_mldsa_program::identity_anchor::commitment(
                    key.level().as_u8(),
                    key.public_key(),
                    identity,
                    &vote,
                ),
            };
            committee
                .insert_anchored(
                    *identity,
                    *stake,
                    &anchor,
                    key.level(),
                    Arc::new(key.public_key().to_vec()),
                )
                .unwrap();
        }
        committee
    }

    /// PR4 review SF-2: once the requester's anchored key rotates, the
    /// session its old key opened stops authenticating at once (before:
    /// until its grant expired, up to `MAX_SESSION_LIFETIME_MS`), in the
    /// table and through `MlDsaRepairSessions::authenticate`.
    #[test]
    fn sf2_key_rotation_ends_the_old_key_session() {
        let stakes = [10, 5];
        let (committee, keys) = make_committee(Level::MlDsa44, &stakes);
        let (requester, old_key) = &keys[0];
        let server = keys[1].0;
        let new_key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[0x55; 32]).unwrap();
        let rotated = rotated_committee(&keys, &stakes, 0, &new_key);
        // Same level, another key: only the key tells them apart.
        assert_eq!(rotated.get(requester).unwrap().level, Level::MlDsa44);
        assert_ne!(
            rotated.get(requester).unwrap().public_key,
            committee.get(requester).unwrap().public_key
        );

        // In the table.
        let mut table = SessionTable::new(server, 4);
        let mut chain = SessionChain::new([1; 32], 10);
        let grant = SessionGrant::sign(old_key, &GENESIS, *requester, server, &chain, 100_000);
        table.accept(&grant, &GENESIS, 0, &committee).unwrap();
        let (index, token) = chain.next_token().unwrap();
        assert_eq!(table.check(requester, index, &token, 1, &committee), Ok(10));
        let (index, token) = chain.next_token().unwrap();
        assert_eq!(
            table.check(requester, index, &token, 2, &rotated),
            Err(SessionError::NoSession)
        );
        assert!(!table.sessions.contains_key(requester));
        // Gone for good (the old committee back does not revive it), and
        // its grant is still refused as a replay.
        let (index, token) = chain.next_token().unwrap();
        assert_eq!(
            table.check(requester, index, &token, 3, &committee),
            Err(SessionError::NoSession)
        );
        assert_eq!(
            table.accept(&grant, &GENESIS, 3, &committee),
            Err(SessionError::Replayed)
        );

        // Through `authenticate`, when the server's config takes the
        // rotated committee.
        let config =
            |committee: &Committee, identity, key: MlDsaIdentityKeypair| PeerAttestationConfig {
                genesis_hash: GENESIS,
                identity,
                key: Some(Arc::new(key)),
                committee: committee.clone(),
            };
        let server_key = || MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[1; 32]).unwrap();
        assert_eq!(server_key().public_key(), keys[1].1.public_key());
        let requester_key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[0; 32]).unwrap();
        assert_eq!(requester_key.public_key(), old_key.public_key());
        let client_addr: SocketAddr = "10.0.0.1:9000".parse().unwrap();
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(&committee, server, server_key())));
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(&committee, *requester, requester_key)));
        let mut tokens = (0u8..).map(|i| [i; 32]);
        let mut ping_token = || tokens.next().unwrap();
        let w = client.wrap_request(&server, vec![1; 100], 1_000, || [1; 32]);
        for f in fragment::fragment(&w.grant.unwrap(), fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(client_addr, &f, 1_000, &mut ping_token);
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        let (index, token, _) = unwrap_request(&w.packet).unwrap();
        assert!(serving.authenticate(requester, Some((index, token)), 1_000));
        serving.set(Some(config(&rotated, server, server_key())));
        let w = client.wrap_request(&server, vec![2; 100], 1_100, || [2; 32]);
        assert!(w.grant.is_none());
        let (index, token, _) = unwrap_request(&w.packet).unwrap();
        assert!(!serving.authenticate(requester, Some((index, token)), 1_100));
    }

    /// PR4 review SF-2: a rotated validator's first new-key grant is
    /// accepted at once, although the old key's live session (a grant of
    /// the full `MAX_SESSION_LIFETIME_MS`) expires well after it: S11 would
    /// otherwise refuse it as `Superseded` until that old session ran out.
    #[test]
    fn sf2_new_key_grant_is_not_superseded_by_the_old_key_session() {
        let stakes = [10, 5];
        let (committee, keys) = make_committee(Level::MlDsa44, &stakes);
        let (requester, old_key) = &keys[0];
        let server = keys[1].0;
        let new_key = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[0x55; 32]).unwrap();
        let rotated = rotated_committee(&keys, &stakes, 0, &new_key);
        let mut table = SessionTable::new(server, 4);
        let old = SessionGrant::sign(
            old_key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([1; 32], 10),
            MAX_SESSION_LIFETIME_MS,
        );
        table.accept(&old, &GENESIS, 0, &committee).unwrap();
        // An honest new-key grant (half the cap) right after the rotation.
        let now = 1_000;
        let new_expiry = now + REQUESTER_SESSION_LIFETIME_MS;
        assert!(new_expiry + SUPERSEDED_GRANT_TOLERANCE_MS < MAX_SESSION_LIFETIME_MS);
        let mut new_chain = SessionChain::new([2; 32], 10);
        let new = SessionGrant::sign(
            &new_key, &GENESIS, *requester, server, &new_chain, new_expiry,
        );
        // Under the old committee the same expiries are refused by S11 (and
        // the new key's signature would not verify).
        let other = SessionGrant::sign(
            old_key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([3; 32], 10),
            new_expiry,
        );
        assert_eq!(
            table.accept(&other, &GENESIS, now, &committee),
            Err(SessionError::Superseded)
        );
        // Under the rotated committee: accepted, and its tokens count.
        table.accept(&new, &GENESIS, now, &rotated).unwrap();
        let (index, token) = new_chain.next_token().unwrap();
        assert_eq!(table.check(requester, index, &token, now, &rotated), Ok(10));
        // The old key's grant cannot come back: refused under the rotated
        // committee (and as a replay).
        assert_eq!(
            table.accept(&old, &GENESIS, now, &rotated),
            Err(SessionError::Replayed)
        );
    }

    /// Review S3: a replayed grant cannot reset a session (its spent tokens
    /// would become valid again), and grants cannot pin state for long.
    #[test]
    fn session_table_refuses_replayed_grants() {
        let (committee, keys) = make_committee(Level::MlDsa44, &[10, 5, 5]);
        let (requester, key) = &keys[0];
        let server = keys[1].0;
        let mut table = SessionTable::new(server, 1);
        let mut chain = SessionChain::new([9; 32], 10);
        let grant = SessionGrant::sign(key, &GENESIS, *requester, server, &chain, 1_000);
        table.accept(&grant, &GENESIS, 0, &committee).unwrap();
        let (i1, t1) = chain.next_token().unwrap();
        assert_eq!(table.check(requester, i1, &t1, 1, &committee), Ok(10));
        // Replayed grant: refused, and the spent token stays spent.
        assert_eq!(
            table.accept(&grant, &GENESIS, 2, &committee),
            Err(SessionError::Replayed)
        );
        assert_eq!(
            table.check(requester, i1, &t1, 2, &committee),
            Err(SessionError::BadToken)
        );
        // Unknown requester; a full table.
        assert_eq!(
            table.check(&keys[2].0, 1, &t1, 2, &committee),
            Err(SessionError::NoSession)
        );
        let other_chain = SessionChain::new([8; 32], 10);
        let other = SessionGrant::sign(&keys[2].1, &GENESIS, keys[2].0, server, &other_chain, 900);
        assert_eq!(
            table.accept(&other, &GENESIS, 2, &committee),
            Err(SessionError::Full)
        );
        // A fresh grant by the same requester replaces its session.
        let mut chain2 = SessionChain::new([7; 32], 10);
        let grant2 = SessionGrant::sign(key, &GENESIS, *requester, server, &chain2, 2_000);
        table.accept(&grant2, &GENESIS, 3, &committee).unwrap();
        let (j1, u1) = chain2.next_token().unwrap();
        assert_eq!(table.check(requester, j1, &u1, 4, &committee), Ok(10));
        // Lifetime cap.
        let far = SessionGrant::sign(
            key,
            &GENESIS,
            *requester,
            server,
            &SessionChain::new([6; 32], 10),
            MAX_SESSION_LIFETIME_MS + 10,
        );
        assert_eq!(
            table.accept(&far, &GENESIS, 5, &committee),
            Err(SessionError::LifetimeTooLong)
        );
        // Once a grant has expired its head is forgotten, and the grant is
        // refused as expired.
        table.purge_expired(1_001);
        assert!(!table.accepted_heads.contains_key(&grant.head));
        assert_eq!(
            table.accept(&grant, &GENESIS, 1_001, &committee),
            Err(SessionError::Expired)
        );
    }

    /// Phase 3 (`enable_mldsa_repair_ping`, review 2 S3): a grant is
    /// verified only from an address where its requester answered a repair
    /// ping. Otherwise it is refused unverified and the server sends an
    /// ML-DSA ping; the requester answers with its pong and the grant,
    /// which is then accepted. An Ed25519 pong lets grants in as well.
    #[test]
    fn grants_need_a_pong_from_their_address() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5, 5]);
        let (other, other_key) = keys.pop().unwrap();
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let (server_key, requester_key) = (Arc::new(server_key), Arc::new(requester_key));
        let config = |identity, key: Option<Arc<MlDsaIdentityKeypair>>| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key,
            committee: committee.clone(),
        };
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(requester, Some(requester_key.clone()))));
        client.set_ping_gating(true);
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(server, Some(server_key.clone()))));
        serving.set_ping_gating(true);
        let client_addr: SocketAddr = "10.0.0.1:9000".parse().unwrap();
        let server_addr: SocketAddr = "10.0.0.2:8008".parse().unwrap();
        let mut tokens = (0u8..).map(|i| [i; 32]);
        let mut token = || tokens.next().unwrap();
        let packets = |bytes: &[u8]| {
            let packets = fragment::fragment(bytes, fragment::PACKET_MTU).unwrap();
            assert!(packets.iter().all(|p| p.len() <= 1_232));
            packets
        };

        // The first grant: refused unverified, and an ML-DSA ping goes out.
        let w = client.wrap_request(&server, vec![1; 100], 1_000, || [1; 32]);
        for f in packets(&w.grant.unwrap()) {
            assert!(serving.on_packet_from(client_addr, &f, 1_000, &mut token));
        }
        assert_eq!(serving.num_grants_not_ponged.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 0);
        let outbox = serving.take_outbox();
        assert_eq!(outbox.len(), 3);
        assert!(
            outbox
                .iter()
                .all(|(to, p)| *to == client_addr && p.len() <= 1_232)
        );
        assert_eq!(serving.num_pings_sent.load(Ordering::Relaxed), 1);
        // No session yet: the token does not authenticate.
        let (index, token_1, _) = unwrap_request(&w.packet).unwrap();
        assert!(!serving.authenticate(&requester, Some((index, token_1)), 1_000));
        // Not pinged again within the interval.
        let resend = client.requester.lock().unwrap().sessions[&server]
            .grant
            .clone();
        for f in packets(&resend) {
            serving.on_packet_from(client_addr, &f, 1_500, &mut token);
        }
        assert!(serving.take_outbox().is_empty());

        // The requester answers: the pong and its grant (6 packets).
        let mut reply = vec![];
        for (_, f) in &outbox {
            reply = client.on_requester_packet(server_addr, f, 1_100);
        }
        assert_eq!(reply.len(), 6);
        assert!(reply.iter().all(|p| p.len() <= 1_232));
        assert_eq!(client.num_pongs_sent.load(Ordering::Relaxed), 1);
        // From another address the pong matches no ping.
        let other_addr: SocketAddr = "10.0.0.3:9000".parse().unwrap();
        for f in &reply[..3] {
            serving.on_packet_from(other_addr, f, 1_200, &mut token);
        }
        assert_eq!(serving.num_pongs_refused.load(Ordering::Relaxed), 1);
        for f in &reply {
            serving.on_packet_from(client_addr, f, 1_200, &mut token);
        }
        assert_eq!(serving.num_pongs_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        // The session works: the next token authenticates.
        let w = client.wrap_request(&server, vec![2; 100], 1_300, || [1; 32]);
        let (index, token_2, _) = unwrap_request(&w.packet).unwrap();
        assert!(serving.authenticate(&requester, Some((index, token_2)), 1_300));

        // A ping not for this requester, or from a server it has no session
        // with, is not answered (and costs no verification).
        let stray = RepairPing::sign(&server_key, &GENESIS, server, other, [9; 32], 1_300);
        let foreign = RepairPing::sign(&other_key, &GENESIS, other, requester, [9; 32], 1_300);
        for ping in [stray, foreign] {
            for f in packets(&ping.encode()) {
                assert!(
                    client
                        .on_requester_packet(server_addr, &f, 1_300)
                        .is_empty()
                );
            }
        }
        // A ping signed by another key is refused after verification.
        let forged = RepairPing::sign(&other_key, &GENESIS, server, requester, [9; 32], 1_300);
        for f in packets(&forged.encode()) {
            assert!(
                client
                    .on_requester_packet(server_addr, &f, 1_300)
                    .is_empty()
            );
        }
        assert_eq!(client.num_pings_refused.load(Ordering::Relaxed), 3);

        // A pong signed by another key: refused, the address stays unponged.
        let fresh = MlDsaRepairSessions::default();
        fresh.set(Some(config(server, Some(server_key.clone()))));
        fresh.set_ping_gating(true);
        let grant = client.requester.lock().unwrap().sessions[&server]
            .grant
            .clone();
        for f in packets(&grant) {
            fresh.on_packet_from(client_addr, &f, 2_000, &mut token);
        }
        let ping_packets = fresh.take_outbox();
        let mut ping = None;
        let mut reassembler = Reassembler::new(2);
        for (_, f) in &ping_packets {
            ping = reassembler.insert(f).unwrap().or(ping);
        }
        let ping = RepairPing::decode(&ping.unwrap()).unwrap();
        let forged = RepairPong::sign(&other_key, &GENESIS, &ping);
        for f in packets(&forged.encode()) {
            fresh.on_packet_from(client_addr, &f, 2_100, &mut token);
        }
        assert_eq!(fresh.num_pongs_refused.load(Ordering::Relaxed), 1);
        for f in packets(&grant) {
            fresh.on_packet_from(client_addr, &f, 2_200, &mut token);
        }
        assert_eq!(fresh.num_grants_accepted.load(Ordering::Relaxed), 0);
        // A late (timed-out) pong: unmatched.
        let late = RepairPong::sign(&requester_key, &GENESIS, &ping);
        for f in packets(&late.encode()) {
            fresh.on_packet_from(client_addr, &f, 2_000 + PING_TIMEOUT_MS + 1, &mut token);
        }
        assert_eq!(fresh.num_pongs_accepted.load(Ordering::Relaxed), 0);

        // The upstream (Ed25519) pong lets grants in from its address only.
        let upstream = MlDsaRepairSessions::default();
        upstream.set(Some(config(server, None)));
        upstream.set_ping_gating(true);
        upstream.record_pong(&requester, client_addr.ip(), 3_000);
        for f in packets(&grant) {
            upstream.on_packet_from(other_addr, &f, 3_000, &mut token);
        }
        assert_eq!(upstream.num_grants_not_ponged.load(Ordering::Relaxed), 1);
        // A server without an anchored key cannot ping.
        assert!(upstream.take_outbox().is_empty());
        for f in packets(&grant) {
            upstream.on_packet_from(client_addr, &f, 3_000, &mut token);
        }
        assert_eq!(upstream.num_grants_accepted.load(Ordering::Relaxed), 1);
        // The pong expires.
        let expired = MlDsaRepairSessions::default();
        expired.set(Some(config(server, None)));
        expired.set_ping_gating(true);
        expired.record_pong(&requester, client_addr.ip(), 0);
        let server_sessions = expired.server.lock().unwrap();
        assert!(server_sessions.is_ponged(
            &requester,
            client_addr.ip(),
            PONG_LIFETIME_MS - 1,
            false
        ));
        assert!(!server_sessions.is_ponged(&requester, client_addr.ip(), PONG_LIFETIME_MS, false));
    }

    /// SIGAUDIT GD10: under `require_mldsa_repair_pong` an anchored server
    /// ignores an anchored requester's Ed25519 pong (an unanchored one's
    /// still counts); only the ML-DSA pong opens its address. Without an
    /// anchored server key, or without ping gating, nothing changes.
    #[test]
    fn ed25519_pongs_of_anchored_requesters_are_refused() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let (server_key, requester_key) = (Arc::new(server_key), Arc::new(requester_key));
        let config = |identity, key: Option<Arc<MlDsaIdentityKeypair>>| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key,
            committee: committee.clone(),
        };
        let unanchored = Pubkey::new_unique();
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let client_addr = SocketAddr::new(ip, 9000);
        let server_addr: SocketAddr = "10.0.0.2:8008".parse().unwrap();

        // Off, or no anchored server key, or no ping gating: unchanged.
        for (refuse, key, gating) in [
            (false, Some(server_key.clone()), true),
            (true, None, true),
            (true, Some(server_key.clone()), false),
        ] {
            let serving = MlDsaRepairSessions::default();
            serving.set(Some(config(server, key)));
            serving.set_ping_gating(gating);
            serving.set_refuse_ed25519_pong(refuse);
            assert!(!serving.refuses_ed25519_pong(&requester));
            serving.record_pong(&requester, ip, 1_000);
            assert!(serving.is_ponged(&requester, ip, 1_000));
        }

        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(server, Some(server_key.clone()))));
        serving.set_ping_gating(true);
        // A pong recorded before the gate is forgotten when it switches on.
        serving.record_pong(&requester, ip, 500);
        serving.set_refuse_ed25519_pong(true);
        assert!(!serving.is_ponged(&requester, ip, 1_000));
        assert!(serving.refuses_ed25519_pong(&requester));
        assert!(!serving.refuses_ed25519_pong(&unanchored));
        serving.record_pong(&requester, ip, 1_000);
        assert!(!serving.is_ponged(&requester, ip, 1_000));
        assert_eq!(serving.num_ed25519_pongs_refused.load(Ordering::Relaxed), 1);
        // S8: a non-member's pong is not recorded (its grants are never
        // verified); it cannot push members' pongs out.
        serving.record_pong(&unanchored, ip, 1_000);
        assert!(!serving.is_ponged(&unanchored, ip, 1_000));

        // The ML-DSA ping/pong opens the address, and the session.
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(requester, Some(requester_key))));
        client.set_ping_gating(true);
        let mut tokens = (0u8..).map(|i| [i; 32]);
        let mut token = || tokens.next().unwrap();
        let w = client.wrap_request(&server, vec![1; 100], 1_000, || [1; 32]);
        for f in fragment::fragment(&w.grant.unwrap(), fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(client_addr, &f, 1_000, &mut token);
        }
        let mut reply = vec![];
        for (_, f) in serving.take_outbox() {
            reply = client.on_requester_packet(server_addr, &f, 1_100);
        }
        for f in &reply {
            serving.on_packet_from(client_addr, f, 1_200, &mut token);
        }
        assert_eq!(serving.num_pongs_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        assert!(serving.is_ponged(&requester, ip, 1_200));
        let w = client.wrap_request(&server, vec![2; 100], 1_300, || [1; 32]);
        let (index, token_2, _) = unwrap_request(&w.packet).unwrap();
        assert!(serving.authenticate(&requester, Some((index, token_2)), 1_300));
    }

    /// S9: first contact under ping gating. The server refuses the grant
    /// unponged and pings; meanwhile the requester has sent
    /// `MAX_TOKEN_GAP` or more requests. Answering the ping, it drops that
    /// session and sends the pong alone (the server would start the old
    /// session at index 0 and refuse every later token); the next request
    /// carries a new grant, which the server accepts, and its token
    /// authenticates.
    #[test]
    fn s9_stale_session_is_dropped_when_answering_a_ping() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let config = |identity, key: MlDsaIdentityKeypair| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key: Some(Arc::new(key)),
            committee: committee.clone(),
        };
        let client_addr: SocketAddr = "10.0.0.1:9000".parse().unwrap();
        let server_addr: SocketAddr = "10.0.0.2:8008".parse().unwrap();
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(server, server_key)));
        serving.set_ping_gating(true);
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(requester, requester_key)));
        client.set_ping_gating(true);
        let mut tokens = (0u8..).map(|i| [i; 32]);
        let mut token = || tokens.next().unwrap();
        let w = client.wrap_request(&server, vec![1; 100], 1_000, || [1; 32]);
        for f in fragment::fragment(&w.grant.unwrap(), fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(client_addr, &f, 1_000, &mut token);
        }
        assert_eq!(serving.num_grants_not_ponged.load(Ordering::Relaxed), 1);
        // MAX_TOKEN_GAP more requests (the grant resend among them is lost).
        for _ in 0..MAX_TOKEN_GAP {
            client.wrap_request(&server, vec![1; 100], 1_050, || [1; 32]);
        }
        let mut reply = vec![];
        for (_, f) in serving.take_outbox() {
            reply.extend(client.on_requester_packet(server_addr, &f, 1_100));
        }
        for f in &reply {
            serving.on_packet_from(client_addr, f, 1_200, &mut token);
        }
        assert_eq!(serving.num_pongs_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 0);
        // The next request starts a new session; its grant is accepted.
        let w = client.wrap_request(&server, vec![2; 100], 1_300, || [2; 32]);
        for f in fragment::fragment(&w.grant.unwrap(), fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(client_addr, &f, 1_300, &mut token);
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        let (index, token_1, _) = unwrap_request(&w.packet).unwrap();
        assert_eq!(index, 1);
        assert!(serving.authenticate(&requester, Some((index, token_1)), 1_300));
    }

    /// S12: under GD10, an Ed25519 pong recorded while GD10 did not apply
    /// to the requester (here: this server's key was not anchored yet) does
    /// not count once it does: its address check is the ML-DSA pong, and
    /// its grants are answered with an ML-DSA ping.
    #[test]
    fn s12_earlier_ed25519_pong_does_not_count_once_refused() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let server_key = Arc::new(server_key);
        let config = |key: Option<Arc<MlDsaIdentityKeypair>>| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key,
            committee: committee.clone(),
        };
        let client_addr: SocketAddr = "10.0.0.1:9000".parse().unwrap();
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(None)));
        serving.set_ping_gating(true);
        serving.set_refuse_ed25519_pong(true);
        // This server's key not anchored yet: the Ed25519 pong counts.
        assert!(!serving.refuses_ed25519_pong(&requester));
        serving.record_pong(&requester, client_addr.ip(), 1_000);
        assert!(serving.is_ponged(&requester, client_addr.ip(), 1_000));
        // Anchored now: only an ML-DSA pong counts.
        serving.set(Some(config(Some(server_key.clone()))));
        assert!(serving.refuses_ed25519_pong(&requester));
        assert!(!serving.is_ponged(&requester, client_addr.ip(), 1_100));
        let client = MlDsaRepairSessions::default();
        client.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: requester,
            key: Some(Arc::new(requester_key)),
            committee,
        }));
        client.set_ping_gating(true);
        let mut tokens = (0u8..).map(|i| [i; 32]);
        let mut token = || tokens.next().unwrap();
        let w = client.wrap_request(&server, vec![1; 100], 1_100, || [1; 32]);
        for f in fragment::fragment(&w.grant.unwrap(), fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(client_addr, &f, 1_100, &mut token);
        }
        assert_eq!(serving.num_grants_not_ponged.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 0);
        assert!(!serving.take_outbox().is_empty());
    }

    /// MF-2: a staked requester anchored on chain whose gossip binding has
    /// not arrived at this server (fresh node, lost bindings file, a forger
    /// delaying the binding chunks) keeps no stake without a session token
    /// (it cannot have one: its grants cannot be verified), so a forger
    /// presenting its Ed25519 identity gets no repair priority. Its
    /// Ed25519 pong still counts (it is served as unstaked, not refused),
    /// and once the binding arrives it is the ordinary anchored case.
    #[test]
    fn mf2_unknown_binding_requester_gets_no_stake() {
        use crate::committee::tests::anchored_cache;
        let key = |seed: u8| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let (server, requester, unanchored) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (server_key, requester_key) = (key(1), key(2));
        let serving = |bound: bool| {
            let cache = anchored_cache(&[
                (server, &server_key, true),
                (requester, &requester_key, bound),
            ]);
            let sessions = MlDsaRepairSessions::default();
            sessions.set(Some(PeerAttestationConfig {
                genesis_hash: GENESIS,
                identity: server,
                key: Some(Arc::new(key(1))),
                committee: Committee::from_identity_cache(
                    [(server, 10), (requester, 10), (unanchored, 10)],
                    &cache,
                ),
            }));
            sessions.set_ping_gating(true);
            sessions.set_refuse_ed25519_pong(true);
            sessions
        };
        // The requester's binding is unknown here: no stake without a token.
        let unknown = serving(false);
        assert!(!unknown.authenticate(&requester, None, 1_000));
        assert!(!unknown.authenticate(&requester, Some((0, [7; 32])), 1_000));
        // Unanchored requesters are unchanged.
        assert!(unknown.authenticate(&unanchored, None, 1_000));
        // Its Ed25519 pong still counts (no ML-DSA pong is possible yet).
        assert!(!unknown.refuses_ed25519_pong(&requester));
        // Binding known: the ordinary anchored case.
        let known = serving(true);
        assert!(!known.authenticate(&requester, None, 1_000));
        assert!(known.refuses_ed25519_pong(&requester));
        assert!(known.authenticate(&unanchored, None, 1_000));
    }

    /// MF-2 review M2: a requester staked only in another epoch whose key
    /// is held here (a peer key for QUIC and Votor, not a member) keeps no
    /// repair stake and its Ed25519 pong still counts: repair grants and
    /// ML-DSA pongs are checked against members only, so refusing its
    /// Ed25519 pong would leave it unserved.
    #[test]
    fn mf2_other_epoch_requester_is_repaired_as_unstaked() {
        use crate::committee::tests::anchored_cache;
        let key = |seed: u8| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let (server, requester) = (Pubkey::new_unique(), Pubkey::new_unique());
        let (server_key, requester_key) = (key(1), key(2));
        let cache = anchored_cache(&[
            (server, &server_key, true),
            (requester, &requester_key, true),
        ]);
        let mut committee = Committee::from_identity_cache([(server, 10)], &cache);
        committee.record_other_epoch([(requester, 10)], &cache, &[]);
        let config = PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key: Some(Arc::new(key(1))),
            committee,
        };
        assert!(config.expects(&requester) && config.knows_key(&requester));
        assert!(!config.is_member(&requester));
        let sessions = MlDsaRepairSessions::default();
        sessions.set(Some(config));
        sessions.set_ping_gating(true);
        sessions.set_refuse_ed25519_pong(true);
        assert!(!sessions.authenticate(&requester, None, 1_000));
        assert!(!sessions.refuses_ed25519_pong(&requester));
    }

    /// External audit L7: grants naming several anchored requesters, from
    /// many ports of one address with no round trip, get at most
    /// `MAX_GENERAL_PINGS_PER_ADDRESS_PER_SECOND` pings sent to that address
    /// per second; another address still gets its ping, and the next second
    /// the first one does again.
    #[test]
    fn grant_pings_per_address_are_capped() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5, 5, 5, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let forger = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[99; 32]).unwrap();
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key: Some(Arc::new(server_key)),
            committee,
        }));
        serving.set_ping_gating(true);
        let mut token = || [5; 32];
        let target = IpAddr::from([192, 0, 2, 7]);
        let mut send = |requester: Pubkey, source: SocketAddr, now_ms: u64| {
            let chain = SessionChain::new([source.port() as u8; 32], 10);
            let grant =
                SessionGrant::sign(&forger, &GENESIS, requester, server, &chain, 60_000).encode();
            for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(source, &f, now_ms, &mut token);
            }
            serving.num_pings_sent.load(Ordering::Relaxed)
        };
        let mut pings = 0;
        for (i, (requester, _)) in keys.iter().enumerate() {
            for port in 0..4u16 {
                let source = SocketAddr::new(target, 1_000 + 10 * i as u16 + port);
                pings = send(*requester, source, 5_000);
            }
        }
        assert_eq!(pings, u64::from(MAX_GENERAL_PINGS_PER_ADDRESS_PER_SECOND));
        let other = SocketAddr::new(IpAddr::from([192, 0, 2, 8]), 1_000);
        assert_eq!(send(keys[0].0, other, 5_000), pings + 1);
        let next_second = SocketAddr::new(target, 2_000);
        assert_eq!(send(keys[0].0, next_second, 6_000), pings + 2);
        let outbox = serving.take_outbox();
        assert_eq!(
            outbox
                .iter()
                .map(|(addr, _)| *addr)
                .collect::<std::collections::HashSet<_>>()
                .iter()
                .filter(|addr| addr.ip() == target)
                .count(),
            MAX_GENERAL_PINGS_PER_ADDRESS_PER_SECOND as usize + 1
        );
    }

    /// Review 2 S3, with ping gating: a flood of forged grants naming an
    /// anchored requester from spoofed sources costs no grant verification,
    /// and the pings it triggers are bounded by the per-second ping budget,
    /// which leaves the grant budget to ponged requesters (review 3 S3).
    #[test]
    fn grant_flood_with_ping_gating_is_bounded() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let forger = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[99; 32]).unwrap();
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key: Some(Arc::new(server_key)),
            committee,
        }));
        serving.set_ping_gating(true);
        let mut token = || [5; 32];
        for i in 0..1_000u32 {
            let chain = SessionChain::new([(i % 251) as u8; 32], 10);
            let grant =
                SessionGrant::sign(&forger, &GENESIS, requester, server, &chain, 10_000).encode();
            let source = SocketAddr::new(IpAddr::from((i + 1).to_be_bytes()), 1);
            for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(source, &f, 5_000, &mut token);
            }
        }
        assert_eq!(serving.num_grants_not_ponged.load(Ordering::Relaxed), 1_000);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 0);
        assert_eq!(serving.num_grants_refused.load(Ordering::Relaxed), 0);
        let pings = serving.num_pings_sent.load(Ordering::Relaxed);
        assert!(pings > 0 && pings <= u64::from(MAX_PINGS_PER_SECOND));
        assert!(serving.take_outbox().len() <= MAX_OUTBOX_PACKETS);
        // Review 3 S3: the same second, the flood continues and an honest
        // requester whose address answered a ping still gets its grant
        // verified and accepted: pings have a budget of their own.
        let honest_source = SocketAddr::new(IpAddr::from([10, 0, 0, 1]), 8_000);
        serving.record_pong(&requester, honest_source.ip(), 5_000);
        for i in 1_000..1_200u32 {
            let chain = SessionChain::new([(i % 251) as u8; 32], 10);
            let grant =
                SessionGrant::sign(&forger, &GENESIS, requester, server, &chain, 10_000).encode();
            let source = SocketAddr::new(IpAddr::from((i + 1).to_be_bytes()), 1);
            for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(source, &f, 5_100, &mut token);
            }
        }
        let chain = SessionChain::new([7; 32], 10);
        let grant = SessionGrant::sign(&requester_key, &GENESIS, requester, server, &chain, 10_000)
            .encode();
        for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(honest_source, &f, 5_200, &mut token);
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_over_budget.load(Ordering::Relaxed), 0);
    }

    /// Review 16 M2, Review 18 M1: with `require_mldsa_repair_pong`, a flood
    /// of forged grants from spoofed sources, also naming members with round
    /// trips from their own addresses, uses up the general ping budget and
    /// nothing else. An honest anchored requester whose Ed25519 pong came
    /// back shows its pong hash as a cookie from its grant socket, gets its
    /// ML-DSA ping from the cookie budget, answers it, gets its grant
    /// accepted and its tokens authenticate. Forged cookies spend nothing.
    #[test]
    fn grant_flood_under_required_pong_spares_round_trip_addresses() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5, 5, 5, 5, 5, 5, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let others: Vec<Pubkey> = keys.iter().map(|(identity, _)| *identity).collect();
        let forger = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[99; 32]).unwrap();
        let requester_key = Arc::new(requester_key);
        let config = |identity, key| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key: Some(key),
            committee: committee.clone(),
        };
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(server, Arc::new(server_key))));
        serving.set_ping_gating(true);
        serving.set_refuse_ed25519_pong(true);
        assert!(serving.refuses_ed25519_pong(&requester));
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(requester, requester_key.clone())));
        client.set_ping_gating(true);
        client.set_refuse_ed25519_pong(true);
        let mut tokens = (0u32..).map(|i| {
            let mut token = [0; 32];
            token[..4].copy_from_slice(&i.to_le_bytes());
            token
        });
        let mut token = || tokens.next().unwrap();
        let flood = |serving: &MlDsaRepairSessions,
                     token: &mut dyn FnMut() -> [u8; 32],
                     range: std::ops::Range<u32>,
                     now_ms| {
            for i in range {
                let chain = SessionChain::new([(i % 251) as u8; 32], 10);
                let grant =
                    SessionGrant::sign(&forger, &GENESIS, requester, server, &chain, 60_000)
                        .encode();
                let source = SocketAddr::new(IpAddr::from((i + 1).to_be_bytes()), 1);
                for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                    serving.on_packet_from(source, &f, now_ms, token);
                }
                // The budget, not the outbox, is what runs out.
                serving.take_outbox();
            }
        };
        flood(&serving, &mut token, 0..1_000, 5_000);
        assert_eq!(
            serving.num_pings_sent.load(Ordering::Relaxed),
            u64::from(MAX_PINGS_PER_SECOND)
        );
        serving.take_outbox();

        // Without a round trip the honest requester is not pinged.
        let honest: SocketAddr = "10.9.0.1:8000".parse().unwrap();
        let server_addr: SocketAddr = "10.9.0.2:8008".parse().unwrap();
        let w = client.wrap_request(&server, vec![1; 100], 5_100, || [1; 32]);
        let grant = w.grant.unwrap();
        for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(honest, &f, 5_100, &mut token);
        }
        assert!(serving.take_outbox().is_empty());

        // Its Ed25519 pong (verified by the caller): a round trip, not a
        // pong, whose hash is a cookie. Review 18 M1: the round trip alone
        // spends no budget.
        let pong_hash = [42u8; 32];
        serving.record_round_trip(&requester, honest.ip(), pong_hash, 5_200);
        assert!(!serving.is_ponged(&requester, honest.ip(), 5_200));
        assert!(serving.take_outbox().is_empty());

        // Review 18 M1, the probe: the other members have round trips at
        // their own addresses. During the flood, 120 forged grants naming
        // them from those addresses on any ports get no ping at all.
        let at = 5_300 + PING_INTERVAL_MS;
        flood(&serving, &mut token, 1_000..1_200, at);
        let sent = serving.num_pings_sent.load(Ordering::Relaxed);
        for (i, other) in others.iter().enumerate() {
            let address = IpAddr::from([10, 8, 0, i as u8 + 1]);
            serving.record_round_trip(other, address, [i as u8; 32], at);
            let chain = SessionChain::new([i as u8 + 100; 32], 10);
            let forged =
                SessionGrant::sign(&forger, &GENESIS, *other, server, &chain, 60_000).encode();
            let fragments = fragment::fragment(&forged, fragment::PACKET_MTU).unwrap();
            for port in 1..=20u16 {
                for f in &fragments {
                    serving.on_packet_from(SocketAddr::new(address, port), f, at + 10, &mut token);
                }
            }
        }
        assert_eq!(serving.num_pings_sent.load(Ordering::Relaxed), sent);
        // Forged cookies (the hash is never sent to the spoofer) are refused
        // before any budget.
        for port in 1..=50u16 {
            let mut cookie = [0xee; 32];
            cookie[0] = port as u8;
            let forged = RepairCookie {
                requester,
                server,
                cookie,
            }
            .encode();
            for f in fragment::fragment(&forged, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(SocketAddr::new(honest.ip(), port), &f, at + 20, &mut token);
            }
        }
        // Review 19 S1: unmatched cookies wait for the end of the listen
        // iteration, then are refused.
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 0);
        serving.recheck_cookies(at + 20, &mut token);
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 50);
        assert_eq!(serving.num_pings_sent.load(Ordering::Relaxed), sent);
        // Review 19 M1: the requester answered the server's Ed25519 ping;
        // with a session, the cookie for that pong is to be sent at once,
        // not kept. A replayed ping of the server (a token it issued to
        // someone else) right after makes a second cookie, which displaces
        // nothing: both are sent, the replayed one first, in one iteration.
        let cookie = client.on_ed25519_pong(&server, pong_hash, at + 30).unwrap();
        let replayed = client
            .on_ed25519_pong(&server, [0x55; 32], at + 30)
            .unwrap();
        // Both are kept, but not resent right behind their pongs (Review 23
        // S1: the first sent cookie starts the list's 2 s interval; the
        // server spends the real one, so a copy would only be refused).
        // After that, both go, whatever pongs come in (Review 21 S1).
        assert!(client.take_cookie_packets(&server, at + 30).is_empty());
        assert!(client.take_cookie_packets(&server, at + 31).is_empty());
        serving.on_packet_from(honest, &replayed, at + 30, &mut token);
        serving.on_packet_from(honest, &cookie, at + 30, &mut token);
        assert_eq!(serving.num_cookies_accepted.load(Ordering::Relaxed), 1);
        serving.recheck_cookies(at + 30, &mut token);
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 51);
        let outbox = serving.take_outbox();
        assert!(!outbox.is_empty() && outbox.iter().all(|(to, _)| *to == honest));
        // The cookie is spent: a copy is refused.
        serving.on_packet_from(honest, &cookie, at + 40, &mut token);
        // From another address it never matched.
        let elsewhere = SocketAddr::new(IpAddr::from([10, 9, 9, 9]), 8_000);
        serving.on_packet_from(elsewhere, &cookie, at + 40, &mut token);
        serving.recheck_cookies(at + 40, &mut token);
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 53);
        assert_eq!(serving.num_cookies_accepted.load(Ordering::Relaxed), 1);
        let mut reply = vec![];
        for (_, f) in &outbox {
            reply = client.on_requester_packet(server_addr, f, 5_500 + PING_INTERVAL_MS);
        }
        for f in &reply {
            serving.on_packet_from(honest, f, 5_600 + PING_INTERVAL_MS, &mut token);
        }
        assert_eq!(serving.num_pongs_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        assert!(serving.is_ponged(&requester, honest.ip(), 5_600 + PING_INTERVAL_MS));
        let w = client.wrap_request(&server, vec![2; 100], 5_700 + PING_INTERVAL_MS, || [1; 32]);
        let (index, token_2, _) = unwrap_request(&w.packet).unwrap();
        assert!(serving.authenticate(&requester, Some((index, token_2)), 5_700 + PING_INTERVAL_MS));

        // Review 16 S12: a later verified grant from the ponged address
        // extends the pong past its first expiry.
        let ponged_at = 5_600 + PING_INTERVAL_MS;
        let renew_at = ponged_at + PONG_LIFETIME_MS - 1_000;
        let chain = SessionChain::new([8; 32], 10);
        let renewal = SessionGrant::sign(
            &requester_key,
            &GENESIS,
            requester,
            server,
            &chain,
            renew_at + 60_000,
        )
        .encode();
        for f in fragment::fragment(&renewal, fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(honest, &f, renew_at, &mut token);
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 2);
        assert!(serving.is_ponged(
            &requester,
            honest.ip(),
            ponged_at + PONG_LIFETIME_MS + 1_000
        ));

        // Review 17 M1: the round trip is the requester's, not the
        // address's. Grants naming six other members from the requester's
        // validated addresses (the honest one included), with the general
        // budget spent, get no ping at all.
        let shared: SocketAddr = "10.9.0.3:8000".parse().unwrap();
        serving.record_round_trip(&requester, shared.ip(), [43; 32], 20_000);
        flood(&serving, &mut token, 2_000..3_000, 20_000);
        let sent = serving.num_pings_sent.load(Ordering::Relaxed);
        for (i, other) in others.iter().enumerate() {
            let chain = SessionChain::new([i as u8; 32], 10);
            let grant =
                SessionGrant::sign(&forger, &GENESIS, *other, server, &chain, 60_000).encode();
            for source in [shared, honest] {
                for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                    serving.on_packet_from(source, &f, 20_100, &mut token);
                }
            }
        }
        assert_eq!(others.len(), 6);
        assert_eq!(serving.num_pings_sent.load(Ordering::Relaxed), sent);
        // Review 18 M1: grants naming the requester from an address it has a
        // round trip at, but not from the socket of its ML-DSA pong, get no
        // validated ping either (the general budget is spent).
        flood(&serving, &mut token, 3_000..4_000, 21_000);
        serving.take_outbox();
        let sent = serving.num_pings_sent.load(Ordering::Relaxed);
        for port in 1..=6u16 {
            let source = SocketAddr::new(shared.ip(), port);
            for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(source, &f, 21_100, &mut token);
            }
        }
        assert_eq!(serving.num_pings_sent.load(Ordering::Relaxed), sent);
        serving.take_outbox();

        // Review 17 M1, second way in: forged grants naming the ponged
        // requester from its address but not from the socket that answered
        // the ML-DSA ping are not verified (they go to the ping path), so
        // the honest renewal is verified in the same second. (S11: after
        // the previous renewal, so the new grant expires after it.)
        let at = renew_at + 30_000;
        assert!(serving.is_ponged(&requester, honest.ip(), at));
        let accepted = serving.num_grants_accepted.load(Ordering::Relaxed);
        let over = serving.num_grants_over_budget.load(Ordering::Relaxed);
        let forged_chain = SessionChain::new([77; 32], 10);
        let forged_renewal = SessionGrant::sign(
            &forger,
            &GENESIS,
            requester,
            server,
            &forged_chain,
            at + 60_000,
        )
        .encode();
        for port in 1..=(MAX_GRANT_VERIFICATIONS_PER_SECOND as u16 + 50) {
            let source = SocketAddr::new(honest.ip(), port);
            for f in fragment::fragment(&forged_renewal, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(source, &f, at, &mut token);
            }
        }
        let chain = SessionChain::new([9; 32], 10);
        let renewal = SessionGrant::sign(
            &requester_key,
            &GENESIS,
            requester,
            server,
            &chain,
            at + 60_000,
        )
        .encode();
        for f in fragment::fragment(&renewal, fragment::PACKET_MTU).unwrap() {
            serving.on_packet_from(honest, &f, at, &mut token);
        }
        assert_eq!(
            serving.num_grants_accepted.load(Ordering::Relaxed),
            accepted + 1
        );
        assert_eq!(serving.num_grants_over_budget.load(Ordering::Relaxed), over);
        // From the very socket (the port guessed), forged grants use only
        // the requester's share of verifications.
        let at = at + 1_000;
        for _ in 0..(MAX_GRANT_VERIFICATIONS_PER_REQUESTER_PER_SECOND + 3) {
            for f in fragment::fragment(&forged_renewal, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(honest, &f, at, &mut token);
            }
        }
        assert_eq!(
            serving.num_grants_over_budget.load(Ordering::Relaxed),
            over + 3
        );
    }

    /// Review 3 nit: with the reassembler table full, a new source evicts
    /// the oldest source without a pong, not a ponged requester's partial
    /// grant.
    #[test]
    fn reassembler_eviction_spares_ponged_sources() {
        let mut server = ServerSessions::default();
        let ponged = IpAddr::from([10, 0, 0, 1]);
        let requester = Pubkey::new_unique();
        server.record_pong(requester, ponged, 0);
        let grant = vec![1u8; 2_500];
        let fragments = fragment::fragment(&grant, fragment::PACKET_MTU).unwrap();
        assert!(fragments.len() > 1);
        // The ponged source is the oldest, with a partial grant.
        assert_eq!(server.reassemble(ponged, &fragments[0], 1), None);
        for i in 0..(MAX_GRANT_SOURCES as u32 + 10) {
            let ip = IpAddr::from((0x2000_0000 + i).to_be_bytes());
            assert_eq!(server.reassemble(ip, &fragments[0], 1), None);
        }
        assert_eq!(server.reassemblers.len(), MAX_GRANT_SOURCES);
        assert!(server.reassemblers.contains_key(&ponged));
        // Its grant still completes.
        let mut whole = None;
        for f in &fragments[1..] {
            whole = server.reassemble(ponged, f, 2);
        }
        assert_eq!(whole, Some(grant));
        // Once the pong has expired, it is evicted like any other.
        let expired = PONG_LIFETIME_MS + 1;
        assert_eq!(server.reassemble(ponged, &fragments[0], expired), None);
        for i in 0..(MAX_GRANT_SOURCES as u32) {
            let ip = IpAddr::from((0x3000_0000 + i).to_be_bytes());
            server.reassemble(ip, &fragments[0], expired);
        }
        assert!(!server.reassemblers.contains_key(&ponged));
    }

    /// Wiring: a requester's wrapped requests and grant, as the server sees
    /// them: anchored requesters keep their stake only with valid tokens.
    #[test]
    fn requester_and_server_sessions_over_the_wire() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5, 5]);
        let (other, other_key) = keys.pop().unwrap();
        let (server, _) = keys.pop().unwrap();
        let (requester, key) = keys.pop().unwrap();
        let config = |identity, key: Option<MlDsaIdentityKeypair>| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key: key.map(Arc::new),
            committee: committee.clone(),
        };
        let client = MlDsaRepairSessions::default();
        let serving = MlDsaRepairSessions::default();
        let request = vec![7u8; 180];
        // Gate off: unchanged, and every request keeps its stake.
        let w = client.wrap_request(&server, request.clone(), 0, || [1; 32]);
        assert_eq!(w.packet, request);
        assert!(serving.authenticate(&requester, None, 0));
        client.set(Some(config(requester, Some(key))));
        serving.set(Some(config(server, None)));
        // Anchored requester without a token: unauthenticated.
        assert!(!serving.authenticate(&requester, None, 0));
        // First request: a grant (3 packets of at most 1,232 bytes) and
        // a wrapped request (+39 bytes).
        let w = client.wrap_request(&server, request.clone(), 0, || [1; 32]);
        let grant = w.grant.unwrap();
        assert_eq!(grant.len(), 2530);
        let fragments = fragment::fragment(&grant, fragment::PACKET_MTU).unwrap();
        assert_eq!(fragments.len(), 3);
        assert!(fragments.iter().all(|f| f.len() <= fragment::PACKET_MTU));
        assert_eq!(w.packet.len(), request.len() + TOKEN_ENVELOPE_SIZE);
        let source: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        for f in &fragments {
            assert!(serving.on_packet(source, f, 1));
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        assert!(!serving.on_packet(source, &w.packet, 1));
        let (index, token, inner) = unwrap_request(&w.packet).unwrap();
        assert_eq!(inner, &request[..]);
        assert!(serving.authenticate(&requester, Some((index, token)), 2));
        // A replayed token is spent.
        assert!(!serving.authenticate(&requester, Some((index, token)), 2));
        // Unanchored requesters are not asked.
        assert!(serving.authenticate(&Pubkey::new_unique(), None, 2));
        // Lost grant: the resend at index 32 starts the session there.
        let lost_server = MlDsaRepairSessions::default();
        lost_server.set(Some(config(server, None)));
        let mut last = None;
        for i in 2..=GRANT_RESEND_INDEX {
            let w = client.wrap_request(&server, request.clone(), 3, || [2; 32]);
            if i == GRANT_RESEND_INDEX {
                for f in fragment::fragment(&w.grant.clone().unwrap(), 1_232).unwrap() {
                    lost_server.on_packet(source, &f, 3);
                    serving.on_packet(source, &f, 3);
                }
            } else {
                assert!(w.grant.is_none());
            }
            last = Some(w.packet);
        }
        // The server that had it refused the copy as replayed.
        assert_eq!(serving.num_grants_refused.load(Ordering::Relaxed), 1);
        let (index, token, _) = unwrap_request(last.as_ref().unwrap()).unwrap();
        assert_eq!(index, GRANT_RESEND_INDEX);
        assert!(lost_server.authenticate(&requester, Some((index, token)), 4));
        // A grant signed by another anchored key for this requester: refused.
        let forged = SessionGrant::sign(
            &other_key,
            &GENESIS,
            requester,
            server,
            &SessionChain::new([3; 32], 8),
            10_000,
        );
        for f in fragment::fragment(&forged.encode(), 1_232).unwrap() {
            serving.on_packet(source, &f, 5);
        }
        assert_eq!(serving.num_grants_refused.load(Ordering::Relaxed), 2);
        let _ = other;
        // The session rolls over after REQUESTER_SESSION_LENGTH requests.
        let mut grants = 0;
        for _ in 0..REQUESTER_SESSION_LENGTH {
            if client
                .wrap_request(&server, request.clone(), 6, || [4; 32])
                .grant
                .is_some()
            {
                grants += 1;
            }
        }
        assert_eq!(grants, 2); // the new grant and its resend
        // Decode round trip and malformed envelopes.
        assert_eq!(SessionGrant::decode(&grant).unwrap().encode(), grant);
        assert!(SessionGrant::decode(&grant[..200]).is_none());
        assert!(unwrap_request(&request).is_none());
        assert!(unwrap_request(&w.packet[..TOKEN_ENVELOPE_SIZE]).is_none());
    }

    /// Section 3 item 14: a catching-up node keeps its stake priority: 20,000
    /// requests to one server within 2 s (LIVE30: ~6,000 a second) take 2
    /// grants (plus their resends, refused as replayed before any
    /// verification), none over the server's budget, and every request
    /// keeps the requester's stake. With 1,024 requests a session it took
    /// 20 grants, 10 a second, past the 4 a second per requester.
    #[test]
    fn fast_catch_up_keeps_its_stake() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, _) = keys.pop().unwrap();
        let (requester, key) = keys.pop().unwrap();
        let client = MlDsaRepairSessions::default();
        let serving = MlDsaRepairSessions::default();
        client.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: requester,
            key: Some(Arc::new(key)),
            committee: committee.clone(),
        }));
        serving.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key: None,
            committee,
        }));
        let source: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let request = vec![7u8; 180];
        let mut grants = 0;
        let mut seed = 0u8;
        for i in 0..20_000u64 {
            let now_ms = i / 10;
            let w = client.wrap_request(&server, request.clone(), now_ms, || {
                seed = seed.wrapping_add(1);
                [seed; 32]
            });
            if let Some(grant) = w.grant {
                grants += 1;
                for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                    assert!(serving.on_packet(source, &f, now_ms));
                }
            }
            let (index, token, _) = unwrap_request(&w.packet).unwrap();
            assert!(
                serving.authenticate(&requester, Some((index, token)), now_ms),
                "{i}"
            );
        }
        assert_eq!(grants, 4);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 2);
        assert_eq!(serving.num_grants_over_budget.load(Ordering::Relaxed), 0);
        assert_eq!(serving.num_tokens_accepted.load(Ordering::Relaxed), 20_000);
        assert_eq!(
            serving.num_requests_unauthenticated.load(Ordering::Relaxed),
            0
        );
    }

    /// Section 3 item 14: a session is renewed after
    /// `REQUESTER_SESSION_MAX_AGE_MS`, so a session the server no longer
    /// follows (here 100 requests lost in a row, past the 64-token gap)
    /// costs at most that long of requests served as unstaked.
    #[test]
    fn sessions_are_renewed_after_their_age() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, _) = keys.pop().unwrap();
        let (requester, key) = keys.pop().unwrap();
        let client = MlDsaRepairSessions::default();
        let serving = MlDsaRepairSessions::default();
        client.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: requester,
            key: Some(Arc::new(key)),
            committee: committee.clone(),
        }));
        serving.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key: None,
            committee,
        }));
        let source: IpAddr = std::net::Ipv4Addr::LOCALHOST.into();
        let request = vec![7u8; 180];
        let mut seed = 0u8;
        // (grant sent, keeps its stake) of a request delivered at `now_ms`.
        let mut send = |now_ms: u64, delivered: bool| {
            let w = client.wrap_request(&server, request.clone(), now_ms, || {
                seed = seed.wrapping_add(1);
                [seed; 32]
            });
            let grant = w.grant.is_some();
            if !delivered {
                return (grant, false);
            }
            for f in w
                .grant
                .iter()
                .flat_map(|grant| fragment::fragment(grant, fragment::PACKET_MTU).unwrap())
            {
                serving.on_packet(source, &f, now_ms);
            }
            let (index, token, _) = unwrap_request(&w.packet).unwrap();
            (
                grant,
                serving.authenticate(&requester, Some((index, token)), now_ms),
            )
        };
        assert_eq!(send(0, true), (true, true));
        // 100 lost (the resend at 32 with them): the server no longer
        // follows the session.
        for _ in 0..100 {
            send(1, false);
        }
        assert_eq!(send(2, true), (false, false));
        assert_eq!(send(REQUESTER_SESSION_MAX_AGE_MS - 1, true), (false, false));
        // Renewed after its age: a new grant, and the stake back.
        assert_eq!(send(REQUESTER_SESSION_MAX_AGE_MS, true), (true, true));
        assert_eq!(send(REQUESTER_SESSION_MAX_AGE_MS + 1, true), (false, true));
    }

    /// Review 2 S3: a flood of forged grants (another ML-DSA key in the
    /// name of a real anchored requester, from spoofed sources) costs at
    /// most the per-second verification budget; past it, grants are
    /// refused unverified, the honest one included, until the next second.
    /// Reassemblers are evicted oldest first.
    #[test]
    fn grant_flood_is_bounded() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, _) = keys.pop().unwrap();
        let (requester, key) = keys.pop().unwrap();
        let forger = MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[66; 32]).unwrap();
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: server,
            key: None,
            committee,
        }));
        let grant_packets = |key: &MlDsaIdentityKeypair, seed: u8| {
            let chain = SessionChain::new([seed; 32], 16);
            let grant = SessionGrant::sign(key, &GENESIS, requester, server, &chain, 60_000);
            fragment::fragment(&grant.encode(), fragment::PACKET_MTU).unwrap()
        };
        let source = |i: u32| IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 | i));
        let forged = MAX_GRANT_VERIFICATIONS_PER_SECOND.saturating_add(10);
        for i in 0..forged {
            for f in grant_packets(&forger, i as u8) {
                assert!(serving.on_packet(source(i), &f, 1_000));
            }
        }
        let refused = serving.num_grants_refused.load(Ordering::Relaxed);
        let over = serving.num_grants_over_budget.load(Ordering::Relaxed);
        assert_eq!(refused, u64::from(MAX_GRANT_VERIFICATIONS_PER_SECOND));
        assert_eq!(over, 10);
        // The honest grant in the same second: over budget, unverified.
        let honest = grant_packets(&key, 200);
        for f in &honest {
            serving.on_packet(source(9_999), f, 1_500);
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 0);
        assert_eq!(serving.num_grants_over_budget.load(Ordering::Relaxed), 11);
        // Next second: the resend gets through.
        for f in &honest {
            serving.on_packet(source(9_999), f, 2_000);
        }
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);

        // Oldest-first eviction of partial grants.
        let mut sessions = ServerSessions::default();
        let config = serving.config().unwrap();
        let packets = grant_packets(&key, 201);
        // Source 0 starts a grant, then MAX_GRANT_SOURCES others do.
        sessions.on_grant_fragment(&config, source(0), &packets[0], 3_000);
        for i in 1..=MAX_GRANT_SOURCES as u32 {
            sessions.on_grant_fragment(&config, source(i), &grant_packets(&forger, 7)[0], 3_000);
        }
        assert_eq!(sessions.reassemblers.len(), MAX_GRANT_SOURCES);
        assert!(!sessions.reassemblers.contains_key(&source(0)));
        assert!(sessions.reassemblers.contains_key(&source(1)));
        assert_eq!(sessions.sources.len(), MAX_GRANT_SOURCES);
    }

    /// Review 19 S1, S2, M1 at ML-DSA-87 (4-packet pings):
    /// * a flood's general pings fill at most half the outbox, so with no
    ///   `take_outbox` between the flood and the cookie, the cookie ping
    ///   still fits;
    /// * a cookie that comes in before its round trip (pong and cookie in
    ///   one listen iteration, the pong decoded later) is accepted when the
    ///   iteration's cookies are checked again; one without a round trip is
    ///   refused then;
    /// * a pong answered without a session is kept, sent with the next
    ///   request, and kept again if that send fails.
    #[test]
    fn cookie_before_round_trip_and_outbox_room_at_mldsa_87() {
        let (committee, mut keys) = make_committee(Level::MlDsa87, &[10, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let forger = MlDsaIdentityKeypair::from_seed(Level::MlDsa87, &[98; 32]).unwrap();
        let config = |identity, key| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key: Some(key),
            committee: committee.clone(),
        };
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(server, Arc::new(server_key))));
        serving.set_ping_gating(true);
        serving.set_refuse_ed25519_pong(true);
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(requester, Arc::new(requester_key))));
        client.set_ping_gating(true);

        // Review 19 nit 1: no cookies without `require_mldsa_repair_pong`.
        assert!(client.on_ed25519_pong(&server, [1; 32], 900).is_none());
        client.set_refuse_ed25519_pong(true);
        // No session yet: the cookie is kept, not sent.
        let pong_hash = [42u8; 32];
        assert!(client.on_ed25519_pong(&server, pong_hash, 900).is_none());
        assert!(client.take_cookie_packets(&server, 900).is_empty());
        // With the session it goes with the next request; Review 20 S1: it
        // is sent again every 2 s until an ML-DSA ping is answered.
        let _ = client.wrap_request(&server, vec![1; 100], 1_000, || [1; 32]);
        assert_eq!(client.take_cookie_packets(&server, 1_000).len(), 1);
        assert!(
            client
                .take_cookie_packets(&server, 1_000 + COOKIE_RESEND_INTERVAL_MS - 1)
                .is_empty()
        );
        let cookie = client
            .take_cookie_packets(&server, 1_000 + COOKIE_RESEND_INTERVAL_MS)
            .remove(0);

        let mut tokens = (0u32..).map(|i| {
            let mut token = [0; 32];
            token[..4].copy_from_slice(&i.to_le_bytes());
            token
        });
        let mut token = || tokens.next().unwrap();
        let now = 5_000;
        for i in 0..200u32 {
            let chain = SessionChain::new([(i % 251) as u8; 32], 10);
            let grant =
                SessionGrant::sign(&forger, &GENESIS, requester, server, &chain, 60_000).encode();
            let source = SocketAddr::new(IpAddr::from((i + 1).to_be_bytes()), 1);
            for f in fragment::fragment(&grant, fragment::PACKET_MTU).unwrap() {
                serving.on_packet_from(source, &f, now, &mut token);
            }
        }
        let flood_pings = serving.num_pings_sent.load(Ordering::Relaxed);
        assert_eq!(
            flood_pings as usize,
            MAX_GENERAL_OUTBOX_PACKETS / 4,
            "the flood's pings stop at half the outbox"
        );

        // The cookie first, then the pong's round trip, in one iteration.
        let honest: SocketAddr = "10.9.0.1:8000".parse().unwrap();
        serving.on_packet_from(honest, &cookie, now + 1, &mut token);
        // A cookie of another requester's address, with no round trip.
        let stray = RepairCookie {
            requester,
            server,
            cookie: [9; 32],
        }
        .encode();
        let stray = fragment::fragment(&stray, fragment::PACKET_MTU).unwrap();
        serving.on_packet_from(
            "10.9.0.7:8000".parse().unwrap(),
            &stray[0],
            now + 1,
            &mut token,
        );
        assert_eq!(serving.num_cookies_accepted.load(Ordering::Relaxed), 0);
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 0);
        serving.record_round_trip(&requester, honest.ip(), pong_hash, now + 2);
        serving.recheck_cookies(now + 3, &mut token);
        assert_eq!(serving.num_cookies_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 1);
        assert_eq!(
            serving.num_pings_sent.load(Ordering::Relaxed),
            flood_pings + 1
        );
        let outbox = serving.take_outbox();
        assert!(outbox.len() <= MAX_OUTBOX_PACKETS);
        let to_honest: Vec<_> = outbox.iter().filter(|(to, _)| *to == honest).collect();
        assert_eq!(to_honest.len(), 4);
        // The requester answers the ping: pong and grant are accepted.
        let mut reply = vec![];
        for (_, f) in to_honest {
            reply = client.on_requester_packet("10.9.0.2:8008".parse().unwrap(), f, now + 4);
        }
        assert!(!reply.is_empty());
        for f in &reply {
            serving.on_packet_from(honest, f, now + 5, &mut token);
        }
        assert_eq!(serving.num_pongs_accepted.load(Ordering::Relaxed), 1);
        assert_eq!(serving.num_grants_accepted.load(Ordering::Relaxed), 1);
        // The ML-DSA ping is answered: the cookies are done.
        assert!(
            client
                .take_cookie_packets(&server, now + 100_000)
                .is_empty()
        );
    }

    /// Review 20 S1: junk cookies from spoofed sources fill the deferred
    /// buffer; a full buffer refuses nothing new, a random entry gives way,
    /// and a real cookie that a later flood displaced anyway is sent again
    /// by its requester after the pong's round trip is recorded, matches
    /// directly (no deferred slot needed) and gets its ping.
    #[test]
    fn deferred_cookie_flood_does_not_keep_the_cookie_out() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, server_key) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let config = |identity, key| PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity,
            key: Some(key),
            committee: committee.clone(),
        };
        let serving = MlDsaRepairSessions::default();
        serving.set(Some(config(server, Arc::new(server_key))));
        serving.set_ping_gating(true);
        serving.set_refuse_ed25519_pong(true);
        let client = MlDsaRepairSessions::default();
        client.set(Some(config(requester, Arc::new(requester_key))));
        client.set_ping_gating(true);
        client.set_refuse_ed25519_pong(true);
        let mut tokens = (0u64..).map(|i| {
            let mut token = [0; 32];
            token[..8].copy_from_slice(&i.to_le_bytes());
            token
        });
        let mut token = || tokens.next().unwrap();
        let junk = |serving: &MlDsaRepairSessions,
                    token: &mut dyn FnMut() -> [u8; 32],
                    range: std::ops::Range<u32>,
                    now_ms| {
            for i in range {
                let packet = RepairCookie {
                    requester,
                    server,
                    cookie: [0xee; 32],
                }
                .encode();
                let packet = fragment::fragment(&packet, fragment::PACKET_MTU).unwrap();
                let source = SocketAddr::new(IpAddr::from((i + 1).to_be_bytes()), 1);
                serving.on_packet_from(source, &packet[0], now_ms, token);
            }
        };
        let now = 10_000;
        let _ = client.wrap_request(&server, vec![1; 100], now, || [1; 32]);
        // A full buffer, and more: each extra one displaces one entry.
        junk(
            &serving,
            &mut token,
            0..MAX_DEFERRED_COOKIES as u32 + 100,
            now,
        );
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 100);
        // The real cookie (with its pong, in the same iteration) still gets
        // a slot...
        let honest: SocketAddr = "10.9.0.1:8000".parse().unwrap();
        let pong_hash = [42u8; 32];
        let cookie = client.on_ed25519_pong(&server, pong_hash, now).unwrap();
        serving.on_packet_from(honest, &cookie, now, &mut token);
        assert_eq!(serving.num_cookies_refused.load(Ordering::Relaxed), 101);
        // ...but a flood as long as the buffer displaces it.
        junk(&serving, &mut token, 0..MAX_DEFERRED_COOKIES as u32, now);
        serving.record_round_trip(&requester, honest.ip(), pong_hash, now + 1);
        serving.recheck_cookies(now + 2, &mut token);
        assert_eq!(serving.num_cookies_accepted.load(Ordering::Relaxed), 0);
        assert!(serving.take_outbox().is_empty());
        // The requester sends it again with a request 2 s later: it
        // matches the round trip at once and the requester is pinged.
        let later = now + COOKIE_RESEND_INTERVAL_MS;
        let resent = client.take_cookie_packets(&server, later);
        assert_eq!(resent, vec![cookie]);
        junk(&serving, &mut token, 0..MAX_DEFERRED_COOKIES as u32, later);
        serving.on_packet_from(honest, &resent[0], later, &mut token);
        assert_eq!(serving.num_cookies_accepted.load(Ordering::Relaxed), 1);
        let outbox = serving.take_outbox();
        assert!(!outbox.is_empty() && outbox.iter().all(|(to, _)| *to == honest));
        serving.recheck_cookies(later, &mut token);
    }

    /// Review 21 S1, S2, nit 1, requester side: pongs (a new Ed25519 ping of
    /// the server every second) do not postpone the resend, which goes out
    /// every 2 s on the request path; a cookie older than its lifetime is
    /// not resent, and the server is forgotten once it has none; forgetting
    /// keeps the order free of duplicates.
    #[test]
    fn cookie_resend_is_not_postponed_and_cookies_age_out() {
        let (committee, mut keys) = make_committee(Level::MlDsa44, &[10, 5]);
        let (server, _) = keys.pop().unwrap();
        let (requester, requester_key) = keys.pop().unwrap();
        let client = MlDsaRepairSessions::default();
        client.set(Some(PeerAttestationConfig {
            genesis_hash: GENESIS,
            identity: requester,
            key: Some(Arc::new(requester_key)),
            committee,
        }));
        client.set_ping_gating(true);
        client.set_refuse_ed25519_pong(true);
        let _ = client.wrap_request(&server, vec![1; 100], 0, || [1; 32]);
        // Review 23 S1: an unserved requester gets a new ping (so a pong and
        // a cookie) with each request: a request and a pong every 100 ms
        // for 6 s.
        let mut resends = vec![];
        for t in (0..6_000u64).step_by(100) {
            let mut hash = [0u8; 32];
            hash[..8].copy_from_slice(&t.to_le_bytes());
            assert!(client.on_ed25519_pong(&server, hash, t).is_some());
            let packets = client.take_cookie_packets(&server, t);
            if !packets.is_empty() {
                resends.push((t, packets.len()));
            }
        }
        // Every 2 s from the first cookie's send (Review 21 S1, Review 23
        // S1), not right behind it, with all kept cookies.
        assert_eq!(
            resends,
            vec![(2_000, MAX_COOKIES_PER_PAIR), (4_000, MAX_COOKIES_PER_PAIR)]
        );
        // Review 21 S2: no new pong; after the lifetime nothing is resent
        // and the server is forgotten.
        let last = 5_900;
        let packets = client.take_cookie_packets(&server, last + COOKIE_LIFETIME_MS);
        assert_eq!(packets.len(), 1);
        assert!(
            client
                .take_cookie_packets(
                    &server,
                    last + COOKIE_LIFETIME_MS + COOKIE_RESEND_INTERVAL_MS + 1
                )
                .is_empty()
        );
        assert!(client.requester_cookies.lock().unwrap().map.is_empty());
        // Review 21 nit 1: keep and forget a hundred times; one order entry.
        for i in 0..100u64 {
            client.on_ed25519_pong(&server, [i as u8; 32], 100_000 + i);
            client.forget_cookies(&server);
        }
        client.on_ed25519_pong(&server, [7; 32], 200_000);
        assert_eq!(client.requester_cookies.lock().unwrap().order.len(), 1);
        // Review 22 nit 5: cookies of a server without a session (never on
        // the resend path) are aged when another cookie is kept.
        let other = Pubkey::new_unique();
        client.keep_cookie(&other, [8; 32], 201_000, false);
        assert_eq!(client.requester_cookies.lock().unwrap().map.len(), 2);
        client.keep_cookie(&other, [9; 32], 201_000 + COOKIE_LIFETIME_MS + 1, false);
        let cookies = client.requester_cookies.lock().unwrap();
        assert_eq!(cookies.map.len(), 1);
        assert_eq!(cookies.order.iter().collect::<Vec<_>>(), vec![&other]);
        assert_eq!(cookies.map[&other].hashes.len(), 1);
        drop(cookies);
        // Review 23 S1, Review 24 nit 2: a cookie kept without a session
        // (not sent) goes with the next request once there is a session (as
        // here); the list waits for its interval.
        client.keep_cookie(&server, [0xa1; 32], 400_000, true);
        client.keep_cookie(&server, [0xa2; 32], 400_010, false);
        assert_eq!(client.take_cookie_packets(&server, 400_020).len(), 1);
        assert!(client.take_cookie_packets(&server, 400_030).is_empty());
        assert_eq!(
            client
                .take_cookie_packets(&server, 400_000 + COOKIE_RESEND_INTERVAL_MS)
                .len(),
            2
        );
    }
}
