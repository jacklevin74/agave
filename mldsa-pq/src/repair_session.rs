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

use {
    crate::{
        committee::Committee,
        fragment::{self, Reassembler},
        peer_attestation::PeerAttestationConfig,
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

/// The requester's side of a session. The whole chain is computed up front
/// (`length` hashes, 32 bytes each): O(1) per token.
pub struct SessionChain {
    /// `tokens[k] = H^k(seed)`, `k = 0..=length`.
    tokens: Vec<[u8; 32]>,
    length: u32,
    used: u32,
}

impl SessionChain {
    pub fn new(seed: [u8; 32], length: u32) -> Self {
        let length = length.min(MAX_SESSION_REQUESTS);
        let mut tokens = Vec::with_capacity((length as usize).saturating_add(1));
        tokens.push(seed);
        for _ in 0..length {
            let next = step(tokens.last().unwrap());
            tokens.push(next);
        }
        Self {
            tokens,
            length,
            used: 0,
        }
    }

    pub fn head(&self) -> [u8; 32] {
        self.tokens[self.length as usize]
    }

    pub fn length(&self) -> u32 {
        self.length
    }

    /// Whether every token has been used.
    pub fn is_spent(&self) -> bool {
        self.used >= self.length
    }

    /// The token of the next request (`None` when the chain is spent).
    pub fn next_token(&mut self) -> Option<(u32, [u8; 32])> {
        if self.is_spent() {
            return None;
        }
        self.used = self.used.saturating_add(1);
        Some((
            self.used,
            self.tokens[self.length.saturating_sub(self.used) as usize],
        ))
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
}

/// The server's state for one session.
#[derive(Debug)]
pub struct ServerSession {
    pub requester: Pubkey,
    pub stake: u64,
    expiry_ms: u64,
    last: [u8; 32],
    index: u32,
    length: u32,
}

/// How far ahead (lost requests) a token may be.
pub const MAX_TOKEN_GAP: u32 = 64;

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
            expiry_ms: grant.expiry_ms,
            last: grant.head,
            index: 0,
            length: grant.length,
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
        let gap = index
            .checked_sub(self.index)
            .filter(|g| (1..=MAX_TOKEN_GAP).contains(g));
        let Some(gap) = gap else {
            return Err(SessionError::BadToken);
        };
        if chain_head(token, gap) != self.last {
            return Err(SessionError::BadToken);
        }
        self.last = *token;
        self.index = index;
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
        if !budget() {
            return Err(SessionError::OverBudget);
        }
        let session = ServerSession::accept(grant, genesis_hash, &self.me, now_ms, committee)?;
        self.accepted_heads.insert(grant.head, grant.expiry_ms);
        self.sessions.insert(grant.requester, session);
        Ok(())
    }

    /// Check and spend the token of `requester`'s request number `index`;
    /// returns the requester's stake.
    pub fn check(
        &mut self,
        requester: &Pubkey,
        index: u32,
        token: &[u8; 32],
        now_ms: u64,
    ) -> Result<u64, SessionError> {
        let session = self
            .sessions
            .get_mut(requester)
            .ok_or(SessionError::NoSession)?;
        session.check(index, token, now_ms)?;
        Ok(session.stake)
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
/// packets at ML-DSA-44) every 256 requests to one server.
pub const REQUESTER_SESSION_LENGTH: u32 = 256;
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
    /// it is spent, about to expire, or was made for another identity or
    /// cluster. Unchanged without an anchored key.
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
    /// about to expire, or made for another identity or cluster). Always
    /// false without an anchored key.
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

/// The per-second grant verification budget.
#[derive(Debug, Default)]
struct GrantBudget {
    second: u64,
    used: u32,
}

impl GrantBudget {
    fn take(&mut self, now_ms: u64) -> bool {
        let second = now_ms / 1_000;
        if second != self.second {
            self.second = second;
            self.used = 0;
        }
        if self.used >= MAX_GRANT_VERIFICATIONS_PER_SECOND {
            return false;
        }
        self.used = self.used.saturating_add(1);
        true
    }
}

/// The server's sessions and the grant fragments it is assembling.
#[derive(Default)]
pub struct ServerSessions {
    table: Option<SessionTable>,
    reassemblers: HashMap<IpAddr, Reassembler>,
    /// Sources in the order their reassembler was created (oldest first).
    sources: VecDeque<IpAddr>,
    budget: GrantBudget,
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
    /// it (`Some(requester)`) or refuse it.
    pub fn on_grant_fragment(
        &mut self,
        config: &PeerAttestationConfig,
        source: IpAddr,
        packet: &[u8],
        now_ms: u64,
    ) -> Option<Result<Pubkey, SessionError>> {
        if !self.reassemblers.contains_key(&source) {
            while self.reassemblers.len() >= MAX_GRANT_SOURCES {
                let Some(oldest) = self.sources.pop_front() else {
                    break;
                };
                self.reassemblers.remove(&oldest);
            }
            self.sources.push_back(source);
            self.reassemblers.insert(source, Reassembler::new(2));
        }
        let assembled = self.reassemblers.get_mut(&source)?.insert(packet).ok()??;
        let Some(grant) = SessionGrant::decode(&assembled) else {
            return Some(Err(SessionError::InvalidGrant));
        };
        let requester = grant.requester;
        let mut budget = std::mem::take(&mut self.budget);
        let result = self
            .table(config)
            .accept_within_budget(
                &grant,
                &config.genesis_hash,
                now_ms,
                &config.committee,
                &mut || budget.take(now_ms),
            )
            .map(|()| requester);
        self.budget = budget;
        Some(result)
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
        self.table(config).check(requester, index, token, now_ms)
    }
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
    pub num_grants_sent: AtomicU64,
    pub num_grants_accepted: AtomicU64,
    pub num_grants_refused: AtomicU64,
    /// Grants refused unverified, over the verification budget.
    pub num_grants_over_budget: AtomicU64,
    pub num_tokens_accepted: AtomicU64,
    /// Requests of anchored requesters without a valid token (served as
    /// unstaked).
    pub num_requests_unauthenticated: AtomicU64,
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
    pub fn on_packet(&self, source: IpAddr, packet: &[u8], now_ms: u64) -> bool {
        if !fragment::is_fragment(packet) {
            return false;
        }
        if let Some(config) = self.config() {
            match self
                .server
                .lock()
                .unwrap()
                .on_grant_fragment(&config, source, packet, now_ms)
            {
                Some(Ok(_)) => {
                    self.num_grants_accepted.fetch_add(1, Ordering::Relaxed);
                }
                Some(Err(SessionError::OverBudget)) => {
                    self.num_grants_over_budget.fetch_add(1, Ordering::Relaxed);
                }
                Some(Err(_)) => {
                    self.num_grants_refused.fetch_add(1, Ordering::Relaxed);
                }
                None => {}
            }
        }
        true
    }

    /// Server side: whether a verified request from `requester` keeps the
    /// requester's stake. Always while the gate is off or for a requester
    /// that is not anchored; for an anchored one, only with a valid token
    /// of its session (which is then spent).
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
        // A lost request: the next token is two steps ahead.
        let _lost = chain.next_token().unwrap();
        let (i3, t3) = chain.next_token().unwrap();
        session.check(i3, &t3, 2).unwrap();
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
        assert_eq!(table.check(requester, i1, &t1, 1), Ok(10));
        // Replayed grant: refused, and the spent token stays spent.
        assert_eq!(
            table.accept(&grant, &GENESIS, 2, &committee),
            Err(SessionError::Replayed)
        );
        assert_eq!(
            table.check(requester, i1, &t1, 2),
            Err(SessionError::BadToken)
        );
        // Unknown requester; a full table.
        assert_eq!(
            table.check(&keys[2].0, 1, &t1, 2),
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
        assert_eq!(table.check(requester, j1, &u1, 4), Ok(10));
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
}
