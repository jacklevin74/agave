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
    crate::committee::Committee,
    solana_pubkey::Pubkey,
    solana_sha256_hasher::hashv,
    std::collections::HashMap,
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

/// The requester's side of a session.
pub struct SessionChain {
    seed: [u8; 32],
    length: u32,
    used: u32,
}

impl SessionChain {
    pub fn new(seed: [u8; 32], length: u32) -> Self {
        Self {
            seed,
            length: length.min(MAX_SESSION_REQUESTS),
            used: 0,
        }
    }

    pub fn head(&self) -> [u8; 32] {
        chain_head(&self.seed, self.length)
    }

    /// The token of the next request (`None` when the chain is spent).
    /// O(n) per token here; a production chain keeps checkpoints.
    pub fn next_token(&mut self) -> Option<(u32, [u8; 32])> {
        if self.used >= self.length {
            return None;
        }
        self.used = self.used.saturating_add(1);
        Some((
            self.used,
            chain_head(&self.seed, self.length.saturating_sub(self.used)),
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
    fn accept(
        grant: &SessionGrant,
        genesis_hash: &[u8; 32],
        me: &Pubkey,
        now_ms: u64,
        committee: &Committee,
    ) -> Result<Self, SessionError> {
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
        if member.level != grant.level
            || grant.length > MAX_SESSION_REQUESTS
            || !verify_protocol_message(
                grant.level,
                &member.public_key,
                &grant.message(genesis_hash),
                PQ_REPAIR_SESSION_CONTEXT,
                &grant.signature,
            )
        {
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
        self.purge_expired(now_ms);
        if self.accepted_heads.contains_key(&grant.head) {
            return Err(SessionError::Replayed);
        }
        if !self.sessions.contains_key(&grant.requester) && self.sessions.len() >= self.max_sessions
        {
            return Err(SessionError::Full);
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
}
