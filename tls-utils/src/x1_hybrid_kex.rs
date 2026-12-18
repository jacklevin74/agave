//! X1 gap 8, phase 3 (`enable_mlkem_hybrid_kex`, opt-in): the hybrid
//! post-quantum TLS 1.3 key exchange X25519MLKEM768
//! (draft-ietf-tls-ecdhe-mlkem, group `0x11EC`) on every QUIC endpoint that
//! takes its crypto provider from [`crate::crypto_provider`] (TPU, TPU
//! forward, TPU vote, Votor, `tpu-client-next`, the connection cache).
//!
//! # Why in-tree
//!
//! The tree's rustls (0.23.46) ships X25519MLKEM768 only in its `aws-lc-rs`
//! provider; the tree uses the `ring` provider and has no `aws-lc-rs` crate.
//! rustls' `SupportedKxGroup` / `ActiveKeyExchange` traits accept a custom
//! group, and `aws-lc-sys` 0.47 (already linked for ML-DSA,
//! `x1-mldsa-verify`) has ML-KEM-768 behind its EVP KEM API, so the group is
//! assembled here: ML-KEM-768 from AWS-LC, X25519 from rustls' `ring`
//! provider. Wire format and secret as in the draft (and as rustls'
//! `aws-lc-rs` provider): client share `ek (1184) || x25519 (32)`, server
//! share `ciphertext (1088) || x25519 (32)`, shared secret
//! `mlkem_ss (32) || x25519_ss (32)`.
//!
//! # The gate, at run time
//!
//! Endpoints are built once, so the gate is a process-wide switch
//! ([`set_enabled`], set from the root bank by the ML-DSA identity service)
//! read at every handshake by the provider's two groups:
//!
//! 1. [`PREFERRED`]: X25519MLKEM768 while enabled, otherwise X25519 itself;
//! 2. [`CLASSICAL_FALLBACK`]: X25519, usable only while enabled.
//!
//! **Off** (the default), the provider offers exactly one group, X25519,
//! with one X25519 key share: the handshake is the one the upstream provider
//! (`X25519` only) makes, byte for byte. **On**, a client offers
//! `[X25519MLKEM768, X25519]` with both key shares (rustls sends the X25519
//! component of the hybrid share for free), so a server without the gate or
//! an older binary picks X25519 without a retry; a server with the gate
//! picks X25519MLKEM768 (servers follow the client's order). A server
//! completes whichever share it is given, decided by its length, so a gate
//! flip in the middle of a handshake cannot mismatch.
//!
//! # Hybrid only, as a client (SIGAUDIT GD7, `require_mldsa_tpu_identity`)
//!
//! A second process-wide switch ([`set_required`]) makes this process's
//! *clients* refuse plain X25519. The hybrid share no longer carries the
//! free X25519 share, and a server's retry request for X25519 fails the
//! handshake. Without it, a quantum attacker in the path could answer the
//! ClientHello as a server without the hybrid group (an Ed25519 server
//! certificate it forges) and get an X25519-only session. Servers are
//! unchanged: they still accept X25519 from wallets and other clients. With
//! the gate active cluster-wide, every validator (and every committee
//! member) runs with the hybrid group as a server, so validator-to-validator
//! sessions are hybrid only.
//!
//! # Limits
//!
//! The hybrid ClientHello is about 1.5 kB: QUIC carries it in two Initial
//! packets (each padded to 1,200 bytes), the server's reply grows by
//! 1,088 bytes, within QUIC's 3x anti-amplification budget. No other packet
//! changes.

use {
    rustls::{
        Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
        crypto::{
            ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup,
            ring::kx_group::X25519,
        },
        ffdhe_groups::FfdheGroup,
    },
    std::sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

/// ML-KEM-768 encapsulation key (FIPS 203).
pub const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
/// ML-KEM-768 ciphertext.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM shared secret.
pub const MLKEM_SHARED_SECRET_LEN: usize = 32;
const X25519_LEN: usize = 32;
/// The client's X25519MLKEM768 key share.
pub const CLIENT_SHARE_LEN: usize = MLKEM768_ENCAPSULATION_KEY_LEN + X25519_LEN;
/// The server's X25519MLKEM768 key share.
pub const SERVER_SHARE_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_LEN;

/// The process-wide switch (`enable_mlkem_hybrid_kex` on the root bank).
static ENABLED: AtomicBool = AtomicBool::new(false);
/// SIGAUDIT GD7: clients refuse plain X25519 (`require_mldsa_tpu_identity`).
static REQUIRED: AtomicBool = AtomicBool::new(false);
static NEVER: AtomicBool = AtomicBool::new(false);
static NUM_CLIENT_CLASSICAL_REFUSED: AtomicU64 = AtomicU64::new(0);
static NUM_CLIENT_HYBRID: AtomicU64 = AtomicU64::new(0);
static NUM_SERVER_HYBRID: AtomicU64 = AtomicU64::new(0);

/// Set the switch; read at every handshake.
pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// SIGAUDIT GD7: set the client-side hybrid-only switch; it applies only
/// while [`is_enabled`].
pub fn set_required(required: bool) {
    REQUIRED.store(required, Ordering::Relaxed);
}

pub fn is_required() -> bool {
    REQUIRED.load(Ordering::Relaxed)
}

/// Client handshakes refused for want of the hybrid group (SIGAUDIT GD7).
pub fn num_classical_refused() -> u64 {
    NUM_CLIENT_CLASSICAL_REFUSED.load(Ordering::Relaxed)
}

/// Handshakes completed with X25519MLKEM768 by this process, as a client
/// and as a server.
pub fn num_hybrid_handshakes() -> (u64, u64) {
    (
        NUM_CLIENT_HYBRID.load(Ordering::Relaxed),
        NUM_SERVER_HYBRID.load(Ordering::Relaxed),
    )
}

/// The provider's first group: X25519MLKEM768 while `switch` is on,
/// otherwise X25519.
#[derive(Debug)]
pub struct Preferred {
    switch: &'static AtomicBool,
    required: &'static AtomicBool,
}

/// X25519 after [`Preferred`], usable only while `switch` is on (then it is
/// the classical fallback; otherwise [`Preferred`] is X25519 itself).
#[derive(Debug)]
pub struct ClassicalFallback {
    switch: &'static AtomicBool,
    required: &'static AtomicBool,
}

pub static PREFERRED: &dyn SupportedKxGroup = &Preferred {
    switch: &ENABLED,
    required: &REQUIRED,
};
pub static CLASSICAL_FALLBACK: &dyn SupportedKxGroup = &ClassicalFallback {
    switch: &ENABLED,
    required: &REQUIRED,
};

fn hybrid_required(switch: &AtomicBool, required: &AtomicBool) -> bool {
    switch.load(Ordering::Relaxed) && required.load(Ordering::Relaxed)
}

/// The provider's key exchange groups, read from the process-wide switch.
pub fn kx_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![PREFERRED, CLASSICAL_FALLBACK]
}

/// The same groups read from another switch (tests of mixed clusters in one
/// process). Leaks two small values per call.
pub fn kx_groups_with_switch(switch: &'static AtomicBool) -> Vec<&'static dyn SupportedKxGroup> {
    kx_groups_with_switches(switch, &NEVER)
}

/// The same with a hybrid-only switch too (SIGAUDIT GD7 tests).
pub fn kx_groups_with_switches(
    switch: &'static AtomicBool,
    required: &'static AtomicBool,
) -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        Box::leak(Box::new(Preferred { switch, required })),
        Box::leak(Box::new(ClassicalFallback { switch, required })),
    ]
}

impl SupportedKxGroup for Preferred {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        if !self.switch.load(Ordering::Relaxed) {
            return X25519.start();
        }
        let classical = X25519.start()?;
        let (decapsulation_key, encapsulation_key) =
            mlkem::generate().ok_or_else(|| Error::General("ML-KEM-768 key generation".into()))?;
        let mut pub_key = encapsulation_key;
        pub_key.extend_from_slice(classical.pub_key());
        Ok(Box::new(HybridClient {
            classical,
            decapsulation_key,
            pub_key,
            offer_classical: !hybrid_required(self.switch, self.required),
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        // The length says which group the share is for. External audit I2:
        // with the switch off this server runs no ML-KEM: a hybrid-length
        // share (named X25519, since the off server names no hybrid group)
        // goes to X25519, which refuses it. Only a handshake caught by the
        // switch turning off (gate deactivation) between the choice of the
        // group and this call fails so; one caught by it turning on still
        // completes as X25519.
        if client_share.len() != CLIENT_SHARE_LEN || !self.switch.load(Ordering::Relaxed) {
            return X25519.start_and_complete(client_share);
        }
        let (encapsulation_key, classical_share) =
            client_share.split_at(MLKEM768_ENCAPSULATION_KEY_LEN);
        let classical = X25519.start_and_complete(classical_share)?;
        let (ciphertext, mlkem_secret) = mlkem::encapsulate(encapsulation_key)
            .ok_or(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let mut pub_key = ciphertext;
        pub_key.extend_from_slice(&classical.pub_key);
        let mut secret = mlkem_secret.to_vec();
        secret.extend_from_slice(classical.secret.secret_bytes());
        NUM_SERVER_HYBRID.fetch_add(1, Ordering::Relaxed);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        if self.switch.load(Ordering::Relaxed) {
            NamedGroup::X25519MLKEM768
        } else {
            NamedGroup::X25519
        }
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        // The hybrid is TLS 1.3 only (QUIC is TLS 1.3 only).
        !self.switch.load(Ordering::Relaxed) || version == ProtocolVersion::TLSv1_3
    }
}

impl SupportedKxGroup for ClassicalFallback {
    /// Client side only (a server completes the client's share): refused
    /// while the hybrid is required (SIGAUDIT GD7).
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        if hybrid_required(self.switch, self.required) {
            NUM_CLIENT_CLASSICAL_REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err(Error::General(
                "X1: plain X25519 refused (require_mldsa_tpu_identity)".into(),
            ));
        }
        X25519.start()
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        X25519.start_and_complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.switch.load(Ordering::Relaxed) && X25519.usable_for_version(version)
    }
}

/// A client's X25519MLKEM768 exchange in progress.
struct HybridClient {
    classical: Box<dyn ActiveKeyExchange>,
    decapsulation_key: mlkem::DecapsulationKey,
    pub_key: Vec<u8>,
    /// Whether the free X25519 share goes along (not while the hybrid is
    /// required, SIGAUDIT GD7).
    offer_classical: bool,
}

impl ActiveKeyExchange for HybridClient {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != SERVER_SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (ciphertext, classical_share) = server_share.split_at(MLKEM768_CIPHERTEXT_LEN);
        let mlkem_secret = self
            .decapsulation_key
            .decapsulate(ciphertext)
            .ok_or(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let classical = self.classical.complete(classical_share)?;
        let mut secret = mlkem_secret.to_vec();
        secret.extend_from_slice(classical.secret_bytes());
        NUM_CLIENT_HYBRID.fetch_add(1, Ordering::Relaxed);
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.offer_classical
            .then(|| (NamedGroup::X25519, self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        server_share: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(server_share)
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// ML-KEM-768 through AWS-LC's EVP KEM API. All of this module's `unsafe`.
mod mlkem {
    use {
        super::{MLKEM_SHARED_SECRET_LEN, MLKEM768_CIPHERTEXT_LEN, MLKEM768_ENCAPSULATION_KEY_LEN},
        aws_lc_sys::{
            EVP_PKEY, EVP_PKEY_CTX, EVP_PKEY_CTX_free, EVP_PKEY_CTX_kem_set_params,
            EVP_PKEY_CTX_new, EVP_PKEY_CTX_new_id, EVP_PKEY_KEM, EVP_PKEY_decapsulate,
            EVP_PKEY_encapsulate, EVP_PKEY_free, EVP_PKEY_get_raw_public_key,
            EVP_PKEY_kem_new_raw_public_key, EVP_PKEY_keygen, EVP_PKEY_keygen_init, NID_MLKEM768,
        },
        std::ptr::null_mut,
    };

    /// Frees an `EVP_PKEY_CTX` on every path.
    struct Ctx(*mut EVP_PKEY_CTX);

    impl Drop for Ctx {
        fn drop(&mut self) {
            // SAFETY: owned, non-null (checked at construction), freed once.
            unsafe { EVP_PKEY_CTX_free(self.0) }
        }
    }

    /// An ML-KEM-768 decapsulation key, owned.
    pub(super) struct DecapsulationKey(*mut EVP_PKEY);

    // SAFETY: the key is only read (decapsulation) and only through `&self`
    // of the one exchange that owns it; AWS-LC keys are safe to read from
    // any thread.
    unsafe impl Send for DecapsulationKey {}
    unsafe impl Sync for DecapsulationKey {}

    impl Drop for DecapsulationKey {
        fn drop(&mut self) {
            // SAFETY: owned, non-null (checked at construction), freed once.
            unsafe { EVP_PKEY_free(self.0) }
        }
    }

    /// A fresh key pair: the decapsulation key and the encapsulation key
    /// bytes.
    pub(super) fn generate() -> Option<(DecapsulationKey, Vec<u8>)> {
        // SAFETY: every pointer is checked before use and freed by its
        // owner; lengths are the buffers' own.
        unsafe {
            let ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, null_mut());
            if ctx.is_null() {
                return None;
            }
            let ctx = Ctx(ctx);
            if EVP_PKEY_CTX_kem_set_params(ctx.0, NID_MLKEM768) != 1
                || EVP_PKEY_keygen_init(ctx.0) != 1
            {
                return None;
            }
            let mut pkey: *mut EVP_PKEY = null_mut();
            if EVP_PKEY_keygen(ctx.0, &mut pkey) != 1 || pkey.is_null() {
                return None;
            }
            let key = DecapsulationKey(pkey);
            let mut encapsulation_key = vec![0u8; MLKEM768_ENCAPSULATION_KEY_LEN];
            let mut len = encapsulation_key.len();
            if EVP_PKEY_get_raw_public_key(key.0, encapsulation_key.as_mut_ptr(), &mut len) != 1
                || len != MLKEM768_ENCAPSULATION_KEY_LEN
            {
                return None;
            }
            Some((key, encapsulation_key))
        }
    }

    impl DecapsulationKey {
        pub(super) fn decapsulate(
            &self,
            ciphertext: &[u8],
        ) -> Option<[u8; MLKEM_SHARED_SECRET_LEN]> {
            if ciphertext.len() != MLKEM768_CIPHERTEXT_LEN {
                return None;
            }
            // SAFETY: as in `generate`.
            unsafe {
                let ctx = EVP_PKEY_CTX_new(self.0, null_mut());
                if ctx.is_null() {
                    return None;
                }
                let ctx = Ctx(ctx);
                let mut secret = [0u8; MLKEM_SHARED_SECRET_LEN];
                let mut len = secret.len();
                (EVP_PKEY_decapsulate(
                    ctx.0,
                    secret.as_mut_ptr(),
                    &mut len,
                    ciphertext.as_ptr(),
                    ciphertext.len(),
                ) == 1
                    && len == MLKEM_SHARED_SECRET_LEN)
                    .then_some(secret)
            }
        }
    }

    /// Encapsulate to `encapsulation_key`: the ciphertext and the secret.
    /// `None` for a malformed key (FIPS 203 input check).
    pub(super) fn encapsulate(
        encapsulation_key: &[u8],
    ) -> Option<(Vec<u8>, [u8; MLKEM_SHARED_SECRET_LEN])> {
        if encapsulation_key.len() != MLKEM768_ENCAPSULATION_KEY_LEN {
            return None;
        }
        // SAFETY: as in `generate`.
        unsafe {
            let pkey = EVP_PKEY_kem_new_raw_public_key(
                NID_MLKEM768,
                encapsulation_key.as_ptr(),
                encapsulation_key.len(),
            );
            if pkey.is_null() {
                return None;
            }
            let key = DecapsulationKey(pkey);
            let ctx = EVP_PKEY_CTX_new(key.0, null_mut());
            if ctx.is_null() {
                return None;
            }
            let ctx = Ctx(ctx);
            let mut ciphertext = vec![0u8; MLKEM768_CIPHERTEXT_LEN];
            let mut ciphertext_len = ciphertext.len();
            let mut secret = [0u8; MLKEM_SHARED_SECRET_LEN];
            let mut secret_len = secret.len();
            (EVP_PKEY_encapsulate(
                ctx.0,
                ciphertext.as_mut_ptr(),
                &mut ciphertext_len,
                secret.as_mut_ptr(),
                &mut secret_len,
            ) == 1
                && ciphertext_len == MLKEM768_CIPHERTEXT_LEN
                && secret_len == MLKEM_SHARED_SECRET_LEN)
                .then_some((ciphertext, secret))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn mlkem768_round_trip() {
            let (key, ek) = generate().unwrap();
            assert_eq!(ek.len(), MLKEM768_ENCAPSULATION_KEY_LEN);
            let (ct, secret) = encapsulate(&ek).unwrap();
            assert_eq!(ct.len(), MLKEM768_CIPHERTEXT_LEN);
            assert_eq!(key.decapsulate(&ct), Some(secret));
            // Another ciphertext: implicit rejection, another secret.
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_ne!(key.decapsulate(&bad), Some(secret));
            assert_eq!(key.decapsulate(&ct[1..]), None);
            // A malformed encapsulation key (a coefficient >= q) fails the
            // FIPS 203 modulus check.
            assert_eq!(encapsulate(&[0xff; MLKEM768_ENCAPSULATION_KEY_LEN]), None);
            assert_eq!(encapsulate(&ek[1..]), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{new_dummy_x509_certificate, tls_client_config_builder},
        rustls::{
            ClientConfig, ClientConnection, ServerConfig, ServerConnection,
            client::danger::ServerCertVerifier, crypto::CryptoProvider, pki_types::ServerName,
        },
        solana_keypair::Keypair,
        std::sync::Arc,
    };

    fn provider(switch: &'static AtomicBool) -> Arc<CryptoProvider> {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = kx_groups_with_switch(switch);
        Arc::new(provider)
    }

    fn client_config(switch: &'static AtomicBool) -> Arc<ClientConfig> {
        client_config_with_provider(provider(switch))
    }

    fn client_config_with_provider(provider: Arc<CryptoProvider>) -> Arc<ClientConfig> {
        let verifier: Arc<dyn ServerCertVerifier> = crate::SkipServerVerification::new();
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth(),
        )
    }

    fn server_config(switch: &'static AtomicBool) -> Arc<ServerConfig> {
        let (cert, key) = new_dummy_x509_certificate(&Keypair::new());
        Arc::new(
            ServerConfig::builder_with_provider(provider(switch))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    /// A TLS 1.3 handshake in memory: the negotiated group, the size of the
    /// ClientHello and both sides' exporter values.
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> (NamedGroup, usize, [u8; 32], [u8; 32]) {
        let mut client =
            ClientConnection::new(client, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut server = ServerConnection::new(server).unwrap();
        let mut client_hello_len = 0;
        let mut buf = Vec::new();
        for round in 0..8 {
            buf.clear();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            if round == 0 {
                client_hello_len = buf.len();
            }
            let mut read = &buf[..];
            while !read.is_empty() {
                server.read_tls(&mut read).unwrap();
            }
            server.process_new_packets().unwrap();
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut read = &buf[..];
            while !read.is_empty() {
                client.read_tls(&mut read).unwrap();
            }
            client.process_new_packets().unwrap();
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        let group = client.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            group
        );
        let mut client_exporter = [0u8; 32];
        client
            .export_keying_material(&mut client_exporter, b"x1-test", None)
            .unwrap();
        let mut server_exporter = [0u8; 32];
        server
            .export_keying_material(&mut server_exporter, b"x1-test", None)
            .unwrap();
        (group, client_hello_len, client_exporter, server_exporter)
    }

    static OFF: AtomicBool = AtomicBool::new(false);
    static ON: AtomicBool = AtomicBool::new(true);

    #[test]
    fn hybrid_only_when_both_sides_enabled() {
        // Both off: X25519, the upstream ClientHello.
        let (group, off_hello, c, s) = handshake(client_config(&OFF), server_config(&OFF));
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(c, s);
        // Both on: X25519MLKEM768, same keys on both sides.
        let before = num_hybrid_handshakes();
        let (group, on_hello, c, s) = handshake(client_config(&ON), server_config(&ON));
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(c, s);
        let after = num_hybrid_handshakes();
        assert!(after.0 > before.0 && after.1 > before.1);
        // The hybrid ClientHello carries the 1,216-byte share and the free
        // X25519 share.
        assert!(on_hello >= off_hello + CLIENT_SHARE_LEN);
        // Client on, server off (or older): X25519 from the free share, no
        // retry.
        let (group, _, c, s) = handshake(client_config(&ON), server_config(&OFF));
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(c, s);
        // Client off, server on: X25519.
        let (group, _, c, s) = handshake(client_config(&OFF), server_config(&ON));
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(c, s);
    }

    /// SIGAUDIT GD7: a client with the hybrid required completes the hybrid
    /// with a hybrid server and fails against an X25519-only server (no
    /// free X25519 share, and the retry for X25519 is refused). A server
    /// with the switch keeps accepting X25519 clients.
    #[test]
    fn required_client_refuses_plain_x25519() {
        static REQ: AtomicBool = AtomicBool::new(true);
        let required_client = || {
            let mut provider = rustls::crypto::ring::default_provider();
            provider.kx_groups = kx_groups_with_switches(&ON, &REQ);
            client_config_with_provider(Arc::new(provider))
        };
        let (group, _, c, s) = handshake(required_client(), server_config(&ON));
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(c, s);
        let refused = num_classical_refused();
        let mut client = ClientConnection::new(
            required_client(),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config(&OFF)).unwrap();
        let mut failed = false;
        for _ in 0..4 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            let mut read = &buf[..];
            while !read.is_empty() {
                server.read_tls(&mut read).unwrap();
            }
            if server.process_new_packets().is_err() {
                failed = true;
                break;
            }
            buf.clear();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut read = &buf[..];
            while !read.is_empty() {
                client.read_tls(&mut read).unwrap();
            }
            if client.process_new_packets().is_err() {
                failed = true;
                break;
            }
        }
        assert!(failed, "an X25519-only server must not complete");
        assert!(client.is_handshaking());
        assert!(num_classical_refused() > refused);
        // The server side is unchanged: an X25519 client still connects.
        let (group, _, c, s) = handshake(client_config(&OFF), server_config(&ON));
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(c, s);
    }

    /// PR4 e2e M1: ONE client config of [`tls_client_config_builder`]
    /// connects with the switches off, then, with both switches on
    /// (`require_mldsa_tpu_identity` after `enable_mlkem_hybrid_kex`), to
    /// the same server name again: no X25519 hint from the first session
    /// is used, so the ClientHello is built (hybrid) instead of failing in
    /// `ClassicalFallback::start` (quinn unwraps that error). rustls'
    /// default store keeps the hint, and fails so. The server side keeps
    /// accepting an X25519 client meanwhile.
    #[test]
    fn required_switch_ignores_an_x25519_kx_hint() {
        static SWITCH: AtomicBool = AtomicBool::new(false);
        static REQUIRED: AtomicBool = AtomicBool::new(false);
        let provider = || {
            let mut provider = rustls::crypto::ring::default_provider();
            provider.kx_groups = kx_groups_with_switches(&SWITCH, &REQUIRED);
            Arc::new(provider)
        };
        let client = Arc::new(
            crate::config::tls_client_config_builder_with_provider(provider())
                .with_no_client_auth(),
        );
        // rustls' default store, for comparison.
        let default_client = client_config_with_provider(provider());
        let server = || server_config(&SWITCH);

        let (group, _, c, s) = handshake(client.clone(), server());
        assert_eq!(group, NamedGroup::X25519);
        assert_eq!(c, s);
        let (group, ..) = handshake(default_client.clone(), server());
        assert_eq!(group, NamedGroup::X25519);

        SWITCH.store(true, Ordering::Relaxed);
        REQUIRED.store(true, Ordering::Relaxed);
        assert!(
            ClientConnection::new(default_client, ServerName::try_from("localhost").unwrap())
                .is_err(),
            "the default store's X25519 hint refuses the ClientHello"
        );
        let (group, _, c, s) = handshake(client.clone(), server());
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        assert_eq!(c, s);
        // Again, after a hybrid session.
        let (group, ..) = handshake(client, server());
        assert_eq!(group, NamedGroup::X25519MLKEM768);
        // The server still accepts an X25519 client.
        let (group, ..) = handshake(client_config(&OFF), server());
        assert_eq!(group, NamedGroup::X25519);
    }

    #[test]
    fn off_provider_offers_only_x25519() {
        let groups = kx_groups_with_switch(&OFF);
        let usable: Vec<_> = groups
            .iter()
            .filter(|g| g.usable_for_version(ProtocolVersion::TLSv1_3))
            .map(|g| g.name())
            .collect();
        assert_eq!(usable, vec![NamedGroup::X25519]);
        // The first group (the initial key share) is X25519.
        let share = groups[0].start().unwrap();
        assert_eq!(share.group(), NamedGroup::X25519);
        assert_eq!(share.pub_key().len(), X25519_LEN);
        assert!(share.hybrid_component().is_none());
        let groups = kx_groups_with_switch(&ON);
        let usable: Vec<_> = groups
            .iter()
            .filter(|g| g.usable_for_version(ProtocolVersion::TLSv1_3))
            .map(|g| g.name())
            .collect();
        assert_eq!(usable, vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
        assert!(!groups[0].usable_for_version(ProtocolVersion::TLSv1_2));
        let share = groups[0].start().unwrap();
        assert_eq!(share.pub_key().len(), CLIENT_SHARE_LEN);
        assert_eq!(share.hybrid_component().unwrap().0, NamedGroup::X25519);
        // The default provider follows the process-wide switch, off.
        assert!(!is_enabled());
        assert_eq!(
            crate::crypto_provider().kx_groups[0].name(),
            NamedGroup::X25519
        );
        let _ = tls_client_config_builder();
    }

    /// The first flight of a client with `config`: the ClientHello record.
    fn client_hello(config: Arc<ClientConfig>) -> Vec<u8> {
        let mut client =
            ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        buf
    }

    /// `hello` (one TLS record holding a ClientHello) with its per-connection
    /// random values zeroed (the random, the legacy session id, every key
    /// share's public key) and its extensions sorted by type (rustls
    /// shuffles their order for every connection). What is left is what a
    /// peer or an observer sees: versions, cipher suites, every extension's
    /// bytes, groups, sizes.
    // Byte offsets of a ClientHello this test built (indexing panics on a
    // malformed one, which fails the test).
    #[allow(clippy::arithmetic_side_effects)]
    fn mask_client_hello(mut hello: Vec<u8>) -> Vec<u8> {
        fn u16_at(b: &[u8], i: usize) -> usize {
            usize::from(u16::from_be_bytes([b[i], b[i + 1]]))
        }
        assert_eq!(hello[0], 22, "handshake record");
        assert_eq!(hello[5], 1, "ClientHello");
        // Record header 5, handshake header 4, legacy_version 2.
        let mut i = 5 + 4 + 2;
        hello[i..i + 32].fill(0);
        i += 32;
        let session_id_len = usize::from(hello[i]);
        hello[i + 1..i + 1 + session_id_len].fill(0);
        i += 1 + session_id_len;
        i += 2 + u16_at(&hello, i); // cipher suites
        i += 1 + usize::from(hello[i]); // compression methods
        let end = i + 2 + u16_at(&hello, i);
        assert_eq!(end, hello.len());
        i += 2;
        let extensions_start = i;
        let mut extensions = Vec::new();
        while i < end {
            let (kind, len) = (u16_at(&hello, i), u16_at(&hello, i + 2));
            let body = i + 4;
            if kind == 0x0033 {
                // key_share: client_shares<2>, each group(2) key<2>.
                let mut j = body + 2;
                while j < body + len {
                    let key_len = u16_at(&hello, j + 2);
                    hello[j + 4..j + 4 + key_len].fill(0);
                    j += 4 + key_len;
                }
            }
            extensions.push(hello[i..body + len].to_vec());
            i = body + len;
        }
        assert_eq!(i, end);
        extensions.sort();
        hello.truncate(extensions_start);
        hello.extend(extensions.concat());
        hello
    }

    /// Review 3 nit: with the switch off, the ClientHello is byte for byte
    /// upstream's (the ring provider restricted to X25519, as
    /// `crypto_provider` was before X1), once the per-connection random
    /// values are masked; switched on, it is not.
    #[test]
    fn off_client_hello_is_upstream_byte_for_byte() {
        let upstream = {
            let mut provider = rustls::crypto::ring::default_provider();
            provider
                .kx_groups
                .retain(|kx| kx.name() == NamedGroup::X25519);
            Arc::new(provider)
        };
        let upstream_hello = mask_client_hello(client_hello(client_config_with_provider(upstream)));
        let off_hello = mask_client_hello(client_hello(client_config(&OFF)));
        assert_eq!(off_hello, upstream_hello);
        // The masking leaves the comparison meaningful: the hybrid hello
        // still differs.
        let on_hello = mask_client_hello(client_hello(client_config(&ON)));
        assert_ne!(on_hello, upstream_hello);
        // The process-wide provider (switch off) is upstream's too.
        let default_hello = mask_client_hello(client_hello(client_config_with_provider(Arc::new(
            crate::crypto_provider(),
        ))));
        assert_eq!(default_hello, upstream_hello);
    }

    #[test]
    fn server_completes_by_share_length() {
        // External audit I2: a server with the switch off runs no ML-KEM: a
        // hybrid-length share is refused (by X25519).
        let client = kx_groups_with_switch(&ON)[0].start().unwrap();
        assert!(
            kx_groups_with_switch(&OFF)[0]
                .start_and_complete(client.pub_key())
                .is_err()
        );
        // A classical share completes as X25519 whatever the switch (a flip
        // on between the choice and the completion).
        let classical = kx_groups_with_switch(&OFF)[0].start().unwrap();
        assert_eq!(
            kx_groups_with_switch(&ON)[0]
                .start_and_complete(classical.pub_key())
                .unwrap()
                .group,
            NamedGroup::X25519
        );
        // With the switch on, a hybrid share completes as the hybrid.
        let server = kx_groups_with_switch(&ON)[0]
            .start_and_complete(client.pub_key())
            .unwrap();
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(
            secret.secret_bytes().len(),
            MLKEM_SHARED_SECRET_LEN + X25519_LEN
        );
        // A truncated server share is refused.
        let client = kx_groups_with_switch(&ON)[0].start().unwrap();
        assert!(client.complete(&server.pub_key[1..]).is_err());
        // A forged ML-KEM part gives another secret (implicit rejection):
        // the handshake then fails at Finished.
        let client = kx_groups_with_switch(&ON)[0].start().unwrap();
        let server = kx_groups_with_switch(&ON)[0]
            .start_and_complete(client.pub_key())
            .unwrap();
        let mut forged = server.pub_key.clone();
        forged[5] ^= 1;
        let secret = client.complete(&forged).unwrap();
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
    }
}
