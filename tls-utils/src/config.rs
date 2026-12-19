use {
    rustls::{
        ClientConfig, ConfigBuilder, NamedGroup, ServerConfig,
        client::{
            ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls12ClientSessionValue,
            Tls13ClientSessionValue, WantsClientCert,
        },
        crypto::CryptoProvider,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
        server::WantsServerCert,
    },
    std::sync::Arc,
};

/// The client side of every QUIC endpoint: [`crate::crypto_provider`], no
/// server certificate check, and a session store without key-exchange
/// hints ([`NoKxHintSessionStore`]).
pub fn tls_client_config_builder() -> TlsClientConfigBuilder {
    tls_client_config_builder_with_provider(Arc::new(crate::crypto_provider()))
}

/// [`tls_client_config_builder`] with another provider (tests).
pub(crate) fn tls_client_config_builder_with_provider(
    provider: Arc<CryptoProvider>,
) -> TlsClientConfigBuilder {
    TlsClientConfigBuilder(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(crate::SkipServerVerification::new()),
    )
}

/// PR4 e2e M1: [`tls_client_config_builder`]'s builder. Its configs
/// resume through [`NoKxHintSessionStore`]; otherwise as rustls'
/// `ConfigBuilder<ClientConfig, WantsClientCert>`.
pub struct TlsClientConfigBuilder(ConfigBuilder<ClientConfig, WantsClientCert>);

impl TlsClientConfigBuilder {
    pub fn with_client_auth_cert(
        self,
        cert_chain: Vec<CertificateDer<'static>>,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<ClientConfig, rustls::Error> {
        self.0
            .with_client_auth_cert(cert_chain, key_der)
            .map(with_no_kx_hint)
    }

    pub fn with_no_client_auth(self) -> ClientConfig {
        with_no_kx_hint(self.0.with_no_client_auth())
    }
}

fn with_no_kx_hint(mut config: ClientConfig) -> ClientConfig {
    config.resumption = Resumption::store(Arc::new(NoKxHintSessionStore::default()));
    config
}

/// PR4 e2e M1: rustls' default client session store (256 entries), except
/// that it never returns a key-exchange hint. rustls starts a handshake
/// with the group the store remembers for the server name; a connection
/// made while the hybrid was off ([`crate::x1_hybrid_kex`]) leaves X25519
/// there, which with the hybrid required (SIGAUDIT GD7,
/// `require_mldsa_tpu_identity`) resolves to `ClassicalFallback`, whose
/// `start` refuses: the ClientHello cannot be built and quinn panics on
/// that error. Without a hint the first usable group is used: X25519MLKEM768
/// while the hybrid is on, X25519 while off. A server that wants another
/// group still asks with a HelloRetryRequest (refused while required).
/// Session tickets are kept as by the default store.
#[derive(Debug)]
pub struct NoKxHintSessionStore(ClientSessionMemoryCache);

impl Default for NoKxHintSessionStore {
    fn default() -> Self {
        Self(ClientSessionMemoryCache::new(256))
    }
}

impl ClientSessionStore for NoKxHintSessionStore {
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.0.set_tls12_session(server_name, value)
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.0.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.0.remove_tls12_session(server_name)
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.0.insert_tls13_ticket(server_name, value)
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.0.take_tls13_ticket(server_name)
    }
}

pub fn tls_server_config_builder() -> ConfigBuilder<ServerConfig, WantsServerCert> {
    ServerConfig::builder_with_provider(Arc::new(crate::crypto_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(crate::SkipClientVerification::new())
}
