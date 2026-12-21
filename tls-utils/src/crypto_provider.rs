use rustls::crypto::CryptoProvider;

pub fn crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    // Upstream: X25519 only. X1 (gap 8, `enable_mlkem_hybrid_kex`): the same
    // X25519 while the gate is off, X25519MLKEM768 first and X25519 as the
    // fallback while it is on (`crate::x1_hybrid_kex`).
    provider.kx_groups = crate::x1_hybrid_kex::kx_groups();
    provider
}
