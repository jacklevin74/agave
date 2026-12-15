//! MF-2 attacker hooks, for local test clusters only.
//!
//! Compiled in only with the cargo feature `x1-test-hooks` (off by
//! default; `agave-validator --features x1-test-hooks`), and then active
//! only when their environment variable is set at start. Without the
//! feature every hook is a constant no-op, so a production build cannot
//! be switched by its environment.
//!
//! * `X1_TEST_MF2_UNKNOWN_BINDINGS=<identity>[,<identity>...]`, on the
//!   **server** under test: the QUIC (TPU), Votor and repair state of this
//!   node treats the anchored keys of these identities as unknown, as on a
//!   fresh node whose gossip binding of them has not arrived (or whose
//!   binding chunks a forger keeps from assembling). Gossip is unchanged
//!   (the binding is still held there, so the validator stays visible).
//! * `X1_TEST_MF2_SKIP_CLIENT_ATTESTATION=1`, on the **attacker**: this
//!   node sends no ML-DSA client attestation on its QUIC (TPU, TPU-forward,
//!   TPU-vote) and Votor connections, as a forger holding a validator's
//!   Ed25519 key but not its ML-DSA key would.
//!
//! With MF-2 fixed, the server gives the attacker (an identity listed in
//! `X1_TEST_MF2_UNKNOWN_BINDINGS`) no stake-weighted QUIC service, refuses
//! it on the Votor transport and serves its repair requests as unstaked
//! (counters `peer_refused_key_unknown`, `server_refused_key_unknown` and
//! `repair_requests_key_unknown` of datapoint
//! `x1_mldsa_network_attestations`).

use crate::committee::Committee;

/// Environment variable: the identities whose anchored keys this node's
/// QUIC, Votor and repair state treats as unknown.
pub const UNKNOWN_BINDINGS_ENV: &str = "X1_TEST_MF2_UNKNOWN_BINDINGS";
/// Environment variable: send no ML-DSA client attestation (`1`).
pub const SKIP_CLIENT_ATTESTATION_ENV: &str = "X1_TEST_MF2_SKIP_CLIENT_ATTESTATION";

/// Whether the hooks are compiled in (the `x1-test-hooks` feature).
pub const ENABLED: bool = cfg!(feature = "x1-test-hooks");

#[cfg(feature = "x1-test-hooks")]
mod enabled {
    use {
        solana_pubkey::Pubkey,
        std::{str::FromStr, sync::OnceLock},
    };

    pub(super) fn unknown_bindings() -> &'static [Pubkey] {
        static IDENTITIES: OnceLock<Vec<Pubkey>> = OnceLock::new();
        IDENTITIES.get_or_init(|| {
            let Ok(value) = std::env::var(super::UNKNOWN_BINDINGS_ENV) else {
                return vec![];
            };
            value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    Pubkey::from_str(s).unwrap_or_else(|e| {
                        panic!("{}: invalid identity {s}: {e}", super::UNKNOWN_BINDINGS_ENV)
                    })
                })
                .collect()
        })
    }

    pub(super) fn skip_client_attestation() -> bool {
        static SKIP: OnceLock<bool> = OnceLock::new();
        *SKIP.get_or_init(|| {
            std::env::var(super::SKIP_CLIENT_ATTESTATION_ENV).is_ok_and(|v| v == "1")
        })
    }
}

/// Server hook: drop the keys of the identities in
/// [`UNKNOWN_BINDINGS_ENV`] from `committee` (they stay anchored, see
/// [`Committee::forget_key`]). A no-op without the feature or the variable.
pub fn forget_keys(committee: &mut Committee) {
    #[cfg(feature = "x1-test-hooks")]
    for identity in enabled::unknown_bindings() {
        committee.forget_key(identity);
    }
    #[cfg(not(feature = "x1-test-hooks"))]
    let _ = committee;
}

/// Attacker hook: whether this node skips its ML-DSA client attestations
/// ([`SKIP_CLIENT_ATTESTATION_ENV`] is `1`). Always false without the
/// feature.
pub fn skip_client_attestation() -> bool {
    #[cfg(feature = "x1-test-hooks")]
    {
        enabled::skip_client_attestation()
    }
    #[cfg(not(feature = "x1-test-hooks"))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Off by default: without the feature the hooks do nothing, whatever
    /// the environment says.
    #[test]
    #[cfg(not(feature = "x1-test-hooks"))]
    fn hooks_are_off_without_the_feature() {
        const { assert!(!ENABLED) };
        assert!(!skip_client_attestation());
        let (mut committee, keys) =
            crate::committee::tests::make_committee(x1_mldsa_identity::Level::MlDsa44, &[1]);
        let before = committee.clone();
        forget_keys(&mut committee);
        assert_eq!(committee, before);
        assert!(committee.get(&keys[0].0).is_some());
    }

    /// With the feature and its variables (the only test in this process
    /// that reads them): the listed identity's key is dropped and it stays
    /// anchored; client attestations are skipped.
    #[test]
    #[cfg(feature = "x1-test-hooks")]
    fn hooks_follow_the_environment_with_the_feature() {
        let (mut committee, keys) =
            crate::committee::tests::make_committee(x1_mldsa_identity::Level::MlDsa44, &[1, 1]);
        let (forgotten, kept) = (keys[0].0, keys[1].0);
        // SAFETY: set before any reader (the hooks read them once).
        unsafe {
            std::env::set_var(UNKNOWN_BINDINGS_ENV, format!(" {forgotten} ,"));
            std::env::set_var(SKIP_CLIENT_ATTESTATION_ENV, "1");
        }
        const { assert!(ENABLED) };
        assert!(skip_client_attestation());
        forget_keys(&mut committee);
        assert!(committee.get(&forgotten).is_none());
        assert!(committee.is_anchored(&forgotten));
        assert!(committee.get(&kept).is_some());
        assert_eq!(committee.num_unkeyed(), 1);
    }
}
