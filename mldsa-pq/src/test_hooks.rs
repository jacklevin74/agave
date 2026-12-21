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
//!   node is built as if the gossip bindings of these identities had not
//!   arrived, as on a fresh node (or one whose binding chunks a forger keeps
//!   from assembling): the bindings are hidden from
//!   [`crate::committee::Committee::from_identity_cache_hiding`], so whether the identity
//!   must still attest is decided from the on-chain anchors, by the code
//!   under test (review S2). An identity without an anchor or without stake
//!   is therefore unaffected. Gossip is unchanged (the binding is still held
//!   there, so the validator stays visible).
//! * `X1_TEST_MF2_SKIP_CLIENT_ATTESTATION=1`, on the **attacker**: this
//!   node sends no ML-DSA client attestation on its QUIC (TPU, TPU-forward,
//!   TPU-vote) and Votor connections, as a forger holding a validator's
//!   Ed25519 key but not its ML-DSA key would.
//! * `X1_TEST_DROP_TURBINE_FIRST_SLOT=1` (PR4 first-slot SafeToNotar), on a
//!   **receiver**: this node's window service drops every shred of the
//!   first slot of a leader window that did not come from repair, so those
//!   blocks reach it only through repair (after retransmitting them as
//!   usual). Its notarize-fallback votes for such blocks then depend on the
//!   held-SafeToNotar path.
//!
//! With MF-2 fixed, the server gives the attacker (an identity listed in
//! `X1_TEST_MF2_UNKNOWN_BINDINGS`) no stake-weighted QUIC service, refuses
//! it on the Votor transport and serves its repair requests as unstaked
//! (counters `peer_refused_key_unknown`, `server_refused_key_unknown` and
//! `repair_requests_key_unknown` of datapoint
//! `x1_mldsa_network_attestations`).

use solana_pubkey::Pubkey;

/// Environment variable: the identities whose anchored keys this node's
/// QUIC, Votor and repair state treats as unknown.
pub const UNKNOWN_BINDINGS_ENV: &str = "X1_TEST_MF2_UNKNOWN_BINDINGS";
/// Environment variable: send no ML-DSA client attestation (`1`).
pub const SKIP_CLIENT_ATTESTATION_ENV: &str = "X1_TEST_MF2_SKIP_CLIENT_ATTESTATION";
/// Environment variable: drop the turbine shreds of every leader window's
/// first slot (`1`).
pub const DROP_TURBINE_FIRST_SLOT_ENV: &str = "X1_TEST_DROP_TURBINE_FIRST_SLOT";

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

    pub(super) fn drop_turbine_first_slot() -> bool {
        static DROP: OnceLock<bool> = OnceLock::new();
        *DROP.get_or_init(|| {
            std::env::var(super::DROP_TURBINE_FIRST_SLOT_ENV).is_ok_and(|v| v == "1")
        })
    }
}

/// Server hook: the identities in [`UNKNOWN_BINDINGS_ENV`], whose gossip
/// bindings the identity service hides when it builds the QUIC, Votor and
/// repair committee ([`crate::committee::Committee::from_identity_cache_hiding`]). Always
/// empty without the feature or the variable.
pub fn unknown_bindings() -> &'static [Pubkey] {
    #[cfg(feature = "x1-test-hooks")]
    {
        enabled::unknown_bindings()
    }
    #[cfg(not(feature = "x1-test-hooks"))]
    {
        &[]
    }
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

/// Receiver hook: whether this node drops the turbine shreds of every
/// leader window's first slot ([`DROP_TURBINE_FIRST_SLOT_ENV`] is `1`).
/// Always false without the feature.
pub fn drop_turbine_first_slot() -> bool {
    #[cfg(feature = "x1-test-hooks")]
    {
        enabled::drop_turbine_first_slot()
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
        assert!(!drop_turbine_first_slot());
        assert!(unknown_bindings().is_empty());
    }

    /// With the feature and its variables (the only test in this process
    /// that reads them): the listed identity's binding is hidden, so the
    /// committee records it as anchored without a key (decided from its
    /// anchor); a listed identity without an anchor stays unanchored; client
    /// attestations are skipped.
    #[test]
    #[cfg(feature = "x1-test-hooks")]
    fn hooks_follow_the_environment_with_the_feature() {
        use {
            crate::committee::{Committee, tests::anchored_cache},
            x1_mldsa_identity::{Level, MlDsaIdentityKeypair},
        };
        let key = |seed: u8| MlDsaIdentityKeypair::from_seed(Level::MlDsa44, &[seed; 32]).unwrap();
        let (hidden, kept, unanchored) = (
            Pubkey::new_unique(),
            Pubkey::new_unique(),
            Pubkey::new_unique(),
        );
        let (k1, k2) = (key(1), key(2));
        // SAFETY: set before any reader (the hooks read them once).
        unsafe {
            std::env::set_var(UNKNOWN_BINDINGS_ENV, format!(" {hidden} ,{unanchored}"));
            std::env::set_var(SKIP_CLIENT_ATTESTATION_ENV, "1");
        }
        const { assert!(ENABLED) };
        assert!(skip_client_attestation());
        assert_eq!(unknown_bindings(), &[hidden, unanchored]);
        let cache = anchored_cache(&[(hidden, &k1, true), (kept, &k2, true)]);
        let committee = Committee::from_identity_cache_hiding(
            [(hidden, 1), (kept, 1), (unanchored, 1)],
            &cache,
            unknown_bindings(),
        );
        assert!(committee.get(&hidden).is_none());
        assert!(committee.is_anchored(&hidden));
        assert!(committee.get(&kept).is_some());
        assert!(!committee.is_anchored(&unanchored));
        assert_eq!(committee.num_unkeyed(), 1);
    }
}
