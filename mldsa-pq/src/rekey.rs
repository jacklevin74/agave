//! Gap 5 (`enable_mldsa_account_rekey`): the authorization rule for an
//! on-curve (Ed25519) address that has registered a re-key commitment to
//! an ML-DSA key. See `docs/x1-pq/05-user-transactions.md`.
//!
//! The ML-DSA signature itself is verified by the existing account-auth
//! precompile (`x1_mldsa_account`), which hands sigverify the (scheme,
//! public key) pairs it verified against the transaction. This module is
//! the pure decision on top: does a verified key open the signer's
//! commitment, and is that required in the current phase.

use {solana_pubkey::Pubkey, solana_sha256_hasher::hashv};

/// Domain of a re-key commitment.
pub const REKEY_COMMITMENT_DOMAIN: &[u8] = b"x1-mldsa-rekey-v1";

/// `SHA-256(domain || parameter set || public key)`.
pub fn rekey_commitment(parameter_set: u8, public_key: &[u8]) -> [u8; 32] {
    hashv(&[REKEY_COMMITMENT_DOMAIN, &[parameter_set], public_key]).to_bytes()
}

/// The on-chain record of one re-keyed address (a PDA of the re-key
/// program in the full design).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RekeyRecord {
    pub address: Pubkey,
    pub parameter_set: u8,
    pub commitment: [u8; 32],
    pub registered_slot: u64,
}

impl RekeyRecord {
    pub fn opens(&self, parameter_set: u8, public_key: &[u8]) -> bool {
        parameter_set == self.parameter_set
            && rekey_commitment(parameter_set, public_key) == self.commitment
    }
}

/// Network phase of the re-key rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// `enable_mldsa_account_rekey` only: records can be registered, Ed25519
    /// still authorizes alone.
    Registration,
    /// The later sunset gate: a re-keyed address needs its ML-DSA key.
    Sunset {
        /// Governance policy for addresses without a record.
        refuse_unprotected: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerDecision {
    Allowed,
    /// Re-keyed address, no (or another) verified ML-DSA key.
    MissingMlDsa,
    /// Sunset with `refuse_unprotected`, address never re-keyed.
    Unprotected,
}

/// Decide an Ed25519 signer `address` whose Ed25519 signature has already
/// verified. `verified_keys`: the (parameter set, public key) pairs the auth
/// precompile verified for this transaction and this signer.
pub fn authorize_ed25519_signer(
    phase: Phase,
    record: Option<&RekeyRecord>,
    verified_keys: &[(u8, &[u8])],
) -> SignerDecision {
    match (phase, record) {
        (Phase::Registration, _) => SignerDecision::Allowed,
        (Phase::Sunset { .. }, Some(record)) => {
            if verified_keys
                .iter()
                .any(|(set, key)| record.opens(*set, key))
            {
                SignerDecision::Allowed
            } else {
                SignerDecision::MissingMlDsa
            }
        }
        (Phase::Sunset { refuse_unprotected }, None) => {
            if refuse_unprotected {
                SignerDecision::Unprotected
            } else {
                SignerDecision::Allowed
            }
        }
    }
}

/// A record update (new key) is valid only if authorized by the key the
/// current record commits to: an Ed25519 forger cannot re-point it.
pub fn may_replace_record(current: &RekeyRecord, verified_keys: &[(u8, &[u8])]) -> bool {
    verified_keys
        .iter()
        .any(|(set, key)| current.opens(*set, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rekey_rule() {
        let key = vec![7u8; 1312];
        let other = vec![8u8; 1312];
        let record = RekeyRecord {
            address: Pubkey::new_unique(),
            parameter_set: 44,
            commitment: rekey_commitment(44, &key),
            registered_slot: 5,
        };
        let sunset = Phase::Sunset {
            refuse_unprotected: false,
        };
        let strict = Phase::Sunset {
            refuse_unprotected: true,
        };
        use SignerDecision::*;
        // Registration phase: Ed25519 alone, as today.
        assert_eq!(
            authorize_ed25519_signer(Phase::Registration, Some(&record), &[]),
            Allowed
        );
        // Sunset: the re-keyed address needs its committed key.
        assert_eq!(
            authorize_ed25519_signer(sunset, Some(&record), &[]),
            MissingMlDsa
        );
        assert_eq!(
            authorize_ed25519_signer(sunset, Some(&record), &[(44, &other)]),
            MissingMlDsa
        );
        // Same bytes under another parameter set do not open it.
        assert_eq!(
            authorize_ed25519_signer(sunset, Some(&record), &[(87, &key)]),
            MissingMlDsa
        );
        assert_eq!(
            authorize_ed25519_signer(sunset, Some(&record), &[(44, &other), (44, &key)]),
            Allowed
        );
        // Unprotected addresses: governance policy.
        assert_eq!(authorize_ed25519_signer(sunset, None, &[]), Allowed);
        assert_eq!(authorize_ed25519_signer(strict, None, &[]), Unprotected);
        // Only the committed key may re-point the record.
        assert!(!may_replace_record(&record, &[]));
        assert!(!may_replace_record(&record, &[(44, &other)]));
        assert!(may_replace_record(&record, &[(44, &key)]));
    }
}
