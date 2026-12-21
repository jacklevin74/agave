//! X1 post-quantum gap closure: prototypes on ML-DSA (FIPS 204).
//!
//! The ML-DSA port protects block authorship (the per-slot leader signature,
//! checked against the on-chain identity anchor). The signature audit of
//! PR #3 lists ten paths that are still classical (`docs/x1-pq/README.md`).
//! This crate holds the parts of their fixes that do not depend on the
//! validator's network or consensus crates, so they can be specified and
//! tested on their own before they are wired in behind their feature gates:
//!
//! * [`finality`] (gap 1, `enable_mldsa_finality_checkpoints`): ML-DSA
//!   finality checkpoint votes and certificates, next to the BLS
//!   certificates of Votor.
//! * [`fragment`] (gaps 1, 7, 8): carrying an ML-DSA-signed object larger
//!   than one 1,232-byte packet in several packets.
//! * [`committee`]: the stake-weighted committee of anchored ML-DSA keys
//!   that verifies certificates and attestations.
//! * [`slot_equivocation`] (gap 6, `enable_mldsa_shred_equivocation_proofs`):
//!   leader equivocation proven by two ML-DSA slot signatures, and the
//!   duplicate-shred rule that uses it.
//! * [`attestation`] (gaps 7 and 8, `enable_mldsa_crds_attestation`,
//!   `enable_mldsa_peer_attestation`): ML-DSA attestations of gossip values
//!   and of QUIC/TLS sessions (over the TLS exporter).
//! * [`peer_attestation`] (gap 8): the shared state the QUIC servers and
//!   clients use to send and check [`attestation::PeerAttestation`]s, and,
//!   with the `quic` feature, the quinn side of it.
//! * [`rekey`] (gap 5, `enable_mldsa_account_rekey`): the rule for an
//!   Ed25519 address that committed to an ML-DSA key.
//! * [`repair_session`] (gap 9, `enable_mldsa_repair_sessions`): one ML-DSA
//!   grant per repair session, then 32-byte hash-chain tokens per request.
//!
//! Every verification goes through `x1-mldsa-verify` (AWS-LC), every
//! signature is made by an identity key with one of the PQ protocol
//! contexts (`x1_mldsa_identity::PQ_PROTOCOL_CONTEXTS`).

pub mod attestation;
pub mod checkpoint_committee;
pub mod committee;
pub mod fec_signature;
pub mod finality;
pub mod fragment;
pub mod peer_attestation;
pub mod rekey;
pub mod repair_ping;
pub mod repair_session;
pub mod slot_equivocation;
pub mod test_hooks;

pub use x1_mldsa_identity::Level;
