//! SIMD-0759 typed transaction signers (transaction v2), with X1's ML-DSA-87
//! extension. See `docs/mldsa/TXV2-DESIGN.md`.
//!
//! A v2 transaction is a SIMD-0385 v1 message serialized with version byte
//! [`V2_PREFIX`], followed by one typed signature per required signer:
//!
//! ```text
//! scheme (1) || bump (0 or 1) || public_key (0 or PK_LEN) || signature (SIG_LEN)
//! ```
//!
//! An ML-DSA signer's address is derived like a program derived address of the
//! system program ([`derive_typed_signer_address`]) and its signature is a
//! pure ML-DSA signature over the message bytes, with that address as the
//! FIPS 204 context string.
//!
//! This is separate from the v1 native ML-DSA account scheme of the crate
//! root: different address derivation, signing context and wire layout.

use {solana_pubkey::Pubkey, solana_signature::Signature, std::fmt};

#[cfg(test)]
mod tests;

/// Version byte of a v2 message (`MESSAGE_VERSION_PREFIX | 2`).
pub const V2_PREFIX: u8 = 130;

/// Ed25519 typed signer scheme.
pub const SCHEME_ED25519: u8 = 0x00;
/// ML-DSA-44 typed signer scheme.
pub const SCHEME_ML_DSA_44: u8 = 0x01;
/// ML-DSA-87 typed signer scheme (X1 extension, needs `enable_mldsa_87`). It is
/// in the experimental range; custom v1 keeps its own [`crate::SCHEME_MLDSA_87`].
pub const SCHEME_ML_DSA_87: u8 = 0x80;

pub const ED25519_BUMP_LEN: usize = 0;
pub const ED25519_PUBLIC_KEY_LEN: usize = 0;
pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const ED25519_TYPED_SIGNATURE_LEN: usize = 65;

pub const ML_DSA_44_BUMP_LEN: usize = 1;
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub const ML_DSA_44_TYPED_SIGNATURE_LEN: usize = 3734;

pub const ML_DSA_87_BUMP_LEN: usize = 1;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;
pub const ML_DSA_87_TYPED_SIGNATURE_LEN: usize = 7221;

/// First seed of the typed signer address derivation.
pub const TYPED_SIGNER_SEED: &[u8] = b"typed-signer";
/// Trailing marker of program derived address hashing.
const PDA_MARKER: &[u8] = b"ProgramDerivedAddress";
/// Domain of [`derive_mldsa44_xi`].
pub const ML_DSA_44_KEY_DERIVE_DOMAIN: &[u8] = b"solana-ml-dsa-44-key-derive-v1";

/// Field lengths of a typed signature of one scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemeLayout {
    pub bump_len: usize,
    pub public_key_len: usize,
    pub signature_len: usize,
    /// Scheme byte plus the three fields.
    pub total_len: usize,
}

/// Layout of a scheme; `None` for unsupported schemes (including `0x02`).
pub const fn scheme_layout(scheme: u8) -> Option<SchemeLayout> {
    match scheme {
        SCHEME_ED25519 => Some(SchemeLayout {
            bump_len: ED25519_BUMP_LEN,
            public_key_len: ED25519_PUBLIC_KEY_LEN,
            signature_len: ED25519_SIGNATURE_LEN,
            total_len: ED25519_TYPED_SIGNATURE_LEN,
        }),
        SCHEME_ML_DSA_44 => Some(SchemeLayout {
            bump_len: ML_DSA_44_BUMP_LEN,
            public_key_len: ML_DSA_44_PUBLIC_KEY_LEN,
            signature_len: ML_DSA_44_SIGNATURE_LEN,
            total_len: ML_DSA_44_TYPED_SIGNATURE_LEN,
        }),
        SCHEME_ML_DSA_87 => Some(SchemeLayout {
            bump_len: ML_DSA_87_BUMP_LEN,
            public_key_len: ML_DSA_87_PUBLIC_KEY_LEN,
            signature_len: ML_DSA_87_SIGNATURE_LEN,
            total_len: ML_DSA_87_TYPED_SIGNATURE_LEN,
        }),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxV2Error {
    UnsupportedScheme(u8),
    /// `enable_mldsa_87` is not active.
    MlDsa87Disabled,
    /// A bump or public key is missing, or present where the scheme has none.
    UnexpectedField,
    InvalidPublicKeyLength,
    InvalidSignatureLength,
    /// The derived address is a point on the Ed25519 curve.
    AddressOnCurve,
    /// All 256 bumps give an on-curve address.
    NoViableBump,
    /// The public key and bump do not derive the signer address.
    AddressMismatch,
    VerificationFailed,
}

impl fmt::Display for TxV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme(s) => write!(f, "unsupported typed signature scheme {s:#04x}"),
            Self::MlDsa87Disabled => write!(f, "ML-DSA-87 typed signers are not enabled"),
            Self::UnexpectedField => {
                write!(f, "bump or public key does not match the signature scheme")
            }
            Self::InvalidPublicKeyLength => write!(f, "invalid public key length"),
            Self::InvalidSignatureLength => write!(f, "invalid signature length"),
            Self::AddressOnCurve => write!(f, "typed signer address is on the Ed25519 curve"),
            Self::NoViableBump => write!(f, "no off-curve typed signer address for public key"),
            Self::AddressMismatch => write!(f, "public key does not derive the signer address"),
            Self::VerificationFailed => write!(f, "typed signature failed to verify"),
        }
    }
}

impl std::error::Error for TxV2Error {}

/// Public key hash of an ML-DSA typed signer, checking scheme and key length.
fn public_key_hash(scheme: u8, public_key: &[u8]) -> Result<[u8; 32], TxV2Error> {
    let layout = match scheme {
        SCHEME_ML_DSA_44 | SCHEME_ML_DSA_87 => scheme_layout(scheme),
        _ => None,
    }
    .ok_or(TxV2Error::UnsupportedScheme(scheme))?;
    if public_key.len() != layout.public_key_len {
        return Err(TxV2Error::InvalidPublicKeyLength);
    }
    Ok(solana_sha256_hasher::hash(public_key).to_bytes())
}

/// The off-curve address for one bump, or `None` if the hash is on the curve.
fn address_for_bump(scheme: u8, public_key_hash: &[u8; 32], bump: u8) -> Option<Pubkey> {
    let system_program_id = Pubkey::default();
    let hash = solana_sha256_hasher::hashv(&[
        TYPED_SIGNER_SEED,
        &[scheme],
        public_key_hash,
        &[bump],
        system_program_id.as_ref(),
        PDA_MARKER,
    ]);
    let address = Pubkey::new_from_array(hash.to_bytes());
    (!address.is_on_curve()).then_some(address)
}

/// Address of an ML-DSA typed signer for a given bump. Any bump giving an
/// off-curve address is valid; it need not be the canonical one.
pub fn derive_typed_signer_address(
    scheme: u8,
    public_key: &[u8],
    bump: u8,
) -> Result<Pubkey, TxV2Error> {
    let hash = public_key_hash(scheme, public_key)?;
    address_for_bump(scheme, &hash, bump).ok_or(TxV2Error::AddressOnCurve)
}

/// Canonical (largest) bump and its address, as wallets should use.
pub fn find_typed_signer_address(scheme: u8, public_key: &[u8]) -> Result<(Pubkey, u8), TxV2Error> {
    let hash = public_key_hash(scheme, public_key)?;
    (0..=u8::MAX)
        .rev()
        .find_map(|bump| address_for_bump(scheme, &hash, bump).map(|address| (address, bump)))
        .ok_or(TxV2Error::NoViableBump)
}

/// The FIPS 204 key generation seed `xi` of an ML-DSA-44 typed signer.
pub fn derive_mldsa44_xi(seed: &[u8; 32]) -> [u8; 32] {
    solana_sha256_hasher::hashv(&[ML_DSA_44_KEY_DERIVE_DOMAIN, seed]).to_bytes()
}

/// The 64-byte identifier of a typed signature, for maps keyed by
/// [`Signature`]: an Ed25519 signature is itself; an ML-DSA signature is
/// `sha256(sig) || sha256(0x01 || sig)`.
pub fn representative_signature(
    scheme: u8,
    signature_bytes: &[u8],
) -> Result<Signature, TxV2Error> {
    let layout = scheme_layout(scheme).ok_or(TxV2Error::UnsupportedScheme(scheme))?;
    if signature_bytes.len() != layout.signature_len {
        return Err(TxV2Error::InvalidSignatureLength);
    }
    if scheme == SCHEME_ED25519 {
        return Signature::try_from(signature_bytes).map_err(|_| TxV2Error::InvalidSignatureLength);
    }
    let mut id = [0u8; 64];
    id[..32].copy_from_slice(&solana_sha256_hasher::hash(signature_bytes).to_bytes());
    id[32..].copy_from_slice(&solana_sha256_hasher::hashv(&[&[1u8], signature_bytes]).to_bytes());
    Ok(Signature::from(id))
}

/// Verify one typed signature of `message_bytes` (the serialized v2 message,
/// version byte included) by the signer `expected_address`. Stateless.
///
/// `bump` and `public_key` must be `None` for Ed25519 and `Some` for ML-DSA.
#[cfg(feature = "verify")]
pub fn verify_typed_signature(
    scheme: u8,
    bump: Option<u8>,
    public_key: Option<&[u8]>,
    signature: &[u8],
    message_bytes: &[u8],
    expected_address: &Pubkey,
    enable_mldsa_87: bool,
) -> Result<(), TxV2Error> {
    let level = match scheme {
        SCHEME_ED25519 => None,
        SCHEME_ML_DSA_44 => Some(x1_mldsa_verify::Level::MlDsa44),
        SCHEME_ML_DSA_87 if enable_mldsa_87 => Some(x1_mldsa_verify::Level::MlDsa87),
        SCHEME_ML_DSA_87 => return Err(TxV2Error::MlDsa87Disabled),
        _ => return Err(TxV2Error::UnsupportedScheme(scheme)),
    };
    let Some(level) = level else {
        if bump.is_some() || public_key.is_some() {
            return Err(TxV2Error::UnexpectedField);
        }
        let signature =
            Signature::try_from(signature).map_err(|_| TxV2Error::InvalidSignatureLength)?;
        return signature
            .verify(expected_address.as_ref(), message_bytes)
            .then_some(())
            .ok_or(TxV2Error::VerificationFailed);
    };
    let (Some(bump), Some(public_key)) = (bump, public_key) else {
        return Err(TxV2Error::UnexpectedField);
    };
    if signature.len() != level.signature_size() {
        return Err(TxV2Error::InvalidSignatureLength);
    }
    if derive_typed_signer_address(scheme, public_key, bump)? != *expected_address {
        return Err(TxV2Error::AddressMismatch);
    }
    x1_mldsa_verify::verify(
        level,
        public_key,
        message_bytes,
        expected_address.as_ref(),
        signature,
    )
    .map_err(|_| TxV2Error::VerificationFailed)
}

/// The fields of one typed signature, as [`verify_typed_signature`] takes them.
#[cfg(feature = "verify")]
#[derive(Clone, Copy, Debug)]
pub struct TypedSignatureFields<'a> {
    pub scheme: u8,
    pub bump: Option<u8>,
    /// `None` for Ed25519.
    pub public_key: Option<&'a [u8]>,
    pub signature: &'a [u8],
}

/// Verify the typed signatures of a v2 transaction against its required
/// signers, in order. Fails unless there is exactly one signature per signer
/// and at least one signer.
#[cfg(feature = "verify")]
pub fn verify_typed_signers<'a>(
    signatures: impl IntoIterator<Item = TypedSignatureFields<'a>>,
    message_bytes: &[u8],
    signers: &[Pubkey],
    enable_mldsa_87: bool,
) -> bool {
    let mut remaining = signers.iter();
    let all_valid = signatures.into_iter().all(|fields| {
        remaining.next().is_some_and(|signer| {
            verify_typed_signature(
                fields.scheme,
                fields.bump,
                fields.public_key,
                fields.signature,
                message_bytes,
                signer,
                enable_mldsa_87,
            )
            .is_ok()
        })
    });
    all_valid && !signers.is_empty() && remaining.next().is_none()
}

/// Client-side ML-DSA keys and v2 transaction building (tests and tooling).
#[cfg(feature = "builder")]
pub mod builder {
    use {
        super::*,
        ml_dsa::{KeyExport, MlDsa44, MlDsa87, SigningKey},
        solana_message::v1,
        solana_signer::Signer,
        zeroize::Zeroize,
    };

    enum Inner {
        P44(Box<SigningKey<MlDsa44>>),
        P87(Box<SigningKey<MlDsa87>>),
    }

    /// An ML-DSA key of a v2 typed signer (the signing key zeroizes itself).
    pub struct TypedMlDsaKeypair {
        signing_key: Inner,
        public_key: Vec<u8>,
    }

    impl TypedMlDsaKeypair {
        /// ML-DSA-44 key of a wallet seed, through [`derive_mldsa44_xi`]
        /// (SIMD-0759).
        pub fn from_seed_44(seed: &[u8; 32]) -> Self {
            let mut xi = derive_mldsa44_xi(seed);
            let key = SigningKey::<MlDsa44>::from_seed(&xi.into());
            xi.zeroize();
            Self {
                public_key: key.as_ref().to_bytes().to_vec(),
                signing_key: Inner::P44(Box::new(key)),
            }
        }

        /// ML-DSA-87 key from its FIPS 204 seed `xi`, used as is: SIMD-0759
        /// defines no derivation for this X1 extension.
        pub fn from_xi_87(xi: &[u8; 32]) -> Self {
            let key = SigningKey::<MlDsa87>::from_seed(&(*xi).into());
            Self {
                public_key: key.as_ref().to_bytes().to_vec(),
                signing_key: Inner::P87(Box::new(key)),
            }
        }

        pub fn scheme(&self) -> u8 {
            match self.signing_key {
                Inner::P44(_) => SCHEME_ML_DSA_44,
                Inner::P87(_) => SCHEME_ML_DSA_87,
            }
        }

        pub fn public_key(&self) -> &[u8] {
            &self.public_key
        }

        /// Canonical address and bump of this key.
        pub fn find_address(&self) -> Result<(Pubkey, u8), TxV2Error> {
            find_typed_signer_address(self.scheme(), &self.public_key)
        }

        /// Sign with context `address`: deterministic if `rnd` is `None`,
        /// otherwise the hedged FIPS 204 variant with that randomness.
        fn sign(&self, message: &[u8], address: &Pubkey, rnd: Option<[u8; 32]>) -> Vec<u8> {
            const MSG: &str = "context is shorter than 256 bytes";
            let context: &[u8] = address.as_ref();
            // FIPS 204 pure ML-DSA message: 0 || len(ctx) || ctx || M.
            let header = [0, 32];
            let parts: [&[u8]; 3] = [&header, context, message];
            match (&self.signing_key, rnd) {
                (Inner::P44(key), None) => key
                    .expanded_key()
                    .sign_deterministic(message, context)
                    .expect(MSG)
                    .encode()
                    .to_vec(),
                (Inner::P87(key), None) => key
                    .expanded_key()
                    .sign_deterministic(message, context)
                    .expect(MSG)
                    .encode()
                    .to_vec(),
                (Inner::P44(key), Some(rnd)) => key
                    .expanded_key()
                    .sign_internal(&parts, &rnd.into())
                    .encode()
                    .to_vec(),
                (Inner::P87(key), Some(rnd)) => key
                    .expanded_key()
                    .sign_internal(&parts, &rnd.into())
                    .encode()
                    .to_vec(),
            }
        }
    }

    impl fmt::Debug for TypedMlDsaKeypair {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("TypedMlDsaKeypair")
                .field("scheme", &self.scheme())
                .finish_non_exhaustive()
        }
    }

    /// One signer of a v2 transaction.
    #[derive(Clone, Copy)]
    pub enum TypedSigner<'a> {
        Ed25519(&'a dyn Signer),
        MlDsa {
            key: &'a TypedMlDsaKeypair,
            bump: u8,
            /// Hedged signing randomness; `None` signs deterministically.
            rnd: Option<[u8; 32]>,
        },
    }

    impl<'a> TypedSigner<'a> {
        /// Deterministic signer with the canonical bump.
        pub fn ml_dsa(key: &'a TypedMlDsaKeypair) -> Result<Self, TxV2Error> {
            let (_, bump) = key.find_address()?;
            Ok(Self::MlDsa {
                key,
                bump,
                rnd: None,
            })
        }

        /// The account key this signer signs for.
        pub fn address(&self) -> Result<Pubkey, TxV2Error> {
            match self {
                Self::Ed25519(signer) => Ok(signer.pubkey()),
                Self::MlDsa { key, bump, .. } => {
                    derive_typed_signer_address(key.scheme(), key.public_key(), *bump)
                }
            }
        }
    }

    /// One typed signature as carried on the wire.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TypedSignature {
        pub scheme: u8,
        pub bump: Option<u8>,
        pub public_key: Option<Vec<u8>>,
        pub signature: Vec<u8>,
    }

    impl TypedSignature {
        /// Append `scheme || bump || public_key || signature`.
        pub fn write_to(&self, out: &mut Vec<u8>) {
            out.push(self.scheme);
            out.extend(self.bump);
            if let Some(public_key) = &self.public_key {
                out.extend_from_slice(public_key);
            }
            out.extend_from_slice(&self.signature);
        }
    }

    /// A signed v2 transaction.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct V2Transaction {
        /// The signed bytes: the message, starting with [`V2_PREFIX`].
        pub message_bytes: Vec<u8>,
        /// One per required signer, in account key order.
        pub signatures: Vec<TypedSignature>,
    }

    impl V2Transaction {
        /// The exact wire bytes.
        pub fn serialize(&self) -> Vec<u8> {
            let mut out = self.message_bytes.clone();
            for signature in &self.signatures {
                signature.write_to(&mut out);
            }
            out
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BuildError {
        /// No signer was given for the required signer at this index.
        MissingSigner(usize),
        /// A signer does not correspond to any required signer.
        UnusedSigner,
        /// The message has fewer account keys than required signatures.
        MissingSignerKey,
        Signer,
        TxV2(TxV2Error),
    }

    impl fmt::Display for BuildError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::MissingSigner(i) => write!(f, "missing signer for account {i}"),
                Self::UnusedSigner => write!(f, "signer is not a signer of the message"),
                Self::MissingSignerKey => write!(f, "more signatures than account keys"),
                Self::Signer => write!(f, "Ed25519 signer failed"),
                Self::TxV2(e) => e.fmt(f),
            }
        }
    }

    impl std::error::Error for BuildError {}

    impl From<TxV2Error> for BuildError {
        fn from(e: TxV2Error) -> Self {
            Self::TxV2(e)
        }
    }

    /// The v2 serialization of a v1 message: identical but for the version
    /// byte.
    pub fn serialize_v2_message(message: &v1::Message) -> Vec<u8> {
        let mut bytes = message.serialize();
        bytes[0] = V2_PREFIX;
        bytes
    }

    /// Sign `message` as a v2 transaction. `signers` may be in any order; each
    /// is matched to the account key equal to its address. Does not enforce
    /// size limits or feature gates.
    pub fn build_v2_transaction(
        message: &v1::Message,
        signers: &[TypedSigner<'_>],
    ) -> Result<V2Transaction, BuildError> {
        let keys = message
            .account_keys
            .get(..usize::from(message.header.num_required_signatures))
            .ok_or(BuildError::MissingSignerKey)?;
        let message_bytes = serialize_v2_message(message);
        let addresses = signers
            .iter()
            .map(TypedSigner::address)
            .collect::<Result<Vec<_>, _>>()?;
        if addresses.iter().any(|address| !keys.contains(address)) {
            return Err(BuildError::UnusedSigner);
        }
        let signatures = keys
            .iter()
            .enumerate()
            .map(|(i, address)| {
                let signer = signers
                    .iter()
                    .zip(&addresses)
                    .find_map(|(signer, a)| (a == address).then_some(signer))
                    .ok_or(BuildError::MissingSigner(i))?;
                Ok(match signer {
                    TypedSigner::Ed25519(signer) => TypedSignature {
                        scheme: SCHEME_ED25519,
                        bump: None,
                        public_key: None,
                        signature: signer
                            .try_sign_message(&message_bytes)
                            .map_err(|_| BuildError::Signer)?
                            .as_ref()
                            .to_vec(),
                    },
                    TypedSigner::MlDsa { key, bump, rnd } => TypedSignature {
                        scheme: key.scheme(),
                        bump: Some(*bump),
                        public_key: Some(key.public_key().to_vec()),
                        signature: key.sign(&message_bytes, address, *rnd),
                    },
                })
            })
            .collect::<Result<Vec<_>, BuildError>>()?;
        Ok(V2Transaction {
            message_bytes,
            signatures,
        })
    }
}
