//! SIMD-0759 typed transaction signatures.
//!
//! ```text
//! typed_signature = scheme (1) || bump (BUMP_LEN) || public_key (PK_LEN) || signature (SIG_LEN)
//! ```
//!
//! This module checks the encoding only. It does not verify signatures or the
//! derivation of signer addresses from typed public keys.

use {
    alloc::{boxed::Box, vec::Vec},
    core::fmt,
    solana_signature::Signature,
};

/// Ed25519.
pub const SCHEME_ED25519: u8 = 0x00;
/// ML-DSA-44.
pub const SCHEME_ML_DSA_44: u8 = 0x01;
/// ML-DSA-87 (X1 extension), in the experimental range so that it cannot collide
/// with a scheme a later SIMD assigns.
pub const SCHEME_ML_DSA_87: u8 = 0x80;

pub const ED25519_SIGNATURE_LEN: usize = 64;
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2420;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4627;

/// Why a typed signature, or a list of them, could not be encoded or decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypedSignatureError {
    UnknownScheme(u8),
    Truncated,
    TrailingBytes,
    /// The signature count does not match `num_required_signatures`.
    SignatureCountMismatch,
    /// A transaction's signatures are not the identifiers of its typed
    /// signatures.
    IdentifierMismatch,
    /// The transaction does not start with a well-formed v2 message.
    InvalidMessage,
}

impl fmt::Display for TypedSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownScheme(scheme) => write!(f, "unknown signature scheme {scheme:#04x}"),
            Self::Truncated => f.write_str("truncated transaction"),
            Self::TrailingBytes => f.write_str("trailing bytes after the last signature"),
            Self::SignatureCountMismatch => f.write_str("signature count mismatch"),
            Self::IdentifierMismatch => f.write_str("signature identifier mismatch"),
            Self::InvalidMessage => f.write_str("invalid v2 message"),
        }
    }
}

impl core::error::Error for TypedSignatureError {}

/// A known signature scheme and the lengths of its fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SignatureScheme {
    Ed25519 = SCHEME_ED25519,
    MlDsa44 = SCHEME_ML_DSA_44,
    MlDsa87 = SCHEME_ML_DSA_87,
}

impl TryFrom<u8> for SignatureScheme {
    type Error = TypedSignatureError;

    fn try_from(scheme: u8) -> Result<Self, Self::Error> {
        match scheme {
            SCHEME_ED25519 => Ok(Self::Ed25519),
            SCHEME_ML_DSA_44 => Ok(Self::MlDsa44),
            SCHEME_ML_DSA_87 => Ok(Self::MlDsa87),
            _ => Err(TypedSignatureError::UnknownScheme(scheme)),
        }
    }
}

impl SignatureScheme {
    pub const fn bump_len(self) -> usize {
        match self {
            Self::Ed25519 => 0,
            Self::MlDsa44 | Self::MlDsa87 => 1,
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 0,
            Self::MlDsa44 => ML_DSA_44_PUBLIC_KEY_LEN,
            Self::MlDsa87 => ML_DSA_87_PUBLIC_KEY_LEN,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => ED25519_SIGNATURE_LEN,
            Self::MlDsa44 => ML_DSA_44_SIGNATURE_LEN,
            Self::MlDsa87 => ML_DSA_87_SIGNATURE_LEN,
        }
    }

    /// Encoded length of a typed signature, including the scheme byte.
    pub const fn encoded_len(self) -> usize {
        1usize
            .saturating_add(self.bump_len())
            .saturating_add(self.public_key_len())
            .saturating_add(self.signature_len())
    }
}

/// The fields of one encoded typed signature, borrowed from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypedSignatureRef<'a> {
    pub scheme: SignatureScheme,
    /// `None` for Ed25519.
    pub bump: Option<u8>,
    /// Empty for Ed25519.
    pub public_key: &'a [u8],
    pub signature: &'a [u8],
}

impl<'a> TypedSignatureRef<'a> {
    /// Split one typed signature off the front of `bytes`, advancing it.
    /// `bytes` is left unchanged on error.
    pub fn parse(bytes: &mut &'a [u8]) -> Result<Self, TypedSignatureError> {
        let (&scheme, rest) = bytes.split_first().ok_or(TypedSignatureError::Truncated)?;
        let scheme = SignatureScheme::try_from(scheme)?;
        let (bump, rest) = rest
            .split_at_checked(scheme.bump_len())
            .ok_or(TypedSignatureError::Truncated)?;
        let (public_key, rest) = rest
            .split_at_checked(scheme.public_key_len())
            .ok_or(TypedSignatureError::Truncated)?;
        let (signature, rest) = rest
            .split_at_checked(scheme.signature_len())
            .ok_or(TypedSignatureError::Truncated)?;
        *bytes = rest;
        Ok(Self {
            scheme,
            bump: bump.first().copied(),
            public_key,
            signature,
        })
    }

    /// The 64-byte identifier of this signature.
    ///
    /// An Ed25519 signature is its own identifier. An ML-DSA signature is
    /// represented by `sha256(sig) || sha256(0x01 || sig)`.
    pub fn id(&self) -> Signature {
        let mut id = [0; ED25519_SIGNATURE_LEN];
        match self.scheme {
            SignatureScheme::Ed25519 => id.copy_from_slice(self.signature),
            SignatureScheme::MlDsa44 | SignatureScheme::MlDsa87 => {
                let (first, second) = id.split_at_mut(32);
                first.copy_from_slice(&solana_sha256_hasher::hashv(&[self.signature]).to_bytes());
                second.copy_from_slice(
                    &solana_sha256_hasher::hashv(&[&[0x01], self.signature]).to_bytes(),
                );
            }
        }
        Signature::from(id)
    }
}

/// An owned typed signature. Field lengths are fixed by the variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedSignature {
    Ed25519(Signature),
    MlDsa44 {
        bump: u8,
        public_key: Box<[u8; ML_DSA_44_PUBLIC_KEY_LEN]>,
        signature: Box<[u8; ML_DSA_44_SIGNATURE_LEN]>,
    },
    MlDsa87 {
        bump: u8,
        public_key: Box<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
        signature: Box<[u8; ML_DSA_87_SIGNATURE_LEN]>,
    },
}

fn boxed<const N: usize>(bytes: &[u8]) -> Result<Box<[u8; N]>, TypedSignatureError> {
    Box::<[u8]>::from(bytes)
        .try_into()
        .map_err(|_| TypedSignatureError::Truncated)
}

impl TryFrom<TypedSignatureRef<'_>> for TypedSignature {
    type Error = TypedSignatureError;

    fn try_from(parsed: TypedSignatureRef<'_>) -> Result<Self, Self::Error> {
        let bump = parsed.bump.unwrap_or_default();
        Ok(match parsed.scheme {
            SignatureScheme::Ed25519 => Self::Ed25519(
                Signature::try_from(parsed.signature)
                    .map_err(|_| TypedSignatureError::Truncated)?,
            ),
            SignatureScheme::MlDsa44 => Self::MlDsa44 {
                bump,
                public_key: boxed(parsed.public_key)?,
                signature: boxed(parsed.signature)?,
            },
            SignatureScheme::MlDsa87 => Self::MlDsa87 {
                bump,
                public_key: boxed(parsed.public_key)?,
                signature: boxed(parsed.signature)?,
            },
        })
    }
}

impl TypedSignature {
    pub fn as_typed_ref(&self) -> TypedSignatureRef<'_> {
        let (scheme, bump, public_key, signature): (_, _, &[u8], &[u8]) = match self {
            Self::Ed25519(signature) => (SignatureScheme::Ed25519, None, &[], signature.as_ref()),
            Self::MlDsa44 {
                bump,
                public_key,
                signature,
            } => (
                SignatureScheme::MlDsa44,
                Some(*bump),
                public_key.as_slice(),
                signature.as_slice(),
            ),
            Self::MlDsa87 {
                bump,
                public_key,
                signature,
            } => (
                SignatureScheme::MlDsa87,
                Some(*bump),
                public_key.as_slice(),
                signature.as_slice(),
            ),
        };
        TypedSignatureRef {
            scheme,
            bump,
            public_key,
            signature,
        }
    }

    pub fn scheme(&self) -> SignatureScheme {
        self.as_typed_ref().scheme
    }

    /// The raw signature field, which is what Entry Merkle hashing commits to.
    pub fn signature_bytes(&self) -> &[u8] {
        self.as_typed_ref().signature
    }

    /// See [`TypedSignatureRef::id`].
    pub fn id(&self) -> Signature {
        self.as_typed_ref().id()
    }

    /// Append the wire encoding to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let fields = self.as_typed_ref();
        out.push(fields.scheme as u8);
        out.extend(fields.bump);
        out.extend_from_slice(fields.public_key);
        out.extend_from_slice(fields.signature);
    }

    /// Decode one typed signature from the front of `bytes`, advancing it.
    pub fn decode(bytes: &mut &[u8]) -> Result<Self, TypedSignatureError> {
        TypedSignatureRef::parse(bytes)?.try_into()
    }
}
