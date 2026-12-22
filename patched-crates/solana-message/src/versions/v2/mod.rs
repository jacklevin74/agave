//! V2 messages (SIMD-0759).
//!
//! The v2 message layout is identical to v1 (SIMD-0385) in every field and in
//! sanitization; only the version byte differs. Transactions carrying a v2
//! message append typed signatures instead of fixed-size Ed25519 signatures.
//!
//! Because [`Message`] is the v1 type, `Message::serialize` emits the **v1**
//! version byte. Use [`serialize`] or `VersionedMessage::V2` to obtain the
//! bytes that v2 signers sign.

#[cfg(feature = "std")]
pub use crate::v1::CachedMessage;
pub use crate::v1::{Message, TransactionConfig};
#[cfg(feature = "frozen-abi")]
use solana_frozen_abi_macro::AbiExample;
use {
    crate::MESSAGE_VERSION_PREFIX,
    alloc::{boxed::Box, vec::Vec},
    core::fmt,
};

/// Version byte for V2 messages (decimal 130).
pub const V2_PREFIX: u8 = MESSAGE_VERSION_PREFIX | 2;

/// Maximum transaction size for V2 format in bytes.
pub const MAX_TRANSACTION_SIZE: usize = crate::v1::MAX_TRANSACTION_SIZE;

/// The encoded typed signatures of a v2 transaction, carried next to its
/// message so that a transaction can be re-encoded without loss.
///
/// This is opaque here: it is the byte string that follows the message on the
/// wire, and is not part of the message. Serializing a message never writes it.
/// The `Option<Box<Box<[u8]>>>` keeps it one pointer wide.
#[cfg_attr(feature = "frozen-abi", derive(AbiExample))]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TypedSignatureTail(Option<Box<Box<[u8]>>>);

impl TypedSignatureTail {
    pub fn from_encoded(bytes: Vec<u8>) -> Self {
        Self((!bytes.is_empty()).then(|| Box::new(bytes.into_boxed_slice())))
    }

    /// `None` if the typed signatures were not retained.
    pub fn as_encoded(&self) -> Option<&[u8]> {
        self.0.as_deref().map(AsRef::as_ref)
    }
}

impl fmt::Debug for TypedSignatureTail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_encoded() {
            Some(bytes) => write!(f, "TypedSignatureTail({} bytes)", bytes.len()),
            None => f.write_str("TypedSignatureTail(none)"),
        }
    }
}

/// Sampled ABI values are roundtripped through the message encoding, which
/// does not carry the tail, so the sample is always empty.
#[cfg(feature = "stable-abi")]
impl solana_frozen_abi::stable_abi::StableAbi for TypedSignatureTail {
    fn random_with_context(
        _: &mut (impl solana_frozen_abi::rand::RngCore + ?Sized),
        _: (),
    ) -> Self {
        Self::default()
    }
}

/// Serialize `message` as a v2 message, including the version byte.
#[cfg(feature = "wincode")]
pub fn serialize(message: &Message) -> Vec<u8> {
    wincode::serialize(&(V2_PREFIX, message)).unwrap()
}
