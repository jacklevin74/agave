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
use crate::MESSAGE_VERSION_PREFIX;
#[cfg(feature = "wincode")]
use alloc::vec::Vec;

/// Version byte for V2 messages (decimal 130).
pub const V2_PREFIX: u8 = MESSAGE_VERSION_PREFIX | 2;

/// Maximum transaction size for V2 format in bytes.
pub const MAX_TRANSACTION_SIZE: usize = crate::v1::MAX_TRANSACTION_SIZE;

/// Serialize `message` as a v2 message, including the version byte.
#[cfg(feature = "wincode")]
pub fn serialize(message: &Message) -> Vec<u8> {
    wincode::serialize(&(V2_PREFIX, message)).unwrap()
}
