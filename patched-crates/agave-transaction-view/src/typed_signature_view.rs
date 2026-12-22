//! Zero-copy access to the typed signatures of a v2 transaction (SIMD-0759).

use solana_transaction::typed_signature::TypedSignatureRef;

/// A typed signature borrowed from a serialized transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypedSignatureView<'a> {
    fields: TypedSignatureRef<'a>,
}

impl<'a> TypedSignatureView<'a> {
    /// The scheme byte.
    #[inline]
    pub fn scheme(&self) -> u8 {
        self.fields.scheme as u8
    }

    /// The address derivation bump, `None` for Ed25519.
    #[inline]
    pub fn bump(&self) -> Option<u8> {
        self.fields.bump
    }

    /// The public key, empty for Ed25519 (the account key is the public key).
    #[inline]
    pub fn public_key(&self) -> &'a [u8] {
        self.fields.public_key
    }

    /// The raw signature field.
    #[inline]
    pub fn signature_bytes(&self) -> &'a [u8] {
        self.fields.signature
    }
}

/// Iterator over the typed signatures of a transaction.
#[derive(Clone, Debug)]
pub struct TypedSignatureIterator<'a> {
    /// The unparsed typed signatures. Validated when the frame was parsed.
    bytes: &'a [u8],
}

impl<'a> TypedSignatureIterator<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl<'a> Iterator for TypedSignatureIterator<'a> {
    type Item = TypedSignatureView<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        TypedSignatureRef::parse(&mut self.bytes)
            .ok()
            .map(|fields| TypedSignatureView { fields })
    }
}
