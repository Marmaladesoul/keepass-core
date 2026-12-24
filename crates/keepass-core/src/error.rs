//! Top-level [`Error`] enum and public error type re-exports.
//!
//! The crate follows the "per-module error enum, transparently wrapped at the
//! top" pattern. Each module (`crypto`, `xml`, `format`, …) defines its own
//! `Error` variant so that granular matching is possible without pattern-
//! matching on stringly-typed messages. The top-level [`Error`] enum wraps
//! these via `#[error(transparent)]` + `#[from]`, so `?` conversion works
//! throughout the crate.
//!
//! Every error enum is `#[non_exhaustive]` so new variants can be added
//! without a semver break.

/// The top-level error type returned by public APIs in this crate.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum Error {
    /// A cryptographic operation failed. See [`crate::crypto::CryptoError`].
    #[error(transparent)]
    Crypto(#[from] crate::crypto::CryptoError),

    /// An XML parsing or serialisation error. See [`crate::xml::XmlError`].
    #[error(transparent)]
    Xml(#[from] crate::xml::XmlError),

    /// A format-level error (unexpected header, unsupported version, truncated
    /// file). See [`crate::format::FormatError`].
    #[error(transparent)]
    Format(#[from] crate::format::FormatError),

    /// Underlying I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// A vault-mutation error: entry/group not found, circular move,
    /// duplicate UUID, etc. See [`crate::model::ModelError`].
    #[error(transparent)]
    Model(#[from] crate::model::ModelError),

    /// A [`FieldProtector`](crate::protector::FieldProtector) wrap or
    /// unwrap call failed. Surfaced from unlock (wrap fails after the
    /// cipher decrypts the inner XML), from save (unwrap fails before
    /// the encoder re-encrypts), and from reveal-side accessors.
    #[error(transparent)]
    Protector(#[from] crate::protector::ProtectorError),

    /// The vault is too large to save as a file this crate would read
    /// back. See [`SaveTooLarge`].
    #[error(transparent)]
    SaveTooLarge(#[from] SaveTooLarge),
}

/// Which of the reader's limits a vault is over, so that saving it was
/// refused.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaveTooLarge {
    /// The payload before compression: the attachments and the XML, with
    /// the few bytes that frame them. The excess is `size - limit`. In
    /// KDBX3 an attachment takes a third more room here than its own size,
    /// because the XML carries it as base64.
    ///
    /// A compressed KDBX3 vault too large that way is measured with each
    /// attachment gzipped instead. Then there are two more limits, on what
    /// the attachments unpack to:
    /// [`DEFAULT_LIMIT_BYTES`](crate::crypto::compression::DEFAULT_LIMIT_BYTES)
    /// for one, [`MAX_KDBX3_BINARY_POOL_BYTES`](crate::xml::MAX_KDBX3_BINARY_POOL_BYTES)
    /// for all of them. Going over either gives that size and that limit, and
    /// a vault under both can still be over the first. The limit for one
    /// attachment is the same number as the payload's, so the two can't be
    /// told apart here, though only making that attachment smaller helps.
    #[error("too much data to save: {size} bytes, over the maximum of {limit}")]
    Payload {
        /// What the payload, the one attachment or all of them come to, in
        /// bytes.
        size: usize,
        /// The most that may come to, in bytes.
        limit: usize,
    },

    /// The entries, entry versions, groups and other items, by the memory
    /// they take when read back. Their total isn't given, because the
    /// reader stops counting at the limit.
    #[error(
        "the vault's entries, groups and other items take more than the maximum of {limit} bytes"
    )]
    Structure {
        /// The most they may take, in bytes.
        limit: usize,
    },
}

/// Route a KDBX4 header-verification failure to the variant that keeps
/// the error-collapse rule honest.
///
/// The header SHA-256 is unkeyed, so its mismatch reveals nothing about
/// the key and is reported as
/// [`FormatError::HeaderHashMismatch`](crate::format::FormatError::HeaderHashMismatch).
/// The header HMAC is keyed, so its mismatch collapses with a wrong key
/// as [`CryptoError::Decrypt`](crate::crypto::CryptoError::Decrypt).
impl From<crate::format::HeaderAuthError> for Error {
    fn from(err: crate::format::HeaderAuthError) -> Self {
        use crate::format::HeaderAuthError;
        match err {
            HeaderAuthError::HeaderHashMismatch => {
                Self::Format(crate::format::FormatError::HeaderHashMismatch)
            }
            HeaderAuthError::HeaderHmacMismatch => {
                Self::Crypto(crate::crypto::CryptoError::Decrypt)
            }
        }
    }
}
