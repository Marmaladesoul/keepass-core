//! XML reading and writing for KDBX inner documents.
//!
//! KDBX's inner payload is a UTF-8 XML document with KeePass-specific
//! conventions: `Protected="True"` attributes on sensitive fields, base64-
//! encoded binary attachments, KeePass-flavoured timestamp encoding, an
//! `<UnknownXML>`-like preservation discipline, and so on.
//!
//! This module provides thin wrappers around [`quick-xml`] for streaming
//! the inner document and extracting typed values from specific paths. The
//! full typed-model decoder (entries, groups, metadata) sits on top of
//! these primitives in a follow-up module.
//!
//! [`quick-xml`]: https://docs.rs/quick-xml

pub mod decoder;
pub mod encoder;
pub mod reader;

pub use decoder::{decode_vault, decode_vault_with_cipher};
pub use encoder::{
    encode_vault, encode_vault_kdbx3_with_cipher, encode_vault_kdbx3_with_cipher_and_header_hash,
    encode_vault_with_cipher,
};
pub use reader::{XmlError, extract_generator, extract_text_at_path};

/// The largest `ID` a KDBX3 `<Meta><Binaries>` pool entry may carry.
///
/// The decoder indexes the pool by `ID`, so an entry's `ID` sets the
/// pool's length. KeePass writers number the pool densely from zero,
/// so a real pool's largest `ID` is one less than its number of
/// distinct attachments. Without a bound, a single self-closing
/// `<Binary ID="4294967295"/>` would ask for a pool of four billion
/// entries. At this bound a pool's placeholders take about 2 MiB,
/// and the cap is far past any real vault's attachment count. The
/// encoder refuses a larger pool, so it never writes a file the
/// decoder would refuse.
pub(crate) const MAX_KDBX3_BINARY_POOL_ID: u32 = 0xFFFF;

/// The most bytes the attachments in a KDBX3 `<Meta><Binaries>` pool may
/// decode to, all together.
///
/// Each compressed pool entry is already held to
/// [`crate::crypto::compression::DEFAULT_LIMIT_BYTES`] when inflated, but nothing
/// bounded their sum: a few megabytes of XML holding many small,
/// highly compressible entries could ask for gigabytes. The total is set
/// well above that per-entry limit rather than at it: the whole KDBX3
/// payload, attachments included, is itself held to that limit
/// compressed, and attachments that compress well (text, documents) can
/// legitimately inflate to several times their compressed size, so a
/// total of 256 MiB could refuse a real attachment-heavy vault.
pub(crate) const MAX_KDBX3_BINARY_POOL_BYTES: usize = 1024 * 1024 * 1024;

/// The longest inner XML document the decoder reads, not counting a
/// KDBX3 attachment pool (`<Meta><Binaries>`, held to
/// [`MAX_KDBX3_BINARY_POOL_BYTES`] instead).
///
/// The compressed KDBX payload is held to
/// [`crate::crypto::compression::DEFAULT_LIMIT_BYTES`], but on KDBX4 that
/// covers the attachments too, so it can't be lowered to bound the XML.
/// And XML built from many tiny elements decodes to tens of times its
/// own size in memory, so 256 MiB of it could ask for several gigabytes.
/// A real vault's XML, attachments aside, takes about a kilobyte per
/// version of an entry: 128 MiB holds more than 100,000 versions, a
/// vault of over 10,000 entries each carrying KeePass's default ten
/// history versions, while halving what a hostile document can demand.
pub(crate) const MAX_XML_BYTES: usize = 128 * 1024 * 1024;

/// The deepest `<Group>` nesting a document may hold, counting the root
/// group as the first level.
///
/// The decoder reads a nested `<Group>` by recursing, so a document
/// nesting a million groups (already past the HMAC and gzip-bomb
/// guards) would overflow the stack and abort the process. 64 levels is
/// well past any real KeePass hierarchy and leaves comfortable headroom
/// on every supported platform's default stack. The encoder refuses a
/// deeper tree, so it never writes a file the decoder would refuse.
pub(crate) const MAX_GROUP_DEPTH: u32 = 64;

// ---------------------------------------------------------------------------
// Entity-reference resolution (quick-xml v0.38+ migration)
// ---------------------------------------------------------------------------
//
// As of quick-xml 0.38, `Event::Text` no longer carries `&amp;`-style
// escape sequences inline — they're reported as a separate
// `Event::GeneralRef(BytesRef)` between two `Event::Text` events. Every
// text-collection loop has to handle the ref-arm itself.
//
// `resolve_general_ref` accepts the content between `&` and `;` and
// returns the expanded text. Predefined XML entities (`amp`, `lt`, `gt`,
// `quot`, `apos`) plus numeric character references (`#NN`, `#xNN`) are
// supported. Unknown entity names are rejected as `Malformed` — KDBX
// payloads come straight off our own encoder or another KeePass
// implementation, so non-standard entities would be a real anomaly.

pub(crate) fn resolve_general_ref(content: &[u8]) -> Result<String, XmlError> {
    let s = std::str::from_utf8(content)
        .map_err(|e| XmlError::Malformed(format!("entity ref not UTF-8: {e}")))?;
    if let Some(rest) = s.strip_prefix('#') {
        let cp = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
            u32::from_str_radix(hex, 16)
        } else {
            rest.parse::<u32>()
        }
        .map_err(|e| XmlError::Malformed(format!("bad numeric character reference &{s};: {e}")))?;
        let c = char::from_u32(cp)
            .ok_or_else(|| XmlError::Malformed(format!("character ref &{s}; out of range")))?;
        Ok(c.to_string())
    } else {
        quick_xml::escape::resolve_predefined_entity(s)
            .map(str::to_owned)
            .ok_or_else(|| XmlError::Malformed(format!("unknown entity reference &{s};")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_predefined_entities() {
        assert_eq!(resolve_general_ref(b"amp").unwrap(), "&");
        assert_eq!(resolve_general_ref(b"lt").unwrap(), "<");
        assert_eq!(resolve_general_ref(b"gt").unwrap(), ">");
        assert_eq!(resolve_general_ref(b"quot").unwrap(), "\"");
        assert_eq!(resolve_general_ref(b"apos").unwrap(), "'");
    }

    #[test]
    fn resolves_decimal_character_refs() {
        assert_eq!(resolve_general_ref(b"#65").unwrap(), "A");
        assert_eq!(resolve_general_ref(b"#955").unwrap(), "λ");
    }

    #[test]
    fn resolves_hex_character_refs() {
        assert_eq!(resolve_general_ref(b"#x41").unwrap(), "A");
        assert_eq!(resolve_general_ref(b"#X41").unwrap(), "A");
        assert_eq!(resolve_general_ref(b"#x3BB").unwrap(), "λ");
    }

    #[test]
    fn rejects_unknown_entity_name() {
        let err = resolve_general_ref(b"nbsp").unwrap_err();
        assert!(matches!(err, XmlError::Malformed(ref s) if s.contains("unknown entity")));
    }

    #[test]
    fn rejects_oor_numeric_ref() {
        // U+110000 is just past the Unicode range.
        let err = resolve_general_ref(b"#x110000").unwrap_err();
        assert!(matches!(err, XmlError::Malformed(ref s) if s.contains("out of range")));
    }
}
