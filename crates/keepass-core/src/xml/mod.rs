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
/// decode to, all together. The reader refuses more, and so does a save.
///
/// Each compressed pool entry is held to
/// [`crate::crypto::compression::DEFAULT_LIMIT_BYTES`] when inflated, but
/// that alone wouldn't bound their sum: a few megabytes of XML holding many
/// small, highly compressible entries could ask for gigabytes. The total is
/// set well above that per-entry limit rather than at it: the XML is held to
/// that limit with each attachment in it as it is stored, and attachments
/// that compress well (text, documents) can legitimately inflate to several
/// times their stored size, so a total of 256 MiB could refuse a real
/// attachment-heavy vault.
pub const MAX_KDBX3_BINARY_POOL_BYTES: usize = 1024 * 1024 * 1024;

/// The longest inner XML document the decoder reads, not counting a
/// KDBX3 attachment pool (`<Meta><Binaries>`, held to
/// [`MAX_KDBX3_BINARY_POOL_BYTES`] instead).
///
/// Equal to the limit a KDBX payload, compressed or not, is held to once
/// decrypted ([`crate::crypto::compression::DEFAULT_LIMIT_BYTES`]), so no
/// XML read from a file that limit let through is refused here. That
/// limit can't be lowered to bound the XML, because KDBX4 attachments
/// count against it too. This one bounds XML handed straight to
/// [`decode_vault`] or [`decode_vault_with_cipher`], which no payload
/// limit has seen.
///
/// A real vault's XML is dominated by entry versions: KeePass copies the
/// whole entry, notes and custom fields included, into each history item,
/// so a version costs from several hundred bytes to tens of kilobytes, and
/// 256 MiB leaves room for any real vault. It bounds the document's text;
/// what the decoder builds around that text is held to
/// [`MAX_STRUCTURE_BYTES`].
pub(crate) const MAX_XML_BYTES: usize = crate::crypto::compression::DEFAULT_LIMIT_BYTES;

/// The most memory the items the decoder collects may take: every entry
/// version, group, field, tag, attachment reference, unknown element and
/// so on, at the size of its type. Their text counts only where cleaning
/// it can make it longer than the XML it came from.
///
/// XML built from tiny elements decodes to far more than its own size.
/// Measured on 64-bit, empty entries took 103 times the document's size at
/// their peak, empty groups 61 times and one-letter tags 24 times, so
/// within [`MAX_XML_BYTES`] a hostile document could ask for about 26 GiB.
///
/// Set to [`MAX_XML_BYTES`] because a real vault's items take less than
/// the XML they are read from: a KeePass writer spends 600 bytes or more on
/// even an empty entry version (its UUID, times, five standard fields and
/// auto-type), which decodes to under 600 bytes of items. Measured vaults
/// (bare entries, full histories, long notes, many custom fields) came to
/// between 0.14 and 0.85 of their XML. Some items outweigh theirs: a
/// one-letter tag by six times or more, and an entry without times, which
/// only this crate's encoder writes, by about 1.7. So a vault can reach
/// this limit before the one on its XML, but not without hundreds of
/// thousands of entry versions or groups.
///
/// Peak memory runs to about three times what is counted here, as lists
/// double when they grow and short strings are rounded up by the
/// allocator, so a hostile document's items take roughly a gigabyte at
/// most. Its text comes on top, copied while it is read: the worst shapes
/// measured peaked at 1.6 GiB. The KDBX3 attachment pool has a limit of
/// its own.
pub(crate) const MAX_STRUCTURE_BYTES: usize = MAX_XML_BYTES;

/// The deepest `<Group>` nesting a document may hold, counting the root
/// group as the first level.
///
/// The decoder reads a nested `<Group>` by recursing, so a document
/// nesting a million groups (already past the HMAC and gzip-bomb
/// guards) would overflow the stack and abort the process. 64 levels is
/// well past any real KeePass hierarchy and leaves comfortable headroom
/// on every supported platform's default stack. The encoder refuses a
/// deeper tree, so it never writes a file the decoder would refuse.
/// Public so code that rearranges a vault's groups can keep it within
/// what can be saved.
pub const MAX_GROUP_DEPTH: u32 = 64;

// ---------------------------------------------------------------------------
// Entity-reference resolution (quick-xml v0.38+ migration)
// ---------------------------------------------------------------------------
//
// As of quick-xml 0.38, `Event::Text` no longer carries `&amp;`-style
// escape sequences inline — they're reported as a separate
// `Event::GeneralRef(BytesRef)` between two `Event::Text` events. Every
// text-collection loop has to handle the ref-arm itself.
//
// `resolve_general_ref` accepts the content between `&` and `;`.
// Predefined XML entities (`amp`, `lt`, `gt`, `quot`, `apos`) plus
// numeric character references (`#NN`, `#xNN`) are supported. Unknown
// entity names are rejected as `Malformed` — KDBX payloads come straight
// off our own encoder or another KeePass implementation, so
// non-standard entities would be a real anomaly.

/// A general reference, as [`resolve_general_ref`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reference {
    /// A predefined entity, or a character reference to a character.
    Char(char),
    /// A character reference to a UTF-16 surrogate code unit. XML allows
    /// none, but a writer working in UTF-16 can split a character past
    /// U+FFFF into two such references; the caller joins a high one
    /// followed by a low one into that character.
    Surrogate(u16),
    /// A character reference to a number past U+10FFFF, which names no
    /// character.
    OutOfRange,
}

pub(crate) fn resolve_general_ref(content: &[u8]) -> Result<Reference, XmlError> {
    let s = std::str::from_utf8(content)
        .map_err(|e| XmlError::Malformed(format!("entity ref not UTF-8: {e}")))?;
    if let Some(rest) = s.strip_prefix('#') {
        let parsed = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
            u32::from_str_radix(hex, 16)
        } else {
            rest.parse::<u32>()
        };
        let cp = match parsed {
            Ok(cp) => cp,
            Err(e) if *e.kind() == std::num::IntErrorKind::PosOverflow => {
                return Ok(Reference::OutOfRange);
            }
            Err(e) => {
                return Err(XmlError::Malformed(format!(
                    "bad numeric character reference &{s};: {e}"
                )));
            }
        };
        Ok(match char::from_u32(cp) {
            Some(c) => Reference::Char(c),
            None => u16::try_from(cp).map_or(Reference::OutOfRange, Reference::Surrogate),
        })
    } else {
        quick_xml::escape::resolve_predefined_entity(s)
            .and_then(|text| text.chars().next())
            .map(Reference::Char)
            .ok_or_else(|| XmlError::Malformed(format!("unknown entity reference &{s};")))
    }
}

/// What [`RawText`] puts where a character reference names no
/// character: a UTF-16 surrogate that isn't half of a pair (a high one
/// directly followed by a low one, which reads as the character they
/// encode), or a number past U+10FFFF. XML allows neither, and refusing
/// the whole file over one would lock the user out of every entry.
#[derive(Clone, Copy)]
pub(crate) enum NoCharacter {
    /// Nothing, as in a value: the decoder drops every character a file
    /// can't hold from a value, as KeePass does.
    Drop,
    /// U+FFFD, as in a key, which must never just lose a character (see
    /// [`decode_vault_with_cipher`]).
    Replace,
}

/// The UTF-16 code units that start a surrogate pair.
pub(crate) const HIGH_SURROGATES: std::ops::Range<u16> = 0xD800..0xDC00;

/// Element text being collected from text events and references.
pub(crate) struct RawText {
    text: String,
    /// A high surrogate reference just read, waiting for the low one.
    high_surrogate: Option<u16>,
    no_character: NoCharacter,
    /// Whether some reference named no character.
    named_no_character: bool,
}

impl RawText {
    pub(crate) fn new(no_character: NoCharacter) -> Self {
        Self {
            text: String::new(),
            high_surrogate: None,
            no_character,
            named_no_character: false,
        }
    }

    pub(crate) fn push_str(&mut self, s: &str) {
        if !s.is_empty() {
            self.end_surrogate_pair();
            self.text.push_str(s);
        }
    }

    pub(crate) fn push_reference(&mut self, reference: Reference) {
        match reference {
            Reference::Char(c) => {
                self.end_surrogate_pair();
                self.text.push(c);
            }
            Reference::Surrogate(unit) => {
                let pending = self.high_surrogate.take();
                if let Some(high) = pending
                    && let Some(Ok(c)) = char::decode_utf16([high, unit]).next()
                {
                    self.text.push(c);
                    return;
                }
                if pending.is_some() {
                    // Not completed by `unit`: a lone high surrogate.
                    self.push_no_character();
                }
                if HIGH_SURROGATES.contains(&unit) {
                    self.high_surrogate = Some(unit);
                } else {
                    self.push_no_character();
                }
            }
            Reference::OutOfRange => {
                self.end_surrogate_pair();
                self.push_no_character();
            }
        }
    }

    /// A high surrogate still waiting when anything but a low one
    /// follows is a lone one.
    fn end_surrogate_pair(&mut self) {
        if self.high_surrogate.take().is_some() {
            self.push_no_character();
        }
    }

    fn push_no_character(&mut self) {
        self.named_no_character = true;
        if let NoCharacter::Replace = self.no_character {
            self.text.push(char::REPLACEMENT_CHARACTER);
        }
    }

    /// The text, and whether some reference in it named no character.
    pub(crate) fn finish(mut self) -> (String, bool) {
        self.end_surrogate_pair();
        (self.text, self.named_no_character)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolved(content: &[u8]) -> Reference {
        resolve_general_ref(content).unwrap()
    }

    #[test]
    fn resolves_predefined_entities() {
        assert_eq!(resolved(b"amp"), Reference::Char('&'));
        assert_eq!(resolved(b"lt"), Reference::Char('<'));
        assert_eq!(resolved(b"gt"), Reference::Char('>'));
        assert_eq!(resolved(b"quot"), Reference::Char('"'));
        assert_eq!(resolved(b"apos"), Reference::Char('\''));
    }

    #[test]
    fn resolves_decimal_character_refs() {
        assert_eq!(resolved(b"#65"), Reference::Char('A'));
        assert_eq!(resolved(b"#955"), Reference::Char('λ'));
    }

    #[test]
    fn resolves_hex_character_refs() {
        assert_eq!(resolved(b"#x41"), Reference::Char('A'));
        assert_eq!(resolved(b"#X41"), Reference::Char('A'));
        assert_eq!(resolved(b"#x3BB"), Reference::Char('λ'));
    }

    #[test]
    fn rejects_unknown_entity_name() {
        let err = resolve_general_ref(b"nbsp").unwrap_err();
        assert!(matches!(err, XmlError::Malformed(ref s) if s.contains("unknown entity")));
    }

    #[test]
    fn surrogates_and_numbers_past_unicode_name_no_character() {
        assert_eq!(resolved(b"#xD83D"), Reference::Surrogate(0xD83D));
        assert_eq!(resolved(b"#56832"), Reference::Surrogate(0xDE00));
        // U+110000 is just past the Unicode range.
        assert_eq!(resolved(b"#x110000"), Reference::OutOfRange);
        assert_eq!(resolved(b"#99999999999999999999"), Reference::OutOfRange);
    }

    #[test]
    fn rejects_a_numeric_ref_that_is_not_a_number() {
        assert!(matches!(
            resolve_general_ref(b"#x12G"),
            Err(XmlError::Malformed(ref s)) if s.contains("bad numeric")
        ));
    }
}
