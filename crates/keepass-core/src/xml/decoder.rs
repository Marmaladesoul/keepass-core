//! Typed decoder: KeePass inner XML → [`crate::model::Vault`].
//!
//! Takes the decrypted, decompressed inner XML and produces a typed
//! [`Vault`] with its group tree and entries — including
//! `<DeletedObjects>` tombstones, the full `<Meta>` field set
//! (memory-protection flags, recycle-bin config, custom icons,
//! custom data, header hash, history settings, etc.), and binary
//! references via `<Value Ref="N"/>`. Unknown elements are captured
//! verbatim under `unknown_xml` so they survive a save round-trip.
//!
//! ## Protected values
//!
//! Fields whose `<Value>` carries `Protected="True"` are stored as
//! base64-encoded ciphertext under the *inner-stream cipher*. The
//! keystream is **document-continuous** — a single stream, consumed
//! by every protected value in source order. That means decryption
//! must happen *during* XML parsing, not in a post-pass, or the
//! keystream desynchronises.
//!
//! [`decode_vault_with_cipher`] threads a mutable
//! [`InnerStreamCipher`] through the parser and decrypts each
//! protected value in place. [`decode_vault`] is a convenience that
//! runs with [`InnerStreamCipher::None`] — useful for tests and for
//! documents whose payloads are plain text (rare in real vaults).
//!
//! Implementation pattern: a single pass over the [`quick_xml::Reader`]
//! event stream with a small manual state machine. No DOM allocation.
//! What the pass builds is held to a budget; see `BudgetedReader`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use quick_xml::Reader;
use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesCData, BytesStart, BytesText, Event};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::reader::XmlError;
use super::{NoCharacter, RawText};
use crate::crypto::{CompressionError, InnerStreamCipher};
use crate::model::{
    Attachment, AutoType, AutoTypeAssociation, Binary, CustomDataItem, CustomField, CustomIcon,
    DeletedObject, Entry, EntryId, Group, GroupId, KDBX_TIMESTAMP_MIN_UNIX_SECS, MemoryProtection,
    Meta, Timestamps, UnknownElement, Vault, clamp_to_kdbx_range, is_kdbx_text_char,
    kdbx_timestamp_from_unix_secs, retain_kdbx_text,
    types::{NameKind, UniqueNames, tags_in},
};

/// Seconds between `0001-01-01T00:00:00Z` (KeePass's epoch) and
/// `1970-01-01T00:00:00Z` (the Unix epoch). Used to convert KDBX4
/// base64-encoded second counts into `DateTime<Utc>`. KeePass's epoch is
/// also the earliest instant a KDBX file can hold.
const SECONDS_FROM_YEAR_ONE_TO_UNIX_EPOCH: i64 = -KDBX_TIMESTAMP_MIN_UNIX_SECS;

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Decode a KeePass inner XML document into a typed [`Vault`], with no
/// inner-stream cipher applied.
///
/// Equivalent to calling [`decode_vault_with_cipher`] with
/// [`InnerStreamCipher::None`]: protected values are base64-decoded and
/// the raw bytes taken as UTF-8 plaintext (i.e. the ciphertext is
/// treated as the plaintext). Useful in tests and for documents whose
/// protected payloads were never encrypted. Real vaults should go
/// through [`decode_vault_with_cipher`] with a real cipher.
///
/// # Errors
///
/// See [`decode_vault_with_cipher`].
pub fn decode_vault(xml: &[u8]) -> Result<Vault, XmlError> {
    let mut cipher = InnerStreamCipher::None;
    decode_vault_with_cipher(xml, &mut cipher)
}

/// Decode a KeePass inner XML document into a typed [`Vault`],
/// decrypting protected values via the given inner-stream cipher.
///
/// The input must be the already-decrypted, already-decompressed inner
/// XML bytes — i.e. what comes out of the
/// [`crate::format::hashed_block_stream`] (KDBX3) or
/// [`crate::format::hmac_block_stream`] + AES-CBC + gzip pipeline
/// (KDBX4).
///
/// `cipher` is advanced once per `Protected="True"` `<Value>` element,
/// in document order, consuming `ciphertext.len()` bytes of keystream
/// for each. Pass [`InnerStreamCipher::None`] (or use [`decode_vault`])
/// to skip decryption.
///
/// After a successful call, every [`Entry::password`] and every
/// [`CustomField`] whose `protected` is `true` holds the *plaintext*
/// UTF-8 value. The `protected` flag remains `true` to mark the field
/// as secret for downstream consumers (audit, write-back).
///
/// Every timestamp is normalised into KeePass's date domain,
/// `0001-01-01T00:00:00Z..=9999-12-31T23:59:59Z` (see
/// [`clamp_to_kdbx_range`]): a value the file carries outside it, which
/// either wire form can express, is read as the nearest end of that
/// range. The encoder accepts nothing outside it, so this is what lets a
/// decoded vault always save to a file that decodes again.
///
/// Text a KDBX file can't hold (most C0 controls, U+FFFE and U+FFFF; see
/// [`is_kdbx_text_char`]), whether written raw or as a character
/// reference, is read as follows:
///
/// - In a plain **value**, each such character is dropped, as KeePass
///   does. An attachment's name is read as a value. A protected value is
///   stored as base64, so its plaintext keeps every character.
/// - In a **key** (a custom field's name, or the key of a custom data
///   item on the database, a group or an entry), each such character is
///   replaced with U+FFFD (`'\u{FFFD}'`). The read is lossy but visible:
///   the field still opens under a name that shows something was there,
///   and a replaced key never becomes a standard field name (`Title`,
///   `UserName`, `Password`, `URL`, `Notes`).
///
/// Every key in a collection (the custom fields of one entry or history
/// snapshot, the custom data items of one owner) and every attachment
/// name on one entry or snapshot is read as unique. A file can hold two
/// equal ones, written legally by another tool or equal once replaced,
/// and readers that key by name would keep only one of them. A name the
/// file wrote legally keeps it where it first occurs. Each later
/// occurrence of it, in document order, and then each replaced key, in
/// the order of the keys as written (then of document order, for keys
/// written identically), takes the first of `" (2)"`, `" (3)"`, ... that
/// no name in the collection has; for an attachment the number goes
/// before the extension (`"a (2).txt"`), so the file keeps its type. So a
/// replaced key never takes a legal key's name, and which replaced key
/// keeps the bare name doesn't depend on document order. Equal names are
/// first-wins here, the first keeping the name and a later one becoming
/// `"k (2)"`, where KeePass and KeePassXC are last-wins: on reading,
/// each keeps the last value under the name and drops the earlier ones.
/// Two `<CustomData>` blocks on one owner are read as one collection.
/// Each history snapshot is numbered on its own, so where versions of an
/// entry hold different sets of equal names, one written name can take a
/// different number in the live entry than in a snapshot. (A second
/// `<String>` for a standard field replaces the first, as in KeePass.)
///
/// Every live entry, and every group, is read with a UUID of its own. A
/// file can hold two with one UUID (KeePass 2.x keeps both), which
/// readers that key by UUID would merge into one. The first in tree
/// order (a group's entries, then its subgroups, depth first) keeps the
/// UUID; each later one is given a version 8 UUID taken from SHA-256 over
/// a fixed label, the original UUID and how many times it has been met,
/// so every reader of the file derives the same one, skipping any UUID
/// the file already gave another entry or group. A repeat's history
/// snapshots take its new UUID; entries and groups are counted
/// separately.
///
/// A character reference that names no character, a lone UTF-16
/// surrogate or a number past U+10FFFF, is read the same way: dropped
/// from a value, U+FFFD in a key. A surrogate pair written as two
/// references (a high one directly followed by a low one) reads as the
/// character it encodes.
///
/// The encoder writes a replaced key as it now reads, so a decoded vault
/// saves; it refuses a key that isn't already KDBX text (see
/// [`crate::model::is_kdbx_text`]), which only a caller can introduce.
///
/// # Errors
///
/// Returns [`XmlError::Malformed`] on invalid XML,
/// [`XmlError::MissingElement`] if `<KeePassFile>/<Root>/<Group>` is
/// absent, or [`XmlError::InvalidValue`] if a protected payload is not
/// valid base64 or decrypts to non-UTF-8 bytes, or if the document is far
/// larger than any real vault, or [`XmlError::StructureTooLarge`] if it
/// decodes to far more than one. A missing `<Meta>` is tolerated (rare in
/// real vaults but the decoder doesn't require it).
pub fn decode_vault_with_cipher(
    xml: &[u8],
    cipher: &mut InnerStreamCipher,
) -> Result<Vault, XmlError> {
    decode_vault_within(xml, cipher, |_| Ok(()), DecodeLimits::STANDARD)
}

/// The most the decoder makes of a document, in bytes of memory. A KDBX file
/// is read with [`Self::STANDARD`], and a save checks itself with the same.
#[derive(Clone, Copy)]
pub(crate) struct DecodeLimits {
    /// The entries, groups and other items.
    pub(crate) structure: usize,
    /// The attachments in a KDBX3 pool, unpacked, all together.
    pub(crate) kdbx3_pool: usize,
}

impl DecodeLimits {
    pub(crate) const STANDARD: Self = Self {
        structure: super::MAX_STRUCTURE_BYTES,
        kdbx3_pool: super::MAX_KDBX3_BINARY_POOL_BYTES,
    };
}

/// [`decode_vault_with_cipher`], running `check_meta` on each top-level
/// `<Meta>` as soon as it has been read.
///
/// The decoder is a single streaming pass that decrypts protected
/// values as it meets them, and `<Meta>` carries none, so `check_meta`
/// runs before any protected value that follows its `<Meta>` in
/// document order is decrypted. An `Err` from it aborts the decode
/// there and is returned unchanged.
///
/// Every known writer emits `<Meta>` before `<Root>`. In a document
/// that put `<Root>` first, `check_meta` would run only after the
/// protected values in `<Root>` had been decrypted.
///
/// What it builds is held to `limits`.
pub(crate) fn decode_vault_within<E: From<XmlError>>(
    xml: &[u8],
    cipher: &mut InnerStreamCipher,
    mut check_meta: impl FnMut(&Meta) -> Result<(), E>,
    limits: DecodeLimits,
) -> Result<Vault, E> {
    check_xml_size(xml, super::MAX_XML_BYTES)?;
    let mut reader = BudgetedReader::new(xml, limits.structure);

    let mut meta = Meta::default();
    let mut root: Option<Group> = None;
    // Populated by <Meta><Binaries> on KDBX3. KDBX4 leaves this empty;
    // the unlock pipeline attaches the inner-header binaries after
    // decode_vault_with_cipher returns.
    let mut binaries: Vec<Binary> = Vec::new();
    let mut deleted_objects: Vec<DeletedObject> = Vec::new();

    let mut buf = Vec::new();
    let mut stack: Vec<String> = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Err(e) => return Err(e.into()),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                reader.keep(&mut stack, name)?;

                // Dispatch top-level children of KeePassFile:
                //   KeePassFile/Meta → read_meta
                //   KeePassFile/Root/Group → read_group
                //   KeePassFile/Root/DeletedObjects → read_deleted_objects
                if stack == ["KeePassFile", "Meta"] {
                    meta = read_meta(&mut reader, &mut buf, &mut binaries, limits.kdbx3_pool)?;
                    check_meta(&meta)?;
                    stack.pop();
                } else if stack == ["KeePassFile", "Root", "Group"] && root.is_none() {
                    root = Some(read_group(
                        &mut reader,
                        &mut buf,
                        cipher,
                        super::MAX_GROUP_DEPTH,
                    )?);
                    stack.pop();
                } else if stack == ["KeePassFile", "Root", "DeletedObjects"] {
                    deleted_objects = read_deleted_objects(&mut reader, &mut buf)?;
                    stack.pop();
                }
            }
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Empty(e)) => {
                let _ = tag_name(&e)?;
                // Empty elements at top-level (rare) contribute nothing.
            }
            Ok(Event::Eof) => break,
            _ => {}
        }
        buf.clear();
    }

    let mut root = root.ok_or(XmlError::MissingElement("KeePassFile/Root/Group"))?;
    give_repeated_ids_new_ids(&mut root);
    // KDBX3 populates `binaries` above via Meta/Binaries. KDBX4 leaves it
    // empty — the unlock pipeline replaces it with the inner-header
    // binaries after we return.
    Ok(Vault {
        root,
        meta,
        binaries,
        deleted_objects,
    })
}

/// The XML reader every part of the decoder reads through, with the budget
/// for what the decoder builds from it.
///
/// A few bytes of XML can ask for hundreds in memory: `<Entry></Entry>` is
/// 15 bytes, an [`Entry`] over 500. So everything the decoder collects goes
/// through [`Self::keep`], which charges its size before storing it, and
/// the decode fails once `max_structure` bytes are spent. Text isn't
/// charged as long as it takes no more room than the XML it came from,
/// which has a limit of its own ([`super::MAX_XML_BYTES`]). Where cleaning
/// text can make it longer ([`read_key`], [`Self::charge_escapes`]), the
/// growth is.
struct BudgetedReader<R> {
    inner: Reader<R>,
    max_structure: usize,
    /// What is left of `max_structure`.
    remaining: usize,
    /// How many elements are open.
    depth: usize,
    /// The most elements that have been open at once.
    deepest: usize,
}

impl<R: std::io::BufRead> BudgetedReader<R> {
    fn new(xml: R, max_structure: usize) -> Self {
        let mut inner = Reader::from_reader(xml);
        inner.config_mut().trim_text(false);
        Self {
            inner,
            max_structure,
            remaining: max_structure,
            depth: 0,
            deepest: 0,
        }
    }

    /// The next event. Each new depth of nesting is charged the offset
    /// `quick_xml` keeps for every element that is open.
    fn read_event_into<'b>(&mut self, buf: &'b mut Vec<u8>) -> Result<Event<'b>, XmlError> {
        let event = self
            .inner
            .read_event_into(buf)
            .map_err(|e| XmlError::Malformed(e.to_string()))?;
        match event {
            Event::Start(_) => {
                self.depth += 1;
                if self.depth > self.deepest {
                    self.deepest = self.depth;
                    self.charge(size_of::<usize>())?;
                }
            }
            // `quick_xml` refuses an end tag that closes nothing.
            Event::End(_) => self.depth -= 1,
            _ => {}
        }
        Ok(event)
    }

    /// Add `item` to `list`, charging its size.
    fn keep<T>(&mut self, list: &mut Vec<T>, item: T) -> Result<(), XmlError> {
        self.charge(size_of::<T>())?;
        list.push(item);
        Ok(())
    }

    /// Charge what writing every `c` in `text` as `escape` adds. Called
    /// before doing so, by everything here that escapes text.
    fn charge_escapes(&mut self, text: &str, c: char, escape: &str) -> Result<(), XmlError> {
        let growth = escape.len() - c.len_utf8();
        self.charge(text.matches(c).count().saturating_mul(growth))
    }

    fn charge(&mut self, bytes: usize) -> Result<(), XmlError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(XmlError::StructureTooLarge {
                limit: self.max_structure,
            })?;
        Ok(())
    }
}

/// Refuse a document whose XML, apart from its KDBX3 attachment pool,
/// is longer than `max_len` bytes ([`super::MAX_XML_BYTES`] outside
/// tests).
///
/// The pool's text (base64, decoding to fewer bytes than it takes) is
/// left out because it is how KDBX3 carries attachments, which have a
/// limit of their own. Measuring it costs a second pass over the
/// document, taken only when the document as a whole is over the limit.
fn check_xml_size(xml: &[u8], max_len: usize) -> Result<(), XmlError> {
    if xml.len() <= max_len {
        return Ok(());
    }
    let len = xml.len() - binaries_pool_len(xml)?;
    if len > max_len {
        return Err(XmlError::InvalidValue {
            element: "KeePassFile",
            detail: format!("{len} bytes of XML exceed the maximum of {max_len}"),
        });
    }
    Ok(())
}

/// How many bytes of `xml` the `<KeePassFile><Meta><Binaries>` blocks
/// take, tags included: the elements the decoder reads as the KDBX3
/// attachment pool.
fn binaries_pool_len(xml: &[u8]) -> Result<usize, XmlError> {
    /// The depth of `<Binaries>` in `<KeePassFile><Meta><Binaries>`.
    const POOL_DEPTH: usize = 3;
    let mut reader = Reader::from_reader(xml);
    let mut depth = 0;
    let mut in_keepass_file = false;
    let mut in_meta = false;
    let mut pool_start = None;
    let mut pool_len = 0;
    loop {
        let event_start = reader.buffer_position();
        match reader
            .read_event()
            .map_err(|e| XmlError::Malformed(e.to_string()))?
        {
            Event::Start(e) => {
                depth += 1;
                let name = e.name();
                match depth {
                    1 => in_keepass_file = name.as_ref() == b"KeePassFile",
                    2 => in_meta = in_keepass_file && name.as_ref() == b"Meta",
                    POOL_DEPTH if in_meta && name.as_ref() == b"Binaries" => {
                        pool_start = Some(event_start);
                    }
                    _ => {}
                }
            }
            Event::End(_) => {
                if depth == POOL_DEPTH
                    && let Some(start) = pool_start.take()
                {
                    // Both offsets lie within `xml`, so they fit a usize.
                    pool_len += usize::try_from(reader.buffer_position() - start)
                        .expect("an offset into a slice fits a usize");
                }
                depth -= 1;
            }
            Event::Eof => return Ok(pool_len),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Repeated UUIDs
// ---------------------------------------------------------------------------

/// Hashed into the UUID [`give_repeated_ids_new_ids`] gives an entry. Part
/// of the file format in effect: changing it would make two versions of
/// this crate read the same file with different UUIDs.
const REPEATED_ENTRY_ID_DOMAIN: &[u8] = b"keepass-core repeated entry UUID";

/// As [`REPEATED_ENTRY_ID_DOMAIN`], for a group.
const REPEATED_GROUP_ID_DOMAIN: &[u8] = b"keepass-core repeated group UUID";

/// Give each entry whose UUID an earlier entry in the tree already has a
/// new UUID, and the same for groups, so every entry and every group is
/// read with a UUID of its own.
///
/// A file can hold two live entries with one UUID (KeePass 2.x keeps
/// both). Readers that key entries by UUID, such as the protected-field
/// side table or a database with the UUID as primary key, would merge
/// them into one, one entry taking the other's password, or fail. The
/// first in tree order (a group's entries, then its subgroups, depth
/// first) keeps its UUID. Each later one gets a UUID derived from the
/// original and how many times it has been met (see [`derived_id`]), so
/// every device reading the same file gives it the same new UUID. A
/// derived UUID that some entry (or group) in the file already holds is
/// skipped, so no holder ever loses its UUID to a repeat. Its
/// history snapshots, which carry their entry's UUID, take the new one
/// too. References elsewhere in the file (the recycle bin, a group's
/// last top visible entry, a previous parent group) keep pointing at the
/// first holder. So when a repeated group shares the recycle bin's UUID,
/// `recycle_bin_uuid` still names the first holder, and the repeat's
/// entries read as live, not recycled. Entries and groups are separate:
/// an entry and a group may share a UUID.
fn give_repeated_ids_new_ids(root: &mut Group) {
    let mut entry_ids = RepeatedIds::new(REPEATED_ENTRY_ID_DOMAIN);
    let mut group_ids = RepeatedIds::new(REPEATED_GROUP_ID_DOMAIN);
    note_written_ids(root, &mut entry_ids, &mut group_ids);
    give_repeated_ids_new_ids_in(root, &mut entry_ids, &mut group_ids);
}

/// Note as taken every UUID `group`'s subtree wrote for a live entry or
/// a group, before any repeat derives one. Recursion is bounded by
/// [`super::MAX_GROUP_DEPTH`], which the reader has enforced.
fn note_written_ids(group: &Group, entry_ids: &mut RepeatedIds, group_ids: &mut RepeatedIds) {
    group_ids.taken.insert(group.id.0);
    entry_ids
        .taken
        .extend(group.entries.iter().map(|entry| entry.id.0));
    for child in &group.groups {
        note_written_ids(child, entry_ids, group_ids);
    }
}

/// [`give_repeated_ids_new_ids`] for `group`'s subtree. Recursion is
/// bounded by [`super::MAX_GROUP_DEPTH`], which the reader has enforced.
fn give_repeated_ids_new_ids_in(
    group: &mut Group,
    entry_ids: &mut RepeatedIds,
    group_ids: &mut RepeatedIds,
) {
    group.id.0 = group_ids.claim(group.id.0);
    for entry in &mut group.entries {
        let id = EntryId(entry_ids.claim(entry.id.0));
        if id != entry.id {
            entry.id = id;
            for snapshot in &mut entry.history {
                snapshot.id = id;
            }
        }
    }
    for child in &mut group.groups {
        give_repeated_ids_new_ids_in(child, entry_ids, group_ids);
    }
}

/// The UUIDs of one namespace (entries or groups).
struct RepeatedIds {
    domain: &'static [u8],
    /// Every UUID the file wrote, and every UUID derived so far.
    taken: HashSet<Uuid>,
    /// The UUIDs whose first holder has been met, and so kept it.
    kept: HashSet<Uuid>,
    /// Per repeated UUID, the occurrence number to derive from next:
    /// every lower one is taken. Keeps a file holding one UUID many times
    /// linear.
    next_occurrence: HashMap<Uuid, u64>,
}

impl RepeatedIds {
    fn new(domain: &'static [u8]) -> Self {
        Self {
            domain,
            taken: HashSet::new(),
            kept: HashSet::new(),
            next_occurrence: HashMap::new(),
        }
    }

    /// `id` for its first holder, else the first [`derived_id`] of it
    /// that isn't taken, now taken.
    fn claim(&mut self, id: Uuid) -> Uuid {
        if self.kept.insert(id) {
            return id;
        }
        let occurrence = self.next_occurrence.entry(id).or_insert(1);
        // Ends: finitely many UUIDs are taken.
        loop {
            let candidate = derived_id(self.domain, id, *occurrence);
            *occurrence += 1;
            if self.taken.insert(candidate) {
                return candidate;
            }
        }
    }
}

/// The UUID for occurrence `occurrence` (1 for the first repeat) of
/// `id`: the first 16 bytes of SHA-256 over `domain`, `id`'s bytes and
/// `occurrence` (8 bytes, little-endian), marked as an RFC 9562 version 8
/// (custom) UUID. A pure function of its inputs, so every reader of a
/// file derives the same one.
fn derived_id(domain: &[u8], id: Uuid, occurrence: u64) -> Uuid {
    let digest = Sha256::new()
        .chain_update(domain)
        .chain_update(id.as_bytes())
        .chain_update(occurrence.to_le_bytes())
        .finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

// ---------------------------------------------------------------------------
// Group reader
// ---------------------------------------------------------------------------

/// Read one `<Group>` and its contents. Assumes the opening `<Group>`
/// tag has just been consumed by the caller; reads up to and including
/// the matching `</Group>`.
///
/// Linear per-child dispatch, same shape as `read_entry` — breaking up
/// by category would scatter the logic without meaningful clarity gain.
///
/// `depth_remaining` is decremented at each nested `<Group>` and the
/// call returns [`XmlError::Malformed`] when it would reach zero —
/// see [`super::MAX_GROUP_DEPTH`].
#[allow(clippy::too_many_lines)]
fn read_group<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    cipher: &mut InnerStreamCipher,
    depth_remaining: u32,
) -> Result<Group, XmlError> {
    if depth_remaining == 0 {
        return Err(XmlError::Malformed(format!(
            "<Group> nesting exceeds maximum depth of {}",
            super::MAX_GROUP_DEPTH
        )));
    }
    let mut group = Group {
        id: GroupId(Uuid::nil()),
        name: String::new(),
        notes: String::new(),
        groups: Vec::new(),
        entries: Vec::new(),
        is_expanded: true,
        default_auto_type_sequence: String::new(),
        enable_auto_type: None,
        enable_searching: None,
        custom_data: Vec::new(),
        previous_parent_group: None,
        last_top_visible_entry: None,
        custom_icon_uuid: None,
        icon_id: 0,
        times: Timestamps::default(),
        unknown_xml: Vec::new(),
    };

    // Custom data items whose key had characters replaced: see
    // `make_keys_unique`.
    let mut replaced_data_keys = Vec::new();
    // Depth 0 = directly inside <Group>; we only act on depth-0 tags.
    let mut depth: i32 = 0;

    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    match name.as_str() {
                        "Group" => {
                            let child = read_group(reader, buf, cipher, depth_remaining - 1)?;
                            reader.keep(&mut group.groups, child)?;
                            // read_group consumed the full nested block
                            // up through its closing </Group>; depth
                            // stays at 0 for us.
                            continue;
                        }
                        "Entry" => {
                            let entry = read_entry(reader, buf, cipher, EntryKind::Live)?;
                            reader.keep(&mut group.entries, entry)?;
                            continue;
                        }
                        "UUID" => {
                            let text = read_text(reader, buf)?;
                            group.id = GroupId(parse_uuid(&text)?);
                            continue;
                        }
                        "Name" => {
                            group.name = read_text(reader, buf)?;
                            continue;
                        }
                        "Notes" => {
                            group.notes = read_text(reader, buf)?;
                            continue;
                        }
                        "Times" => {
                            group.times = read_times(reader, buf)?;
                            continue;
                        }
                        "IsExpanded" => {
                            let text = read_text(reader, buf)?;
                            group.is_expanded = parse_bool(&text, "IsExpanded")?;
                            continue;
                        }
                        "DefaultAutoTypeSequence" => {
                            group.default_auto_type_sequence = read_text(reader, buf)?;
                            continue;
                        }
                        "EnableAutoType" => {
                            let text = read_text(reader, buf)?;
                            group.enable_auto_type = parse_tristate(&text);
                            continue;
                        }
                        "EnableSearching" => {
                            let text = read_text(reader, buf)?;
                            group.enable_searching = parse_tristate(&text);
                            continue;
                        }
                        "CustomData" => {
                            read_custom_data(
                                reader,
                                buf,
                                &mut group.custom_data,
                                &mut replaced_data_keys,
                            )?;
                            continue;
                        }
                        "PreviousParentGroup" => {
                            let text = read_text(reader, buf)?;
                            group.previous_parent_group = parse_optional_group_id(&text)?;
                            continue;
                        }
                        "LastTopVisibleEntry" => {
                            let text = read_text(reader, buf)?;
                            group.last_top_visible_entry = parse_optional_entry_id(&text)?;
                            continue;
                        }
                        "CustomIconUUID" => {
                            let text = read_text(reader, buf)?;
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                let uuid = parse_uuid(trimmed)?;
                                if !uuid.is_nil() {
                                    group.custom_icon_uuid = Some(uuid);
                                }
                            }
                            continue;
                        }
                        "IconID" => {
                            // Missing element → default 0 (the struct
                            // literal's initial value). Present-but-
                            // malformed integer → surface as
                            // `XmlError::InvalidValue` via `parse_int`
                            // so foreign-writer bugs don't silently
                            // coerce to the default.
                            let text = read_text(reader, buf)?;
                            group.icon_id = parse_int::<u32>(&text, "IconID")?;
                            continue;
                        }
                        _ => {
                            // Unknown child of <Group> — capture verbatim
                            // for round-trip. See `capture_unknown_subtree`
                            // for the fidelity contract.
                            let unknown = capture_unknown_subtree(reader, e)?;
                            reader.keep(&mut group.unknown_xml, unknown)?;
                            continue;
                        }
                    }
                }
                // depth > 0: nested element inside some already-entered
                // block; just track the nesting so End events balance.
                depth += 1;
            }
            // Self-closing unknown child like `<Favourite/>` at top
            // level — capture so round-trip preservation doesn't depend
            // on whether a foreign writer chose Start+End or the
            // empty-element shorthand for a content-free field. Nested
            // `Empty` events (depth > 0) are unreachable in practice:
            // unknown subtrees are drained by `capture_unknown_subtree`.
            // Singleton typed children are absorbed instead; see
            // "Self-closing typed children".
            Ok(Event::Empty(e)) if depth == 0 => {
                let name = tag_name(&e)?;
                if !is_group_singleton_child(&name) {
                    let unknown = capture_unknown_empty(reader, e)?;
                    reader.keep(&mut group.unknown_xml, unknown)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    make_keys_unique(
                        &mut group.custom_data,
                        NameKind::Plain,
                        replaced_data_keys,
                        |item| &mut item.key,
                    );
                    return Ok(group);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Group>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

// ---------------------------------------------------------------------------
// Entry reader
// ---------------------------------------------------------------------------

// Linear switch over every <Entry> child element — breaking up by
// category (text / protected / metadata / timestamps / history) would
// spread the dispatch across several helpers without meaningful
// clarity gain. The function body is still readable top-to-bottom.
#[allow(clippy::too_many_lines)]
fn read_entry<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    cipher: &mut InnerStreamCipher,
    kind: EntryKind,
) -> Result<Entry, XmlError> {
    let mut entry = Entry {
        id: EntryId(Uuid::nil()),
        title: String::new(),
        username: String::new(),
        password: String::new(),
        url: String::new(),
        notes: String::new(),
        custom_fields: Vec::new(),
        tags: Vec::new(),
        history: Vec::new(),
        attachments: Vec::new(),
        foreground_color: String::new(),
        background_color: String::new(),
        override_url: String::new(),
        custom_icon_uuid: None,
        icon_id: 0,
        custom_data: Vec::new(),
        quality_check: true,
        previous_parent_group: None,
        auto_type: AutoType::default(),
        times: Timestamps::default(),
        unknown_xml: Vec::new(),
    };

    // Custom fields and custom data items whose key had characters
    // replaced: see `make_keys_unique`.
    let mut replaced_keys = Vec::new();
    let mut replaced_data_keys = Vec::new();
    let mut depth: i32 = 0;

    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    match name.as_str() {
                        "UUID" => {
                            let text = read_text(reader, buf)?;
                            entry.id = EntryId(parse_uuid(&text)?);
                            continue;
                        }
                        "String" => {
                            let (key, value, protected) = read_string_kv(reader, buf, cipher)?;
                            if let Some(written) = key.written {
                                // A replaced key holds U+FFFD, so it is
                                // never a standard field name and
                                // `assign_well_known_field` pushes it.
                                reader.keep(
                                    &mut replaced_keys,
                                    (entry.custom_fields.len(), written),
                                )?;
                            }
                            assign_well_known_field(reader, &mut entry, key.key, value, protected)?;
                            continue;
                        }
                        "Binary" => {
                            if let Some(att) = read_binary_kv(reader, buf)? {
                                reader.keep(&mut entry.attachments, att)?;
                            }
                            continue;
                        }
                        "Times" => {
                            entry.times = read_times(reader, buf)?;
                            continue;
                        }
                        "Tags" => {
                            let raw = read_text(reader, buf)?;
                            entry.tags = Vec::new();
                            for tag in tags_in(&raw) {
                                reader.keep(&mut entry.tags, tag.to_owned())?;
                            }
                            continue;
                        }
                        "ForegroundColor" => {
                            entry.foreground_color = read_text(reader, buf)?;
                            continue;
                        }
                        "BackgroundColor" => {
                            entry.background_color = read_text(reader, buf)?;
                            continue;
                        }
                        "OverrideURL" => {
                            entry.override_url = read_text(reader, buf)?;
                            continue;
                        }
                        "CustomIconUUID" => {
                            let text = read_text(reader, buf)?;
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                let uuid = parse_uuid(trimmed)?;
                                // Nil UUID means "no custom icon" per the
                                // same convention we use for RecycleBinUUID.
                                if !uuid.is_nil() {
                                    entry.custom_icon_uuid = Some(uuid);
                                }
                            }
                            continue;
                        }
                        "IconID" => {
                            // See `read_group`'s matching branch.
                            let text = read_text(reader, buf)?;
                            entry.icon_id = parse_int::<u32>(&text, "IconID")?;
                            continue;
                        }
                        "CustomData" => {
                            read_custom_data(
                                reader,
                                buf,
                                &mut entry.custom_data,
                                &mut replaced_data_keys,
                            )?;
                            continue;
                        }
                        "QualityCheck" => {
                            let text = read_text(reader, buf)?;
                            entry.quality_check = parse_bool(&text, "QualityCheck")?;
                            continue;
                        }
                        "PreviousParentGroup" => {
                            let text = read_text(reader, buf)?;
                            entry.previous_parent_group = parse_optional_group_id(&text)?;
                            continue;
                        }
                        "AutoType" => {
                            entry.auto_type = read_auto_type(reader, buf)?;
                            continue;
                        }
                        "History" => {
                            // KeePass stores previous snapshots of an entry
                            // as <Entry> children inside <History>. Their
                            // protected values share the same document-
                            // continuous keystream, so we recurse into
                            // them to keep the inner-stream cipher in sync
                            // for every following entry. A snapshot's own
                            // <History> may hold no snapshots: see
                            // `nested_history_error`.
                            if kind == EntryKind::HistorySnapshot {
                                skip_empty_history(reader, buf)?;
                                continue;
                            }
                            entry.history = read_history_entries(reader, buf, cipher)?;
                            continue;
                        }
                        _ => {
                            // Unknown child of <Entry> — capture verbatim
                            // for round-trip. An unknown subtree may in
                            // principle contain `<Value Protected="True">`
                            // payloads whose plaintext we can't recover
                            // (we don't know the intended semantics), so
                            // we treat the whole captured fragment as
                            // opaque bytes. The inner-stream keystream
                            // stays in sync because `capture_unknown_subtree`
                            // does not invoke the cipher.
                            let unknown = capture_unknown_subtree(reader, e)?;
                            reader.keep(&mut entry.unknown_xml, unknown)?;
                            continue;
                        }
                    }
                }
                // depth > 0: nested element inside some already-entered
                // block; just track the nesting so End events balance.
                depth += 1;
            }
            // Self-closing unknown child at top level — see the matching
            // comment in `read_group`. A self-closing element carries no
            // `<Value>` payload, so the inner-stream keystream is
            // unaffected.
            Ok(Event::Empty(e)) if depth == 0 => {
                let name = tag_name(&e)?;
                if !is_entry_singleton_child(&name) {
                    let unknown = capture_unknown_empty(reader, e)?;
                    reader.keep(&mut entry.unknown_xml, unknown)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    make_keys_unique(
                        &mut entry.custom_fields,
                        NameKind::Plain,
                        replaced_keys,
                        |f| &mut f.key,
                    );
                    make_keys_unique(
                        &mut entry.custom_data,
                        NameKind::Plain,
                        replaced_data_keys,
                        |item| &mut item.key,
                    );
                    // An attachment's name is read as a value, so none is
                    // replaced.
                    make_keys_unique(
                        &mut entry.attachments,
                        NameKind::FileName,
                        Vec::new(),
                        |a| &mut a.name,
                    );
                    return Ok(entry);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Entry>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Which kind of `<Entry>` [`read_entry`] is reading.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    /// An entry in a group.
    Live,
    /// A snapshot inside an entry's `<History>`.
    HistorySnapshot,
}

/// The error for a non-empty `<History>` inside a history snapshot.
///
/// No KeePass writer nests history: a snapshot is a past version of
/// one entry, not an entry with versions of its own. Accepting the
/// nesting would also let `<Entry><History><Entry><History>…` recurse
/// once per level with no bound, and a few kilobytes of it would
/// overflow the stack, which aborts the process rather than failing
/// the decode. An empty `<History>` inside a snapshot holds nothing and
/// recurses nowhere, so it is absorbed.
fn nested_history_error() -> XmlError {
    XmlError::Malformed("<History> inside a history snapshot".to_owned())
}

/// Consume a `<History>` met inside a history snapshot, refusing it if it
/// holds any element (see [`nested_history_error`]). Reads no entry, so it
/// never recurses.
fn skip_empty_history<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<(), XmlError> {
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(_) | Event::Empty(_)) => return Err(nested_history_error()),
            Ok(Event::End(_)) => return Ok(()),
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <History>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Consume a `<History>` block, reading each child `<Entry>` through
/// the full entry parser so the inner-stream cipher keystream advances
/// for every protected value inside the snapshot. Returns the snapshots
/// in source order (typically oldest → newest).
///
/// A snapshot whose own `<History>` isn't empty is refused with
/// [`XmlError::Malformed`]; see [`nested_history_error`].
fn read_history_entries<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    cipher: &mut InnerStreamCipher,
) -> Result<Vec<Entry>, XmlError> {
    let mut snapshots = Vec::new();
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 && name == "Entry" {
                    let snapshot = read_entry(reader, buf, cipher, EntryKind::HistorySnapshot)?;
                    reader.keep(&mut snapshots, snapshot)?;
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(snapshots);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <History>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a `<String>` KV element: `<String><Key>Title</Key><Value>foo</Value></String>`.
///
/// If the `<Value>` element carries `Protected="True"`, the raw content
/// is base64-decoded and passed through `cipher`, and the resulting
/// UTF-8 plaintext becomes the returned value. The `protected` flag is
/// still set so downstream consumers know the field was stored as a
/// secret.
fn read_string_kv<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    cipher: &mut InnerStreamCipher,
) -> Result<(ReadKey, String, bool), XmlError> {
    let mut key = ReadKey {
        key: String::new(),
        written: None,
    };
    let mut value = String::new();
    let mut protected = false;

    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    match name.as_str() {
                        "Key" => {
                            key = read_key(reader, buf)?;
                            continue;
                        }
                        "Value" => {
                            protected = has_protected_attribute(&e)?;
                            let raw = read_text(reader, buf)?;
                            value = if protected {
                                decrypt_protected_value(&raw, cipher)?
                            } else {
                                raw
                            };
                            continue;
                        }
                        _ => depth += 1,
                    }
                } else {
                    depth += 1;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok((key, value, protected));
                }
                depth -= 1;
            }
            Ok(Event::Empty(e)) => {
                // A `<Value />` (self-closing) still counts — the value
                // is empty but we should capture the Protected attribute.
                // An empty protected value consumes zero keystream bytes,
                // which is correct: the cipher state is unchanged.
                let name = tag_name(&e)?;
                if depth == 0 && name == "Value" {
                    protected = has_protected_attribute(&e)?;
                    // value remains empty
                }
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <String>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a `<Binary>` KV element on an entry:
/// `<Binary><Key>filename</Key><Value Ref="N"/></Binary>`.
///
/// Returns `Some(Attachment)` when the element carries both a key and
/// a `Ref` attribute. Returns `Ok(None)` for malformed or incomplete
/// elements — some writers emit leftover `<Binary/>` placeholders,
/// and we'd rather silently drop them than fail the whole decode.
fn read_binary_kv<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Option<Attachment>, XmlError> {
    let mut key: Option<String> = None;
    let mut ref_id: Option<u32> = None;
    let mut depth: i32 = 0;

    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    match name.as_str() {
                        "Key" => {
                            key = Some(read_text(reader, buf)?);
                            continue;
                        }
                        "Value" => {
                            ref_id = parse_ref_attribute(&e)?;
                            // Consume the <Value> body so the cursor
                            // ends up past </Value>. Per the KeePass
                            // spec the body is always empty for binary
                            // KVs (the bytes live in the Meta/Binaries
                            // pool on KDBX3 or the inner-header pool
                            // on KDBX4, indexed by `Ref`). An exotic
                            // writer that inlines bytes here without a
                            // `Ref` attribute is unsupported — surface
                            // it loudly rather than silently dropping
                            // the payload.
                            let body = read_text(reader, buf)?;
                            if ref_id.is_none() && !body.trim().is_empty() {
                                return Err(XmlError::InvalidValue {
                                    element: "Value",
                                    detail:
                                        "binary <Value> with inline content but no Ref attribute"
                                            .to_owned(),
                                });
                            }
                            continue;
                        }
                        _ => depth += 1,
                    }
                } else {
                    depth += 1;
                }
            }
            Ok(Event::Empty(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 && name == "Value" {
                    ref_id = parse_ref_attribute(&e)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(match (key, ref_id) {
                        (Some(name), Some(ref_id)) => Some(Attachment { name, ref_id }),
                        _ => None,
                    });
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Binary>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

fn parse_ref_attribute(e: &BytesStart<'_>) -> Result<Option<u32>, XmlError> {
    for attr in e.attributes() {
        let a = attr.map_err(|err| XmlError::Malformed(err.to_string()))?;
        if a.key.as_ref() == b"Ref" {
            let s = std::str::from_utf8(&a.value)
                .map_err(|err| XmlError::Malformed(err.to_string()))?;
            return s
                .parse::<u32>()
                .map(Some)
                .map_err(|e| XmlError::InvalidValue {
                    element: "Value",
                    detail: format!("binary Ref is not a non-negative integer: {e}"),
                });
        }
    }
    Ok(None)
}

/// Error detail for a protected `<Value>` whose payload is not base64.
const PROTECTED_VALUE_NOT_BASE64: &str = "protected payload is not valid base64";

/// Error detail for a protected `<Value>` that decrypts to bytes that
/// are not UTF-8.
const PROTECTED_VALUE_NOT_UTF8: &str = "decrypted protected payload is not valid UTF-8";

/// Base64-decode a protected `<Value>` payload, XOR it in place against
/// the cipher's keystream, and interpret the result as UTF-8.
///
/// Both failures carry a fixed detail string. The underlying errors
/// would name a byte offset (and, for UTF-8, a sequence length) — for
/// the UTF-8 case, a position inside decrypted secret material — and
/// nothing about where a protected value went wrong belongs in an error
/// that callers may log or display.
fn decrypt_protected_value(raw: &str, cipher: &mut InnerStreamCipher) -> Result<String, XmlError> {
    let trimmed = raw.trim();
    let mut bytes = BASE64.decode(trimmed).map_err(|_| XmlError::InvalidValue {
        element: "Value",
        detail: PROTECTED_VALUE_NOT_BASE64.to_owned(),
    })?;
    cipher.process(&mut bytes);
    String::from_utf8(bytes).map_err(|_| XmlError::InvalidValue {
        element: "Value",
        detail: PROTECTED_VALUE_NOT_UTF8.to_owned(),
    })
}

/// Store one decoded `<String>` on `entry`.
///
/// `Title`, `UserName`, `URL` and `Notes` are cleaned with
/// [`retain_kdbx_text`] even when the file stored them protected (a
/// writer with KeePass's `ProtectNotes` and similar on): the encoder
/// always writes them plain, so this is what a save and reopen reads
/// back, and the model matches it either way. The password and protected
/// custom fields are written protected and keep every character.
fn assign_well_known_field<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    entry: &mut Entry,
    key: String,
    value: String,
    protected: bool,
) -> Result<(), XmlError> {
    let plain_written = |mut value: String| {
        retain_kdbx_text(&mut value);
        value
    };
    match key.as_str() {
        "Title" => entry.title = plain_written(value),
        "UserName" => entry.username = plain_written(value),
        "Password" => entry.password = value,
        "URL" => entry.url = plain_written(value),
        "Notes" => entry.notes = plain_written(value),
        _ => {
            let field = CustomField {
                key,
                value,
                protected,
            };
            reader.keep(&mut entry.custom_fields, field)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read the text content of the current open element until its close.
/// Assumes the opening tag has just been consumed. Leaves the reader
/// positioned past the matching close tag.
///
/// Performs XML 1.0 §2.11 end-of-line normalisation on the collected
/// text: `\r\n` and any standalone `\r` (not followed by `\n`) collapse
/// to a single `\n`. `quick-xml` reports text bytes verbatim; the spec
/// requires the processor to behave as if it normalised line breaks
/// before parsing. Without this, KDBX files authored with content
/// containing literal CR characters (Windows / classic-Mac line
/// endings, paste from Word, etc.) round-trip as different bytes
/// through this decoder than through spec-compliant readers like
/// libxml2-backed parsers. Character references are normalised too, so
/// every line break in the model is `\n` however the file wrote it.
///
/// Characters a KDBX file can't hold (see
/// [`crate::model::is_kdbx_text_char`]) are dropped, whether written raw or
/// as a character reference such as `&#xB;`. Both steps are
/// [`retain_kdbx_text`], so the model holds what a save and reopen would.
/// A protected value's text is base64, so this never touches its
/// plaintext. A character reference that names no character (see
/// [`NoCharacter`]) is dropped too.
fn read_text<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<String, XmlError> {
    let (mut text, _) = read_raw_text(reader, buf, NoCharacter::Drop)?;
    retain_kdbx_text(&mut text);
    Ok(text)
}

/// A key (a `<String>` or custom data `<Key>`) as [`read_key`] read it.
struct ReadKey {
    /// The key, with each character a KDBX file can't hold replaced by
    /// [`char::REPLACEMENT_CHARACTER`].
    key: String,
    /// The key as the file wrote it, when that held such a character and
    /// so `key` differs from it. `None` when nothing was replaced.
    written: Option<String>,
}

/// Read a key (a `<String>` or custom data `<Key>`) as [`read_text`] does,
/// but replace each character a KDBX file can't hold with U+FFFD rather
/// than drop it. Dropping could turn `Password&#x1;` into `Password` and
/// let its value replace the entry's password, or merge two keys into
/// one; a replaced key holds U+FFFD, so it is never a standard field
/// name. A character reference that names no character (see
/// [`NoCharacter`]) reads as U+FFFD too. Line breaks are still
/// normalised. Two keys can still be equal once replaced: see
/// [`make_keys_unique`].
fn read_key<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<ReadKey, XmlError> {
    let (written, named_no_character) = read_raw_text(reader, buf, NoCharacter::Replace)?;
    if !named_no_character && written.chars().all(is_kdbx_text_char) {
        let mut key = written;
        retain_kdbx_text(&mut key);
        return Ok(ReadKey { key, written: None });
    }
    let replace = |c| {
        if is_kdbx_text_char(c) {
            c
        } else {
            char::REPLACEMENT_CHARACTER
        }
    };
    // Kept as well as `written`, and a replacement can take three times the
    // room of the character it replaces.
    reader.charge(written.chars().map(|c| replace(c).len_utf8()).sum())?;
    let mut key: String = written.chars().map(replace).collect();
    retain_kdbx_text(&mut key);
    Ok(ReadKey {
        key,
        written: Some(written),
    })
}

/// Give every item in `items` a key no other item in it has.
///
/// `replaced` lists the items (by index) whose key [`read_key`] replaced
/// characters in, each with the key as the file wrote it. Every other
/// key was written legally, and keeps its name where it first occurs.
/// Then each later occurrence of a legal key, in document order, and
/// each replaced key, in the order of the keys as written (then of
/// document order, for keys written identically), takes the first of
/// `" (2)"`, `" (3)"`, ... that no key in `items` has, from
/// [`UniqueNames`] (before the extension, for `kind` file names). So the
/// outcome doesn't depend on where a replaced
/// key sits in the file, and a legal key never loses its name to one.
fn make_keys_unique<T>(
    items: &mut [T],
    kind: NameKind,
    mut replaced: Vec<(usize, String)>,
    key: impl Fn(&mut T) -> &mut String,
) {
    let replaced_indices: HashSet<usize> = replaced.iter().map(|(i, _)| *i).collect();
    let mut first_written = HashSet::new();
    let mut repeated = Vec::new();
    for (index, item) in items.iter_mut().enumerate() {
        if !replaced_indices.contains(&index) && !first_written.insert(key(item).clone()) {
            repeated.push(index);
        }
    }
    if repeated.is_empty() && replaced.is_empty() {
        return;
    }
    let mut names = UniqueNames::new(kind, first_written);
    // Stable, and `replaced` is in document order: ties keep it.
    replaced.sort_by(|(_, a), (_, b)| a.cmp(b));
    for index in repeated
        .into_iter()
        .chain(replaced.into_iter().map(|(i, _)| i))
    {
        let slot = key(&mut items[index]);
        *slot = names.claim(slot);
    }
}

/// Collect an element's text, entity and character references resolved,
/// leaving the reader past its close tag. No normalisation. Returns the
/// text, and whether a character reference in it named no character
/// (written as `no_character` says).
fn read_raw_text<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    no_character: NoCharacter,
) -> Result<(String, bool), XmlError> {
    let mut collected = RawText::new(no_character);
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(_)) => depth += 1,
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(collected.finish());
                }
                depth -= 1;
            }
            Ok(Event::Text(t)) => {
                // quick-xml ≥ 0.38: text events are verbatim — entity refs
                // arrive separately as `Event::GeneralRef`. Decode here.
                let decoded = t.decode().map_err(|e| XmlError::Malformed(e.to_string()))?;
                collected.push_str(&decoded);
            }
            Ok(Event::GeneralRef(r)) => {
                collected.push_reference(super::resolve_general_ref(r.as_ref())?);
            }
            Ok(Event::CData(c)) => {
                let s = std::str::from_utf8(&c).map_err(|e| XmlError::Malformed(e.to_string()))?;
                collected.push_str(s);
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside element text".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

fn tag_name(e: &BytesStart<'_>) -> Result<String, XmlError> {
    std::str::from_utf8(e.name().as_ref())
        .map(ToOwned::to_owned)
        .map_err(|err| XmlError::Malformed(err.to_string()))
}

// ---------------------------------------------------------------------------
// Self-closing typed children
// ---------------------------------------------------------------------------
//
// A self-closing `<Foo/>` is the same element as `<Foo></Foo>`. For a
// child the reader models as a single typed value, its typed slot
// already holds the empty value, so the self-closing form is absorbed
// as a no-op. Capturing it into `unknown_xml` instead would make the
// stub shadow the typed value on save: the encoder writes the typed
// element (or omits it while empty), then re-emits the stub after it,
// and a reader that takes the last occurrence reads the stub. Children
// that repeat (`<Group>`, `<Entry>`, `<String>`, `<Binary>`,
// `<Association>`) are not single values, so their self-closing forms
// are still captured. Each list below names the singleton children its
// reader's Start arm handles; keep them in step.

/// Singleton typed children of `<Group>` (see [`read_group`]).
fn is_group_singleton_child(name: &str) -> bool {
    matches!(
        name,
        "UUID"
            | "Name"
            | "Notes"
            | "Times"
            | "IsExpanded"
            | "DefaultAutoTypeSequence"
            | "EnableAutoType"
            | "EnableSearching"
            | "CustomData"
            | "PreviousParentGroup"
            | "LastTopVisibleEntry"
            | "CustomIconUUID"
            | "IconID"
    )
}

/// Singleton typed children of `<Entry>` (see [`read_entry`]).
fn is_entry_singleton_child(name: &str) -> bool {
    matches!(
        name,
        "UUID"
            | "Times"
            | "Tags"
            | "ForegroundColor"
            | "BackgroundColor"
            | "OverrideURL"
            | "CustomIconUUID"
            | "IconID"
            | "CustomData"
            | "QualityCheck"
            | "PreviousParentGroup"
            | "AutoType"
            | "History"
    )
}

/// Singleton typed children of `<Meta>` (see [`read_meta`]).
fn is_meta_singleton_child(name: &str) -> bool {
    is_known_meta_text_field(name)
        || matches!(
            name,
            "Binaries" | "MemoryProtection" | "CustomData" | "CustomIcons"
        )
}

/// Capture an unknown depth-0 `<Start>…</End>` subtree from a
/// container-level reader (`read_entry`, `read_group`, `read_meta`) as
/// a self-contained [`UnknownElement`], so foreign XML survives a
/// read → save round-trip.
///
/// Consumes events from `reader` up to and including the matching end
/// of `start`, re-emitting each into a private buffer via
/// [`quick_xml::Writer`]. Returns once the subtree is closed; the
/// caller's outer loop resumes at the next sibling.
///
/// Fidelity contract: structural (re-parse) equality is promised;
/// byte-exact equality with the source is not. `quick-xml` normalises
/// attribute whitespace and empty-element shorthand on write. Nested
/// CDATA and comments are preserved; nested `<?xml ?>` declarations
/// and processing instructions are dropped (neither is legal inside
/// a KeePass element).
///
/// Unknown self-closing elements (`<Foo/>`) are captured separately
/// through [`capture_unknown_empty`]; this helper requires a matching
/// end tag.
///
/// Characters XML doesn't allow (see [`is_kdbx_text_char`]) are left
/// out of text and attribute values as the subtree is captured, whether
/// written raw, as a character reference, or as a reference that names
/// no character; see [`legal_escaped`]. In CDATA and comments a space
/// takes the place of each; see [`with_spaces_for_illegal_chars`]. So
/// the encoder, which writes a capture back verbatim, never writes one
/// in any of those. The file is never refused over one.
fn capture_unknown_subtree<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    start: BytesStart<'_>,
) -> Result<UnknownElement, XmlError> {
    let tag = tag_name(&start)?;
    let mut out = quick_xml::Writer::new(std::io::Cursor::new(Vec::new()));
    let write = |out: &mut quick_xml::Writer<_>, event: Event<'_>| {
        out.write_event(event)
            .map_err(|e| XmlError::Malformed(e.to_string()))
    };
    write(&mut out, Event::Start(legal_start(reader, start)?))?;
    let mut depth: i32 = 0;
    let mut inner_buf = Vec::new();
    // Text and references as written, joined so a surrogate pair split
    // across two references can be read whole; see `legal_escaped`.
    let mut text_run = String::new();
    loop {
        let event = reader.read_event_into(&mut inner_buf)?;
        match event {
            Event::Text(t) => {
                text_run.push_str(&t.decode().map_err(|e| XmlError::Malformed(e.to_string()))?);
                inner_buf.clear();
                continue;
            }
            // quick-xml reports `&amp;`, `&#xD;` and the like as their own
            // event between two text events; keep each as written, or
            // "R&amp;D" would come back as "RD".
            Event::GeneralRef(r) => {
                let name = r.decode().map_err(|e| XmlError::Malformed(e.to_string()))?;
                text_run.push('&');
                text_run.push_str(&name);
                text_run.push(';');
                inner_buf.clear();
                continue;
            }
            _ => {}
        }
        if !text_run.is_empty() {
            let legal = legal_escaped(reader, &text_run)?.into_owned();
            write(&mut out, Event::Text(BytesText::from_escaped(legal)))?;
            text_run.clear();
        }
        match event {
            Event::Start(e) => {
                depth += 1;
                write(&mut out, Event::Start(legal_start(reader, e)?))?;
            }
            Event::End(e) => {
                write(&mut out, Event::End(e))?;
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            Event::Empty(e) => write(&mut out, Event::Empty(legal_start(reader, e)?))?,
            Event::CData(t) => {
                let text = t.decode().map_err(|e| XmlError::Malformed(e.to_string()))?;
                let legal = with_spaces_for_illegal_chars(&text);
                write(&mut out, Event::CData(BytesCData::new(legal)))?;
            }
            Event::Comment(t) => {
                let text = t.decode().map_err(|e| XmlError::Malformed(e.to_string()))?;
                let legal = with_spaces_for_illegal_chars(&text);
                write(&mut out, Event::Comment(BytesText::from_escaped(legal)))?;
            }
            Event::Eof => {
                return Err(XmlError::Malformed(format!("EOF inside unknown <{tag}>")));
            }
            // PIs and nested declarations are illegal inside a KeePass
            // element; drop them rather than refuse the document.
            _ => {}
        }
        inner_buf.clear();
    }
    Ok(UnknownElement {
        tag,
        raw_xml: out.into_inner().into_inner(),
    })
}

/// Capture a self-closing `<Foo/>` unknown element as an
/// [`UnknownElement`]. Complement to [`capture_unknown_subtree`] for
/// the empty-event shape — no descendants to consume, so this is a
/// one-shot serialise of the `BytesStart` payload as an `Event::Empty`.
///
/// Same fidelity contract as the subtree capture: structural, not
/// byte-exact, and without characters XML doesn't allow.
fn capture_unknown_empty<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    start: BytesStart<'_>,
) -> Result<UnknownElement, XmlError> {
    let tag = tag_name(&start)?;
    let mut out = quick_xml::Writer::new(std::io::Cursor::new(Vec::new()));
    out.write_event(Event::Empty(legal_start(reader, start)?))
        .map_err(|e| XmlError::Malformed(e.to_string()))?;
    Ok(UnknownElement {
        tag,
        raw_xml: out.into_inner().into_inner(),
    })
}

/// `start` with each attribute value passed through [`legal_escaped`].
///
/// Kept untouched when no value holds anything to leave out or escape.
/// Otherwise the tag is rebuilt, which writes every value between double
/// quotes: a value the file wrote between single quotes may hold a raw
/// `"`, so that is written as `&quot;` (and a raw `<`, which no attribute
/// value may hold, as `&lt;`) or the saved file wouldn't open.
///
/// A tag this can't read (attributes it can't parse, or a name or value
/// that isn't UTF-8) is kept as written: an unknown element's tag is
/// opaque here, and refusing the file over one would be out of all
/// proportion.
fn legal_start<'a, R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    start: BytesStart<'a>,
) -> Result<BytesStart<'a>, XmlError> {
    Ok(rebuilt_start(reader, &start)?.unwrap_or(start))
}

/// `start` rebuilt for [`legal_start`], or `None` if it is to be kept as
/// written. One attribute at a time: a list of them would outgrow the tag.
fn rebuilt_start<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    start: &BytesStart<'_>,
) -> Result<Option<BytesStart<'static>>, XmlError> {
    let Ok(name) = std::str::from_utf8(start.name().into_inner()) else {
        return Ok(None);
    };
    let mut rebuilt = BytesStart::new(name.to_owned());
    let mut is_needed = false;
    for attr in start.attributes().with_checks(false) {
        let Ok(attr) = attr else {
            return Ok(None);
        };
        let Ok(value) = std::str::from_utf8(&attr.value) else {
            return Ok(None);
        };
        let legal = legal_escaped(reader, value)?;
        is_needed |= matches!(legal, Cow::Owned(_));
        let value = escape_char(reader, legal, '"', "&quot;")?;
        let value = escape_char(reader, value, '<', "&lt;")?;
        rebuilt.push_attribute(Attribute {
            key: attr.key,
            value: Cow::Borrowed(value.as_bytes()),
        });
    }
    Ok(is_needed.then_some(rebuilt))
}

/// `text` with every `c` written as `escape`, the growth charged first.
fn escape_char<'t, R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    text: Cow<'t, str>,
    c: char,
    escape: &str,
) -> Result<Cow<'t, str>, XmlError> {
    if !text.contains(c) {
        return Ok(text);
    }
    reader.charge_escapes(&text, c, escape)?;
    Ok(Cow::Owned(text.replace(c, escape)))
}

/// `escaped`, XML text or an attribute value as written (references not
/// yet resolved), without what XML doesn't allow in it:
///
/// - each character that isn't KDBX text ([`is_kdbx_text_char`]),
/// - each character reference to one,
/// - each reference that names no character: a number past U+10FFFF, or
///   a UTF-16 surrogate that isn't half of a pair (a high one directly
///   followed by a low one, which is written instead as one reference to
///   the character they encode).
///
/// A reference's name is read less any character XML forbids, so leaving
/// one out can't turn it into a reference to a forbidden character. Every
/// other reference is kept as written, less those characters, including
/// an entity name the decoder doesn't know. A bare `&`, one that starts
/// no reference, is written as `&amp;`, so nothing after it can make it
/// one. Borrowed when nothing was left out or escaped.
///
/// Every `&` is charged as if it were bare, before any is escaped.
fn legal_escaped<'t, R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    escaped: &'t str,
) -> Result<Cow<'t, str>, XmlError> {
    /// How a bare `&` is written.
    const AMPERSAND: &str = "&amp;";
    if !escaped.contains('&') {
        return Ok(without_illegal_chars(escaped));
    }
    reader.charge_escapes(escaped, '&', AMPERSAND)?;
    let mut out = String::with_capacity(escaped.len());
    let mut high_surrogate = None;
    let mut rest = escaped;
    while let Some(c) = rest.chars().next() {
        let reference = if c == '&' {
            leading_reference(rest)
        } else {
            None
        };
        let Some(reference) = reference else {
            rest = &rest[c.len_utf8()..];
            high_surrogate = None;
            if c == '&' {
                out.push_str(AMPERSAND);
            } else if is_kdbx_text_char(c) {
                out.push(c);
            }
            continue;
        };
        rest = &rest[reference.len()..];
        let name = without_illegal_chars(&reference[1..reference.len() - 1]);
        let resolved = super::resolve_general_ref(name.as_bytes());
        if let Ok(super::Reference::Surrogate(unit)) = resolved {
            let joined = high_surrogate
                .take()
                .and_then(|high| char::decode_utf16([high, unit]).next())
                .and_then(Result::ok);
            if let Some(joined) = joined {
                // Writing to a String can't fail.
                let _ = write!(out, "&#x{:X};", u32::from(joined));
            } else if super::HIGH_SURROGATES.contains(&unit) {
                high_surrogate = Some(unit);
            }
            continue;
        }
        high_surrogate = None;
        match resolved {
            Ok(super::Reference::Char(c)) if !is_kdbx_text_char(c) => {}
            Ok(super::Reference::OutOfRange) => {}
            // Kept as written, less any character XML forbids.
            _ => {
                // Writing to a String can't fail.
                let _ = write!(out, "&{name};");
            }
        }
    }
    Ok(if out == escaped {
        Cow::Borrowed(escaped)
    } else {
        Cow::Owned(out)
    })
}

/// The reference `rest` starts with, `&` through `;`, if it starts with
/// one. A name holding ASCII whitespace, another `&`, or a `"` or `<`
/// (neither can be in an XML name) isn't one: the leading `&` is a bare
/// ampersand, and a reference after it (as in `R & D&#x1;`) must be read
/// on its own, not swallowed into one long false name.
fn leading_reference(rest: &str) -> Option<&str> {
    let name_and_rest = rest.strip_prefix('&')?;
    let name_end = name_and_rest
        .find(|ch: char| matches!(ch, ';' | '&' | '"' | '<') || ch.is_ascii_whitespace())?;
    let semicolon = '&'.len_utf8() + name_end;
    name_and_rest[name_end..]
        .starts_with(';')
        .then(|| &rest[..=semicolon])
}

/// `text` without the characters that aren't KDBX text
/// ([`is_kdbx_text_char`]). Borrowed when it has none.
fn without_illegal_chars(text: &str) -> Cow<'_, str> {
    if text.chars().all(is_kdbx_text_char) {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(text.chars().filter(|&c| is_kdbx_text_char(c)).collect())
    }
}

/// `text` with a space in place of each character that isn't KDBX text
/// ([`is_kdbx_text_char`]), for a CDATA section or comment. Leaving the
/// character out instead could join what it kept apart into the `]]>` or
/// `-->` that ends the section, turning the rest of it into elements.
fn with_spaces_for_illegal_chars(text: &str) -> String {
    text.chars()
        .map(|c| if is_kdbx_text_char(c) { c } else { ' ' })
        .collect()
}

/// Allowlist of `<Meta>` child tag names the decoder produces typed
/// output for. Used by [`read_meta`] to decide whether a depth-0 start
/// element is a known-canonical field (read as text + routed through
/// [`assign_meta_field`]) or an unknown subtree to capture verbatim.
///
/// Nested-structured children (`Binaries`, `MemoryProtection`,
/// `CustomData`, `CustomIcons`) have their own read helpers and are
/// intercepted before this check.
fn is_known_meta_text_field(name: &str) -> bool {
    matches!(
        name,
        "Generator"
            | "DatabaseName"
            | "DatabaseDescription"
            | "DatabaseNameChanged"
            | "DatabaseDescriptionChanged"
            | "DefaultUserName"
            | "DefaultUserNameChanged"
            | "RecycleBinEnabled"
            | "RecycleBinUUID"
            | "RecycleBinChanged"
            | "SettingsChanged"
            | "MasterKeyChanged"
            | "MasterKeyChangeRec"
            | "MasterKeyChangeForce"
            | "HistoryMaxItems"
            | "HistoryMaxSize"
            | "MaintenanceHistoryDays"
            | "Color"
            | "HeaderHash"
    )
}

fn has_protected_attribute(e: &BytesStart<'_>) -> Result<bool, XmlError> {
    for attr in e.attributes() {
        let a = attr.map_err(|err| XmlError::Malformed(err.to_string()))?;
        if a.key.as_ref() == b"Protected" {
            // KeePass writes "True" / "False" (case-sensitive in practice).
            let value = std::str::from_utf8(&a.value)
                .map_err(|err| XmlError::Malformed(err.to_string()))?;
            return Ok(value.eq_ignore_ascii_case("true"));
        }
    }
    Ok(false)
}

/// Read a `<DeletedObjects>` block into a list of [`DeletedObject`].
/// Assumes the opening `<DeletedObjects>` tag has just been consumed;
/// reads up to and including the matching `</DeletedObjects>`.
///
/// Each child is a `<DeletedObject>` with a `<UUID>` and an optional
/// `<DeletionTime>`. A `<DeletedObject>` missing a UUID is silently
/// skipped — tombstones with no identity are meaningless. Unknown
/// children *of a `<DeletedObject>`* are captured verbatim (see
/// [`read_one_deleted_object`]); unknown children directly under
/// `<DeletedObjects>` are still ignored.
fn read_deleted_objects<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Vec<DeletedObject>, XmlError> {
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 && name == "DeletedObject" {
                    if let Some(obj) = read_one_deleted_object(reader, buf)? {
                        reader.keep(&mut out, obj)?;
                    }
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(out);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed(
                    "EOF inside <DeletedObjects>".to_owned(),
                ));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a single `<DeletedObject>` into an optional [`DeletedObject`].
///
/// A tombstone with no `<UUID>` can't round-trip meaningfully and is
/// dropped (returns `None`). Unknown children are captured verbatim
/// into [`DeletedObject::unknown_xml`], so a foreign writer's additions
/// travel with a tombstone that does carry a UUID.
fn read_one_deleted_object<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Option<DeletedObject>, XmlError> {
    let mut uuid: Option<Uuid> = None;
    let mut deleted_at: Option<DateTime<Utc>> = None;
    let mut unknown_xml: Vec<UnknownElement> = Vec::new();
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    // Match the name *before* consuming text so an
                    // unknown child can be drained whole by
                    // `capture_unknown_subtree`.
                    match name.as_str() {
                        "UUID" => {
                            let text = read_text(reader, buf)?;
                            uuid = Some(parse_uuid(&text)?);
                        }
                        "DeletionTime" => {
                            let text = read_text(reader, buf)?;
                            deleted_at = parse_optional_timestamp(&text, "DeletionTime")?;
                        }
                        _ => {
                            // Unknown child of <DeletedObject> — capture
                            // verbatim for round-trip.
                            let unknown = capture_unknown_subtree(reader, e)?;
                            reader.keep(&mut unknown_xml, unknown)?;
                        }
                    }
                    continue;
                }
                depth += 1;
            }
            // Self-closing unknown child — capture unless it is a singleton
            // typed child; see "Self-closing typed children".
            Ok(Event::Empty(e)) if depth == 0 => {
                let name = tag_name(&e)?;
                if !matches!(name.as_str(), "UUID" | "DeletionTime") {
                    let unknown = capture_unknown_empty(reader, e)?;
                    reader.keep(&mut unknown_xml, unknown)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(uuid.map(|u| DeletedObject {
                        uuid: u,
                        deleted_at,
                        unknown_xml,
                    }));
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <DeletedObject>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a `<Meta>` block into a [`Meta`]. Assumes the opening `<Meta>`
/// tag has just been consumed; reads up to and including the matching
/// `</Meta>`.
///
/// Unknown children are skipped silently — KeePass writers emit a wide
/// and version-dependent set of Meta children; we surface only the
/// fields we currently model.
fn read_meta<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    binaries: &mut Vec<Binary>,
    max_binaries: usize,
) -> Result<Meta, XmlError> {
    let mut meta = Meta::default();
    // Custom data items whose key had characters replaced: see
    // `make_keys_unique`.
    let mut replaced_data_keys = Vec::new();
    let mut depth: i32 = 0;

    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    if name == "Binaries" {
                        read_binaries_pool(reader, buf, binaries, max_binaries)?;
                        continue;
                    }
                    if name == "MemoryProtection" {
                        meta.memory_protection = read_memory_protection(reader, buf)?;
                        continue;
                    }
                    if name == "CustomData" {
                        read_custom_data(
                            reader,
                            buf,
                            &mut meta.custom_data,
                            &mut replaced_data_keys,
                        )?;
                        continue;
                    }
                    if name == "CustomIcons" {
                        meta.custom_icons = read_custom_icons(reader, buf)?;
                        continue;
                    }
                    if is_known_meta_text_field(&name) {
                        let text = read_text(reader, buf)?;
                        assign_meta_field(&mut meta, &name, text)?;
                        continue;
                    }
                    // Unknown child of <Meta> — capture verbatim. A
                    // foreign writer's addition must survive even though
                    // we don't know its shape (scalar, struct, repeated
                    // element).
                    let unknown = capture_unknown_subtree(reader, e)?;
                    reader.keep(&mut meta.unknown_xml, unknown)?;
                    continue;
                }
                depth += 1;
            }
            // Self-closing unknown child at top level — see the matching
            // comment in `read_group`.
            Ok(Event::Empty(e)) if depth == 0 => {
                let name = tag_name(&e)?;
                if !is_meta_singleton_child(&name) {
                    let unknown = capture_unknown_empty(reader, e)?;
                    reader.keep(&mut meta.unknown_xml, unknown)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    make_keys_unique(
                        &mut meta.custom_data,
                        NameKind::Plain,
                        replaced_data_keys,
                        |item| &mut item.key,
                    );
                    return Ok(meta);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Meta>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read an `<AutoType>` block into an [`AutoType`]. Assumes the
/// opening `<AutoType>` tag has just been consumed; reads up to and
/// including the matching `</AutoType>`.
///
/// Known flags that are absent keep their default values (see
/// [`AutoType::default`]). Unknown children are captured verbatim into
/// [`AutoType::unknown_xml`] so a foreign writer's additions survive a
/// read → save round-trip.
fn read_auto_type<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<AutoType, XmlError> {
    let mut at = AutoType::default();
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    // Match the name *before* consuming any text: an
                    // unknown child is drained whole by
                    // `capture_unknown_subtree`, so we must not have
                    // already pulled its `<Value>` out via `read_text`.
                    match name.as_str() {
                        "Association" => {
                            if let Some(assoc) = read_auto_type_association(reader, buf)? {
                                reader.keep(&mut at.associations, assoc)?;
                            }
                        }
                        "Enabled" => {
                            let text = read_text(reader, buf)?;
                            at.enabled = parse_bool(&text, "Enabled")?;
                        }
                        "DataTransferObfuscation" => {
                            let text = read_text(reader, buf)?;
                            at.data_transfer_obfuscation =
                                parse_int::<u32>(&text, "DataTransferObfuscation")?;
                        }
                        "DefaultSequence" => at.default_sequence = read_text(reader, buf)?,
                        _ => {
                            // Unknown child of <AutoType> — capture
                            // verbatim for round-trip. See
                            // `capture_unknown_subtree`.
                            let unknown = capture_unknown_subtree(reader, e)?;
                            reader.keep(&mut at.unknown_xml, unknown)?;
                        }
                    }
                    continue;
                }
                depth += 1;
            }
            // Self-closing unknown child at top level — capture unless it
            // is a singleton typed child; see "Self-closing typed
            // children". `<Association>` repeats, so its self-closing
            // form is still captured.
            Ok(Event::Empty(e)) if depth == 0 => {
                let name = tag_name(&e)?;
                if !matches!(
                    name.as_str(),
                    "Enabled" | "DataTransferObfuscation" | "DefaultSequence"
                ) {
                    let unknown = capture_unknown_empty(reader, e)?;
                    reader.keep(&mut at.unknown_xml, unknown)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(at);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <AutoType>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

fn read_auto_type_association<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Option<AutoTypeAssociation>, XmlError> {
    let mut window = String::new();
    let mut keystroke_sequence = String::new();
    let mut unknown_xml: Vec<UnknownElement> = Vec::new();
    let mut saw_any = false;
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    match name.as_str() {
                        "Window" => {
                            window = read_text(reader, buf)?;
                            saw_any = true;
                        }
                        "KeystrokeSequence" => {
                            keystroke_sequence = read_text(reader, buf)?;
                            saw_any = true;
                        }
                        _ => {
                            // Unknown child of <Association> — capture
                            // verbatim. A captured unknown is itself
                            // "worth keeping" (see the End arm), so an
                            // association carrying only foreign children
                            // still survives the round-trip.
                            let unknown = capture_unknown_subtree(reader, e)?;
                            reader.keep(&mut unknown_xml, unknown)?;
                        }
                    }
                    continue;
                }
                depth += 1;
            }
            // Self-closing unknown child — capture unless it is a singleton
            // typed child; see "Self-closing typed children".
            Ok(Event::Empty(e)) if depth == 0 => {
                let name = tag_name(&e)?;
                if !matches!(name.as_str(), "Window" | "KeystrokeSequence") {
                    let unknown = capture_unknown_empty(reader, e)?;
                    reader.keep(&mut unknown_xml, unknown)?;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    // Keep the association if it carried any known field
                    // OR any captured unknown; a genuinely empty
                    // `<Association></Association>` still collapses to
                    // None, as before.
                    return Ok(if saw_any || !unknown_xml.is_empty() {
                        Some(AutoTypeAssociation {
                            window,
                            keystroke_sequence,
                            unknown_xml,
                        })
                    } else {
                        None
                    });
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Association>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a `<CustomIcons>` block — a flat list of `<Icon>` children.
///
/// Each icon supplies a UUID, a base64-encoded image payload, an
/// optional `<Name>`, and an optional `<LastModificationTime>`. Icons
/// without both a UUID and a Data payload are silently dropped — an
/// icon record with no identity or no bytes can't usefully round-trip.
fn read_custom_icons<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Vec<CustomIcon>, XmlError> {
    let mut out = Vec::new();
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 && name == "Icon" {
                    if let Some(icon) = read_one_custom_icon(reader, buf)? {
                        reader.keep(&mut out, icon)?;
                    }
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(out);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <CustomIcons>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

fn read_one_custom_icon<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Option<CustomIcon>, XmlError> {
    let mut uuid: Option<Uuid> = None;
    let mut data: Option<Vec<u8>> = None;
    let mut name = String::new();
    let mut last_modified: Option<DateTime<Utc>> = None;
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let tag = tag_name(&e)?;
                if depth == 0 {
                    let text = read_text(reader, buf)?;
                    match tag.as_str() {
                        "UUID" => uuid = Some(parse_uuid(&text)?),
                        "Data" => {
                            let bytes =
                                BASE64
                                    .decode(text.trim())
                                    .map_err(|e| XmlError::InvalidValue {
                                        element: "Data",
                                        detail: format!("not valid base64: {e}"),
                                    })?;
                            data = Some(bytes);
                        }
                        "Name" => name = text,
                        "LastModificationTime" => {
                            last_modified =
                                parse_optional_timestamp(&text, "LastModificationTime")?;
                        }
                        _ => { /* unknown child — ignore */ }
                    }
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(match (uuid, data) {
                        (Some(uuid), Some(data)) => Some(CustomIcon {
                            uuid,
                            data,
                            name,
                            last_modified,
                        }),
                        _ => None,
                    });
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Icon>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a `<CustomData>` block — a flat list of `<Item>` children, each
/// with a `<Key>`, `<Value>`, and optional `<LastModificationTime>` —
/// appending its items to `items`, so a second block for the same owner
/// adds to the first rather than replacing it.
///
/// Items without both a Key and Value are silently dropped; partial
/// items round-trip to nothing rather than an opaque error because
/// KeePass doesn't specify what writers should do when they see such a
/// record.
///
/// Each item whose key had characters replaced is listed in `replaced`
/// (by index in `items`) for the owner to pass to [`make_keys_unique`]
/// once all its blocks are read.
fn read_custom_data<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    items: &mut Vec<CustomDataItem>,
    replaced: &mut Vec<(usize, String)>,
) -> Result<(), XmlError> {
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 && name == "Item" {
                    if let Some((item, written)) = read_custom_data_item(reader, buf)? {
                        if let Some(written) = written {
                            reader.keep(replaced, (items.len(), written))?;
                        }
                        reader.keep(items, item)?;
                    }
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(());
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <CustomData>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read one custom data `<Item>`, with the key as the file wrote it when
/// [`read_key`] replaced characters in it.
fn read_custom_data_item<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Option<(CustomDataItem, Option<String>)>, XmlError> {
    let mut key: Option<ReadKey> = None;
    let mut value: Option<String> = None;
    let mut last_modified: Option<DateTime<Utc>> = None;
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    if name == "Key" {
                        key = Some(read_key(reader, buf)?);
                        continue;
                    }
                    let text = read_text(reader, buf)?;
                    match name.as_str() {
                        "Value" => value = Some(text),
                        "LastModificationTime" => {
                            last_modified =
                                parse_optional_timestamp(&text, "LastModificationTime")?;
                        }
                        _ => { /* unknown — ignore */ }
                    }
                    continue;
                }
                depth += 1;
            }
            // `<Value/>` is an empty value, as KeePassXC writes one (it
            // clears a group's browser-integration restriction that
            // way). Without this the item would be dropped as
            // incomplete, and the next save would lose it for good.
            Ok(Event::Empty(e)) if depth == 0 => {
                if e.name().as_ref() == b"Value" {
                    value = Some(String::new());
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(match (key, value) {
                        (Some(key), Some(value)) => Some((
                            CustomDataItem {
                                key: key.key,
                                value,
                                last_modified,
                            },
                            key.written,
                        )),
                        _ => None,
                    });
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Item>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a `<MemoryProtection>` block into a [`MemoryProtection`].
/// Unknown children are silently ignored; known flags that are absent
/// keep their default values (see [`MemoryProtection::default`]).
fn read_memory_protection<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<MemoryProtection, XmlError> {
    let mut mp = MemoryProtection::default();
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    let text = read_text(reader, buf)?;
                    match name.as_str() {
                        "ProtectTitle" => mp.protect_title = parse_bool(&text, "ProtectTitle")?,
                        "ProtectUserName" => {
                            mp.protect_username = parse_bool(&text, "ProtectUserName")?;
                        }
                        "ProtectPassword" => {
                            mp.protect_password = parse_bool(&text, "ProtectPassword")?;
                        }
                        "ProtectURL" => mp.protect_url = parse_bool(&text, "ProtectURL")?,
                        "ProtectNotes" => mp.protect_notes = parse_bool(&text, "ProtectNotes")?,
                        _ => { /* unknown flag — ignore */ }
                    }
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(mp);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed(
                    "EOF inside <MemoryProtection>".to_owned(),
                ));
            }
            _ => {}
        }
        buf.clear();
    }
}

/// Read a KDBX3 `<Binaries>` pool. Each child is a
/// `<Binary ID="N" Compressed="True|False">base64</Binary>` element.
///
/// Entries with `Compressed="True"` are gzip-decompressed on the fly so
/// the resulting [`Binary::data`] is always the raw payload that
/// downstream `<Binary Ref="N"/>` references expect.
///
/// The output vector is indexed by `ID` (not insertion order). Gaps
/// (skipped IDs) are filled with empty placeholder [`Binary`] entries
/// so that `binaries[ref_id]` works without off-by-N surprises — this
/// matches how KeePass writers actually use the pool, which is always
/// densely numbered from zero.
///
/// The attachments the pool decodes to, together with any `binaries`
/// already holds (from an earlier `<Binaries>` block), may total at most
/// `max_total` bytes ([`super::MAX_KDBX3_BINARY_POOL_BYTES`] outside
/// tests); past that the decode fails with [`XmlError::InvalidValue`],
/// before inflating any more.
fn read_binaries_pool<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
    binaries: &mut Vec<Binary>,
    max_total: usize,
) -> Result<(), XmlError> {
    let mut remaining = binaries
        .iter()
        .try_fold(max_total, |left, b| left.checked_sub(b.data.len()))
        .ok_or_else(|| binary_pool_too_large(max_total))?;
    let mut depth: i32 = 0;
    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 && name == "Binary" {
                    let (id, compressed) = parse_binary_attributes(&e)?;
                    let text = read_text(reader, buf)?;
                    let bin = decode_kdbx3_binary(&text, compressed, remaining, max_total)?;
                    remaining -= bin.data.len();
                    insert_binary_at(binaries, id, bin);
                    continue;
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                // <Binary ID="N"/> with no payload — zero-byte attachment.
                let name = tag_name(&e)?;
                if depth == 0 && name == "Binary" {
                    let (id, _compressed) = parse_binary_attributes(&e)?;
                    insert_binary_at(
                        binaries,
                        id,
                        Binary {
                            data: Vec::new(),
                            protected: false,
                        },
                    );
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(());
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Binaries>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

fn parse_binary_attributes(e: &BytesStart<'_>) -> Result<(u32, bool), XmlError> {
    let mut id: Option<u32> = None;
    let mut compressed = false;
    for attr in e.attributes() {
        let a = attr.map_err(|err| XmlError::Malformed(err.to_string()))?;
        match a.key.as_ref() {
            b"ID" => {
                let s = std::str::from_utf8(&a.value)
                    .map_err(|err| XmlError::Malformed(err.to_string()))?;
                let parsed = s.parse::<u32>().map_err(|e| XmlError::InvalidValue {
                    element: "Binary",
                    detail: format!("ID is not a non-negative integer: {e}"),
                })?;
                // Checked here, before the payload is read or
                // decompressed: the ID alone sets the pool's length.
                if parsed > super::MAX_KDBX3_BINARY_POOL_ID {
                    return Err(XmlError::InvalidValue {
                        element: "Binary",
                        detail: format!(
                            "ID {parsed} exceeds the maximum binary pool ID {}",
                            super::MAX_KDBX3_BINARY_POOL_ID
                        ),
                    });
                }
                id = Some(parsed);
            }
            b"Compressed" => {
                let s = std::str::from_utf8(&a.value)
                    .map_err(|err| XmlError::Malformed(err.to_string()))?;
                compressed = s.eq_ignore_ascii_case("true");
            }
            b"Protected" => {
                // KeePass 2.x and kdbxweb both support marking pool
                // binaries as protected (the `<Binary>` payload is
                // base64 of the inner-stream-cipher ciphertext, not
                // the plaintext). The decoder doesn't model this
                // shape — pulling the inner-stream cipher into
                // `<Meta><Binaries>` interleaves with `<Value
                // Protected="True">` keystream consumption in a way
                // we haven't built — so reject loudly rather than
                // silently store ciphertext as `Binary::data` with
                // `protected: false`. Loud-reject mirrors the
                // Twofish-CBC stance. Lifting this must keep the KDBX3
                // `<Meta><HeaderHash>` check ahead of any keystream use:
                // `<Meta>` decrypts nothing today, and the check relies on it.
                let s = std::str::from_utf8(&a.value)
                    .map_err(|err| XmlError::Malformed(err.to_string()))?;
                if s.eq_ignore_ascii_case("true") {
                    return Err(XmlError::InvalidValue {
                        element: "Binary",
                        detail: "KDBX3 protected binaries-pool entries are not yet supported"
                            .to_owned(),
                    });
                }
            }
            _ => { /* ignore unknown attrs */ }
        }
    }
    let id = id.ok_or(XmlError::InvalidValue {
        element: "Binary",
        detail: "missing required ID attribute".to_owned(),
    })?;
    Ok((id, compressed))
}

/// The error for a KDBX3 pool whose attachments decode to more than
/// `max_total` bytes in total.
fn binary_pool_too_large(max_total: usize) -> XmlError {
    XmlError::InvalidValue {
        element: "Binaries",
        detail: format!("attachments exceed the KDBX3 pool total of {max_total} bytes"),
    }
}

/// Decode one KDBX3 pool payload, refusing it if it decodes to more than
/// `max_len` bytes (what is left of the pool's `max_total`) or,
/// compressed, if it inflates past the per-payload
/// [`crate::crypto::compression::DEFAULT_LIMIT_BYTES`].
fn decode_kdbx3_binary(
    text: &str,
    compressed: bool,
    max_len: usize,
    max_total: usize,
) -> Result<Binary, XmlError> {
    let trimmed = text.trim();
    let raw = BASE64.decode(trimmed).map_err(|e| XmlError::InvalidValue {
        element: "Binary",
        detail: format!("payload is not valid base64: {e}"),
    })?;
    let data = if compressed {
        let limit = max_len.min(crate::crypto::compression::DEFAULT_LIMIT_BYTES);
        crate::crypto::decompress_with_limit(crate::format::CompressionFlags::Gzip, &raw, limit)
            .map_err(|e| match e {
                CompressionError::OutputTooLarge { .. }
                    if max_len < crate::crypto::compression::DEFAULT_LIMIT_BYTES =>
                {
                    binary_pool_too_large(max_total)
                }
                e => XmlError::InvalidValue {
                    element: "Binary",
                    detail: format!("compressed payload failed to decompress: {e}"),
                },
            })?
    } else {
        raw
    };
    if data.len() > max_len {
        return Err(binary_pool_too_large(max_total));
    }
    Ok(Binary {
        data,
        protected: false,
    })
}

/// Insert a [`Binary`] at position `id`, growing the pool with empty
/// placeholders as needed so that `pool[id]` is a valid index. `id` is
/// at most [`super::MAX_KDBX3_BINARY_POOL_ID`]: [`parse_binary_attributes`]
/// refuses a larger one.
fn insert_binary_at(pool: &mut Vec<Binary>, id: u32, bin: Binary) {
    let idx = id as usize;
    if idx >= pool.len() {
        pool.resize(
            idx + 1,
            Binary {
                data: Vec::new(),
                protected: false,
            },
        );
    }
    pool[idx] = bin;
}

fn assign_meta_field(meta: &mut Meta, field: &str, text: String) -> Result<(), XmlError> {
    match field {
        "Generator" => meta.generator = text,
        "DatabaseName" => meta.database_name = text,
        "DatabaseDescription" => meta.database_description = text,
        "DatabaseNameChanged" => {
            meta.database_name_changed = parse_optional_timestamp(&text, "DatabaseNameChanged")?;
        }
        "DatabaseDescriptionChanged" => {
            meta.database_description_changed =
                parse_optional_timestamp(&text, "DatabaseDescriptionChanged")?;
        }
        "DefaultUserName" => meta.default_username = text,
        "DefaultUserNameChanged" => {
            meta.default_username_changed =
                parse_optional_timestamp(&text, "DefaultUserNameChanged")?;
        }
        "RecycleBinEnabled" => meta.recycle_bin_enabled = parse_bool(&text, "RecycleBinEnabled")?,
        "RecycleBinUUID" => {
            let uuid = parse_uuid(&text)?;
            // KeePass writers sometimes emit an all-zero UUID to mean
            // "no recycle bin". Treat that as None for symmetry with
            // the explicitly-absent case.
            meta.recycle_bin_uuid = if uuid.is_nil() {
                None
            } else {
                Some(GroupId(uuid))
            };
        }
        "RecycleBinChanged" => {
            meta.recycle_bin_changed = parse_optional_timestamp(&text, "RecycleBinChanged")?;
        }
        "SettingsChanged" => {
            meta.settings_changed = parse_optional_timestamp(&text, "SettingsChanged")?;
        }
        "MasterKeyChanged" => {
            meta.master_key_changed = parse_optional_timestamp(&text, "MasterKeyChanged")?;
        }
        "MasterKeyChangeRec" => {
            meta.master_key_change_rec = parse_int(&text, "MasterKeyChangeRec")?;
        }
        "MasterKeyChangeForce" => {
            meta.master_key_change_force = parse_int(&text, "MasterKeyChangeForce")?;
        }
        "HistoryMaxItems" => {
            meta.history_max_items = parse_int(&text, "HistoryMaxItems")?;
        }
        "HistoryMaxSize" => {
            meta.history_max_size = parse_int(&text, "HistoryMaxSize")?;
        }
        "MaintenanceHistoryDays" => {
            meta.maintenance_history_days = parse_int::<u32>(&text, "MaintenanceHistoryDays")?;
        }
        "Color" => meta.color = text,
        "HeaderHash" => meta.header_hash = text,
        _ => { /* unknown Meta child — ignore for now */ }
    }
    Ok(())
}

/// Parse a decimal integer (signed or unsigned) out of an XML element's
/// trimmed text content. Maps parse failures to
/// [`XmlError::InvalidValue`] tagged with the source element.
fn parse_int<T>(text: &str, element: &'static str) -> Result<T, XmlError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    text.trim()
        .parse::<T>()
        .map_err(|e| XmlError::InvalidValue {
            element,
            detail: format!("not a valid integer: {e}"),
        })
}

/// Read a `<Times>` block into a [`Timestamps`]. Assumes the opening
/// `<Times>` tag has just been consumed; reads up to and including the
/// matching `</Times>`.
///
/// Unknown children are skipped silently — KeePass writers occasionally
/// emit extensions we don't recognise.
fn read_times<R: std::io::BufRead>(
    reader: &mut BudgetedReader<R>,
    buf: &mut Vec<u8>,
) -> Result<Timestamps, XmlError> {
    let mut times = Timestamps::default();
    let mut depth: i32 = 0;

    loop {
        match reader.read_event_into(buf) {
            Err(e) => return Err(e),
            Ok(Event::Start(e)) => {
                let name = tag_name(&e)?;
                if depth == 0 {
                    let text = read_text(reader, buf)?;
                    assign_times_field(&mut times, &name, &text)?;
                    continue;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Ok(times);
                }
                depth -= 1;
            }
            Ok(Event::Eof) => {
                return Err(XmlError::Malformed("EOF inside <Times>".to_owned()));
            }
            _ => {}
        }
        buf.clear();
    }
}

fn assign_times_field(times: &mut Timestamps, field: &str, text: &str) -> Result<(), XmlError> {
    match field {
        "CreationTime" => times.creation_time = parse_optional_timestamp(text, "CreationTime")?,
        "LastModificationTime" => {
            times.last_modification_time = parse_optional_timestamp(text, "LastModificationTime")?;
        }
        "LastAccessTime" => {
            times.last_access_time = parse_optional_timestamp(text, "LastAccessTime")?;
        }
        "LocationChanged" => {
            times.location_changed = parse_optional_timestamp(text, "LocationChanged")?;
        }
        "ExpiryTime" => times.expiry_time = parse_optional_timestamp(text, "ExpiryTime")?,
        "Expires" => times.expires = parse_bool(text, "Expires")?,
        "UsageCount" => {
            times.usage_count = text
                .trim()
                .parse::<u64>()
                .map_err(|e| XmlError::InvalidValue {
                    element: "UsageCount",
                    detail: format!("not a non-negative integer: {e}"),
                })?;
        }
        _ => { /* unknown <Times> child — ignore */ }
    }
    Ok(())
}

/// Parse a KeePass timestamp.
///
/// KDBX3 uses ISO-8601 (`2024-03-01T12:34:56Z`). KDBX4 uses a base64
/// encoding of a little-endian `i64` count of **seconds** since
/// `0001-01-01T00:00:00Z` (whole-second resolution; sub-second
/// precision is not represented on the wire). We auto-detect: if
/// the trimmed text contains `T` or `-`, treat it as ISO-8601;
/// otherwise try base64.
///
/// Earlier revisions of this parser misread the KDBX4 i64 as a count
/// of 100-nanosecond ticks (the .NET `DateTime.Ticks` representation,
/// which KeePass for Windows uses internally but does *not* serialise).
/// Real-world KDBX4 writers — KeePass 2.x, KeePassXC, kdbxweb — all
/// emit seconds, matching the format spec at
/// <https://keepass.info/help/kb/kdbx_4.html>. Reading them as ticks
/// produced timestamps roughly `1e7×` smaller than the real value,
/// landing every entry near year 1.
/// Parse an optional KeePass timestamp.
///
/// Returns `Ok(None)` if `text` is empty or whitespace — every timestamp
/// element on the wire is optional in our model (`Option<DateTime<Utc>>`),
/// and real-world KDBX writers do occasionally emit an empty
/// `<LastModificationTime />` element on entries that have never been
/// modified. Treating an empty element as "absent" matches that
/// observed behaviour and keeps the decoder from failing on otherwise
/// healthy vaults.
fn parse_optional_timestamp(
    text: &str,
    element: &'static str,
) -> Result<Option<DateTime<Utc>>, XmlError> {
    if text.trim().is_empty() {
        return Ok(None);
    }
    parse_timestamp(text, element).map(Some)
}

/// Parse a KeePass timestamp, clamped into the range a KDBX file can hold
/// ([`clamp_to_kdbx_range`]).
///
/// Either wire form can name an instant outside years 1–9999: a KDBX4
/// base64 second count reaches far past year 9999 (and before year 1),
/// and an ISO-8601 time with a negative offset late on 9999-12-31 lands
/// in year 10000 once converted to UTC. Holding such a value would make
/// the next save write a timestamp that no reader (this one included)
/// accepts, so the whole file would stop opening. Clamping keeps the file
/// readable and every later save round-trippable; the value lost is one
/// no KeePass client can represent anyway.
fn parse_timestamp(text: &str, element: &'static str) -> Result<DateTime<Utc>, XmlError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(XmlError::InvalidValue {
            element,
            detail: "empty timestamp".to_owned(),
        });
    }
    // KDBX4 base64-encoded timestamps are exactly 12 ASCII characters
    // drawn from the base64 alphabet (`A-Za-z0-9+/=`) — no hyphens. ISO-8601
    // dates always carry a `-` between year/month/day. Earlier revisions
    // routed on `T`-or-`-`, but base64 happily emits a `T` (it's in the
    // alphabet), so a real KDBX4 timestamp like `RbTk0Q4AAAA=` was sent
    // down the ISO-8601 path and rejected with "premature end of input".
    // Discriminate on `-` alone — present iff ISO-8601.
    if trimmed.contains('-') {
        return DateTime::parse_from_rfc3339(trimmed)
            .map(|dt| clamp_to_kdbx_range(dt.with_timezone(&Utc)))
            .map_err(|e| XmlError::InvalidValue {
                element,
                detail: format!("not a valid ISO-8601 timestamp: {e}"),
            });
    }
    let bytes = BASE64.decode(trimmed).map_err(|e| XmlError::InvalidValue {
        element,
        detail: format!("not valid base64: {e}"),
    })?;
    let arr: [u8; 8] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| XmlError::InvalidValue {
            element,
            detail: format!("expected 8 bytes of seconds, got {}", bytes.len()),
        })?;
    Ok(seconds_to_datetime(i64::from_le_bytes(arr)))
}

/// A KDBX4 whole-second count since `0001-01-01T00:00:00Z`, clamped into
/// the range a KDBX file can hold. Every i64 maps to an instant: counts
/// past chrono's own range are past KDBX's too, so they clamp like any
/// other out-of-range count.
fn seconds_to_datetime(secs_since_year_one: i64) -> DateTime<Utc> {
    kdbx_timestamp_from_unix_secs(
        secs_since_year_one.saturating_sub(SECONDS_FROM_YEAR_ONE_TO_UNIX_EPOCH),
    )
}

/// Parse a KeePass tri-state boolean as written in `<EnableAutoType>` and
/// `<EnableSearching>`:
///
/// - `"null"` (case-insensitive) → `None` (inherit from parent)
/// - `"True"` / `"true"` → `Some(true)`
/// - `"False"` / `"false"` → `Some(false)`
/// - Anything else → `None` (treat as inherit; tri-state has no error
///   channel by spec)
fn parse_tristate(text: &str) -> Option<bool> {
    match text.trim() {
        "True" | "true" => Some(true),
        "False" | "false" => Some(false),
        _ => None,
    }
}

fn parse_bool(text: &str, element: &'static str) -> Result<bool, XmlError> {
    match text.trim() {
        "True" | "true" => Ok(true),
        "False" | "false" => Ok(false),
        other => Err(XmlError::InvalidValue {
            element,
            detail: format!("expected True/False, got {other:?}"),
        }),
    }
}

/// Parse a `<PreviousParentGroup>` payload into an `Option<GroupId>`.
/// Empty string or nil UUID both map to `None`, matching the KeePass
/// convention that "no previous parent" is written as either.
fn parse_optional_group_id(text: &str) -> Result<Option<GroupId>, XmlError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let uuid = parse_uuid(trimmed)?;
    Ok(if uuid.is_nil() {
        None
    } else {
        Some(GroupId(uuid))
    })
}

/// Parse a `<LastTopVisibleEntry>` payload into an `Option<EntryId>`.
/// Mirrors [`parse_optional_group_id`] but wraps into [`EntryId`].
fn parse_optional_entry_id(text: &str) -> Result<Option<EntryId>, XmlError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let uuid = parse_uuid(trimmed)?;
    Ok(if uuid.is_nil() {
        None
    } else {
        Some(EntryId(uuid))
    })
}

/// Parse a KeePass UUID. KeePass always stores UUIDs as base64-encoded
/// 16 bytes (e.g. `wlh5TRcdRkWyLKo5Rfl0Vg==`).
fn parse_uuid(text: &str) -> Result<Uuid, XmlError> {
    let trimmed = text.trim();
    let bytes = BASE64.decode(trimmed).map_err(|e| XmlError::InvalidValue {
        element: "UUID",
        detail: format!("not valid base64: {e}"),
    })?;
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|b: Vec<u8>| XmlError::InvalidValue {
            element: "UUID",
            detail: format!("expected 16 bytes, got {}", b.len()),
        })?;
    Ok(Uuid::from_bytes(arr))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::KDBX_TIMESTAMP_MAX_UNIX_SECS;
    use crate::model::types::normalise_xml_line_endings;
    use chrono::TimeZone as _;

    /// A failing `check_meta` stops the decode before a protected value
    /// later in the document is decrypted: here that value is not valid
    /// UTF-8 under the `None` cipher, so reaching it would have produced
    /// `InvalidValue` instead of the check's own error.
    #[test]
    fn check_meta_runs_before_later_protected_values_are_decrypted() {
        #[derive(Debug, PartialEq)]
        enum Outcome {
            Refused(String),
            Xml,
        }
        impl From<XmlError> for Outcome {
            fn from(_: XmlError) -> Self {
                Self::Xml
            }
        }

        let xml = br#"<KeePassFile>
  <Meta><HeaderHash>Zm9vYmFy</HeaderHash></Meta>
  <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <String><Key>Password</Key><Value Protected="True">/w==</Value></String>
    </Entry>
  </Group></Root>
</KeePassFile>"#;
        let mut cipher = InnerStreamCipher::None;
        let refuse = |meta: &Meta| Err(Outcome::Refused(meta.header_hash.clone()));
        let err =
            decode_vault_within(xml, &mut cipher, refuse, DecodeLimits::STANDARD).unwrap_err();
        assert_eq!(err, Outcome::Refused("Zm9vYmFy".to_owned()));

        // Control: with the check passing, the decoder does reach the
        // protected value and rejects it.
        let mut cipher = InnerStreamCipher::None;
        let accept = |_: &Meta| Ok::<(), Outcome>(());
        let err =
            decode_vault_within(xml, &mut cipher, accept, DecodeLimits::STANDARD).unwrap_err();
        assert_eq!(err, Outcome::Xml);
    }

    /// A minimal, well-formed KeePass XML document we can embed in tests.
    ///
    /// Uses hand-crafted base64 UUIDs: `AAAAAAAAAAAAAAAAAAAAAA==` → all
    /// zeros; `AAAAAAAAAAAAAAAAAAAAAQ==` → last byte = 1; etc.
    fn sample_xml() -> &'static [u8] {
        br#"<?xml version="1.0" encoding="UTF-8"?>
<KeePassFile>
  <Meta>
    <Generator>KeePassXC</Generator>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>Passwords</Name>
      <Notes>root group notes</Notes>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>Gmail</Value></String>
        <String><Key>UserName</Key><Value>alice@example.com</Value></String>
        <String><Key>Password</Key><Value Protected="True">cGxhaW4=</Value></String>
        <String><Key>URL</Key><Value>https://mail.google.com</Value></String>
        <String><Key>Notes</Key><Value>Primary email</Value></String>
        <String><Key>CustomKey</Key><Value>arbitrary</Value></String>
      </Entry>
      <Group>
        <UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>
        <Name>Work</Name>
        <Entry>
          <UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID>
          <String><Key>Title</Key><Value>Work VPN</Value></String>
          <String><Key>UserName</Key><Value>bob</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
    }

    #[test]
    fn xml_past_the_size_limit_is_refused_but_the_attachment_pool_is_not_counted() {
        let pool = format!(
            r#"<Binaries><Binary ID="0">{}</Binary></Binaries>"#,
            BASE64.encode([0u8; 300])
        );
        let doc = |meta_body: &str, group_name: &str| {
            format!(
                r"<KeePassFile><Meta>{meta_body}</Meta><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>{group_name}</Name></Group></Root></KeePassFile>"
            )
        };
        let small = doc("", "R");
        let limit = small.len() + 10;

        check_xml_size(small.as_bytes(), limit).expect("under the limit");
        // A pool far larger than the limit doesn't count against it.
        check_xml_size(doc(&pool, "R").as_bytes(), limit).expect("the pool is not counted");

        let big = doc(&pool, &"x".repeat(12));
        let err = check_xml_size(big.as_bytes(), limit).unwrap_err();
        assert!(
            matches!(
                err,
                XmlError::InvalidValue {
                    element: "KeePassFile",
                    ..
                }
            ),
            "expected the XML refused, got {err:?}"
        );
        // A `<Binaries>` anywhere but in `<KeePassFile><Meta>` counts.
        let misplaced = doc("", &format!("R</Name>{pool}<Name>"));
        assert!(check_xml_size(misplaced.as_bytes(), limit).is_err());
    }

    #[test]
    fn a_repeated_entry_or_group_uuid_is_replaced_by_one_derived_from_it() {
        const SHARED: &str = "AAAAAAAAAAAAAAAAAAAAAQ==";
        let shared = Uuid::from_u128(1);
        let entry = |title: &str| {
            format!(
                "<Entry><UUID>{SHARED}</UUID><String><Key>Title</Key><Value>{title}</Value></String>\
                 <History><Entry><UUID>{SHARED}</UUID></Entry></History></Entry>"
            )
        };
        let group = |name: &str, body: &str| {
            format!("<Group><UUID>{SHARED}</UUID><Name>{name}</Name>{body}</Group>")
        };
        let first_derived = derived_id(REPEATED_ENTRY_ID_DOMAIN, shared, 1);
        // An entry the file wrote, later in tree order, with the UUID a
        // repeat would derive first keeps it; the repeat skips it.
        let squatter = format!(
            "<Entry><UUID>{}</UUID><String><Key>Title</Key><Value>squatter</Value></String></Entry>",
            BASE64.encode(first_derived.as_bytes())
        );
        let xml = format!(
            "<KeePassFile><Meta/><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>{}{}{}{}{}</Group></Root></KeePassFile>",
            entry("first"),
            entry("second"),
            entry("third"),
            group("g1", &squatter),
            group("g2", ""),
        );
        let vault = decode_vault(xml.as_bytes()).unwrap();
        let ids: Vec<(String, Uuid)> = vault
            .root
            .iter_entries()
            .map(|e| (e.title.clone(), e.id.0))
            .collect();
        assert_eq!(
            ids,
            [
                ("first".to_owned(), shared),
                (
                    "second".to_owned(),
                    derived_id(REPEATED_ENTRY_ID_DOMAIN, shared, 2)
                ),
                (
                    "third".to_owned(),
                    derived_id(REPEATED_ENTRY_ID_DOMAIN, shared, 3)
                ),
                ("squatter".to_owned(), first_derived),
            ]
        );
        for entry in vault.root.iter_entries() {
            assert!(entry.history.iter().all(|h| h.id == entry.id));
        }
        assert_eq!(first_derived.get_version(), Some(uuid::Version::Custom));
        assert_eq!(first_derived.get_variant(), uuid::Variant::RFC4122);

        let group_ids: Vec<Uuid> = vault.root.groups.iter().map(|g| g.id.0).collect();
        assert_eq!(
            group_ids,
            [shared, derived_id(REPEATED_GROUP_ID_DOMAIN, shared, 1)]
        );

        // Every reader derives the same UUIDs, and a save keeps them.
        assert_eq!(decode_vault(xml.as_bytes()).unwrap(), vault);
        let reread = decode_vault(&crate::xml::encode_vault(&vault).unwrap()).unwrap();
        assert_eq!(reread, vault);
    }

    fn decode_with_budget(xml: &str, max_structure: usize) -> Result<Vault, XmlError> {
        let mut cipher = InnerStreamCipher::None;
        let limits = DecodeLimits {
            structure: max_structure,
            ..DecodeLimits::STANDARD
        };
        decode_vault_within(xml.as_bytes(), &mut cipher, |_| Ok(()), limits)
    }

    /// Every kind of item a document can repeat is charged at least its
    /// size, so none can grow the vault past the budget.
    #[test]
    #[allow(clippy::too_many_lines)] // a flat table, one case per kind of item
    fn every_repeatable_item_is_charged_to_the_budget() {
        const COPIES: usize = 500;
        // Room for the elements around the repeated ones.
        const AROUND: usize = 4096;
        const ID: &str = "<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>";
        let in_file = |body: String| format!("<KeePassFile>{body}</KeePassFile>");
        let in_group = |body: String| in_file(format!("<Root><Group>{ID}{body}</Group></Root>"));
        let in_entry = |body: String| in_group(format!("<Entry>{ID}{body}</Entry>"));
        let in_meta = |body: String| {
            in_file(format!(
                "<Meta>{body}</Meta><Root><Group>{ID}</Group></Root>"
            ))
        };
        let many = |item: &str| item.repeat(COPIES);
        let unknown = size_of::<UnknownElement>();
        let data = "<Item><Key>k</Key><Value/></Item>";
        // A key the file wrote with a forbidden character is kept both ways.
        let replaced_key = size_of::<(usize, String)>() + char::REPLACEMENT_CHARACTER.len_utf8();
        let replaced_data = "<Item><Key>&#1;</Key><Value/></Item>";
        let replaced_data_item = size_of::<CustomDataItem>() + replaced_key;
        let amp_growth = "&amp;".len() - 1;
        let quote_growth = "&quot;".len() - 1;
        let association = "<Association><Window></Window></Association>";

        let cases: Vec<(&str, usize, String)> = vec![
            (
                "group",
                size_of::<Group>(),
                in_group(many("<Group></Group>")),
            ),
            (
                "entry",
                size_of::<Entry>(),
                in_group(many("<Entry></Entry>")),
            ),
            (
                "history snapshot",
                size_of::<Entry>(),
                in_entry(format!("<History>{}</History>", many("<Entry></Entry>"))),
            ),
            (
                "custom field",
                size_of::<CustomField>(),
                in_entry(many("<String></String>")),
            ),
            (
                "replaced key",
                size_of::<CustomField>() + replaced_key,
                in_entry(many("<String><Key>&#1;</Key></String>")),
            ),
            (
                "tag",
                size_of::<String>(),
                in_entry(format!("<Tags>{}</Tags>", many("a;"))),
            ),
            (
                "attachment",
                size_of::<Attachment>(),
                in_entry(many("<Binary><Key>k</Key><Value Ref='0'/></Binary>")),
            ),
            (
                "entry custom data",
                size_of::<CustomDataItem>(),
                in_entry(format!("<CustomData>{}</CustomData>", many(data))),
            ),
            (
                "group custom data",
                size_of::<CustomDataItem>(),
                in_group(format!("<CustomData>{}</CustomData>", many(data))),
            ),
            (
                "database custom data",
                size_of::<CustomDataItem>(),
                in_meta(format!("<CustomData>{}</CustomData>", many(data))),
            ),
            (
                "replaced entry custom data key",
                replaced_data_item,
                in_entry(format!("<CustomData>{}</CustomData>", many(replaced_data))),
            ),
            (
                "replaced group custom data key",
                replaced_data_item,
                in_group(format!("<CustomData>{}</CustomData>", many(replaced_data))),
            ),
            (
                "replaced database custom data key",
                replaced_data_item,
                in_meta(format!("<CustomData>{}</CustomData>", many(replaced_data))),
            ),
            (
                "association",
                size_of::<AutoTypeAssociation>(),
                in_entry(format!("<AutoType>{}</AutoType>", many(association))),
            ),
            (
                "custom icon",
                size_of::<CustomIcon>(),
                in_meta(format!(
                    "<CustomIcons>{}</CustomIcons>",
                    many(&format!("<Icon>{ID}<Data></Data></Icon>"))
                )),
            ),
            (
                "deleted object",
                size_of::<DeletedObject>(),
                in_file(format!(
                    "<Root><Group>{ID}</Group><DeletedObjects>{}</DeletedObjects></Root>",
                    many(&format!("<DeletedObject>{ID}</DeletedObject>"))
                )),
            ),
            ("unknown in an entry", unknown, in_entry(many("<a/>"))),
            (
                "unknown pair in an entry",
                unknown,
                in_entry(many("<a></a>")),
            ),
            ("unknown in a group", unknown, in_group(many("<a/>"))),
            (
                "unknown pair in a group",
                unknown,
                in_group(many("<a></a>")),
            ),
            ("unknown in the metadata", unknown, in_meta(many("<a/>"))),
            (
                "unknown pair in the metadata",
                unknown,
                in_meta(many("<a></a>")),
            ),
            (
                "unknown in an auto-type block",
                2 * unknown,
                in_entry(format!("<AutoType>{}</AutoType>", many("<a/><b></b>"))),
            ),
            (
                "unknown in an association",
                2 * unknown,
                in_entry(format!(
                    "<AutoType><Association>{}</Association></AutoType>",
                    many("<a/><b></b>")
                )),
            ),
            (
                "unknown in a deleted object",
                2 * unknown,
                in_file(format!(
                    "<Root><Group>{ID}</Group><DeletedObjects><DeletedObject>{ID}{}\
                     </DeletedObject></DeletedObjects></Root>",
                    many("<a/><b></b>")
                )),
            ),
            (
                "text a longer key replaces",
                char::REPLACEMENT_CHARACTER.len_utf8(),
                in_entry(format!("<String><Key>{}</Key></String>", many("\u{1}"))),
            ),
            (
                "ampersand to escape in an unknown empty element",
                amp_growth,
                in_entry(format!("<a b='{}'/>", many("&"))),
            ),
            (
                "ampersand to escape in an unknown element's text",
                amp_growth,
                in_entry(format!("<a>{}</a>", many("& ;"))),
            ),
            (
                "quote to escape in an unknown element",
                quote_growth,
                in_entry(format!("<a b='{}&#1;'></a>", many("\""))),
            ),
            (
                "quote to escape inside an unknown element",
                2 * quote_growth,
                in_entry(format!(
                    "<a><b c='{0}&#1;'></b><b c='{0}&#1;'/></a>",
                    many("\"")
                )),
            ),
            (
                "element open outside the known blocks",
                size_of::<String>() + size_of::<usize>(),
                in_file(format!(
                    "<Root><Group>{ID}</Group></Root>{}{}",
                    many("<a>"),
                    many("</a>")
                )),
            ),
            (
                "element open in an unknown one",
                size_of::<usize>(),
                in_entry(format!("{}{}", many("<a>"), many("</a>"))),
            ),
        ];
        for (name, size, xml) in cases {
            let needed = COPIES * size;
            let err = decode_with_budget(&xml, needed - 1).expect_err(name);
            assert!(
                matches!(err, XmlError::StructureTooLarge { limit } if limit == needed - 1),
                "{name}: expected the budget to refuse it, got {err:?}"
            );
            decode_with_budget(&xml, needed + AROUND)
                .unwrap_or_else(|e| panic!("{name}: refused within the budget: {e:?}"));
        }
    }

    /// A real vault is mostly entry versions, and even the barest one a
    /// `KeePass` writer produces takes less budget than its XML is long, so
    /// a vault of them reaches the limit on the XML first.
    #[test]
    fn written_entry_versions_need_less_budget_than_their_xml_is_long() {
        const _: () = assert!(super::super::MAX_STRUCTURE_BYTES >= super::super::MAX_XML_BYTES);
        const VERSIONS: usize = 100;
        let mut vault = decode_vault(sample_xml()).unwrap();
        let bare = || {
            let mut entry = Entry::empty(EntryId(Uuid::from_u128(7)));
            let written = DateTime::from_timestamp(1_700_000_000, 0);
            entry.times.creation_time = written;
            entry.times.last_modification_time = written;
            entry.times.last_access_time = written;
            entry.times.location_changed = written;
            entry.times.expiry_time = written;
            entry
        };
        let mut entry = bare();
        entry.history = (0..VERSIONS).map(|_| bare()).collect();
        vault.root.entries = vec![entry];
        let xml = String::from_utf8(crate::xml::encode_vault(&vault).unwrap()).unwrap();
        let read = decode_with_budget(&xml, xml.len()).expect("within its own length");
        assert_eq!(read.root.entries[0].history.len(), VERSIONS);
    }

    /// A tag that would need rebuilding, but whose name isn't UTF-8, is kept
    /// as written: replacing the name's bytes would make it longer, and
    /// leave it unlike its end tag's.
    #[test]
    fn an_unknown_tag_with_an_unreadable_name_is_kept_as_written() {
        let unknown: &[u8] = b"<a><\xFF b=\"&\"></\xFF></a>";
        let (before, after) = (
            "<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>",
            "</Group></Root></KeePassFile>",
        );
        let xml = [before.as_bytes(), unknown, after.as_bytes()].concat();
        let vault = decode_vault(&xml).expect("the file opens");
        assert_eq!(vault.root.unknown_xml[0].raw_xml, unknown);
    }

    #[test]
    fn an_end_tag_that_closes_nothing_is_malformed() {
        for xml in ["</a>", "<KeePassFile></KeePassFile></KeePassFile>"] {
            assert!(matches!(
                decode_vault(xml.as_bytes()),
                Err(XmlError::Malformed(_))
            ));
        }
    }

    #[test]
    fn rejects_deeply_nested_groups() {
        // Build a payload nesting <Group>…</Group> well past MAX_GROUP_DEPTH.
        // Without the depth guard this would recurse on the stack until
        // it either overflowed or merely chewed unbounded RAM.
        let depth = (crate::xml::MAX_GROUP_DEPTH as usize) + 16;
        let mut xml =
            String::from(r#"<?xml version="1.0" encoding="UTF-8"?><KeePassFile><Meta/><Root>"#);
        for _ in 0..depth {
            xml.push_str("<Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>x</Name>");
        }
        for _ in 0..depth {
            xml.push_str("</Group>");
        }
        xml.push_str("</Root></KeePassFile>");

        let err = decode_vault(xml.as_bytes()).unwrap_err();
        assert!(
            matches!(err, XmlError::Malformed(ref s) if s.contains("nesting exceeds")),
            "expected nesting-depth error, got: {err:?}"
        );
    }

    /// Wrap one `<Entry>` body in a minimal document.
    fn doc_with_entry(entry_body: &str) -> String {
        format!(
            "<KeePassFile><Meta><Generator>G</Generator></Meta><Root><Group>\
             <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
             <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{entry_body}</Entry>\
             </Group></Root></KeePassFile>"
        )
    }

    #[test]
    fn history_inside_a_history_snapshot_is_refused() {
        let xml = doc_with_entry(
            "<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
             <History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID></Entry></History>\
             </Entry></History>",
        );
        let err = decode_vault(xml.as_bytes()).unwrap_err();
        assert!(
            matches!(err, XmlError::Malformed(ref s) if s.contains("<History> inside a history snapshot")),
            "expected nested-history error, got: {err:?}"
        );
    }

    /// Any element in a snapshot's `<History>` is refused, not dropped.
    #[test]
    fn non_empty_history_inside_a_snapshot_is_refused() {
        let xml = doc_with_entry(
            "<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
             <History><Ext>data</Ext></History></Entry></History>",
        );
        let err = decode_vault(xml.as_bytes()).unwrap_err();
        assert!(
            matches!(err, XmlError::Malformed(ref s) if s.contains("<History> inside a history snapshot")),
            "expected nested-history error, got: {err:?}"
        );
    }

    /// The replacement for a character a KDBX key can't hold.
    const FFFD: char = char::REPLACEMENT_CHARACTER;

    /// The custom fields of `entry` as `(key, value)` pairs, in order.
    fn fields(entry: &Entry) -> Vec<(String, String)> {
        entry
            .custom_fields
            .iter()
            .map(|f| (f.key.clone(), f.value.clone()))
            .collect()
    }

    /// The custom data of an owner as `(key, value)` pairs, in order.
    fn items(custom_data: &[CustomDataItem]) -> Vec<(String, String)> {
        custom_data
            .iter()
            .map(|i| (i.key.clone(), i.value.clone()))
            .collect()
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn decode_entry(entry_body: &str) -> Entry {
        let vault = decode_vault(doc_with_entry(entry_body).as_bytes()).expect("decode");
        vault.root.entries[0].clone()
    }

    /// A key holding a character XML 1.0 doesn't allow opens with U+FFFD
    /// in its place, raw or as a reference, and never as the name it would
    /// become if the character were dropped: `Password&#x1;` dropped to
    /// `Password` would replace the entry's password.
    #[test]
    fn an_illegal_character_in_a_key_reads_as_the_replacement_character() {
        let entry = decode_entry(
            "<String><Key>Password</Key><Value>real</Value></String>\
             <String><Key>Password&#x1;</Key><Value>other</Value></String>\
             <String><Key>Pass\u{C}word</Key><Value>raw</Value></String>\
             <String><Key>&#xFFFF;</Key><Value>only</Value></String>",
        );
        assert_eq!(entry.password, "real");
        assert_eq!(
            fields(&entry),
            pairs(&[
                ("Password\u{FFFD}", "other"),
                ("Pass\u{FFFD}word", "raw"),
                ("\u{FFFD}", "only"),
            ])
        );
    }

    /// A replaced key is never a standard field name, so its value never
    /// lands in a standard field.
    #[test]
    fn a_surrogate_pair_written_as_two_references_reads_as_its_character() {
        let entry = decode_entry(
            "<String><Key>&#xD83D;&#xDE00;</Key><Value>a&#xD83D;&#xDE00;b</Value></String>",
        );
        assert_eq!(fields(&entry), pairs(&[("\u{1F600}", "a\u{1F600}b")]));
    }

    #[test]
    fn a_reference_naming_no_character_is_dropped_from_a_value_and_replaced_in_a_key() {
        // A lone high or low surrogate, a high one followed by text, and a
        // number past U+10FFFF.
        let entry = decode_entry(
            "<String><Key>a&#xD83D;b&#xDE00;c&#xD83D;</Key><Value>a&#xD83D;b&#xDE00;c&#x110000;d</Value></String>\
             <String><Key>&#x110000;</Key><Value>&#xDE00;&#xD83D;</Value></String>",
        );
        assert_eq!(
            fields(&entry),
            pairs(&[
                (&format!("a{FFFD}b{FFFD}c{FFFD}"), "abcd"),
                (&FFFD.to_string(), ""),
            ])
        );
    }

    #[test]
    fn a_replaced_key_never_becomes_a_standard_field_name() {
        use std::fmt::Write as _;
        const STANDARD: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
        let mut body = String::new();
        for name in STANDARD {
            write!(
                body,
                "<String><Key>{name}</Key><Value>real</Value></String>\
                 <String><Key>{name}&#x1;</Key><Value>other</Value></String>\
                 <String><Key>&#x1;{name}</Key><Value>other</Value></String>"
            )
            .expect("write to a String");
        }
        let entry = decode_entry(&body);
        for standard in [
            &entry.title,
            &entry.username,
            &entry.password,
            &entry.url,
            &entry.notes,
        ] {
            assert_eq!(standard, "real");
        }
        assert_eq!(entry.custom_fields.len(), 2 * STANDARD.len());
        for field in &entry.custom_fields {
            assert!(field.key.contains(FFFD), "{:?}", field.key);
            assert!(!STANDARD.contains(&field.key.as_str()), "{:?}", field.key);
        }
    }

    /// Two keys equal once replaced both open: the one that sorts first as
    /// written keeps the bare name and the other is numbered, whichever
    /// order the file wrote them in.
    #[test]
    fn keys_that_collide_once_replaced_are_numbered_independent_of_order() {
        let one = "<String><Key>A&#x1;</Key><Value>one</Value></String>";
        let two = "<String><Key>A&#x2;</Key><Value>two</Value></String>";
        let three = "<String><Key>A&#x3;</Key><Value>three</Value></String>";
        let by_key = |body: String| {
            let mut got = fields(&decode_entry(&body));
            got.sort();
            got
        };
        let expected = pairs(&[
            ("A\u{FFFD}", "one"),
            ("A\u{FFFD} (2)", "two"),
            ("A\u{FFFD} (3)", "three"),
        ]);
        assert_eq!(by_key(format!("{one}{two}{three}")), expected);
        assert_eq!(by_key(format!("{three}{one}{two}")), expected);
        assert_eq!(by_key(format!("{two}{three}{one}")), expected);
    }

    /// A key the file wrote legally keeps its name, even when it is what
    /// a replaced key turns into, and wherever it sits in the file: the
    /// replaced key takes the first number no key has.
    #[test]
    fn a_replaced_key_never_takes_a_legal_keys_name() {
        let legal = "<String><Key>A\u{FFFD}</Key><Value>legal</Value></String>\
                     <String><Key>A\u{FFFD} (2)</Key><Value>legal 2</Value></String>";
        let replaced = "<String><Key>A&#x1;</Key><Value>replaced</Value></String>";
        for body in [format!("{legal}{replaced}"), format!("{replaced}{legal}")] {
            let mut got = fields(&decode_entry(&body));
            got.sort();
            assert_eq!(
                got,
                pairs(&[
                    ("A\u{FFFD}", "legal"),
                    ("A\u{FFFD} (2)", "legal 2"),
                    ("A\u{FFFD} (3)", "replaced"),
                ])
            );
        }
    }

    /// Numbering stays linear in the number of keys sharing a base: a
    /// file can hold any number of them, and probing from `" (2)"` for
    /// each one would make this many take minutes.
    #[test]
    fn many_keys_that_collide_once_replaced_open_promptly() {
        const KEYS: usize = 20_000;
        let body = "<String><Key>A&#x1;</Key><Value>v</Value></String>".repeat(KEYS);
        let entry = decode_entry(&body);
        assert_eq!(entry.custom_fields.len(), KEYS);
        assert_eq!(entry.custom_fields[0].key, "A\u{FFFD}");
        assert_eq!(
            entry.custom_fields[KEYS - 1].key,
            format!("A\u{FFFD} ({KEYS})")
        );
    }

    /// Line breaks in a replaced key are normalised like any other text.
    #[test]
    fn a_replaced_key_still_has_its_line_breaks_normalised() {
        let entry = decode_entry("<String><Key>A&#x1;\r\nB\rC</Key><Value>v</Value></String>");
        assert_eq!(fields(&entry), pairs(&[("A\u{FFFD}\nB\nC", "v")]));
    }

    /// Custom data keys on the database, a group and an entry get the same
    /// replacement and numbering, each owner's items a collection of their
    /// own.
    #[test]
    fn equal_legal_keys_are_numbered_and_a_legal_numbered_name_keeps_its_name() {
        let entry = decode_entry(
            "<String><Key>A</Key><Value>first</Value></String>\
             <String><Key>A</Key><Value>second</Value></String>\
             <String><Key>A&#x1;</Key><Value>replaced</Value></String>\
             <String><Key>A</Key><Value>third</Value></String>\
             <String><Key>A (2)</Key><Value>legal</Value></String>",
        );
        assert_eq!(
            fields(&entry),
            pairs(&[
                ("A", "first"),
                ("A (3)", "second"),
                ("A\u{FFFD}", "replaced"),
                ("A (4)", "third"),
                ("A (2)", "legal"),
            ])
        );
    }

    #[test]
    fn equal_keys_in_a_history_snapshot_are_numbered_and_the_vault_saves_unchanged() {
        let strings = "<String><Key>A</Key><Value>1</Value></String>\
                       <String><Key>A</Key><Value>2</Value></String>";
        let entry = decode_entry(&format!(
            "{strings}<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{strings}</Entry></History>"
        ));
        let expected = pairs(&[("A", "1"), ("A (2)", "2")]);
        assert_eq!(fields(&entry), expected);
        assert_eq!(fields(&entry.history[0]), expected);

        let vault = decode_vault(
            doc_with_entry(&format!("<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{strings}")).as_bytes(),
        )
        .unwrap();
        let reread = decode_vault(&crate::xml::encode_vault(&vault).unwrap()).unwrap();
        assert_eq!(reread.root.entries, vault.root.entries);
    }

    #[test]
    fn a_second_custom_data_block_adds_to_the_first_with_unique_keys() {
        let block = |value: &str| {
            format!(
                "<CustomData><Item><Key>k</Key><Value>{value}</Value></Item>\
                 <Item><Key>k&#x1;</Key><Value>{value}-replaced</Value></Item></CustomData>"
            )
        };
        let data = format!("{}{}", block("one"), block("two"));
        let xml = format!(
            "<KeePassFile><Meta><Generator>G</Generator>{data}</Meta><Root><Group>\
             <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>{data}\
             <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{data}</Entry>\
             </Group></Root></KeePassFile>"
        );
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let expected = pairs(&[
            ("k", "one"),
            ("k\u{FFFD}", "one-replaced"),
            ("k (2)", "two"),
            ("k\u{FFFD} (2)", "two-replaced"),
        ]);
        assert_eq!(items(&vault.meta.custom_data), expected);
        assert_eq!(items(&vault.root.custom_data), expected);
        assert_eq!(items(&vault.root.entries[0].custom_data), expected);
    }

    #[test]
    fn equal_attachment_names_on_one_entry_are_numbered() {
        let entry = decode_entry(
            "<Binary><Key>a.txt</Key><Value Ref=\"0\"/></Binary>\
             <Binary><Key>a.txt</Key><Value Ref=\"1\"/></Binary>\
             <Binary><Key>b.txt</Key><Value Ref=\"2\"/></Binary>",
        );
        let names: Vec<(&str, u32)> = entry
            .attachments
            .iter()
            .map(|a| (a.name.as_str(), a.ref_id))
            .collect();
        assert_eq!(names, [("a.txt", 0), ("a (2).txt", 1), ("b.txt", 2)]);
    }

    #[test]
    fn custom_data_keys_are_replaced_and_numbered_per_owner() {
        let data = "<CustomData>\
                    <Item><Key>k&#x2;</Key><Value>two</Value></Item>\
                    <Item><Key>k\u{FFFD}</Key><Value>legal</Value></Item>\
                    <Item><Key>k&#x1;</Key><Value>one</Value></Item>\
                    </CustomData>";
        let xml = format!(
            "<KeePassFile><Meta><Generator>G</Generator>{data}</Meta><Root><Group>\
             <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>{data}\
             <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{data}</Entry>\
             </Group></Root></KeePassFile>"
        );
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let expected = pairs(&[
            ("k\u{FFFD} (3)", "two"),
            ("k\u{FFFD}", "legal"),
            ("k\u{FFFD} (2)", "one"),
        ]);
        assert_eq!(items(&vault.meta.custom_data), expected);
        assert_eq!(items(&vault.root.custom_data), expected);
        assert_eq!(items(&vault.root.entries[0].custom_data), expected);
    }

    /// A history snapshot's fields are a collection of their own: a
    /// replaced key there is numbered against the snapshot's other keys,
    /// not the live entry's.
    #[test]
    fn history_snapshot_keys_are_replaced_and_numbered_per_snapshot() {
        let snapshot = |extra: &str| {
            format!(
                "<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                 <String><Key>A&#x1;</Key><Value>old</Value></String>{extra}</Entry>"
            )
        };
        let entry = decode_entry(&format!(
            "<String><Key>A&#x1;</Key><Value>live</Value></String>\
             <History>{}{}</History>",
            snapshot(""),
            snapshot("<String><Key>A&#x2;</Key><Value>older</Value></String>"),
        ));
        assert_eq!(fields(&entry), pairs(&[("A\u{FFFD}", "live")]));
        assert_eq!(fields(&entry.history[0]), pairs(&[("A\u{FFFD}", "old")]));
        assert_eq!(
            fields(&entry.history[1]),
            pairs(&[("A\u{FFFD}", "old"), ("A\u{FFFD} (2)", "older")])
        );
    }

    /// A vault holding replaced keys saves, and reads back with the same
    /// keys: the encoder's refusal of a key that isn't KDBX text never
    /// trips on what the decoder produced.
    #[test]
    fn a_vault_with_replaced_keys_saves_and_reads_back_unchanged() {
        let entry_body = "<String><Key>A&#x1;</Key><Value>one</Value></String>\
                          <String><Key>A&#x2;</Key><Value>two</Value></String>\
                          <CustomData><Item><Key>k&#xC;</Key><Value>v</Value></Item></CustomData>\
                          <History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                          <String><Key>A&#xFFFE;</Key><Value>old</Value></String>\
                          </Entry></History>";
        let once = decode_vault(doc_with_entry(entry_body).as_bytes()).expect("decode");
        let bytes = crate::xml::encoder::encode_vault(&once).expect("encode");
        let twice = decode_vault(&bytes).expect("decode again");
        let (a, b) = (&once.root.entries[0], &twice.root.entries[0]);
        assert_eq!(fields(a), fields(b));
        assert_eq!(items(&a.custom_data), items(&b.custom_data));
        assert_eq!(fields(&a.history[0]), fields(&b.history[0]));
        assert_eq!(
            fields(b),
            pairs(&[("A\u{FFFD}", "one"), ("A\u{FFFD} (2)", "two")])
        );
        assert_eq!(items(&b.custom_data), pairs(&[("k\u{FFFD}", "v")]));
    }

    /// Without the refusal, every `<Entry><History>` level recursed once
    /// more, and this many levels overflowed the stack, which aborts the
    /// whole test process rather than failing this test.
    #[test]
    fn deeply_nested_history_is_refused_without_recursing() {
        let levels = 200_000;
        let mut body = String::new();
        for _ in 0..levels {
            body.push_str("<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>");
        }
        for _ in 0..levels {
            body.push_str("</Entry></History>");
        }
        let err = decode_vault(doc_with_entry(&body).as_bytes()).unwrap_err();
        assert!(
            matches!(err, XmlError::Malformed(ref s) if s.contains("<History> inside a history snapshot")),
            "expected nested-history error, got: {err:?}"
        );
    }

    /// An empty `<History>` inside a snapshot, in either form, holds
    /// nothing and recurses nowhere, so it is absorbed rather than refused.
    #[test]
    fn empty_history_inside_a_snapshot_is_absorbed() {
        for nested in ["<History/>", "<History></History>", "<History>\n</History>"] {
            let xml = doc_with_entry(&format!(
                "<History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{nested}</Entry>\
                 <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID></Entry></History>"
            ));
            let vault = decode_vault(xml.as_bytes()).expect(nested);
            let history = &vault.root.entries[0].history;
            assert_eq!(history.len(), 2, "{nested}");
            assert_eq!(history[0].history.len(), 0);
            assert!(
                history[0].unknown_xml.is_empty(),
                "{:?}",
                history[0].unknown_xml
            );
        }
    }

    /// Wrap a KDBX3 `<Meta><Binaries>` body in a minimal document.
    fn doc_with_binaries(binaries_body: &str) -> String {
        format!(
            "<KeePassFile><Meta><Generator>G</Generator><Binaries>{binaries_body}</Binaries></Meta>\
             <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name></Group></Root>\
             </KeePassFile>"
        )
    }

    /// Before the cap, this one element grew the pool to four billion
    /// placeholders (about 128 GiB).
    #[test]
    fn binary_pool_id_above_the_cap_is_refused() {
        // The just-over-the-cap case comes first: without the cap it
        // decodes, so the test fails before reaching the huge ID.
        for element in [
            format!(
                r#"<Binary ID="{}">AA==</Binary>"#,
                crate::xml::MAX_KDBX3_BINARY_POOL_ID + 1
            ),
            r#"<Binary ID="4294967295"/>"#.to_owned(),
        ] {
            let err = decode_vault(doc_with_binaries(&element).as_bytes()).unwrap_err();
            assert!(
                matches!(
                    err,
                    XmlError::InvalidValue { element: "Binary", ref detail }
                        if detail.contains("exceeds the maximum binary pool ID")
                ),
                "{element}: expected pool-ID error, got: {err:?}"
            );
        }
    }

    #[test]
    fn binary_pool_id_at_the_cap_is_accepted() {
        let max = crate::xml::MAX_KDBX3_BINARY_POOL_ID;
        let vault = decode_vault(
            doc_with_binaries(&format!(r#"<Binary ID="{max}">AQI=</Binary>"#)).as_bytes(),
        )
        .expect("decode");
        assert_eq!(vault.binaries.len(), max as usize + 1);
        assert_eq!(vault.binaries[max as usize].data, [1, 2]);
    }

    /// quick-xml reports an entity reference as its own event, and the
    /// unknown-subtree capture used to drop it: "R&amp;D" saved as "RD".
    #[test]
    fn entity_references_in_unknown_elements_survive_a_round_trip() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator><MetaExt>R&amp;D &lt;x&gt; &#x263A;</MetaExt></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Tags>R&amp;D;ops</Tags>
  </Group></Root>
</KeePassFile>";
        let once = decode_vault(xml).expect("decode");
        let bytes = crate::xml::encoder::encode_vault(&once).expect("encode");
        let twice = decode_vault(&bytes).expect("re-decode");
        let raw = |els: &[UnknownElement], tag: &str| {
            let el = els.iter().find(|u| u.tag == tag).expect(tag);
            String::from_utf8(el.raw_xml.clone()).expect("utf8")
        };
        for vault in [&once, &twice] {
            assert_eq!(
                raw(&vault.meta.unknown_xml, "MetaExt"),
                "<MetaExt>R&amp;D &lt;x&gt; &#x263A;</MetaExt>"
            );
            assert_eq!(
                raw(&vault.root.unknown_xml, "Tags"),
                "<Tags>R&amp;D;ops</Tags>"
            );
        }
    }

    /// A self-closing singleton typed child (`<Tags/>`, `<OverrideURL/>`,
    /// `<Color/>`, …) is the typed field's empty value, not an unknown
    /// element. Captured as unknown, the stub was written again after the
    /// typed element once the field had a value, so the saved file held
    /// two of it and a last-wins reader saw the empty one.
    #[test]
    fn captured_unknown_xml_holds_no_character_xml_does_not_allow() {
        let xml = "<KeePassFile><Meta><Generator>G</Generator>\
            <Ext a=\"x\u{1}&#x2;y&#x263A;\">t\u{1}&#xB;&amp;&#xD83D;&#xDE00;&#xDE00;&#x110000;&#xD;\u{FFFF}u\
            <![CDATA[c\u{2}d]]><!--n\u{3}o--><In b=\"\u{4}\"/></Ext>\
            <Flag v=\"&#x5;\"/></Meta>\
            <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name></Group></Root></KeePassFile>";
        let once = decode_vault(xml.as_bytes()).expect("the file opens");
        let raw = |tag: &str| {
            let el = once
                .meta
                .unknown_xml
                .iter()
                .find(|u| u.tag == tag)
                .expect(tag);
            String::from_utf8(el.raw_xml.clone()).expect("utf8")
        };
        assert_eq!(
            raw("Ext"),
            "<Ext a=\"xy&#x263A;\">t&amp;&#x1F600;&#xD;u<![CDATA[c d]]><!--n o--><In b=\"\"/></Ext>"
        );
        assert_eq!(raw("Flag"), "<Flag v=\"\"/>");
        let bytes = crate::xml::encoder::encode_vault(&once).expect("encode");
        assert!(
            std::str::from_utf8(&bytes)
                .unwrap()
                .chars()
                .all(crate::model::is_kdbx_text_char),
            "the saved XML holds no character XML forbids"
        );
        let twice = decode_vault(&bytes).expect("re-decode");
        assert_eq!(twice.meta.unknown_xml, once.meta.unknown_xml);
    }

    /// A forbidden character between the characters of `]]>` or `-->` can't
    /// be left out and nothing put in its place: what follows would no
    /// longer be inside the section or the comment once saved.
    #[test]
    fn a_cleaned_cdata_section_or_comment_still_ends_where_it_did() {
        for held in [
            "<![CDATA[a]\u{1}]>b<In/>c]]>",
            "<![CDATA[a]]\u{1}>b<In/>c]]>",
            "<![CDATA[a]\u{FFFE}\u{1}]>b<In/>c]]>",
            "<!--a-\u{1}->b<In/>c-->",
            "<!--a--\u{1}>b<In/>c-->",
            "<!--a-\u{1}-->",
            // Joined, these would read `<!-->` and `<!--->`, which open a
            // comment rather than end one.
            "<!--\u{1}>b<In/>c-->",
            "<!--\u{FFFF}->b<In/>c-->",
        ] {
            let xml = format!(
                "<KeePassFile><Meta><Generator>G</Generator><Ext>{held}</Ext></Meta>\
                 <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name></Group></Root></KeePassFile>"
            );
            let once = decode_vault(xml.as_bytes()).expect("the file opens");
            let bytes = crate::xml::encoder::encode_vault(&once).expect("encode");
            let mut reader = Reader::from_reader(bytes.as_slice());
            let mut buf = Vec::new();
            let mut inside = Vec::new();
            loop {
                match reader.read_event_into(&mut buf).expect("well-formed") {
                    Event::Start(e) if e.name().as_ref() == b"Ext" => inside.push("start"),
                    Event::End(e) if e.name().as_ref() == b"Ext" => break,
                    Event::Eof => panic!("no end to <Ext>: {held:?}"),
                    _ if inside.is_empty() => {}
                    Event::CData(_) | Event::Comment(_) => inside.push("held"),
                    _ => inside.push("escaped"),
                }
                buf.clear();
            }
            assert_eq!(inside, ["start", "held"], "{held:?}");
            let twice = decode_vault(&bytes).expect("re-decode");
            assert_eq!(twice.meta.unknown_xml, once.meta.unknown_xml, "{held:?}");
        }
    }

    #[test]
    fn a_cleaned_attribute_holding_a_double_quote_saves_a_file_that_opens() {
        let xml = "<KeePassFile><Meta><Generator>G</Generator>\
            <Ext a='x\"&#x1;y' b='&bad\u{1};'/><Box c='p\"&#x2;q'>t</Box></Meta>\
            <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name></Group></Root></KeePassFile>";
        let once = decode_vault(xml.as_bytes()).expect("the file opens");
        let bytes = crate::xml::encoder::encode_vault(&once).expect("encode");
        let twice = decode_vault(&bytes).expect("the saved file opens");
        assert_eq!(twice.meta.unknown_xml, once.meta.unknown_xml);
        let raw: Vec<String> = once
            .meta
            .unknown_xml
            .iter()
            .map(|u| String::from_utf8(u.raw_xml.clone()).expect("utf8"))
            .collect();
        assert_eq!(
            raw,
            [
                "<Ext a=\"x&quot;y\" b=\"&bad;\"/>",
                "<Box c=\"p&quot;q\">t</Box>",
            ]
        );
    }

    /// A bare `&` is not the start of a reference that runs to the next
    /// `;`: the character reference after it is still read on its own,
    /// and left out when it names a character XML forbids. Leaving
    /// something out never assembles a forbidden reference from what is
    /// left: a bare `&` is written as `&amp;`, and a reference's name is
    /// resolved less any forbidden character. (A bare `&` in element text
    /// is refused by the XML reader before capture, so text is checked
    /// only for a forbidden character inside a reference.)
    #[test]
    fn a_bare_ampersand_does_not_shield_a_later_forbidden_reference() {
        let xml = "<KeePassFile><Meta><Generator>G</Generator>\
            <Ext a='R & D&#x1;' b='x&\ty&#x2;' c='&#x&#x3;1;' d='&\u{C}#x1;' \
            e='&b\u{4}ad;' f='&x\"y;'/><In>t&#x\u{5}1;u</In></Meta>\
            <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name></Group></Root></KeePassFile>";
        let once = decode_vault(xml.as_bytes()).expect("the file opens");
        let raw: Vec<String> = once
            .meta
            .unknown_xml
            .iter()
            .map(|u| String::from_utf8(u.raw_xml.clone()).expect("utf8"))
            .collect();
        assert_eq!(
            raw,
            [
                "<Ext a=\"R &amp; D\" b=\"x&amp;\ty\" c=\"&amp;#x1;\" d=\"&amp;#x1;\" e=\"&bad;\" f=\"&amp;x&quot;y;\"/>",
                "<In>tu</In>",
            ]
        );
        let bytes = crate::xml::encoder::encode_vault(&once).expect("encode");
        let twice = decode_vault(&bytes).expect("the saved file opens");
        assert_eq!(twice.meta.unknown_xml, once.meta.unknown_xml);
    }

    #[test]
    fn self_closing_singleton_typed_children_are_not_captured_as_unknown() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator><Color/><RecycleBinUUID/><DatabaseNameChanged/></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Notes/><DefaultAutoTypeSequence/><EnableAutoType/><LastTopVisibleEntry/>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <Tags/><OverrideURL/><ForegroundColor/><BackgroundColor/><Times/><AutoType/>
      <History>
        <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
          <AutoType><DefaultSequence/><Association><Window/><KeystrokeSequence>{USERNAME}</KeystrokeSequence></Association></AutoType>
        </Entry>
      </History>
    </Entry>
  </Group>
  <DeletedObjects><DeletedObject><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><DeletionTime/></DeletedObject></DeletedObjects>
  </Root>
</KeePassFile>";
        let mut vault = decode_vault(xml).expect("decode");
        assert!(
            vault.meta.unknown_xml.is_empty(),
            "{:?}",
            vault.meta.unknown_xml
        );
        assert!(
            vault.root.unknown_xml.is_empty(),
            "{:?}",
            vault.root.unknown_xml
        );
        let entry = &vault.root.entries[0];
        assert!(entry.unknown_xml.is_empty(), "{:?}", entry.unknown_xml);
        let snap_at = &entry.history[0].auto_type;
        assert!(snap_at.unknown_xml.is_empty(), "{:?}", snap_at.unknown_xml);
        assert_eq!(snap_at.associations[0].unknown_xml.len(), 0);
        assert_eq!(vault.deleted_objects[0].unknown_xml.len(), 0);

        // Give the fields values: each must be written exactly once.
        vault.meta.color = "#FF0000".to_owned();
        vault.root.notes = "group notes".to_owned();
        let entry = &mut vault.root.entries[0];
        entry.tags = vec!["work".to_owned()];
        entry.override_url = "cmd://x".to_owned();
        let bytes = crate::xml::encoder::encode_vault(&vault).expect("encode");
        let s = std::str::from_utf8(&bytes).expect("utf8");
        for tag in ["Color", "Notes", "Tags", "OverrideURL"] {
            let n =
                s.matches(&format!("<{tag}>")).count() + s.matches(&format!("<{tag}/>")).count();
            assert_eq!(n, 1, "<{tag}> written {n} times in {s}");
        }
        let again = decode_vault(&bytes).expect("re-decode");
        assert_eq!(again.root.entries[0].tags, ["work"]);
        assert_eq!(again.root.entries[0].override_url, "cmd://x");
    }

    /// Plain text drops what a KDBX file can't hold, raw or referenced, so
    /// the model matches what a save and reopen would give. A protected
    /// value is base64 in the file, so its plaintext keeps every character.
    #[test]
    fn plain_text_drops_characters_a_kdbx_file_cannot_hold() {
        use base64::Engine as _;
        let protected = base64::engine::general_purpose::STANDARD.encode("p\u{0B}w");
        let xml = doc_with_entry(&format!(
            "<String><Key>Title</Key><Value>A\u{0B}B&#xB;C&#x1;</Value></String>\
             <String><Key>Password</Key><Value Protected=\"True\">{protected}</Value></String>"
        ));
        let entry = &decode_vault(xml.as_bytes()).expect("decode").root.entries[0];
        assert_eq!(entry.title, "ABC");
        assert_eq!(entry.password, "p\u{0B}w");
    }

    #[test]
    fn decodes_generator_and_root_name() {
        let vault = decode_vault(sample_xml()).unwrap();
        assert_eq!(vault.meta.generator, "KeePassXC");
        assert_eq!(vault.root.name, "Passwords");
        assert_eq!(vault.root.notes, "root group notes");
    }

    #[test]
    fn decodes_entry_fields() {
        let vault = decode_vault(sample_xml()).unwrap();
        let gmail = vault
            .iter_entries()
            .find(|e| e.title == "Gmail")
            .expect("Gmail entry");
        assert_eq!(gmail.username, "alice@example.com");
        assert_eq!(gmail.url, "https://mail.google.com");
        assert_eq!(gmail.notes, "Primary email");
        // Password is base64-decoded and XOR'd against the (None) cipher,
        // which is a passthrough — so we see the raw plaintext bytes
        // that the test payload encoded (cGxhaW4= == "plain").
        assert_eq!(gmail.password, "plain");
    }

    #[test]
    fn custom_fields_are_preserved() {
        let vault = decode_vault(sample_xml()).unwrap();
        let gmail = vault.iter_entries().find(|e| e.title == "Gmail").unwrap();
        assert_eq!(gmail.custom_fields.len(), 1);
        assert_eq!(gmail.custom_fields[0].key, "CustomKey");
        assert_eq!(gmail.custom_fields[0].value, "arbitrary");
        assert!(!gmail.custom_fields[0].protected);
    }

    #[test]
    fn protected_flag_captured_for_password() {
        // Protected="True" on a custom field survives into CustomField.
        // The base64 payload (c2VjcmV0 == "secret") is decoded through
        // the None cipher, yielding the plaintext string directly.
        let xml = br#"<?xml version="1.0"?>
<KeePassFile>
  <Meta><Generator>X</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>TOTP Seed</Key><Value Protected="True">c2VjcmV0</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.custom_fields.len(), 1);
        assert!(e.custom_fields[0].protected);
        assert_eq!(e.custom_fields[0].value, "secret");
    }

    #[test]
    fn counts_nested_groups_and_entries() {
        let vault = decode_vault(sample_xml()).unwrap();
        // 2 entries total (Gmail at root, Work VPN in Work subgroup)
        assert_eq!(vault.total_entries(), 2);
        // 1 subgroup (Work) under root
        assert_eq!(vault.root.total_subgroups(), 1);
    }

    #[test]
    fn iter_entries_walks_depth_first() {
        let vault = decode_vault(sample_xml()).unwrap();
        let titles: Vec<_> = vault.iter_entries().map(|e| e.title.clone()).collect();
        assert_eq!(titles, ["Gmail", "Work VPN"]);
    }

    #[test]
    fn uuids_are_decoded_correctly() {
        let vault = decode_vault(sample_xml()).unwrap();
        assert_eq!(vault.root.id.0, Uuid::from_bytes([0u8; 16]));

        // First entry's UUID has last byte = 1.
        let mut expected = [0u8; 16];
        expected[15] = 1;
        let gmail = vault.iter_entries().next().unwrap();
        assert_eq!(gmail.id.0, Uuid::from_bytes(expected));
    }

    #[test]
    fn missing_root_errors() {
        let xml = br"<KeePassFile><Meta><Generator>G</Generator></Meta></KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(err, XmlError::MissingElement(_)));
    }

    #[test]
    fn missing_meta_tolerated() {
        let xml = br"<KeePassFile>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>Only</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.generator, "");
        assert_eq!(vault.root.name, "Only");
    }

    #[test]
    fn unknown_entry_children_are_skipped() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>OK</Value></String>
        <Times>
          <CreationTime>2026-04-21T00:00:00Z</CreationTime>
          <LastModificationTime>2026-04-22T00:00:00Z</LastModificationTime>
        </Times>
        <AutoType>
          <Enabled>True</Enabled>
        </AutoType>
        <History/>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.title, "OK");
        // Times / AutoType / History were skipped silently without
        // breaking the rest of the parse.
    }

    #[test]
    fn rejects_bad_base64_uuid() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>NOT-BASE64-AT-ALL!@#</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "UUID",
                ..
            }
        ));
    }

    #[test]
    fn rejects_wrong_length_uuid() {
        // Valid base64 but produces != 16 bytes.
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>aGVsbG8=</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "UUID",
                ..
            }
        ));
    }

    #[test]
    fn self_closing_value_produces_empty_string() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value/></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.title, "");
    }

    // -----------------------------------------------------------------
    // Cipher-threaded decoding
    // -----------------------------------------------------------------

    use crate::format::InnerStreamAlgorithm;

    /// Build an XML document where each protected value is the base64 of
    /// the XOR of the corresponding plaintext against the keystream
    /// generated by `key`. Two protected values in document order, so
    /// that keystream-advancement is observable in the output.
    fn encrypt(plaintext: &[u8], keystream: &mut [u8]) -> String {
        assert!(keystream.len() >= plaintext.len());
        let mut buf = plaintext.to_vec();
        for (b, k) in buf.iter_mut().zip(keystream.iter()) {
            *b ^= k;
        }
        BASE64.encode(&buf)
    }

    #[test]
    fn salsa20_cipher_decrypts_protected_values_in_document_order() {
        // Derive the keystream we'll XOR against our two secrets.
        let key = [0x42u8; 32];
        let mut stream = [0u8; 64];
        let mut ks = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        ks.process(&mut stream);

        let pw_plain = b"hunter2";
        let totp_plain = b"JBSWY3DPEHPK3PXP";

        // First protected value consumes bytes 0..pw_plain.len() of the
        // keystream; the second consumes the following totp_plain.len()
        // bytes. Encrypt accordingly.
        let (head, rest) = stream.split_at_mut(pw_plain.len());
        let pw_cipher = encrypt(pw_plain, head);
        let (mid, _) = rest.split_at_mut(totp_plain.len());
        let totp_cipher = encrypt(totp_plain, mid);

        let xml = format!(
            r#"<KeePassFile>
  <Meta><Generator>T</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>Gmail</Value></String>
        <String><Key>Password</Key><Value Protected="True">{pw_cipher}</Value></String>
        <String><Key>TOTP Seed</Key><Value Protected="True">{totp_cipher}</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#
        );

        let mut cipher = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        let vault = decode_vault_with_cipher(xml.as_bytes(), &mut cipher).unwrap();
        let entry = vault.iter_entries().next().unwrap();

        assert_eq!(entry.title, "Gmail");
        assert_eq!(entry.password, "hunter2");
        assert_eq!(entry.custom_fields.len(), 1);
        assert_eq!(entry.custom_fields[0].key, "TOTP Seed");
        assert_eq!(entry.custom_fields[0].value, "JBSWY3DPEHPK3PXP");
        assert!(entry.custom_fields[0].protected);
    }

    #[test]
    fn chacha20_cipher_decrypts_protected_values() {
        let key = b"inner-stream-key-arbitrary-len".to_vec();
        let mut stream = [0u8; 64];
        let mut ks = InnerStreamCipher::new(InnerStreamAlgorithm::ChaCha20, &key).unwrap();
        ks.process(&mut stream);

        let plain = b"correct horse battery staple";
        let (head, _) = stream.split_at_mut(plain.len());
        let cipher_b64 = encrypt(plain, head);

        let xml = format!(
            r#"<KeePassFile>
  <Meta><Generator>T</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Password</Key><Value Protected="True">{cipher_b64}</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#
        );

        let mut cipher = InnerStreamCipher::new(InnerStreamAlgorithm::ChaCha20, &key).unwrap();
        let vault = decode_vault_with_cipher(xml.as_bytes(), &mut cipher).unwrap();
        let entry = vault.iter_entries().next().unwrap();
        assert_eq!(entry.password, "correct horse battery staple");
    }

    /// The four standard fields other than Password, as `<String>` keys.
    const PLAIN_WRITTEN_FIELDS: [&str; 4] = ["Title", "UserName", "URL", "Notes"];

    /// One `<String>` whose value is stored protected under `cipher`,
    /// advancing it as a reader will.
    fn protected_string(cipher: &mut InnerStreamCipher, key: &str, plain: &str) -> String {
        let mut bytes = plain.as_bytes().to_vec();
        cipher.process(&mut bytes);
        format!(
            r#"<String><Key>{key}</Key><Value Protected="True">{}</Value></String>"#,
            BASE64.encode(bytes)
        )
    }

    /// Every standard field and one custom field stored protected, in a
    /// live entry and in its history snapshot, as KeePass writes them
    /// with all of its memory-protection settings on. A standard field
    /// other than Password is read as a save and reopen would give it
    /// (the encoder writes it plain); the password and a protected custom
    /// field keep every character.
    #[test]
    fn protected_standard_fields_read_as_written_plain_and_round_trip() {
        // A line break a reader normalises, and a character XML can't
        // hold as text but a protected value can.
        let raw = "l1\r\n\u{B}l2";
        let cleaned = "l1\nl2";
        // 32 bytes, as Salsa20 needs; ChaCha20 takes any length.
        let key = [7u8; 32];
        // Salsa20 is the KDBX3 inner stream, ChaCha20 the KDBX4 one.
        for algorithm in [
            InnerStreamAlgorithm::Salsa20,
            InnerStreamAlgorithm::ChaCha20,
        ] {
            let new_cipher = || InnerStreamCipher::new(algorithm, &key).unwrap();
            let mut writer = new_cipher();
            let mut strings = || {
                PLAIN_WRITTEN_FIELDS
                    .iter()
                    .chain(&["Password", "Secret"])
                    .map(|field| protected_string(&mut writer, field, raw))
                    .collect::<String>()
            };
            let live = strings();
            let snapshot = strings();
            let xml = doc_with_entry(&format!(
                "<UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{live}\
                 <History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>{snapshot}</Entry></History>"
            ));

            let vault = decode_vault_with_cipher(xml.as_bytes(), &mut new_cipher()).unwrap();
            let entry = &vault.root.entries[0];
            for version in [entry, &entry.history[0]] {
                let plain_written = [
                    &version.title,
                    &version.username,
                    &version.url,
                    &version.notes,
                ];
                assert!(
                    plain_written.iter().all(|value| *value == cleaned),
                    "{algorithm:?}"
                );
                // The password and a protected custom field are written
                // protected again, so they keep every character.
                assert_eq!(version.password, raw, "{algorithm:?}");
                assert_eq!(
                    version.custom_fields,
                    [CustomField {
                        key: "Secret".to_owned(),
                        value: raw.to_owned(),
                        protected: true,
                    }],
                    "{algorithm:?}"
                );
            }

            let saved = crate::xml::encode_vault_with_cipher(&vault, &mut new_cipher()).unwrap();
            let reread = decode_vault_with_cipher(&saved, &mut new_cipher()).unwrap();
            assert_eq!(reread, vault, "{algorithm:?}");
        }
    }

    #[test]
    fn non_base64_protected_value_is_rejected() {
        let xml = br#"<KeePassFile>
  <Meta><Generator>T</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Password</Key><Value Protected="True">!!!not base64!!!</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let mut cipher = InnerStreamCipher::None;
        let err = decode_vault_with_cipher(xml, &mut cipher).unwrap_err();
        assert!(
            matches!(
                &err,
                XmlError::InvalidValue {
                    element: "Value",
                    detail,
                } if detail == PROTECTED_VALUE_NOT_BASE64
            ),
            "{err:?}"
        );
    }

    #[test]
    fn non_utf8_plaintext_is_rejected() {
        // Under the None cipher the base64-decoded bytes are the
        // "plaintext", so invalid UTF-8 can be placed directly. The
        // invalid sequence sits at different offsets, with different
        // lengths, and the error must be identical for all of them: the
        // detail names no position or length within the decrypted value.
        let payloads: [&[u8]; 3] = [&[0xFF, 0xFE, 0xFD], b"abcdefg\xFF", b"pass\xE2\x82word"];
        for plaintext in payloads {
            let payload = BASE64.encode(plaintext);
            let xml = format!(
                r#"<KeePassFile>
  <Meta><Generator>T</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Password</Key><Value Protected="True">{payload}</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#
            );
            let mut cipher = InnerStreamCipher::None;
            let err = decode_vault_with_cipher(xml.as_bytes(), &mut cipher).unwrap_err();
            assert!(
                matches!(
                    &err,
                    XmlError::InvalidValue {
                        element: "Value",
                        detail,
                    } if detail == PROTECTED_VALUE_NOT_UTF8
                ),
                "{plaintext:?}: {err:?}"
            );
        }
    }

    #[test]
    fn decode_vault_is_decode_vault_with_cipher_none() {
        // The plain wrapper should produce identical output to
        // decode_vault_with_cipher(&mut None).
        let xml = sample_xml();
        let a = decode_vault(xml).unwrap();
        let mut none = InnerStreamCipher::None;
        let b = decode_vault_with_cipher(xml, &mut none).unwrap();
        assert_eq!(a, b);
    }

    // -----------------------------------------------------------------
    // <Times> block
    // -----------------------------------------------------------------

    #[test]
    fn parses_kdbx3_iso8601_timestamps_on_entry() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <Times>
          <CreationTime>2026-04-21T10:11:12Z</CreationTime>
          <LastModificationTime>2026-04-22T13:14:15Z</LastModificationTime>
          <LastAccessTime>2026-04-22T13:14:16Z</LastAccessTime>
          <LocationChanged>2026-04-22T13:14:17Z</LocationChanged>
          <ExpiryTime>2026-04-22T13:14:18Z</ExpiryTime>
          <Expires>True</Expires>
          <UsageCount>7</UsageCount>
        </Times>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        let t = &e.times;
        assert_eq!(
            t.creation_time,
            Some(Utc.with_ymd_and_hms(2026, 4, 21, 10, 11, 12).unwrap())
        );
        assert_eq!(
            t.last_modification_time,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 13, 14, 15).unwrap())
        );
        assert_eq!(
            t.last_access_time,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 13, 14, 16).unwrap())
        );
        assert_eq!(
            t.location_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 13, 14, 17).unwrap())
        );
        assert_eq!(
            t.expiry_time,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 13, 14, 18).unwrap())
        );
        assert!(t.expires);
        assert_eq!(t.usage_count, 7);
    }

    #[test]
    fn parses_kdbx4_base64_seconds_timestamp_on_group() {
        // Derive seconds-since-year-1 for a known UTC instant and
        // round-trip it through the base64 encoding KDBX4 writers use.
        let expected = Utc.with_ymd_and_hms(2026, 4, 21, 10, 11, 12).unwrap();
        let secs_since_year_one = expected.timestamp() + SECONDS_FROM_YEAR_ONE_TO_UNIX_EPOCH;
        let b64 = BASE64.encode(secs_since_year_one.to_le_bytes());
        let xml = format!(
            r"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Times>
        <CreationTime>{b64}</CreationTime>
      </Times>
    </Group>
  </Root>
</KeePassFile>"
        );
        let vault = decode_vault(xml.as_bytes()).unwrap();
        assert_eq!(vault.root.times.creation_time, Some(expected));
    }

    #[test]
    fn missing_times_block_gives_default() {
        let vault = decode_vault(sample_xml()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.times, Timestamps::default());
        assert_eq!(vault.root.times, Timestamps::default());
    }

    #[test]
    fn unknown_times_children_are_ignored() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Times>
        <CreationTime>2026-01-01T00:00:00Z</CreationTime>
        <FutureExtension>some value</FutureExtension>
      </Times>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(
            vault.root.times.creation_time,
            Some(Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap())
        );
    }

    #[test]
    fn rejects_malformed_iso8601_timestamp() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Times>
        <CreationTime>2026-bad-date</CreationTime>
      </Times>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "CreationTime",
                ..
            }
        ));
    }

    #[test]
    fn rejects_wrong_length_tick_timestamp() {
        // Valid base64 that doesn't give 8 bytes.
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Times>
        <CreationTime>aGVsbG8=</CreationTime>
      </Times>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "CreationTime",
                ..
            }
        ));
    }

    // -----------------------------------------------------------------
    // <Meta> block
    // -----------------------------------------------------------------

    #[test]
    fn parses_meta_string_fields() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>KeePassXC</Generator>
    <DatabaseName>My Vault</DatabaseName>
    <DatabaseDescription>Shared household passwords</DatabaseDescription>
    <DefaultUserName>alice</DefaultUserName>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.generator, "KeePassXC");
        assert_eq!(vault.meta.database_name, "My Vault");
        assert_eq!(
            vault.meta.database_description,
            "Shared household passwords"
        );
        assert_eq!(vault.meta.default_username, "alice");
    }

    #[test]
    fn parses_meta_changed_timestamps() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <DatabaseName>N</DatabaseName>
    <DatabaseNameChanged>2026-04-22T11:22:33Z</DatabaseNameChanged>
    <DatabaseDescription>D</DatabaseDescription>
    <DatabaseDescriptionChanged>2026-04-22T11:22:34Z</DatabaseDescriptionChanged>
    <DefaultUserName>U</DefaultUserName>
    <DefaultUserNameChanged>2026-04-22T11:22:35Z</DefaultUserNameChanged>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(
            vault.meta.database_name_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 11, 22, 33).unwrap())
        );
        assert_eq!(
            vault.meta.database_description_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 11, 22, 34).unwrap())
        );
        assert_eq!(
            vault.meta.default_username_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 11, 22, 35).unwrap())
        );
    }

    #[test]
    fn unknown_meta_children_are_skipped() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <DatabaseName>N</DatabaseName>
    <MemoryProtection>
      <ProtectPassword>True</ProtectPassword>
    </MemoryProtection>
    <HeaderHash>Zm9vYmFy</HeaderHash>
    <CustomData>
      <Item><Key>x</Key><Value>y</Value></Item>
    </CustomData>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.generator, "G");
        assert_eq!(vault.meta.database_name, "N");
        // Unknown Meta children parsed silently, no state bleeds into
        // modelled fields.
        assert_eq!(vault.meta.database_description, "");
        assert_eq!(vault.meta.default_username, "");
    }

    #[test]
    fn empty_meta_gives_default() {
        let xml = br"<KeePassFile>
  <Meta/>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta, Meta::default());
    }

    #[test]
    fn parses_recycle_bin_meta_fields() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <RecycleBinEnabled>True</RecycleBinEnabled>
    <RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAg==</RecycleBinUUID>
    <RecycleBinChanged>2026-04-22T11:22:33Z</RecycleBinChanged>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert!(vault.meta.recycle_bin_enabled);
        let mut expected = [0u8; 16];
        expected[15] = 2;
        assert_eq!(
            vault.meta.recycle_bin_uuid,
            Some(GroupId(Uuid::from_bytes(expected)))
        );
        assert_eq!(
            vault.meta.recycle_bin_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 11, 22, 33).unwrap())
        );
    }

    #[test]
    fn parses_meta_custom_icons_pool() {
        let png = b"\x89PNG\r\n\x1a\n-fake-icon-payload";
        let png_b64 = BASE64.encode(png);
        let uuid_b64 = BASE64.encode([0u8; 15].iter().chain(&[0x2a]).copied().collect::<Vec<_>>());
        let xml = format!(
            r"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <CustomIcons>
      <Icon>
        <UUID>{uuid_b64}</UUID>
        <Data>{png_b64}</Data>
        <Name>Bank logo</Name>
        <LastModificationTime>2026-04-22T10:00:00Z</LastModificationTime>
      </Icon>
      <Icon>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <Data>{png_b64}</Data>
      </Icon>
    </CustomIcons>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>"
        );
        let vault = decode_vault(xml.as_bytes()).unwrap();
        assert_eq!(vault.meta.custom_icons.len(), 2);
        assert_eq!(vault.meta.custom_icons[0].data, png);
        assert_eq!(vault.meta.custom_icons[0].name, "Bank logo");
        assert_eq!(
            vault.meta.custom_icons[0].last_modified,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 10, 0, 0).unwrap())
        );
        assert_eq!(vault.meta.custom_icons[1].name, "");
        assert_eq!(vault.meta.custom_icons[1].last_modified, None);
    }

    #[test]
    fn custom_icon_missing_uuid_or_data_is_dropped() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <CustomIcons>
      <Icon><Data>YWJj</Data></Icon>
      <Icon><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID></Icon>
      <Icon>
        <UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>
        <Data>YWJj</Data>
      </Icon>
    </CustomIcons>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.custom_icons.len(), 1);
        assert_eq!(vault.meta.custom_icons[0].data, b"abc");
    }

    #[test]
    fn custom_icon_bad_base64_rejected() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <CustomIcons>
      <Icon>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <Data>!!!not base64!!!</Data>
      </Icon>
    </CustomIcons>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "Data",
                ..
            }
        ));
    }

    #[test]
    fn parses_meta_history_and_master_key_settings() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <SettingsChanged>2026-04-22T10:00:00Z</SettingsChanged>
    <MasterKeyChanged>2026-04-21T10:00:00Z</MasterKeyChanged>
    <MasterKeyChangeRec>180</MasterKeyChangeRec>
    <MasterKeyChangeForce>365</MasterKeyChangeForce>
    <HistoryMaxItems>20</HistoryMaxItems>
    <HistoryMaxSize>12582912</HistoryMaxSize>
    <MaintenanceHistoryDays>90</MaintenanceHistoryDays>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(
            vault.meta.settings_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 22, 10, 0, 0).unwrap())
        );
        assert_eq!(
            vault.meta.master_key_changed,
            Some(Utc.with_ymd_and_hms(2026, 4, 21, 10, 0, 0).unwrap())
        );
        assert_eq!(vault.meta.master_key_change_rec, 180);
        assert_eq!(vault.meta.master_key_change_force, 365);
        assert_eq!(vault.meta.history_max_items, 20);
        assert_eq!(vault.meta.history_max_size, 12_582_912);
        assert_eq!(vault.meta.maintenance_history_days, 90);
    }

    #[test]
    fn defaults_match_keepass_stock_values() {
        // Confirms the manual Default impl matches the KeePass 2.x
        // factory-default values rather than Rust's all-zero integers.
        let m = Meta::default();
        assert_eq!(m.master_key_change_rec, -1);
        assert_eq!(m.master_key_change_force, -1);
        assert_eq!(m.history_max_items, 10);
        assert_eq!(m.history_max_size, 6 * 1024 * 1024);
        assert_eq!(m.maintenance_history_days, 365);
    }

    #[test]
    fn rejects_non_integer_history_setting() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <HistoryMaxItems>lots</HistoryMaxItems>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "HistoryMaxItems",
                ..
            }
        ));
    }

    #[test]
    fn parses_memory_protection_flags() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <MemoryProtection>
      <ProtectTitle>True</ProtectTitle>
      <ProtectUserName>False</ProtectUserName>
      <ProtectPassword>True</ProtectPassword>
      <ProtectURL>True</ProtectURL>
      <ProtectNotes>True</ProtectNotes>
    </MemoryProtection>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let mp = vault.meta.memory_protection;
        assert!(mp.protect_title);
        assert!(!mp.protect_username);
        assert!(mp.protect_password);
        assert!(mp.protect_url);
        assert!(mp.protect_notes);
    }

    #[test]
    fn missing_memory_protection_keeps_keepass_defaults() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let mp = vault.meta.memory_protection;
        assert!(!mp.protect_title);
        assert!(!mp.protect_username);
        assert!(mp.protect_password); // KeePass default
        assert!(!mp.protect_url);
        assert!(!mp.protect_notes);
    }

    #[test]
    fn unknown_memory_protection_children_are_ignored() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <MemoryProtection>
      <ProtectPassword>False</ProtectPassword>
      <FutureExtension>anything</FutureExtension>
    </MemoryProtection>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert!(!vault.meta.memory_protection.protect_password);
    }

    #[test]
    fn zero_recycle_bin_uuid_is_treated_as_none() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <RecycleBinEnabled>False</RecycleBinEnabled>
    <RecycleBinUUID>AAAAAAAAAAAAAAAAAAAAAA==</RecycleBinUUID>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert!(!vault.meta.recycle_bin_enabled);
        assert_eq!(vault.meta.recycle_bin_uuid, None);
    }

    // -----------------------------------------------------------------
    // <Tags> parsing
    // -----------------------------------------------------------------

    fn tags_fixture(tags_xml: &str) -> String {
        format!(
            r"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        {tags_xml}
      </Entry>
    </Group>
  </Root>
</KeePassFile>"
        )
    }

    #[test]
    fn parses_semicolon_separated_tags() {
        let vault =
            decode_vault(tags_fixture("<Tags>work;vpn;personal</Tags>").as_bytes()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags, vec!["work", "vpn", "personal"]);
    }

    #[test]
    fn parses_comma_separated_tags() {
        let vault =
            decode_vault(tags_fixture("<Tags>work,vpn,personal</Tags>").as_bytes()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags, vec!["work", "vpn", "personal"]);
    }

    #[test]
    fn parses_mixed_separator_tags() {
        // Some clients emit a mix when migrating between tools.
        let vault = decode_vault(tags_fixture("<Tags>a;b,c</Tags>").as_bytes()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags, vec!["a", "b", "c"]);
    }

    #[test]
    fn trims_whitespace_around_tag_values() {
        let vault =
            decode_vault(tags_fixture("<Tags>  work ;  vpn  ; personal </Tags>").as_bytes())
                .unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags, vec!["work", "vpn", "personal"]);
    }

    #[test]
    fn drops_empty_tag_segments() {
        let vault = decode_vault(tags_fixture("<Tags>;;work;;;vpn;</Tags>").as_bytes()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags, vec!["work", "vpn"]);
    }

    #[test]
    fn empty_tags_element_yields_empty_vec() {
        let vault = decode_vault(tags_fixture("<Tags></Tags>").as_bytes()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags.len(), 0);
    }

    #[test]
    fn missing_tags_element_yields_empty_vec() {
        let vault = decode_vault(tags_fixture("").as_bytes()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.tags.len(), 0);
    }

    // -----------------------------------------------------------------
    // <History>
    // -----------------------------------------------------------------

    #[test]
    fn history_snapshots_are_collected_in_order() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>Current</Value></String>
        <History>
          <Entry>
            <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
            <String><Key>Title</Key><Value>Oldest</Value></String>
          </Entry>
          <Entry>
            <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
            <String><Key>Title</Key><Value>Middle</Value></String>
          </Entry>
          <Entry>
            <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
            <String><Key>Title</Key><Value>Newest</Value></String>
          </Entry>
        </History>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.title, "Current");
        let hist_titles: Vec<_> = e.history.iter().map(|h| h.title.clone()).collect();
        assert_eq!(hist_titles, ["Oldest", "Middle", "Newest"]);
    }

    #[test]
    fn empty_history_yields_empty_vec() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <History/>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.history.len(), 0);
    }

    #[test]
    fn history_keeps_inner_stream_cipher_in_sync() {
        // Two protected values: one in a history snapshot, one on the
        // current entry that follows. If the decoder skipped the
        // snapshot's <Value>, the keystream would desynchronise and the
        // current entry's password would decrypt to garbage.
        use crate::crypto::InnerStreamCipher;
        use crate::format::InnerStreamAlgorithm;

        // Derive a known 64-byte keystream we can XOR against.
        let key = [0x33u8; 32];
        let mut stream = [0u8; 64];
        let mut ks = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        ks.process(&mut stream);

        let pw_hist = b"history-pw";
        let pw_current = b"current-pw";
        let (head, rest) = stream.split_at_mut(pw_hist.len());
        let hist_cipher = BASE64.encode(xor(pw_hist, head));
        let (mid, _) = rest.split_at_mut(pw_current.len());
        let cur_cipher = BASE64.encode(xor(pw_current, mid));

        let xml = format!(
            r#"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <History>
          <Entry>
            <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
            <String><Key>Title</Key><Value>T-old</Value></String>
            <String><Key>Password</Key><Value Protected="True">{hist_cipher}</Value></String>
          </Entry>
        </History>
        <String><Key>Password</Key><Value Protected="True">{cur_cipher}</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#
        );
        let mut cipher = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        let vault = decode_vault_with_cipher(xml.as_bytes(), &mut cipher).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.password, "current-pw");
        assert_eq!(e.history.len(), 1);
        assert_eq!(e.history[0].password, "history-pw");
    }

    fn xor(plain: &[u8], keystream: &[u8]) -> Vec<u8> {
        plain.iter().zip(keystream).map(|(p, k)| p ^ k).collect()
    }

    // -----------------------------------------------------------------
    // <Binary> attachment references
    // -----------------------------------------------------------------

    #[test]
    fn parses_binary_references_on_entry() {
        let xml = br#"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <Binary><Key>hello.txt</Key><Value Ref="0"/></Binary>
        <Binary><Key>image.png</Key><Value Ref="3"/></Binary>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.attachments.len(), 2);
        assert_eq!(e.attachments[0].name, "hello.txt");
        assert_eq!(e.attachments[0].ref_id, 0);
        assert_eq!(e.attachments[1].name, "image.png");
        assert_eq!(e.attachments[1].ref_id, 3);
    }

    #[test]
    fn binary_without_ref_attribute_is_silently_dropped() {
        // Some writers leave a stub <Binary/> behind when an attachment
        // is removed. Don't fail the whole decode over it.
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <Binary><Key>orphan</Key><Value/></Binary>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.attachments.len(), 0);
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write as _;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn parses_kdbx3_binaries_pool_with_compressed_and_uncompressed() {
        let hello_raw = BASE64.encode(b"hello");
        let world_gz_b64 = BASE64.encode(gzip(b"world"));

        let xml = format!(
            r#"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Binaries>
      <Binary ID="0" Compressed="False">{hello_raw}</Binary>
      <Binary ID="1" Compressed="True">{world_gz_b64}</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>"#
        );
        let vault = decode_vault(xml.as_bytes()).unwrap();
        assert_eq!(vault.binaries.len(), 2);
        assert_eq!(vault.binaries[0].data, b"hello");
        assert!(!vault.binaries[0].protected);
        assert_eq!(vault.binaries[1].data, b"world");
    }

    /// Read one `<Binaries>` block into `pool`, allowing `max_total`
    /// bytes in all.
    fn read_pool_snippet(
        binaries_xml: &str,
        pool: &mut Vec<Binary>,
        max_total: usize,
    ) -> Result<(), XmlError> {
        let mut reader = BudgetedReader::new(binaries_xml.as_bytes(), usize::MAX);
        let mut buf = Vec::new();
        assert!(matches!(
            reader.read_event_into(&mut buf),
            Ok(Event::Start(_))
        ));
        buf.clear();
        read_binaries_pool(&mut reader, &mut buf, pool, max_total)
    }

    #[test]
    fn kdbx3_binaries_pool_total_is_limited_across_entries_and_blocks() {
        const TOTAL: usize = 10;
        let four = BASE64.encode(gzip(b"1234"));
        let two_entries = format!(
            r#"<Binaries><Binary ID="0" Compressed="True">{four}</Binary><Binary ID="1" Compressed="True">{four}</Binary></Binaries>"#
        );
        let mut pool = Vec::new();
        read_pool_snippet(&two_entries, &mut pool, TOTAL).expect("8 of 10 bytes fits");

        // Each entry is within the limit on its own; the second block's
        // first entry takes the total past it. The total counts what the
        // pool already holds, so a second block can't start afresh.
        let one_more =
            format!(r#"<Binaries><Binary ID="2" Compressed="True">{four}</Binary></Binaries>"#);
        let err = read_pool_snippet(&one_more, &mut pool, TOTAL).unwrap_err();
        assert!(
            matches!(
                err,
                XmlError::InvalidValue {
                    element: "Binaries",
                    ..
                }
            ),
            "expected the pool total refused, got {err:?}"
        );

        // Uncompressed entries count too.
        let plain = BASE64.encode(b"12345678901");
        let err = read_pool_snippet(
            &format!(r#"<Binaries><Binary ID="0">{plain}</Binary></Binaries>"#),
            &mut Vec::new(),
            TOTAL,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "Binaries",
                ..
            }
        ));
    }

    #[test]
    fn kdbx3_binaries_pool_handles_sparse_ids() {
        let xml = br#"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Binaries>
      <Binary ID="2" Compressed="False">YWJj</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>"#;
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.binaries.len(), 3); // 0, 1 placeholders + 2
        assert_eq!(vault.binaries[0].data.len(), 0);
        assert_eq!(vault.binaries[1].data.len(), 0);
        assert_eq!(vault.binaries[2].data, b"abc");
    }

    #[test]
    fn binary_with_non_integer_ref_is_rejected() {
        let xml = br#"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <Binary><Key>bad</Key><Value Ref="not-a-number"/></Binary>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let err = decode_vault(xml).unwrap_err();
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "Value",
                ..
            }
        ));
    }

    #[test]
    fn binary_with_inline_value_and_no_ref_is_rejected() {
        // Per spec the bytes live in the binaries pool indexed by
        // `Ref`. A writer that inlines the payload directly into
        // `<Value>...</Value>` without a `Ref` attribute is exotic;
        // surface the failure rather than silently dropping the
        // payload.
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <Binary><Key>oops</Key><Value>aGVsbG8=</Value></Binary>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let err = decode_vault(xml).unwrap_err();
        assert!(
            matches!(
                err,
                XmlError::InvalidValue {
                    element: "Value",
                    ..
                }
            ),
            "expected InvalidValue, got {err:?}"
        );
    }

    #[test]
    fn rejects_kdbx3_protected_binaries_pool_entry() {
        // KeePass 2.x and kdbxweb both support `<Binary ... Protected="True">`
        // in `<Meta><Binaries>`, where the payload is base64 of the
        // inner-stream-cipher *ciphertext*. The decoder doesn't model
        // that shape — pre-fix we silently stored the ciphertext as
        // `Binary::data` with `protected: false`, so any consumer
        // reading the attachment got garbage bytes with no error.
        // The reject keeps the bug visible until proper support
        // lands.
        let xml = br#"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Binaries>
      <Binary ID="0" Compressed="False" Protected="True">YWJj</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>"#;
        let err = decode_vault(xml).unwrap_err();
        assert!(
            matches!(
                err,
                XmlError::InvalidValue {
                    element: "Binary",
                    ref detail,
                } if detail.contains("KDBX3 protected binaries-pool entries are not yet supported")
            ),
            "expected loud reject for protected pool binary, got {err:?}"
        );
    }

    #[test]
    fn accepts_kdbx3_binaries_pool_entry_with_explicit_protected_false() {
        // `Protected="False"` is just a noisy default — the decoder
        // accepts it like any other unrecognised-but-parseable attr.
        let xml = br#"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Binaries>
      <Binary ID="0" Compressed="False" Protected="False">YWJj</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>"#;
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.binaries.len(), 1);
        assert_eq!(vault.binaries[0].data, b"abc");
        assert!(!vault.binaries[0].protected);
    }

    #[test]
    fn binary_with_whitespace_only_value_body_is_accepted() {
        // Pretty-printed XML may emit `<Value Ref="0"> </Value>` with
        // newline + indent inside. The trim guard accepts that as
        // empty so we don't reject otherwise-valid documents.
        let xml = br#"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Binaries>
      <Binary ID="0" Compressed="False">YWJj</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <Binary><Key>file.txt</Key><Value Ref="0">
        </Value></Binary>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let vault = decode_vault(xml).unwrap();
        let entry = vault.iter_entries().next().unwrap();
        assert_eq!(entry.attachments.len(), 1);
        assert_eq!(entry.attachments[0].name, "file.txt");
        assert_eq!(entry.attachments[0].ref_id, 0);
    }

    // -----------------------------------------------------------------
    // <DeletedObjects>
    // -----------------------------------------------------------------

    #[test]
    fn parses_deleted_objects_in_source_order() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
    <DeletedObjects>
      <DeletedObject>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <DeletionTime>2026-04-21T10:00:00Z</DeletionTime>
      </DeletedObject>
      <DeletedObject>
        <UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>
        <DeletionTime>2026-04-22T11:00:00Z</DeletionTime>
      </DeletedObject>
    </DeletedObjects>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.deleted_objects.len(), 2);
        let mut expected_u1 = [0u8; 16];
        expected_u1[15] = 1;
        assert_eq!(vault.deleted_objects[0].uuid, Uuid::from_bytes(expected_u1));
        assert_eq!(
            vault.deleted_objects[0].deleted_at,
            Some(Utc.with_ymd_and_hms(2026, 4, 21, 10, 0, 0).unwrap())
        );
        let mut expected_u2 = [0u8; 16];
        expected_u2[15] = 2;
        assert_eq!(vault.deleted_objects[1].uuid, Uuid::from_bytes(expected_u2));
    }

    #[test]
    fn missing_deletion_time_is_tolerated() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
    <DeletedObjects>
      <DeletedObject>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      </DeletedObject>
    </DeletedObjects>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.deleted_objects.len(), 1);
        assert_eq!(vault.deleted_objects[0].deleted_at, None);
    }

    #[test]
    fn deleted_object_without_uuid_is_skipped() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
    <DeletedObjects>
      <DeletedObject>
        <DeletionTime>2026-04-21T10:00:00Z</DeletionTime>
      </DeletedObject>
    </DeletedObjects>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.deleted_objects.len(), 0);
    }

    #[test]
    fn missing_deleted_objects_block_is_empty() {
        let vault = decode_vault(sample_xml()).unwrap();
        assert_eq!(vault.deleted_objects.len(), 0);
    }

    // -----------------------------------------------------------------
    // Group-level UI / auto-type / search fields
    // -----------------------------------------------------------------

    #[test]
    fn parses_group_ui_and_auto_type_fields() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>Work</Name>
      <IsExpanded>False</IsExpanded>
      <DefaultAutoTypeSequence>{USERNAME}{TAB}{PASSWORD}{ENTER}</DefaultAutoTypeSequence>
      <EnableAutoType>True</EnableAutoType>
      <EnableSearching>False</EnableSearching>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert!(!vault.root.is_expanded);
        assert_eq!(
            vault.root.default_auto_type_sequence,
            "{USERNAME}{TAB}{PASSWORD}{ENTER}"
        );
        assert_eq!(vault.root.enable_auto_type, Some(true));
        assert_eq!(vault.root.enable_searching, Some(false));
    }

    #[test]
    fn missing_group_ui_fields_use_defaults() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>Default</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert!(vault.root.is_expanded); // KeePass default: true
        assert_eq!(vault.root.default_auto_type_sequence.len(), 0);
        assert_eq!(vault.root.enable_auto_type, None);
        assert_eq!(vault.root.enable_searching, None);
    }

    // -----------------------------------------------------------------
    // Meta/CustomData
    // -----------------------------------------------------------------

    #[test]
    fn parses_meta_custom_data_items() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <CustomData>
      <Item>
        <Key>KPXC_DECRYPTION_TIME_PREFERENCE</Key>
        <Value>1000</Value>
        <LastModificationTime>2026-04-21T10:00:00Z</LastModificationTime>
      </Item>
      <Item>
        <Key>plugin.example.flag</Key>
        <Value>true</Value>
      </Item>
    </CustomData>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.custom_data.len(), 2);
        assert_eq!(
            vault.meta.custom_data[0].key,
            "KPXC_DECRYPTION_TIME_PREFERENCE"
        );
        assert_eq!(vault.meta.custom_data[0].value, "1000");
        assert_eq!(
            vault.meta.custom_data[0].last_modified,
            Some(Utc.with_ymd_and_hms(2026, 4, 21, 10, 0, 0).unwrap())
        );
        assert_eq!(vault.meta.custom_data[1].key, "plugin.example.flag");
        assert_eq!(vault.meta.custom_data[1].value, "true");
        assert_eq!(vault.meta.custom_data[1].last_modified, None);
    }

    #[test]
    fn a_self_closing_custom_data_value_reads_as_empty_and_round_trips() {
        let group = r"<Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
            <CustomData><Item><Key>KPXC_BROWSER_HIDE_ENTRY</Key><Value/></Item></CustomData>
            </Group>";
        let xml = format!("<KeePassFile><Meta/><Root>{group}</Root></KeePassFile>");
        let vault = decode_vault(xml.as_bytes()).unwrap();
        assert_eq!(
            items(&vault.root.custom_data),
            pairs(&[("KPXC_BROWSER_HIDE_ENTRY", "")])
        );
        let reread = decode_vault(&crate::xml::encode_vault(&vault).unwrap()).unwrap();
        assert_eq!(reread.root.custom_data, vault.root.custom_data);
    }

    #[test]
    fn incomplete_custom_data_item_is_dropped() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <CustomData>
      <Item><Key>orphan</Key></Item>
      <Item><Value>orphan</Value></Item>
      <Item>
        <Key>real</Key>
        <Value>v</Value>
      </Item>
    </CustomData>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.custom_data.len(), 1);
        assert_eq!(vault.meta.custom_data[0].key, "real");
    }

    #[test]
    fn missing_custom_data_is_empty() {
        let vault = decode_vault(sample_xml()).unwrap();
        assert_eq!(vault.meta.custom_data.len(), 0);
    }

    #[test]
    fn self_closing_typed_meta_children_dont_leak_into_unknown_xml() {
        // KeePassXC writes `<CustomIcons/>` self-closing on a fresh
        // vault. The other three nested-typed Meta children
        // (`<Binaries/>`, `<MemoryProtection/>`, `<CustomData/>`) are
        // hypothetical today but defensible by symmetry — the bug
        // class is "typed and unknown_xml both claim ownership of one
        // element name." Routing the empty form to typed (no-op,
        // since the typed slot is already at its empty default) keeps
        // `unknown_xml` from shadow-emitting a stale stub on save.
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Binaries/>
    <CustomIcons/>
    <CustomData/>
    <MemoryProtection/>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.custom_data.len(), 0);
        assert_eq!(vault.meta.custom_icons.len(), 0);
        assert_eq!(vault.binaries.len(), 0);
        assert_eq!(vault.meta.memory_protection, MemoryProtection::default());
        // None of the four typed elements should appear as unknown
        // children — that's exactly the duplicate-emission risk this
        // routing fix prevents.
        for el in &vault.meta.unknown_xml {
            assert!(
                !matches!(
                    el.tag.as_str(),
                    "Binaries" | "CustomIcons" | "CustomData" | "MemoryProtection"
                ),
                "self-closing typed element leaked into unknown_xml: {:?}",
                el.tag
            );
        }
    }

    #[test]
    fn self_closing_always_written_meta_scalars_do_not_double_emit() {
        // FIDELITY FIX (Meta analogue of the AutoType self-closing
        // guard): a self-closing form of any scalar Meta field that
        // `write_meta` writes UNCONDITIONALLY must be absorbed as a
        // no-op, NOT captured into `unknown_xml`. Pre-fix the empty form
        // was routed to `unknown_xml` and re-emitted on save *alongside*
        // the typed encoder's own always-written element → two of that
        // element in the output. Post-fix each round-trips to exactly
        // one. The named acceptance case is `<Generator/>`; the rest of
        // the always-written set is exercised in the same document so the
        // whole exclusion set is guarded.
        let xml = br"<KeePassFile>
  <Meta>
    <Generator/>
    <DatabaseName/>
    <DatabaseDescription/>
    <DefaultUserName/>
    <MaintenanceHistoryDays/>
    <RecycleBinEnabled/>
    <MasterKeyChangeRec/>
    <MasterKeyChangeForce/>
    <HistoryMaxItems/>
    <HistoryMaxSize/>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        // Every scalar Meta field the encoder emits unconditionally —
        // including the three routed through `write_optional_text_element`
        // (`DatabaseName`, `DatabaseDescription`, `DefaultUserName`),
        // which despite the name ALWAYS emit and so carry the same
        // double-emit risk.
        let always_written = [
            "Generator",
            "DatabaseName",
            "DatabaseDescription",
            "DefaultUserName",
            "MaintenanceHistoryDays",
            "RecycleBinEnabled",
            "MasterKeyChangeRec",
            "MasterKeyChangeForce",
            "HistoryMaxItems",
            "HistoryMaxSize",
        ];

        // Decode: none of the self-closing always-written scalars may
        // leak into `unknown_xml` (that leak is the double-emit source).
        let vault = decode_vault(xml).expect("decode");
        for tag in always_written {
            assert!(
                !vault.meta.unknown_xml.iter().any(|el| el.tag == tag),
                "self-closing <{tag}/> leaked into Meta.unknown_xml"
            );
        }

        // Encode: each always-written element appears exactly once — the
        // typed encoder's copy, with no shadow copy from `unknown_xml`.
        // Count element openings boundary-aware: `<tag` followed by a
        // name-terminating byte (`>`, `/`, or whitespace). This counts
        // both the `<tag>` and self-closing `<tag/>` forms (so a captured
        // shadow stub is caught) while NOT miscounting a prefix — e.g.
        // `<DatabaseName>` must not match inside `<DatabaseNameChanged>`.
        let encoded = crate::xml::encoder::encode_vault(&vault).expect("encode");
        let s = std::str::from_utf8(&encoded).expect("utf8");
        let count_openings = |tag: &str| -> usize {
            let needle = format!("<{tag}");
            s.match_indices(&needle)
                .filter(|(i, _)| {
                    s[i + needle.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| matches!(c, '>' | '/' | ' ' | '\t' | '\n' | '\r'))
                })
                .count()
        };
        for tag in always_written {
            assert_eq!(
                count_openings(tag),
                1,
                "expected exactly one <{tag}> (no double-emit) in: {s}"
            );
        }
    }

    #[test]
    fn self_closing_custom_data_on_group_and_entry_dont_leak_into_unknown_xml() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <CustomData/>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <CustomData/>
        <String><Key>Title</Key><Value>e</Value></String>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.root.custom_data.len(), 0);
        assert!(
            !vault
                .root
                .unknown_xml
                .iter()
                .any(|el| el.tag == "CustomData"),
            "self-closing <CustomData/> leaked into Group.unknown_xml"
        );
        let entry = vault.iter_entries().next().unwrap();
        assert_eq!(entry.custom_data.len(), 0);
        assert!(
            !entry.unknown_xml.iter().any(|el| el.tag == "CustomData"),
            "self-closing <CustomData/> leaked into Entry.unknown_xml"
        );
    }

    #[test]
    fn tristate_null_inherits() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <EnableAutoType>null</EnableAutoType>
      <EnableSearching>NULL</EnableSearching>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.root.enable_auto_type, None);
        assert_eq!(vault.root.enable_searching, None);
    }

    // -----------------------------------------------------------------
    // Entry: colours, override URL, custom icon
    // -----------------------------------------------------------------

    #[test]
    fn parses_entry_colors_override_url_and_custom_icon() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <ForegroundColor>#FF0000</ForegroundColor>
        <BackgroundColor>#00FFAA</BackgroundColor>
        <OverrideURL>cmd://firefox %1</OverrideURL>
        <CustomIconUUID>AAAAAAAAAAAAAAAAAAAAAg==</CustomIconUUID>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.foreground_color, "#FF0000");
        assert_eq!(e.background_color, "#00FFAA");
        assert_eq!(e.override_url, "cmd://firefox %1");
        let mut expected = [0u8; 16];
        expected[15] = 2;
        assert_eq!(e.custom_icon_uuid, Some(Uuid::from_bytes(expected)));
    }

    #[test]
    fn missing_entry_metadata_fields_are_empty_or_none() {
        let vault = decode_vault(sample_xml()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.foreground_color.len(), 0);
        assert_eq!(e.background_color.len(), 0);
        assert_eq!(e.override_url.len(), 0);
        assert_eq!(e.custom_icon_uuid, None);
    }

    #[test]
    fn zero_custom_icon_uuid_is_treated_as_none() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <CustomIconUUID>AAAAAAAAAAAAAAAAAAAAAA==</CustomIconUUID>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.custom_icon_uuid, None);
    }

    #[test]
    fn empty_custom_icon_uuid_element_is_treated_as_none() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <CustomIconUUID/>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.custom_icon_uuid, None);
    }

    // -----------------------------------------------------------------
    // Group + Entry CustomData
    // -----------------------------------------------------------------

    #[test]
    fn parses_group_custom_data() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <CustomData>
        <Item>
          <Key>plugin.group.flag</Key>
          <Value>enabled</Value>
        </Item>
      </CustomData>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.root.custom_data.len(), 1);
        assert_eq!(vault.root.custom_data[0].key, "plugin.group.flag");
        assert_eq!(vault.root.custom_data[0].value, "enabled");
    }

    #[test]
    fn parses_entry_custom_data() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <CustomData>
          <Item>
            <Key>plugin.entry.foo</Key>
            <Value>bar</Value>
            <LastModificationTime>2026-04-21T10:00:00Z</LastModificationTime>
          </Item>
          <Item>
            <Key>plugin.entry.baz</Key>
            <Value>qux</Value>
          </Item>
        </CustomData>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.custom_data.len(), 2);
        assert_eq!(e.custom_data[0].key, "plugin.entry.foo");
        assert_eq!(e.custom_data[0].value, "bar");
        assert_eq!(
            e.custom_data[0].last_modified,
            Some(Utc.with_ymd_and_hms(2026, 4, 21, 10, 0, 0).unwrap())
        );
        assert_eq!(e.custom_data[1].key, "plugin.entry.baz");
        assert_eq!(e.custom_data[1].last_modified, None);
    }

    #[test]
    fn missing_group_or_entry_custom_data_is_empty() {
        let vault = decode_vault(sample_xml()).unwrap();
        assert_eq!(vault.root.custom_data.len(), 0);
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.custom_data.len(), 0);
    }

    // -----------------------------------------------------------------
    // QualityCheck + PreviousParentGroup + LastTopVisibleEntry
    // -----------------------------------------------------------------

    #[test]
    fn parses_entry_quality_check_and_previous_parent() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <QualityCheck>False</QualityCheck>
        <PreviousParentGroup>AAAAAAAAAAAAAAAAAAAAAg==</PreviousParentGroup>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert!(!e.quality_check);
        let mut expected = [0u8; 16];
        expected[15] = 2;
        assert_eq!(
            e.previous_parent_group,
            Some(GroupId(Uuid::from_bytes(expected)))
        );
    }

    #[test]
    fn missing_quality_check_defaults_to_true() {
        let vault = decode_vault(sample_xml()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert!(e.quality_check);
        assert_eq!(e.previous_parent_group, None);
    }

    #[test]
    fn parses_group_custom_icon_uuid() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <CustomIconUUID>AAAAAAAAAAAAAAAAAAAAAg==</CustomIconUUID>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let mut expected = [0u8; 16];
        expected[15] = 2;
        assert_eq!(
            vault.root.custom_icon_uuid,
            Some(Uuid::from_bytes(expected))
        );
    }

    #[test]
    fn parses_meta_color_and_header_hash() {
        let xml = br"<KeePassFile>
  <Meta>
    <Generator>G</Generator>
    <Color>#FF8800</Color>
    <HeaderHash>Zm9vYmFy</HeaderHash>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.meta.color, "#FF8800");
        assert_eq!(vault.meta.header_hash, "Zm9vYmFy");
    }

    #[test]
    fn parses_group_previous_parent_and_last_top_visible_entry() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <PreviousParentGroup>AAAAAAAAAAAAAAAAAAAAAw==</PreviousParentGroup>
      <LastTopVisibleEntry>AAAAAAAAAAAAAAAAAAAABA==</LastTopVisibleEntry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let mut expected_parent = [0u8; 16];
        expected_parent[15] = 3;
        assert_eq!(
            vault.root.previous_parent_group,
            Some(GroupId(Uuid::from_bytes(expected_parent)))
        );
        let mut expected_entry = [0u8; 16];
        expected_entry[15] = 4;
        assert_eq!(
            vault.root.last_top_visible_entry,
            Some(EntryId(Uuid::from_bytes(expected_entry)))
        );
    }

    #[test]
    fn nil_previous_parent_and_last_top_visible_are_none() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <PreviousParentGroup>AAAAAAAAAAAAAAAAAAAAAA==</PreviousParentGroup>
      <LastTopVisibleEntry></LastTopVisibleEntry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        assert_eq!(vault.root.previous_parent_group, None);
        assert_eq!(vault.root.last_top_visible_entry, None);
    }

    // -----------------------------------------------------------------
    // AutoType
    // -----------------------------------------------------------------

    #[test]
    fn parses_entry_auto_type_with_associations() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <AutoType>
          <Enabled>False</Enabled>
          <DataTransferObfuscation>1</DataTransferObfuscation>
          <DefaultSequence>{USERNAME}{TAB}{PASSWORD}{ENTER}</DefaultSequence>
          <Association>
            <Window>Firefox - *</Window>
            <KeystrokeSequence>{PASSWORD}{ENTER}</KeystrokeSequence>
          </Association>
          <Association>
            <Window>Work VPN - *</Window>
            <KeystrokeSequence>{USERNAME}{TAB}{PASSWORD}</KeystrokeSequence>
          </Association>
        </AutoType>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert!(!e.auto_type.enabled);
        assert_eq!(e.auto_type.data_transfer_obfuscation, 1);
        assert_eq!(
            e.auto_type.default_sequence,
            "{USERNAME}{TAB}{PASSWORD}{ENTER}"
        );
        assert_eq!(e.auto_type.associations.len(), 2);
        assert_eq!(e.auto_type.associations[0].window, "Firefox - *");
        assert_eq!(
            e.auto_type.associations[0].keystroke_sequence,
            "{PASSWORD}{ENTER}"
        );
        assert_eq!(e.auto_type.associations[1].window, "Work VPN - *");
    }

    #[test]
    fn missing_auto_type_block_gives_default() {
        let vault = decode_vault(sample_xml()).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert!(e.auto_type.enabled); // default: enabled
        assert_eq!(e.auto_type.data_transfer_obfuscation, 0);
        assert_eq!(e.auto_type.default_sequence.len(), 0);
        assert_eq!(e.auto_type.associations.len(), 0);
    }

    #[test]
    fn empty_auto_type_block_keeps_defaults() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <AutoType/>
      </Entry>
    </Group>
  </Root>
</KeePassFile>";
        let vault = decode_vault(xml).unwrap();
        let e = vault.iter_entries().next().unwrap();
        assert_eq!(e.auto_type, crate::model::AutoType::default());
    }

    /// A self-closing `<Foo/>` unknown child must be captured in the
    /// parent's `unknown_xml` at each of the three supported container
    /// levels. The outer loop used to drop Empty events into the
    /// `_ => {}` catch-all, silently losing such elements on round-trip.
    #[test]
    fn self_closing_unknowns_are_captured_at_entry_group_and_meta() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<KeePassFile>
  <Meta>
    <Generator>KeePassXC</Generator>
    <MetaFlag/>
  </Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
      <Name>Passwords</Name>
      <GroupFlag/>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>Gmail</Value></String>
        <EntryFlag/>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let vault = decode_vault(xml).unwrap();

        // Meta captured a self-closing unknown.
        let meta_tags: Vec<_> = vault.meta.unknown_xml.iter().map(|u| &u.tag).collect();
        assert_eq!(meta_tags, vec!["MetaFlag"]);
        let meta_raw = std::str::from_utf8(&vault.meta.unknown_xml[0].raw_xml).unwrap();
        assert!(
            meta_raw.contains("MetaFlag"),
            "meta fragment lost its tag: {meta_raw:?}"
        );

        // Root group captured a self-closing unknown.
        let group_tags: Vec<_> = vault.root.unknown_xml.iter().map(|u| &u.tag).collect();
        assert_eq!(group_tags, vec!["GroupFlag"]);

        // Entry captured a self-closing unknown.
        let entry = vault.iter_entries().next().unwrap();
        let entry_tags: Vec<_> = entry.unknown_xml.iter().map(|u| &u.tag).collect();
        assert_eq!(entry_tags, vec!["EntryFlag"]);
    }

    // -----------------------------------------------------------------
    // Unknown-child fidelity for <AutoType>, <Association>, and
    // <DeletedObject>.
    //
    // Regression coverage for the round-trip fidelity FIX: the readers
    // for these three blocks used to funnel unknown children into a
    // `_ => {}` catch-all and silently drop them. They now capture into
    // `unknown_xml`, mirroring `read_group` / `read_meta`, and the
    // encoders re-emit them — so a foreign client's additions survive a
    // decode → encode → decode cycle.
    // -----------------------------------------------------------------

    /// decode → encode → decode. The *second* decode is the honest
    /// proof: an unknown captured on the first read only "survives" if
    /// the encoder actually re-emitted it, so the re-parse can find it
    /// again.
    fn round_trip_vault(xml: &[u8]) -> Vault {
        let vault = decode_vault(xml).expect("first decode");
        let encoded = crate::xml::encoder::encode_vault(&vault).expect("encode");
        decode_vault(&encoded).expect("second decode")
    }

    /// Structural assertion: some captured fragment carries `tag` and,
    /// somewhere in its serialised bytes, `needle`. Byte-exact
    /// comparison would trip over quick-xml's whitespace /
    /// empty-shorthand normalisation.
    fn assert_frag(unknowns: &[UnknownElement], tag: &str, needle: &str) {
        let hit = unknowns
            .iter()
            .find(|u| u.tag == tag)
            .unwrap_or_else(|| panic!("unknown <{tag}> not captured; got {unknowns:?}"));
        let xml = std::str::from_utf8(&hit.raw_xml).expect("fragment is UTF-8");
        assert!(
            xml.contains(needle),
            "fragment <{tag}> missing {needle:?}: {xml:?}"
        );
    }

    /// ACCEPTANCE TEST for the fix: an unknown Start-subtree child inside
    /// `<AutoType>` survives decode → encode → decode. Pre-fix,
    /// `read_auto_type`'s `_ => {}` arm dropped it on the first decode,
    /// so the re-encoded document no longer carried it.
    #[test]
    fn unknown_subtree_inside_auto_type_survives_round_trip() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <String><Key>Title</Key><Value>T</Value></String>
      <AutoType>
        <Enabled>True</Enabled>
        <DataTransferObfuscation>0</DataTransferObfuscation>
        <PluginData><X>1</X></PluginData>
      </AutoType>
    </Entry>
  </Group></Root>
</KeePassFile>";
        let vault = round_trip_vault(xml);
        let entry = vault.iter_entries().next().expect("one entry");
        assert_frag(&entry.auto_type.unknown_xml, "PluginData", "<X>1</X>");
    }

    /// An unknown child inside `<Association>` survives the round-trip,
    /// carried on the association's own `unknown_xml`.
    #[test]
    fn unknown_child_inside_association_survives_round_trip() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <String><Key>Title</Key><Value>T</Value></String>
      <AutoType>
        <Enabled>True</Enabled>
        <DataTransferObfuscation>0</DataTransferObfuscation>
        <Association>
          <Window>Firefox - *</Window>
          <KeystrokeSequence>{PASSWORD}</KeystrokeSequence>
          <AssocExt>xyz</AssocExt>
        </Association>
      </AutoType>
    </Entry>
  </Group></Root>
</KeePassFile>";
        let vault = round_trip_vault(xml);
        let entry = vault.iter_entries().next().expect("one entry");
        let assoc = entry
            .auto_type
            .associations
            .first()
            .expect("one association");
        assert_eq!(assoc.window, "Firefox - *");
        assert_frag(&assoc.unknown_xml, "AssocExt", "xyz");
    }

    /// CRITICAL EDGE CASE: an association whose *only* child is unknown
    /// must still survive. Pre-fix, `read_auto_type_association`
    /// returned `None` unless a Window/KeystrokeSequence was seen, so
    /// such an association was dropped whole — taking its unknown with
    /// it.
    #[test]
    fn association_with_only_an_unknown_child_survives_round_trip() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <String><Key>Title</Key><Value>T</Value></String>
      <AutoType>
        <Enabled>True</Enabled>
        <DataTransferObfuscation>0</DataTransferObfuscation>
        <Association><AssocOnly>keep</AssocOnly></Association>
      </AutoType>
    </Entry>
  </Group></Root>
</KeePassFile>";
        let vault = round_trip_vault(xml);
        let entry = vault.iter_entries().next().expect("one entry");
        let assoc = entry
            .auto_type
            .associations
            .first()
            .expect("association carrying only an unknown must survive");
        assert_frag(&assoc.unknown_xml, "AssocOnly", "keep");
    }

    /// An unknown child inside `<DeletedObject>` survives the round-trip.
    #[test]
    fn unknown_child_inside_deleted_object_survives_round_trip() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name></Group>
    <DeletedObjects>
      <DeletedObject>
        <UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>
        <DeletionTime>2024-03-01T12:34:56Z</DeletionTime>
        <TombstoneExt>keep-me</TombstoneExt>
      </DeletedObject>
    </DeletedObjects>
  </Root>
</KeePassFile>";
        let vault = round_trip_vault(xml);
        let obj = vault.deleted_objects.first().expect("one tombstone");
        assert_frag(&obj.unknown_xml, "TombstoneExt", "keep-me");
    }

    /// An unknown SELF-CLOSING (empty) child inside `<AutoType>` is
    /// captured via the Empty-event arm and survives the round-trip.
    #[test]
    fn unknown_self_closing_child_inside_auto_type_survives_round_trip() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <String><Key>Title</Key><Value>T</Value></String>
      <AutoType>
        <Enabled>True</Enabled>
        <DataTransferObfuscation>0</DataTransferObfuscation>
        <AutoTypeFlag/>
      </AutoType>
    </Entry>
  </Group></Root>
</KeePassFile>";
        let vault = round_trip_vault(xml);
        let entry = vault.iter_entries().next().expect("one entry");
        let tags: Vec<_> = entry
            .auto_type
            .unknown_xml
            .iter()
            .map(|u| u.tag.as_str())
            .collect();
        assert_eq!(tags, vec!["AutoTypeFlag"]);
    }

    /// An `<AutoType>` that is otherwise fully default (Enabled defaults
    /// to true, no obfuscation, no default sequence, no associations)
    /// but carries an unknown child must still round-trip the unknown.
    /// This guards the `is_default_auto_type` change: without the
    /// `unknown_xml.is_empty()` clause, the encoder skips a "default"
    /// AutoType entirely and the captured unknown is silently lost.
    #[test]
    fn otherwise_default_auto_type_still_round_trips_its_unknown() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root><Group>
    <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
    <Entry>
      <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
      <String><Key>Title</Key><Value>T</Value></String>
      <AutoType><PluginConf>on</PluginConf></AutoType>
    </Entry>
  </Group></Root>
</KeePassFile>";
        // First decode: the AutoType is default on every typed field —
        // only `unknown_xml` is non-empty. So this fixture genuinely
        // exercises the `is_default_auto_type` guard.
        let first = decode_vault(xml).expect("decode");
        let e0 = first.iter_entries().next().unwrap();
        assert_eq!(e0.auto_type.enabled, AutoType::default().enabled);
        assert_eq!(
            e0.auto_type.data_transfer_obfuscation,
            AutoType::default().data_transfer_obfuscation
        );
        assert_eq!(e0.auto_type.default_sequence.len(), 0);
        assert_eq!(e0.auto_type.associations.len(), 0);
        assert_ne!(e0.auto_type.unknown_xml.len(), 0);

        let vault = round_trip_vault(xml);
        let entry = vault.iter_entries().next().expect("one entry");
        assert_frag(&entry.auto_type.unknown_xml, "PluginConf", "on");
    }

    /// REGRESSION GUARD: a vault with a normal AutoType (Enabled +
    /// obfuscation + default sequence + a well-formed association) and a
    /// normal tombstone — NO unknowns anywhere in these blocks — must
    /// not gain any spurious or duplicated element on save. The capture
    /// path has to be completely inert when there is nothing to capture:
    /// no double-emit, no self-closing stub, no reordering. Proven two
    /// ways: (a) each canonical child appears exactly once in the
    /// encoded output, and (b) the encoder is a fixed point on the
    /// re-decoded vault (re-encoding yields identical bytes).
    #[test]
    fn no_unknowns_common_case_does_not_perturb_encoding() {
        let xml = br"<KeePassFile>
  <Meta><Generator>G</Generator></Meta>
  <Root>
    <Group>
      <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>
      <Entry>
        <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>
        <String><Key>Title</Key><Value>T</Value></String>
        <AutoType>
          <Enabled>False</Enabled>
          <DataTransferObfuscation>1</DataTransferObfuscation>
          <DefaultSequence>{USERNAME}{TAB}{PASSWORD}</DefaultSequence>
          <Association>
            <Window>Firefox - *</Window>
            <KeystrokeSequence>{PASSWORD}{ENTER}</KeystrokeSequence>
          </Association>
        </AutoType>
      </Entry>
    </Group>
    <DeletedObjects>
      <DeletedObject>
        <UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID>
        <DeletionTime>2024-03-01T12:34:56Z</DeletionTime>
      </DeletedObject>
    </DeletedObjects>
  </Root>
</KeePassFile>";
        let vault1 = decode_vault(xml).expect("decode 1");

        // Nothing was captured as unknown anywhere in these blocks.
        let entry1 = vault1.iter_entries().next().unwrap();
        assert_eq!(entry1.auto_type.unknown_xml.len(), 0);
        assert_eq!(entry1.auto_type.associations[0].unknown_xml.len(), 0);
        assert_eq!(vault1.deleted_objects[0].unknown_xml.len(), 0);

        let encoded1 = crate::xml::encoder::encode_vault(&vault1).expect("encode 1");
        let s = std::str::from_utf8(&encoded1).expect("utf8");

        // No double-emit: every canonical child that the encoder writes
        // for this document appears exactly once.
        for tag in [
            "<Enabled>",
            "<DataTransferObfuscation>",
            "<DefaultSequence>",
            "<Association>",
            "<Window>",
            "<KeystrokeSequence>",
            "<AutoType>",
            "<DeletedObject>",
            "<DeletionTime>",
        ] {
            assert_eq!(
                s.matches(tag).count(),
                1,
                "expected exactly one {tag} (no double-emit) in: {s}"
            );
        }

        // Encoder fixed point: re-decoding then re-encoding is a no-op on
        // the bytes, so the capture logic introduced nothing the decoder
        // would re-ingest differently.
        let vault2 = decode_vault(&encoded1).expect("decode 2");
        let encoded2 = crate::xml::encoder::encode_vault(&vault2).expect("encode 2");
        assert_eq!(
            encoded1, encoded2,
            "no-unknowns round-trip perturbed the encoded bytes"
        );
    }

    /// KDBX4 timestamps are base64 of an 8-byte little-endian seconds-
    /// since-year-one count, padded with `=`. The base64 alphabet
    /// includes `T`, so the discriminant between ISO-8601 and base64
    /// must rest on the hyphen alone — earlier revisions routed any
    /// `T`-containing payload to `parse_from_rfc3339` and rejected real
    /// KDBX4 timestamps like `RbTk0Q4AAAA=` with "premature end of
    /// input". Real-world surface: a KeePassXC-emitted vault whose
    /// `<LastModificationTime>` happened to base64-encode with a `T`.
    #[test]
    fn parse_timestamp_routes_base64_with_t_to_base64_path() {
        // `RbTk0Q4AAAA=` was lifted from a KeePassXC-emitted KDBX4
        // vault's `<LastModificationTime>`. Pre-fix this routed to
        // `parse_from_rfc3339` because of the embedded `T` and was
        // rejected with "premature end of input"; post-fix it parses
        // as a base64 i64 of seconds-since-year-one.
        let dt = parse_timestamp("RbTk0Q4AAAA=", "LastModificationTime").expect("base64 path");
        assert_eq!(
            dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "2018-01-08T00:37:25Z"
        );
    }

    fn iso(dt: DateTime<Utc>) -> String {
        dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    fn base64_secs(secs_since_year_one: i64) -> String {
        BASE64.encode(secs_since_year_one.to_le_bytes())
    }

    /// A KDBX4 second count past 9999-12-31T23:59:59Z (or before year 1),
    /// up to the extremes of i64, clamps to the nearest instant KDBX can
    /// hold instead of being held as a year no writer can emit.
    #[test]
    fn parse_timestamp_clamps_base64_counts_outside_the_kdbx_range() {
        let max = "9999-12-31T23:59:59Z";
        let min = "0001-01-01T00:00:00Z";
        let year_10000 = KDBX_TIMESTAMP_MAX_UNIX_SECS + 1 + SECONDS_FROM_YEAR_ONE_TO_UNIX_EPOCH;
        for (secs, expected) in [
            (year_10000 - 1, max),
            (year_10000, max),
            (i64::MAX, max),
            (0, min),
            (-1, min),
            (i64::MIN, min),
        ] {
            let dt = parse_timestamp(&base64_secs(secs), "ExpiryTime").expect("decodes");
            assert_eq!(iso(dt), expected, "count {secs}");
        }
    }

    /// An ISO-8601 time whose offset carries it outside years 1–9999 once
    /// converted to UTC clamps the same way.
    #[test]
    fn parse_timestamp_clamps_iso8601_offsets_outside_the_kdbx_range() {
        for (text, expected) in [
            ("9999-12-31T23:00:00-05:00", "9999-12-31T23:59:59Z"),
            ("0001-01-01T00:30:00+01:00", "0001-01-01T00:00:00Z"),
            ("0000-06-01T00:00:00Z", "0001-01-01T00:00:00Z"),
            ("9999-12-31T18:59:59-05:00", "9999-12-31T23:59:59Z"),
        ] {
            let dt = parse_timestamp(text, "ExpiryTime").expect("decodes");
            assert_eq!(iso(dt), expected, "{text}");
        }
    }

    #[test]
    fn parse_timestamp_still_accepts_iso8601() {
        let dt = parse_timestamp("2024-03-01T12:34:56Z", "CreationTime").expect("iso path");
        assert_eq!(
            dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "2024-03-01T12:34:56Z"
        );
    }

    /// `<LastModificationTime />` and `<LastModificationTime></LastModificationTime>`
    /// both reach `parse_optional_timestamp` with empty text. Real-world KDBX
    /// vaults emit empty optional-timestamp elements (observed on a
    /// KeePassXC-written entry that had never been modified after creation),
    /// so the decoder must treat them as `None` rather than a parse failure.
    #[test]
    fn parse_optional_timestamp_treats_empty_as_none() {
        assert!(
            parse_optional_timestamp("", "LastModificationTime")
                .expect("empty must not error")
                .is_none()
        );
        assert!(
            parse_optional_timestamp("   ", "LastModificationTime")
                .expect("whitespace-only must not error")
                .is_none()
        );
        assert!(
            parse_optional_timestamp("\t\n", "LastModificationTime")
                .expect("whitespace-only must not error")
                .is_none()
        );
    }

    #[test]
    fn parse_optional_timestamp_passes_non_empty_through() {
        let dt = parse_optional_timestamp("2024-03-01T12:34:56Z", "CreationTime")
            .expect("iso path")
            .expect("non-empty must yield Some");
        assert_eq!(
            dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "2024-03-01T12:34:56Z"
        );

        let err = parse_optional_timestamp("not-a-timestamp", "CreationTime")
            .expect_err("invalid text must still error");
        assert!(matches!(
            err,
            XmlError::InvalidValue {
                element: "CreationTime",
                ..
            }
        ));
    }

    /// End-to-end: feed `read_times` a `<Times>` block with an empty
    /// `<LastModificationTime />` element. Pre-fix this surfaced as
    /// `Xml(InvalidValue { element: "LastModificationTime",
    /// detail: "not a valid ISO-8601 timestamp: premature end of input" })`.
    #[test]
    fn read_times_accepts_empty_last_modification_time_element() {
        let xml = "<Times>\
            <CreationTime>2024-03-01T12:34:56Z</CreationTime>\
            <LastModificationTime></LastModificationTime>\
            <Expires>False</Expires>\
            <UsageCount>0</UsageCount>\
        </Times>";
        let mut reader = BudgetedReader::new(xml.as_bytes(), usize::MAX);
        let mut buf = Vec::new();
        // Consume the opening <Times> tag so read_times sees children directly.
        match reader.read_event_into(&mut buf).expect("start") {
            Event::Start(_) => {}
            other => panic!("expected <Times> start, got {other:?}"),
        }
        buf.clear();
        let times = read_times(&mut reader, &mut buf).expect("read_times must succeed");
        assert!(times.creation_time.is_some());
        assert!(
            times.last_modification_time.is_none(),
            "empty <LastModificationTime /> must round-trip to None"
        );
    }

    // -----------------------------------------------------------------
    // XML §2.11 line-ending normalisation
    // -----------------------------------------------------------------

    /// Spec compliance: the XML processor MUST behave as if it normalised
    /// all line breaks on input — `\r\n` and any standalone `\r` collapse
    /// to a single `\n` before parsing. `quick-xml` doesn't normalise on
    /// its own, so the decoder applies the transformation in `read_text`.
    /// Without this, KDBX files whose text content contains literal CR
    /// characters (Windows / classic-Mac editors, paste from Word, etc.)
    /// round-trip as different bytes through this decoder than through
    /// libxml2-backed parsers.
    #[test]
    fn notes_with_crlf_normalises_to_lf() {
        let xml = "<KeePassFile>\
            <Meta><Generator>G</Generator></Meta>\
            <Root><Group>\
                <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
                <Entry>\
                    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                    <String><Key>Title</Key><Value>T</Value></String>\
                    <String><Key>Notes</Key><Value>line1\r\nline2\r\nline3</Value></String>\
                </Entry>\
            </Group></Root>\
        </KeePassFile>";
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let entry = vault.iter_entries().next().expect("one entry");
        assert_eq!(entry.notes, "line1\nline2\nline3");
    }

    #[test]
    fn notes_with_bare_cr_normalises_to_lf() {
        // The smoking-gun case for #I59 / Keys-Mac slice 2E soak: a
        // production vault entry whose Notes content contains a lone
        // `\r` (no following `\n`). Pre-fix this preserved the `\r`
        // verbatim; libxml2-backed Swift readers normalised it to `\n`,
        // producing same-length-different-bytes diffs in the
        // structural-equivalence harness.
        let xml = "<KeePassFile>\
            <Meta><Generator>G</Generator></Meta>\
            <Root><Group>\
                <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
                <Entry>\
                    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                    <String><Key>Title</Key><Value>T</Value></String>\
                    <String><Key>Notes</Key><Value>line1\rline2</Value></String>\
                </Entry>\
            </Group></Root>\
        </KeePassFile>";
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let entry = vault.iter_entries().next().expect("one entry");
        assert_eq!(entry.notes, "line1\nline2");
    }

    #[test]
    fn notes_with_mixed_endings_normalises() {
        let xml = "<KeePassFile>\
            <Meta><Generator>G</Generator></Meta>\
            <Root><Group>\
                <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
                <Entry>\
                    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                    <String><Key>Title</Key><Value>T</Value></String>\
                    <String><Key>Notes</Key><Value>a\r\nb\rc\nd</Value></String>\
                </Entry>\
            </Group></Root>\
        </KeePassFile>";
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let entry = vault.iter_entries().next().expect("one entry");
        assert_eq!(entry.notes, "a\nb\nc\nd");
    }

    #[test]
    fn notes_with_only_lf_passes_through_unchanged() {
        // No-op path — important because the helper short-circuits when
        // the source contains no `\r`. Asserts the common LF-only case
        // doesn't accrue any cost or transformation.
        let xml = "<KeePassFile>\
            <Meta><Generator>G</Generator></Meta>\
            <Root><Group>\
                <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
                <Entry>\
                    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                    <String><Key>Title</Key><Value>T</Value></String>\
                    <String><Key>Notes</Key><Value>line1\nline2\nline3</Value></String>\
                </Entry>\
            </Group></Root>\
        </KeePassFile>";
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let entry = vault.iter_entries().next().expect("one entry");
        assert_eq!(entry.notes, "line1\nline2\nline3");
    }

    /// Character references (`&#xD;`, `&#xA;`, `&#xD;&#xA;`) are
    /// normalised like literal line breaks, so the model's notes hold a
    /// single `\n` however the source wrote the line break.
    #[test]
    fn notes_with_character_references_normalises() {
        let xml = "<KeePassFile>\
            <Meta><Generator>G</Generator></Meta>\
            <Root><Group>\
                <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
                <Entry>\
                    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                    <String><Key>Title</Key><Value>T</Value></String>\
                    <String><Key>Notes</Key><Value>a&#xD;&#xA;b&#xD;c</Value></String>\
                </Entry>\
            </Group></Root>\
        </KeePassFile>";
        let vault = decode_vault(xml.as_bytes()).expect("decode");
        let entry = vault.iter_entries().next().expect("one entry");
        assert_eq!(entry.notes, "a\nb\nc");
    }

    /// Round-trip stability: the model post-decode holds clean `\n`,
    /// so encoding it and decoding the result must be a no-op on the
    /// notes content. Pins the encoder/decoder asymmetry rule from
    /// AGENTS.md — every decoder change ships with a round-trip check.
    #[test]
    fn line_ending_normalisation_is_round_trip_idempotent() {
        let xml = "<KeePassFile>\
            <Meta><Generator>G</Generator></Meta>\
            <Root><Group>\
                <UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>R</Name>\
                <Entry>\
                    <UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
                    <String><Key>Title</Key><Value>T</Value></String>\
                    <String><Key>Notes</Key><Value>line1\r\nline2</Value></String>\
                </Entry>\
            </Group></Root>\
        </KeePassFile>";
        let vault1 = decode_vault(xml.as_bytes()).expect("decode 1");
        let entry1 = vault1.iter_entries().next().expect("one entry");
        let notes_after_first_decode = entry1.notes.clone();

        // Re-encode, then decode again. The model holds `\n` only;
        // the encoder writes it back as `\n`; second decode is a
        // no-op transform.
        let encoded = crate::xml::encoder::encode_vault(&vault1).expect("encode");
        let vault2 = decode_vault(&encoded).expect("decode 2");
        let entry2 = vault2.iter_entries().next().expect("one entry");
        assert_eq!(entry2.notes, notes_after_first_decode);
        assert_eq!(entry2.notes, "line1\nline2");
    }

    // -----------------------------------------------------------------
    // normalise_xml_line_endings unit coverage
    // -----------------------------------------------------------------

    #[test]
    fn normalise_no_cr_short_circuits_to_input() {
        let s = String::from("hello\nworld");
        assert_eq!(normalise_xml_line_endings(s), "hello\nworld");
    }

    #[test]
    fn normalise_collapses_crlf() {
        assert_eq!(normalise_xml_line_endings("a\r\nb".to_owned()), "a\nb");
    }

    #[test]
    fn normalise_translates_lone_cr() {
        assert_eq!(normalise_xml_line_endings("a\rb".to_owned()), "a\nb");
    }

    #[test]
    fn normalise_handles_trailing_cr() {
        assert_eq!(normalise_xml_line_endings("a\r".to_owned()), "a\n");
    }

    #[test]
    fn normalise_handles_consecutive_crs() {
        // Each lone `\r` becomes its own `\n` (no collapsing).
        assert_eq!(
            normalise_xml_line_endings("a\r\r\rb".to_owned()),
            "a\n\n\nb"
        );
    }

    #[test]
    fn normalise_handles_cr_then_other_then_crlf() {
        // `\r` (lone) → `\n`, then `\r\n` → `\n`. Boundary state.
        assert_eq!(
            normalise_xml_line_endings("a\rb\r\nc".to_owned()),
            "a\nb\nc"
        );
    }
}
