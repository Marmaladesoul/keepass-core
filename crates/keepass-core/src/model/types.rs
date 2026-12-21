//! Cross-cutting model types: history policy, mutation-API errors,
//! newtype identifiers, timestamps, and the two "carried verbatim"
//! containers (`UnknownElement`, `CustomDataItem`) that appear on
//! `Entry`, `Group`, and `Meta` alike.
//!
//! Lives in its own file so the per-aggregate modules (`entry`,
//! `group`, `vault`, `meta`) can share these without one having to
//! depend on another for what is essentially scalar plumbing.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, TimeZone as _, Utc};
use thiserror::Error;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// HistoryPolicy
// ---------------------------------------------------------------------------

/// Caller-supplied policy for whether (and when) an
/// `edit_entry` call snapshots the pre-edit [`Entry`] into its own
/// history.
///
/// The library does not impose a global default — different hosts
/// want different behaviour, and coalescing rapid saves is a
/// legitimate policy, so [`HistoryPolicy`] is a parameter on every
/// `edit_entry` call, not state on the `Kdbx`.
///
/// After a snapshot is taken the history list is truncated to
/// [`Meta::history_max_items`] entries (value < 0 means unlimited);
/// [`Meta::history_max_size`] is treated as an approximate soft
/// byte budget based on the serialised canonical-field lengths.
///
/// [`Entry`]: super::Entry
/// [`Meta::history_max_items`]: super::Meta::history_max_items
/// [`Meta::history_max_size`]: super::Meta::history_max_size
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum HistoryPolicy {
    /// Always snapshot before the edit runs. The canonical KeePass
    /// behaviour.
    Snapshot,

    /// Never snapshot. Use for cosmetic fixups the caller doesn't
    /// want to appear in the entry's history — e.g. correcting a
    /// typo immediately after the original save, or a bulk re-
    /// encode after a model migration.
    NoSnapshot,

    /// Snapshot only if the most recent history entry is older than
    /// `since`. Implements "coalesce edits within a window" — e.g.
    /// `chrono::Duration::hours(24)` means at most one snapshot per
    /// day. If there is no prior history, always snapshots.
    ///
    /// **Window anchor.** The window is measured against the most
    /// recent history snapshot's *own* `times.last_modification_time`
    /// — i.e. *when the state inside that snapshot was last
    /// modified*, which in canonical KeePass usage is "when that
    /// snapshot was created" (the snapshot is a copy of the live
    /// entry's pre-edit state, including its timestamp).
    ///
    /// In linear-edit cases this is the same as "when the previous
    /// snapshot happened", but the two diverge for editing patterns
    /// like *burst → silence → burst*. Worked example with a 24h
    /// window:
    ///
    /// ```text
    /// t=00:00  edit + Snapshot      → history: [snap@00:00]
    /// t=00:05  edit + IfOlderThan   → last snapshot last-modified
    ///                                  was at 00:00; 5 min < 24h,
    ///                                  so SKIP. history unchanged.
    /// t=01:00  edit + IfOlderThan   → last snapshot still 00:00;
    ///                                  60 min < 24h, so SKIP.
    /// t=25:00  edit + IfOlderThan   → 25h ≥ 24h, SNAPSHOT.
    ///                                  history: [snap@00:00, snap@25:00]
    /// ```
    ///
    /// If the most recent history entry is missing
    /// `last_modification_time` it's treated as ancient — snapshot.
    SnapshotIfOlderThan(chrono::Duration),
}

// ---------------------------------------------------------------------------
// Mutation-API errors
// ---------------------------------------------------------------------------

/// Errors returned by the [`crate::kdbx::Kdbx`] mutation API.
///
/// Tree-level operations (add / delete / move) can fail for
/// well-defined, caller-visible reasons: a UUID isn't in the vault,
/// a move would create a cycle, the root group can't be deleted, etc.
/// These each get their own variant so callers can pattern-match
/// rather than string-match. Wrapped at the top level via
/// [`crate::error::Error::Model`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ModelError {
    /// The requested [`EntryId`] is not present anywhere in the vault.
    #[error("entry {0:?} not found")]
    EntryNotFound(EntryId),

    /// The requested [`GroupId`] is not present anywhere in the vault.
    #[error("group {0:?} not found")]
    GroupNotFound(GroupId),

    /// A `Kdbx::move_group` call would make `moving` a descendant
    /// of itself through `new_parent`.
    #[error(
        "move would create a cycle: group {moving:?} cannot become a descendant of itself via {new_parent:?}"
    )]
    CircularMove {
        /// The group being moved.
        moving: GroupId,
        /// The proposed new parent, which is itself in `moving`'s subtree.
        new_parent: GroupId,
    },

    /// A caller-supplied UUID collides with one already in the vault.
    ///
    /// Hit during `Kdbx::add_entry` / `Kdbx::add_group` when the
    /// builder's `with_uuid` is used and the chosen UUID is already
    /// taken.
    #[error("UUID {0} already in use in this vault")]
    DuplicateUuid(Uuid),

    /// The root group cannot be deleted — every vault has exactly one.
    #[error("cannot delete the root group")]
    CannotDeleteRoot,

    /// A [`crate::kdbx::Kdbx::restore_entry_from_history`] (or any
    /// future caller that indexes into [`super::Entry::history`]) was given
    /// an `index` outside the valid range `0..len`. `len` is the
    /// entry's history length at the time of the call; captured so
    /// the error message is self-diagnosing without re-inspecting
    /// vault state.
    #[error("entry {id:?} history index {index} out of range (len = {len})")]
    HistoryIndexOutOfRange {
        /// The entry whose history was indexed.
        id: EntryId,
        /// The index the caller supplied.
        index: usize,
        /// The entry's history length at the time the call was rejected.
        len: usize,
    },

    /// The configured [`crate::protector::FieldProtector`] failed during
    /// a mutation that re-wraps a protected field — currently only
    /// [`crate::kdbx::Kdbx::edit_entry`], which re-wraps any plaintext
    /// the editor wrote into protected slots so the wrapped side-table
    /// stays the source of truth.
    ///
    /// In practice production protectors don't fail on wrap; the
    /// variant exists so a contractually-fallible `wrap` call doesn't
    /// silently leave plaintext on the model.
    #[error("field protector failure during mutation: {0}")]
    Protector(#[from] crate::protector::ProtectorError),
}

// ---------------------------------------------------------------------------
// Newtype identifiers
// ---------------------------------------------------------------------------

/// Identifier of an [`super::Entry`] within a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryId(pub Uuid);

/// Identifier of a [`super::Group`] within a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GroupId(pub Uuid);

// ---------------------------------------------------------------------------
// Timestamps
// ---------------------------------------------------------------------------

/// Timestamps attached to an [`super::Entry`] or [`super::Group`].
///
/// Fields mirror the KeePass `<Times>` block. All times are UTC; the
/// on-disk representation is either ISO-8601 (KDBX3) or base64 of a
/// little-endian `i64` tick count since `0001-01-01T00:00:00Z` with
/// 100-nanosecond resolution (KDBX4).
///
/// Every field is `Option` because KeePass writers are permissive:
/// old files, hand-crafted XML, and partial migrations may omit any
/// subset. A missing `<Times>` block produces [`Self::default`] (all
/// `None`, `expires == false`, `usage_count == 0`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timestamps {
    /// `<CreationTime>` — when the record was first created.
    pub creation_time: Option<DateTime<Utc>>,
    /// `<LastModificationTime>` — last field edit.
    pub last_modification_time: Option<DateTime<Utc>>,
    /// `<LastAccessTime>` — last time the record was read (KeePass
    /// clients update this opportunistically; its value is of limited
    /// forensic use).
    pub last_access_time: Option<DateTime<Utc>>,
    /// `<LocationChanged>` — last time the record was moved between
    /// groups.
    pub location_changed: Option<DateTime<Utc>>,
    /// `<ExpiryTime>` — expiration timestamp. Only meaningful when
    /// [`Self::expires`] is `true`.
    pub expiry_time: Option<DateTime<Utc>>,
    /// `<Expires>` — whether this record has an expiration at all.
    pub expires: bool,
    /// `<UsageCount>` — number of times a password field has been
    /// copied / displayed. Writers often leave this at 0.
    pub usage_count: u64,
}

// ---------------------------------------------------------------------------
// KDBX timestamp range
// ---------------------------------------------------------------------------

/// The earliest instant a KDBX file can hold, `0001-01-01T00:00:00Z`, in
/// seconds since the Unix epoch: the start of KeePass's date domain.
///
/// KeePass stores times as .NET `DateTime`, whose range is years 1 to
/// 9999, so no KeePass client can hold an instant outside it. KDBX4's base64 form (an i64 of seconds since year 1) can name
/// instants far outside it, and ISO-8601 can only carry a four-digit
/// year, so this crate holds every timestamp inside
/// [`KDBX_TIMESTAMP_MIN_UNIX_SECS`]`..=`[`KDBX_TIMESTAMP_MAX_UNIX_SECS`]:
/// the decoder clamps into it ([`clamp_to_kdbx_range`]) and the encoder
/// refuses anything outside it.
pub const KDBX_TIMESTAMP_MIN_UNIX_SECS: i64 = -62_135_596_800;

/// The latest whole second a KDBX file can hold, `9999-12-31T23:59:59Z`,
/// in seconds since the Unix epoch: the end of KeePass's date domain. See
/// [`KDBX_TIMESTAMP_MIN_UNIX_SECS`].
pub const KDBX_TIMESTAMP_MAX_UNIX_SECS: i64 = 253_402_300_799;

/// Whether `dt` lies inside the range a KDBX file can hold (see
/// [`KDBX_TIMESTAMP_MIN_UNIX_SECS`]). Compared at whole-second
/// resolution, because every KDBX serialisation is whole seconds:
/// `9999-12-31T23:59:59.5Z` is in range and writes as `…23:59:59Z`.
#[must_use]
pub fn is_in_kdbx_range(dt: DateTime<Utc>) -> bool {
    (KDBX_TIMESTAMP_MIN_UNIX_SECS..=KDBX_TIMESTAMP_MAX_UNIX_SECS).contains(&dt.timestamp())
}

/// `dt` moved to the nearest instant a KDBX file can hold: unchanged when
/// [`is_in_kdbx_range`], otherwise `0001-01-01T00:00:00Z` or
/// `9999-12-31T23:59:59Z`.
///
/// The decoder applies this to every timestamp it reads, and the entry
/// editor's time setters to every time they are given, so a value in the
/// model always writes back in a form that reads again. Callers that build
/// model structs directly (from a clock, a database, user input) can apply
/// it first, since the encoder refuses an out-of-range value rather than
/// writing it.
#[must_use]
pub fn clamp_to_kdbx_range(dt: DateTime<Utc>) -> DateTime<Utc> {
    if is_in_kdbx_range(dt) {
        dt
    } else {
        kdbx_timestamp_from_unix_secs(dt.timestamp())
    }
}

/// The whole second `unix_secs` seconds after the Unix epoch, clamped into
/// the range a KDBX file can hold (see [`KDBX_TIMESTAMP_MIN_UNIX_SECS`]).
/// Every `i64` maps to an instant.
///
/// # Panics
///
/// Never: the clamped value lies inside chrono's representable range.
#[must_use]
pub fn kdbx_timestamp_from_unix_secs(unix_secs: i64) -> DateTime<Utc> {
    let clamped = unix_secs.clamp(KDBX_TIMESTAMP_MIN_UNIX_SECS, KDBX_TIMESTAMP_MAX_UNIX_SECS);
    Utc.timestamp_opt(clamped, 0)
        .single()
        .expect("the KDBX range lies inside chrono's")
}

// ---------------------------------------------------------------------------
// KDBX text
// ---------------------------------------------------------------------------

/// Whether `c` can appear in a KDBX file's element text: XML 1.0's `Char`
/// production, which is tab, line feed, carriage return, and everything
/// from U+0020 up except U+FFFE and U+FFFF. (Surrogates can't occur in a
/// Rust `char`.)
///
/// XML 1.0 has no escape for the others (most C0 controls), and a strict
/// reader refuses a whole document that holds one, so KeePass and KeePassXC
/// leave them out on save. This crate keeps every plain text value inside
/// this set: the decoder drops the others from values as it reads (see
/// [`retain_kdbx_text`]), and the encoder leaves them out as it writes.
/// Keys are the exception on read: the decoder replaces each such
/// character in a key with U+FFFD rather than drop it (see
/// [`crate::xml::decode_vault_with_cipher`]).
/// Protected values are exempt: they are stored as base64, so any
/// character survives.
#[must_use]
pub fn is_kdbx_text_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{FFFE}' && c != '\u{FFFF}')
}

/// Turn `s`, in place, into what a KDBX file's element text reads back as:
/// every line break as `\n` (XML 1.0 end-of-line normalisation, which
/// every reader applies), and without the characters a file can't hold
/// (see [`is_kdbx_text_char`]). The decoder applies this to all the text
/// it reads.
///
/// Callers that keep their own copy of vault text (a database, an index)
/// can apply this, or [`crate::model::Vault::retain_kdbx_text`], so their
/// copy matches what a saved file reads back as.
pub fn retain_kdbx_text(s: &mut String) {
    // Drop first, then normalise: the encoder leaves the dropped
    // characters out and a reader normalises what is left, so a `\r` and
    // `\n` either side of a dropped character read back as one line break.
    s.retain(is_kdbx_text_char);
    if s.contains('\r') {
        *s = normalise_xml_line_endings(std::mem::take(s));
    }
}

/// Whether `s` is already KDBX text: [`retain_kdbx_text`] would leave it
/// unchanged. The encoder refuses a key (a custom field's name, a custom
/// data item's key) that isn't, so callers can check a key with this
/// before it enters a vault.
#[must_use]
pub fn is_kdbx_text(s: &str) -> bool {
    !s.contains('\r') && s.chars().all(is_kdbx_text_char)
}

// ---------------------------------------------------------------------------
// Unique names
// ---------------------------------------------------------------------------

/// The number [`UniqueNames::claim`] gives the first name it has to
/// number: the name it was asked for counts as the first, so its first
/// duplicate is the second.
const FIRST_DUPLICATE_NUMBER: u64 = 2;

/// The names in one collection, handing out new ones that are unique in
/// it: `"name"` if free, else the first free of `"name (2)"`,
/// `"name (3)"`, ... For a collection of file names the number goes
/// before the extension instead (`"a (2).txt"`), so a numbered file
/// keeps its type.
///
/// One rule for every place that has to make a name unique within a
/// collection, so they all number duplicates the same way.
pub(crate) struct UniqueNames {
    kind: NameKind,
    taken: HashSet<String>,
    /// Per base name, the number to try first: every lower one is taken.
    /// Names are only ever added, so this stays true, and it keeps
    /// claiming linear however many names share a base (a file can hold
    /// any number of them).
    next_number: HashMap<String, u64>,
}

/// What the names in a [`UniqueNames`] collection are, which decides
/// where a number goes.
#[derive(Clone, Copy)]
pub(crate) enum NameKind {
    /// A key or other plain name: the number goes at the end.
    Plain,
    /// A file name: the number goes before the extension (see
    /// [`super::split_file_extension`]).
    FileName,
}

impl UniqueNames {
    /// A collection of `kind` names already holding `taken`.
    pub(crate) fn new(kind: NameKind, taken: impl IntoIterator<Item = String>) -> Self {
        Self {
            kind,
            taken: taken.into_iter().collect(),
            next_number: HashMap::new(),
        }
    }

    /// `base` if no name in the collection is `base`, else the first free
    /// `"base (n)"` (`"stem (n).ext"` for file names) from n = 2; either
    /// way, now taken.
    pub(crate) fn claim(&mut self, base: &str) -> String {
        if self.taken.insert(base.to_owned()) {
            return base.to_owned();
        }
        let number = self
            .next_number
            .entry(base.to_owned())
            .or_insert(FIRST_DUPLICATE_NUMBER);
        let (stem, extension) = match self.kind {
            NameKind::Plain => (base, ""),
            NameKind::FileName => super::split_file_extension(base),
        };
        // Ends: the collection holds finitely many names.
        loop {
            let candidate = format!("{stem} ({number}){extension}");
            *number += 1;
            if self.taken.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

/// XML 1.0 §2.11 end-of-line normalisation. Translates the two-byte
/// sequence `\r\n` and any standalone `\r` (not followed by `\n`) to
/// a single `\n`. All other characters pass through unchanged.
pub(crate) fn normalise_xml_line_endings(s: String) -> String {
    if !s.contains('\r') {
        return s;
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_was_cr = false;
    for c in s.chars() {
        match c {
            '\r' => {
                out.push('\n');
                prev_was_cr = true;
            }
            '\n' if prev_was_cr => {
                // Collapse `\r\n` — `\n` already pushed when we saw `\r`.
                prev_was_cr = false;
            }
            _ => {
                out.push(c);
                prev_was_cr = false;
            }
        }
    }
    out
}

/// Split a raw `<Tags>` string into individual tag values.
///
/// KeePass writers are inconsistent: the reference KeePass 2.x source
/// uses `;` as the canonical separator, but some clients (KeePassXC
/// among them) emit `,`. We accept either interchangeably. Empty and
/// whitespace-only segments are dropped; surrounding whitespace on each
/// tag is trimmed.
pub(crate) fn parse_tags(raw: &str) -> Vec<String> {
    raw.split([';', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

// ---------------------------------------------------------------------------
// UnknownElement
// ---------------------------------------------------------------------------

/// An XML subtree the decoder didn't recognise, preserved verbatim so
/// writers from the future (new KeePass fields, vendor extensions)
/// don't have their additions silently stripped on read → save.
///
/// The payload is a pre-serialised XML fragment starting with the
/// element's opening tag and ending with its matching close — ready to
/// splice into the output stream. Byte-exact preservation is **not**
/// promised: the fragment was re-emitted by `quick-xml` on parse, so
/// attribute ordering, insignificant whitespace, and empty-element
/// shorthand (`<Foo/>` vs `<Foo></Foo>`) may differ from the source.
/// Structural (parse-back) equality is what round-trips.
///
/// The encoder emits captured elements at the end of the parent
/// container's canonical children — in particular, for `<Group>` this
/// is *after* the container's child `<Entry>` and nested `<Group>`
/// siblings, not interleaved among them. Original source position
/// relative to both canonical fields and structural children is not
/// preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownElement {
    /// The element's local name, extracted from the captured opening
    /// tag. Diagnostic only — the encoder does not re-derive the tag
    /// from this, it re-emits [`Self::raw_xml`] verbatim.
    pub tag: String,
    /// The element and all of its descendants, serialised as XML bytes.
    /// Self-contained: a fragment can be written to any XML sink that
    /// accepts raw bytes.
    pub raw_xml: Vec<u8>,
}

impl UnknownElement {
    /// Construct an [`UnknownElement`] from its tag name and raw XML
    /// fragment.
    ///
    /// Intended for in-memory model construction (test fixtures,
    /// format converters, downstream merge / diff crates). Newly-added
    /// fields default to whatever [`Default`] would produce; this
    /// constructor's behaviour is therefore stable across additions —
    /// the natural companion to the type's `#[non_exhaustive]` marker.
    #[must_use]
    pub fn new(tag: String, raw_xml: Vec<u8>) -> Self {
        Self { tag, raw_xml }
    }
}

// ---------------------------------------------------------------------------
// CustomDataItem
// ---------------------------------------------------------------------------

/// One item in a `<CustomData>` collection.
///
/// KeePass stores plugin-specific and client-specific settings as
/// arbitrary string key/value pairs here. The decoder preserves them
/// verbatim for round-trip — we don't know what downstream plugins
/// care about, so we don't filter.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CustomDataItem {
    /// Opaque identifier — usually a reverse-DNS-ish plugin namespace
    /// (e.g. `KPXC_DECRYPTION_TIME_PREFERENCE`).
    pub key: String,
    /// Opaque string value.
    pub value: String,
    /// `<LastModificationTime>` — when the item was last edited.
    /// KDBX4 writers set this; KDBX3 writers typically don't.
    pub last_modified: Option<DateTime<Utc>>,
}

impl CustomDataItem {
    /// Construct a [`CustomDataItem`] from its required fields.
    ///
    /// Intended for in-memory model construction (test fixtures,
    /// format converters, downstream merge / diff crates). Newly-added
    /// fields default to whatever [`Default`] would produce; this
    /// constructor's behaviour is therefore stable across additions —
    /// the natural companion to the type's `#[non_exhaustive]` marker.
    #[must_use]
    pub fn new(key: String, value: String, last_modified: Option<DateTime<Utc>>) -> Self {
        Self {
            key,
            value,
            last_modified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_free_name_is_claimed_as_it_is() {
        let mut names = UniqueNames::new(NameKind::Plain, ["B".to_owned()]);
        assert_eq!(names.claim("A"), "A");
    }

    #[test]
    fn a_taken_name_is_numbered_from_two_skipping_taken_numbers() {
        let mut names =
            UniqueNames::new(NameKind::Plain, ["A", "A (2)", "A (4)"].map(str::to_owned));
        assert_eq!(names.claim("A"), "A (3)");
        assert_eq!(names.claim("A"), "A (5)");
        assert_eq!(names.claim("A (2)"), "A (2) (2)");
        let mut names = UniqueNames::new(NameKind::Plain, []);
        assert_eq!(names.claim("A"), "A");
        assert_eq!(names.claim("A"), "A (2)");
        assert_eq!(names.claim("a.txt"), "a.txt");
        assert_eq!(names.claim("a.txt"), "a.txt (2)");
    }

    #[test]
    fn a_taken_file_name_is_numbered_before_its_extension() {
        let mut names = UniqueNames::new(NameKind::FileName, ["a (2).txt".to_owned()]);
        for (name, claimed) in [
            ("a.txt", "a.txt"),
            ("a.txt", "a (3).txt"),
            ("a.tar.gz", "a.tar.gz"),
            ("a.tar.gz", "a.tar (2).gz"),
            ("README", "README"),
            ("README", "README (2)"),
            (".profile", ".profile"),
            (".profile", ".profile (2)"),
        ] {
            assert_eq!(names.claim(name), claimed);
        }
    }
}
