//! Content hashing for entry-level LCA matching.
//!
//! [`entry_content_hash`] produces a SHA-256 over a canonical,
//! length-prefixed bytestream of an entry's standard fields plus its
//! sorted custom fields. The hash is used by the history-LCA walker to
//! disambiguate two history records that share a `last_modification_time`
//! — see [`crate::entry_merge`].
//!
//! Stability contract: the hash is a persisted format. History
//! tombstones ([`crate::HistoryTombstone`]) store it in the file and
//! match records against it on every later merge, on every device and
//! version that reads the file. So any change to what it covers or how
//! the bytes are laid out silently stops every existing tombstone from
//! matching, and the records they deleted come back. Such a change needs
//! a new tombstone key suffix (the `.v1` in
//! [`crate::TOMBSTONE_CUSTOM_DATA_KEY`]) and a reader for the old one;
//! `pinned_known_answer` fails if the hash changes. The hash is this
//! crate's own: other KeePass implementations don't compute it.
//!
//! Scope (slice B5 expanded; see `internal design notes`):
//!
//! - Standard string fields (`Title`, `UserName`, `Password`, `URL`,
//!   `Notes`) hashed by their canonical KDBX names with
//!   `protected = 0`.
//! - Custom fields hashed in stable-sort order by `key`. Duplicate
//!   keys (illegal per KDBX, but the upstream model does not enforce
//!   uniqueness) hash in encounter order; the merge crate does not
//!   normalise.
//! - **Attachments**: hashed in stable-sort order by name. Each
//!   attachment contributes `(name, sha256(payload), protected_flag)`.
//!   Duplicate names use first occurrence (matching the classifier's
//!   convention). Out-of-bounds `ref_id` values are skipped (also
//!   matching the classifier's posture — corrupt refs don't fail the
//!   hash, they just don't contribute).
//! - **Tags**: alphabetised list contributes as one length-prefixed
//!   block. KDBX writers don't normalise tag order on disk; sorting
//!   makes the hash invariant under writer order.
//!
//! Still excluded:
//!
//! - **Icon** (`icon_id`, `custom_icon_uuid`) — deliberately *not*
//!   part of content identity. An entry's icon is routinely set
//!   *without* a history snapshot: favicon assignment is a bare
//!   field write (no `<History>` push), and that's the ecosystem
//!   norm — other KDBX clients set the icon the same way, outside
//!   the editor's history-creating update bracket. Including the
//!   icon here meant an icon-bearing *current* entry could never
//!   match its own icon-less history ancestor, breaking LCA
//!   discovery and parking spurious whole-entry conflicts after a
//!   favicon landed. The icon is still merged — `classify_icon`
//!   reads `custom_icon_uuid` directly and 3-ways it against the
//!   (now-discoverable) ancestor, so genuine icon divergence still
//!   surfaces — it just isn't a *version-identity* component.
//! - Pure ride-along, not surfaced in any conflict UI: `auto_type`,
//!   `unknown_xml`, and timestamps (the `mtime` half of the LCA key
//!   is matched separately).

use keepass_core::model::{Binary, Entry};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq, ConstantTimeGreater};

use crate::field_access::{STANDARD_FIELDS, standard_value};

/// Domain tags written into the hasher before each section so that
/// the byte streams for attachments / icon / tags can't collide with
/// the field stream by accident. Single bytes are enough — there are
/// only a handful of sections.
const SECTION_FIELDS: u8 = 0x01;
const SECTION_ATTACHMENTS: u8 = 0x02;
// 0x03 was the icon section; icon is no longer part of content
// identity (see module docs), so the marker is retired.
const SECTION_TAGS: u8 = 0x04;

/// Hash an entry's content for LCA matching. See module docs for scope.
///
/// `binaries` is the binary pool of the vault the entry came from —
/// used to dereference `Attachment::ref_id` into the SHA-256 of the
/// payload. Pass `&local.binaries` for local-side entries (current
/// and history) and `&remote.binaries` for remote-side entries; the
/// LCA walker handles the per-side dispatch.
pub(crate) fn entry_content_hash(entry: &Entry, binaries: &[Binary]) -> [u8; 32] {
    content_hash(entry, binaries, |binary| binary.protected)
}

/// [`entry_content_hash`] as it would be if every attachment of the entry
/// had `protected` for its flag. The flag says how a file stores the bytes,
/// and another app may not keep it, so the same version can have been hashed
/// with either; see [`crate::tombstone::TombstoneSet::naming`].
pub(crate) fn entry_content_hash_with_attachments_protected(
    entry: &Entry,
    binaries: &[Binary],
    protected: bool,
) -> [u8; 32] {
    content_hash(entry, binaries, |_| protected)
}

fn content_hash(
    entry: &Entry,
    binaries: &[Binary],
    attachment_protected: impl Fn(&Binary) -> bool,
) -> [u8; 32] {
    let mut hasher = Sha256::new();

    // Section 1: fields (standard + custom).
    hasher.update([SECTION_FIELDS]);
    let standard = STANDARD_FIELDS
        .iter()
        .map(|name| (*name, standard_value(entry, name), false));
    let custom = entry
        .custom_fields
        .iter()
        .map(|f| (f.key.as_str(), f.value.as_str(), f.protected));
    let mut fields: Vec<(&str, &str, bool)> = standard.chain(custom).collect();
    fields.sort_by(|a, b| a.0.cmp(b.0));
    for (key, value, protected) in fields {
        write_len_prefixed(&mut hasher, key.as_bytes());
        write_len_prefixed(&mut hasher, value.as_bytes());
        hasher.update([u8::from(protected)]);
    }

    // Section 2: attachments. First occurrence per name wins (matches
    // the classifier's dedup); out-of-bounds ref_ids are skipped.
    hasher.update([SECTION_ATTACHMENTS]);
    let mut atts: Vec<(&str, [u8; 32], bool)> = Vec::with_capacity(entry.attachments.len());
    let mut seen_names: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for att in &entry.attachments {
        if !seen_names.insert(att.name.as_str()) {
            continue;
        }
        let Some(bin) = binaries.get(att.ref_id as usize) else {
            // Corrupt ref — skip; the classifier treats it as absent
            // on this side, so the hash should too.
            continue;
        };
        let mut bh = Sha256::new();
        bh.update(&bin.data);
        let sha: [u8; 32] = bh.finalize().into();
        atts.push((att.name.as_str(), sha, attachment_protected(bin)));
    }
    atts.sort_by(|a, b| a.0.cmp(b.0));
    for (name, sha, protected) in atts {
        write_len_prefixed(&mut hasher, name.as_bytes());
        hasher.update(sha);
        hasher.update([u8::from(protected)]);
    }

    // (Icon is intentionally absent — it is a merged property, not a
    // content-identity component; see module docs and `classify_icon`.)

    // Section 4: tags, alphabetised so writer order doesn't change
    // the hash.
    hasher.update([SECTION_TAGS]);
    let mut sorted_tags: Vec<&str> = entry.tags.iter().map(String::as_str).collect();
    sorted_tags.sort_unstable();
    for tag in sorted_tags {
        write_len_prefixed(&mut hasher, tag.as_bytes());
    }

    hasher.finalize().into()
}

/// Length-prefix and write a byte slice into the hasher. Length goes in
/// as `u32` little-endian; we `debug_assert!` it fits — a single field
/// over 4 GiB is implausible for a password-manager record but the
/// assertion costs nothing and surfaces the bug if `value` ever holds
/// something it shouldn't.
pub(crate) fn write_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    debug_assert!(
        u32::try_from(bytes.len()).is_ok(),
        "field bytes exceed u32::MAX — refusing to truncate length prefix",
    );
    #[allow(clippy::cast_possible_truncation)]
    let len = bytes.len() as u32;
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

/// SHA-256 a byte slice into a fixed 32-byte digest. Shared one-shot
/// helper for the merge paths that hash attachment payloads for
/// content identity / pool dedup.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

/// Constant-time lexicographic `a < b` of two SHA-256 digests, for
/// a deterministic tie-break on content hashes. Visits every byte whatever
/// the inputs. (They aren't secret in this crate; see AGENTS.md.)
pub(crate) fn ct_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut lt = Choice::from(0);
    let mut decided = Choice::from(0);
    for (x, y) in a.iter().zip(b) {
        lt |= !decided & y.ct_gt(x);
        decided |= !x.ct_eq(y);
    }
    lt.into()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::{ct_lt, entry_content_hash};
    use keepass_core::model::{Attachment, Binary, CustomField, Entry, EntryId};
    use uuid::Uuid;

    fn entry() -> Entry {
        Entry::empty(EntryId(Uuid::nil()))
    }

    fn no_binaries() -> Vec<Binary> {
        Vec::new()
    }

    fn hex(hash: &[u8; 32]) -> String {
        hash.iter().fold(String::new(), |mut hex, b| {
            // Writing to a String can't fail.
            let _ = write!(hex, "{b:02x}");
            hex
        })
    }

    /// The hash of one entry touching every part it covers, pinned. The
    /// hash is persisted in history tombstones, so it must never change
    /// under the same tombstone key (see the module's stability contract).
    #[test]
    fn pinned_known_answer() {
        let mut e = entry();
        e.title = "Title".into();
        e.username = "user".into();
        e.password = "pass".into();
        e.url = "https://example.com".into();
        e.notes = "line 1\nline 2".into();
        e.custom_fields = vec![
            CustomField::new("Zed", "z", false),
            CustomField::new("Alpha", "a", true),
        ];
        e.tags = vec!["work".into(), "bank".into()];
        e.attachments = vec![Attachment::new("b.txt", 1), Attachment::new("a.txt", 0)];
        let bins = vec![
            Binary::new(b"first".to_vec(), false),
            Binary::new(b"second".to_vec(), true),
        ];
        let hex = hex(&entry_content_hash(&e, &bins));
        assert_eq!(
            hex,
            "ffa46b890924e80cdc8c9bc5a26e17647f00309c2f22e7d0ba9c8b2eebbdce8c"
        );
    }

    /// The hash of an entry with the cases the hash settles by rule,
    /// pinned: two attachments with one name (the first counts), an
    /// attachment whose ref addresses no binary (skipped) and two custom
    /// fields with one key (both count, in order).
    #[test]
    fn pinned_known_answer_for_repeated_names_and_a_missing_binary() {
        let mut e = entry();
        e.title = "Title".into();
        e.custom_fields = vec![
            CustomField::new("Key", "second", false),
            CustomField::new("Key", "first", false),
        ];
        e.attachments = vec![
            Attachment::new("a.txt", 0),
            Attachment::new("a.txt", 1),
            Attachment::new("missing.txt", 7),
        ];
        let bins = vec![
            Binary::new(b"first".to_vec(), false),
            Binary::new(b"second".to_vec(), false),
        ];
        let hex = hex(&entry_content_hash(&e, &bins));
        assert_eq!(
            hex,
            "def5b35d3cdaa56e9b7d4ee667a9ea3a84286db05ab195717a19322d0016d795"
        );
    }

    #[test]
    fn reflexive() {
        let mut e = entry();
        e.title = "Hello".into();
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&e, &bins), entry_content_hash(&e, &bins));
    }

    #[test]
    fn custom_field_order_does_not_matter() {
        let mut a = entry();
        a.custom_fields = vec![
            CustomField::new("alpha", "1", false),
            CustomField::new("beta", "2", true),
        ];
        let mut b = entry();
        b.custom_fields = vec![
            CustomField::new("beta", "2", true),
            CustomField::new("alpha", "1", false),
        ];
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn protected_flag_changes_hash() {
        let mut a = entry();
        a.custom_fields = vec![CustomField::new("x", "v", false)];
        let mut b = a.clone();
        b.custom_fields[0].protected = true;
        let bins = no_binaries();
        assert_ne!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn standard_field_change_changes_hash() {
        let a = entry();
        let mut b = entry();
        b.title = "different".into();
        let bins = no_binaries();
        assert_ne!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    // ----- Slice B5: tags, attachments, icon now hashed -----

    #[test]
    fn tags_change_hash() {
        let a = entry();
        let mut b = entry();
        b.tags = vec!["work".into(), "important".into()];
        let bins = no_binaries();
        assert_ne!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn tag_order_does_not_matter() {
        let mut a = entry();
        a.tags = vec!["alpha".into(), "beta".into(), "gamma".into()];
        let mut b = entry();
        b.tags = vec!["gamma".into(), "alpha".into(), "beta".into()];
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn attachment_payload_change_changes_hash() {
        let mut a = entry();
        a.attachments = vec![Attachment::new("note.txt", 0)];
        let bins_a = vec![Binary::new(b"v1".to_vec(), false)];

        let mut b = entry();
        b.attachments = vec![Attachment::new("note.txt", 0)];
        let bins_b = vec![Binary::new(b"v2".to_vec(), false)];

        assert_ne!(
            entry_content_hash(&a, &bins_a),
            entry_content_hash(&b, &bins_b),
        );
    }

    #[test]
    fn attachment_name_change_changes_hash() {
        let mut a = entry();
        a.attachments = vec![Attachment::new("a.txt", 0)];
        let mut b = entry();
        b.attachments = vec![Attachment::new("b.txt", 0)];
        let bins = vec![Binary::new(b"same".to_vec(), false)];
        assert_ne!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn attachment_order_does_not_matter() {
        let mut a = entry();
        a.attachments = vec![Attachment::new("a.txt", 0), Attachment::new("b.txt", 1)];
        let mut b = entry();
        b.attachments = vec![Attachment::new("b.txt", 1), Attachment::new("a.txt", 0)];
        let bins = vec![
            Binary::new(b"contents-a".to_vec(), false),
            Binary::new(b"contents-b".to_vec(), false),
        ];
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn attachment_protected_flag_changes_hash() {
        let mut a = entry();
        a.attachments = vec![Attachment::new("x", 0)];
        let mut b = entry();
        b.attachments = vec![Attachment::new("x", 0)];
        let bins_a = vec![Binary::new(b"same".to_vec(), false)];
        let bins_b = vec![Binary::new(b"same".to_vec(), true)];
        assert_ne!(
            entry_content_hash(&a, &bins_a),
            entry_content_hash(&b, &bins_b),
        );
    }

    #[test]
    fn out_of_bounds_attachment_ref_is_skipped() {
        // Matches the classifier's posture: corrupt ref doesn't fail
        // the hash, it just doesn't contribute. The skipped entry
        // hashes the same as an entry that doesn't have that
        // attachment at all.
        let mut a = entry();
        a.attachments = vec![Attachment::new("ghost", 99)];
        let b = entry();
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn icon_id_change_does_not_affect_hash() {
        // Icon is a merged property, not content identity: an icon-less
        // history ancestor must still match its icon-bearing current
        // entry so the LCA walker can find it. `classify_icon` handles
        // icon divergence separately.
        let a = entry();
        let mut b = entry();
        b.icon_id = 42;
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn custom_icon_uuid_change_does_not_affect_hash() {
        // A freshly-assigned favicon (custom_icon_uuid set on current,
        // absent on the history ancestor) must not break content-hash
        // equality — that was the spurious-conflict cascade this fix
        // closes. See module docs.
        let a = entry();
        let mut b = entry();
        b.custom_icon_uuid = Some(Uuid::from_u128(0xabcd_ef01));
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn auto_type_change_does_not_affect_hash() {
        // Confirms `auto_type` stays ride-along.
        let a = entry();
        let mut b = entry();
        b.auto_type.enabled = !a.auto_type.enabled;
        let bins = no_binaries();
        assert_eq!(entry_content_hash(&a, &bins), entry_content_hash(&b, &bins));
    }

    #[test]
    fn ct_lt_matches_lexicographic_order() {
        let mut lo = [7u8; 32];
        let mut hi = [7u8; 32];
        lo[31] = 1;
        hi[31] = 2;
        assert!(ct_lt(&lo, &hi));
        assert!(!ct_lt(&hi, &lo));
        assert!(!ct_lt(&lo, &lo));
        // The first differing byte decides, whatever follows it.
        let mut first = [0u8; 32];
        let mut second = [255u8; 32];
        first[0] = 2;
        second[0] = 1;
        assert!(ct_lt(&second, &first));
        assert!(!ct_lt(&first, &second));
    }
}
