//! [`EntryEditor`] for [`crate::kdbx::Kdbx::edit_entry`].
//!
//! The editor is handed to the caller's closure inside `edit_entry`
//! and exposes *only* the fields the caller may legitimately change.
//! Fields the library owns — `id`, `history`, `times`,
//! `previous_parent_group` — are not reachable through this type.
//! Bookkeeping (history snapshot, `last_modification_time` stamp)
//! runs automatically in `edit_entry` after the closure returns.
//!
//! Slice 4 (the design notes §"Slicing plan") shipped the five canonical
//! string fields. Slice 5 extends the editor to cover custom fields
//! (with [`CustomFieldValue`] for protected/plain routing), tags,
//! foreground / background colour, override URL, custom icon UUID,
//! quality-check flag, expiry, and auto-type. Attachments land in
//! slice 6.

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

use super::{AutoType, Binary, CustomDataItem, CustomField, Entry, clamp_to_kdbx_range};

/// Attach intents staged inside an `edit_entry` closure that
/// [`crate::kdbx::Kdbx::edit_entry`] applies to the shared
/// [`crate::model::Vault::binaries`] pool once the closure
/// returns.
///
/// Detaches don't appear here because they only touch
/// [`Entry::attachments`] and so can run in-place inside the editor;
/// the pool's garbage collection runs once at the end of
/// `edit_entry` regardless.
#[derive(Debug, Default)]
pub(crate) struct PendingBinaryOps {
    pub attaches: Vec<PendingAttach>,
}

/// One staged `attach` from inside an `edit_entry` closure.
#[derive(Debug)]
pub(crate) struct PendingAttach {
    pub name: String,
    pub data: Vec<u8>,
    pub protected: bool,
}

/// Value supplied to [`EntryEditor::set_custom_field`].
///
/// Routes [`CustomField::protected`]: a [`Self::Plain`] payload writes
/// a public custom field; a [`Self::Protected`] payload takes a
/// [`SecretString`] so the secret cannot accidentally leak through a
/// `String` clone or `Debug` print, and the resulting [`CustomField`]
/// is flagged for inner-stream encryption at save time.
#[derive(Debug)]
#[non_exhaustive]
pub enum CustomFieldValue {
    /// Public value — written `<Value>...</Value>` with no
    /// `Protected` attribute.
    Plain(String),
    /// Protected value — written `<Value Protected="True">...</Value>`,
    /// XOR-encoded against the inner-stream cipher.
    Protected(SecretString),
}

/// Scoped mutable view of an [`Entry`] inside
/// [`crate::kdbx::Kdbx::edit_entry`].
///
/// `#[non_exhaustive]` so new setter methods can be added in later
/// slices without a semver break for downstream callers who use the
/// editor through its methods (which every caller does — the struct
/// has no public fields).
#[derive(Debug)]
#[non_exhaustive]
pub struct EntryEditor<'a> {
    inner: &'a mut Entry,
    /// Attach intents staged for the `Kdbx::edit_entry` post-pass.
    /// Detaches don't go here — they touch only
    /// [`Entry::attachments`] and run in-place inside `detach`.
    binary_ops: PendingBinaryOps,
    /// Read-only view of the vault's binary pool. Surfaced via
    /// [`Self::binaries`] so callers performing advanced operations
    /// (e.g., content-hashing a history record before deleting it)
    /// can access the pool the entry's attachment `ref_id`s point at.
    binaries: &'a [Binary],
}

impl<'a> EntryEditor<'a> {
    /// Crate-internal constructor. Called by
    /// [`crate::kdbx::Kdbx::edit_entry`] with a `&mut Entry` freshly
    /// looked up under the target id, plus a read-only borrow of the
    /// vault's binary pool for advanced callers that need it.
    pub(crate) fn new(inner: &'a mut Entry, binaries: &'a [Binary]) -> Self {
        Self {
            inner,
            binary_ops: PendingBinaryOps::default(),
            binaries,
        }
    }

    /// Crate-internal accessor: pull the staged attach intents out of
    /// the editor so `Kdbx::edit_entry` can apply them with full
    /// vault access once the closure returns.
    pub(crate) fn take_pending_binary_ops(&mut self) -> PendingBinaryOps {
        std::mem::take(&mut self.binary_ops)
    }

    // -----------------------------------------------------------------
    // Canonical string fields
    // -----------------------------------------------------------------

    /// Set the entry's title.
    pub fn set_title(&mut self, title: impl Into<String>) {
        self.inner.title = title.into();
    }

    /// Set the entry's username.
    pub fn set_username(&mut self, username: impl Into<String>) {
        self.inner.username = username.into();
    }

    /// Set the entry's password. Takes a [`SecretString`] so the
    /// caller's copy is moved into the editor, not cloned — see the
    /// parallel note on [`crate::model::NewEntry::password`].
    //
    // `needless_pass_by_value` would have us take `&SecretString`,
    // but the move is a load-bearing part of the API contract per
    // the design notes §"Secret hygiene at the boundary".
    #[allow(clippy::needless_pass_by_value)]
    pub fn set_password(&mut self, password: SecretString) {
        password
            .expose_secret()
            .clone_into(&mut self.inner.password);
    }

    /// Set the entry's URL.
    pub fn set_url(&mut self, url: impl Into<String>) {
        self.inner.url = url.into();
    }

    /// Set the entry's notes.
    pub fn set_notes(&mut self, notes: impl Into<String>) {
        self.inner.notes = notes.into();
    }

    // -----------------------------------------------------------------
    // Tags
    // -----------------------------------------------------------------

    /// Replace the tag list.
    pub fn set_tags(&mut self, tags: Vec<String>) {
        self.inner.tags = tags;
    }

    /// Append a tag. Idempotent — adding a tag that already exists is
    /// a no-op so the encoder never emits a `<Tags>` value with
    /// duplicate segments.
    pub fn add_tag(&mut self, tag: impl Into<String>) {
        let tag = tag.into();
        if !self.inner.tags.iter().any(|t| t == &tag) {
            self.inner.tags.push(tag);
        }
    }

    /// Remove a tag by exact match. Returns `true` if a tag was
    /// removed, `false` if it was not present.
    pub fn remove_tag(&mut self, tag: &str) -> bool {
        let before = self.inner.tags.len();
        self.inner.tags.retain(|t| t != tag);
        self.inner.tags.len() != before
    }

    // -----------------------------------------------------------------
    // Custom fields
    // -----------------------------------------------------------------

    /// Set (or insert) a custom field by key.
    ///
    /// If a field with the same key already exists its value and
    /// `protected` flag are overwritten in place — preserving its
    /// position in the entry's custom-field list. Otherwise the new
    /// field is appended.
    ///
    /// Routes the secret-bearing variant of [`CustomFieldValue`] so
    /// protected payloads cross the API boundary as [`SecretString`].
    pub fn set_custom_field(&mut self, key: impl Into<String>, value: CustomFieldValue) {
        let key = key.into();
        let (text, protected) = match value {
            CustomFieldValue::Plain(s) => (s, false),
            CustomFieldValue::Protected(s) => (s.expose_secret().to_owned(), true),
        };
        if let Some(existing) = self.inner.custom_fields.iter_mut().find(|c| c.key == key) {
            existing.value = text;
            existing.protected = protected;
        } else {
            self.inner.custom_fields.push(CustomField {
                key,
                value: text,
                protected,
            });
        }
    }

    /// Remove a custom field by key. Returns `true` if a field was
    /// removed, `false` if no field with that key existed.
    pub fn remove_custom_field(&mut self, key: &str) -> bool {
        let before = self.inner.custom_fields.len();
        self.inner.custom_fields.retain(|c| c.key != key);
        self.inner.custom_fields.len() != before
    }

    // -----------------------------------------------------------------
    // Decorative / behavioural fields
    // -----------------------------------------------------------------

    /// Set the entry's foreground colour as a hex `"#RRGGBB"` string.
    /// Pass an empty string to clear the per-entry colour and inherit
    /// the client default.
    pub fn set_foreground_color(&mut self, hex: impl Into<String>) {
        self.inner.foreground_color = hex.into();
    }

    /// Set the entry's background (row) colour. Same shape as
    /// [`Self::set_foreground_color`].
    pub fn set_background_color(&mut self, hex: impl Into<String>) {
        self.inner.background_color = hex.into();
    }

    /// Set the per-entry URL-scheme override. Empty string clears it
    /// and the entry's `URL` opens via the client's default handler.
    pub fn set_override_url(&mut self, url: impl Into<String>) {
        self.inner.override_url = url.into();
    }

    /// Point the entry at a custom icon from
    /// [`crate::model::Meta::custom_icons`], or pass `None` to fall
    /// back to one of the built-in icons.
    pub fn set_custom_icon(&mut self, icon: Option<Uuid>) {
        self.inner.custom_icon_uuid = icon;
    }

    /// Set the entry's built-in icon index (`<IconID>` — 0..=68 in
    /// KeePass 2.x, where 0 is the "Key" default). Independent of
    /// [`Self::set_custom_icon`]; when both are set, most KeePass
    /// clients prefer the custom icon and the built-in index is kept
    /// as a fallback for clients that only render by id. The library
    /// does not range-check — writers have been observed to emit
    /// values outside the documented 0..=68 range, and surfacing
    /// those unchanged is the correct round-trip behaviour.
    pub fn set_icon_id(&mut self, id: u32) {
        self.inner.icon_id = id;
    }

    /// Toggle whether this entry's password participates in the host
    /// client's password-quality audit. Defaults to `true`; opt out
    /// for PINs, recovery codes, and other strings where a strength
    /// meter doesn't apply.
    pub fn set_quality_check(&mut self, enabled: bool) {
        self.inner.quality_check = enabled;
    }

    /// Set the entry's `<LastAccessTime>` explicitly.
    ///
    /// `Some(at)` writes the timestamp; `None` clears the field
    /// entirely — the Keys-app "clear last-access" button path. The
    /// library does **not** auto-stamp `last_access_time` from any
    /// other operation: `edit_entry`, `move_entry`, etc. leave it
    /// untouched. Explicit stamping from a read-touch goes through
    /// [`crate::kdbx::Kdbx::touch_entry`] instead.
    ///
    /// FFI clock-ownership rule A: the library owns every `*.times.*`
    /// stamp, but the corollary is that different stamps fire under
    /// different operations — reading an entry isn't a touch.
    ///
    /// A time outside the range a KDBX file can hold is moved to its
    /// nearest end ([`clamp_to_kdbx_range`]).
    pub fn set_last_access_time(&mut self, at: Option<DateTime<Utc>>) {
        self.inner.times.last_access_time = at.map(clamp_to_kdbx_range);
    }

    /// Set the entry's expiry. `Some(at)` enables expiry and stamps
    /// the deadline; `None` disables expiry entirely (clearing both
    /// the `Expires` flag and the stored `ExpiryTime`). A deadline outside
    /// the range a KDBX file can hold is moved to its nearest end
    /// ([`clamp_to_kdbx_range`]).
    pub fn set_expiry(&mut self, at: Option<DateTime<Utc>>) {
        if let Some(t) = at {
            self.inner.times.expires = true;
            self.inner.times.expiry_time = Some(clamp_to_kdbx_range(t));
        } else {
            self.inner.times.expires = false;
            self.inner.times.expiry_time = None;
        }
    }

    /// Replace the entry's [`AutoType`] configuration outright.
    pub fn set_auto_type(&mut self, auto_type: AutoType) {
        self.inner.auto_type = auto_type;
    }

    // -----------------------------------------------------------------
    // History management
    // -----------------------------------------------------------------

    /// Remove the history entry at `index` (0-based, oldest-first).
    ///
    /// Returns `true` if an entry was removed, `false` if `index` was
    /// out of range (which is *not* an error — UIs that let a user
    /// click "delete this revision" may race against concurrent edits,
    /// and surfacing that as `bool` is less friction than forcing the
    /// host to call another API to check the length first).
    ///
    /// The outer [`crate::kdbx::Kdbx::edit_entry`] still stamps
    /// `last_modification_time` and applies the caller's
    /// [`crate::model::HistoryPolicy`] to push a snapshot of the
    /// pre-edit state. Hosts deleting a single history entry typically
    /// pass [`crate::model::HistoryPolicy::NoSnapshot`] — snapshotting
    /// before deleting a snapshot would be counterproductive — but
    /// the library doesn't enforce that.
    pub fn remove_history_at(&mut self, index: usize) -> bool {
        if index >= self.inner.history.len() {
            return false;
        }
        self.inner.history.remove(index);
        true
    }

    /// Remove every history entry. Returns how many were dropped, so
    /// callers that want to report "cleared N revisions" don't have
    /// to read the length first.
    ///
    /// Same `HistoryPolicy` consideration as [`Self::remove_history_at`]:
    /// `NoSnapshot` is almost always what the host wants here.
    pub fn clear_history(&mut self) -> usize {
        let n = self.inner.history.len();
        self.inner.history.clear();
        n
    }

    /// Read-only access to the history list. Useful when a caller
    /// needs to inspect a snapshot's content before deciding whether
    /// to remove it (e.g. tombstone-aware history pruning that
    /// computes the snapshot's content hash before deletion).
    #[must_use]
    pub fn history(&self) -> &[Entry] {
        &self.inner.history
    }

    // -----------------------------------------------------------------
    // Custom data — opaque plugin / extension namespace.
    // -----------------------------------------------------------------

    /// Mutable access to the entry's `<CustomData>` collection. This
    /// is the KDBX 4 extension namespace plugins write app-specific
    /// data to (the canonical example: `KPXC_DECRYPTION_TIME_PREFERENCE`).
    ///
    /// Surfaced for callers that need to read or write extension
    /// keys — most notably the `keepass-merge` tombstone mechanism
    /// (`keys.history_tombstones.v1`). Standard-field setters above
    /// remain the right choice for everything the type system knows
    /// about; this accessor is for keys the library doesn't model
    /// directly.
    pub fn custom_data_mut(&mut self) -> &mut Vec<CustomDataItem> {
        &mut self.inner.custom_data
    }

    // -----------------------------------------------------------------
    // Vault-pool view for advanced callers.
    // -----------------------------------------------------------------

    /// Read-only view of the vault's binary pool. Surfaced so callers
    /// that need to hash a history record (or any other entry-rooted
    /// content) can dereference its attachment `ref_id`s. The pool is
    /// the same one `Kdbx::edit_entry` consults when applying the
    /// staged attach intents on closure return.
    #[must_use]
    pub fn binaries(&self) -> &[Binary] {
        self.binaries
    }

    /// Direct mutable access to the underlying [`Entry`].
    ///
    /// This is an **advanced-use accessor** — the type-specific
    /// setters above are preferred for any field they model. Direct
    /// access is here for cross-crate helpers that operate on whole
    /// entries (e.g.
    /// `keepass_merge::add_history_tombstone`) and can't be
    /// expressed in terms of individual setter calls without lots of
    /// awkward field-splitting.
    ///
    /// Mutating `times.last_modification_time` here is **not**
    /// useful: `Kdbx::edit_entry` overwrites it after the closure
    /// returns. Mutating `id` or `previous_parent_group` is unsound
    /// — both are vault-tree invariants the editor pattern was
    /// designed to protect. Don't.
    pub fn entry_mut(&mut self) -> &mut Entry {
        self.inner
    }

    // -----------------------------------------------------------------
    // Attachments
    // -----------------------------------------------------------------

    /// Stage a new attachment for this entry.
    ///
    /// The bytes are deduplicated against
    /// [`crate::model::Vault::binaries`] when `edit_entry` applies
    /// the staged ops: if the pool already holds a binary with
    /// identical content **and** the same `protected` flag, the
    /// existing pool entry is reused; otherwise a new pool entry is
    /// appended. The dedup key is the SHA-256 of the payload paired
    /// with the `protected` flag — content hash (rather than UUID)
    /// is the right key because KeePass writers themselves coalesce
    /// identical payloads across entries at save time, and a
    /// UUID-keyed dedup would silently produce duplicate pool
    /// entries the first time the same bytes are attached from two
    /// different sources.
    //
    // Pool insertion and refcounted GC happen in `Kdbx::edit_entry`
    // after the closure returns — the editor only sees `&mut Entry`
    // and so cannot touch `vault.binaries` directly.
    pub fn attach(&mut self, name: impl Into<String>, data: Vec<u8>, protected: bool) {
        self.binary_ops.attaches.push(PendingAttach {
            name: name.into(),
            data,
            protected,
        });
    }

    /// Remove an attachment from this entry by filename. Returns
    /// `true` if a matching attachment was removed, `false` if none
    /// existed.
    ///
    /// The pool entry the detached attachment pointed at is **not**
    /// removed by this call alone: pool garbage-collection runs once
    /// at the end of `edit_entry` and only drops a binary when the
    /// last reference (in any entry, this one or another) is gone.
    /// A binary shared with another entry therefore survives a
    /// detach here.
    pub fn detach(&mut self, name: &str) -> bool {
        let before = self.inner.attachments.len();
        self.inner.attachments.retain(|a| a.name != name);
        self.inner.attachments.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Attachment, AutoType, AutoTypeAssociation, EntryId, Timestamps};
    use uuid::Uuid;

    fn fresh_entry() -> Entry {
        Entry {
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
            custom_data: Vec::new(),
            quality_check: true,
            previous_parent_group: None,
            auto_type: AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        }
    }

    #[test]
    fn canonical_setters_assign_fields() {
        let mut e = fresh_entry();
        {
            let mut editor = EntryEditor::new(&mut e, &[]);
            editor.set_title("Gmail");
            editor.set_username("alice@example.com");
            editor.set_password(SecretString::from("hunter2"));
            editor.set_url("https://mail.google.com");
            editor.set_notes("personal");
        }
        assert_eq!(e.title, "Gmail");
        assert_eq!(e.username, "alice@example.com");
        assert_eq!(e.password, "hunter2");
        assert_eq!(e.url, "https://mail.google.com");
        assert_eq!(e.notes, "personal");
    }

    #[test]
    fn tag_setters_replace_add_and_remove_with_dedup() {
        let mut e = fresh_entry();
        {
            let mut editor = EntryEditor::new(&mut e, &[]);
            editor.set_tags(vec!["a".into(), "b".into()]);
            editor.add_tag("c");
            editor.add_tag("a"); // duplicate — should be a no-op
        }
        assert_eq!(e.tags, vec!["a".to_string(), "b".into(), "c".into()]);

        {
            let mut editor = EntryEditor::new(&mut e, &[]);
            assert!(editor.remove_tag("b"));
            assert!(!editor.remove_tag("nope"));
        }
        assert_eq!(e.tags, vec!["a".to_string(), "c".into()]);
    }

    #[test]
    fn custom_field_set_inserts_then_overwrites_in_place() {
        let mut e = fresh_entry();
        {
            let mut editor = EntryEditor::new(&mut e, &[]);
            editor.set_custom_field("Recovery", CustomFieldValue::Plain("ABC".into()));
            editor.set_custom_field(
                "TOTP",
                CustomFieldValue::Protected(SecretString::from("seed")),
            );
        }
        assert_eq!(e.custom_fields.len(), 2);
        assert_eq!(e.custom_fields[0].key, "Recovery");
        assert!(!e.custom_fields[0].protected);
        assert_eq!(e.custom_fields[1].key, "TOTP");
        assert!(e.custom_fields[1].protected);
        assert_eq!(e.custom_fields[1].value, "seed");

        // Overwrite preserves position and updates flag + value.
        {
            let mut editor = EntryEditor::new(&mut e, &[]);
            editor.set_custom_field(
                "Recovery",
                CustomFieldValue::Protected(SecretString::from("XYZ")),
            );
        }
        assert_eq!(e.custom_fields.len(), 2);
        assert_eq!(e.custom_fields[0].key, "Recovery");
        assert!(e.custom_fields[0].protected);
        assert_eq!(e.custom_fields[0].value, "XYZ");
    }

    #[test]
    fn custom_field_remove_returns_whether_anything_was_dropped() {
        let mut e = fresh_entry();
        e.custom_fields.push(CustomField {
            key: "PIN".into(),
            value: "1234".into(),
            protected: false,
        });
        let mut editor = EntryEditor::new(&mut e, &[]);
        assert!(editor.remove_custom_field("PIN"));
        assert!(!editor.remove_custom_field("PIN"));
    }

    #[test]
    fn decorative_setters_assign_through() {
        let icon = Uuid::from_u128(0xDEAD_BEEF);
        let mut e = fresh_entry();
        {
            let mut editor = EntryEditor::new(&mut e, &[]);
            editor.set_foreground_color("#FF0000");
            editor.set_background_color("#00FFAA");
            editor.set_override_url("cmd://firefox %1");
            editor.set_custom_icon(Some(icon));
            editor.set_icon_id(25);
            editor.set_quality_check(false);
        }
        assert_eq!(e.foreground_color, "#FF0000");
        assert_eq!(e.background_color, "#00FFAA");
        assert_eq!(e.override_url, "cmd://firefox %1");
        assert_eq!(e.custom_icon_uuid, Some(icon));
        assert_eq!(e.icon_id, 25);
        assert!(!e.quality_check);

        // Clearing the custom icon round-trips back to None.
        EntryEditor::new(&mut e, &[]).set_custom_icon(None);
        assert_eq!(e.custom_icon_uuid, None);
    }

    #[test]
    fn set_expiry_toggles_expires_flag() {
        let mut e = fresh_entry();
        let at: DateTime<Utc> = "2030-01-02T03:04:05Z".parse().unwrap();
        EntryEditor::new(&mut e, &[]).set_expiry(Some(at));
        assert!(e.times.expires);
        assert_eq!(e.times.expiry_time, Some(at));

        EntryEditor::new(&mut e, &[]).set_expiry(None);
        assert!(!e.times.expires);
        assert_eq!(e.times.expiry_time, None);
    }

    #[test]
    fn attach_stages_pending_op_without_touching_entry() {
        let mut e = fresh_entry();
        let mut editor = EntryEditor::new(&mut e, &[]);
        editor.attach("note.txt", b"hello".to_vec(), false);
        editor.attach("secret.bin", b"shh".to_vec(), true);
        let pending = editor.take_pending_binary_ops();
        assert_eq!(pending.attaches.len(), 2);
        assert_eq!(pending.attaches[0].name, "note.txt");
        assert_eq!(pending.attaches[0].data, b"hello");
        assert!(!pending.attaches[0].protected);
        assert!(pending.attaches[1].protected);
        // attachments aren't applied to the entry until edit_entry
        // runs the post-pass.
        assert_eq!(e.attachments.len(), 0);
    }

    #[test]
    fn detach_removes_in_place_and_signals_whether_anything_was_dropped() {
        let mut e = fresh_entry();
        e.attachments.push(Attachment {
            name: "a.txt".into(),
            ref_id: 0,
        });
        e.attachments.push(Attachment {
            name: "b.txt".into(),
            ref_id: 1,
        });
        let mut editor = EntryEditor::new(&mut e, &[]);
        assert!(editor.detach("a.txt"));
        assert!(!editor.detach("a.txt"));
        assert!(editor.detach("b.txt"));
        assert_eq!(e.attachments.len(), 0);
    }

    #[test]
    fn set_auto_type_replaces_block() {
        let mut e = fresh_entry();
        let at = AutoType {
            enabled: false,
            data_transfer_obfuscation: 1,
            default_sequence: "{USERNAME}{TAB}{PASSWORD}{ENTER}".into(),
            associations: vec![AutoTypeAssociation {
                window: "Firefox - *".into(),
                keystroke_sequence: "{PASSWORD}{ENTER}".into(),
                unknown_xml: Vec::new(),
            }],
            unknown_xml: Vec::new(),
        };
        EntryEditor::new(&mut e, &[]).set_auto_type(at.clone());
        assert_eq!(e.auto_type, at);
    }

    #[test]
    fn history_accessor_exposes_existing_records_in_order() {
        let mut e = fresh_entry();
        let mut h1 = fresh_entry();
        h1.title = "old".into();
        let mut h2 = fresh_entry();
        h2.title = "newer".into();
        e.history.push(h1);
        e.history.push(h2);
        let editor = EntryEditor::new(&mut e, &[]);
        let history = editor.history();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].title, "old");
        assert_eq!(history[1].title, "newer");
    }

    #[test]
    fn custom_data_mut_round_trips_a_new_item() {
        let mut e = fresh_entry();
        let mut editor = EntryEditor::new(&mut e, &[]);
        editor.custom_data_mut().push(CustomDataItem::new(
            "test.plugin.key".to_owned(),
            "payload".to_owned(),
            None,
        ));
        assert_eq!(e.custom_data.len(), 1);
        assert_eq!(e.custom_data[0].key, "test.plugin.key");
        assert_eq!(e.custom_data[0].value, "payload");
    }

    #[test]
    fn binaries_accessor_passes_through_the_pool_view() {
        let mut e = fresh_entry();
        let pool = vec![
            Binary {
                data: b"alpha".to_vec(),
                protected: false,
            },
            Binary {
                data: b"beta".to_vec(),
                protected: true,
            },
        ];
        let editor = EntryEditor::new(&mut e, &pool);
        let view = editor.binaries();
        assert_eq!(view.len(), 2);
        assert_eq!(view[0].data, b"alpha");
        assert!(view[1].protected);
    }

    #[test]
    fn entry_mut_returns_the_same_entry_the_editor_was_constructed_with() {
        let mut e = fresh_entry();
        let original_uuid = e.id;
        let mut editor = EntryEditor::new(&mut e, &[]);
        // Modify a field via entry_mut and confirm it lands.
        editor.entry_mut().title = "via raw access".into();
        assert_eq!(e.title, "via raw access");
        // Identity preserved.
        assert_eq!(e.id, original_uuid);
    }
}
