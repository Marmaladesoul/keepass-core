//! Typed encoder: [`crate::model::Vault`] → KeePass inner XML.
//!
//! Mirrors the [`crate::xml::decoder`] layer in the other direction.
//! The encoder walks a [`Vault`] and emits a byte-for-byte legal
//! KeePass XML document that the decoder can parse back to an equal
//! [`Vault`].
//!
//! ## Scope
//!
//! This first encoder slice writes the minimum viable document:
//!
//! - `<KeePassFile>`
//!   - `<Meta>` — Generator, DatabaseName, DatabaseDescription,
//!     DefaultUserName, and the three `*Changed` timestamps.
//!   - `<Root>` — the root `<Group>` with recursive `<Group>` and
//!     `<Entry>` children.
//!     - Group: UUID, Name, Notes, Times.
//!     - Entry: UUID, Title / UserName / Password / URL / Notes
//!       as `<String>` K/V pairs, Tags, Times.
//!
//! Subsequent slices have grown coverage well past the minimum:
//! protected-value encryption, history snapshots, custom icons,
//! deleted objects, decorative entry/group fields, KDBX3 binaries
//! pool, and unknown-XML preservation are all emitted today.
//!
//! All in-model Meta children round-trip through the encoder today.
//!
//! [`decode_vault`]: crate::xml::decode_vault
//! [`decode_vault_with_cipher`]: crate::xml::decode_vault_with_cipher
//! [`Vault`]: crate::model::Vault

use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::SecondsFormat;
use quick_xml::Writer;
use quick_xml::events::{BytesEnd, BytesStart, BytesText, Event};

use super::reader::XmlError;
use crate::crypto::InnerStreamCipher;
use crate::crypto::compression::{DEFAULT_LIMIT_BYTES, compress};
use crate::format::CompressionFlags;
use crate::model::{
    AutoType, Binary, CustomDataItem, Entry, Group, KDBX_TIMESTAMP_MAX_UNIX_SECS,
    KDBX_TIMESTAMP_MIN_UNIX_SECS, MemoryProtection, Meta, UnknownElement, Vault, is_in_kdbx_range,
    is_kdbx_text, is_kdbx_text_char, kdbx_timestamp_from_unix_secs,
};

/// Encode a [`Vault`] into a byte-for-byte legal KeePass inner XML
/// document, **without** applying an inner-stream cipher.
///
/// Protected values are written as plain text — no `Protected="True"`
/// attribute, no base64-wrapped ciphertext. Useful for tests and for
/// XML that will never be decrypted (diagnostic dumps, round-trip
/// harnesses, `decode_vault` symmetry).
///
/// Real KDBX writers should use [`encode_vault_with_cipher`] with
/// the same [`InnerStreamCipher`] the outer format layer will bind
/// to the file's header.
///
/// # Errors
///
/// See [`encode_vault_with_cipher`].
pub fn encode_vault(vault: &Vault) -> Result<Vec<u8>, XmlError> {
    let mut cipher = InnerStreamCipher::None;
    encode_vault_with_cipher(vault, &mut cipher)
}

/// Encode a [`Vault`] into KeePass inner XML, encrypting every
/// protected value against the given inner-stream cipher.
///
/// The `Password` field on every [`Entry`] is always written with
/// `Protected="True"` (matching KeePass's default memory-protection
/// policy). Custom fields are protected iff
/// [`crate::model::CustomField::protected`] is `true`.
///
/// The cipher is advanced once per protected value in the exact same
/// document order the decoder consumes. Passing
/// [`InnerStreamCipher::None`] produces output whose protected values
/// are the base64 of the raw plaintext bytes — a format
/// [`crate::xml::decode_vault`] still round-trips correctly via the
/// same no-op cipher path.
///
/// # Errors
///
/// Returns [`XmlError::Unencodable`] if any timestamp in the vault lies
/// outside the range a KDBX file can hold (see
/// [`crate::model::clamp_to_kdbx_range`]), if a history snapshot carries
/// history of its own, if a custom field's key holds characters a KDBX file
/// can't, if groups nest deeper than [`crate::xml::decode_vault_with_cipher`]
/// reads (64 levels, the root included), or (KDBX3 only) if
/// [`Vault::binaries`] holds more entries than a KDBX3 pool may; and
/// [`XmlError::Malformed`]
/// if `quick_xml` refuses to write a byte (vanishingly unlikely against
/// an in-memory `Vec`).
pub fn encode_vault_with_cipher(
    vault: &Vault,
    cipher: &mut InnerStreamCipher,
) -> Result<Vec<u8>, XmlError> {
    encode_vault_inner(vault, cipher, None, None)
}

/// KDBX3-shaped encode: identical to [`encode_vault_with_cipher`] but
/// also emits `<Meta><Binaries>` carrying every entry in
/// [`Vault::binaries`].
///
/// KDBX3 has no inner header, so attachment bytes can only travel
/// inside the XML's `<Binaries>` pool. KDBX4 deliberately leaves this
/// element off — the bytes live in the inner-header binary pool there.
///
/// The attachments are written uncompressed. A save writes them as its
/// vault's compression setting says.
///
/// # Errors
///
/// See [`encode_vault_with_cipher`].
pub fn encode_vault_kdbx3_with_cipher(
    vault: &Vault,
    cipher: &mut InnerStreamCipher,
) -> Result<Vec<u8>, XmlError> {
    encode_vault_inner(vault, cipher, Some(CompressionFlags::None), None)
}

/// KDBX3-shaped encode that also embeds a fresh `<Meta><HeaderHash>`
/// element. Per the KeePass V3 spec, the inner XML carries the
/// SHA-256 of the file's outer header as a belt-and-braces integrity
/// check; classic readers verify it against the header bytes they
/// just parsed.
///
/// `header_hash_b64` must be the base64-encoded 32-byte digest,
/// computed over the signature + TLV bytes. The attachments are written
/// uncompressed, as in [`encode_vault_kdbx3_with_cipher`].
///
/// KDBX4 moves header integrity to a binary `header_hash` slot
/// outside the XML, so this entry point is KDBX3-only.
///
/// # Errors
///
/// See [`encode_vault_with_cipher`].
pub fn encode_vault_kdbx3_with_cipher_and_header_hash(
    vault: &Vault,
    cipher: &mut InnerStreamCipher,
    header_hash_b64: &str,
) -> Result<Vec<u8>, XmlError> {
    encode_vault_inner(
        vault,
        cipher,
        Some(CompressionFlags::None),
        Some(header_hash_b64),
    )
}

/// `kdbx3_pool` is how the attachments are compressed in the
/// `<Meta><Binaries>` pool KDBX3 keeps them in, or `None` to write no pool.
pub(crate) fn encode_vault_inner(
    vault: &Vault,
    cipher: &mut InnerStreamCipher,
    kdbx3_pool: Option<CompressionFlags>,
    header_hash_override: Option<&str>,
) -> Result<Vec<u8>, XmlError> {
    let mut writer = Writer::new(Cursor::new(Vec::new()));
    writer
        .write_event(Event::Decl(quick_xml::events::BytesDecl::new(
            "1.0",
            Some("UTF-8"),
            None,
        )))
        .map_err(xml_err)?;
    open(&mut writer, "KeePassFile")?;
    let pool = kdbx3_pool.map(|compression| (vault.binaries.as_slice(), compression));
    write_meta(&mut writer, &vault.meta, pool, header_hash_override)?;
    open(&mut writer, "Root")?;
    write_group(&mut writer, &vault.root, cipher, super::MAX_GROUP_DEPTH)?;
    if !vault.deleted_objects.is_empty() {
        write_deleted_objects(&mut writer, &vault.deleted_objects)?;
    }
    close(&mut writer, "Root")?;
    close(&mut writer, "KeePassFile")?;
    Ok(writer.into_inner().into_inner())
}

// ---------------------------------------------------------------------------
// Meta
// ---------------------------------------------------------------------------

fn write_meta<W: std::io::Write>(
    w: &mut Writer<W>,
    meta: &Meta,
    binaries_pool: Option<(&[Binary], CompressionFlags)>,
    header_hash_override: Option<&str>,
) -> Result<(), XmlError> {
    open(w, "Meta")?;
    write_text_element(w, "Generator", &meta.generator)?;
    // `<HeaderHash>` is a KDBX3-only spec field. Prefer the
    // freshly-computed override (passed by the V3 save path); fall
    // back to whatever the decoder stored, so a decode → encode
    // round-trip on a KDBX3 file via `encode_vault_with_cipher`
    // preserves the original hash verbatim. KDBX4 paths leave
    // `meta.header_hash` empty and pass `None`, so nothing is
    // emitted there.
    if let Some(hash) = header_hash_override {
        write_text_element(w, "HeaderHash", hash)?;
    } else if !meta.header_hash.is_empty() {
        write_text_element(w, "HeaderHash", &meta.header_hash)?;
    }
    write_optional_text_element(w, "DatabaseName", &meta.database_name)?;
    write_optional_timestamp(w, "DatabaseNameChanged", meta.database_name_changed)?;
    write_optional_text_element(w, "DatabaseDescription", &meta.database_description)?;
    write_optional_timestamp(
        w,
        "DatabaseDescriptionChanged",
        meta.database_description_changed,
    )?;
    write_optional_text_element(w, "DefaultUserName", &meta.default_username)?;
    write_optional_timestamp(w, "DefaultUserNameChanged", meta.default_username_changed)?;
    if !meta.color.is_empty() {
        write_text_element(w, "Color", &meta.color)?;
    }
    write_text_element(
        w,
        "MaintenanceHistoryDays",
        &meta.maintenance_history_days.to_string(),
    )?;
    write_text_element(
        w,
        "RecycleBinEnabled",
        if meta.recycle_bin_enabled {
            "True"
        } else {
            "False"
        },
    )?;
    if let Some(g) = meta.recycle_bin_uuid {
        write_text_element(w, "RecycleBinUUID", &uuid_to_base64(g.0))?;
    }
    write_optional_timestamp(w, "RecycleBinChanged", meta.recycle_bin_changed)?;
    write_optional_timestamp(w, "SettingsChanged", meta.settings_changed)?;
    write_optional_timestamp(w, "MasterKeyChanged", meta.master_key_changed)?;
    write_text_element(
        w,
        "MasterKeyChangeRec",
        &meta.master_key_change_rec.to_string(),
    )?;
    write_text_element(
        w,
        "MasterKeyChangeForce",
        &meta.master_key_change_force.to_string(),
    )?;
    write_text_element(w, "HistoryMaxItems", &meta.history_max_items.to_string())?;
    write_text_element(w, "HistoryMaxSize", &meta.history_max_size.to_string())?;
    write_memory_protection(w, meta.memory_protection)?;
    if !meta.custom_icons.is_empty() {
        write_custom_icons(w, &meta.custom_icons)?;
    }
    if let Some((pool, compression)) = binaries_pool {
        // Always emit `<Binaries>` on the KDBX3 path — even when the
        // pool is empty — so a freshly-created vault and a stripped
        // vault encode the same shape KeePassXC produces. Decoder
        // accepts both an absent and a present-but-empty element.
        write_binaries_pool(w, pool, compression)?;
    }
    if !meta.custom_data.is_empty() {
        write_custom_data(w, &meta.custom_data)?;
    }
    write_unknown_xml(w, &meta.unknown_xml)?;
    close(w, "Meta")
}

/// Emit the KDBX3 `<Binaries>` pool. Each entry becomes a
/// `<Binary ID="N" Compressed="True|False">base64(data)</Binary>` element,
/// indexed by its position in [`Vault::binaries`] (which is exactly
/// the `Ref` value the decoder later resolves).
///
/// Under [`CompressionFlags::Gzip`] each is gzipped, as KeePass writes
/// them, so that a vault read with compressed attachments doesn't
/// outgrow the payload limit when it is saved. One gzip can't shrink is
/// written as it is.
fn write_binaries_pool<W: std::io::Write>(
    w: &mut Writer<W>,
    pool: &[Binary],
    compression: CompressionFlags,
) -> Result<(), XmlError> {
    // A pool entry's ID is its index, and the decoder refuses an ID
    // above the cap, so a longer pool would write a file that can't be
    // reopened.
    let max_len = super::MAX_KDBX3_BINARY_POOL_ID as usize + 1;
    if pool.len() > max_len {
        return Err(XmlError::Unencodable {
            element: "Binaries",
            detail: format!(
                "{} pool entries exceed the KDBX3 maximum of {max_len}",
                pool.len()
            ),
        });
    }
    open(w, "Binaries")?;
    for (idx, bin) in pool.iter().enumerate() {
        let id = idx.to_string();
        let gzipped = gzip_if_smaller(&bin.data, compression)?;
        let mut start = BytesStart::new("Binary");
        start.push_attribute(("ID", id.as_str()));
        let compressed = if gzipped.is_some() { "True" } else { "False" };
        start.push_attribute(("Compressed", compressed));
        if bin.data.is_empty() {
            // Self-closing `<Binary ID="N" Compressed="False"/>` mirrors
            // the empty-payload shape KeePassXC emits and the decoder
            // already handles via the Event::Empty arm.
            w.write_event(Event::Empty(start)).map_err(xml_err)?;
        } else {
            w.write_event(Event::Start(start)).map_err(xml_err)?;
            let encoded = BASE64.encode(gzipped.as_deref().unwrap_or(&bin.data));
            w.write_event(Event::Text(BytesText::new(&encoded)))
                .map_err(xml_err)?;
            w.write_event(Event::End(BytesEnd::new("Binary")))
                .map_err(xml_err)?;
        }
    }
    close(w, "Binaries")
}

/// `data` gzipped, or `None` to write it as it is: `compression` is off, or
/// gzip wouldn't shrink it, or the reader wouldn't inflate that much. Written
/// as it is, that last one takes the payload over its limit, and the save is
/// refused for its size.
fn gzip_if_smaller(
    data: &[u8],
    compression: CompressionFlags,
) -> Result<Option<Vec<u8>>, XmlError> {
    if compression == CompressionFlags::None || data.len() > DEFAULT_LIMIT_BYTES {
        return Ok(None);
    }
    let gzipped = compress(compression, data).map_err(|e| XmlError::Unencodable {
        element: "Binary",
        detail: format!("attachment failed to compress: {e}"),
    })?;
    Ok((gzipped.len() < data.len()).then_some(gzipped))
}

/// Emit `<CustomIcons>` with one `<Icon>` child per entry in the
/// pool. Mirrors `read_custom_icons` / `read_one_custom_icon` —
/// elides `<Name>` when empty and `<LastModificationTime>` when
/// absent, matching the minimal shape KeePassXC itself writes.
fn write_custom_icons<W: std::io::Write>(
    w: &mut Writer<W>,
    icons: &[crate::model::CustomIcon],
) -> Result<(), XmlError> {
    open(w, "CustomIcons")?;
    for icon in icons {
        open(w, "Icon")?;
        write_text_element(w, "UUID", &uuid_to_base64(icon.uuid))?;
        write_text_element(w, "Data", &BASE64.encode(&icon.data))?;
        if !icon.name.is_empty() {
            write_text_element(w, "Name", &icon.name)?;
        }
        write_optional_timestamp(w, "LastModificationTime", icon.last_modified)?;
        close(w, "Icon")?;
    }
    close(w, "CustomIcons")
}

/// Emit `<MemoryProtection>` with the five canonical `<Protect*>`
/// flags — the symmetric encoder for `read_memory_protection` in
/// the decoder.
///
/// All five children are always emitted, in spec order, mirroring
/// KeePassXC's own writer. Eliding the block when the struct is
/// at default would still round-trip logically (the decoder fills
/// missing flags from `MemoryProtection::default`), but byte-shape
/// compatibility with KPXC-written fixtures matters more here than
/// document minimality.
fn write_memory_protection<W: std::io::Write>(
    w: &mut Writer<W>,
    mp: MemoryProtection,
) -> Result<(), XmlError> {
    open(w, "MemoryProtection")?;
    write_text_element(w, "ProtectTitle", bool_text(mp.protect_title))?;
    write_text_element(w, "ProtectUserName", bool_text(mp.protect_username))?;
    write_text_element(w, "ProtectPassword", bool_text(mp.protect_password))?;
    write_text_element(w, "ProtectURL", bool_text(mp.protect_url))?;
    write_text_element(w, "ProtectNotes", bool_text(mp.protect_notes))?;
    close(w, "MemoryProtection")
}

fn bool_text(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// Emit `<CustomData>` with one `<Item>` child per
/// [`CustomDataItem`] — the symmetric encoder for `read_custom_data`
/// in the decoder.
///
/// KeePass stores plugin and client-specific settings as opaque
/// key/value pairs here. We don't know what downstream plugins care
/// about, so the round-trip preserves them verbatim, including
/// `<LastModificationTime>` when present (KDBX4 writers stamp it;
/// KDBX3 writers typically don't).
fn write_custom_data<W: std::io::Write>(
    w: &mut Writer<W>,
    items: &[CustomDataItem],
) -> Result<(), XmlError> {
    open(w, "CustomData")?;
    for item in items {
        open(w, "Item")?;
        check_key(&item.key)?;
        write_text_element(w, "Key", &item.key)?;
        write_text_element(w, "Value", &item.value)?;
        write_optional_timestamp(w, "LastModificationTime", item.last_modified)?;
        close(w, "Item")?;
    }
    close(w, "CustomData")
}

// ---------------------------------------------------------------------------
// Group / Entry
// ---------------------------------------------------------------------------

/// Write `group` and its subtree. `depth_remaining` counts the levels
/// `group` and its descendants may still take, the root starting at
/// [`super::MAX_GROUP_DEPTH`]: the decoder refuses a deeper tree, so
/// writing one would make a file that can't be reopened.
fn write_group<W: std::io::Write>(
    w: &mut Writer<W>,
    group: &Group,
    cipher: &mut InnerStreamCipher,
    depth_remaining: u32,
) -> Result<(), XmlError> {
    if depth_remaining == 0 {
        return Err(XmlError::Unencodable {
            element: "Group",
            detail: format!(
                "groups nest deeper than the maximum of {} levels",
                super::MAX_GROUP_DEPTH
            ),
        });
    }
    open(w, "Group")?;
    write_text_element(w, "UUID", &uuid_to_base64(group.id.0))?;
    write_text_element(w, "Name", &group.name)?;
    if !group.notes.is_empty() {
        write_text_element(w, "Notes", &group.notes)?;
    }
    // `<IconID>` always emits — unlike the decorative colour fields,
    // every real KeePass group carries one, and preserving the
    // default-0 case keeps round-trips symmetric with writers that
    // emit it explicitly.
    write_text_element(w, "IconID", &group.icon_id.to_string())?;
    if let Some(icon) = group.custom_icon_uuid {
        write_text_element(w, "CustomIconUUID", &uuid_to_base64(icon))?;
    }
    write_times(w, &group.times)?;
    if !group.is_expanded {
        // Default is `true`; emit only the non-default value.
        write_text_element(w, "IsExpanded", "False")?;
    }
    if !group.default_auto_type_sequence.is_empty() {
        write_text_element(
            w,
            "DefaultAutoTypeSequence",
            &group.default_auto_type_sequence,
        )?;
    }
    if let Some(b) = group.enable_auto_type {
        write_text_element(w, "EnableAutoType", if b { "True" } else { "False" })?;
    }
    if let Some(b) = group.enable_searching {
        write_text_element(w, "EnableSearching", if b { "True" } else { "False" })?;
    }
    if let Some(top) = group.last_top_visible_entry {
        write_text_element(w, "LastTopVisibleEntry", &uuid_to_base64(top.0))?;
    }
    if !group.custom_data.is_empty() {
        write_custom_data(w, &group.custom_data)?;
    }
    if let Some(prev) = group.previous_parent_group {
        write_text_element(w, "PreviousParentGroup", &uuid_to_base64(prev.0))?;
    }
    for entry in &group.entries {
        write_entry(w, entry, cipher)?;
    }
    for child in &group.groups {
        write_group(w, child, cipher, depth_remaining - 1)?;
    }
    write_unknown_xml(w, &group.unknown_xml)?;
    close(w, "Group")
}

fn write_entry<W: std::io::Write>(
    w: &mut Writer<W>,
    entry: &Entry,
    cipher: &mut InnerStreamCipher,
) -> Result<(), XmlError> {
    open(w, "Entry")?;
    write_text_element(w, "UUID", &uuid_to_base64(entry.id.0))?;
    // `<IconID>` sits right after `<UUID>` here to match `write_group`'s
    // element order. Internal consistency only — see the matching note
    // in `write_group`; the decoder accepts either position.
    write_text_element(w, "IconID", &entry.icon_id.to_string())?;
    // Canonical string fields first, in the KeePass-conventional order.
    // Title / UserName / URL / Notes are never encrypted.
    write_string_kv_plain(w, "Title", &entry.title)?;
    write_string_kv_plain(w, "UserName", &entry.username)?;
    // Password is always written protected: KeePass convention, and
    // MemoryProtection::protect_password defaults to `true`.
    write_string_kv_protected(w, "Password", &entry.password, cipher)?;
    write_string_kv_plain(w, "URL", &entry.url)?;
    write_string_kv_plain(w, "Notes", &entry.notes)?;
    // Custom fields, protected per their individual flag and always
    // in source order so the keystream stays in sync with the
    // decoder's reads.
    for field in &entry.custom_fields {
        if field.protected {
            write_string_kv_protected(w, &field.key, &field.value, cipher)?;
        } else {
            write_string_kv_plain(w, &field.key, &field.value)?;
        }
    }
    // Tags — rejoined with the canonical `;` separator.
    if !entry.tags.is_empty() {
        write_text_element(w, "Tags", &entry.tags.join(";"))?;
    }
    // Binary references: <Binary><Key>name</Key><Value Ref="N"/></Binary>.
    // Bytes themselves live in the KDBX4 inner header (or, on KDBX3,
    // under <Meta><Binaries>) — entries only carry the index.
    for att in &entry.attachments {
        write_binary_ref(w, &att.name, att.ref_id)?;
    }
    // Decorative fields — emit only when non-default so a vanilla
    // entry stays minimal. The decoder treats absent and present-but-
    // empty as the same, so elision is safe.
    if !entry.foreground_color.is_empty() {
        write_text_element(w, "ForegroundColor", &entry.foreground_color)?;
    }
    if !entry.background_color.is_empty() {
        write_text_element(w, "BackgroundColor", &entry.background_color)?;
    }
    if !entry.override_url.is_empty() {
        write_text_element(w, "OverrideURL", &entry.override_url)?;
    }
    if let Some(icon) = entry.custom_icon_uuid {
        write_text_element(w, "CustomIconUUID", &uuid_to_base64(icon))?;
    }
    // QualityCheck defaults to true; emit only when the entry has
    // explicitly opted out, matching what KeePassXC writes.
    if !entry.quality_check {
        write_text_element(w, "QualityCheck", "False")?;
    }
    write_times(w, &entry.times)?;
    // `<PreviousParentGroup>` — only emitted when the entry has been
    // moved at least once. The decoder accepts either an empty string
    // or a nil UUID as "no previous parent"; we elide the element
    // entirely in that case for a more minimal document.
    if let Some(prev) = entry.previous_parent_group {
        write_text_element(w, "PreviousParentGroup", &uuid_to_base64(prev.0))?;
    }
    if !entry.custom_data.is_empty() {
        write_custom_data(w, &entry.custom_data)?;
    }
    // AutoType — emit only when the block carries any non-default
    // setting. AutoType has no protected values, so its placement
    // does not affect the inner-stream cipher's keystream sync.
    if !is_default_auto_type(&entry.auto_type) {
        write_auto_type(w, &entry.auto_type)?;
    }
    // `<History>` — prior snapshots of this entry. Emitted before the
    // closing `</Entry>` (matching KeePassXC's output) and recursively
    // rendered through `write_entry` so protected values in history
    // consume the same inner-stream keystream the decoder expects on
    // read. Elided entirely when history is empty to keep the XML
    // minimal.
    if !entry.history.is_empty() {
        open(w, "History")?;
        for snap in &entry.history {
            // The decoder refuses a snapshot with history of its own (no
            // KeePass writer nests history), so writing one would make a
            // file that can't be reopened.
            if !snap.history.is_empty() {
                return Err(XmlError::Unencodable {
                    element: "History",
                    detail: "a history snapshot carries history of its own".to_owned(),
                });
            }
            write_entry(w, snap, cipher)?;
        }
        close(w, "History")?;
    }
    write_unknown_xml(w, &entry.unknown_xml)?;
    close(w, "Entry")
}

fn write_times<W: std::io::Write>(
    w: &mut Writer<W>,
    times: &crate::model::Timestamps,
) -> Result<(), XmlError> {
    // Emit `<Times>` whenever any sub-field is set. An all-default
    // Timestamps (no timestamps, expires=false, usage_count=0) is
    // indistinguishable from "no <Times> block at all" to the
    // decoder, so skip emission in that case to keep round-tripped
    // XML minimal.
    let any_set = times.creation_time.is_some()
        || times.last_modification_time.is_some()
        || times.last_access_time.is_some()
        || times.location_changed.is_some()
        || times.expiry_time.is_some()
        || times.expires
        || times.usage_count != 0;
    if !any_set {
        return Ok(());
    }
    open(w, "Times")?;
    write_optional_timestamp(w, "CreationTime", times.creation_time)?;
    write_optional_timestamp(w, "LastModificationTime", times.last_modification_time)?;
    write_optional_timestamp(w, "LastAccessTime", times.last_access_time)?;
    write_optional_timestamp(w, "LocationChanged", times.location_changed)?;
    write_optional_timestamp(w, "ExpiryTime", times.expiry_time)?;
    write_text_element(w, "Expires", if times.expires { "True" } else { "False" })?;
    write_text_element(w, "UsageCount", &times.usage_count.to_string())?;
    close(w, "Times")
}

/// Emit a single `<Binary><Key>name</Key><Value Ref="N"/></Binary>`
/// reference. The `<Value>` is empty — the actual bytes live in the
/// KDBX4 inner-header binaries pool (or, on KDBX3, under
/// `<Meta><Binaries>`), keyed by the same `N`.
fn write_binary_ref<W: std::io::Write>(
    w: &mut Writer<W>,
    name: &str,
    ref_id: u32,
) -> Result<(), XmlError> {
    open(w, "Binary")?;
    write_text_element(w, "Key", name)?;
    let mut value = BytesStart::new("Value");
    value.push_attribute(("Ref", ref_id.to_string().as_str()));
    w.write_event(Event::Empty(value)).map_err(xml_err)?;
    close(w, "Binary")
}

fn is_default_auto_type(at: &AutoType) -> bool {
    let d = AutoType::default();
    at.enabled == d.enabled
        && at.data_transfer_obfuscation == d.data_transfer_obfuscation
        && at.default_sequence == d.default_sequence
        && at.associations.is_empty()
        // A block carrying captured unknown children (directly, or via an
        // association that survived only because of its own unknowns) is
        // NOT default — otherwise `write_auto_type` would be skipped and
        // the foreign XML silently dropped on save, defeating the
        // round-trip fix. `associations.is_empty()` already covers the
        // association-only-unknowns case (the association keeps the list
        // non-empty), but the direct-unknowns check is load-bearing.
        && at.unknown_xml.is_empty()
}

fn write_auto_type<W: std::io::Write>(w: &mut Writer<W>, at: &AutoType) -> Result<(), XmlError> {
    open(w, "AutoType")?;
    write_text_element(w, "Enabled", if at.enabled { "True" } else { "False" })?;
    write_text_element(
        w,
        "DataTransferObfuscation",
        &at.data_transfer_obfuscation.to_string(),
    )?;
    if !at.default_sequence.is_empty() {
        write_text_element(w, "DefaultSequence", &at.default_sequence)?;
    }
    for assoc in &at.associations {
        open(w, "Association")?;
        write_text_element(w, "Window", &assoc.window)?;
        write_text_element(w, "KeystrokeSequence", &assoc.keystroke_sequence)?;
        write_unknown_xml(w, &assoc.unknown_xml)?;
        close(w, "Association")?;
    }
    write_unknown_xml(w, &at.unknown_xml)?;
    close(w, "AutoType")
}

fn write_deleted_objects<W: std::io::Write>(
    w: &mut Writer<W>,
    objects: &[crate::model::DeletedObject],
) -> Result<(), XmlError> {
    open(w, "DeletedObjects")?;
    for obj in objects {
        open(w, "DeletedObject")?;
        write_text_element(w, "UUID", &uuid_to_base64(obj.uuid))?;
        write_optional_timestamp(w, "DeletionTime", obj.deleted_at)?;
        write_unknown_xml(w, &obj.unknown_xml)?;
        close(w, "DeletedObject")?;
    }
    close(w, "DeletedObjects")
}

/// Write a plain `<String><Key>…</Key><Value>…</Value></String>` pair.
fn write_string_kv_plain<W: std::io::Write>(
    w: &mut Writer<W>,
    key: &str,
    value: &str,
) -> Result<(), XmlError> {
    check_key(key)?;
    open(w, "String")?;
    write_text_element(w, "Key", key)?;
    write_text_element(w, "Value", value)?;
    close(w, "String")
}

/// Write `<String><Key>…</Key><Value Protected="True">…</Value></String>`,
/// XOR-ing the plaintext bytes against the inner-stream cipher and
/// base64-encoding the result. The cipher advances by `value.len()`
/// bytes — matching the decoder's consumption order on read.
fn write_string_kv_protected<W: std::io::Write>(
    w: &mut Writer<W>,
    key: &str,
    value: &str,
    cipher: &mut InnerStreamCipher,
) -> Result<(), XmlError> {
    check_key(key)?;
    open(w, "String")?;
    write_text_element(w, "Key", key)?;

    // <Value Protected="True">base64(XOR(plaintext, keystream))</Value>
    let mut buf = value.as_bytes().to_vec();
    cipher.process(&mut buf);
    let payload = BASE64.encode(&buf);
    let mut value_tag = BytesStart::new("Value");
    value_tag.push_attribute(("Protected", "True"));
    w.write_event(Event::Start(value_tag)).map_err(xml_err)?;
    if !payload.is_empty() {
        w.write_event(Event::Text(BytesText::new(&payload)))
            .map_err(xml_err)?;
    }
    w.write_event(Event::End(BytesEnd::new("Value")))
        .map_err(xml_err)?;

    close(w, "String")
}

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

fn open<W: std::io::Write>(w: &mut Writer<W>, tag: &'static str) -> Result<(), XmlError> {
    w.write_event(Event::Start(BytesStart::new(tag)))
        .map_err(xml_err)
}

fn close<W: std::io::Write>(w: &mut Writer<W>, tag: &'static str) -> Result<(), XmlError> {
    w.write_event(Event::End(BytesEnd::new(tag)))
        .map_err(xml_err)
}

fn write_text_element<W: std::io::Write>(
    w: &mut Writer<W>,
    tag: &'static str,
    text: &str,
) -> Result<(), XmlError> {
    open(w, tag)?;
    if !text.is_empty() {
        w.write_event(Event::Text(xml_text(text)))
            .map_err(xml_err)?;
    }
    close(w, tag)
}

/// Element text for `text`, without the characters XML 1.0 can't hold
/// at all (most C0 controls, U+FFFE, U+FFFF; see [`is_kdbx_text_char`]).
/// No escape exists for them, and a strict reader refuses the whole
/// document if one appears; KeePass and KeePassXC leave them out on save
/// too. The decoder drops them as it reads, so this matters only for a
/// value set in memory.
fn xml_text(text: &str) -> BytesText<'_> {
    if text.chars().all(is_kdbx_text_char) {
        return BytesText::new(text);
    }
    let legal: String = text.chars().filter(|&c| is_kdbx_text_char(c)).collect();
    BytesText::from_escaped(quick_xml::escape::escape(&legal).into_owned())
}

/// Refuse a key (a `<String>` or custom data `<Key>`) that isn't
/// already KDBX text (see [`is_kdbx_text`]): one a reader would get back
/// changed. Cleaning it instead could turn `"Password\u{1}"` into
/// `Password`, whose value a reader takes as the entry's password, or into
/// another key. The decoder never yields such a key: it replaces each
/// character a file can't hold with U+FFFD as it reads (see
/// [`crate::xml::decode_vault_with_cipher`]).
fn check_key(key: &str) -> Result<(), XmlError> {
    if is_kdbx_text(key) {
        Ok(())
    } else {
        Err(XmlError::Unencodable {
            element: "Key",
            detail: format!("key {key:?} holds characters a KDBX file can't"),
        })
    }
}

fn write_optional_text_element<W: std::io::Write>(
    w: &mut Writer<W>,
    tag: &'static str,
    text: &str,
) -> Result<(), XmlError> {
    // Always emit the element, even when empty — KeePass writers do,
    // and round-trip symmetry with the decoder depends on "absent vs
    // present-but-empty" collapsing to the same Vault.
    write_text_element(w, tag, text)
}

fn write_optional_timestamp<W: std::io::Write>(
    w: &mut Writer<W>,
    tag: &'static str,
    value: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<(), XmlError> {
    if let Some(ts) = value {
        // Outside years 1–9999 chrono writes a signed, five-plus-digit
        // year that ISO-8601 readers (ours included) reject, and KeePass
        // can't hold the instant at all. Refuse rather than write a file
        // that won't open again.
        if !is_in_kdbx_range(ts) {
            return Err(XmlError::Unencodable {
                element: tag,
                detail: format!(
                    "timestamp {} is outside the KDBX range {}..={}",
                    ts.to_rfc3339_opts(SecondsFormat::Secs, true),
                    kdbx_timestamp_from_unix_secs(KDBX_TIMESTAMP_MIN_UNIX_SECS)
                        .to_rfc3339_opts(SecondsFormat::Secs, true),
                    kdbx_timestamp_from_unix_secs(KDBX_TIMESTAMP_MAX_UNIX_SECS)
                        .to_rfc3339_opts(SecondsFormat::Secs, true),
                ),
            });
        }
        // Always emit ISO-8601 for now. KDBX4 writers prefer base64
        // ticks, but the decoder accepts both — so either form
        // round-trips. Choosing ISO keeps the output human-readable.
        let s = ts.to_rfc3339_opts(SecondsFormat::Secs, true);
        write_text_element(w, tag, &s)?;
    }
    Ok(())
}

/// Re-emit every captured [`UnknownElement`] as raw XML bytes into the
/// writer's underlying sink, at the current cursor position.
///
/// Called at the end of each container handler (`write_meta`,
/// `write_entry`, `write_group`), just before the closing tag — so
/// unknown elements always appear after the canonical children. Exact
/// source position is not preserved; that's a documented trade-off
/// of the capture model.
fn write_unknown_xml<W: std::io::Write>(
    w: &mut Writer<W>,
    unknowns: &[UnknownElement],
) -> Result<(), XmlError> {
    for u in unknowns {
        w.get_mut()
            .write_all(&u.raw_xml)
            .map_err(|e| XmlError::Malformed(e.to_string()))?;
    }
    Ok(())
}

fn uuid_to_base64(uuid: uuid::Uuid) -> String {
    BASE64.encode(uuid.as_bytes())
}

// `map_err(xml_err)` hands us the Error by value, so matching that
// callback shape is cleaner than juggling borrows.
//
// quick-xml v0.34 switched `Writer::write_event` from `quick_xml::Error`
// to `std::io::Error`; this signature follows.
#[allow(clippy::needless_pass_by_value)]
fn xml_err(e: std::io::Error) -> XmlError {
    XmlError::Malformed(e.to_string())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::decode_vault;

    /// Build a non-trivial Vault, encode it, decode it back, and assert
    /// the round-trip is a no-op on the fields we currently write.
    fn round_trip(vault: &Vault) -> Vault {
        let bytes = encode_vault(vault).expect("encode");
        decode_vault(&bytes).expect("decode")
    }

    /// One entry, every timestamp absent, ready for a test to set one.
    fn vault_with_one_entry() -> Vault {
        decode_vault(
            br"<KeePassFile><Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>R</Name>
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID></Entry></Group></Root></KeePassFile>",
        )
        .expect("decode fixture")
    }

    fn at(unix_secs: i64, nanos: u32) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(unix_secs, nanos).expect("in chrono's range")
    }

    /// A timestamp outside years 1–9999 has no ISO-8601 form any reader
    /// accepts, so the encoder refuses the vault instead of writing a file
    /// that won't open again.
    #[test]
    fn timestamp_outside_the_kdbx_range_is_refused() {
        use crate::model::{KDBX_TIMESTAMP_MAX_UNIX_SECS, KDBX_TIMESTAMP_MIN_UNIX_SECS};
        for ts in [
            at(KDBX_TIMESTAMP_MAX_UNIX_SECS + 1, 0),
            at(KDBX_TIMESTAMP_MIN_UNIX_SECS - 1, 0),
            at(KDBX_TIMESTAMP_MIN_UNIX_SECS - 1, 999_999_999),
        ] {
            let mut vault = vault_with_one_entry();
            let entry = &mut vault.root.entries[0];
            entry.times.expiry_time = Some(ts);
            entry.times.expires = true;
            match encode_vault(&vault) {
                Err(XmlError::Unencodable { element, .. }) => assert_eq!(element, "ExpiryTime"),
                other => panic!("{ts:?}: expected Unencodable, got {other:?}"),
            }
        }
    }

    /// The range's own bounds (and a fraction past the upper one, which
    /// writes as whole seconds) encode and read back.
    #[test]
    fn timestamps_at_the_kdbx_bounds_round_trip() {
        use crate::model::{KDBX_TIMESTAMP_MAX_UNIX_SECS, KDBX_TIMESTAMP_MIN_UNIX_SECS};
        for (ts, expected) in [
            (
                at(KDBX_TIMESTAMP_MAX_UNIX_SECS, 0),
                at(KDBX_TIMESTAMP_MAX_UNIX_SECS, 0),
            ),
            (
                at(KDBX_TIMESTAMP_MAX_UNIX_SECS, 500_000_000),
                at(KDBX_TIMESTAMP_MAX_UNIX_SECS, 0),
            ),
            (
                at(KDBX_TIMESTAMP_MIN_UNIX_SECS, 0),
                at(KDBX_TIMESTAMP_MIN_UNIX_SECS, 0),
            ),
        ] {
            let mut vault = vault_with_one_entry();
            vault.root.entries[0].times.expiry_time = Some(ts);
            vault.root.entries[0].times.expires = true;
            let back = round_trip(&vault);
            assert_eq!(back.root.entries[0].times.expiry_time, Some(expected));
        }
    }

    /// Characters XML 1.0 can't hold are left out, since a strict reader
    /// refuses the whole document over one.
    #[test]
    fn text_is_written_as_legal_xml() {
        let mut vault = vault_with_one_entry();
        let entry = &mut vault.root.entries[0];
        entry.title = "tab\there\u{0B}\u{01}\u{FFFE}\u{FFFF} ok \u{1F600}".to_owned();
        entry.notes = "windows\r\nline\rend & <tag>".to_owned();
        entry.username = "\u{0}".to_owned();
        let bytes = encode_vault(&vault).expect("encode");
        for illegal in ["\u{0B}", "\u{01}", "\u{0}", "\u{FFFE}", "\u{FFFF}"] {
            assert!(
                !std::str::from_utf8(&bytes).unwrap().contains(illegal),
                "{illegal:?} written raw"
            );
        }
        let entry = &decode_vault(&bytes).expect("decode").root.entries[0];
        assert_eq!(entry.title, "tab\there ok \u{1F600}");
        assert_eq!(entry.notes, "windows\nline\nend & <tag>");
        assert_eq!(entry.username, "");
    }

    /// `Vault::retain_kdbx_text` gives exactly what a save and reopen
    /// gives, so a caller holding its own copy of a vault can compare it
    /// with a decoded one. Protected values keep every character.
    #[test]
    fn retain_kdbx_text_matches_a_save_and_reopen() {
        use crate::model::{
            Attachment, AutoTypeAssociation, CustomDataItem, CustomField, CustomIcon,
        };
        const BAD: &str = "\u{0B}\u{1}\u{FFFF}";
        let x = |s: &str| format!("{s}{BAD}");
        let mut vault = vault_with_one_entry();
        vault.meta.database_name = x("db");
        vault
            .meta
            .custom_data
            .push(CustomDataItem::new("mk".to_owned(), x("mv"), None));
        vault.meta.custom_icons.push(CustomIcon {
            uuid: uuid::Uuid::from_u128(7),
            data: vec![1],
            name: x("icon"),
            last_modified: None,
        });
        vault.root.name = x("root");
        vault.root.notes = x("gn");
        let entry = &mut vault.root.entries[0];
        entry.title = x("t");
        entry.username = x("u");
        entry.password = x("pw");
        entry.url = x("https://x");
        // A dropped character between `\r` and `\n` leaves one line break.
        entry.notes = format!("n\r\n{BAD}a\r{BAD}\nb");
        entry.tags = vec![x("tag"), BAD.to_owned(), " spaced ".to_owned()];
        entry.override_url = x("cmd");
        entry.custom_fields = vec![
            CustomField::new("plain".to_owned(), x("v"), false),
            CustomField::new("secret".to_owned(), x("s"), true),
        ];
        entry
            .custom_data
            .push(CustomDataItem::new("ek".to_owned(), x("ev"), None));
        entry.attachments.push(Attachment {
            name: x("a.txt"),
            ref_id: 0,
        });
        entry.auto_type.default_sequence = x("{USERNAME}");
        entry.auto_type.associations.push(AutoTypeAssociation {
            window: x("w"),
            keystroke_sequence: x("k"),
            unknown_xml: Vec::new(),
        });
        let mut snapshot = entry.clone();
        snapshot.title = x("old");
        entry.history.push(snapshot);

        let reopened = round_trip(&vault);
        vault.retain_kdbx_text();
        assert_eq!(vault, reopened);
        let entry = &vault.root.entries[0];
        assert_eq!(entry.title, "t");
        assert_eq!(entry.history[0].title, "old");
        assert_eq!(entry.password, x("pw"));
        assert_eq!(entry.custom_fields[1].value, x("s"));
        assert_eq!(entry.tags, ["tag", "spaced"]);
        assert_eq!(entry.notes, "n\na\nb");
    }

    /// Cleaning a key could make it another key: `"Password\u{1}"` read
    /// back as `Password` would replace the entry's password.
    #[test]
    fn a_key_that_isnt_kdbx_text_is_refused() {
        use crate::model::{CustomDataItem, CustomField};
        for key in ["Password\u{1}", "a\rb"] {
            let mut field = vault_with_one_entry();
            field.root.entries[0].custom_fields =
                vec![CustomField::new(key.to_owned(), "v".to_owned(), false)];
            let mut custom_data = vault_with_one_entry();
            custom_data.root.entries[0]
                .custom_data
                .push(CustomDataItem::new(key.to_owned(), "v".to_owned(), None));
            for vault in [field, custom_data] {
                match encode_vault(&vault) {
                    Err(XmlError::Unencodable { element, .. }) => assert_eq!(element, "Key"),
                    other => panic!("{key:?}: expected Unencodable, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn a_history_snapshot_with_history_of_its_own_is_refused() {
        let mut vault = vault_with_one_entry();
        let mut inner = vault.root.entries[0].clone();
        let mut snap = inner.clone();
        inner.history.clear();
        snap.history.push(inner);
        vault.root.entries[0].history.push(snap);
        match encode_vault(&vault) {
            Err(XmlError::Unencodable { element, .. }) => assert_eq!(element, "History"),
            other => panic!("expected Unencodable, got {other:?}"),
        }
    }

    #[test]
    fn a_kdbx3_binary_pool_past_the_id_cap_is_refused() {
        let blank = Binary {
            data: Vec::new(),
            protected: false,
        };
        let max_len = crate::xml::MAX_KDBX3_BINARY_POOL_ID as usize + 1;
        let mut vault = vault_with_one_entry();
        vault.binaries = vec![blank; max_len];
        let mut cipher = InnerStreamCipher::None;
        encode_vault_kdbx3_with_cipher(&vault, &mut cipher).expect("a full pool encodes");
        vault.binaries.push(vault.binaries[0].clone());
        match encode_vault_kdbx3_with_cipher(&vault, &mut cipher) {
            Err(XmlError::Unencodable { element, .. }) => assert_eq!(element, "Binaries"),
            other => panic!("expected Unencodable, got {other:?}"),
        }
    }

    /// A vault whose groups nest `levels` deep, the root counting as one.
    fn vault_nested(levels: u32) -> Vault {
        let mut group = Group::empty(crate::model::GroupId(uuid::Uuid::from_u128(u128::from(
            levels,
        ))));
        for level in (1..levels).rev() {
            let mut parent = Group::empty(crate::model::GroupId(uuid::Uuid::from_u128(
                u128::from(level),
            )));
            parent.groups.push(group);
            group = parent;
        }
        let mut vault = vault_with_one_entry();
        vault.root = group;
        vault
    }

    #[test]
    fn groups_nested_as_deep_as_the_decoder_reads_round_trip() {
        let vault = vault_nested(crate::xml::MAX_GROUP_DEPTH);
        assert_eq!(round_trip(&vault).root, vault.root);
    }

    #[test]
    fn groups_nested_deeper_than_the_decoder_reads_are_refused() {
        let vault = vault_nested(crate::xml::MAX_GROUP_DEPTH + 1);
        match encode_vault(&vault) {
            Err(XmlError::Unencodable { element, .. }) => assert_eq!(element, "Group"),
            other => panic!("expected Unencodable, got {other:?}"),
        }
    }

    #[test]
    fn empty_vault_round_trips() {
        use crate::model::{GroupId, Timestamps};
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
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
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta {
                generator: "keepass-core-tests".to_owned(),
                ..Meta::default()
            },
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };
        let got = round_trip(&vault);
        assert_eq!(got.meta.generator, "keepass-core-tests");
        assert_eq!(got.root.name, "Root");
        assert_eq!(got.root.total_entries(), 0);
    }

    #[test]
    fn entries_and_nested_groups_round_trip() {
        use crate::model::{Entry, EntryId, GroupId, Timestamps};
        let inner = Entry {
            id: EntryId(uuid::Uuid::from_u128(
                0x4242_4242_4242_4242_4242_4242_4242_4242,
            )),
            title: "Inner".to_owned(),
            username: "alice@example.com".to_owned(),
            password: "s3cret".to_owned(),
            url: "https://example.com".to_owned(),
            notes: "line 1\nline 2".to_owned(),
            custom_fields: Vec::new(),
            tags: vec!["personal".to_owned(), "work".to_owned()],
            history: Vec::new(),
            attachments: Vec::new(),
            foreground_color: String::new(),
            background_color: String::new(),
            override_url: String::new(),
            custom_icon_uuid: None,
            custom_data: Vec::new(),
            quality_check: true,
            previous_parent_group: None,
            auto_type: crate::model::AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let child = Group {
            id: GroupId(uuid::Uuid::from_u128(0xAAAA_1111)),
            name: "Child".to_owned(),
            notes: "child notes".to_owned(),
            groups: Vec::new(),
            entries: vec![inner],
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: Vec::new(),
            previous_parent_group: None,
            last_top_visible_entry: None,
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
            notes: String::new(),
            groups: vec![child],
            entries: Vec::new(),
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: Vec::new(),
            previous_parent_group: None,
            last_top_visible_entry: None,
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta {
                generator: "keepass-core-tests".to_owned(),
                database_name: "Example Vault".to_owned(),
                database_description: "Round-trip test fixture".to_owned(),
                default_username: "alice@example.com".to_owned(),
                ..Meta::default()
            },
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);
        assert_eq!(got.meta.database_name, "Example Vault");
        assert_eq!(got.meta.database_description, "Round-trip test fixture");
        assert_eq!(got.meta.default_username, "alice@example.com");
        assert_eq!(got.total_entries(), 1);
        let e = got.iter_entries().next().unwrap();
        assert_eq!(e.title, "Inner");
        assert_eq!(e.username, "alice@example.com");
        assert_eq!(e.password, "s3cret");
        assert_eq!(e.url, "https://example.com");
        assert_eq!(e.notes, "line 1\nline 2");
        let mut tags = e.tags.clone();
        tags.sort();
        assert_eq!(tags, vec!["personal", "work"]);
    }

    #[test]
    fn custom_fields_round_trip_alongside_canonical_fields() {
        use crate::model::{CustomField, Entry, EntryId, GroupId, Timestamps};
        let entry = Entry {
            id: EntryId(uuid::Uuid::from_u128(0x1234)),
            title: "With Customs".to_owned(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            custom_fields: vec![
                CustomField {
                    key: "Recovery Code".to_owned(),
                    value: "ABC-DEF-GHI".to_owned(),
                    protected: false,
                },
                CustomField {
                    key: "PIN".to_owned(),
                    value: "1234".to_owned(),
                    protected: false,
                },
            ],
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
            auto_type: crate::model::AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
            notes: String::new(),
            groups: Vec::new(),
            entries: vec![entry],
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: Vec::new(),
            previous_parent_group: None,
            last_top_visible_entry: None,
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);
        let e = got.iter_entries().next().unwrap();
        assert_eq!(e.custom_fields.len(), 2);
        let mut names: Vec<_> = e.custom_fields.iter().map(|c| c.key.clone()).collect();
        names.sort();
        assert_eq!(names, vec!["PIN", "Recovery Code"]);
    }

    #[test]
    fn xml_escaping_round_trips_cleanly() {
        use crate::model::{Entry, EntryId, GroupId, Timestamps};
        // KeePass values may contain <, >, &, ', ". quick-xml's
        // BytesText escapes on write; the decoder's unescape mirrors
        // that. Round-trip proves the chain.
        let entry = Entry {
            id: EntryId(uuid::Uuid::nil()),
            title: "<tag> & \"quoted\"".to_owned(),
            username: String::new(),
            password: String::new(),
            url: String::new(),
            notes: "line with & ampersand < and > angle brackets".to_owned(),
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
            auto_type: crate::model::AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
            notes: String::new(),
            groups: Vec::new(),
            entries: vec![entry],
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: Vec::new(),
            previous_parent_group: None,
            last_top_visible_entry: None,
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };
        let got = round_trip(&vault);
        let e = got.iter_entries().next().unwrap();
        assert_eq!(e.title, "<tag> & \"quoted\"");
        assert_eq!(e.notes, "line with & ampersand < and > angle brackets");
    }

    #[test]
    fn last_top_visible_entry_round_trips_when_set() {
        use crate::model::{EntryId, GroupId, Timestamps};

        let top = EntryId(uuid::Uuid::from_u128(
            0xDEAD_BEEF_DEAD_BEEF_DEAD_BEEF_DEAD_BEEF,
        ));
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
            notes: String::new(),
            groups: Vec::new(),
            entries: Vec::new(),
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: Vec::new(),
            previous_parent_group: None,
            last_top_visible_entry: Some(top),
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);
        assert_eq!(got.root.last_top_visible_entry, Some(top));
    }

    #[test]
    fn last_top_visible_entry_round_trips_when_absent() {
        // Elision when None must round-trip to None — proves we don't
        // accidentally emit an empty/nil-UUID element that would
        // resurrect as a stray `Some(nil)`.
        use crate::model::{GroupId, Timestamps};

        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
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
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);
        assert_eq!(got.root.last_top_visible_entry, None);
    }

    #[test]
    fn memory_protection_round_trips_with_non_default_flags() {
        use crate::model::{GroupId, MemoryProtection, Timestamps};

        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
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
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        // Flip every flag away from its default so a regression that
        // resets one field would be caught by the equality assertion.
        let mp = MemoryProtection {
            protect_title: true,
            protect_username: true,
            protect_password: false,
            protect_url: true,
            protect_notes: true,
        };
        let vault = Vault {
            root,
            meta: Meta {
                generator: "keepass-core-tests".to_owned(),
                memory_protection: mp,
                ..Meta::default()
            },
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);
        assert_eq!(got.meta.memory_protection, mp);
    }

    #[test]
    fn memory_protection_round_trips_at_defaults() {
        use crate::model::{GroupId, MemoryProtection, Timestamps};

        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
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
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);
        // Defaults must survive an explicit emit-then-parse cycle —
        // proves the always-emit policy doesn't accidentally encode
        // a flag with the wrong polarity.
        assert_eq!(got.meta.memory_protection, MemoryProtection::default());
    }

    #[test]
    fn custom_data_round_trips_on_meta_group_and_entry() {
        use crate::model::{CustomDataItem, Entry, EntryId, GroupId, Timestamps};
        use chrono::TimeZone;

        let stamp = chrono::Utc.with_ymd_and_hms(2026, 4, 21, 10, 0, 0).unwrap();

        let entry = Entry {
            id: EntryId(uuid::Uuid::from_u128(0xE001)),
            title: "Has plugin data".to_owned(),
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
            custom_data: vec![CustomDataItem {
                key: "plugin.entry.flag".to_owned(),
                value: "on".to_owned(),
                last_modified: Some(stamp),
            }],
            quality_check: true,
            previous_parent_group: None,
            auto_type: AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "Root".to_owned(),
            notes: String::new(),
            groups: Vec::new(),
            entries: vec![entry],
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: vec![CustomDataItem {
                key: "plugin.group.flag".to_owned(),
                value: "enabled".to_owned(),
                last_modified: None,
            }],
            previous_parent_group: None,
            last_top_visible_entry: None,
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let vault = Vault {
            root,
            meta: Meta {
                generator: "keepass-core-tests".to_owned(),
                custom_data: vec![
                    CustomDataItem {
                        key: "KPXC_DECRYPTION_TIME_PREFERENCE".to_owned(),
                        value: "1000".to_owned(),
                        last_modified: Some(stamp),
                    },
                    CustomDataItem {
                        key: "plugin.example.flag".to_owned(),
                        value: "true".to_owned(),
                        last_modified: None,
                    },
                ],
                ..Meta::default()
            },
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };

        let got = round_trip(&vault);

        assert_eq!(got.meta.custom_data, vault.meta.custom_data, "meta");
        assert_eq!(got.root.custom_data, vault.root.custom_data, "group");
        let entry = got.iter_entries().next().expect("one entry");
        assert_eq!(
            entry.custom_data, vault.root.entries[0].custom_data,
            "entry"
        );
    }

    #[test]
    fn declaration_is_written() {
        use crate::model::{GroupId, Timestamps};
        let vault = Vault {
            root: Group {
                id: GroupId(uuid::Uuid::nil()),
                name: "R".to_owned(),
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
                times: Timestamps::default(),
                icon_id: 0,
                unknown_xml: Vec::new(),
            },
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        };
        let bytes = encode_vault(&vault).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("<?xml"));
        assert!(text.contains("encoding=\"UTF-8\""));
    }

    // -----------------------------------------------------------------
    // encode_vault_with_cipher — protected-value round-trips
    // -----------------------------------------------------------------

    use crate::crypto::InnerStreamCipher;
    use crate::format::InnerStreamAlgorithm;
    use crate::xml::decode_vault_with_cipher;

    fn vault_with_protected_entries() -> Vault {
        use crate::model::{CustomField, Entry, EntryId, GroupId, Timestamps};
        let e1 = Entry {
            id: EntryId(uuid::Uuid::from_u128(1)),
            title: "Gmail".to_owned(),
            username: "alice@example.com".to_owned(),
            password: "hunter2".to_owned(),
            url: "https://mail.google.com".to_owned(),
            notes: String::new(),
            custom_fields: vec![
                CustomField {
                    key: "Recovery Code".to_owned(),
                    value: "PUBLIC-123".to_owned(),
                    protected: false,
                },
                CustomField {
                    key: "TOTP Seed".to_owned(),
                    value: "JBSWY3DPEHPK3PXP".to_owned(),
                    protected: true,
                },
            ],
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
            auto_type: crate::model::AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let e2 = Entry {
            id: EntryId(uuid::Uuid::from_u128(2)),
            title: "VPN".to_owned(),
            username: "bob".to_owned(),
            password: "correct horse battery staple".to_owned(),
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
            auto_type: crate::model::AutoType::default(),
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        let root = Group {
            id: GroupId(uuid::Uuid::nil()),
            name: "R".to_owned(),
            notes: String::new(),
            groups: Vec::new(),
            entries: vec![e1, e2],
            is_expanded: true,
            default_auto_type_sequence: String::new(),
            enable_auto_type: None,
            enable_searching: None,
            custom_data: Vec::new(),
            previous_parent_group: None,
            last_top_visible_entry: None,
            custom_icon_uuid: None,
            times: Timestamps::default(),
            icon_id: 0,
            unknown_xml: Vec::new(),
        };
        Vault {
            root,
            meta: Meta::default(),
            binaries: Vec::new(),
            deleted_objects: Vec::new(),
        }
    }

    #[test]
    fn salsa20_encode_decode_round_trip() {
        let vault = vault_with_protected_entries();
        let key = [0x11u8; 32];
        let mut enc = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        let bytes = encode_vault_with_cipher(&vault, &mut enc).unwrap();

        // Fresh cipher with the same key — keystream restarts from 0.
        let mut dec = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        let got = decode_vault_with_cipher(&bytes, &mut dec).unwrap();

        let e1 = got.iter_entries().find(|e| e.title == "Gmail").unwrap();
        assert_eq!(e1.password, "hunter2");
        // TOTP Seed was protected; Recovery Code was not.
        let totp = e1
            .custom_fields
            .iter()
            .find(|f| f.key == "TOTP Seed")
            .unwrap();
        assert_eq!(totp.value, "JBSWY3DPEHPK3PXP");
        assert!(totp.protected);
        let recov = e1
            .custom_fields
            .iter()
            .find(|f| f.key == "Recovery Code")
            .unwrap();
        assert_eq!(recov.value, "PUBLIC-123");
        assert!(!recov.protected);

        let e2 = got.iter_entries().find(|e| e.title == "VPN").unwrap();
        assert_eq!(e2.password, "correct horse battery staple");
    }

    #[test]
    fn chacha20_encode_decode_round_trip() {
        let vault = vault_with_protected_entries();
        let key = b"inner-stream-key-arbitrary-len".to_vec();
        let mut enc = InnerStreamCipher::new(InnerStreamAlgorithm::ChaCha20, &key).unwrap();
        let bytes = encode_vault_with_cipher(&vault, &mut enc).unwrap();

        let mut dec = InnerStreamCipher::new(InnerStreamAlgorithm::ChaCha20, &key).unwrap();
        let got = decode_vault_with_cipher(&bytes, &mut dec).unwrap();
        let e = got.iter_entries().find(|e| e.title == "VPN").unwrap();
        assert_eq!(e.password, "correct horse battery staple");
    }

    #[test]
    fn none_cipher_round_trip_is_base64_of_plaintext() {
        // Sanity check: passing an InnerStreamCipher::None produces
        // protected values that are base64(plaintext). The decoder's
        // None path reads them back to the same plaintext string.
        let vault = vault_with_protected_entries();
        let mut none = InnerStreamCipher::None;
        let bytes = encode_vault_with_cipher(&vault, &mut none).unwrap();

        let mut none_again = InnerStreamCipher::None;
        let got = decode_vault_with_cipher(&bytes, &mut none_again).unwrap();
        let e = got.iter_entries().find(|e| e.title == "Gmail").unwrap();
        assert_eq!(e.password, "hunter2");
    }

    #[test]
    fn encrypted_output_differs_from_plaintext() {
        // Cheap smoke test — if the cipher is actually applied, the
        // emitted bytes should not contain the plaintext password.
        let vault = vault_with_protected_entries();
        let key = [0x33u8; 32];
        let mut enc = InnerStreamCipher::new(InnerStreamAlgorithm::Salsa20, &key).unwrap();
        let bytes = encode_vault_with_cipher(&vault, &mut enc).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("correct horse battery staple"));
        assert!(!text.contains("JBSWY3DPEHPK3PXP"));
        // Non-protected values still appear in plaintext.
        assert!(text.contains("PUBLIC-123"));
        assert!(text.contains("alice@example.com"));
    }
}
