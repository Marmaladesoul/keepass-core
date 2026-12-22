//! Single source of truth for addressing an entry's fields *by KDBX name*.
//!
//! A KDBX entry stores five "standard" string fields — `Title`,
//! `UserName`, `Password`, `URL`, `Notes` — as named struct slots, and
//! everything else as keyed [`CustomField`]s. Merge classification,
//! content hashing, and conflict-apply all need to read a field by name,
//! clear it, or copy it from another entry, without pre-classifying it as
//! standard or custom.
//!
//! The name→slot mapping is therefore easy to duplicate: it previously
//! lived in several match statements across the classifier, the hasher,
//! and the apply layer, alongside two independent copies of the
//! standard-field name list. Adding a standard field, or changing one's
//! semantics (e.g. the `protected` bit), then meant editing every copy —
//! and missing one silently diverged the merge classifier from the
//! content hash its conflict detection depends on. The mapping lives here
//! now, declared once.

use keepass_core::model::{CustomField, Entry};

use crate::entry_merge::Side;

/// Canonical KDBX names of the standard string fields, in KDBX XML order.
/// The single source of truth for "which fields are standard"; every
/// name→slot accessor below matches exactly this set.
pub(crate) const STANDARD_FIELDS: &[&str] = &["Title", "UserName", "Password", "URL", "Notes"];

/// Immutable slot for standard field `name`, or `None` if `name` is not a
/// standard field (i.e. it names a custom field or is otherwise unknown).
fn standard_slot<'a>(entry: &'a Entry, name: &str) -> Option<&'a String> {
    match name {
        "Title" => Some(&entry.title),
        "UserName" => Some(&entry.username),
        "Password" => Some(&entry.password),
        "URL" => Some(&entry.url),
        "Notes" => Some(&entry.notes),
        _ => None,
    }
}

/// Mutable slot for standard field `name`, or `None` if `name` is not a
/// standard field. Companion to [`standard_slot`]; these two matches are
/// the only place the standard-field name→slot mapping is written down.
fn standard_slot_mut<'a>(entry: &'a mut Entry, name: &str) -> Option<&'a mut String> {
    match name {
        "Title" => Some(&mut entry.title),
        "UserName" => Some(&mut entry.username),
        "Password" => Some(&mut entry.password),
        "URL" => Some(&mut entry.url),
        "Notes" => Some(&mut entry.notes),
        _ => None,
    }
}

/// Read standard field `name`. `name` must be one of [`STANDARD_FIELDS`]
/// (callers iterate that list); a non-standard name is a program error.
pub(crate) fn standard_value<'a>(entry: &'a Entry, name: &str) -> &'a str {
    match standard_slot(entry, name) {
        Some(slot) => slot.as_str(),
        None => unreachable!("STANDARD_FIELDS is fixed"),
    }
}

/// Copy field `key`'s value from `source` into `target` — a standard
/// field slot, a custom field (value + `protected` bit), or removal of a
/// custom field `source` no longer holds. Standard and custom keys are
/// handled the same way from the caller's side: it doesn't pre-classify.
pub(crate) fn copy_field(target: &mut Entry, source: &Entry, key: &str) {
    // `key` is standard for `target` iff it's standard for `source` (same
    // field set), so the `Some`/`None` sides always agree; `_` is the
    // custom path.
    match (standard_slot_mut(target, key), standard_slot(source, key)) {
        (Some(dst), Some(src)) => dst.clone_from(src),
        _ => copy_custom_field(target, source, key),
    }
}

/// Custom-field arm of [`copy_field`]: mirror `source`'s custom field
/// `key` into `target` — update in place, insert if absent, or remove
/// when `source` no longer holds it.
fn copy_custom_field(target: &mut Entry, source: &Entry, key: &str) {
    match source.custom_fields.iter().find(|f| f.key == key) {
        Some(src) => match target.custom_fields.iter_mut().find(|f| f.key == key) {
            Some(dst) => {
                dst.value.clone_from(&src.value);
                dst.protected = src.protected;
            }
            None => target.custom_fields.push(CustomField::new(
                src.key.clone(),
                src.value.clone(),
                src.protected,
            )),
        },
        None => target.custom_fields.retain(|f| f.key != key),
    }
}

/// Give `merged`, a clone of the `cloned` side, each field and the icon that
/// the classifier settled for the other side: a change only that side made.
/// The clone alone would silently lose them. Every merge of two
/// versions into one goes through here, a resolved conflict included.
///
/// [`copy_field`] both takes a value and clears a custom field the winning
/// side no longer has. `custom_icons` pool reconciliation is the
/// caller's responsibility.
pub(crate) fn overlay_auto_resolutions(
    merged: &mut Entry,
    cloned: Side,
    local: &Entry,
    remote: &Entry,
    fields: &[(String, Side)],
    icon: Option<Side>,
) {
    let entry_of = |side: Side| match side {
        Side::Local => local,
        Side::Remote => remote,
    };
    for (key, side) in fields {
        if *side != cloned {
            copy_field(merged, entry_of(*side), key);
        }
    }
    if let Some(side) = icon
        && side != cloned
    {
        merged.custom_icon_uuid = entry_of(side).custom_icon_uuid;
    }
}

/// Copy what the classifier doesn't compare from `source` into `target`: the
/// colours, URL override, base icon, quality check, auto-type, expiry and
/// unknown XML. There is no verdict per part to go by, so these move
/// together, from whichever version an apply path takes them from.
///
/// Left alone: the previous parent group, which goes with the entry's place
/// in the tree; the usage count; and the custom data. The merge's own lists in
/// there are merged separately, but any other item stays the target's.
pub(crate) fn copy_uncompared(target: &mut Entry, source: &Entry) {
    target.foreground_color.clone_from(&source.foreground_color);
    target.background_color.clone_from(&source.background_color);
    target.override_url.clone_from(&source.override_url);
    target.icon_id = source.icon_id;
    target.quality_check = source.quality_check;
    target.auto_type.clone_from(&source.auto_type);
    target.times.expires = source.times.expires;
    target.times.expiry_time = source.times.expiry_time;
    target.unknown_xml.clone_from(&source.unknown_xml);
}

/// Whether `a` and `b` agree on everything [`copy_uncompared`] copies. The
/// content hash can't tell: it doesn't cover any of it.
pub(crate) fn same_uncompared(a: &Entry, b: &Entry) -> bool {
    let mut copied = a.clone();
    copy_uncompared(&mut copied, b);
    copied == *a
}

/// Clear field `key`: empty a standard field slot in place, or drop the
/// custom field entirely.
pub(crate) fn remove_field(entry: &mut Entry, key: &str) {
    match standard_slot_mut(entry, key) {
        Some(slot) => slot.clear(),
        None => entry.custom_fields.retain(|f| f.key != key),
    }
}
