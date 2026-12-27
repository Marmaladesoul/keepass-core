//! Caller-driven resolution-application helpers for `apply_merge`.
//!
//! Covers the conflict-resolution flow: validation of the
//! [`Resolution`] against the [`MergeOutcome`], then applying the
//! caller's per-entry / per-field / per-attachment / delete-edit
//! choices. The attachment-conflict path (which spans both the
//! caller-driven [`AttachmentChoice`] decisions and the
//! auto-resolution machinery from `entry_merge`) lives here too,
//! along with the small leaf helpers (`install_side`, `pick_rename`)
//! it relies on. Field-level read/copy/clear by KDBX name lives in
//! [`crate::field_access`].

use std::collections::{HashMap, HashSet};

use keepass_core::model::{Binary, DeletedObject, Entry, EntryId, Group};
use uuid::Uuid;

use crate::binary_pool::BinaryPoolRemap;
use crate::conflict::{AttachmentDelta, AttachmentDeltaKind, EntryConflict, FieldDeltaKind};
use crate::entry_merge::{AttachmentAutoResolution, Side};
use crate::field_access::{
    copy_field, copy_uncompared, overlay_auto_resolutions, remove_field, same_uncompared,
};
use crate::hash::entry_content_hash;
use crate::history_merge::{Lineage, merge_histories};
use crate::or_set::{BothSlots, read_both_slots, settle_slot};
use crate::outcome::PerEntryPlan;
use crate::resolution::{AttachmentChoice, ConflictSide, DeleteEditChoice};
use crate::time::{later_wins, second_resolution};
use crate::tombstone::{
    HistoryTombstone, TOMBSTONE_CUSTOM_DATA_KEY, TombstoneSet, tombstone_set,
    union_history_tombstones,
};
use crate::{MergeError, MergeOutcome, Resolution};

/// Read-only walk of the resolution against the outcome. Returns the
/// first violation found (single-pass, first-violation-wins).
#[allow(clippy::too_many_lines)]
pub(super) fn validate_resolution(
    outcome: &MergeOutcome,
    resolution: &Resolution,
) -> Result<(), MergeError> {
    let conflict_ids: HashSet<EntryId> =
        outcome.entry_conflicts.iter().map(|c| c.entry_id).collect();
    let delete_edit_ids: HashSet<EntryId> = outcome.delete_edit_conflicts.iter().copied().collect();

    // 1. Every entry referenced in entry_field_choices must be in
    //    entry_conflicts; every key inside must be in that conflict's
    //    field_deltas.
    for (entry_id, field_choices) in &resolution.entry_field_choices {
        let Some(conflict) = outcome
            .entry_conflicts
            .iter()
            .find(|c| c.entry_id == *entry_id)
        else {
            return Err(MergeError::UnknownEntryInResolution { entry: *entry_id });
        };
        let known_fields: HashSet<&str> = conflict
            .field_deltas
            .iter()
            .map(|d| d.key.as_str())
            .collect();
        for field_key in field_choices.keys() {
            if !known_fields.contains(field_key.as_str()) {
                return Err(MergeError::UnknownFieldInResolution {
                    entry: *entry_id,
                    field: field_key.clone(),
                });
            }
        }
    }

    // 2. Every entry referenced in entry_attachment_choices must be
    //    in entry_conflicts; every attachment name inside must be in
    //    that conflict's attachment_deltas; KeepBoth choices must
    //    correspond to BothDiffer deltas.
    for (entry_id, attachment_choices) in &resolution.entry_attachment_choices {
        let Some(conflict) = outcome
            .entry_conflicts
            .iter()
            .find(|c| c.entry_id == *entry_id)
        else {
            return Err(MergeError::UnknownEntryInResolution { entry: *entry_id });
        };
        let known_atts: HashMap<&str, AttachmentDeltaKind> = conflict
            .attachment_deltas
            .iter()
            .map(|d| (d.name.as_str(), d.kind))
            .collect();
        for (name, choice) in attachment_choices {
            let Some(kind) = known_atts.get(name.as_str()).copied() else {
                return Err(MergeError::UnknownAttachmentInResolution {
                    entry: *entry_id,
                    attachment: name.clone(),
                });
            };
            if matches!(choice, AttachmentChoice::KeepBoth { .. })
                && kind != AttachmentDeltaKind::BothDiffer
            {
                return Err(MergeError::KeepBothNotPermittedForKind {
                    entry: *entry_id,
                    attachment: name.clone(),
                });
            }
        }
    }

    // 3. Every entry referenced in delete_edit_choices must be in
    //    delete_edit_conflicts.
    for entry_id in resolution.delete_edit_choices.keys() {
        if !delete_edit_ids.contains(entry_id) {
            return Err(MergeError::UnknownEntryInResolution { entry: *entry_id });
        }
    }

    // 3b. Every entry referenced in entry_icon_choices must be in
    //     entry_conflicts and carry an icon_delta.
    for entry_id in resolution.entry_icon_choices.keys() {
        let Some(conflict) = outcome
            .entry_conflicts
            .iter()
            .find(|c| c.entry_id == *entry_id)
        else {
            return Err(MergeError::UnknownEntryInResolution { entry: *entry_id });
        };
        if conflict.icon_delta.is_none() {
            return Err(MergeError::UnknownEntryInResolution { entry: *entry_id });
        }
    }

    // 4. Every conflict in either bucket must have a corresponding
    //    resolution entry. A conflict with field_deltas requires its
    //    entry in entry_field_choices (even an empty inner map — the
    //    caller's intent must be explicit). Same for attachment_deltas
    //    and entry_attachment_choices, and for icon_delta on
    //    entry_icon_choices.
    for conflict in &outcome.entry_conflicts {
        if !conflict.field_deltas.is_empty()
            && !resolution
                .entry_field_choices
                .contains_key(&conflict.entry_id)
        {
            return Err(MergeError::MissingResolutionForConflict {
                entry: conflict.entry_id,
            });
        }
        if !conflict.attachment_deltas.is_empty()
            && !resolution
                .entry_attachment_choices
                .contains_key(&conflict.entry_id)
        {
            return Err(MergeError::MissingResolutionForConflict {
                entry: conflict.entry_id,
            });
        }
        if conflict.icon_delta.is_some()
            && !resolution
                .entry_icon_choices
                .contains_key(&conflict.entry_id)
        {
            return Err(MergeError::MissingResolutionForConflict {
                entry: conflict.entry_id,
            });
        }
    }
    for id in &delete_edit_ids {
        if !resolution.delete_edit_choices.contains_key(id) {
            return Err(MergeError::MissingResolutionForConflict { entry: *id });
        }
    }

    // Discourage unused-variable warning when there are no field
    // conflicts but only attachment conflicts.
    let _ = conflict_ids;

    Ok(())
}

/// Apply each `delete_edit_conflicts` choice. Returns the set of
/// uuids whose remote tombstone the caller chose to drop (consumed
/// by the tombstone-union step).
///
/// Two-way handling per audit fix:
/// * **Asymmetric (legacy)**: local edited, remote deleted. The
///   entry is already on local; `KeepLocal` keeps it,
///   `AcceptRemoteDelete` removes it.
/// * **Symmetric (post-fix)**: local deleted, remote edited. The
///   entry is on remote and stashed in
///   `outcome.delete_edit_restore_from_remote`. `KeepLocal` (spec
///   default — "edit wins") restores the entry into local under
///   the remote-mirrored parent; `AcceptRemoteDelete` leaves the
///   deletion in place.
///
/// **Tombstone retention policy (deviates from spec §4 wording).**
/// In both branches we drop the local tombstone when restoring the
/// entry. The spec calls for retaining it as "historical signal,"
/// but that produces `entry alive + matching tombstone in
/// <DeletedObjects>` — a state that `keepass-core`'s own
/// `kdbx::import_entry_with_uuid` explicitly scrubs because
/// downstream sync (and other KDBX clients) can interpret the
/// tombstone as authoritative and re-delete the restored entry.
/// The historical signal is preserved via
/// `MergeEvent::EntryRestoredFromDeletion` (engine subscribes via
/// tracing) — it doesn't have to live on disk.
pub(super) fn apply_delete_edit_resolutions(
    local_root: &mut Group,
    local_tombstones: &mut Vec<DeletedObject>,
    outcome: &MergeOutcome,
    resolution: &Resolution,
    remap: &mut BinaryPoolRemap<'_>,
) -> HashSet<Uuid> {
    let mut kept_local = HashSet::new();
    for id in &outcome.delete_edit_conflicts {
        // Validation guarantees the key is present.
        let choice = resolution.delete_edit_choices[id];
        let symmetric = outcome.delete_edit_restore_from_remote.get(id);
        match (choice, symmetric) {
            (DeleteEditChoice::KeepLocal, None) => {
                // Asymmetric: local has the entry; just retain it.
                kept_local.insert(id.0);
                local_tombstones.retain(|t| t.uuid != id.0);
            }
            (DeleteEditChoice::KeepLocal, Some((remote_entry, remote_parent))) => {
                // Symmetric: restore from remote. Its attachment refs
                // (current and history) index the remote pool, so
                // rebind them before install. Insert under the
                // remote-mirrored parent if it exists locally; fall
                // back to root.
                let mut restored = remote_entry.clone();
                remap.rebind_entry(&mut restored);
                match local_root.group_mut(*remote_parent) {
                    Some(parent) => parent.entries.push(restored),
                    None => local_root.entries.push(restored),
                }
                // Drop local's tombstone (see policy doc above).
                kept_local.insert(id.0);
                local_tombstones.retain(|t| t.uuid != id.0);
            }
            (DeleteEditChoice::AcceptRemoteDelete, None) => {
                // Asymmetric: drop local's entry; tombstone propagates
                // from remote via the standard tombstone-union path.
                let _ = local_root.detach_entry(*id);
            }
            (DeleteEditChoice::AcceptRemoteDelete, Some(_)) => {
                // Symmetric: the deletion is already in place on local;
                // honour it by not restoring. Local's tombstone stays.
            }
        }
    }
    kept_local
}

/// Apply each `entry_conflicts` resolution by per-field merge:
/// clone local as the base, then overwrite the fields only the remote
/// changed and those the caller chose `Remote` for. History merge +
/// pre-merge snapshot per slice 5a.
pub(super) fn apply_entry_conflict_resolutions(
    local_root: &mut Group,
    outcome: &MergeOutcome,
    resolution: &Resolution,
    remap: &mut BinaryPoolRemap<'_>,
) {
    let empty_field_choices: HashMap<String, ConflictSide> = HashMap::new();
    let empty_attachment_choices: HashMap<String, AttachmentChoice> = HashMap::new();
    // Only for an outcome a caller built by hand: `merge` stores a plan for
    // every entry both sides have.
    let no_plan = PerEntryPlan::default();
    for conflict in &outcome.entry_conflicts {
        // Validation requires entries with non-empty deltas to have a
        // resolution entry; for empty deltas it allows the key to be
        // absent. Default to the empty map either way.
        let field_choices = resolution
            .entry_field_choices
            .get(&conflict.entry_id)
            .unwrap_or(&empty_field_choices);
        let attachment_choices = resolution
            .entry_attachment_choices
            .get(&conflict.entry_id)
            .unwrap_or(&empty_attachment_choices);
        let plan = outcome
            .per_entry
            .get(&conflict.entry_id)
            .unwrap_or(&no_plan);
        let icon_choice = resolution
            .entry_icon_choices
            .get(&conflict.entry_id)
            .copied();
        let mut merged = build_resolved_entry(
            conflict,
            plan,
            field_choices,
            attachment_choices,
            icon_choice,
            remap,
        );
        apply_merged_tags(&mut merged, outcome, conflict.entry_id);
        if let Some(slot) = local_root.entry_mut(conflict.entry_id) {
            *slot = merged;
        }
    }
}

/// Overwrite `merged.tags` with the per-entry merged tag set the
/// classifier stashed during `merge`.
///
/// Apply runs only when the entry landed in some bucket, so the
/// no-stash branch is the omitted-entry case and we leave
/// `merged.tags` alone.
pub(super) fn apply_merged_tags(merged: &mut Entry, outcome: &MergeOutcome, id: EntryId) {
    if let Some(plan) = outcome.per_entry.get(&id) {
        merged.tags = plan.merged_tags.iter().cloned().collect();
    }
}

/// Build the post-resolution entry: clone the local side, apply what the
/// classifier settled without the caller (`plan`: what only one side
/// changed), then each `Remote`-chosen field from the conflict's `remote`,
/// then stitch in the combined history plus a snapshot of each side the
/// result differs from.
///
/// So a resolution never loses a change the classifier saw on one side only.
/// What it doesn't compare ([`copy_uncompared`]) comes from the side
/// edited later, or is local's if both were edited in the same second; the
/// other side's stays in the history.
///
/// `remap` translates any history record sourced from `conflict.remote`
/// — its `Attachment::ref_id` values index into the remote vault's
/// binary pool and would be silently stale once installed into local
/// without translation. Current-side attachments are inherited from
/// `conflict.local` (per `<History>` is per-field, not per-attachment
/// in v0.1) and need no translation.
pub(super) fn build_resolved_entry(
    conflict: &EntryConflict,
    plan: &PerEntryPlan,
    field_choices: &HashMap<String, ConflictSide>,
    attachment_choices: &HashMap<String, AttachmentChoice>,
    icon_choice: Option<ConflictSide>,
    remap: &mut BinaryPoolRemap<'_>,
) -> Entry {
    let mut merged = conflict.local.clone();
    // Whole seconds, as the vault file keeps: one side's time can still be
    // the finer one it was edited at, and the other device sees it cut to the second.
    if later_wins(
        second_resolution(conflict.local.times.last_modification_time),
        second_resolution(conflict.remote.times.last_modification_time),
    ) {
        copy_uncompared(&mut merged, &conflict.remote);
    }
    overlay_auto_resolutions(
        &mut merged,
        Side::Local,
        &conflict.local,
        &conflict.remote,
        &plan.field_auto_resolutions,
        plan.icon_auto_resolution,
    );

    for delta in &conflict.field_deltas {
        let choice = field_choices
            .get(&delta.key)
            .copied()
            // Validation should prevent this, but be safe: default to
            // Local (no-op). A missing inner choice means "keep mine".
            .unwrap_or(ConflictSide::Local);
        if matches!(choice, ConflictSide::Local) {
            continue;
        }
        // ConflictSide::Remote — copy from conflict.remote per the
        // delta's kind.
        match delta.kind {
            FieldDeltaKind::LocalOnly => {
                // Remote chose: remove the field locally.
                remove_field(&mut merged, &delta.key);
            }
            FieldDeltaKind::RemoteOnly | FieldDeltaKind::BothDiffer => {
                // Take the remote's value (and protected bit for
                // custom fields).
                copy_field(&mut merged, &conflict.remote, &delta.key);
            }
        }
    }

    // Apply icon choice when the conflict carries an icon_delta.
    // `merged` started as a clone of local, so an absent icon_choice
    // (validation allows it to be Local-equivalent) defaults to the
    // local UUID already in place. Only flip when the caller picked
    // remote.
    if conflict.icon_delta.is_some()
        && let Some(ConflictSide::Remote) = icon_choice
    {
        merged.custom_icon_uuid = conflict.remote.custom_icon_uuid;
    }

    // Apply attachment auto-resolutions per-name. The entry-level
    // "ride along on local" carried local's whole attachment list
    // onto `merged` via the `.clone()` above; reconcile per-name now
    // for any name the classifier had a clear answer on.
    apply_attachment_resolutions(
        &mut merged,
        &conflict.local,
        &conflict.remote,
        &plan.attachment_auto_resolutions,
        remap,
    );

    // Apply caller resolutions for each AttachmentDelta on this
    // conflict. KeepBoth installs both sides with the remote-side
    // renamed; KeepLocal / KeepRemote behaves like the auto-resolution
    // path with the chosen side.
    apply_caller_attachment_choices(
        &mut merged,
        &conflict.local,
        &conflict.remote,
        &conflict.attachment_deltas,
        attachment_choices,
        remap,
    );

    // History stitching mirrors slice 5a's `build_merged_entry` for
    // the auto-resolution paths. Rebind the remote-side history records
    // before merging so the combined result carries only local-pool
    // ref_ids.
    let rebound_remote_history = remap.rebound_history(&conflict.remote.history);
    // Rebind the remote *current* too (history cleared) so it can be added as
    // the rejected-side snapshot below in the local binary pool's ref space.
    let mut remote_current = conflict.remote.clone();
    remote_current.history.clear();
    let rebound_remote_current = remap
        .rebound_history(std::slice::from_ref(&remote_current))
        .pop()
        .unwrap_or(remote_current);
    // After rebinding we're done mutating the binary pool for this
    // entry; the rest of build_resolved_entry needs only a read-only
    // view of it for hashing + history dedup.
    let local_binaries: &[Binary] = remap.local_binaries();
    // Union the two sides' history tombstones — same shape as
    // `build_merged_entry` in tree.rs: a list that doesn't parse reads
    // as empty, and the merged entry then keeps local's list as it was.
    let tombstones: BothSlots<Vec<HistoryTombstone>> = read_both_slots(
        &conflict.local.custom_data,
        &conflict.remote.custom_data,
        TOMBSTONE_CUSTOM_DATA_KEY,
    );
    let unioned_ts = union_history_tombstones(&tombstones.local, &tombstones.remote);
    let ts_set = tombstone_set(&unioned_ts);
    let mut combined = merge_histories(
        Lineage {
            history: &conflict.local.history,
            current: &conflict.local,
            current_binaries: local_binaries,
        },
        Lineage {
            history: &rebound_remote_history,
            current: &conflict.remote,
            current_binaries: remap.remote_binaries(),
        },
        local_binaries,
        &ts_set,
    );
    let mut local_current = conflict.local.clone();
    local_current.history.clear();
    keep_replaced_versions(
        &mut combined,
        &merged,
        [local_current, rebound_remote_current],
        local_binaries,
        &ts_set,
    );
    merged.history = combined;
    settle_slot(
        &mut merged.custom_data,
        &conflict.local.custom_data,
        TOMBSTONE_CUSTOM_DATA_KEY,
        tombstones.parsed,
        &unioned_ts,
        unioned_ts.is_empty(),
    );
    merged
}

/// Non-destructive resolution: preserve BOTH sides' pre-resolution current
/// states in `<History>`, EXCEPT whichever became the resolved value (that
/// side is the live entry, not history). So "keep ours" preserves *theirs*,
/// "keep theirs" preserves *ours*, and a per-field mix preserves both — and
/// there is no history copy of a chosen value the live entry holds whole.
/// (Previously only local's pre-state was snapshotted, which duplicated the
/// current value on a keep-ours resolution and silently dropped the rejected
/// "theirs".)
fn keep_replaced_versions(
    history: &mut Vec<Entry>,
    merged: &Entry,
    currents: [Entry; 2],
    local_binaries: &[Binary],
    tombstones: &TombstoneSet,
) {
    let merged_hash = entry_content_hash(merged, local_binaries);
    for snapshot in currents {
        let snapshot_hash = entry_content_hash(&snapshot, local_binaries);
        // The side that became the resolved value lives as `merged`, not as a
        // history record — skip it (this is the redundant-copy fix). Only if
        // it lives there whole: with the other side's colours or expiry, say,
        // the history is the one place its own are left.
        if snapshot_hash == merged_hash && same_uncompared(merged, &snapshot) {
            continue;
        }
        // Second-resolution mtime comparison, matching `build_merged_entry`
        // and `merge_histories`: ms-stamped engine mtimes vs second-truncated
        // KDBX round-trips would otherwise push a pre-merge snapshot alongside
        // its already-merged twin (Bug A history bloat — see `the design notes`).
        let snapshot_mtime = second_resolution(snapshot.times.last_modification_time);
        if tombstones
            .naming(&snapshot, snapshot_hash, local_binaries)
            .is_some()
        {
            continue;
        }
        let already_present = history.iter().any(|h| {
            second_resolution(h.times.last_modification_time) == snapshot_mtime
                && entry_content_hash(h, local_binaries) == snapshot_hash
        });
        if !already_present {
            history.push(snapshot);
        }
    }
}

/// Reconcile `merged.attachments` against the per-name auto-resolutions
/// from the classifier. `merged` came in as a clone of the entry-level
/// winning side (local or remote); the resolutions describe what the
/// *attachment* classifier decided per name, which may diverge from
/// the entry-level winner for some names.
///
/// For each [`AttachmentAutoResolution`]:
///
/// - "winning side" for *this attachment* is `res.side`.
/// - the merged set should hold the name iff the winning side has it
///   for that name (presence semantics inherited from
///   `classify_three_way` / `Side`);
/// - when the winning side is `Remote`, its `ref_id` indexes into the
///   remote binary pool — translate via `remap`.
///
/// Attachment *conflicts* (not in `resolutions`) are left as-is: they
/// inherit the entry-level winner's bytes by virtue of the upstream
/// clone. The public conflict surface in a later slice will let the
/// caller override that per name.
pub(super) fn apply_attachment_resolutions(
    merged: &mut Entry,
    local_entry: &Entry,
    remote_entry: &Entry,
    resolutions: &[AttachmentAutoResolution],
    remap: &mut BinaryPoolRemap<'_>,
) {
    for res in resolutions {
        let winning_side_entry = match res.side {
            Side::Local => local_entry,
            Side::Remote => remote_entry,
        };
        install_side(merged, winning_side_entry, &res.name, res.side, remap);
    }
}

/// Apply caller resolutions for an [`EntryConflict`]'s attachment_deltas.
///
/// Each delta has an [`AttachmentChoice`] in `choices` (validated to
/// be present and kind-consistent by `validate_resolution`). For
/// `KeepLocal` / `KeepRemote`, the winning side's bytes go onto
/// `merged` (with binary-pool rebinding for remote-side wins). For
/// `KeepBoth`, both sides are kept — local under its original name,
/// remote renamed (defaulting to `"<stem> (remote).<ext>"`, with a
/// counter suffix on collision).
pub(super) fn apply_caller_attachment_choices(
    merged: &mut Entry,
    local_entry: &Entry,
    remote_entry: &Entry,
    deltas: &[AttachmentDelta],
    choices: &HashMap<String, AttachmentChoice>,
    remap: &mut BinaryPoolRemap<'_>,
) {
    for delta in deltas {
        // Validation ensures the delta has a choice and that
        // `KeepBoth` only appears for `BothDiffer` deltas. A missing
        // choice here would be a validation gap, not a user mistake;
        // default conservatively to `KeepLocal`.
        let choice = choices
            .get(&delta.name)
            .cloned()
            .unwrap_or(AttachmentChoice::KeepLocal);
        match choice {
            AttachmentChoice::KeepLocal => {
                install_side(merged, local_entry, &delta.name, Side::Local, remap);
            }
            AttachmentChoice::KeepRemote => {
                install_side(merged, remote_entry, &delta.name, Side::Remote, remap);
            }
            AttachmentChoice::KeepBoth { rename_override } => {
                // Local under its original name; remote under a
                // renamed slot that doesn't collide with any already-
                // present attachment.
                install_side(merged, local_entry, &delta.name, Side::Local, remap);
                let renamed =
                    pick_rename(rename_override.as_deref(), &delta.name, &merged.attachments);
                let Some(remote_att) = remote_entry
                    .attachments
                    .iter()
                    .find(|a| a.name == delta.name)
                else {
                    // Validation should have flagged this — KeepBoth
                    // only valid for BothDiffer where both sides hold
                    // the name. Defensive skip.
                    continue;
                };
                let mut new_att = remote_att.clone();
                new_att.name = renamed;
                if remap.rebind_one(&mut new_att) {
                    merged.attachments.push(new_att);
                }
            }
        }
    }
}

/// Install one side's view of an attachment named `name` onto
/// `merged`: the per-name reconciliation shared by the classifier's
/// auto-resolutions (`apply_attachment_resolutions`) and the caller's
/// attachment choices.
pub(super) fn install_side(
    merged: &mut Entry,
    side_entry: &Entry,
    name: &str,
    side: Side,
    remap: &mut BinaryPoolRemap<'_>,
) {
    // Remote-side refs index into the remote pool; rebind. A remote
    // attachment whose ref addresses no binary has no payload, so it
    // counts as absent.
    let want = side_entry
        .attachments
        .iter()
        .find(|a| a.name == name)
        .cloned();
    let want = match (want, side) {
        (Some(mut att), Side::Remote) => remap.rebind_one(&mut att).then_some(att),
        (want, _) => want,
    };
    match want {
        Some(new_att) => {
            if let Some(pos) = merged.attachments.iter().position(|a| a.name == name) {
                merged.attachments[pos] = new_att;
            } else {
                merged.attachments.push(new_att);
            }
        }
        None => {
            // Chosen side doesn't have this name (e.g. `HonourDeletion`)
            // — drop from merged.
            merged.attachments.retain(|a| a.name != name);
        }
    }
}

/// Pick a rename for the remote-side attachment in a `KeepBoth`
/// resolution. When the caller supplied an override, use it verbatim
/// (no collision-counter applied — the caller is responsible for
/// picking a clean name). When no override, generate the default
/// pattern `"<stem> (remote).<ext>"` (or `"<name> (remote)"` for
/// extension-less names), then append a counter suffix until the
/// resulting name isn't already in `existing`.
pub(super) fn pick_rename(
    override_name: Option<&str>,
    original: &str,
    existing: &[keepass_core::model::Attachment],
) -> String {
    if let Some(n) = override_name {
        return n.to_owned();
    }
    let (stem, ext) = keepass_core::model::split_file_extension(original);
    let mut candidate = format!("{stem} (remote){ext}");
    let mut counter: u32 = 2;
    while existing.iter().any(|a| a.name == candidate) {
        candidate = format!("{stem} (remote {counter}){ext}");
        counter = counter.saturating_add(1);
        // Practical bound: KDBX entries rarely carry thousands of
        // same-stem attachments; if they did, the counter would
        // saturate and the apply step would loop forever on its own
        // output. Break defensively at u32::MAX.
        if counter == u32::MAX {
            break;
        }
    }
    candidate
}
