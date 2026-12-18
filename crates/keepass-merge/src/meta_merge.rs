//! Vault-meta merge.
//!
//! The `<Meta>` block carries vault-level scalars (name, description,
//! recycle-bin pointer, history-retention caps, …), the
//! memory-protection flag set, the custom-icon pool, and the
//! vault-level custom-data map. Up until this slice, `apply_merge`
//! never touched `local.meta` — the merged vault carried whichever
//! `Meta` happened to ride along on `local`, silently dropping any
//! changes the user made on the remote side.
//!
//! Per the sync-merge-strategies spec §2.1, each Meta field has its
//! own merge strategy:
//!
//! * Per-field LWW with field-local "changed" timestamps for the
//!   user-edited surfaces (`DatabaseName`, `DatabaseDescription`,
//!   `DefaultUserName`, recycle-bin config).
//! * Per-field LWW arbitrated by `<SettingsChanged>` for everything
//!   that doesn't carry its own per-field timestamp (memory-protection
//!   flags, colour, recommendation policies, maintenance retention).
//! * Max-of-two for the history caps (`HistoryMaxItems`,
//!   `HistoryMaxSize`), "unlimited" counting as the largest: a merge
//!   never shrinks the history another copy keeps.
//! * Max-of-two for advancing-only provenance timestamps
//!   (`SettingsChanged` itself, `RecycleBinChanged`).
//! * Grow-only CRDT for the custom-icon pool, keyed by UUID; per-UUID
//!   collision picks the later `last_modified` so a renamed or
//!   replaced icon's most recent state wins.
//!
//! The vault-level `<Meta><CustomData>` map is intentionally NOT
//! merged per-key here — that's spec item 9 / PR-3.3 territory.
//! Today the vault-level custom-data still rides along on local
//! (matching the pre-slice behaviour); spec item 4b's
//! `keys.cd_tombstones.v1` will fold in once the per-key 3-way
//! foundation lands.
//!
//! `MasterKeyChanged` divergence already aborts the merge upstream
//! (`crate::merge::merge`'s pre-flight check, PR-3.2a). When this
//! function runs, the two sides' `master_key_changed` are either
//! equal or one is `None`; LWW on the `Option<DateTime<Utc>>` value
//! resolves cleanly.

use keepass_core::model::{CustomDataItem, CustomIcon, Meta};

use crate::or_set::union_by_key;
use crate::time::{advance_only_max, later_or_greater_wins, later_wins};

/// Apply the spec §2.1 per-field rules to `local.meta`, taking
/// remote's values where the local-vs-remote arbitration falls to
/// remote. Pure mutation; no errors — `merge::merge`'s master-key
/// pre-flight rejects the hard-fault case before this can run.
pub(crate) fn merge_meta(local: &mut Meta, remote: &Meta) {
    // Scalar facets, split into `merge_meta_scalars` so a consumer that
    // reconciles the icon and custom-data pools separately (keys-engine's
    // owner-rows `ingest_peer`) can reuse the exact scalar LWW rules without
    // double-handling those pools.
    merge_meta_scalars(local, remote);

    // --- Custom-icon pool: grow-only set keyed by UUID. Per-UUID
    // collision keeps the later `last_modified` so a rename or
    // resave on one side propagates.
    local.custom_icons = union_custom_icons(&local.custom_icons, &remote.custom_icons);

    // --- Vault-level `<Meta><CustomData>`: per-key union with LWW
    // arbitration on the per-item `last_modified` timestamp. Spec
    // §2.1 names this "Per-key 3-way (§4)"; without a vault-level LCA
    // the 3-way collapses to "union by key, LWW per key on
    // collision". Audit item 4b's `keys.cd_tombstones.v1` filter will
    // plug in on top of this once it lands.
    local.custom_data = merge_meta_custom_data(&local.custom_data, &remote.custom_data);
}

/// Apply the spec §2.1 per-field rules to the **scalar** `Meta` facets only —
/// the user-edited surfaces (name / description / default-username /
/// recycle-bin config), the settings-arbitrated block, master-key provenance,
/// and the history caps (the more generous wins). Does NOT touch the custom-icon
/// pool or the vault-level custom-data map; `merge_meta` is this plus those
/// two.
///
/// Exposed so keys-engine's owner-rows `ingest_peer` can reuse the identical
/// scalar convergence (it reconciles the icon pool content-addressed and
/// threads resolution records through custom-data on its own path, so it wants
/// the scalars without the pool merges). Sharing one implementation keeps the
/// disk-reconcile and peer-sync paths from drifting on the LWW rules.
pub fn merge_meta_scalars(local: &mut Meta, remote: &Meta) {
    // --- User-edited scalars: per-field LWW on the field's own
    // "*_changed" timestamp. The spec calls for activity-log emission
    // when the remote side wins; that surface lands with audit item 10
    // (PR-3.3) — the merge crate just performs the LWW for now.
    if later_or_greater_wins(
        local.database_name_changed,
        local.database_name.as_str(),
        remote.database_name_changed,
        remote.database_name.as_str(),
    ) {
        crate::events::emit(&crate::MergeEvent::VaultMetaFieldLww {
            field: "DatabaseName",
            local_value: local.database_name.clone(),
            remote_value: remote.database_name.clone(),
        });
        local.database_name.clone_from(&remote.database_name);
        local.database_name_changed = remote.database_name_changed;
    }
    if later_or_greater_wins(
        local.database_description_changed,
        local.database_description.as_str(),
        remote.database_description_changed,
        remote.database_description.as_str(),
    ) {
        crate::events::emit(&crate::MergeEvent::VaultMetaFieldLww {
            field: "DatabaseDescription",
            local_value: local.database_description.clone(),
            remote_value: remote.database_description.clone(),
        });
        local
            .database_description
            .clone_from(&remote.database_description);
        local.database_description_changed = remote.database_description_changed;
    }
    if later_or_greater_wins(
        local.default_username_changed,
        local.default_username.as_str(),
        remote.default_username_changed,
        remote.default_username.as_str(),
    ) {
        crate::events::emit(&crate::MergeEvent::VaultMetaFieldLww {
            field: "DefaultUserName",
            local_value: local.default_username.clone(),
            remote_value: remote.default_username.clone(),
        });
        local.default_username.clone_from(&remote.default_username);
        local.default_username_changed = remote.default_username_changed;
    }

    // --- Recycle bin: enable flag + UUID arbitrated by
    // `recycle_bin_changed`. Treated as a unit so the flag and the
    // pointer move together; otherwise we'd risk
    // `enabled=true, uuid=None` from a partial LWW. A timestamp tie
    // breaks on the (flag, pointer) pair, so two peers that each point
    // the bin at a different group without advancing the timestamp
    // still settle on the same one. That order prefers an enabled bin,
    // and a designated group over none, on purpose: of the arbitrary
    // choices, it's the one that keeps deletes recoverable.
    let bin = |m: &Meta| (m.recycle_bin_enabled, m.recycle_bin_uuid.map(|g| g.0));
    let recycle_changed_winner_remote = later_or_greater_wins(
        local.recycle_bin_changed,
        &bin(local),
        remote.recycle_bin_changed,
        &bin(remote),
    );
    if recycle_changed_winner_remote {
        local.recycle_bin_enabled = remote.recycle_bin_enabled;
        local.recycle_bin_uuid = remote.recycle_bin_uuid;
    }
    // RecycleBinChanged itself is max-of-two: it's a provenance
    // timestamp that should only advance.
    local.recycle_bin_changed =
        advance_only_max(local.recycle_bin_changed, remote.recycle_bin_changed);

    // --- Settings-arbitrated scalars: LWW on `settings_changed`,
    // which advances every time any other Meta setting is edited.
    let settings_remote_wins = later_wins(local.settings_changed, remote.settings_changed);
    if settings_remote_wins {
        local.memory_protection = remote.memory_protection;
        local.color.clone_from(&remote.color);
        local.maintenance_history_days = remote.maintenance_history_days;
        // Master-key *policy* values (rec / force) — distinct from the
        // master-key disagreement check in `crate::merge::merge`.
        // Those are policy recommendations; LWW-ing them under
        // settings_changed matches their meaning. The actual key
        // material divergence is the spec §6 hard-fault, already
        // covered.
        local.master_key_change_rec = remote.master_key_change_rec;
        local.master_key_change_force = remote.master_key_change_force;
    }
    // SettingsChanged itself is max-of-two (advances).
    local.settings_changed = advance_only_max(local.settings_changed, remote.settings_changed);

    // --- MasterKeyChanged: spec §6 hard fault on disagreement is
    // upstream of this. If we got here, the two sides' values are
    // either equal or one is None; max-of-two preserves whichever is
    // concrete.
    local.master_key_changed =
        advance_only_max(local.master_key_changed, remote.master_key_changed);

    // --- History caps: max-of-two with the "unlimited" sentinel (`-1`)
    // treated as infinity. The caps carry no timestamp, and a consumer
    // prunes every entry's history to the merged cap, so taking the
    // smaller one let a single copy that wrote a low cap (0, say) drain
    // and tombstone the history on every replica, and the cap could
    // never be raised again. The more generous cap can't lose history.
    // The trade-off: lowering a cap on one copy no longer shrinks the
    // others' history; it reverts on the next merge.
    let prev_max_items = local.history_max_items;
    local.history_max_items = max_with_unlimited(local.history_max_items, remote.history_max_items);
    if prev_max_items != remote.history_max_items && prev_max_items != local.history_max_items {
        crate::events::emit(&crate::MergeEvent::HistoryRetentionConverged {
            local_max_items: prev_max_items,
            remote_max_items: remote.history_max_items,
            picked_max_items: local.history_max_items,
        });
    }
    local.history_max_size = max_with_unlimited(local.history_max_size, remote.history_max_size);

    // NOTE: `generator`, `header_hash`, `unknown_xml` are not merged
    // per the spec. `generator` is overwritten by whichever writer
    // emits the next save; `header_hash` is KDBX3 belt-and-braces
    // that gets recomputed on write; `unknown_xml` is per-side
    // round-trip ballast. The custom-icon pool and vault-level
    // custom-data are merged by `merge_meta`, not here.
}

/// `max` with any negative value (`HistoryMaxItems` / `HistoryMaxSize`
/// use `-1` as the "unlimited" sentinel) treated as infinity. So
/// `max(7, -1) = -1`, `max(-1, 30) = -1`, `max(7, 30) = 30`,
/// `max(0, 7) = 7`. Any negative input comes out as `-1`, the canonical
/// "unlimited". Generic over the signed integer width so the `i32`
/// (`HistoryMaxItems`) and `i64` (`HistoryMaxSize`) callers share one
/// implementation; `From<i8>` supplies the `0`/`-1` constants.
fn max_with_unlimited<T: Ord + Copy + From<i8>>(a: T, b: T) -> T {
    let zero = T::from(0);
    if a < zero || b < zero {
        T::from(-1)
    } else {
        a.max(b)
    }
}

/// Per-key union of two `<Meta><CustomData>` lists. Keys present on
/// either side land in the merged result; per-key value collisions
/// arbitrate by LWW on each item's `last_modified` field, with a
/// concrete `Some` always winning over `None` (a writer that set the
/// timestamp positively recorded the edit). Output is sorted by key
/// so the merge is deterministic.
///
/// The conflict-resolution list is set-unioned instead; when either
/// side's list doesn't parse, local's (`a`'s) is kept exactly as it was
/// (see [`crate::or_set::BothSlots::parsed`]).
fn merge_meta_custom_data(a: &[CustomDataItem], b: &[CustomDataItem]) -> Vec<CustomDataItem> {
    use std::collections::HashMap;

    use crate::conflict_resolution::{CONFLICT_RESOLUTION_CUSTOM_DATA_KEY, ConflictResolution};
    use crate::or_set::{BothSlots, read_both_slots, settle_slot};

    let mut by_key: HashMap<&str, &CustomDataItem> = HashMap::new();
    for item in a.iter().chain(b.iter()) {
        // The conflict-resolution list is a CRDT set, not an LWW scalar —
        // two peers can resolve different conflicts independently and both
        // decisions must survive. Skip it here; it's set-unioned below.
        if item.key == CONFLICT_RESOLUTION_CUSTOM_DATA_KEY {
            continue;
        }
        match by_key.get(item.key.as_str()).copied() {
            None => {
                by_key.insert(item.key.as_str(), item);
            }
            Some(existing) if item.value == existing.value => {
                // Same value on both sides — pick the entry with the
                // later (or any concrete) `last_modified` so the
                // merged timestamp is the freshest one we've seen.
                if later_wins(existing.last_modified, item.last_modified) {
                    by_key.insert(item.key.as_str(), item);
                }
            }
            Some(existing) => {
                // Value disagreement — LWW on `last_modified`.
                if later_wins(existing.last_modified, item.last_modified) {
                    by_key.insert(item.key.as_str(), item);
                }
            }
        }
    }
    let mut out: Vec<CustomDataItem> = by_key.into_values().cloned().collect();

    // Set-union the conflict-resolution CRDT separately (skipped above).
    // A list that doesn't parse reads as empty and doesn't fail the
    // merge; local's list is then kept as it was.
    let resolutions: BothSlots<Vec<ConflictResolution>> =
        read_both_slots(a, b, CONFLICT_RESOLUTION_CUSTOM_DATA_KEY);
    let unioned = crate::conflict_resolution::union_conflict_resolutions(
        &resolutions.local,
        &resolutions.remote,
    );
    settle_slot(
        &mut out,
        a,
        CONFLICT_RESOLUTION_CUSTOM_DATA_KEY,
        resolutions.parsed,
        &unioned,
        unioned.is_empty(),
    );

    out.sort_by(|x, y| x.key.cmp(&y.key));
    out
}

/// Grow-only union of two custom-icon pools keyed by `uuid`. On
/// per-UUID collision the icon with the later `last_modified` wins
/// (so a user's most recent rename / image-replace propagates).
/// Output is sorted by UUID so the merge is deterministic per
/// `(local, remote)` pair.
fn union_custom_icons(a: &[CustomIcon], b: &[CustomIcon]) -> Vec<CustomIcon> {
    union_by_key(
        a,
        b,
        |i| i.uuid,
        |cand, inc| later_wins(inc.last_modified, cand.last_modified),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, TimeZone as _, Utc};

    fn at(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap()
    }

    #[test]
    fn an_unreadable_conflict_resolution_list_is_kept_as_local_holds_it() {
        use crate::conflict_resolution::{
            CONFLICT_RESOLUTION_CUSTOM_DATA_KEY, ConflictKind, ConflictResolution,
            add_conflict_resolution,
        };
        let unreadable = vec![CustomDataItem::new(
            CONFLICT_RESOLUTION_CUSTOM_DATA_KEY.to_owned(),
            "[{\"written by\": \"a newer version\"}]".to_owned(),
            None,
        )];
        let mut readable = Vec::new();
        add_conflict_resolution(
            &mut readable,
            &ConflictResolution::new(
                uuid::Uuid::from_u128(1),
                ConflictKind::Icon,
                None,
                at(2026, 5, 1),
                None,
            ),
        )
        .unwrap();
        for (local, remote) in [(&unreadable, &readable), (&readable, &unreadable)] {
            assert_eq!(&merge_meta_custom_data(local, remote), local);
        }
    }

    fn fresh() -> Meta {
        Meta::default()
    }

    #[test]
    fn database_name_lww_takes_newer_side() {
        let mut l = fresh();
        l.database_name = "Local".into();
        l.database_name_changed = Some(at(2026, 4, 1));
        let mut r = fresh();
        r.database_name = "Remote".into();
        r.database_name_changed = Some(at(2026, 5, 1));
        merge_meta(&mut l, &r);
        assert_eq!(l.database_name, "Remote");
        assert_eq!(l.database_name_changed, Some(at(2026, 5, 1)));
    }

    #[test]
    fn database_name_lww_keeps_local_when_local_is_newer() {
        let mut l = fresh();
        l.database_name = "Local".into();
        l.database_name_changed = Some(at(2026, 5, 1));
        let mut r = fresh();
        r.database_name = "Remote".into();
        r.database_name_changed = Some(at(2026, 4, 1));
        merge_meta(&mut l, &r);
        assert_eq!(l.database_name, "Local");
    }

    #[test]
    fn absent_local_change_loses_to_concrete_remote_change() {
        let mut l = fresh();
        l.database_name = "Default".into();
        // local *_changed stays None
        let mut r = fresh();
        r.database_name = "Remote".into();
        r.database_name_changed = Some(at(2026, 5, 1));
        merge_meta(&mut l, &r);
        assert_eq!(l.database_name, "Remote");
    }

    #[test]
    fn history_max_items_takes_the_more_generous_cap_with_unlimited_on_top() {
        for (local, remote, merged) in [
            (7, 30, 30),
            (30, 7, 30),
            (-1, 7, -1),
            (7, -1, -1),
            (-1, -1, -1),
        ] {
            let mut l = fresh();
            l.history_max_items = local;
            let mut r = fresh();
            r.history_max_items = remote;
            merge_meta(&mut l, &r);
            assert_eq!(l.history_max_items, merged, "max({local}, {remote})");
        }
    }

    #[test]
    fn a_zero_history_cap_from_either_side_does_not_win() {
        let defaults = fresh();
        let mut zeroed = fresh();
        zeroed.history_max_items = 0;
        zeroed.history_max_size = 0;
        for (mut l, r) in [(zeroed.clone(), fresh()), (fresh(), zeroed.clone())] {
            merge_meta(&mut l, &r);
            assert_eq!(l.history_max_items, defaults.history_max_items);
            assert_eq!(l.history_max_size, defaults.history_max_size);
        }
    }

    #[test]
    fn history_max_size_takes_the_more_generous_cap_with_unlimited_on_top() {
        let mut l = fresh();
        l.history_max_size = 1024;
        let mut r = fresh();
        r.history_max_size = -1;
        merge_meta(&mut l, &r);
        assert_eq!(l.history_max_size, -1);
    }

    #[test]
    fn settings_changed_advances_via_max() {
        let mut l = fresh();
        l.settings_changed = Some(at(2026, 4, 1));
        let mut r = fresh();
        r.settings_changed = Some(at(2026, 5, 1));
        merge_meta(&mut l, &r);
        assert_eq!(l.settings_changed, Some(at(2026, 5, 1)));
    }

    #[test]
    fn settings_arbitrated_fields_swap_together_when_remote_wins() {
        let mut l = fresh();
        l.color = "#000000".into();
        l.maintenance_history_days = 365;
        l.settings_changed = Some(at(2026, 4, 1));
        let mut r = fresh();
        r.color = "#FF00FF".into();
        r.maintenance_history_days = 90;
        r.settings_changed = Some(at(2026, 5, 1));
        merge_meta(&mut l, &r);
        assert_eq!(l.color, "#FF00FF");
        assert_eq!(l.maintenance_history_days, 90);
    }

    #[test]
    fn recycle_bin_flag_and_uuid_swap_together_via_recycle_bin_changed() {
        use keepass_core::model::GroupId;
        use uuid::Uuid;
        let mut l = fresh();
        l.recycle_bin_enabled = false;
        l.recycle_bin_uuid = None;
        l.recycle_bin_changed = Some(at(2026, 4, 1));
        let mut r = fresh();
        r.recycle_bin_enabled = true;
        r.recycle_bin_uuid = Some(GroupId(Uuid::from_u128(0x00c0_ffee)));
        r.recycle_bin_changed = Some(at(2026, 5, 1));
        merge_meta(&mut l, &r);
        assert!(l.recycle_bin_enabled);
        assert_eq!(
            l.recycle_bin_uuid,
            Some(GroupId(Uuid::from_u128(0x00c0_ffee)))
        );
        assert_eq!(l.recycle_bin_changed, Some(at(2026, 5, 1)));
    }

    /// Merging in either direction must give the same result — the
    /// property a timestamp tie used to break.
    fn converges(l: &Meta, r: &Meta) -> (Meta, Meta) {
        let mut at_l = l.clone();
        merge_meta_scalars(&mut at_l, r);
        let mut at_r = r.clone();
        merge_meta_scalars(&mut at_r, l);
        (at_l, at_r)
    }

    #[test]
    fn recycle_bin_pointer_tie_converges_on_both_sides() {
        use keepass_core::model::GroupId;
        use uuid::Uuid;
        let mut l = fresh();
        l.recycle_bin_enabled = true;
        l.recycle_bin_uuid = Some(GroupId(Uuid::from_u128(0xa)));
        l.recycle_bin_changed = Some(at(2026, 4, 1));
        let mut r = l.clone();
        r.recycle_bin_uuid = Some(GroupId(Uuid::from_u128(0xb)));
        let (at_l, at_r) = converges(&l, &r);
        assert_eq!(at_l.recycle_bin_uuid, at_r.recycle_bin_uuid);
        assert_eq!(at_l.recycle_bin_uuid, Some(GroupId(Uuid::from_u128(0xb))));
    }

    #[test]
    fn recycle_bin_tie_prefers_a_designated_bin_over_none() {
        use keepass_core::model::GroupId;
        use uuid::Uuid;
        let mut l = fresh();
        l.recycle_bin_enabled = true;
        l.recycle_bin_uuid = None;
        l.recycle_bin_changed = Some(at(2026, 4, 1));
        let mut r = l.clone();
        r.recycle_bin_uuid = Some(GroupId(Uuid::from_u128(0xb)));
        let (at_l, at_r) = converges(&l, &r);
        assert_eq!(at_l.recycle_bin_uuid, Some(GroupId(Uuid::from_u128(0xb))));
        assert_eq!(at_r.recycle_bin_uuid, Some(GroupId(Uuid::from_u128(0xb))));
    }

    #[test]
    fn recycle_bin_strictly_newer_side_still_wins_over_a_greater_pointer() {
        use keepass_core::model::GroupId;
        use uuid::Uuid;
        let mut l = fresh();
        l.recycle_bin_enabled = true;
        l.recycle_bin_uuid = Some(GroupId(Uuid::from_u128(0xa)));
        l.recycle_bin_changed = Some(at(2026, 5, 1));
        let mut r = l.clone();
        r.recycle_bin_uuid = Some(GroupId(Uuid::from_u128(0xb)));
        r.recycle_bin_changed = Some(at(2026, 4, 1));
        let (at_l, at_r) = converges(&l, &r);
        assert_eq!(at_l.recycle_bin_uuid, Some(GroupId(Uuid::from_u128(0xa))));
        assert_eq!(at_r.recycle_bin_uuid, Some(GroupId(Uuid::from_u128(0xa))));
    }

    #[test]
    fn stamped_local_edit_beats_a_stale_remote_that_sorts_higher() {
        // The tie-break must only decide ties: a freshly stamped edit
        // wins even when the stale value it replaced is the "greater".
        let mut l = fresh();
        l.database_name = "Alpha".into();
        l.database_name_changed = Some(at(2026, 5, 1));
        let mut r = fresh();
        r.database_name = "Zeta".into();
        r.database_name_changed = Some(at(2026, 4, 1));
        let (at_l, at_r) = converges(&l, &r);
        assert_eq!(at_l.database_name, "Alpha");
        assert_eq!(at_r.database_name, "Alpha");
    }

    #[test]
    fn user_edited_scalar_ties_converge_on_both_sides() {
        let mut l = fresh();
        l.database_name = "Alpha".into();
        l.database_description = "one".into();
        l.default_username = "a".into();
        l.database_name_changed = Some(at(2026, 4, 1));
        l.database_description_changed = Some(at(2026, 4, 1));
        l.default_username_changed = Some(at(2026, 4, 1));
        let mut r = l.clone();
        r.database_name = "Beta".into();
        r.database_description = "two".into();
        r.default_username = "b".into();
        let (at_l, at_r) = converges(&l, &r);
        assert_eq!(at_l, at_r);
        assert_eq!(at_l.database_name, "Beta");
    }

    #[test]
    fn custom_icons_union_keeps_disjoint_uuids_from_both_sides() {
        use uuid::Uuid;
        let icon_a = CustomIcon::new(Uuid::from_u128(1), b"A".to_vec(), "A".into(), None);
        let icon_b = CustomIcon::new(Uuid::from_u128(2), b"B".to_vec(), "B".into(), None);
        let mut l = fresh();
        l.custom_icons.push(icon_a.clone());
        let mut r = fresh();
        r.custom_icons.push(icon_b.clone());
        merge_meta(&mut l, &r);
        let uuids: std::collections::HashSet<Uuid> =
            l.custom_icons.iter().map(|i| i.uuid).collect();
        assert!(uuids.contains(&icon_a.uuid));
        assert!(uuids.contains(&icon_b.uuid));
    }

    #[test]
    fn custom_icons_per_uuid_collision_takes_later_last_modified() {
        use uuid::Uuid;
        let uuid = Uuid::from_u128(1);
        let icon_old = CustomIcon::new(
            uuid,
            b"old".to_vec(),
            "old-name".into(),
            Some(at(2026, 4, 1)),
        );
        let icon_new = CustomIcon::new(
            uuid,
            b"new".to_vec(),
            "new-name".into(),
            Some(at(2026, 5, 1)),
        );
        let mut l = fresh();
        l.custom_icons.push(icon_old);
        let mut r = fresh();
        r.custom_icons.push(icon_new);
        merge_meta(&mut l, &r);
        assert_eq!(l.custom_icons.len(), 1);
        assert_eq!(l.custom_icons[0].name, "new-name");
    }

    fn cd(key: &str, value: &str, last_modified: Option<DateTime<Utc>>) -> CustomDataItem {
        CustomDataItem::new(key.to_string(), value.to_string(), last_modified)
    }

    #[test]
    fn meta_custom_data_unions_disjoint_keys_from_both_sides() {
        let mut l = fresh();
        l.custom_data
            .push(cd("plugin.a.setting", "L-only", Some(at(2026, 4, 1))));
        let mut r = fresh();
        r.custom_data
            .push(cd("plugin.b.setting", "R-only", Some(at(2026, 4, 1))));
        merge_meta(&mut l, &r);
        let keys: std::collections::HashSet<&str> =
            l.custom_data.iter().map(|i| i.key.as_str()).collect();
        assert!(keys.contains("plugin.a.setting"));
        assert!(keys.contains("plugin.b.setting"));
    }

    #[test]
    fn meta_custom_data_lww_picks_later_modified_on_key_collision() {
        let mut l = fresh();
        l.custom_data
            .push(cd("plugin.x", "old", Some(at(2026, 4, 1))));
        let mut r = fresh();
        r.custom_data
            .push(cd("plugin.x", "new", Some(at(2026, 5, 1))));
        merge_meta(&mut l, &r);
        assert_eq!(l.custom_data.len(), 1);
        assert_eq!(l.custom_data[0].value, "new");
    }

    #[test]
    fn meta_custom_data_concrete_modified_beats_none() {
        let mut l = fresh();
        l.custom_data.push(cd("plugin.x", "none-side", None));
        let mut r = fresh();
        r.custom_data
            .push(cd("plugin.x", "remote-wins", Some(at(2026, 4, 1))));
        merge_meta(&mut l, &r);
        assert_eq!(l.custom_data.len(), 1);
        assert_eq!(l.custom_data[0].value, "remote-wins");
    }

    #[test]
    fn memory_protection_swaps_when_remote_settings_changed_wins() {
        let mut l = fresh();
        l.memory_protection.protect_title = true;
        l.settings_changed = Some(at(2026, 4, 1));
        let mut r = fresh();
        r.memory_protection.protect_title = false;
        r.memory_protection.protect_url = true;
        r.settings_changed = Some(at(2026, 5, 1));
        merge_meta(&mut l, &r);
        assert!(!l.memory_protection.protect_title);
        assert!(l.memory_protection.protect_url);
    }
}
