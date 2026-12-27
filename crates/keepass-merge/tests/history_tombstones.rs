//! Integration tests for the history-tombstone mechanism.
//!
//! These tests exercise the public crate API end-to-end: callers
//! issue tombstones via `add_history_tombstone`, then verify that
//! `merge` + `apply_merge` respect them across the round trips that
//! make up real-world sync scenarios.
//!
//! See `internal design notes` (in the Keys repo)
//! for the §8 test list this file implements.

use chrono::{TimeZone, Utc};
use keepass_core::model::{CustomDataItem, Entry, EntryId, GroupId, Timestamps, Vault};
use keepass_merge::{
    HistoryTombstone, ParkConflictsConfig, Resolution, TOMBSTONE_CUSTOM_DATA_KEY, TombstoneKind,
    add_history_tombstone, apply_merge, apply_merge_park_conflicts, merge, parse_tombstones,
};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Tiny helpers — keep the test bodies declarative.
// ---------------------------------------------------------------------------

fn ts(year: i32, month: u32, day: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).unwrap()
}

fn timestamps_at(year: i32, month: u32, day: u32) -> Timestamps {
    let mut t = Timestamps::default();
    t.last_modification_time = Some(ts(year, month, day));
    t
}

fn entry_with_id(id_byte: u8) -> Entry {
    Entry::empty(EntryId(Uuid::from_u128(u128::from(id_byte))))
}

/// Build a vault containing a single entry. The entry's history is
/// populated from `history_records` (each tuple is a title + mtime).
fn vault_with_entry(
    entry_id: u8,
    current_title: &str,
    current_mtime: (i32, u32, u32),
    history_records: &[(&str, (i32, u32, u32))],
) -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    let mut e = entry_with_id(entry_id);
    e.title = current_title.into();
    e.times = timestamps_at(current_mtime.0, current_mtime.1, current_mtime.2);
    for (title, mtime) in history_records {
        let mut snap = entry_with_id(entry_id);
        snap.title = (*title).into();
        snap.times = timestamps_at(mtime.0, mtime.1, mtime.2);
        e.history.push(snap);
    }
    v.root.entries.push(e);
    v
}

fn first_entry(v: &Vault) -> &Entry {
    v.root.entries.first().expect("vault has no entries")
}

fn first_entry_mut(v: &mut Vault) -> &mut Entry {
    v.root.entries.first_mut().expect("vault has no entries")
}

fn history_titles(e: &Entry) -> Vec<&str> {
    e.history.iter().map(|h| h.title.as_str()).collect()
}

/// Round-trip a merge in the "local absorbs remote" direction with
/// the default (no caller-driven) resolution. Returns the merged
/// vault for assertions.
fn merge_into(mut local: Vault, remote: &Vault) -> Vault {
    let outcome = merge(&local, remote).expect("merge");
    apply_merge(&mut local, remote, &outcome, &Resolution::default()).expect("apply_merge");
    local
}

// ---------------------------------------------------------------------------
// §8.1 — deletion propagates via tombstone.
// ---------------------------------------------------------------------------

#[test]
fn deletion_propagates_via_tombstone() {
    // Local has [A, B] in history after the user deleted C; remote
    // still has [A, B, C]. Without tombstones, merge_histories'
    // additive behaviour would re-introduce C on the local side.
    // With tombstones, C stays gone.
    let mut local = vault_with_entry(
        1,
        "current",
        (2026, 5, 1),
        &[("a", (2026, 1, 1)), ("b", (2026, 2, 1))],
    );
    let remote = vault_with_entry(
        1,
        "current",
        (2026, 5, 1),
        &[
            ("a", (2026, 1, 1)),
            ("b", (2026, 2, 1)),
            ("c", (2026, 3, 1)),
        ],
    );

    // Simulate "the user deleted C on local"; tombstone it.
    let c_snap = remote
        .root
        .entries
        .first()
        .unwrap()
        .history
        .iter()
        .find(|h| h.title == "c")
        .cloned()
        .unwrap();
    add_history_tombstone(
        first_entry_mut(&mut local),
        &c_snap,
        &[],
        TombstoneKind::Removed,
        ts(2026, 5, 24),
    )
    .expect("add tombstone");

    let merged = merge_into(local, &remote);
    let titles: Vec<&str> = first_entry(&merged)
        .history
        .iter()
        .map(|h| h.title.as_str())
        .collect();
    assert!(
        !titles.contains(&"c"),
        "tombstoned record must not resurrect, got {titles:?}"
    );
}

// ---------------------------------------------------------------------------
// §8.2 — tombstones themselves merge via union, NOT via LWW on the
// CustomData value (the load-bearing correctness property).
// ---------------------------------------------------------------------------

#[test]
fn tombstones_themselves_merge_via_union() {
    // Local tombstoned snapshot C (out of common history [A,B,C,D]).
    // Remote independently tombstoned D. After merge, both
    // tombstones must be on the merged side. If standard custom_data
    // LWW were used, one side's tombstone list would silently
    // overwrite the other's.
    let common = &[
        ("a", (2026, 1, 1)),
        ("b", (2026, 2, 1)),
        ("c", (2026, 3, 1)),
        ("d", (2026, 4, 1)),
    ];
    let mut local = vault_with_entry(1, "current", (2026, 5, 1), common);
    let mut remote = vault_with_entry(1, "current", (2026, 5, 1), common);

    let c_snap = first_entry(&local)
        .history
        .iter()
        .find(|h| h.title == "c")
        .cloned()
        .unwrap();
    let d_snap = first_entry(&local)
        .history
        .iter()
        .find(|h| h.title == "d")
        .cloned()
        .unwrap();

    add_history_tombstone(
        first_entry_mut(&mut local),
        &c_snap,
        &[],
        TombstoneKind::Removed,
        ts(2026, 5, 10),
    )
    .unwrap();
    add_history_tombstone(
        first_entry_mut(&mut remote),
        &d_snap,
        &[],
        TombstoneKind::Removed,
        ts(2026, 5, 11),
    )
    .unwrap();

    let merged = merge_into(local, &remote);
    let merged_tombstones: Vec<HistoryTombstone> =
        parse_tombstones(&first_entry(&merged).custom_data).unwrap();
    assert_eq!(
        merged_tombstones.len(),
        2,
        "both sides' tombstones must survive the merge; got {merged_tombstones:?}"
    );

    let merged_titles: Vec<&str> = first_entry(&merged)
        .history
        .iter()
        .map(|h| h.title.as_str())
        .collect();
    assert!(!merged_titles.contains(&"c"));
    assert!(!merged_titles.contains(&"d"));
    assert!(merged_titles.contains(&"a"));
    assert!(merged_titles.contains(&"b"));
}

// ---------------------------------------------------------------------------
// §8.3 — an unaware client that resurrects a tombstoned record gets
// the record re-filtered by the next merge.
// ---------------------------------------------------------------------------

#[test]
fn unaware_resurrection_is_re_filtered() {
    // Local: history [a, b], tombstone for c.
    // Remote (an "unaware" client that added c back): history [a, b, c],
    // no tombstone for c on its side.
    // Merge: c must be filtered out again on local; tombstone must
    // remain on the merged side so future merges keep filtering.
    let mut local = vault_with_entry(
        1,
        "current",
        (2026, 5, 1),
        &[("a", (2026, 1, 1)), ("b", (2026, 2, 1))],
    );
    let remote = vault_with_entry(
        1,
        "current",
        (2026, 5, 1),
        &[
            ("a", (2026, 1, 1)),
            ("b", (2026, 2, 1)),
            ("c", (2026, 3, 1)),
        ],
    );

    let c_snap = remote
        .root
        .entries
        .first()
        .unwrap()
        .history
        .iter()
        .find(|h| h.title == "c")
        .cloned()
        .unwrap();
    add_history_tombstone(
        first_entry_mut(&mut local),
        &c_snap,
        &[],
        TombstoneKind::Removed,
        ts(2026, 5, 24),
    )
    .unwrap();

    let merged = merge_into(local, &remote);
    let titles: Vec<&str> = first_entry(&merged)
        .history
        .iter()
        .map(|h| h.title.as_str())
        .collect();
    assert!(
        !titles.contains(&"c"),
        "tombstoned record must not resurrect even when remote re-introduced it"
    );

    // The tombstone must STILL be on the merged entry so a subsequent
    // sync round against another unaware peer continues to re-filter.
    let surviving: Vec<HistoryTombstone> =
        parse_tombstones(&first_entry(&merged).custom_data).unwrap();
    assert_eq!(
        surviving.len(),
        1,
        "tombstone must persist for next-merge re-filtering"
    );
}

// ---------------------------------------------------------------------------
// §8.4 — null-mtime history records can be tombstoned and respected.
// ---------------------------------------------------------------------------

#[test]
fn null_mtime_records_can_be_tombstoned() {
    // Build local with a history record that has no mtime (KDBX
    // permits this for legacy / broken-metadata records). Tombstone
    // it. Merge against a remote that still has the record. The
    // null-mtime record must drop out of the merged history.
    let mut local = Vault::empty(GroupId(Uuid::nil()));
    let mut e = entry_with_id(1);
    e.title = "current".into();
    e.times = timestamps_at(2026, 5, 1);

    let mut untimed = entry_with_id(1);
    untimed.title = "untimed-loser".into();
    // No mtime — Timestamps::default() leaves last_modification_time as None.
    untimed.times = Timestamps::default();
    e.history.push(untimed.clone());
    local.root.entries.push(e);

    // Remote: same shape (so the record is on both sides too).
    let mut remote = Vault::empty(GroupId(Uuid::nil()));
    let mut e_r = entry_with_id(1);
    e_r.title = "current".into();
    e_r.times = timestamps_at(2026, 5, 1);
    e_r.history.push(untimed.clone());
    remote.root.entries.push(e_r);

    add_history_tombstone(
        first_entry_mut(&mut local),
        &untimed,
        &[],
        TombstoneKind::Removed,
        ts(2026, 5, 24),
    )
    .unwrap();

    let merged = merge_into(local, &remote);
    let titles: Vec<&str> = first_entry(&merged)
        .history
        .iter()
        .map(|h| h.title.as_str())
        .collect();
    assert!(
        !titles.contains(&"untimed-loser"),
        "null-mtime tombstoned record must drop, got {titles:?}"
    );
}

// ---------------------------------------------------------------------------
// Extra: verify the custom_data key choice is the one the doc pins.
// A schema-name change requires migration; locking it down here.
// ---------------------------------------------------------------------------

#[test]
fn custom_data_key_is_the_documented_one() {
    let mut local = vault_with_entry(1, "current", (2026, 5, 1), &[("a", (2026, 1, 1))]);
    let a_snap = first_entry(&local).history.first().cloned().unwrap();
    add_history_tombstone(
        first_entry_mut(&mut local),
        &a_snap,
        &[],
        TombstoneKind::Removed,
        ts(2026, 5, 24),
    )
    .unwrap();

    let key_present = first_entry(&local)
        .custom_data
        .iter()
        .any(|cd| cd.key == TOMBSTONE_CUSTOM_DATA_KEY);
    assert!(
        key_present,
        "expected custom_data key {TOMBSTONE_CUSTOM_DATA_KEY:?}"
    );
}

// ---------------------------------------------------------------------------
// The tombstone pre-pass hashes attachment-bearing records with the
// local binary pool.
// ---------------------------------------------------------------------------

/// One entry whose history holds two records from the same second that
/// differ only in an attachment: `plain` has none, `with_att` carries
/// one from the vault's pool.
fn vault_with_same_second_attachment_twins() -> Vault {
    use keepass_core::model::{Attachment, Binary};
    let mut v = vault_with_entry(1, "current", (2026, 5, 1), &[("v", (2026, 1, 1))]);
    v.binaries = vec![Binary::new(b"payload".to_vec(), false)];
    let e = first_entry_mut(&mut v);
    let mut with_att = e.history[0].clone();
    with_att.attachments = vec![Attachment::new("doc.txt", 0)];
    e.history.push(with_att);
    v
}

fn attachment_counts(e: &Entry) -> Vec<usize> {
    e.history.iter().map(|h| h.attachments.len()).collect()
}

#[test]
fn tombstoning_the_plain_twin_keeps_its_attachment_bearing_twin() {
    // Both copies tombstone the attachment-free record. The entry is
    // otherwise identical on both sides, so it routes to no bucket and
    // only the pre-pass touches it: it must keep the attachment-bearing
    // record, the only copy of that attachment version.
    let mut local = vault_with_same_second_attachment_twins();
    let bins = local.binaries.clone();
    let e = first_entry_mut(&mut local);
    let plain = e.history[0].clone();
    add_history_tombstone(e, &plain, &bins, TombstoneKind::Removed, ts(2026, 5, 2))
        .expect("tombstone");
    let remote = local.clone();

    let merged = merge_into(local, &remote);
    assert_eq!(attachment_counts(first_entry(&merged)), vec![1]);
}

#[test]
fn tombstoning_the_attachment_bearing_twin_drops_it_in_the_pre_pass() {
    // The remote copy tombstoned the attachment-bearing record; local
    // still holds it. The pre-pass must match the tombstone (its hash
    // covers the attachment payload) and drop the record.
    let local = vault_with_same_second_attachment_twins();
    let mut remote = local.clone();
    let bins = remote.binaries.clone();
    let e = first_entry_mut(&mut remote);
    let with_att = e.history[1].clone();
    add_history_tombstone(e, &with_att, &bins, TombstoneKind::Removed, ts(2026, 5, 2))
        .expect("tombstone");

    let merged = merge_into(local, &remote);
    assert_eq!(attachment_counts(first_entry(&merged)), vec![0]);
}

/// The custom data `entry` stores under `key`.
fn slot(entry: &Entry, key: &str) -> Vec<CustomDataItem> {
    entry
        .custom_data
        .iter()
        .filter(|item| item.key == key)
        .cloned()
        .collect()
}

#[test]
fn a_tombstone_list_that_does_not_parse_is_left_as_it_was() {
    // A value written in a form this version can't read: corrupt, or
    // from a newer version.
    let unreadable = "[{\"written by\": \"a newer version\"}]";
    let old = ("old", (2026, 5, 1));
    let a = ("a", (2026, 5, 2));
    // (local, remote) versions of entry 1: remote edited it, local edited
    // it, or both did (a conflict, parked for the caller).
    let edited = |title: &str, day: u32| vault_with_entry(1, title, (2026, 5, day), &[old, a]);
    let unedited = || vault_with_entry(1, "a", (2026, 5, 2), &[old]);
    let scenarios = [
        ("remote edited", unedited(), edited("b", 3)),
        ("local edited", edited("b", 3), unedited()),
        ("both edited", edited("l", 3), edited("r", 4)),
    ];
    for (scenario, local, remote) in &scenarios {
        for unreadable_on_local in [true, false] {
            let case = format!("{scenario}, unreadable on local: {unreadable_on_local}");
            let (mut local, mut remote) = (local.clone(), remote.clone());
            let (unreadable_side, readable_side) = if unreadable_on_local {
                (&mut local, &mut remote)
            } else {
                (&mut remote, &mut local)
            };
            first_entry_mut(unreadable_side)
                .custom_data
                .push(CustomDataItem::new(
                    TOMBSTONE_CUSTOM_DATA_KEY.to_owned(),
                    unreadable.to_owned(),
                    None,
                ));
            let record = first_entry(readable_side).history[0].clone();
            add_history_tombstone(
                first_entry_mut(readable_side),
                &record,
                &[],
                TombstoneKind::Removed,
                ts(2026, 5, 5),
            )
            .unwrap();
            let local_slot = slot(first_entry(&local), TOMBSTONE_CUSTOM_DATA_KEY);

            let outcome = merge(&local, &remote).expect("merge");
            apply_merge_park_conflicts(
                &mut local,
                &remote,
                &outcome,
                &ParkConflictsConfig::with_now(ts(2026, 5, 6)),
            )
            .expect("apply");
            let merged = first_entry(&local);
            assert_eq!(
                slot(merged, TOMBSTONE_CUSTOM_DATA_KEY),
                local_slot,
                "{case}"
            );
            // What the readable list removes is still removed.
            assert!(!history_titles(merged).contains(&"old"), "{case}");
        }
    }
}

#[test]
fn an_old_version_a_merge_writes_carries_no_tombstone_list() {
    let old = ("old", (2026, 5, 1));
    let base = ("base", (2026, 5, 2));
    // Remote edited, local edited, and both (each side kept in turn).
    let cases = [
        (("base", 2), ("b", 3)),
        (("b", 3), ("base", 2)),
        (("l", 3), ("r", 4)),
        (("l", 4), ("r", 3)),
    ];
    for (local, remote) in cases {
        let side = |(title, day): (&str, u32)| {
            let history: &[_] = if title == "base" {
                &[old]
            } else {
                &[old, base]
            };
            let mut v = vault_with_entry(1, title, (2026, 5, day), history);
            let entry = first_entry_mut(&mut v);
            let version = entry.history[0].clone();
            add_history_tombstone(entry, &version, &[], TombstoneKind::Trimmed, ts(2026, 5, 5))
                .unwrap();
            v
        };
        let (mut merged, remote) = (side(local), side(remote));
        let outcome = merge(&merged, &remote).expect("merge");
        let mut resolution = Resolution::default();
        for conflict in &outcome.entry_conflicts {
            let choices = conflict
                .field_deltas
                .iter()
                .map(|delta| (delta.key.clone(), keepass_merge::ConflictSide::Local))
                .collect();
            resolution
                .entry_field_choices
                .insert(conflict.entry_id, choices);
        }
        apply_merge(&mut merged, &remote, &outcome, &resolution).expect("apply");
        let entry = first_entry(&merged);
        assert_eq!(parse_tombstones(&entry.custom_data).unwrap().len(), 1);
        assert_ne!(entry.history.len(), 0, "{local:?}: no old version to check");
        for version in &entry.history {
            let carried = slot(version, TOMBSTONE_CUSTOM_DATA_KEY);
            assert!(carried.is_empty(), "{local:?}: in {}", version.title);
        }
    }
}
