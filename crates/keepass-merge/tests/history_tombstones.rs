//! Integration tests for the history-tombstone mechanism.
//!
//! These tests exercise the public crate API end-to-end: callers
//! issue tombstones via `add_history_tombstone`, then verify that
//! `merge` + `apply_merge` respect them across the round trips that
//! make up real-world sync scenarios.
//!
//! See `internal design notes` (in the Keys repo)
//! for the §8 test list this file implements.

use std::fmt::Write as _;

use chrono::{TimeZone, Utc};
use keepass_core::model::{
    Attachment, Binary, CustomDataItem, Entry, EntryId, GroupId, Timestamps, Vault,
};
use keepass_merge::{
    ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY, Classification, Granularity, HistoryTombstone,
    ParkConflictsConfig, Resolution, TAG_STATE_CUSTOM_DATA_KEY, TOMBSTONE_CUSTOM_DATA_KEY,
    TombstoneReason, add_history_tombstone, apply_merge, apply_merge_park_conflicts, classify,
    merge, parse_tombstones, reconcile_history_tombstones,
};
use sha2::{Digest, Sha256};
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

/// Build a standalone entry (no vault wrapper) with `current` as its
/// live title and a history list. Used by the `reconcile_history_tombstones`
/// tests, which exercise the per-entry peer-pull path directly.
fn entry_with_history(id_byte: u8, history_records: &[(&str, (i32, u32, u32))]) -> Entry {
    let mut e = entry_with_id(id_byte);
    e.title = "current".into();
    e.times = timestamps_at(2026, 5, 1);
    for (title, mtime) in history_records {
        let mut snap = entry_with_id(id_byte);
        snap.title = (*title).into();
        snap.times = timestamps_at(mtime.0, mtime.1, mtime.2);
        e.history.push(snap);
    }
    e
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
        TombstoneReason::UserDelete,
        None,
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
        TombstoneReason::UserDelete,
        None,
        ts(2026, 5, 10),
    )
    .unwrap();
    add_history_tombstone(
        first_entry_mut(&mut remote),
        &d_snap,
        &[],
        TombstoneReason::UserDelete,
        None,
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
        TombstoneReason::UserDelete,
        None,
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
        TombstoneReason::UserDelete,
        None,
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
        TombstoneReason::UserDelete,
        None,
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
// `reconcile_history_tombstones` — carries a peer's history deletions to an
// entry whose conflict with that peer is held.
// ---------------------------------------------------------------------------

#[test]
fn reconcile_propagates_peer_deletion_and_is_idempotent() {
    // peer (the deleter): had [a, b, c], scrubbed b → history [a, c] + tombstone.
    let mut peer = entry_with_history(
        1,
        &[
            ("a", (2026, 1, 1)),
            ("b", (2026, 2, 1)),
            ("c", (2026, 3, 1)),
        ],
    );
    let b_snap = peer
        .history
        .iter()
        .find(|h| h.title == "b")
        .cloned()
        .unwrap();
    add_history_tombstone(
        &mut peer,
        &b_snap,
        &[],
        TombstoneReason::UserDelete,
        None,
        ts(2026, 5, 24),
    )
    .unwrap();
    assert_eq!(history_titles(&peer), ["a", "c"]);

    // local (unaware): still holds the full history, no tombstone.
    let mut local = entry_with_history(
        1,
        &[
            ("a", (2026, 1, 1)),
            ("b", (2026, 2, 1)),
            ("c", (2026, 3, 1)),
        ],
    );

    let changed = reconcile_history_tombstones(&mut local, &peer, &[]).unwrap();
    assert!(changed, "local must change: b pruned and tombstone adopted");
    assert_eq!(
        history_titles(&local),
        ["a", "c"],
        "the tombstoned record must be pruned from local history"
    );
    assert_eq!(
        parse_tombstones(&local.custom_data).unwrap().len(),
        1,
        "the peer's tombstone must be adopted onto local"
    );

    // Idempotent: a second reconcile against the same peer is a no-op,
    // which is what makes the real sync loop terminate.
    let again = reconcile_history_tombstones(&mut local, &peer, &[]).unwrap();
    assert!(!again, "second reconcile must report no change (loop-safe)");
    assert_eq!(history_titles(&local), ["a", "c"]);
}

#[test]
fn reconcile_unions_independent_deletions_symmetrically() {
    // A and B each scrub a different record out of common history
    // [a, b, c, d]: A deletes b, B deletes c. After a bidirectional
    // reconcile both must agree on [a, d] with both tombstones.
    let common = &[
        ("a", (2026, 1, 1)),
        ("b", (2026, 2, 1)),
        ("c", (2026, 3, 1)),
        ("d", (2026, 4, 1)),
    ];
    let mut a = entry_with_history(1, common);
    let b_snap = a.history.iter().find(|h| h.title == "b").cloned().unwrap();
    add_history_tombstone(
        &mut a,
        &b_snap,
        &[],
        TombstoneReason::UserDelete,
        None,
        ts(2026, 5, 10),
    )
    .unwrap();
    let mut b = entry_with_history(1, common);
    let c_snap = b.history.iter().find(|h| h.title == "c").cloned().unwrap();
    add_history_tombstone(
        &mut b,
        &c_snap,
        &[],
        TombstoneReason::UserDelete,
        None,
        ts(2026, 5, 11),
    )
    .unwrap();

    // Sync both directions.
    reconcile_history_tombstones(&mut a, &b, &[]).unwrap(); // a learns c-deletion
    reconcile_history_tombstones(&mut b, &a, &[]).unwrap(); // b learns b-deletion

    assert_eq!(history_titles(&a), ["a", "d"]);
    assert_eq!(history_titles(&b), ["a", "d"]);
    assert_eq!(parse_tombstones(&a.custom_data).unwrap().len(), 2);
    assert_eq!(parse_tombstones(&b.custom_data).unwrap().len(), 2);
}

/// The peer deleted a version this copy never held. Recording that would say
/// this copy went through it, and against a third copy still on it, this
/// one would seem to have changed its title back.
#[test]
fn reconcile_takes_no_tombstone_of_a_version_it_never_held() {
    let base = entry_with_history(1, &[]);
    let edited = |from: &Entry, day, title: &str, username: &str| {
        let mut e = from.clone();
        let mut old = from.clone();
        old.history.clear();
        old.custom_data.clear();
        e.history.push(old);
        e.title = title.into();
        e.username = username.into();
        e.times.last_modification_time = Some(ts(2026, 6, day));
        e
    };
    let third = edited(&base, 1, "retitled", "");
    let mut peer = edited(&third, 3, "retitled", "peer");
    add_history_tombstone(
        &mut peer,
        &third,
        &[],
        TombstoneReason::UserDelete,
        None,
        ts(2026, 6, 4),
    )
    .unwrap();
    // Both renamed the user, so the conflict with the peer is held.
    let mut local = edited(&base, 2, &base.title, "local");

    let changed = reconcile_history_tombstones(&mut local, &peer, &[]).unwrap();
    assert!(!changed, "local holds nothing the peer deleted");
    match classify(&local, &third, &[], &[], Granularity::Field) {
        Classification::AutoMerged { merged, .. } => {
            assert_eq!((&*merged.title, &*merged.username), ("retitled", "local"));
        }
        other => panic!("expected AutoMerged, got {other:?}"),
    }
}

#[test]
fn reconcile_without_tombstones_is_a_noop() {
    // The two sides differ in history depth but neither carries a
    // tombstone. Depth divergence is legitimate (sync excludes history
    // from the convergence digest); only a tombstone propagates a
    // deletion — so reconcile must NOT resurrect or import peer-only
    // records, and must report no change.
    let mut local = entry_with_history(1, &[("a", (2026, 1, 1)), ("b", (2026, 2, 1))]);
    let peer = entry_with_history(
        1,
        &[
            ("a", (2026, 1, 1)),
            ("b", (2026, 2, 1)),
            ("c", (2026, 3, 1)),
        ],
    );
    let changed = reconcile_history_tombstones(&mut local, &peer, &[]).unwrap();
    assert!(!changed, "no tombstone on either side ⇒ no change");
    assert_eq!(history_titles(&local), ["a", "b"]);
    assert_eq!(
        parse_tombstones(&local.custom_data).unwrap(),
        [] as [keepass_merge::HistoryTombstone; 0]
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
    add_history_tombstone(
        e,
        &plain,
        &bins,
        TombstoneReason::QuotaTrim,
        None,
        ts(2026, 5, 2),
    )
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
    add_history_tombstone(
        e,
        &with_att,
        &bins,
        TombstoneReason::UserDelete,
        None,
        ts(2026, 5, 2),
    )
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
    let payload = b"attached";
    let hash = Sha256::digest(payload)
        .iter()
        .fold(String::new(), |mut hex, b| {
            // Writing to a String can't fail.
            let _ = write!(hex, "{b:02x}");
            hex
        });
    let at = "2026-05-05T00:00:00Z";
    // The attachment and tag-state slots, with a value that removes the
    // entry's attachment `f` and its tag `t`. The history slot's value is
    // written by `add_history_tombstone`, removing the record `old`.
    let readable = |key: &str| match key {
        ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY => {
            format!(r#"[{{"filename":"f","hash":"{hash}","at":"{at}"}}]"#)
        }
        _ => format!(r#"{{"remove":{{"t":{{"at":"{at}"}}}}}}"#),
    };
    let old = ("old", (2026, 5, 1));
    let a = ("a", (2026, 5, 2));
    // (local, remote) versions of entry 1, each holding the attachment
    // and the tag: remote edited it, local edited it, or both did (a
    // conflict, parked for the caller).
    let with_extras = |mut v: Vault| {
        v.binaries.push(Binary::new(payload.to_vec(), false));
        let entry = first_entry_mut(&mut v);
        entry.attachments.push(Attachment::new("f", 0));
        entry.tags.push("t".to_owned());
        v
    };
    let edited =
        |title: &str, day: u32| with_extras(vault_with_entry(1, title, (2026, 5, day), &[old, a]));
    let unedited = || with_extras(vault_with_entry(1, "a", (2026, 5, 2), &[old]));
    let scenarios = [
        ("remote edited", unedited(), edited("b", 3)),
        ("local edited", edited("b", 3), unedited()),
        ("both edited", edited("l", 3), edited("r", 4)),
    ];
    let keys = [
        TOMBSTONE_CUSTOM_DATA_KEY,
        ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY,
        TAG_STATE_CUSTOM_DATA_KEY,
    ];
    for key in keys {
        for (scenario, local, remote) in &scenarios {
            for unreadable_on_local in [true, false] {
                let case = format!("{key}, {scenario}, unreadable on local: {unreadable_on_local}");
                let (mut local, mut remote) = (local.clone(), remote.clone());
                let (unreadable_side, readable_side) = if unreadable_on_local {
                    (&mut local, &mut remote)
                } else {
                    (&mut remote, &mut local)
                };
                first_entry_mut(unreadable_side)
                    .custom_data
                    .push(CustomDataItem::new(
                        key.to_owned(),
                        unreadable.to_owned(),
                        None,
                    ));
                if key == TOMBSTONE_CUSTOM_DATA_KEY {
                    let record = first_entry(readable_side).history[0].clone();
                    add_history_tombstone(
                        first_entry_mut(readable_side),
                        &record,
                        &[],
                        TombstoneReason::UserDelete,
                        None,
                        ts(2026, 5, 5),
                    )
                    .unwrap();
                } else {
                    first_entry_mut(readable_side)
                        .custom_data
                        .push(CustomDataItem::new(key.to_owned(), readable(key), None));
                }
                let local_slot = slot(first_entry(&local), key);

                let outcome = merge(&local, &remote).expect("merge");
                apply_merge_park_conflicts(
                    &mut local,
                    &remote,
                    &outcome,
                    &ParkConflictsConfig::with_now(ts(2026, 5, 6)),
                )
                .expect("apply");
                let merged = first_entry(&local);
                assert_eq!(slot(merged, key), local_slot, "{case}");
                // What the readable list removes is still removed.
                let removed = match key {
                    TOMBSTONE_CUSTOM_DATA_KEY => history_titles(merged).contains(&"old"),
                    ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY => {
                        merged.attachments.iter().any(|att| att.name == "f")
                    }
                    _ => merged.tags.iter().any(|tag| tag == "t"),
                };
                assert!(!removed, "{case}: still present");
            }
        }
    }
}

#[test]
fn a_tombstone_with_a_reason_this_version_does_not_know_survives_and_applies() {
    for unknown_on_local in [true, false] {
        let case = format!("unknown on local: {unknown_on_local}");
        let old = ("old", (2026, 5, 1));
        let mut local = vault_with_entry(1, "a", (2026, 5, 2), &[old]);
        let mut remote = vault_with_entry(1, "b", (2026, 5, 3), &[old, ("a", (2026, 5, 2))]);
        let deleting = if unknown_on_local {
            &mut local
        } else {
            &mut remote
        };
        let record = first_entry(deleting).history[0].clone();
        add_history_tombstone(
            first_entry_mut(deleting),
            &record,
            &[],
            TombstoneReason::UserDelete,
            None,
            ts(2026, 5, 4),
        )
        .unwrap();
        for item in &mut first_entry_mut(deleting).custom_data {
            item.value = item.value.replace("user_delete", "a_future_reason");
        }

        let merged = merge_into(local, &remote);
        let entry = first_entry(&merged);
        assert!(!history_titles(entry).contains(&"old"), "{case}");
        let tombstones = parse_tombstones(&entry.custom_data).expect("parses");
        assert_eq!(tombstones.len(), 1, "{case}");
        assert_eq!(tombstones[0].mtime, Some(ts(2026, 5, 1)), "{case}");
        assert_eq!(tombstones[0].reason, TombstoneReason::Other, "{case}");
    }
}
