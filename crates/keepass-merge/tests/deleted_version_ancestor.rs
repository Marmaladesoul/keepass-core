//! Deleting an old version from an entry's history doesn't change what a
//! merge decides: the version is still one the lineage went through, so it
//! is still the common ancestor with a copy that hasn't moved past it.
//!
//! Every case has a stale copy still on version 2, and an edited copy that
//! moved on to version 3 and then deleted version 2 from its history. It is
//! run both ways round, and once more with version 2 kept, which must come
//! out the same.

use chrono::{DateTime, TimeZone, Utc};
use keepass_core::model::{Attachment, Binary, Entry, EntryId, GroupId, Vault};
use keepass_merge::{
    AttachmentChange, Classification, Granularity, Resolution, TombstoneKind,
    add_history_tombstone, apply_merge, classify, merge,
};
use uuid::Uuid;

const ID: EntryId = EntryId(Uuid::from_u128(1));

fn at(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap()
}

/// The pool every copy here uses: reference 0 is the attachment.
fn pool() -> Vec<Binary> {
    vec![Binary::new(b"scan".to_vec(), false)]
}

fn first_version() -> Entry {
    let mut e = Entry::empty(ID);
    e.title = "Carrier".into();
    e.password = "one".into();
    e.times.last_modification_time = Some(at(1));
    e
}

/// `e` after `change` on `day`, with the version it replaces in its history.
fn edited(e: &Entry, day: u32, change: impl FnOnce(&mut Entry)) -> Entry {
    let mut next = e.clone();
    let mut old = e.clone();
    old.history.clear();
    old.custom_data.clear();
    next.history.push(old);
    change(&mut next);
    next.times.last_modification_time = Some(at(day));
    next
}

fn with_version_deleted(e: Entry, index: usize) -> Entry {
    without_version(e, index, TombstoneKind::Removed)
}

fn without_version(mut e: Entry, index: usize, kind: TombstoneKind) -> Entry {
    let version = e.history[index].clone();
    add_history_tombstone(&mut e, &version, &pool(), kind, at(28)).unwrap();
    e
}

fn vault(e: &Entry) -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    v.root.entries = vec![e.clone()];
    v.binaries = pool();
    v
}

/// `local` after a vault-level merge of `remote`, which mustn't conflict.
fn merged(local: &Entry, remote: &Entry) -> Entry {
    let (mut local, remote) = (vault(local), vault(remote));
    let outcome = merge(&local, &remote).unwrap();
    assert!(outcome.entry_conflicts.is_empty(), "a conflict was raised");
    apply_merge(&mut local, &remote, &outcome, &Resolution::default()).unwrap();
    local.root.entries[0].clone()
}

/// The parts of an entry these cases change.
fn content(e: &Entry) -> (String, String, Vec<String>) {
    let names = e.attachments.iter().map(|a| a.name.clone()).collect();
    (e.password.clone(), e.notes.clone(), names)
}

/// `edited` replaced version 2, which `stale` is on (or, edited since, holds
/// in its history). Asserts that the merge comes out as `expected` both ways
/// round, whether version 2 was kept, deleted or trimmed.
fn assert_merges_to(stale: &Entry, edited: &Entry, expected: &Entry) {
    let deleted = with_version_deleted(edited.clone(), 1);
    let trimmed = without_version(edited.clone(), 1, TombstoneKind::Trimmed);
    for (case, edited) in [
        ("kept", edited),
        ("deleted", &deleted),
        ("trimmed", &trimmed),
    ] {
        assert_eq!(
            content(&merged(edited, stale)),
            content(expected),
            "version {case}: the edited copy, merging the stale one"
        );
        assert_eq!(
            content(&merged(stale, edited)),
            content(expected),
            "version {case}: the stale copy, merging the edited one"
        );
    }
}

fn with_scan(e: &mut Entry) {
    e.attachments = vec![Attachment::new("scan.txt", 0)];
}

#[test]
fn a_removed_attachment_stays_removed() {
    let stale = edited(&first_version(), 2, with_scan);
    let edited = edited(&stale, 3, |e| e.attachments.clear());
    assert_merges_to(&stale, &edited, &edited);
}

#[test]
fn cleared_notes_stay_cleared() {
    let stale = edited(&first_version(), 2, |e| e.notes = "secret".into());
    let edited = edited(&stale, 3, |e| e.notes.clear());
    assert_merges_to(&stale, &edited, &edited);
}

#[test]
fn a_field_changed_in_both_versions_is_no_conflict() {
    let stale = edited(&first_version(), 2, |e| e.password = "two".into());
    let edited = edited(&stale, 3, |e| e.password = "three".into());
    assert_merges_to(&stale, &edited, &edited);
}

/// The stale copy has moved on by itself, so the deleted version is in its
/// history. Its own edit is kept, and nothing else of its comes back.
#[test]
fn an_edit_made_to_the_stale_copy_brings_nothing_else_back() {
    let stale = edited(&first_version(), 2, |e| {
        with_scan(e);
        e.notes = "secret".into();
    });
    let removed = edited(&stale, 3, |e| {
        e.attachments.clear();
        e.notes.clear();
    });
    let stale_edited = edited(&stale, 4, |e| e.password = "two".into());
    let mut expected = removed.clone();
    expected.password = "two".into();
    assert_merges_to(&stale_edited, &removed, &expected);
}

/// The attachment put back after the deletion reached that copy has the same
/// name and contents as in the deleted version, but isn't that version.
#[test]
fn an_attachment_added_back_stays() {
    let removed = edited(&edited(&first_version(), 2, with_scan), 3, |e| {
        e.attachments.clear();
    });
    let removed = with_version_deleted(removed, 1);
    let mut added_back = edited(&removed, 4, with_scan);
    for custom_data in ["kept", "dropped"] {
        assert_eq!(
            content(&merged(&removed, &added_back)),
            content(&added_back),
            "deletion records {custom_data}"
        );
        assert_eq!(
            content(&merged(&added_back, &removed)),
            content(&added_back)
        );
        // Another app may not keep the records on the entry it edits.
        added_back.custom_data.clear();
    }
}

/// The same, by a device whose clock is behind: its version is older than
/// the removal, though it was made after it.
#[test]
fn an_attachment_added_back_by_a_slow_clock_stays() {
    let removed = edited(&edited(&first_version(), 10, with_scan), 20, |e| {
        e.attachments.clear();
    });
    let removed = with_version_deleted(removed, 1);
    for day in [5, 15, 20] {
        let added_back = edited(&removed, day, with_scan);
        assert_eq!(
            content(&merged(&removed, &added_back)),
            content(&added_back)
        );
        assert_eq!(
            content(&merged(&added_back, &removed)),
            content(&added_back)
        );
    }
}

/// Another app may save a copy without the attachments' `protected` flag, on
/// either side of the deletion. It is still the version that was deleted.
#[test]
fn the_deleted_version_is_known_whatever_its_attachments_flags() {
    let stale = edited(&first_version(), 2, with_scan);
    let removed = edited(&stale, 3, |e| e.attachments.clear());
    let version = removed.history[1].clone();
    let pool = |protected| vec![Binary::new(b"scan".to_vec(), protected)];
    for (deleted_as, held_as) in [(true, false), (false, true)] {
        let mut deleted = removed.clone();
        add_history_tombstone(
            &mut deleted,
            &version,
            &pool(deleted_as),
            TombstoneKind::Removed,
            at(28),
        )
        .unwrap();
        let mut local = vault(&deleted);
        let mut remote = vault(&stale);
        remote.binaries = pool(held_as);
        let outcome = merge(&local, &remote).unwrap();
        apply_merge(&mut local, &remote, &outcome, &Resolution::default()).unwrap();
        let merged = &local.root.entries[0];
        assert_eq!(content(merged), content(&removed));
        assert_eq!(merged.history.len(), 1, "the deleted version came back");
    }
}

/// [`classify`] reads the ancestor's attachments from whichever side still
/// holds the version, whose binary pool needn't be numbered like the other's.
#[test]
fn the_ancestor_is_read_from_the_side_that_holds_it() {
    let stale = edited(&first_version(), 2, with_scan);
    let removed = with_version_deleted(edited(&stale, 3, |e| e.attachments.clear()), 1);
    let renumbered = [Binary::new(b"other".to_vec(), false)];

    match classify(&removed, &stale, &renumbered, &pool(), Granularity::Field) {
        Classification::AutoMerged {
            merged,
            attachment_changes,
        } => {
            assert_eq!(content(&merged), content(&removed));
            assert!(attachment_changes.is_empty(), "{attachment_changes:?}");
        }
        other => panic!("expected AutoMerged, got {other:?}"),
    }
    match classify(&stale, &removed, &pool(), &renumbered, Granularity::Field) {
        Classification::AutoMerged {
            attachment_changes, ..
        } => assert!(
            matches!(&attachment_changes[..], [AttachmentChange::Drop { name }] if name == "scan.txt"),
            "{attachment_changes:?}"
        ),
        other => panic!("expected AutoMerged, got {other:?}"),
    }
}

/// Entries with versions made in one second, whose fingerprints fall in
/// either order from one to the next.
const SAME_SECOND_TRIES: u32 = 8;

#[test]
fn trimmed_versions_of_one_second_keep_the_order_they_were_made_in() {
    for try_no in 0..SAME_SECOND_TRIES {
        // The scan was added in the second the entry was made, and the stale
        // copy stops there. The other removed it, then trimmed both versions.
        let mut first = first_version();
        first.notes = format!("try {try_no}");
        let stale = edited(&first, 1, with_scan);
        let current = edited(&stale, 3, |e| e.attachments.clear());
        let trimmed = without_version(current, 1, TombstoneKind::Trimmed);
        let trimmed = without_version(trimmed, 0, TombstoneKind::Trimmed);
        assert_eq!(content(&merged(&trimmed, &stale)), content(&trimmed));
        assert_eq!(content(&merged(&stale, &trimmed)), content(&trimmed));
    }
}

#[test]
fn a_version_still_held_is_later_than_those_trimmed_from_its_second() {
    for try_no in 0..SAME_SECOND_TRIES {
        // Three passwords in one second. The stale copy is on the third,
        // which the other still holds; it went back to the second, whose
        // version it no longer has.
        let mut first = first_version();
        first.notes = format!("try {try_no}");
        let second = edited(&first, 1, |e| e.password = "two".into());
        let stale = edited(&second, 1, |e| e.password = "three".into());
        let current = edited(&stale, 3, |e| e.password = "two".into());
        for kind in [TombstoneKind::Trimmed, TombstoneKind::Removed] {
            let gone = without_version(current.clone(), 1, kind);
            let gone = without_version(gone, 0, kind);
            assert_eq!(content(&merged(&gone, &stale)), content(&gone));
            assert_eq!(content(&merged(&stale, &gone)), content(&gone));
        }
    }
}

#[test]
fn versions_of_one_second_that_nothing_puts_in_order_are_asked_about() {
    for try_no in 0..SAME_SECOND_TRIES {
        // Each side holds only the version of that second the other deleted,
        // so no history says which of the two came first.
        let mut first = first_version();
        first.notes = format!("try {try_no}");
        let second = edited(&first, 1, |e| e.password = "two".into());
        let ours = without_version(
            edited(&second, 3, |e| e.password = "three".into()),
            0,
            TombstoneKind::Removed,
        );
        let mut theirs = without_version(second, 0, TombstoneKind::Trimmed);
        theirs.password = "one".into();
        let mut deleted = theirs.clone();
        deleted.password = "two".into();
        add_history_tombstone(
            &mut theirs,
            &deleted,
            &pool(),
            TombstoneKind::Removed,
            at(28),
        )
        .unwrap();
        for (local, remote) in [(&ours, &theirs), (&theirs, &ours)] {
            let outcome = merge(&vault(local), &vault(remote)).unwrap();
            assert_eq!(outcome.entry_conflicts.len(), 1, "try {try_no}");
        }
    }
}

#[test]
fn current_versions_that_replaced_each_other_settle_on_one() {
    for try_no in 0..SAME_SECOND_TRIES {
        // Each side resolved one clash its own way and deleted the version
        // it turned down, which is the other's current one.
        let mut first = first_version();
        first.notes = format!("try {try_no}");
        let ours = edited(&first, 1, |e| e.password = "ours".into());
        let theirs = edited(&first, 1, |e| e.password = "theirs".into());
        let having_deleted = |entry: &Entry, other: &Entry| {
            let mut entry = entry.clone();
            add_history_tombstone(&mut entry, other, &pool(), TombstoneKind::Removed, at(28))
                .unwrap();
            entry
        };
        let (a, b) = (
            having_deleted(&ours, &theirs),
            having_deleted(&theirs, &ours),
        );
        assert_eq!(content(&merged(&a, &b)), content(&merged(&b, &a)));
    }
}
