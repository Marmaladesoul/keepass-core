//! A group deleted on one copy is decided from the merged tree: it goes
//! only when nothing under it survives the merge, and a group that stays
//! sheds its tombstone.

use chrono::{DateTime, TimeZone, Utc};
use keepass_core::model::{DeletedObject, Entry, EntryId, Group, GroupId, Timestamps, Vault};
use keepass_merge::{Resolution, apply_merge, merge};
use uuid::Uuid;

const GROUP: u128 = 100;
const OLD_ENTRY: u128 = 1;
const NEW_ENTRY: u128 = 2;

fn at(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap()
}

fn times(day: u32) -> Timestamps {
    let mut t = Timestamps::default();
    t.last_modification_time = Some(at(day));
    t
}

fn entry(id: u128, day: u32) -> Entry {
    let mut e = Entry::empty(EntryId(Uuid::from_u128(id)));
    e.title = format!("entry-{id}");
    e.times = times(day);
    e
}

/// A vault whose root holds group `GROUP` (last modified on day 1)
/// containing `entries`.
fn vault_with_group(entries: Vec<Entry>) -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    let mut g = Group::empty(GroupId(Uuid::from_u128(GROUP)));
    g.name = "Shared".into();
    g.times = times(1);
    g.entries = entries;
    v.root.groups.push(g);
    v
}

/// The copy that deleted the group and its old entry on day 5.
fn vault_that_deleted_the_group() -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    for id in [GROUP, OLD_ENTRY] {
        v.deleted_objects
            .push(DeletedObject::new(Uuid::from_u128(id), Some(at(5))));
    }
    v
}

fn merge_into(mut local: Vault, remote: &Vault) -> Vault {
    let outcome = merge(&local, remote).expect("merge");
    apply_merge(&mut local, remote, &outcome, &Resolution::default()).expect("apply");
    local
}

fn group_present(v: &Vault) -> bool {
    v.root.group(GroupId(Uuid::from_u128(GROUP))).is_some()
}

fn group_tombstoned(v: &Vault) -> bool {
    v.deleted_objects
        .iter()
        .any(|t| t.uuid == Uuid::from_u128(GROUP))
}

#[test]
fn remote_group_delete_keeps_an_entry_added_under_it_locally_afterwards() {
    // Local added an entry to the group on day 9, after the remote copy
    // deleted the group on day 5. The group's own modification time
    // (day 1) doesn't move when an entry inside changes, so it must not
    // decide the group's fate on its own.
    let local = vault_with_group(vec![entry(OLD_ENTRY, 1), entry(NEW_ENTRY, 9)]);
    let merged = merge_into(local, &vault_that_deleted_the_group());

    let new_id = EntryId(Uuid::from_u128(NEW_ENTRY));
    assert_eq!(
        merged.root.entry_parent(new_id),
        Some(GroupId(Uuid::from_u128(GROUP))),
        "the new entry survives in its group"
    );
    assert!(
        merged
            .root
            .entry(EntryId(Uuid::from_u128(OLD_ENTRY)))
            .is_none()
    );
    assert!(
        !group_tombstoned(&merged),
        "a group that stays carries no tombstone"
    );
}

#[test]
fn remote_group_delete_drops_a_group_with_nothing_live_under_it() {
    let local = vault_with_group(vec![entry(OLD_ENTRY, 1)]);
    let merged = merge_into(local, &vault_that_deleted_the_group());

    assert!(!group_present(&merged));
    assert!(
        merged
            .root
            .entry(EntryId(Uuid::from_u128(OLD_ENTRY)))
            .is_none()
    );
    assert!(group_tombstoned(&merged), "the delete propagates");
}

#[test]
fn local_group_delete_adopts_the_group_back_for_a_remote_entry_added_afterwards() {
    // The mirror image: local deleted the group, remote added an entry
    // to it later. The group comes back holding the entry, rather than
    // the entry landing at the root.
    let remote = vault_with_group(vec![entry(OLD_ENTRY, 1), entry(NEW_ENTRY, 9)]);
    let merged = merge_into(vault_that_deleted_the_group(), &remote);

    assert_eq!(
        merged
            .root
            .entry_parent(EntryId(Uuid::from_u128(NEW_ENTRY))),
        Some(GroupId(Uuid::from_u128(GROUP)))
    );
    assert!(!group_tombstoned(&merged));
}

#[test]
fn local_group_delete_still_wins_over_an_untouched_remote_copy() {
    let remote = vault_with_group(vec![entry(OLD_ENTRY, 1)]);
    let merged = merge_into(vault_that_deleted_the_group(), &remote);

    assert!(!group_present(&merged));
    assert!(group_tombstoned(&merged));
}

#[test]
fn a_group_renamed_on_the_other_copy_after_the_delete_stays() {
    // Both copies hold the empty group. The remote renamed it on day 20,
    // after a delete recorded on day 10. The group's own edit time is
    // only reconciled after the merge, so the verdict must use the later
    // of the two sides' times, or this copy (still at day 1) would drop
    // a group the other copy keeps.
    let local = vault_with_group(vec![]);
    let mut remote = vault_with_group(vec![]);
    let g = &mut remote.root.groups[0];
    g.name = "Renamed".into();
    g.times = times(20);
    remote
        .deleted_objects
        .push(DeletedObject::new(Uuid::from_u128(GROUP), Some(at(10))));

    let merged = merge_into(local, &remote);
    assert!(group_present(&merged), "renamed-after-delete group dropped");
    assert!(!group_tombstoned(&merged));
}
