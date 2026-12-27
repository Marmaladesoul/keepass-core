//! Cross-pass interaction tests: do the tombstone pre-pass and the
//! structural concurrent-move passes play nicely when they fire on
//! the same entry in the same merge round?
//!
//! Background: the apply pipeline runs structural passes
//! (`apply_group_tree` → group moves → entry moves) BEFORE the
//! history-tombstone pre-pass. The intuition
//! says this is fine — the tombstone pre-pass walks `local.root` and
//! mutates each entry in place; an entry that was reparented by the
//! move pass earlier in the sequence still lives in `local.root`,
//! just under a different parent. But intuition isn't a test.

use chrono::{TimeZone, Utc};
use keepass_core::model::{Binary, Entry, EntryId, Group, GroupId, Timestamps, Vault};
use keepass_merge::{
    Resolution, TombstoneReason, add_history_tombstone, apply_merge, merge, parse_tombstones,
};
use uuid::Uuid;

fn ts(year: i32, m: u32, d: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(year, m, d, 0, 0, 0).unwrap()
}

fn timestamps(mtime: (i32, u32, u32), loc: Option<(i32, u32, u32)>) -> Timestamps {
    let mut t = Timestamps::default();
    t.last_modification_time = Some(ts(mtime.0, mtime.1, mtime.2));
    if let Some((y, m, d)) = loc {
        t.location_changed = Some(ts(y, m, d));
    }
    t
}

fn empty_group(id_byte: u128, name: &str) -> Group {
    let mut g = Group::empty(GroupId(Uuid::from_u128(id_byte)));
    g.name = name.into();
    g
}

fn build_vault(root_groups: Vec<Group>, binaries: Vec<Binary>) -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    v.binaries = binaries;
    v.root.groups = root_groups;
    v
}

#[test]
fn history_tombstone_survives_concurrent_entry_reparent() {
    // Local: the entry under G_A, its version "old" deleted.
    // Remote: the entry under G_B (a newer move), still holding "old".
    // The move wins, and the deletion still applies there.
    let entry_id = EntryId(Uuid::from_u128(0x77));
    let (group_a, group_b) = (0xa, 0xb);
    let version = |title: &str, mtime, moved| {
        let mut entry = Entry::empty(entry_id);
        entry.title = title.into();
        entry.times = timestamps(mtime, Some(moved));
        entry
    };
    let old = version("old", (2026, 2, 1), (2026, 1, 1));
    let holding = |moved| {
        let mut entry = version("entry-1", (2026, 3, 1), moved);
        entry.history = vec![old.clone()];
        entry
    };
    let mut deleting = holding((2026, 3, 1));
    let now = ts(2026, 3, 15);
    add_history_tombstone(
        &mut deleting,
        &old,
        &[],
        TombstoneReason::UserDelete,
        None,
        now,
    )
    .expect("tombstone");
    let vault = |entry: Entry, under: u128| {
        let mut groups = [empty_group(group_a, "A"), empty_group(group_b, "B")];
        for group in &mut groups {
            if group.id == GroupId(Uuid::from_u128(under)) {
                group.entries.push(entry.clone());
            }
        }
        build_vault(groups.to_vec(), Vec::new())
    };
    let mut local = vault(deleting, group_a);
    let remote = vault(holding((2026, 4, 1)), group_b);

    let outcome = merge(&local, &remote).expect("merge");
    apply_merge(&mut local, &remote, &outcome, &Resolution::default()).expect("apply");

    let under_b = local
        .root
        .group(GroupId(Uuid::from_u128(group_b)))
        .expect("G_B");
    let [moved] = under_b.entries.as_slice() else {
        panic!("the move didn't win");
    };
    assert!(moved.history.is_empty(), "the deleted version came back");
    assert_eq!(
        parse_tombstones(&moved.custom_data).expect("parses").len(),
        1
    );
}
