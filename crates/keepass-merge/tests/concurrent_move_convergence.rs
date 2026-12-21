#![allow(clippy::similar_names)] // g_a_id / g_b_id reads more clearly than aliases

//! Focused reproductions for spec §2.3 / §4 convergence: concurrent
//! moves, symmetric edit-vs-delete. The symmetric edit-vs-delete
//! coverage pins the engine fix that surfaced from Tier 2.

use chrono::{TimeZone, Utc};
use keepass_core::model::{Entry, EntryId, Group, GroupId, Timestamps, Vault};
use keepass_merge::{ParkConflictsConfig, apply_merge_park_conflicts, merge, reconcile_timestamps};
use uuid::Uuid;

fn ts(year: i32, m: u32, d: u32, h: u32, min: u32, sec: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(year, m, d, h, min, sec).unwrap()
}

fn timestamps(mtime: chrono::DateTime<Utc>, loc: chrono::DateTime<Utc>) -> Timestamps {
    let mut t = Timestamps::default();
    t.last_modification_time = Some(mtime);
    t.location_changed = Some(loc);
    t.creation_time = Some(mtime);
    t
}

fn entry_in(
    group: &mut Group,
    id: u128,
    title: &str,
    mtime: chrono::DateTime<Utc>,
    loc: chrono::DateTime<Utc>,
) {
    let mut e = Entry::empty(EntryId(Uuid::from_u128(id)));
    e.title = title.into();
    e.times = timestamps(mtime, loc);
    group.entries.push(e);
}

fn group_in<'a>(parent: &'a mut Group, id: u128, name: &str) -> &'a mut Group {
    let mut g = Group::empty(GroupId(Uuid::from_u128(id)));
    g.name = name.into();
    parent.groups.push(g);
    parent.groups.last_mut().unwrap()
}

fn cfg(at: chrono::DateTime<Utc>) -> ParkConflictsConfig {
    ParkConflictsConfig::with_now(at)
}

#[test]
fn concurrent_move_with_repeated_sync_converges_on_same_parent() {
    // Both peers hold the same entry. Peer-0 has it at root with
    // location_changed t1. Peer-1 has it under group G_B with
    // location_changed t2 > t1. After bidirectional sync_pairwise
    // they must converge on the same parent.
    let entry_id = 0x77u128;
    let g_a_id = 0x10u128;
    let g_b_id = 0x20u128;
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);

    let mut peer0 = Vault::empty(GroupId(Uuid::nil()));
    let _ = group_in(&mut peer0.root, g_a_id, "A");
    let _ = group_in(&mut peer0.root, g_b_id, "B");
    entry_in(&mut peer0.root, entry_id, "e", t1, t1);

    let mut peer1 = Vault::empty(GroupId(Uuid::nil()));
    let _ = group_in(&mut peer1.root, g_a_id, "A");
    let g_b = group_in(&mut peer1.root, g_b_id, "B");
    entry_in(g_b, entry_id, "e", t2, t2);

    // Run sync_pairwise twice to mimic the chaos runner's repeated
    // sync_pairwise calls.
    for round in 1..=2 {
        let p0_snap = peer0.clone();
        let outcome = merge(&peer1, &p0_snap).expect("merge to peer1");
        apply_merge_park_conflicts(
            &mut peer1,
            &p0_snap,
            &outcome,
            &cfg(ts(2026, 1, 1, 0, 3, 0)),
        )
        .expect("apply to peer1");

        let p1_snap = peer1.clone();
        let outcome2 = merge(&peer0, &p1_snap).expect("merge to peer0");
        apply_merge_park_conflicts(
            &mut peer0,
            &p1_snap,
            &outcome2,
            &cfg(ts(2026, 1, 1, 0, 4, 0)),
        )
        .expect("apply to peer0");

        // After each round, both peers should have the entry under
        // group G_B (peer-1's location_changed t2 > peer-0's t1).
        let entry_id_t = EntryId(Uuid::from_u128(entry_id));
        let p0_parent = peer0.root.entry_parent(entry_id_t);
        let p1_parent = peer1.root.entry_parent(entry_id_t);
        assert_eq!(
            p0_parent, p1_parent,
            "round {round}: peers' parent for entry should agree (got peer-0={p0_parent:?}, peer-1={p1_parent:?})"
        );
    }
}

#[test]
fn symmetric_edit_vs_delete_local_deleted_remote_edited_converges() {
    // Peer-0 deletes entry X at t_del. Peer-1 edits entry X at t_edit
    // with t_edit > t_del. Per spec §4 edit wins: both peers should
    // converge to "entry X alive."
    let entry_id = 0x77u128;
    let t_init = ts(2026, 1, 1, 0, 1, 0);
    let t_del = ts(2026, 1, 1, 0, 2, 0);
    let t_edit = ts(2026, 1, 1, 0, 3, 0);

    // Both start with entry X under root.
    let mut peer0 = Vault::empty(GroupId(Uuid::nil()));
    entry_in(&mut peer0.root, entry_id, "original", t_init, t_init);
    let mut peer1 = peer0.clone();

    // Peer-0 deletes; peer-1 edits.
    peer0
        .root
        .entries
        .retain(|e| e.id != EntryId(Uuid::from_u128(entry_id)));
    peer0
        .deleted_objects
        .push(keepass_core::model::DeletedObject::new(
            Uuid::from_u128(entry_id),
            Some(t_del),
        ));
    let edited = peer1
        .root
        .entries
        .iter_mut()
        .find(|e| e.id == EntryId(Uuid::from_u128(entry_id)))
        .unwrap();
    edited.title = "edited".into();
    edited.times.last_modification_time = Some(t_edit);

    // Pairwise sync.
    let p0_snap = peer0.clone();
    let outcome = merge(&peer1, &p0_snap).expect("merge to peer1");
    apply_merge_park_conflicts(
        &mut peer1,
        &p0_snap,
        &outcome,
        &cfg(ts(2026, 1, 1, 0, 4, 0)),
    )
    .expect("apply to peer1");

    let p1_snap = peer1.clone();
    let outcome2 = merge(&peer0, &p1_snap).expect("merge to peer0");
    apply_merge_park_conflicts(
        &mut peer0,
        &p1_snap,
        &outcome2,
        &cfg(ts(2026, 1, 1, 0, 5, 0)),
    )
    .expect("apply to peer0");

    // Both peers should have the entry alive with the edited title.
    let entry_id_t = EntryId(Uuid::from_u128(entry_id));
    let p0_entry = peer0.root.entry(entry_id_t);
    let p1_entry = peer1.root.entry(entry_id_t);
    assert!(p0_entry.is_some(), "peer-0 should hold the restored entry");
    assert!(p1_entry.is_some(), "peer-1 should hold the restored entry");
    assert_eq!(p0_entry.unwrap().title, "edited");
    assert_eq!(p1_entry.unwrap().title, "edited");

    // Tombstone retention policy: both peers should NOT carry the
    // tombstone (current implementation drops it for cross-client
    // safety per the audit; see apply::resolution::apply_delete_edit_resolutions).
    assert!(
        !peer0
            .deleted_objects
            .iter()
            .any(|t| t.uuid == Uuid::from_u128(entry_id))
    );
    assert!(
        !peer1
            .deleted_objects
            .iter()
            .any(|t| t.uuid == Uuid::from_u128(entry_id))
    );
}

#[test]
fn symmetric_edit_vs_delete_with_no_edit_provenance_converges() {
    // Regression for the delete-vs-edit direction asymmetry: an alive
    // entry carrying NO `last_modification_time` (absent provenance)
    // faces a concrete tombstone `deleted_at` on the other peer.
    //
    // The conservative policy is "any missing timestamp ⇒ edit wins
    // (keep)", and it must hold from BOTH merge directions:
    //   - deletion-local  / alive-remote (`remote_edited_after`)
    //   - alive-local / deletion-remote (`local_edited_after`)
    // If only one direction keeps, the peers diverge — one drops the
    // entry the other retains. This test pins that both peers converge
    // to "entry alive".
    let entry_id = 0x77u128;
    let t_init = ts(2026, 1, 1, 0, 1, 0);
    let t_del = ts(2026, 1, 1, 0, 2, 0);

    // Both start with entry X under root.
    let mut peer0 = Vault::empty(GroupId(Uuid::nil()));
    entry_in(&mut peer0.root, entry_id, "original", t_init, t_init);
    let mut peer1 = peer0.clone();

    // Peer-0 deletes X at a concrete `deleted_at`.
    peer0
        .root
        .entries
        .retain(|e| e.id != EntryId(Uuid::from_u128(entry_id)));
    peer0
        .deleted_objects
        .push(keepass_core::model::DeletedObject::new(
            Uuid::from_u128(entry_id),
            Some(t_del),
        ));

    // Peer-1 edits X but the edit carries NO mtime (absent provenance).
    let edited = peer1
        .root
        .entries
        .iter_mut()
        .find(|e| e.id == EntryId(Uuid::from_u128(entry_id)))
        .unwrap();
    edited.title = "edited".into();
    edited.times.last_modification_time = None;

    // Pairwise sync, both directions.
    let p0_snap = peer0.clone();
    let outcome = merge(&peer1, &p0_snap).expect("merge to peer1");
    apply_merge_park_conflicts(
        &mut peer1,
        &p0_snap,
        &outcome,
        &cfg(ts(2026, 1, 1, 0, 4, 0)),
    )
    .expect("apply to peer1");

    let p1_snap = peer1.clone();
    let outcome2 = merge(&peer0, &p1_snap).expect("merge to peer0");
    apply_merge_park_conflicts(
        &mut peer0,
        &p1_snap,
        &outcome2,
        &cfg(ts(2026, 1, 1, 0, 5, 0)),
    )
    .expect("apply to peer0");

    // Both peers must retain the entry — convergence. Pre-fix, the
    // deletion-local / alive-remote direction dropped it on peer-0
    // while peer-1 kept it: silent divergence.
    let entry_id_t = EntryId(Uuid::from_u128(entry_id));
    assert!(
        peer0.root.entry(entry_id_t).is_some(),
        "peer-0 (deletion-local) must keep the no-provenance edit"
    );
    assert!(
        peer1.root.entry(entry_id_t).is_some(),
        "peer-1 (alive-local) must keep the no-provenance edit"
    );
}

/// Merge `other` into `vault` as a replica does: apply, then reconcile
/// timestamps.
fn merge_into(vault: &mut Vault, other: &Vault) {
    let outcome = merge(vault, other).expect("merge");
    apply_merge_park_conflicts(vault, other, &outcome, &cfg(ts(2026, 1, 2, 0, 0, 0)))
        .expect("apply");
    reconcile_timestamps(vault, other);
}

/// Sync `a` and `b` both ways `rounds` times, `b` merging first.
fn sync_both_ways(a: &mut Vault, b: &mut Vault, rounds: u32) {
    for _ in 0..rounds {
        merge_into(b, &a.clone());
        merge_into(a, &b.clone());
    }
}

/// Set a group's modification and location-change times.
fn group_times(group: &mut Group, at: chrono::DateTime<Utc>) {
    group.times = timestamps(at, at);
}

#[test]
fn a_group_moved_into_a_group_only_one_side_has_converges_both_ways() {
    let moved_id = GroupId(Uuid::from_u128(0x10));
    let new_parent_id = GroupId(Uuid::from_u128(0x20));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);

    // Each direction: the replica holding the move merges first, then the
    // other one, so both orders of first contact are covered.
    for mover_merges_first in [true, false] {
        let mut unchanged = Vault::empty(GroupId(Uuid::nil()));
        group_times(group_in(&mut unchanged.root, 0x10, "Moved"), t1);
        let mut mover = unchanged.clone();
        // The mover creates a group and moves an existing one into it.
        let (moved, _) = mover.root.detach_group(moved_id).unwrap();
        let new_parent = group_in(&mut mover.root, 0x20, "New");
        group_times(new_parent, t2);
        new_parent.groups.push(moved);
        group_times(&mut new_parent.groups[0], t2);

        if mover_merges_first {
            sync_both_ways(&mut mover, &mut unchanged, 2);
        } else {
            sync_both_ways(&mut unchanged, &mut mover, 2);
        }
        for (name, vault) in [("mover", &mover), ("unchanged", &unchanged)] {
            assert_eq!(
                vault.root.group_parent(moved_id),
                Some(new_parent_id),
                "{name} (mover merges first: {mover_merges_first})"
            );
        }
    }
}

#[test]
fn group_moves_that_depend_on_each_other_are_all_made() {
    // Local nests G1 > G2 > ... > G6. Remote reversed the chain, G6 >
    // ... > G1. Most of the moves are unsafe until another has been
    // made, so a single pass in UUID order, the order the merge takes
    // them in, makes only G6's move.
    const CHAIN: u128 = 6;
    let id = |n: u128| GroupId(Uuid::from_u128(n));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);
    let chain = |order: Vec<u128>, at| {
        let mut vault = Vault::empty(GroupId(Uuid::nil()));
        let mut parent = &mut vault.root;
        for n in order {
            let group = group_in(parent, n, &format!("G{n}"));
            group_times(group, at);
            parent = group;
        }
        vault
    };
    let mut local = chain((1..=CHAIN).collect(), t1);
    let mut remote = chain((1..=CHAIN).rev().collect(), t2);

    sync_both_ways(&mut local, &mut remote, 1);
    for (name, vault) in [("local", &local), ("remote", &remote)] {
        assert_eq!(
            vault.root.group_parent(id(CHAIN)),
            Some(GroupId(Uuid::nil())),
            "{name}"
        );
        for n in 1..CHAIN {
            assert_eq!(
                vault.root.group_parent(id(n)),
                Some(id(n + 1)),
                "{name}: G{n}"
            );
        }
    }
}

#[test]
fn a_group_moved_to_the_top_level_converges_when_the_roots_differ() {
    // The two vaults' root groups have different UUIDs. One side moved a
    // shared group from under `Other` to its top level, later than the
    // other placed it; the merge carries the move to the other side's top
    // level, in either direction and either order of first contact.
    let shared = GroupId(Uuid::from_u128(0x10));
    let other = GroupId(Uuid::from_u128(0x20));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);
    let vault = |root: u128, shared_on_top: bool, shared_at| {
        let mut v = Vault::empty(GroupId(Uuid::from_u128(root)));
        group_times(group_in(&mut v.root, 0x20, "Other"), t1);
        let parent = if shared_on_top {
            &mut v.root
        } else {
            v.root.group_mut(other).unwrap()
        };
        group_times(group_in(parent, 0x10, "Shared"), shared_at);
        v
    };
    for local_moved in [true, false] {
        for local_merges_first in [true, false] {
            let case =
                format!("local moved: {local_moved}, local merges first: {local_merges_first}");
            let (local_at, remote_at) = if local_moved { (t2, t1) } else { (t1, t2) };
            let mut local = vault(0xA, local_moved, local_at);
            let mut remote = vault(0xB, !local_moved, remote_at);
            if local_merges_first {
                sync_both_ways(&mut remote, &mut local, 2);
            } else {
                sync_both_ways(&mut local, &mut remote, 2);
            }
            for (name, vault) in [("local", &local), ("remote", &remote)] {
                assert_eq!(
                    vault.root.group_parent(shared),
                    Some(vault.root.id),
                    "{name}: {case}"
                );
            }
        }
    }
}

#[test]
fn a_group_move_that_would_nest_groups_too_deep_is_skipped() {
    // Local nests a chain under its root as deep as a vault may go, and
    // holds `Moved` (with one child) at the top level. Remote moved
    // `Moved` later under a group of the chain: allowed while the tree
    // stays within the limit, skipped past it.
    let max = u128::from(keepass_core::xml::MAX_GROUP_DEPTH);
    let moved = GroupId(Uuid::from_u128(0x1_0000));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);
    // The chain's groups are 1..max, group n at level n + 1.
    let vault = |moved_under: Option<u128>, at| {
        let mut v = Vault::empty(GroupId(Uuid::nil()));
        let mut parent = &mut v.root;
        for n in 1..max {
            parent = group_in(parent, n, &format!("G{n}"));
            group_times(parent, t1);
        }
        let parent = match moved_under {
            Some(n) => v.root.group_mut(GroupId(Uuid::from_u128(n))).unwrap(),
            None => &mut v.root,
        };
        let group = group_in(parent, 0x1_0000, "Moved");
        group_times(group, at);
        group_times(group_in(group, 0x1_0001, "Child"), t1);
        v
    };
    // `Moved` and its child span two levels, so under the group at level
    // max - 2 the tree reaches exactly max levels.
    for (under, allowed) in [(max - 3, true), (max - 2, false)] {
        let mut local = vault(None, t1);
        merge_into(&mut local, &vault(Some(under), t2));
        let expected = if allowed {
            GroupId(Uuid::from_u128(under))
        } else {
            local.root.id
        };
        assert_eq!(
            local.root.group_parent(moved),
            Some(expected),
            "under G{under}"
        );
    }
}

#[test]
fn a_remote_only_group_that_would_nest_groups_too_deep_goes_to_the_top_level() {
    // Both sides nest a chain under the root as deep as a vault may go.
    // Remote alone holds `New`, under a group of the chain: added there
    // while the tree stays within the limit, at local's top level past it.
    let max = u128::from(keepass_core::xml::MAX_GROUP_DEPTH);
    let new = GroupId(Uuid::from_u128(0x1_0000));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    // The chain's groups are 1..max, group n at level n + 1.
    let chain = || {
        let mut v = Vault::empty(GroupId(Uuid::nil()));
        let mut parent = &mut v.root;
        for n in 1..max {
            parent = group_in(parent, n, &format!("G{n}"));
            group_times(parent, t1);
        }
        v
    };
    // Under the group at level max - 1, `New` sits at exactly max levels.
    for (under, allowed) in [(max - 2, true), (max - 1, false)] {
        let mut local = chain();
        let mut remote = chain();
        let parent = remote
            .root
            .group_mut(GroupId(Uuid::from_u128(under)))
            .unwrap();
        group_times(group_in(parent, 0x1_0000, "New"), t1);
        merge_into(&mut local, &remote);
        let expected = if allowed {
            GroupId(Uuid::from_u128(under))
        } else {
            local.root.id
        };
        assert_eq!(
            local.root.group_parent(new),
            Some(expected),
            "under G{under}"
        );
        assert!(
            levels(&local.root) <= keepass_core::xml::MAX_GROUP_DEPTH,
            "under G{under}"
        );
    }
}

/// How many levels `group`'s subtree spans, `group` itself being one.
fn levels(group: &Group) -> u32 {
    1 + group.groups.iter().map(levels).max().unwrap_or(0)
}

#[test]
fn a_remote_only_group_too_deep_for_now_follows_its_parent_once_a_move_makes_room() {
    // Both sides nest a chain under the root, and hold `P`: local at the
    // deepest level a vault may go, under the chain; remote at its top
    // level, with `New` and its child `Child` (groups only remote has)
    // under `P`. `New` doesn't fit under local's `P`, so it starts at
    // local's top level. Where remote moved `P` later, `P` moves to the
    // top level and `New` follows it there; where local moved it later,
    // `P` stays and `New` stays at the top level.
    let max = u128::from(keepass_core::xml::MAX_GROUP_DEPTH);
    // `New` sorts before `P`, so its move is first tried while it doesn't
    // fit yet, and made in the round after `P` moves.
    let new = GroupId(Uuid::from_u128(0x1_0000));
    let p = GroupId(Uuid::from_u128(0x1_0001));
    let child = GroupId(Uuid::from_u128(0x1_0002));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);
    // The chain's groups are 1..max - 1, group n at level n + 1, so `P`
    // under the last of them is at level max.
    let vault = |p_deep: bool, p_at| {
        let mut v = Vault::empty(GroupId(Uuid::nil()));
        let mut parent = &mut v.root;
        for n in 1..max - 1 {
            parent = group_in(parent, n, &format!("G{n}"));
            group_times(parent, t1);
        }
        let parent = if p_deep {
            v.root.group_mut(GroupId(Uuid::from_u128(max - 2))).unwrap()
        } else {
            &mut v.root
        };
        group_times(group_in(parent, 0x1_0001, "P"), p_at);
        v
    };
    for remote_moved_later in [true, false] {
        let (local_at, remote_at) = if remote_moved_later {
            (t1, t2)
        } else {
            (t2, t1)
        };
        let mut local = vault(true, local_at);
        let mut remote = vault(false, remote_at);
        let new_group = group_in(remote.root.group_mut(p).unwrap(), 0x1_0000, "New");
        group_times(new_group, t1);
        group_times(group_in(new_group, 0x1_0002, "Child"), t1);
        merge_into(&mut local, &remote);
        let case = format!("remote moved later: {remote_moved_later}");
        let (p_parent, new_parent) = if remote_moved_later {
            (local.root.id, p)
        } else {
            (GroupId(Uuid::from_u128(max - 2)), local.root.id)
        };
        assert_eq!(local.root.group_parent(p), Some(p_parent), "{case}");
        assert_eq!(local.root.group_parent(new), Some(new_parent), "{case}");
        assert_eq!(local.root.group_parent(child), Some(new), "{case}");
        assert!(
            levels(&local.root) <= keepass_core::xml::MAX_GROUP_DEPTH,
            "{case}"
        );
    }
}

#[test]
fn a_remote_only_top_level_group_goes_to_local_top_level_when_remote_root_reuses_a_local_uuid() {
    // Remote's root carries the UUID of a group local holds beneath its
    // own root. A group only remote has, at remote's top level, goes to
    // local's top level, not under that local group.
    let other = GroupId(Uuid::from_u128(0x20));
    let new = GroupId(Uuid::from_u128(0x30));
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let mut local = Vault::empty(GroupId(Uuid::from_u128(0xA)));
    group_times(group_in(&mut local.root, 0x20, "Other"), t1);
    let mut remote = Vault::empty(other);
    group_times(group_in(&mut remote.root, 0x30, "New"), t1);
    merge_into(&mut local, &remote);
    assert_eq!(local.root.group_parent(new), Some(local.root.id));
}

#[test]
fn entries_at_remote_top_level_go_to_local_top_level_when_remote_root_reuses_a_local_uuid() {
    // Remote's root carries the UUID of a group local holds beneath its
    // own root. Every entry remote places at its top level belongs at
    // local's top level, not under that local group: one only remote
    // has, one remote moved there later than local placed it, and one
    // local deleted before remote edited it (restored, edit wins).
    let other = GroupId(Uuid::from_u128(0x20));
    let (added, moved, restored) = (0x71, 0x72, 0x73);
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);
    let mut local = Vault::empty(GroupId(Uuid::from_u128(0xA)));
    let local_other = group_in(&mut local.root, 0x20, "Other");
    group_times(local_other, t1);
    entry_in(local_other, moved, "moved", t1, t1);
    local
        .deleted_objects
        .push(keepass_core::model::DeletedObject::new(
            Uuid::from_u128(restored),
            Some(t1),
        ));
    let mut remote = Vault::empty(other);
    entry_in(&mut remote.root, added, "added", t1, t1);
    entry_in(&mut remote.root, moved, "moved", t1, t2);
    entry_in(&mut remote.root, restored, "restored", t2, t2);
    merge_into(&mut local, &remote);
    for id in [added, moved, restored] {
        assert_eq!(
            local.root.entry_parent(EntryId(Uuid::from_u128(id))),
            Some(local.root.id),
            "entry {id:#x}"
        );
    }
}

#[test]
fn entries_at_both_top_levels_stay_put_when_the_roots_differ() {
    // The two vaults' roots have different UUIDs, and both hold the same
    // entries at their top level; remote's location time for the first is
    // later. Neither entry moved, so local's top level keeps its order.
    let (first, second) = (0x71, 0x72);
    let t1 = ts(2026, 1, 1, 0, 1, 0);
    let t2 = ts(2026, 1, 1, 0, 2, 0);
    let mut local = Vault::empty(GroupId(Uuid::from_u128(0xA)));
    entry_in(&mut local.root, first, "first", t1, t1);
    entry_in(&mut local.root, second, "second", t1, t1);
    let mut remote = Vault::empty(GroupId(Uuid::from_u128(0xB)));
    entry_in(&mut remote.root, first, "first", t1, t2);
    entry_in(&mut remote.root, second, "second", t1, t1);
    merge_into(&mut local, &remote);
    let order: Vec<EntryId> = local.root.entries.iter().map(|e| e.id).collect();
    assert_eq!(
        order,
        [first, second].map(|id| EntryId(Uuid::from_u128(id)))
    );
}
