//! An entry conflict names every part the merge settled without asking,
//! and the side whose change it keeps, so a resolver can tell those parts
//! from ones that are the same on both sides. It names parts only, never
//! their values.

use chrono::{DateTime, TimeZone, Utc};
use keepass_core::model::{Attachment, Binary, CustomField, Entry, EntryId, GroupId, Vault};
use keepass_merge::{
    Classification, ConflictSide, EntryConflict, Granularity, SettledPart, classify, merge,
};
use uuid::Uuid;

fn at(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap()
}

fn ancestor() -> Entry {
    let mut e = Entry::empty(EntryId(Uuid::from_u128(1)));
    e.title = "title".into();
    e.username = "user".into();
    e.password = "password".into();
    e.notes = "notes".into();
    e.custom_fields = vec![
        CustomField::new("code", "secret", true),
        CustomField::new("same", "value", false),
    ];
    e.tags = vec!["shared".into()];
    e.attachments = vec![Attachment::new("kept.txt", 0)];
    e.times.last_modification_time = Some(at(1));
    e
}

/// The attachment payloads both pools hold: the original and a new one.
fn pool() -> Vec<Binary> {
    vec![
        Binary::new(b"old".to_vec(), false),
        Binary::new(b"new".to_vec(), false),
    ]
}
const NEW_PAYLOAD: u32 = 1;

fn edited(day: u32, notes: &str, change: impl FnOnce(&mut Entry)) -> Entry {
    let mut e = ancestor();
    e.history = vec![ancestor()];
    e.times.last_modification_time = Some(at(day));
    e.notes = notes.into();
    change(&mut e);
    e
}

/// Notes clash. Besides that, this side changes the title and adds a tag;
/// the other changes the password, a protected custom field, an
/// attachment's content and the icon, and adds a tag. Both change the
/// username to the same value.
fn sides() -> (Entry, Entry) {
    let local = edited(2, "local notes", |e| {
        e.title = "new title".into();
        e.username = "both".into();
        e.tags.push("mine".into());
    });
    let remote = edited(3, "remote notes", |e| {
        e.password = "new password".into();
        e.username = "both".into();
        e.custom_fields[0] = CustomField::new("code", "rotated", true);
        e.attachments[0].ref_id = NEW_PAYLOAD;
        e.custom_icon_uuid = Some(Uuid::from_u128(9));
        e.tags.push("theirs".into());
    });
    (local, remote)
}

fn field(key: &str, kept: ConflictSide) -> SettledPart {
    SettledPart::Field {
        key: key.into(),
        kept,
    }
}

fn expected() -> Vec<SettledPart> {
    vec![
        field("Title", ConflictSide::Local),
        field("Password", ConflictSide::Remote),
        field("code", ConflictSide::Remote),
        SettledPart::Attachment {
            name: "kept.txt".into(),
            kept: ConflictSide::Remote,
        },
        SettledPart::Icon {
            kept: ConflictSide::Remote,
        },
    ]
}

fn assert_settled(conflict: &EntryConflict) {
    let questions: Vec<_> = conflict
        .field_deltas
        .iter()
        .map(|d| d.key.as_str())
        .collect();
    assert_eq!(questions, ["Notes"], "only the notes are put to the caller");
    let mut settled = conflict.settled.clone();
    let mut expected = expected();
    let key = |p: &SettledPart| format!("{p:?}");
    settled.sort_by_key(key);
    expected.sort_by_key(key);
    assert_eq!(
        settled, expected,
        "a change both sides made alike, and the tags, aren't listed"
    );
}

fn vault(e: Entry) -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    v.root.entries = vec![e];
    v.binaries = pool();
    v
}

#[test]
fn a_vault_merge_names_the_parts_it_settled_and_the_side_kept() {
    let (local, remote) = sides();
    let outcome = merge(&vault(local), &vault(remote)).expect("merge");
    assert_eq!(outcome.entry_conflicts.len(), 1);
    assert_settled(&outcome.entry_conflicts[0]);
}

#[test]
fn a_field_level_classification_names_them_too() {
    let (local, remote) = sides();
    match classify(&local, &remote, &pool(), &pool(), Granularity::Field) {
        Classification::Conflict { conflict } => assert_settled(&conflict),
        other => panic!("expected a conflict, got {other:?}"),
    }
}

#[test]
fn an_item_level_classification_settles_nothing() {
    // Every difference is put to the caller, so nothing is settled.
    let (local, remote) = sides();
    match classify(&local, &remote, &pool(), &pool(), Granularity::Item) {
        Classification::Conflict { conflict } => assert_eq!(conflict.settled, []),
        other => panic!("expected a conflict, got {other:?}"),
    }
}

#[test]
fn a_settled_part_carries_no_value() {
    let (local, remote) = sides();
    let outcome = merge(&vault(local), &vault(remote)).expect("merge");
    let listed = format!("{:?}", outcome.entry_conflicts[0].settled);
    for value in ["new password", "rotated", "secret", "password\""] {
        assert!(!listed.contains(value), "{value} leaked: {listed}");
    }
}
