//! Resolving a conflict changes only what was in conflict. A field, tag,
//! attachment or icon that only one side changed since the common ancestor
//! was never put to the caller, so the resolved entry must take it from the
//! side that changed it, whatever the caller chose for the rest: the result
//! an ordinary merge gives when nothing clashes.
//!
//! Convergence can't show a break in this. Peers adopt the resolved entry,
//! so a change dropped here is gone from every copy, and they all agree.

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use keepass_core::model::{
    Attachment, AutoType, Binary, CustomField, Entry, EntryId, GroupId, UnknownElement, Vault,
};
use keepass_merge::{
    ConflictSide, MergeOutcome, ParkConflictsConfig, Resolution, apply_merge,
    apply_merge_park_conflicts, merge,
};
use proptest::prelude::*;
use uuid::Uuid;

fn at(day: u32) -> Option<DateTime<Utc>> {
    Some(Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap())
}

/// The version both sides start from, with something in every slot a side
/// can change or remove.
fn ancestor() -> Entry {
    let mut e = Entry::empty(EntryId(Uuid::from_u128(1)));
    e.title = "title".into();
    e.username = "user".into();
    e.password = "password".into();
    e.url = "https://example.com".into();
    e.notes = "notes".into();
    e.custom_fields = vec![
        CustomField::new("kept", "old", false),
        CustomField::new("exposed", "same", false),
        CustomField::new("removed", "old", true),
    ];
    e.tags = vec!["shared".into(), "untagged".into()];
    e.attachments = vec![
        Attachment::new("replaced.txt", 0),
        Attachment::new("detached.txt", 0),
    ];
    e.times.last_modification_time = at(1);
    e
}

/// Index of the attachment payload each side's pool holds for its changes.
const NEW_PAYLOAD: u32 = 1;

fn pool() -> Vec<Binary> {
    vec![
        Binary::new(b"old".to_vec(), false),
        Binary::new(b"new".to_vec(), false),
    ]
}

fn set_custom(e: &mut Entry, key: &str, value: &str, protected: bool) {
    e.custom_fields.retain(|f| f.key != key);
    e.custom_fields
        .push(CustomField::new(key, value, protected));
}

/// A change one side can make beside the clash, named for failures.
type Change = (&'static str, fn(&mut Entry));

const CHANGES: &[Change] = &[
    ("title", |e| e.title = "new title".into()),
    ("username", |e| e.username = "new user".into()),
    ("password", |e| e.password = "new password".into()),
    ("url", |e| e.url = "https://new.example".into()),
    ("url cleared", |e| e.url.clear()),
    ("custom field changed", |e| {
        set_custom(e, "kept", "new", false);
    }),
    ("custom field added", |e| {
        set_custom(e, "added", "new", true);
    }),
    ("custom field removed", |e| {
        e.custom_fields.retain(|f| f.key != "removed");
    }),
    ("custom field protected", |e| {
        set_custom(e, "exposed", "same", true);
    }),
    ("tag added", |e| e.tags.push("tagged".into())),
    ("tag removed", |e| e.tags.retain(|t| t != "untagged")),
    ("icon", |e| e.custom_icon_uuid = Some(Uuid::from_u128(9))),
    ("attachment added", |e| {
        e.attachments
            .push(Attachment::new("added.txt", NEW_PAYLOAD));
    }),
    ("attachment replaced", |e| {
        e.attachments[0].ref_id = NEW_PAYLOAD;
    }),
    ("attachment removed", |e| {
        e.attachments.retain(|a| a.name != "detached.txt");
    }),
];

fn edited(day: u32, notes: &str, changes: impl IntoIterator<Item = fn(&mut Entry)>) -> Entry {
    let mut e = ancestor();
    e.history = vec![ancestor()];
    e.times.last_modification_time = at(day);
    e.notes = notes.into();
    for change in changes {
        change(&mut e);
    }
    e
}

fn vault(e: Entry) -> Vault {
    let mut v = Vault::empty(GroupId(Uuid::nil()));
    v.root.entries = vec![e];
    v.binaries = pool();
    v
}

/// Every field in conflict taken from `side`.
fn choosing(outcome: &MergeOutcome, side: ConflictSide) -> Resolution {
    let mut resolution = Resolution::default();
    for conflict in &outcome.entry_conflicts {
        let fields = conflict.field_deltas.iter();
        resolution.entry_field_choices.insert(
            conflict.entry_id,
            fields.map(|d| (d.key.clone(), side)).collect(),
        );
    }
    resolution
}

/// Merge `remote` into `local`, whose notes clash and nothing else does,
/// taking the notes from `side`.
fn resolve(local: Entry, remote: Entry, side: ConflictSide) -> (Entry, Vec<Binary>) {
    let (mut local, remote) = (vault(local), vault(remote));
    let outcome = merge(&local, &remote).expect("merge");
    let clashes: Vec<_> = outcome
        .entry_conflicts
        .iter()
        .flat_map(|c| &c.field_deltas)
        .map(|d| d.key.as_str())
        .collect();
    assert_eq!(clashes, ["Notes"], "only the notes are in conflict");
    apply_merge(&mut local, &remote, &outcome, &choosing(&outcome, side)).expect("apply");
    let mut entries = local.root.entries;
    (entries.pop().expect("the entry"), local.binaries)
}

/// Everything about an entry that a change here can touch, in no order.
fn content(e: &Entry, binaries: &[Binary]) -> BTreeSet<String> {
    let mut out = BTreeSet::from([
        format!("title {}", e.title),
        format!("username {}", e.username),
        format!("password {}", e.password),
        format!("url {}", e.url),
        format!("notes {}", e.notes),
        format!("icon {:?}", e.custom_icon_uuid),
    ]);
    for f in &e.custom_fields {
        out.insert(format!("field {} {} {}", f.key, f.value, f.protected));
    }
    out.extend(e.tags.iter().map(|t| format!("tag {t}")));
    for a in &e.attachments {
        let data = &binaries[a.ref_id as usize].data;
        out.insert(format!(
            "attachment {} {}",
            a.name,
            String::from_utf8_lossy(data)
        ));
    }
    out
}

const LOCAL_NOTES: &str = "local notes";
const REMOTE_NOTES: &str = "remote notes";

fn notes_of(side: ConflictSide) -> &'static str {
    match side {
        ConflictSide::Local => LOCAL_NOTES,
        ConflictSide::Remote => REMOTE_NOTES,
        other => unreachable!("not a side these tests choose: {other:?}"),
    }
}

#[test]
fn a_change_only_one_side_made_survives_either_choice() {
    for (name, change) in CHANGES {
        for choice in [ConflictSide::Local, ConflictSide::Remote] {
            for made_by in [ConflictSide::Local, ConflictSide::Remote] {
                for (local_day, remote_day) in [(2, 3), (3, 2), (2, 2)] {
                    let of = |side| (made_by == side).then_some(*change);
                    let local = edited(local_day, LOCAL_NOTES, of(ConflictSide::Local));
                    let remote = edited(remote_day, REMOTE_NOTES, of(ConflictSide::Remote));
                    let (resolved, binaries) = resolve(local, remote, choice);
                    let expected = edited(2, notes_of(choice), [*change]);
                    assert_eq!(
                        content(&resolved, &binaries),
                        content(&expected, &pool()),
                        "{name} changed by {made_by:?}, notes from {choice:?}, \
                         edited on days {local_day} and {remote_day}"
                    );
                }
            }
        }
    }
}

/// The clash can be over the icon alone; a field only one side changed still
/// survives, and so does an icon only one side changed beside a field clash
/// (above).
#[test]
fn a_field_survives_an_icon_conflict() {
    let icon = |id| Some(Uuid::from_u128(id));
    let mut local = edited(2, "notes", None);
    local.custom_icon_uuid = icon(1);
    let mut remote = edited(3, "notes", None);
    remote.custom_icon_uuid = icon(2);
    remote.password = "new password".into();
    for (choice, expected) in [
        (ConflictSide::Local, icon(1)),
        (ConflictSide::Remote, icon(2)),
    ] {
        let (mut mine, theirs) = (vault(local.clone()), vault(remote.clone()));
        let outcome = merge(&mine, &theirs).expect("merge");
        let mut resolution = Resolution::default();
        resolution.entry_icon_choices.insert(local.id, choice);
        apply_merge(&mut mine, &theirs, &outcome, &resolution).expect("apply");
        let resolved = &mine.root.entries[0];
        assert_eq!(resolved.custom_icon_uuid, expected);
        assert_eq!(resolved.password, "new password");
    }
}

/// What the merge doesn't compare has no verdict, so it comes from the side
/// edited later, whatever was chosen.
#[test]
fn what_isnt_compared_comes_from_the_later_edit() {
    let dressed = |day, notes, mark: &str| {
        let mut e = edited(day, notes, None);
        e.foreground_color = format!("#{mark}00000");
        e.background_color = format!("#{mark}11111");
        e.override_url = format!("cmd://{mark}");
        e.icon_id = day;
        e.quality_check = day == 2;
        e.auto_type = AutoType::new();
        e.auto_type.default_sequence = format!("{{{mark}}}");
        e.times.expires = true;
        e.times.expiry_time = at(20 + day);
        e.unknown_xml = vec![UnknownElement::new(
            mark.into(),
            format!("<{mark}/>").into_bytes(),
        )];
        e
    };
    let marks = |e: &Entry| {
        (
            [
                e.foreground_color.clone(),
                e.background_color.clone(),
                e.override_url.clone(),
                e.auto_type.default_sequence.clone(),
            ],
            (e.icon_id, e.quality_check),
            (e.times.expires, e.times.expiry_time),
            e.unknown_xml.clone(),
        )
    };
    for choice in [ConflictSide::Local, ConflictSide::Remote] {
        for (local_day, remote_day) in [(2, 3), (3, 2)] {
            let local = dressed(local_day, LOCAL_NOTES, "a");
            let remote = dressed(remote_day, REMOTE_NOTES, "b");
            let later = if remote_day > local_day {
                &remote
            } else {
                &local
            };
            let (resolved, _) = resolve(local.clone(), remote.clone(), choice);
            assert_eq!(marks(&resolved), marks(later), "notes from {choice:?}");
        }
    }
}

/// Within one second there is no later edit to go by, however fine the time
/// one side still has: the other device sees it cut to the second.
#[test]
fn the_same_second_is_no_later_edit() {
    let coloured = |notes, color: &str, millis| {
        let mut e = edited(2, notes, None);
        e.foreground_color = color.into();
        e.times.last_modification_time = at(2).map(|t| t + TimeDelta::milliseconds(millis));
        e
    };
    for (local_ms, remote_ms) in [(0, 0), (0, 700), (700, 0)] {
        let local = coloured(LOCAL_NOTES, "#AAAAAA", local_ms);
        let remote = coloured(REMOTE_NOTES, "#BBBBBB", remote_ms);
        let (resolved, _) = resolve(local, remote, ConflictSide::Remote);
        assert_eq!(resolved.foreground_color, "#AAAAAA");
    }
}

/// When the result is neither side's version, both stay in the history. When
/// it is one side's, that one is the live entry and only the other is kept.
#[test]
fn a_version_the_result_differs_from_stays_in_history() {
    let new_password: fn(&mut Entry) = |e| e.password = "new password".into();
    let local = edited(2, LOCAL_NOTES, None);
    let remote = edited(3, REMOTE_NOTES, Some(new_password));
    for (choice, kept) in [
        (
            ConflictSide::Local,
            vec!["notes", LOCAL_NOTES, REMOTE_NOTES],
        ),
        (ConflictSide::Remote, vec!["notes", LOCAL_NOTES]),
    ] {
        let (resolved, _) = resolve(local.clone(), remote.clone(), choice);
        assert_eq!(resolved.password, "new password");
        let history: Vec<_> = resolved.history.iter().map(|h| h.notes.as_str()).collect();
        assert_eq!(history, kept, "notes from {choice:?}");
    }
}

/// The result can have one side's fields and the other's colours. The first
/// side is then in neither whole, so it stays in the history with its own.
#[test]
fn a_version_that_lost_only_its_colours_stays_in_history() {
    let coloured = |day, notes, color: &str| {
        let mut e = edited(day, notes, None);
        e.foreground_color = color.into();
        e
    };
    for (choice, local_day, remote_day) in
        [(ConflictSide::Local, 2, 3), (ConflictSide::Remote, 3, 2)]
    {
        let local = coloured(local_day, LOCAL_NOTES, "#AAAAAA");
        let remote = coloured(remote_day, REMOTE_NOTES, "#BBBBBB");
        let (resolved, _) = resolve(local, remote, choice);
        let versions: BTreeSet<_> = std::iter::once(&resolved)
            .chain(&resolved.history)
            .map(|e| (e.notes.as_str(), e.foreground_color.as_str()))
            .collect();
        assert!(versions.contains(&(LOCAL_NOTES, "#AAAAAA")), "{versions:?}");
        assert!(
            versions.contains(&(REMOTE_NOTES, "#BBBBBB")),
            "{versions:?}"
        );
        assert_eq!(resolved.notes, notes_of(choice));
    }
}

/// Holding a conflict open settles the rest in the same way, and doing it
/// again changes nothing.
#[test]
fn holding_a_conflict_open_takes_the_other_changes_once() {
    let new_password: fn(&mut Entry) = |e| {
        e.password = "new password".into();
        e.foreground_color = "#BBBBBB".into();
    };
    let mut local = vault(edited(2, LOCAL_NOTES, None));
    let remote = vault(edited(3, REMOTE_NOTES, Some(new_password)));
    let config = ParkConflictsConfig::with_now(at(4).unwrap());
    let hold = |local: &mut Vault| {
        let outcome = merge(local, &remote).expect("merge");
        let report = apply_merge_park_conflicts(local, &remote, &outcome, &config).expect("hold");
        assert_eq!(report.entries_with_parked_conflict.len(), 1);
    };
    hold(&mut local);
    let held = local.root.entries[0].clone();
    assert_eq!(held.notes, LOCAL_NOTES);
    assert_eq!(held.password, "new password");
    assert_eq!(held.foreground_color, "#BBBBBB");
    hold(&mut local);
    assert_eq!(local.root.entries[0], held);
}

/// A version with a time beats one without for what isn't compared.
#[test]
fn an_absent_edit_time_is_never_the_later() {
    for (local_time, remote_time, expected) in [
        (None, at(3), "#BBBBBB"),
        (at(3), None, "#AAAAAA"),
        (None, None, "#AAAAAA"),
    ] {
        let mut local = edited(2, LOCAL_NOTES, None);
        local.foreground_color = "#AAAAAA".into();
        local.times.last_modification_time = local_time;
        let mut remote = edited(2, REMOTE_NOTES, None);
        remote.foreground_color = "#BBBBBB".into();
        remote.times.last_modification_time = remote_time;
        let (resolved, _) = resolve(local, remote, ConflictSide::Local);
        assert_eq!(resolved.foreground_color, expected);
    }
}

/// Which side makes each of [`CHANGES`], if either does.
fn any_split() -> impl Strategy<Value = Vec<Option<ConflictSide>>> {
    let side = prop_oneof![
        Just(None),
        Just(Some(ConflictSide::Local)),
        Just(Some(ConflictSide::Remote)),
    ];
    prop::collection::vec(side, CHANGES.len()).prop_map(|mut split| {
        // The two URL changes would clash with each other.
        let position = |name| CHANGES.iter().position(|(n, _)| *n == name).unwrap();
        split[position("url cleared")] = None;
        split
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    /// Any mix of changes, each made by one side only: every one survives,
    /// whatever the choice and whichever side was edited later.
    #[test]
    fn every_one_sided_change_survives(
        split in any_split(),
        choose_remote in any::<bool>(),
        (local_day, remote_day) in (2u32..5, 2u32..5),
    ) {
        let choice = if choose_remote { ConflictSide::Remote } else { ConflictSide::Local };
        let made = |by: Option<ConflictSide>| {
            let split = split.clone();
            CHANGES
                .iter()
                .zip(split)
                .filter(move |(_, side)| side.is_some() && (by.is_none() || *side == by))
                .map(|((_, change), _)| *change)
        };
        let local = edited(local_day, LOCAL_NOTES, made(Some(ConflictSide::Local)));
        let remote = edited(remote_day, REMOTE_NOTES, made(Some(ConflictSide::Remote)));
        let expected = edited(2, notes_of(choice), made(None));
        let (resolved, binaries) = resolve(local, remote, choice);
        prop_assert_eq!(content(&resolved, &binaries), content(&expected, &pool()));
    }
}
