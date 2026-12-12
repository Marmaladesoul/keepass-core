//! Fixture round-trip for the slice-5 [`EntryEditor`] additions
//! (custom fields, tags, decorative fields, expiry, auto-type).
//!
//! Per the design notes §"Slicing plan" slice 5. The integration test
//! opens a real fixture, applies one `edit_entry` closure that
//! exercises every new setter, saves to bytes, re-opens with the
//! same composite key, and asserts the values stuck — including the
//! protected custom field, which travels through the inner-stream
//! cipher in the round-trip.

use chrono::{DateTime, Utc};
use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Sealed};
use keepass_core::model::{
    AutoType, AutoTypeAssociation, Clock, CustomFieldValue, HistoryPolicy, NewEntry,
};
use secrecy::SecretString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
struct SharedClock(Arc<Mutex<DateTime<Utc>>>);
impl SharedClock {
    fn new(at: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(at)))
    }
    fn set(&self, at: DateTime<Utc>) {
        *self.0.lock().unwrap() = at;
    }
}
impl Clock for SharedClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
}

fn kdbx4_basic() -> PathBuf {
    fixtures_root().join("kdbxweb/kdbx4-basic.kdbx")
}

fn password_from_sidecar(path: &Path) -> String {
    let sidecar = path.with_extension("json");
    let text = fs::read_to_string(sidecar).unwrap();
    serde_json::from_str::<serde_json::Value>(&text)
        .unwrap()
        .get("master_password")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .unwrap()
}

#[test]
fn edit_entry_extended_fields_round_trip_through_save() {
    let path = kdbx4_basic();
    let password = password_from_sidecar(&path);
    let composite = CompositeKey::from_password(password.as_bytes());

    let t0: DateTime<Utc> = "2026-04-22T10:00:00Z".parse().unwrap();
    let t1: DateTime<Utc> = "2026-04-22T11:00:00Z".parse().unwrap();
    let expiry: DateTime<Utc> = "2030-12-31T23:59:59Z".parse().unwrap();

    let clock = SharedClock::new(t0);
    let handle = clock.clone();
    let mut kdbx = Kdbx::<Sealed>::open(&path)
        .unwrap()
        .read_header()
        .unwrap()
        .unlock_with_clock(&composite, Box::new(clock))
        .unwrap();

    // Register a custom icon in the pool BEFORE referencing it from
    // the entry. `gc_custom_icons_pool` (slice 5) resets dangling
    // refs on save; the prior version of this test bound
    // `custom_icon_uuid` to a UUID that wasn't in the pool, which
    // only round-tripped because the GC didn't exist yet.
    let icon = kdbx.add_custom_icon(b"test-icon-bytes".to_vec());

    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(
            root,
            NewEntry::new("Extended")
                .username("alice@example.com")
                .password(SecretString::from("hunter2"))
                .url("https://example.com")
                .tags(vec!["personal".into()]),
        )
        .unwrap();

    // Advance clock so edit_entry's last_modification stamp is
    // distinguishable from add_entry's creation stamp.
    handle.set(t1);

    // Single edit closure exercises every new setter.
    let mut auto_type = AutoType::new();
    auto_type.data_transfer_obfuscation = 1;
    auto_type.default_sequence = "{USERNAME}{TAB}{PASSWORD}{ENTER}".into();
    auto_type
        .associations
        .push(AutoTypeAssociation::new("Firefox - *", "{PASSWORD}{ENTER}"));
    let auto_type_for_check = auto_type.clone();

    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        e.add_tag("work");
        e.set_custom_field("Recovery", CustomFieldValue::Plain("ABC-DEF".into()));
        e.set_custom_field(
            "TOTP",
            CustomFieldValue::Protected(SecretString::from("JBSWY3DPEHPK3PXP")),
        );
        e.set_foreground_color("#FF0000");
        e.set_background_color("#00FFAA");
        e.set_override_url("cmd://firefox %1");
        e.set_custom_icon(Some(icon));
        e.set_quality_check(false);
        e.set_expiry(Some(expiry));
        e.set_auto_type(auto_type);
    })
    .unwrap();

    // Sanity-check in-memory before round-trip.
    let edited = kdbx.vault().entry(id).expect("entry findable after edit");
    assert_eq!(edited.times.last_modification_time, Some(t1));
    assert_eq!(edited.tags, vec!["personal".to_string(), "work".into()]);
    assert!(!edited.quality_check);

    // Save → re-open → assert.
    let bytes = kdbx.save_to_bytes().unwrap();
    let reopened = Kdbx::<Sealed>::open_from_bytes(bytes)
        .unwrap()
        .read_header()
        .unwrap()
        .unlock(&composite)
        .unwrap();
    let after = reopened
        .vault()
        .entry(id)
        .expect("entry survives round-trip");

    assert_eq!(after.tags, vec!["personal".to_string(), "work".into()]);
    assert_eq!(after.foreground_color, "#FF0000");
    assert_eq!(after.background_color, "#00FFAA");
    assert_eq!(after.override_url, "cmd://firefox %1");
    assert_eq!(after.custom_icon_uuid, Some(icon));
    assert!(!after.quality_check);
    assert!(after.times.expires);
    assert_eq!(after.times.expiry_time, Some(expiry));
    assert_eq!(after.auto_type, auto_type_for_check);

    // Custom fields: plain reads back as plain, protected reads back
    // protected (and decrypts to the original plaintext through the
    // inner-stream cipher).
    let plain = after
        .custom_fields
        .iter()
        .find(|c| c.key == "Recovery")
        .expect("plain custom field");
    assert_eq!(plain.value, "ABC-DEF");
    assert!(!plain.protected);
    let secret = after
        .custom_fields
        .iter()
        .find(|c| c.key == "TOTP")
        .expect("protected custom field");
    assert_eq!(secret.value, "JBSWY3DPEHPK3PXP");
    assert!(secret.protected);
}

/// The editor's time setters move a time outside the range a KDBX file can
/// hold to its nearest end, so an edit can never leave the vault unsavable.
#[test]
fn edit_entry_time_setters_clamp_to_the_kdbx_range() {
    use keepass_core::model::{KDBX_TIMESTAMP_MAX_UNIX_SECS, KDBX_TIMESTAMP_MIN_UNIX_SECS};

    let path = kdbx4_basic();
    let password = password_from_sidecar(&path);
    let composite = CompositeKey::from_password(password.as_bytes());
    let mut kdbx = Kdbx::<Sealed>::open(&path)
        .unwrap()
        .read_header()
        .unwrap()
        .unlock(&composite)
        .unwrap();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("Far")).unwrap();

    let at = |secs| DateTime::<Utc>::from_timestamp(secs, 0).unwrap();
    kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, |e| {
        e.set_expiry(Some(at(KDBX_TIMESTAMP_MAX_UNIX_SECS + 1)));
        e.set_last_access_time(Some(at(KDBX_TIMESTAMP_MIN_UNIX_SECS - 1)));
    })
    .unwrap();

    let bytes = kdbx.save_to_bytes().expect("an edited vault always saves");
    let reopened = Kdbx::<Sealed>::open_from_bytes(bytes)
        .unwrap()
        .read_header()
        .unwrap()
        .unlock(&composite)
        .unwrap();
    let times = &reopened.vault().entry(id).unwrap().times;
    assert_eq!(times.expiry_time, Some(at(KDBX_TIMESTAMP_MAX_UNIX_SECS)));
    assert_eq!(
        times.last_access_time,
        Some(at(KDBX_TIMESTAMP_MIN_UNIX_SECS))
    );
}
