//! Typed merge events for the activity-log surface.
//!
//! [`MergeEvent`] is the stable type the engine layer will hook to
//! persist activity-log entries (per the eventual
//! `the design notes` spec). Today the merge crate just emits the
//! events via [`mod@tracing`] at the spec §6-prescribed level — engine
//! layers that don't want a persisted log can drop the events on the
//! floor with a no-op subscriber.
//!
//! Severity mapping (sync-merge-strategies §6):
//!
//! - **Always-warn**: `LcaMissing`, `MasterKeyDisagreement` (the
//!   latter is also returned as a [`crate::MergeError`] before any
//!   mutation happens).
//! - **Always-error**: `CorruptionSignal` (a same-UUID,
//!   no-LCA-no-history pair — cannot arise from a normal sync flow).
//! - **Always-info**: `ConflictParked` (per parked-conflict badge),
//!   `EntryRestoredFromDeletion`, `ConcurrentMove` (group + entry),
//!   `HistoryRetentionConverged`, `VaultMetaFieldLww`,
//!   `GroupMetaFieldLww`.
//! - **Verbose-info** (not emitted by default at info level —
//!   intentionally skipped this slice; future revisions can route
//!   them through a dedicated subscriber): routine 3-way auto-merges,
//!   CRDT union of tags / custom-data / attachments where the union
//!   is trivially correct.
//! - **Not logged**: cosmetic LWW (colour / icon), device-local UI
//!   state, `Times.*` advancement.
//!
//! Prose templates from spec §6 are used verbatim in `Display` where
//! the spec provides them. The engine layer remains free to retranslate
//! or reformat; the event's structured fields carry enough information
//! to do so. The logged records carry no vault content (no titles,
//! names or values), because a subscriber may write them to a plain
//! diagnostic log.

use chrono::{DateTime, Utc};
use keepass_core::model::{EntryId, GroupId};

/// One typed merge event. The structured variants let an engine-side
/// subscriber persist a row in the future activity log without
/// reparsing the merge crate's tracing prose. `Display` renders the
/// spec §6 prose, titles included, for a caller's own UI; what is
/// logged is content-free (see `emit`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum MergeEvent {
    /// An entry's per-entry 3-way classification ran without finding
    /// a shared ancestor (both sides' histories diverged past the LCA
    /// or were truncated beyond it). Every divergent field on the
    /// entry parks rather than auto-resolves. Spec §6 always-warn.
    LcaMissing {
        /// The entry id.
        entry: EntryId,
        /// Entry title at the point of merge (for human-readable log
        /// prose). Pulled from local's side; matches the parked
        /// entry's current title post-apply.
        title: String,
    },
    /// Same-UUID, no-LCA, both-sides-empty-history corruption signal
    /// per spec §3 case 2. Cannot arise from a normal sync flow.
    /// Spec §6 always-error.
    CorruptionSignal {
        /// The entry id with the corruption signature.
        entry: EntryId,
        /// Local-side title.
        title: String,
    },
    /// Two replicas independently rotated the master key (different
    /// `<Meta><MasterKeyChanged>` timestamps). Spec §6 hard fault —
    /// the merge for this vault is aborted; this event records the
    /// signal for the engine-side banner.
    MasterKeyDisagreement {
        /// Local-side `master_key_changed`.
        local_changed_at: DateTime<Utc>,
        /// Remote-side `master_key_changed`.
        remote_changed_at: DateTime<Utc>,
    },
    /// One or more fields of an entry parked into history for user
    /// review per spec §5. The badge surfaces on the
    /// `keys.field_conflict.v1`-marked snapshot.
    ConflictParked {
        /// The conflicted entry.
        entry: EntryId,
        /// Local-side title.
        title: String,
        /// Names of the conflicting standard / custom fields that
        /// parked. Includes `"Password"` when the spec §5.1 sensitive
        /// branch fired.
        fields: Vec<String>,
        /// `true` when the entry tripped the spec §5.1 both-sides-
        /// parked branch (Password or `Protected="True"`).
        sensitive: bool,
    },
    /// Spec §4 delete-vs-edit: the remote side tombstoned an entry
    /// that the local side had continued editing. Edit wins; the
    /// tombstone is preserved as historical provenance. Spec §6
    /// always-info.
    EntryRestoredFromDeletion {
        /// The entry whose deletion was overridden.
        entry: EntryId,
        /// Local-side title (the title at the point of the edit).
        title: String,
    },
    /// A group's owning parent differed between the two sides and
    /// remote's `location_changed` was newer — the merge relocated
    /// the group. Spec §6 always-info with the "Undo" prose.
    GroupConcurrentMove {
        /// The reparented group.
        group: GroupId,
        /// Local-side group name.
        name: String,
        /// Local's parent id before the move.
        local_parent: GroupId,
        /// Remote's parent id, now applied to local, in local's terms:
        /// local's root where remote's parent is remote's root.
        remote_parent: GroupId,
    },
    /// Same shape as [`Self::GroupConcurrentMove`] but for entries.
    EntryConcurrentMove {
        /// The reparented entry.
        entry: EntryId,
        /// Local-side title.
        title: String,
        /// Local's owning group before the move.
        local_parent: GroupId,
        /// Remote's owning group, now applied to local, in local's terms:
        /// local's root where remote's owning group is remote's root.
        remote_parent: GroupId,
    },
    /// `<Meta><HistoryMax*>` differed between sides; the spec §2.1
    /// "longer retention wins" rule picked the more generous cap, so
    /// the merge never trims history another copy keeps. Spec §6
    /// always-info.
    HistoryRetentionConverged {
        /// Local-side max-items.
        local_max_items: i32,
        /// Remote-side max-items.
        remote_max_items: i32,
        /// The cap the merged vault now carries.
        picked_max_items: i32,
    },
    /// Vault-meta field LWW where the remote side won and the merge
    /// took remote's value. Covers the user-edited surfaces:
    /// `DatabaseName`, `DatabaseDescription`, `DefaultUserName`,
    /// recycle-bin config, etc. Spec §6 always-info.
    VaultMetaFieldLww {
        /// Human-readable field name (e.g. `"DatabaseName"`).
        field: &'static str,
        /// Local-side value before the swap. Empty string when the
        /// field type doesn't have a meaningful string rendering.
        local_value: String,
        /// Remote-side value, now applied to local.
        remote_value: String,
    },
}

impl std::fmt::Display for MergeEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LcaMissing { entry, title } => {
                write!(
                    f,
                    "Entry '{title}' ({entry:?}) had no shared history — manual review needed for all changed fields"
                )
            }
            Self::CorruptionSignal { entry, title } => {
                write!(
                    f,
                    "Entry '{title}' ({entry:?}) tripped the same-UUID-no-shared-history corruption signal — surfacing for review"
                )
            }
            Self::MasterKeyDisagreement {
                local_changed_at,
                remote_changed_at,
            } => {
                write!(
                    f,
                    "Master-key rotation disagreement — local changed at {local_changed_at}, remote at {remote_changed_at}. Merge aborted; resolve manually"
                )
            }
            Self::ConflictParked {
                entry,
                title,
                fields,
                sensitive,
            } => {
                let kind = if *sensitive {
                    "sensitive (Password / Protected)"
                } else {
                    "field"
                };
                write!(
                    f,
                    "Entry '{title}' ({entry:?}) had concurrent {kind} edits to {fields:?} — review →"
                )
            }
            Self::EntryRestoredFromDeletion { entry, title } => {
                write!(
                    f,
                    "Entry '{title}' ({entry:?}) was deleted remotely but edited locally — kept the edit. Undo →"
                )
            }
            Self::GroupConcurrentMove {
                group,
                name,
                local_parent,
                remote_parent,
            } => {
                write!(
                    f,
                    "Group '{name}' ({group:?}) moved to {local_parent:?} locally, to {remote_parent:?} remotely — kept remote (newer location_changed). Undo →"
                )
            }
            Self::EntryConcurrentMove {
                entry,
                title,
                local_parent,
                remote_parent,
            } => {
                write!(
                    f,
                    "Entry '{title}' ({entry:?}) moved to {local_parent:?} locally, to {remote_parent:?} remotely — kept remote (newer location_changed). Undo →"
                )
            }
            Self::HistoryRetentionConverged {
                local_max_items,
                remote_max_items,
                picked_max_items,
            } => {
                write!(
                    f,
                    "History retention set to {local_max_items} locally and {remote_max_items} remotely — kept {picked_max_items} (the more generous)"
                )
            }
            Self::VaultMetaFieldLww {
                field,
                local_value,
                remote_value,
            } => {
                write!(
                    f,
                    "{field} changed locally ('{local_value}') and remotely ('{remote_value}') — kept '{remote_value}' (newer)"
                )
            }
        }
    }
}

/// Emit a [`MergeEvent`] via the appropriate [`mod@tracing`] level
/// per spec §6. Engine layers register a tracing subscriber to
/// observe the events; the merge crate stays pure.
///
/// **What is logged carries no vault content.** A subscriber may write
/// these records to an unencrypted diagnostic log, and a peer chooses
/// which entries reach a merge, so the record holds ids, counts and the
/// standard names of vault-meta fields only. Titles, group names, field
/// keys and meta values stay on the [`MergeEvent`] (and in its
/// `Display` prose) for a caller that shows them in its own UI; they
/// never reach the logged fields or message.
#[allow(clippy::too_many_lines)]
pub(crate) fn emit(event: &MergeEvent) {
    match event {
        MergeEvent::LcaMissing { entry, title: _ } => {
            tracing::warn!(
                target: "keys.sync.merge",
                event = "lca_missing",
                entry_id = ?entry,
                "Entry has no shared history between the two copies; its changes need review"
            );
        }
        MergeEvent::CorruptionSignal { entry, title: _ } => {
            tracing::error!(
                target: "keys.sync.merge",
                event = "corruption_signal",
                entry_id = ?entry,
                "Entry has the same id on both copies but no shared history"
            );
        }
        MergeEvent::MasterKeyDisagreement {
            local_changed_at,
            remote_changed_at,
        } => {
            tracing::error!(
                target: "keys.sync.merge",
                event = "master_key_disagreement",
                local_changed_at = %local_changed_at,
                remote_changed_at = %remote_changed_at,
                "Both copies changed the master key independently"
            );
        }
        MergeEvent::ConflictParked {
            entry,
            title: _,
            fields,
            sensitive,
        } => {
            tracing::info!(
                target: "keys.sync.merge",
                event = "conflict_parked",
                entry_id = ?entry,
                field_count = fields.len(),
                sensitive = %sensitive,
                "Entry edited on both copies; conflict parked for review"
            );
        }
        MergeEvent::EntryRestoredFromDeletion { entry, title: _ } => {
            tracing::info!(
                target: "keys.sync.merge",
                event = "entry_restored_from_deletion",
                entry_id = ?entry,
                "Entry deleted on one copy and edited on the other; restored"
            );
        }
        MergeEvent::GroupConcurrentMove {
            group,
            name: _,
            local_parent,
            remote_parent,
        } => {
            tracing::info!(
                target: "keys.sync.merge",
                event = "group_concurrent_move",
                group_id = ?group,
                local_parent = ?local_parent,
                remote_parent = ?remote_parent,
                "Group moved on both copies; kept the newer location"
            );
        }
        MergeEvent::EntryConcurrentMove {
            entry,
            title: _,
            local_parent,
            remote_parent,
        } => {
            tracing::info!(
                target: "keys.sync.merge",
                event = "entry_concurrent_move",
                entry_id = ?entry,
                local_parent = ?local_parent,
                remote_parent = ?remote_parent,
                "Entry moved on both copies; kept the newer location"
            );
        }
        MergeEvent::HistoryRetentionConverged {
            local_max_items,
            remote_max_items,
            picked_max_items,
        } => {
            tracing::info!(
                target: "keys.sync.merge",
                event = "history_retention_converged",
                local = %local_max_items,
                remote = %remote_max_items,
                picked = %picked_max_items,
                "History caps differed; kept the more generous"
            );
        }
        MergeEvent::VaultMetaFieldLww {
            field,
            local_value: _,
            remote_value: _,
        } => {
            tracing::info!(
                target: "keys.sync.merge",
                event = "vault_meta_field_lww",
                field = %field,
                "Vault setting changed on both copies; kept the newer value"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone as _;
    use uuid::Uuid;

    fn at(y: i32, m: u32, d: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap()
    }

    #[test]
    fn lca_missing_display_uses_spec_prose() {
        let ev = MergeEvent::LcaMissing {
            entry: EntryId(Uuid::nil()),
            title: "Netflix".into(),
        };
        let prose = format!("{ev}");
        assert!(prose.contains("Netflix"));
        assert!(prose.contains("no shared history"));
    }

    #[test]
    fn master_key_disagreement_display_carries_both_timestamps() {
        let ev = MergeEvent::MasterKeyDisagreement {
            local_changed_at: at(2026, 4, 1),
            remote_changed_at: at(2026, 5, 1),
        };
        let prose = format!("{ev}");
        assert!(prose.contains("rotation disagreement"));
    }

    #[test]
    fn conflict_parked_display_distinguishes_sensitive() {
        let plain = MergeEvent::ConflictParked {
            entry: EntryId(Uuid::nil()),
            title: "Bank".into(),
            fields: vec!["Title".into()],
            sensitive: false,
        };
        let sensitive = MergeEvent::ConflictParked {
            entry: EntryId(Uuid::nil()),
            title: "Bank".into(),
            fields: vec!["Password".into()],
            sensitive: true,
        };
        let p = format!("{plain}");
        let s = format!("{sensitive}");
        assert!(p.contains("field edits"));
        assert!(s.contains("sensitive"));
    }

    /// A subscriber that records every event's fields, message
    /// included, as text.
    #[derive(Clone, Default)]
    struct Capture(std::sync::Arc<std::sync::Mutex<String>>);

    struct Collect<'a>(&'a mut String);

    impl tracing::field::Visit for Collect<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    impl tracing::Subscriber for Capture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut Collect(&mut self.0.lock().unwrap()));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn logged_events_carry_ids_but_no_vault_content() {
        const SECRET: &str = "Secret-Bank-Login";
        let entry = EntryId(Uuid::from_u128(7));
        let group = GroupId(Uuid::from_u128(8));
        let events = [
            MergeEvent::LcaMissing {
                entry,
                title: SECRET.into(),
            },
            MergeEvent::CorruptionSignal {
                entry,
                title: SECRET.into(),
            },
            MergeEvent::ConflictParked {
                entry,
                title: SECRET.into(),
                fields: vec![SECRET.into()],
                sensitive: true,
            },
            MergeEvent::EntryRestoredFromDeletion {
                entry,
                title: SECRET.into(),
            },
            MergeEvent::GroupConcurrentMove {
                group,
                name: SECRET.into(),
                local_parent: group,
                remote_parent: group,
            },
            MergeEvent::EntryConcurrentMove {
                entry,
                title: SECRET.into(),
                local_parent: group,
                remote_parent: group,
            },
            MergeEvent::VaultMetaFieldLww {
                field: "DatabaseName",
                local_value: SECRET.into(),
                remote_value: SECRET.into(),
            },
        ];
        for event in &events {
            let capture = Capture::default();
            tracing::subscriber::with_default(capture.clone(), || emit(event));
            let logged = capture.0.lock().unwrap().clone();
            assert!(logged.contains("event="), "nothing logged for {event:?}");
            assert!(!logged.contains(SECRET), "vault content logged: {logged}");
            // The struct (and its Display, for a caller's own UI) keeps it.
            assert!(format!("{event}").contains(SECRET));
        }
    }
}
