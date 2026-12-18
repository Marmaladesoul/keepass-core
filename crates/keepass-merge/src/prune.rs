//! Tombstone-aware history pruning.
//!
//! Bridge between `keepass-core`'s `Meta::history_max_items` /
//! `Meta::history_max_size` budgets and this crate's tombstone
//! mechanism: when a record is dropped to fit a budget, leave a
//! tombstone behind so the deletion survives subsequent merges with
//! peers that hadn't truncated yet.
//!
//! Why this lives here rather than in `keepass-core`: writing the
//! tombstone JSON requires `serde_json`, which `keepass-core`
//! deliberately keeps out of the library proper (see its
//! `Cargo.toml` comment — "the library itself stays JSON-free").
//! Callers who want save-path truncation to write tombstones invoke
//! [`prune_history_with_tombstones`] *before* save; the truncation
//! `keepass-core` applies during the save itself then has nothing
//! left to do, because history is already within budget.

use chrono::{DateTime, Utc};
use keepass_core::kdbx::compute_history_drop_count;
use keepass_core::model::{Binary, Entry};

use crate::hash::entry_content_hash;
use crate::tombstone::{
    HistoryTombstone, TombstoneError, TombstoneReason, parse_tombstones, union_history_tombstones,
    write_tombstones_to_custom_data,
};

/// Apply `max_items` / `max_size` budgets to `entry.history`,
/// writing a [`HistoryTombstone`] for every dropped record so the
/// deletion survives subsequent merges with peers that hadn't yet
/// truncated.
///
/// *Which* records the budgets drop is decided by
/// [`keepass_core::kdbx::compute_history_drop_count`] — the same
/// function the save path's own truncation uses, so the set
/// tombstoned here and the set dropped there cannot diverge. This
/// function adds only the tombstone layer on top.
///
/// Returns the number of records dropped (and tombstoned). Returns
/// `Ok(0)` when no records exceed the budgets — idempotent in
/// steady state.
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] only if the entry already has
/// a malformed `keys.history_tombstones.v1` value. A fresh entry
/// never errors.
pub fn prune_history_with_tombstones(
    entry: &mut Entry,
    max_items: i32,
    max_size: i64,
    binaries: &[Binary],
    reason: TombstoneReason,
    by: Option<[u8; 32]>,
    now: DateTime<Utc>,
) -> Result<usize, TombstoneError> {
    let dropped = drain_history_over_budget(&mut entry.history, max_items, max_size);
    if dropped.is_empty() {
        return Ok(0);
    }

    // Merge with whatever tombstones the entry already carries. An
    // unreadable list refuses the whole prune, so put the dropped
    // records back first: the entry leaves exactly as it came in.
    let existing = match parse_tombstones(&entry.custom_data) {
        Ok(existing) => existing,
        Err(e) => {
            entry.history.splice(0..0, dropped);
            return Err(e);
        }
    };
    let new_tombstones: Vec<HistoryTombstone> = dropped
        .iter()
        .map(|h| HistoryTombstone {
            mtime: h.times.last_modification_time,
            hash: entry_content_hash(h, binaries),
            at: now,
            by,
            reason,
        })
        .collect();
    let combined = union_history_tombstones(&existing, &new_tombstones);
    write_tombstones_to_custom_data(&mut entry.custom_data, &combined, Some(now));

    Ok(dropped.len())
}

/// Remove the oldest records from `history` until it fits the
/// `max_items` / `max_size` budgets, and return the removed records,
/// oldest first.
///
/// *Which* records go is decided by
/// [`keepass_core::kdbx::compute_history_drop_count`], the rule the
/// save path's own truncation uses, so anything that trims history
/// through this function drops the same records a save would. Use it
/// when the caller needs the dropped records themselves;
/// [`prune_history_with_tombstones`] is built on it.
///
/// This writes **no** tombstones. In a vault that syncs with peers, a
/// dropped record a peer still holds comes back on the next merge
/// unless the caller tombstones it, or the peer is certain to drop it
/// under the same budget. When in doubt, use
/// [`prune_history_with_tombstones`], which tombstones every record it
/// drops.
///
/// A negative budget is unlimited, as in the format. Returns an
/// empty vector, leaving `history` untouched, when it already fits.
#[must_use = "the dropped records are the reason to call this; to discard them, saving applies the same budgets"]
pub fn drain_history_over_budget(
    history: &mut Vec<Entry>,
    max_items: i32,
    max_size: i64,
) -> Vec<Entry> {
    let drop_count = compute_history_drop_count(history, max_items, max_size);
    history.drain(..drop_count).collect()
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use keepass_core::model::{EntryId, Timestamps};
    use uuid::Uuid;

    fn at(day: u32) -> Timestamps {
        let mut t = Timestamps::default();
        t.last_modification_time = Some(Utc.with_ymd_and_hms(2026, 1, day, 0, 0, 0).unwrap());
        t
    }

    fn entry_with_history(history_count: usize) -> Entry {
        let mut e = Entry::empty(EntryId(Uuid::nil()));
        e.title = "current".into();
        e.times = at(31);
        for i in 0..history_count {
            let mut snap = Entry::empty(EntryId(Uuid::nil()));
            snap.title = format!("v{i}");
            snap.times = at(u32::try_from(i).unwrap() + 1);
            e.history.push(snap);
        }
        e
    }

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 5, 24, 0, 0, 0).unwrap()
    }

    #[test]
    fn no_budget_means_no_pruning() {
        let mut e = entry_with_history(5);
        let pruned = prune_history_with_tombstones(
            &mut e,
            -1,
            -1,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        )
        .unwrap();
        assert_eq!(pruned, 0);
        assert_eq!(e.history.len(), 5);
    }

    #[test]
    fn under_budget_is_idempotent_noop() {
        let mut e = entry_with_history(3);
        let first = prune_history_with_tombstones(
            &mut e,
            10,
            -1,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        )
        .unwrap();
        let second = prune_history_with_tombstones(
            &mut e,
            10,
            -1,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        )
        .unwrap();
        assert_eq!(first, 0);
        assert_eq!(second, 0);
        assert_eq!(e.history.len(), 3);
        assert_eq!(parse_tombstones(&e.custom_data).unwrap().len(), 0);
    }

    #[test]
    fn max_items_drops_oldest_first() {
        let mut e = entry_with_history(5);
        let pruned = prune_history_with_tombstones(
            &mut e,
            2,
            -1,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        )
        .unwrap();
        assert_eq!(pruned, 3);
        assert_eq!(e.history.len(), 2);
        let surviving_titles: Vec<&str> = e.history.iter().map(|h| h.title.as_str()).collect();
        assert_eq!(surviving_titles, ["v3", "v4"]);
        // Three tombstones for the three dropped records.
        let ts = parse_tombstones(&e.custom_data).unwrap();
        assert_eq!(ts.len(), 3);
        assert!(ts.iter().all(|t| t.reason == TombstoneReason::QuotaTrim));
    }

    #[test]
    fn prune_is_idempotent_after_oversize_call() {
        let mut e = entry_with_history(5);
        prune_history_with_tombstones(&mut e, 2, -1, &[], TombstoneReason::QuotaTrim, None, now())
            .unwrap();
        let again = prune_history_with_tombstones(
            &mut e,
            2,
            -1,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        )
        .unwrap();
        assert_eq!(again, 0);
        // Tombstone list should still be 3 — re-running with the same
        // budget doesn't double up.
        let ts = parse_tombstones(&e.custom_data).unwrap();
        assert_eq!(ts.len(), 3);
    }

    #[test]
    fn dropping_zero_records_writes_no_tombstone_key() {
        let mut e = entry_with_history(3);
        prune_history_with_tombstones(&mut e, 10, -1, &[], TombstoneReason::QuotaTrim, None, now())
            .unwrap();
        assert!(
            !e.custom_data
                .iter()
                .any(|cd| cd.key == crate::tombstone::TOMBSTONE_CUSTOM_DATA_KEY),
            "no-op prune must not write a tombstone custom_data key"
        );
    }

    fn titles(history: &[Entry]) -> Vec<&str> {
        history.iter().map(|h| h.title.as_str()).collect()
    }

    #[test]
    fn drain_over_budget_drops_nothing_when_within_budget() {
        let mut e = entry_with_history(3);
        assert_eq!(drain_history_over_budget(&mut e.history, -1, -1).len(), 0);
        assert_eq!(drain_history_over_budget(&mut e.history, 3, -1).len(), 0);
        assert_eq!(
            drain_history_over_budget(&mut e.history, -1, 10_000).len(),
            0
        );
        assert_eq!(titles(&e.history), ["v0", "v1", "v2"]);
    }

    #[test]
    fn drain_over_budget_returns_oldest_past_the_count_cap() {
        let mut e = entry_with_history(5);
        let dropped = drain_history_over_budget(&mut e.history, 2, -1);
        assert_eq!(titles(&dropped), ["v0", "v1", "v2"]);
        assert_eq!(titles(&e.history), ["v3", "v4"]);
    }

    #[test]
    fn drain_over_budget_returns_oldest_past_the_size_cap() {
        // 5 records of 202 approximate bytes each (see
        // `max_size_only_drops_oldest_until_within_budget`); a 500-byte
        // cap keeps the newest 2.
        let mut e = entry_with_history(5);
        let dropped = drain_history_over_budget(&mut e.history, -1, 500);
        assert_eq!(titles(&dropped), ["v0", "v1", "v2"]);
        assert_eq!(titles(&e.history), ["v3", "v4"]);
    }

    #[test]
    fn unreadable_tombstone_list_leaves_the_entry_untouched() {
        let mut e = entry_with_history(5);
        e.custom_data.push(keepass_core::model::CustomDataItem::new(
            crate::tombstone::TOMBSTONE_CUSTOM_DATA_KEY.to_owned(),
            "not json".to_owned(),
            None,
        ));
        let before = e.clone();
        let result = prune_history_with_tombstones(
            &mut e,
            2,
            -1,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        );
        assert!(matches!(result, Err(TombstoneError::Parse(_))));
        assert_eq!(e, before);
    }

    #[test]
    fn max_size_only_drops_oldest_until_within_budget() {
        // Each entry's `approx_entry_size`: 200 (wrapper) + 2 (title
        // "vN") = 202 bytes. 5 entries → 1010 bytes total. A cap of
        // 500 bytes should drop the 3 oldest (leaving 2 × 202 = 404).
        let mut e = entry_with_history(5);
        let pruned = prune_history_with_tombstones(
            &mut e,
            -1,
            500,
            &[],
            TombstoneReason::QuotaTrim,
            None,
            now(),
        )
        .unwrap();
        assert_eq!(pruned, 3);
        assert_eq!(e.history.len(), 2);
    }
}
