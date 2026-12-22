//! History tombstones — making history-record deletions stick across merge.
//!
//! Today's `merge_histories` (crate-private) is deliberately
//! additive: a record present on one side and absent on the other
//! survives the merge. That's correct when nothing is ever deleted
//! from history but defeats any user intent to actually delete a
//! historical record. Tombstones are the missing primitive: an
//! explicit "this `(mtime, hash)` is gone, do not resurrect it" signal
//! that propagates as set-union via KDBX `<CustomData>`.
//!
//! Algorithm credit: kdbxweb's `addHistoryTombstone` / OR-set CRDT
//! by Antelle (Dmitry Demidov, KeeWeb), commit `2b0140f` 2015-11-28,
//! citing Wuu & Bernstein 1984 and the Optimized OR-set 2012 paper.
//! kdbxweb keeps tombstones client-local; we put them in the file as
//! a Keys-specific custom_data extension so they propagate across an
//! arbitrary peer topology, not just hub-and-spoke.
//!
//! See `internal design notes` in the Keys repo
//! for the broader design rationale and use cases.

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use keepass_core::model::{Binary, CustomDataItem, Entry};
use serde::{Deserialize, Serialize};

use crate::hash::{entry_content_hash, entry_content_hash_with_attachments_protected};
use crate::or_set::{
    OrSetMember, TombstoneMember, earliest_wins, read_custom_data_slot, union_by_key,
    write_custom_data_slot,
};

/// `<CustomData>` key under which the tombstone list lives on each entry.
/// Suffix `.v1` reserves room for schema migration.
pub const TOMBSTONE_CUSTOM_DATA_KEY: &str = "keys.history_tombstones.v1";

/// Why a history record was tombstoned. Mostly UX-flavoured: the
/// merge crate filters on the `(mtime, hash)` pair regardless. Other
/// kinds may be added; `#[non_exhaustive]` lets us do that safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TombstoneReason {
    /// The user explicitly deleted this history record (privacy /
    /// cleanup intent — the strongest form of "this should stay
    /// gone").
    UserDelete,
    /// Auto-merge resolved a field-LWW conflict; the loser snapshot
    /// is being cleaned up. See `the design notes`.
    ConflictCleanup,
    /// `Meta::HistoryMaxItems` truncation evicted this record.
    QuotaTrim,
    /// Anything else — preserves forward-compat for future code paths.
    ///
    /// Also what a reason this version doesn't know (one a newer version
    /// wrote) reads as, so the list holding it still parses and its
    /// tombstones still apply. Such a reason is written back as `other`;
    /// the merge never acts on the reason, only on `(mtime, hash)`.
    #[serde(other)]
    Other,
}

impl TombstoneReason {
    /// Orders reasons for breaking an exact tie between two records of
    /// one deletion: specific reasons first, by their name as stored,
    /// then [`Self::Other`]. Built from the stored name, so every version
    /// that knows both reasons orders them alike, and one that knows only
    /// one reads the other as `Other`, which sorts last.
    pub(crate) fn tie_order(self) -> (bool, String) {
        let name = serde_json::to_string(&self).expect("a reason serialises infallibly");
        (self == Self::Other, name)
    }
}

/// One tombstoned history record.
///
/// Identified by `(mtime, hash)`: `mtime` alone is not a unique key
/// because `merge_histories` (crate-private) tolerates multiple
/// records sharing an mtime when their content differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HistoryTombstone {
    /// Last-modification-time of the tombstoned record.
    ///
    /// `None` is a legitimate value — KDBX permits history records
    /// without timestamps, and we tombstone them like any other.
    pub mtime: Option<DateTime<Utc>>,

    /// Content hash of the tombstoned record (computed via the
    /// merge crate's internal `entry_content_hash`).
    #[serde(with = "hex_array_32")]
    pub hash: [u8; 32],

    /// When this tombstone was issued. Used as the union tiebreaker
    /// when the same `(mtime, hash)` is tombstoned independently on
    /// two peers: we keep the earlier `at` so deletion-time
    /// provenance reflects when the user-intent first occurred.
    pub at: DateTime<Utc>,

    /// Optional originating user/device public key, hex-encoded on
    /// the wire. `None` is permitted for pre-P2P single-user contexts.
    #[serde(default, with = "hex_array_32_opt")]
    pub by: Option<[u8; 32]>,

    /// What kind of deletion this represents.
    pub reason: TombstoneReason,
}

/// One version of an entry, as a [`HistoryTombstone`] names it: its
/// modification time, at second resolution, and content hash.
pub(crate) type VersionIdentity = (Option<DateTime<Utc>>, [u8; 32]);

/// A tombstone list as a lookup, by the second of the versions it names.
#[derive(Debug, Default)]
pub(crate) struct TombstoneSet(HashMap<Option<DateTime<Utc>>, HashSet<[u8; 32]>>);

impl TombstoneSet {
    /// The identity under which a tombstone here names `version`, whose
    /// content hash is `hash` and whose attachments are in `binaries`.
    ///
    /// The hash covers each attachment's `protected` flag, which says how a
    /// file stores the bytes, and which another app may not keep when it
    /// saves. So a version is also looked up as if all its attachments had
    /// the flag, or none did: otherwise a deletion wouldn't hold for a copy
    /// that such an app has saved since, or before. (A version whose
    /// attachments had the flag only in part isn't matched once it is lost.)
    pub(crate) fn naming(
        &self,
        version: &Entry,
        hash: [u8; 32],
        binaries: &[Binary],
    ) -> Option<VersionIdentity> {
        let second = crate::time::second_resolution(version.times.last_modification_time);
        let named = self.0.get(&second)?;
        let hash = if named.contains(&hash) || version.attachments.is_empty() {
            hash
        } else {
            [true, false]
                .map(|p| entry_content_hash_with_attachments_protected(version, binaries, p))
                .into_iter()
                .find(|hash| named.contains(hash))?
        };
        named.contains(&hash).then_some((second, hash))
    }

    pub(crate) fn contains(&self, (second, hash): &VersionIdentity) -> bool {
        self.0.get(second).is_some_and(|named| named.contains(hash))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = VersionIdentity> + '_ {
        self.0
            .iter()
            .flat_map(|(second, named)| named.iter().map(|hash| (*second, *hash)))
    }
}

impl FromIterator<VersionIdentity> for TombstoneSet {
    fn from_iter<I: IntoIterator<Item = VersionIdentity>>(identities: I) -> Self {
        let mut set = Self::default();
        for (second, hash) in identities {
            set.0.entry(second).or_default().insert(hash);
        }
        set
    }
}

/// Errors that can occur while reading or modifying an entry's
/// tombstone list.
#[derive(Debug, thiserror::Error)]
pub enum TombstoneError {
    /// The entry's `keys.history_tombstones.v1` value couldn't be
    /// parsed as JSON. Indicates a corrupt or
    /// version-incompatible vault.
    #[error("failed to parse tombstone list: {0}")]
    Parse(#[from] serde_json::Error),
}

// ---------------------------------------------------------------------------
// Read / write the tombstone list on an entry's custom_data.
// ---------------------------------------------------------------------------

/// Read the tombstone list from an entry's `custom_data`. Returns
/// an empty `Vec` when the key is absent (the common case for
/// entries that have never had a history record deleted).
pub fn parse_tombstones(
    custom_data: &[CustomDataItem],
) -> Result<Vec<HistoryTombstone>, TombstoneError> {
    Ok(read_custom_data_slot(
        custom_data,
        TOMBSTONE_CUSTOM_DATA_KEY,
    )?)
}

/// Replace (or, when `tombstones` is empty, remove) the tombstone
/// list on an entry's `custom_data`. `last_modified` is stamped onto
/// the underlying [`CustomDataItem::last_modified`] when `Some` so
/// KDBX writers that honour that field record an update time; pass
/// `None` from the pure merge apply path where wall-clock access is
/// disallowed.
pub(crate) fn write_tombstones_to_custom_data(
    custom_data: &mut Vec<CustomDataItem>,
    tombstones: &[HistoryTombstone],
    last_modified: Option<DateTime<Utc>>,
) {
    write_custom_data_slot(
        custom_data,
        TOMBSTONE_CUSTOM_DATA_KEY,
        tombstones,
        tombstones.is_empty(),
        last_modified,
    );
}

// ---------------------------------------------------------------------------
// Set-union semantics.
// ---------------------------------------------------------------------------

/// Union two tombstone lists by `(mtime, hash)`. When the same pair
/// is present on both sides we keep the one with the earlier `at`
/// (the original deletion event), then the lexicographically smaller
/// `by` as a deterministic last-resort tiebreaker.
///
/// Output is sorted by `(mtime, hash)` so the JSON representation is
/// stable for property tests and visual diffing.
#[must_use]
pub(crate) fn union_history_tombstones(
    a: &[HistoryTombstone],
    b: &[HistoryTombstone],
) -> Vec<HistoryTombstone> {
    union_by_key(a, b, |t| (t.mtime, t.hash), earliest_wins)
}

impl HistoryTombstone {
    /// The version this names.
    fn identity(&self) -> VersionIdentity {
        (crate::time::second_resolution(self.mtime), self.hash)
    }
}

impl OrSetMember for HistoryTombstone {
    fn issued_at(&self) -> DateTime<Utc> {
        self.at
    }
    fn origin(&self) -> Option<[u8; 32]> {
        self.by
    }
}

impl TombstoneMember for HistoryTombstone {
    fn reason(&self) -> TombstoneReason {
        self.reason
    }
}

/// Compact a tombstone list into the `(mtime, hash)` lookup set used
/// by [`crate::history_merge::merge_histories`] to filter records.
///
/// The `mtime` component is truncated to whole-second resolution
/// ([`crate::time::second_resolution`]) so it matches the coarsened
/// dedup key the history paths look up with: a tombstone issued against
/// a millisecond-precise mtime must still fire against the same record
/// once the KDBX round-trip has truncated it to a whole second (and
/// vice-versa). See `the design notes` Bug A.
#[must_use]
pub(crate) fn tombstone_set(tombstones: &[HistoryTombstone]) -> TombstoneSet {
    tombstones.iter().map(HistoryTombstone::identity).collect()
}

// ---------------------------------------------------------------------------
// Public action API.
// ---------------------------------------------------------------------------

/// Tombstone a history record.
///
/// Removes any record from `entry.history` matching
/// `(record_to_delete.mtime, hash_of_record_to_delete)` and adds a
/// corresponding [`HistoryTombstone`] to the entry's
/// `keys.history_tombstones.v1` custom_data.
///
/// Idempotent: if the same `(mtime, hash)` is already tombstoned on
/// the entry, the existing tombstone is preserved (we keep the
/// earlier `at`) and history is left as-is.
///
/// If `record_to_delete` is not present in `entry.history` (e.g.
/// already removed by a prior merge), the tombstone is still added.
/// This matters for replay safety and for the case where the loser
/// of a field-LWW conflict is being cleaned up but a stale peer's
/// view still holds it.
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] only if the entry already has
/// a malformed `keys.history_tombstones.v1` value. A fresh entry
/// (no prior tombstones) never errors.
pub fn add_history_tombstone(
    entry: &mut Entry,
    record_to_delete: &Entry,
    binaries: &[Binary],
    reason: TombstoneReason,
    by: Option<[u8; 32]>,
    now: DateTime<Utc>,
) -> Result<(), TombstoneError> {
    let hash = entry_content_hash(record_to_delete, binaries);
    let mtime = record_to_delete.times.last_modification_time;

    // Drop matching record from history (may be absent — that's fine).
    entry.history.retain(|h| {
        h.times.last_modification_time != mtime || entry_content_hash(h, binaries) != hash
    });

    // Merge into existing tombstone list.
    let mut existing = parse_tombstones(&entry.custom_data)?;
    let new_tombstone = HistoryTombstone {
        mtime,
        hash,
        at: now,
        by,
        reason,
    };
    let merged = union_history_tombstones(&existing, std::slice::from_ref(&new_tombstone));
    existing = merged;
    write_tombstones_to_custom_data(&mut entry.custom_data, &existing, Some(now));
    Ok(())
}

/// Propagate history-record deletions from a peer copy of the same
/// entry onto `entry`, in place, where the two copies' versions haven't
/// been merged: an entry whose conflict is held. (Once they are,
/// [`fold_entry_history`] carries the deletions and the history both.)
///
/// Only the tombstones of versions `entry` holds are taken from the peer.
/// The others are of versions the peer went through and `entry` didn't,
/// and a tombstone says that a lineage went through a version: it can make
/// that version the common ancestor with a third copy, against which
/// `entry` would seem to have undone it. They come with the peer's history
/// once the conflict is settled.
///
/// Steps, all delegating to the canonical OR-set helpers so the two
/// ingest paths can't drift on the CRDT:
///
/// 1. Union `entry`'s `keys.history_tombstones.v1` list with those of the
///    peer's that name a version `entry` holds
///    (`union_history_tombstones`).
/// 2. Drop from `entry.history` every record matching a unioned
///    tombstone (`TombstoneSet::naming`).
/// 3. Write the unioned set back to `entry.custom_data`
///    (`None` last-modified — this is a pure merge step, no wall-clock).
///
/// `binaries` is the binary pool `entry.history` references (the local
/// vault's pool), used to dereference attachment `ref_id`s for the
/// content hash. Pass the same pool the records index into so the hash
/// matches the one [`add_history_tombstone`] recorded.
///
/// Only `entry.history` and the tombstone slot of `entry.custom_data`
/// are touched — the live entry's standard fields are never altered, so
/// this is safe to run for *any* shared entry orthogonally to the
/// field/icon/attachment reconcile (like the entry-location pass).
///
/// Returns `true` when `entry` changed — a record was pruned and/or the
/// tombstone list grew. Callers persist only on `true`; a `false`
/// return is the steady state that makes a sync loop terminate
/// (idempotent once both sides agree).
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] if either side already carries a
/// malformed `keys.history_tombstones.v1` value.
pub fn reconcile_history_tombstones(
    entry: &mut Entry,
    peer: &Entry,
    binaries: &[Binary],
) -> Result<bool, TombstoneError> {
    let local_ts = parse_tombstones(&entry.custom_data)?;
    let peer_ts = parse_tombstones(&peer.custom_data)?;
    // Fast path: nothing tombstoned on either side — the overwhelmingly
    // common case. No history scan, no custom_data rewrite.
    if local_ts.is_empty() && peer_ts.is_empty() {
        return Ok(false);
    }

    let named_by = |set: &TombstoneSet, version: &Entry| {
        set.naming(version, entry_content_hash(version, binaries), binaries)
    };
    let peer_set = tombstone_set(&peer_ts);
    let held: HashSet<VersionIdentity> = entry
        .history
        .iter()
        .chain(std::iter::once(&*entry))
        .filter_map(|version| named_by(&peer_set, version))
        .collect();
    let peer_ts: Vec<HistoryTombstone> = peer_ts
        .into_iter()
        .filter(|t| held.contains(&t.identity()))
        .collect();

    let unioned = union_history_tombstones(&local_ts, &peer_ts);
    let ts_set = tombstone_set(&unioned);

    // Prune local history records the unioned set tombstones.
    let before = entry.history.len();
    entry.history.retain(|h| named_by(&ts_set, h).is_none());
    let pruned = entry.history.len() != before;

    // Did the tombstone list itself grow / change? Compare against the
    // canonicalised local-only list (the same sort + dedup the union
    // applies) so an idempotent re-run reports no change.
    let local_canonical = union_history_tombstones(&local_ts, &[]);
    let tombstones_changed = unioned != local_canonical;

    write_tombstones_to_custom_data(&mut entry.custom_data, &unioned, None);
    Ok(pruned || tombstones_changed)
}

/// Fold a peer copy's `<History>` into `entry`'s **losslessly** while
/// honouring both sides' history tombstones — the post-conflict-resolution
/// twin of [`reconcile_history_tombstones`].
///
/// [`reconcile_history_tombstones`] only *prunes* `entry.history` against the
/// unioned tombstone set; it never *adds* the peer's records. That is right
/// for the steady-state in-sync path, where two replicas may legitimately
/// differ in plain history *depth* (a quota trim or a privacy delete narrows
/// one side without the other having to grow). A conflict resolution is the
/// opposite: a deliberate convergence event whose loser snapshot — the
/// rejected value, an old, scrubbed-but-recoverable secret — is written into
/// the resolver's history alone. If only the live value converges, that loser
/// (and any pre-conflict snapshot unique to one side) lingers asymmetrically:
/// present on one replica's `<History>`, absent on the other. This helper
/// makes the resolved entry's history the set-union of both sides' (minus
/// tombstones), so the two replicas converge on the same snapshot set.
///
/// Steps, each delegating to the canonical primitives so the resolution-fold
/// path can't drift from the auto-merge apply path's CRDT or its
/// attachment-pool handling:
///
/// 1. Union both sides' `keys.history_tombstones.v1` lists
///    (`union_history_tombstones`) and compact to the filter set
///    (`tombstone_set`).
/// 2. Rebind the peer's history records into `base_binaries` via the crate's
///    `BinaryPoolRemap` (content-dedup'd), importing any peer-only attachment
///    bytes — exactly as `build_merged_entry` does for an auto-merge.
/// 3. Merge the two histories losslessly with `merge_histories`, which drops
///    every record the tombstone set covers.
/// 4. Write the unioned tombstone list back to `entry.custom_data`.
///
/// `base_binaries` is the pool `entry.history` references; it is **grown in
/// place** to cover any record imported from the peer (existing indices are
/// preserved — the append is non-destructive), so callers must persist the
/// folded history against the now-grown `base_binaries`, not a stale copy.
/// `peer_binaries` is the pool `peer.history` references.
///
/// Only `entry.history` and the tombstone slot of `entry.custom_data` are
/// touched — the live entry's standard fields are never altered, so this runs
/// orthogonally to the field/icon/attachment reconcile, like
/// [`reconcile_history_tombstones`].
///
/// Returns `true` when `entry` changed — a record was added, pruned or
/// moved (the order is meaningful: see `merge_histories`), and/or the
/// tombstone list grew. Callers persist only on `true`; a `false` return
/// is the steady state that makes a sync loop terminate (idempotent once both
/// sides hold the same union).
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] if either side already carries a
/// malformed `keys.history_tombstones.v1` value.
pub fn fold_entry_history(
    entry: &mut Entry,
    peer: &Entry,
    base_binaries: &mut Vec<Binary>,
    peer_binaries: &[Binary],
) -> Result<bool, TombstoneError> {
    let local_ts = parse_tombstones(&entry.custom_data)?;
    let peer_ts = parse_tombstones(&peer.custom_data)?;
    let unioned_ts = union_history_tombstones(&local_ts, &peer_ts);
    let ts_set = tombstone_set(&unioned_ts);

    // Rebind the peer's history into the base pool before merging so the
    // combined output carries only base-pool ref_ids, importing any peer-only
    // attachment bytes (content-dedup'd) — the same plumbing the auto-merge
    // apply step uses. History records hold no nested history, so only their
    // top-level attachments need rebinding.
    let rebound_peer_history: Vec<Entry> =
        crate::binary_pool::BinaryPoolRemap::new(base_binaries, peer_binaries)
            .rebound_history(&peer.history);

    // Lossless union, honouring the unioned tombstone set. `base_binaries` is
    // now grown to cover every record on either side.
    let combined = crate::history_merge::merge_histories(
        crate::history_merge::Lineage {
            history: &entry.history,
            current: entry,
            current_binaries: base_binaries,
        },
        crate::history_merge::Lineage {
            history: &rebound_peer_history,
            current: peer,
            current_binaries: peer_binaries,
        },
        base_binaries,
        &ts_set,
    );

    // Changed if the snapshot *sequence* differs: a record added or pruned,
    // or the same records reordered (the order is what tells the LCA matcher
    // which version came first, so a reorder is a change to persist). Or the
    // tombstone list grew. Comparing coarsened `(second-mtime, hash)` keys —
    // the same resolution `merge_histories` dedups at — makes a re-run after
    // both sides agree report no change, so the sync loop terminates.
    let keys = |hist: &[Entry]| -> Vec<(Option<DateTime<Utc>>, [u8; 32])> {
        hist.iter()
            .map(|h| {
                (
                    crate::time::second_resolution(h.times.last_modification_time),
                    entry_content_hash(h, base_binaries),
                )
            })
            .collect()
    };
    let history_changed = keys(&entry.history) != keys(&combined);
    let local_canonical = union_history_tombstones(&local_ts, &[]);
    let tombstones_changed = unioned_ts != local_canonical;

    entry.history = combined;
    write_tombstones_to_custom_data(&mut entry.custom_data, &unioned_ts, None);
    Ok(history_changed || tombstones_changed)
}

// ---------------------------------------------------------------------------
// Tag remove-tombstones (`keys.tag_state.v1`).
//
// Per the sync-merge strategies spec §4, tag deletions need a
// kdbx-native-invisible tombstone surface so a `subtract` operation
// survives sync round-trips. Stored on the parent entry's
// `<CustomData>` as `keys.tag_state.v1` with a single `remove` map
// keyed by tag string.
//
// The same union semantics as history tombstones apply: set union
// across both sides, earliest `at` wins on collision. The apply step
// runs a filter pass over the merged tag set: for each tag the
// classifier produced, drop it if it's tombstoned and the latest
// add-time on either side is older than the tombstone's `at`. The
// add-time proxy is the holding entry's `last_modification_time` —
// kdbx doesn't track per-tag add-times, so a tag bumps the entry
// mtime on add (per spec). Re-adding a tombstoned tag with a fresh
// mtime overrides the tombstone for that round; future merges
// re-evaluate.
// ---------------------------------------------------------------------------

/// `<CustomData>` key under which the tag-state object lives on each entry.
/// Suffix `.v1` reserves room for schema migration.
pub const TAG_STATE_CUSTOM_DATA_KEY: &str = "keys.tag_state.v1";

/// One tag-removal record. The map key on [`TagState::remove`] is the
/// tag string; this struct carries the deletion provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TagRemoval {
    /// When the removal was issued. Used as the union tiebreaker:
    /// earlier `at` wins when the same tag is tombstoned independently
    /// on two peers (matches the history-tombstone semantics).
    pub at: DateTime<Utc>,

    /// Optional originating user/device public key, hex-encoded on
    /// the wire. `None` is permitted for pre-P2P single-user contexts.
    #[serde(default, with = "hex_array_32_opt")]
    pub by: Option<[u8; 32]>,

    /// What kind of deletion this represents. Tags only ever carry
    /// `UserDelete` or `Other` in practice — quota trim and conflict
    /// cleanup don't apply — but the variant is shared with the
    /// history-tombstone reason for cross-surface consistency.
    #[serde(default = "default_tag_reason")]
    pub reason: TombstoneReason,
}

fn default_tag_reason() -> TombstoneReason {
    TombstoneReason::UserDelete
}

impl TagRemoval {
    /// Construct a [`TagRemoval`] with the given deletion timestamp.
    /// Optional fields default to absent / `UserDelete` so adding
    /// future fields is non-breaking.
    #[must_use]
    pub fn new(at: DateTime<Utc>) -> Self {
        Self {
            at,
            by: None,
            reason: TombstoneReason::UserDelete,
        }
    }

    /// Stamp the originating pubkey on the record. Chainable.
    #[must_use]
    pub fn with_by(mut self, by: [u8; 32]) -> Self {
        self.by = Some(by);
        self
    }

    /// Override the deletion reason. Chainable.
    #[must_use]
    pub fn with_reason(mut self, reason: TombstoneReason) -> Self {
        self.reason = reason;
        self
    }
}

/// Wire shape of `keys.tag_state.v1` — currently a single `remove`
/// map keyed by tag string. The wrapper is intentional: a future
/// schema revision may add `add: {…}` for explicit per-tag add-times
/// without breaking the v1 deserialiser.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TagState {
    /// Tags that have been explicitly removed, keyed by tag string.
    /// Present tags are implicit (in `entry.tags`); absence here is
    /// the no-tombstone default.
    #[serde(default)]
    pub remove: BTreeMap<String, TagRemoval>,
}

impl TagState {
    /// `true` when no removals are recorded — used to short-circuit
    /// the persistence step and keep the kdbx `<CustomData>` free of
    /// the key for entries that have never had a tag tombstoned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty()
    }
}

/// Read the tag-state object from an entry's `custom_data`. Returns
/// an empty `TagState` when the key is absent (the common case).
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] when the value exists but is not
/// well-formed JSON / doesn't match the schema.
pub fn parse_tag_state(custom_data: &[CustomDataItem]) -> Result<TagState, TombstoneError> {
    Ok(read_custom_data_slot(
        custom_data,
        TAG_STATE_CUSTOM_DATA_KEY,
    )?)
}

/// Replace (or, when `state` is empty, remove) the tag-state object
/// on an entry's `custom_data`. `last_modified` is stamped onto the
/// underlying [`CustomDataItem::last_modified`] when `Some`; pass
/// `None` from the pure merge apply path.
pub(crate) fn write_tag_state_to_custom_data(
    custom_data: &mut Vec<CustomDataItem>,
    state: &TagState,
    last_modified: Option<DateTime<Utc>>,
) {
    write_custom_data_slot(
        custom_data,
        TAG_STATE_CUSTOM_DATA_KEY,
        state,
        state.is_empty(),
        last_modified,
    );
}

impl OrSetMember for TagRemoval {
    fn issued_at(&self) -> DateTime<Utc> {
        self.at
    }
    fn origin(&self) -> Option<[u8; 32]> {
        self.by
    }
}

impl TombstoneMember for TagRemoval {
    fn reason(&self) -> TombstoneReason {
        self.reason
    }
}

/// Union two tag-state objects: set union over `remove`, earliest `at`
/// wins on per-key collision via the shared [`earliest_wins`] policy.
///
/// Tag removals live in a `BTreeMap` keyed by the tag string (the
/// identity is the map key, not a field of the value), so this keeps the
/// bespoke map-merge skeleton — but the convergence-critical collision
/// tiebreak is the same single-sourced policy the `Vec`-backed
/// tombstone/resolution unions use, so it can't drift from them.
#[must_use]
pub(crate) fn union_tag_states(a: &TagState, b: &TagState) -> TagState {
    let mut out: BTreeMap<String, TagRemoval> = BTreeMap::new();
    for (tag, rm) in a.remove.iter().chain(b.remove.iter()) {
        out.entry(tag.clone())
            .and_modify(|existing| {
                if earliest_wins(rm, existing) {
                    *existing = rm.clone();
                }
            })
            .or_insert_with(|| rm.clone());
    }
    TagState { remove: out }
}

// ---------------------------------------------------------------------------
// Attachment detach-tombstones (`keys.attachment_tombstones.v1`).
//
// Per the sync-merge strategies spec §4 + the design notes, an
// attachment detach is tombstoned on `(filename, content_hash)` so a
// stale peer that still holds the bytes can't silently reattach them
// on the next sync round. The hash component distinguishes a re-attach
// of *different* content under the same filename (which the tombstone
// must NOT block) from a stale-peer reintroduction of the same bytes
// (which it must block).
//
// Storage shape mirrors `keys.history_tombstones.v1` — a JSON array
// of self-describing records. Union semantics: dedup by
// `(filename, sha256)`, earliest `at` wins on collision. The filter
// pass at apply time walks the merged entry's attachments and drops
// any whose `(filename, sha256)` is tombstoned, unless the holding
// side's `last_modification_time` is strictly newer than the
// tombstone's `at` — the re-attach-after-delete escape hatch matches
// the tag-state semantics.
// ---------------------------------------------------------------------------

/// `<CustomData>` key under which attachment detach-tombstones live
/// on each entry. Suffix `.v1` reserves room for schema migration.
pub const ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY: &str = "keys.attachment_tombstones.v1";

/// One detached-attachment tombstone, keyed by `(filename, hash)`.
///
/// The composite key is deliberate: tombstoning by filename alone
/// would block a legitimate re-attach of *different* content under
/// the same name; tombstoning by hash alone would block a legitimate
/// re-attach of identical bytes under a *different* name (e.g. a
/// user-driven rename). The merge crate filters by the full pair so
/// only a stale peer's reintroduction of the exact `(filename, hash)`
/// fires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AttachmentTombstone {
    /// Original filename of the detached attachment.
    pub filename: String,

    /// SHA-256 of the attachment payload, hex-encoded on the wire.
    /// Matches the hash the merge crate computes during attachment
    /// classification (`entry_merge::AttachmentSnap::sha256`).
    #[serde(with = "hex_array_32")]
    pub hash: [u8; 32],

    /// When the detach was issued. Used as the union tiebreaker:
    /// earlier `at` wins per spec §4.
    pub at: DateTime<Utc>,

    /// Optional originating user/device public key, hex-encoded.
    #[serde(default, with = "hex_array_32_opt")]
    pub by: Option<[u8; 32]>,

    /// What kind of removal this represents. `UserDelete` is the
    /// common case (the user removed the attachment); `ConflictCleanup`
    /// can fire when the resolver picks a delete; `QuotaTrim` is not
    /// currently emitted for attachments but the shared enum keeps the
    /// surface uniform.
    #[serde(default = "default_attachment_reason")]
    pub reason: TombstoneReason,
}

fn default_attachment_reason() -> TombstoneReason {
    TombstoneReason::UserDelete
}

impl AttachmentTombstone {
    /// Construct an [`AttachmentTombstone`] with the required keys.
    /// Optional fields default to absent / `UserDelete` so adding
    /// future fields is non-breaking.
    #[must_use]
    pub fn new(filename: impl Into<String>, hash: [u8; 32], at: DateTime<Utc>) -> Self {
        Self {
            filename: filename.into(),
            hash,
            at,
            by: None,
            reason: TombstoneReason::UserDelete,
        }
    }

    /// Stamp the originating pubkey on the record. Chainable.
    #[must_use]
    pub fn with_by(mut self, by: [u8; 32]) -> Self {
        self.by = Some(by);
        self
    }

    /// Override the deletion reason. Chainable.
    #[must_use]
    pub fn with_reason(mut self, reason: TombstoneReason) -> Self {
        self.reason = reason;
        self
    }
}

/// Read the attachment-tombstone list from an entry's `custom_data`.
/// Returns an empty `Vec` when the key is absent (the common case).
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] when the value exists but isn't
/// well-formed JSON / doesn't match the schema.
pub fn parse_attachment_tombstones(
    custom_data: &[CustomDataItem],
) -> Result<Vec<AttachmentTombstone>, TombstoneError> {
    Ok(read_custom_data_slot(
        custom_data,
        ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY,
    )?)
}

/// Replace (or, when `tombstones` is empty, remove) the attachment-
/// tombstone list on an entry's `custom_data`.
pub(crate) fn write_attachment_tombstones_to_custom_data(
    custom_data: &mut Vec<CustomDataItem>,
    tombstones: &[AttachmentTombstone],
    last_modified: Option<DateTime<Utc>>,
) {
    write_custom_data_slot(
        custom_data,
        ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY,
        tombstones,
        tombstones.is_empty(),
        last_modified,
    );
}

impl OrSetMember for AttachmentTombstone {
    fn issued_at(&self) -> DateTime<Utc> {
        self.at
    }
    fn origin(&self) -> Option<[u8; 32]> {
        self.by
    }
}

impl TombstoneMember for AttachmentTombstone {
    fn reason(&self) -> TombstoneReason {
        self.reason
    }
}

/// Union two attachment-tombstone lists by `(filename, hash)`, keeping
/// the earlier-`at` record on collision via the shared [`earliest_wins`]
/// policy, sorted by `(filename, hash)` for a stable JSON representation.
#[must_use]
pub(crate) fn union_attachment_tombstones(
    a: &[AttachmentTombstone],
    b: &[AttachmentTombstone],
) -> Vec<AttachmentTombstone> {
    union_by_key(a, b, |t| (t.filename.clone(), t.hash), earliest_wins)
}

/// Compact an attachment-tombstone list into a `(filename, hash)`
/// lookup set for the apply-time filter pass.
pub(crate) type AttachmentTombstoneSet = HashSet<(String, [u8; 32])>;

#[must_use]
pub(crate) fn attachment_tombstone_set(
    tombstones: &[AttachmentTombstone],
) -> AttachmentTombstoneSet {
    tombstones
        .iter()
        .map(|t| (t.filename.clone(), t.hash))
        .collect()
}

// ---------------------------------------------------------------------------
// Hex serde helpers for the [u8; 32] fields.
// ---------------------------------------------------------------------------

pub(crate) mod hex_array_32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 32], ser: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in bytes {
            // Lower-case hex; deterministic JSON output for property tests.
            write!(s, "{b:02x}").expect("write to String is infallible");
        }
        ser.serialize_str(&s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(de)?;
        decode_32(&s).map_err(serde::de::Error::custom)
    }

    pub(crate) fn decode_32(s: &str) -> Result<[u8; 32], String> {
        if s.len() != 64 {
            return Err(format!("expected 64 hex chars, got {}", s.len()));
        }
        let mut out = [0u8; 32];
        for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
            let hex = std::str::from_utf8(chunk).map_err(|e| e.to_string())?;
            out[i] = u8::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
        }
        Ok(out)
    }
}

pub(crate) mod hex_array_32_opt {
    use super::hex_array_32::decode_32;
    use serde::{Deserialize, Deserializer, Serializer};

    // Serde's `#[serde(with = "module")]` machinery dictates the
    // `&Option<T>` shape here — we can't switch to `Option<&T>` without
    // changing the call site contract.
    #[allow(clippy::ref_option)]
    pub(crate) fn serialize<S: Serializer>(
        bytes: &Option<[u8; 32]>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => super::hex_array_32::serialize(b, ser),
            None => ser.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let opt: Option<String> = Option::<String>::deserialize(de)?;
        match opt {
            None => Ok(None),
            Some(s) => decode_32(&s).map(Some).map_err(serde::de::Error::custom),
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests for the in-crate helpers. Cross-module integration tests live
// in `tests/history_tombstones.rs`.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn fixed_hash(n: u8) -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0] = n;
        h
    }

    fn ts(year: i32, month: u32, day: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(year, month, day, 0, 0, 0).unwrap()
    }

    #[test]
    fn a_tie_settles_on_one_reason_in_either_order() {
        let history = |reason| HistoryTombstone {
            mtime: Some(ts(2026, 1, 15)),
            hash: fixed_hash(1),
            at: ts(2026, 5, 24),
            by: None,
            reason,
        };
        let attachment = |reason| {
            AttachmentTombstone::new("f", fixed_hash(1), ts(2026, 5, 24)).with_reason(reason)
        };
        let tags = |reason| TagState {
            remove: BTreeMap::from([(
                "t".to_owned(),
                TagRemoval::new(ts(2026, 5, 24)).with_reason(reason),
            )]),
        };
        // Between two specific reasons the one whose stored name sorts
        // first (`conflict_cleanup` < `quota_trim`) wins.
        for (winner, loser) in [
            (TombstoneReason::QuotaTrim, TombstoneReason::Other),
            (TombstoneReason::ConflictCleanup, TombstoneReason::QuotaTrim),
        ] {
            for (a, b) in [(winner, loser), (loser, winner)] {
                let h = union_history_tombstones(&[history(a)], &[history(b)]);
                assert_eq!(h[0].reason, winner);
                let at = union_attachment_tombstones(&[attachment(a)], &[attachment(b)]);
                assert_eq!(at[0].reason, winner);
                let t = union_tag_states(&tags(a), &tags(b));
                assert_eq!(t.remove["t"].reason, winner);
            }
        }
    }

    #[test]
    fn a_reason_this_version_does_not_know_reads_as_other() {
        let mut cd: Vec<CustomDataItem> = Vec::new();
        let tombstones = vec![HistoryTombstone {
            mtime: Some(ts(2026, 1, 15)),
            hash: fixed_hash(0xab),
            at: ts(2026, 5, 24),
            by: None,
            reason: TombstoneReason::UserDelete,
        }];
        write_tombstones_to_custom_data(&mut cd, &tombstones, None);
        cd[0].value = cd[0].value.replace("user_delete", "a_future_reason");
        let parsed = parse_tombstones(&cd).expect("an unknown reason still parses");
        assert_eq!(parsed[0].reason, TombstoneReason::Other);
        assert_eq!(
            (parsed[0].mtime, parsed[0].hash),
            (tombstones[0].mtime, tombstones[0].hash)
        );
    }

    #[test]
    fn roundtrip_json_through_custom_data() {
        let tombstones = vec![HistoryTombstone {
            mtime: Some(ts(2026, 1, 15)),
            hash: fixed_hash(0xab),
            at: ts(2026, 5, 24),
            by: Some(fixed_hash(0xff)),
            reason: TombstoneReason::UserDelete,
        }];
        let mut cd: Vec<CustomDataItem> = Vec::new();
        write_tombstones_to_custom_data(&mut cd, &tombstones, Some(ts(2026, 5, 24)));
        assert_eq!(cd.len(), 1);
        let parsed = parse_tombstones(&cd).unwrap();
        assert_eq!(parsed, tombstones);
    }

    #[test]
    fn empty_list_removes_the_key() {
        let mut cd = vec![CustomDataItem::new(
            TOMBSTONE_CUSTOM_DATA_KEY.to_string(),
            "[]".to_string(),
            None,
        )];
        write_tombstones_to_custom_data(&mut cd, &[], Some(ts(2026, 5, 24)));
        assert!(
            cd.is_empty(),
            "empty tombstone list must remove the custom_data key"
        );
    }

    #[test]
    fn missing_key_parses_as_empty() {
        let cd: Vec<CustomDataItem> = vec![CustomDataItem::new(
            "some.other.key".to_string(),
            "irrelevant".to_string(),
            None,
        )];
        assert_eq!(parse_tombstones(&cd).unwrap().len(), 0);
    }

    #[test]
    fn union_prefers_earlier_at_when_keys_collide() {
        let early = HistoryTombstone {
            mtime: Some(ts(2026, 1, 1)),
            hash: fixed_hash(1),
            at: ts(2026, 2, 1),
            by: None,
            reason: TombstoneReason::UserDelete,
        };
        let later = HistoryTombstone {
            mtime: Some(ts(2026, 1, 1)),
            hash: fixed_hash(1),
            at: ts(2026, 3, 1),
            by: None,
            reason: TombstoneReason::ConflictCleanup,
        };
        let unioned =
            union_history_tombstones(std::slice::from_ref(&later), std::slice::from_ref(&early));
        assert_eq!(unioned.len(), 1);
        assert_eq!(unioned[0].at, ts(2026, 2, 1));
        assert_eq!(unioned[0].reason, TombstoneReason::UserDelete);
    }

    #[test]
    fn union_deduplicates_distinct_entries_then_sorts() {
        let a = HistoryTombstone {
            mtime: Some(ts(2026, 1, 1)),
            hash: fixed_hash(1),
            at: ts(2026, 2, 1),
            by: None,
            reason: TombstoneReason::UserDelete,
        };
        let b = HistoryTombstone {
            mtime: Some(ts(2026, 1, 2)),
            hash: fixed_hash(2),
            at: ts(2026, 2, 2),
            by: None,
            reason: TombstoneReason::UserDelete,
        };
        let unioned = union_history_tombstones(std::slice::from_ref(&b), std::slice::from_ref(&a));
        assert_eq!(unioned.len(), 2);
        assert_eq!(unioned[0].mtime, Some(ts(2026, 1, 1)));
        assert_eq!(unioned[1].mtime, Some(ts(2026, 1, 2)));
    }

    fn tag_rm(at: DateTime<Utc>) -> TagRemoval {
        TagRemoval {
            at,
            by: None,
            reason: TombstoneReason::UserDelete,
        }
    }

    #[test]
    fn tag_state_roundtrip_json_through_custom_data() {
        let mut state = TagState::default();
        state
            .remove
            .insert("archive".to_string(), tag_rm(ts(2026, 4, 1)));
        let mut cd: Vec<CustomDataItem> = Vec::new();
        write_tag_state_to_custom_data(&mut cd, &state, Some(ts(2026, 5, 24)));
        assert_eq!(cd.len(), 1);
        let parsed = parse_tag_state(&cd).unwrap();
        assert_eq!(parsed, state);
    }

    #[test]
    fn tag_state_empty_removes_the_key() {
        let mut cd = vec![CustomDataItem::new(
            TAG_STATE_CUSTOM_DATA_KEY.to_string(),
            "{\"remove\":{}}".to_string(),
            None,
        )];
        write_tag_state_to_custom_data(&mut cd, &TagState::default(), None);
        assert!(
            cd.is_empty(),
            "empty TagState must remove the custom_data key"
        );
    }

    #[test]
    fn tag_state_missing_key_parses_as_empty() {
        let cd: Vec<CustomDataItem> = vec![CustomDataItem::new(
            "some.other.key".to_string(),
            "irrelevant".to_string(),
            None,
        )];
        assert!(parse_tag_state(&cd).unwrap().is_empty());
    }

    #[test]
    fn tag_state_union_prefers_earlier_at_on_collision() {
        let mut early = TagState::default();
        early
            .remove
            .insert("archive".to_string(), tag_rm(ts(2026, 2, 1)));
        let mut late = TagState::default();
        late.remove
            .insert("archive".to_string(), tag_rm(ts(2026, 3, 1)));
        let unioned = union_tag_states(&late, &early);
        assert_eq!(unioned.remove["archive"].at, ts(2026, 2, 1));
    }

    #[test]
    fn tag_state_union_keeps_disjoint_tags_from_both_sides() {
        let mut a = TagState::default();
        a.remove
            .insert("archive".to_string(), tag_rm(ts(2026, 2, 1)));
        let mut b = TagState::default();
        b.remove.insert("old".to_string(), tag_rm(ts(2026, 3, 1)));
        let unioned = union_tag_states(&a, &b);
        assert!(unioned.remove.contains_key("archive"));
        assert!(unioned.remove.contains_key("old"));
    }

    fn att_tomb(filename: &str, hash_byte: u8, at: DateTime<Utc>) -> AttachmentTombstone {
        AttachmentTombstone {
            filename: filename.to_string(),
            hash: fixed_hash(hash_byte),
            at,
            by: None,
            reason: TombstoneReason::UserDelete,
        }
    }

    #[test]
    fn attachment_tombstone_roundtrip_json_through_custom_data() {
        let tombstones = vec![att_tomb("scan.pdf", 0xab, ts(2026, 5, 24))];
        let mut cd: Vec<CustomDataItem> = Vec::new();
        write_attachment_tombstones_to_custom_data(&mut cd, &tombstones, Some(ts(2026, 5, 24)));
        assert_eq!(cd.len(), 1);
        let parsed = parse_attachment_tombstones(&cd).unwrap();
        assert_eq!(parsed, tombstones);
    }

    #[test]
    fn attachment_tombstones_empty_list_removes_the_key() {
        let mut cd = vec![CustomDataItem::new(
            ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY.to_string(),
            "[]".to_string(),
            None,
        )];
        write_attachment_tombstones_to_custom_data(&mut cd, &[], None);
        assert_eq!(cd.len(), 0);
    }

    #[test]
    fn attachment_tombstone_union_prefers_earlier_at_on_filename_hash_collision() {
        let early = att_tomb("scan.pdf", 0xab, ts(2026, 2, 1));
        let later = att_tomb("scan.pdf", 0xab, ts(2026, 3, 1));
        let unioned =
            union_attachment_tombstones(std::slice::from_ref(&later), std::slice::from_ref(&early));
        assert_eq!(unioned.len(), 1);
        assert_eq!(unioned[0].at, ts(2026, 2, 1));
    }

    #[test]
    fn attachment_tombstone_union_keeps_distinct_by_name_or_hash() {
        // Same filename, different hash → two records.
        let a = att_tomb("scan.pdf", 0xab, ts(2026, 2, 1));
        let b = att_tomb("scan.pdf", 0xcd, ts(2026, 3, 1));
        // Different filename, same hash → two records.
        let c = att_tomb("scan2.pdf", 0xab, ts(2026, 4, 1));
        let unioned =
            union_attachment_tombstones(&[a.clone(), c.clone()], std::slice::from_ref(&b));
        assert_eq!(unioned.len(), 3);
    }

    #[test]
    fn null_mtime_round_trips() {
        let tombstones = vec![HistoryTombstone {
            mtime: None,
            hash: fixed_hash(0x33),
            at: ts(2026, 5, 24),
            by: None,
            reason: TombstoneReason::UserDelete,
        }];
        let mut cd: Vec<CustomDataItem> = Vec::new();
        write_tombstones_to_custom_data(&mut cd, &tombstones, Some(ts(2026, 5, 24)));
        let parsed = parse_tombstones(&cd).unwrap();
        assert_eq!(parsed[0].mtime, None);
    }

    // ---- fold_entry_history -------------------------------------------------

    use keepass_core::model::{Entry, EntryId, Timestamps};
    use uuid::Uuid;

    /// A history record (an `Entry` with no nested history), distinguished by
    /// its username and timestamped at `day` so `entry_content_hash` and the
    /// `(mtime, hash)` dedup key separate it from its siblings.
    fn snap(username: &str, day: u32) -> Entry {
        let mut e = Entry::empty(EntryId(Uuid::nil()));
        e.username = username.into();
        let mut t = Timestamps::default();
        t.last_modification_time = Some(ts(2026, 1, day));
        e.times = t;
        e
    }

    fn entry_with_history(history: Vec<Entry>) -> Entry {
        let mut e = Entry::empty(EntryId(Uuid::nil()));
        e.history = history;
        e
    }

    /// The set of history usernames, sorted — the snapshot-set oracle.
    fn hist_usernames(e: &Entry) -> Vec<String> {
        let mut v: Vec<String> = e.history.iter().map(|h| h.username.clone()).collect();
        v.sort();
        v
    }

    /// History usernames in list order — the order oracle.
    fn hist_order(e: &Entry) -> Vec<&str> {
        e.history.iter().map(|h| h.username.as_str()).collect()
    }

    fn with_atts(mut e: Entry, atts: &[(&str, u32)]) -> Entry {
        e.attachments = atts
            .iter()
            .map(|(name, ref_id)| keepass_core::model::Attachment::new(*name, *ref_id))
            .collect();
        e
    }

    #[test]
    fn fold_orders_a_peer_snapshot_before_the_peer_current_it_led_to() {
        // All in one second. The peer added attachment `b` (P), then merged
        // that with our `a` into M, which is its current. We hold M as
        // history and have edited on to L2. P is an ancestor of M, so it
        // must land before M — though M is the peer's current, not one of
        // its snapshots. The two pools index the same bytes differently, so
        // the peer's records only match ours by their bytes.
        let base_pool_init = vec![
            Binary::new(b"a-1".to_vec(), false),
            Binary::new(b"b-1".to_vec(), false),
        ];
        let peer_pool = vec![
            Binary::new(b"b-1".to_vec(), false),
            Binary::new(b"a-1".to_vec(), false),
        ];
        let mut ours = with_atts(snap("l2", 1), &[("a", 0)]);
        ours.history = vec![
            snap("base", 1),
            with_atts(snap("m", 1), &[("a", 0), ("b", 1)]),
        ];
        let mut peer = with_atts(snap("m", 1), &[("a", 1), ("b", 0)]);
        peer.history = vec![snap("base", 1), with_atts(snap("p", 1), &[("b", 0)])];

        let mut base_pool = base_pool_init.clone();
        let changed = fold_entry_history(&mut ours, &peer, &mut base_pool, &peer_pool).unwrap();
        assert!(changed);
        assert_eq!(hist_order(&ours), ["base", "p", "m"]);
        // The peer's current orders the merge but is not imported: the pool
        // only gains what the folded-in history references (nothing new here).
        assert_eq!(base_pool, base_pool_init);
    }

    #[test]
    fn fold_reports_a_reorder_as_a_change() {
        // The same two same-second records, in opposite orders on the two
        // replicas (as an older local-first fold left them). Nothing orders
        // the pair, so each fold settles on the one side-independent order;
        // the replica whose order moved must report it, or its caller never
        // persists the order and the two replicas rank the pair differently.
        let replica = |history: Vec<Entry>| {
            let mut e = snap("live", 9);
            e.history = history;
            e
        };
        let mut a = replica(vec![snap("x", 1), snap("y", 1)]);
        let mut b = replica(vec![snap("y", 1), snap("x", 1)]);
        let (a_before, b_before) = (a.clone(), b.clone());
        let mut pool: Vec<Binary> = Vec::new();
        let a_changed = fold_entry_history(&mut a, &b_before, &mut pool, &[]).unwrap();
        let b_changed = fold_entry_history(&mut b, &a_before, &mut pool, &[]).unwrap();
        assert_eq!(
            hist_order(&a),
            hist_order(&b),
            "both replicas settle on one order"
        );
        assert!(
            a_changed != b_changed,
            "exactly the replica whose order moved reports it"
        );
        let (a_now, b_now) = (a.clone(), b.clone());
        assert!(!fold_entry_history(&mut a, &b_now, &mut pool, &[]).unwrap());
        assert!(!fold_entry_history(&mut b, &a_now, &mut pool, &[]).unwrap());
    }

    #[test]
    fn fold_unions_in_peer_only_records() {
        // base holds {a, m}; peer holds {m, b}. The fold must converge base to
        // the union {a, b, m} — neither side's unique snapshot is lost.
        let mut base = entry_with_history(vec![snap("a", 1), snap("m", 2)]);
        let peer = entry_with_history(vec![snap("m", 2), snap("b", 3)]);
        let mut base_pool: Vec<Binary> = Vec::new();
        let changed = fold_entry_history(&mut base, &peer, &mut base_pool, &[]).unwrap();
        assert!(
            changed,
            "folding in a peer-only record must report a change"
        );
        assert_eq!(hist_usernames(&base), vec!["a", "b", "m"]);
    }

    #[test]
    fn fold_is_idempotent_once_sides_agree() {
        // After a first fold both sides hold the union; a re-run must be a
        // no-op so a sync loop terminates.
        let mut base = entry_with_history(vec![snap("a", 1), snap("b", 3)]);
        let peer = entry_with_history(vec![snap("a", 1), snap("b", 3)]);
        let mut base_pool: Vec<Binary> = Vec::new();
        let changed = fold_entry_history(&mut base, &peer, &mut base_pool, &[]).unwrap();
        assert!(
            !changed,
            "fold of two equal histories must report no change"
        );
        assert_eq!(hist_usernames(&base), vec!["a", "b"]);
    }

    #[test]
    fn fold_does_not_resurrect_a_tombstoned_record() {
        // base still holds record `b`; the peer carries a tombstone for it (a
        // scrub the peer issued). The fold must DROP `b` and adopt the
        // tombstone — never resurrect a deletion under cover of the union.
        let b = snap("b", 3);
        let mut base = entry_with_history(vec![snap("a", 1), b.clone()]);
        let mut peer = entry_with_history(vec![snap("a", 1)]);
        let tombstone = HistoryTombstone {
            mtime: b.times.last_modification_time,
            hash: entry_content_hash(&b, &[]),
            at: ts(2026, 6, 1),
            by: None,
            reason: TombstoneReason::UserDelete,
        };
        write_tombstones_to_custom_data(&mut peer.custom_data, &[tombstone], None);

        let mut base_pool: Vec<Binary> = Vec::new();
        let changed = fold_entry_history(&mut base, &peer, &mut base_pool, &[]).unwrap();
        assert!(
            changed,
            "pruning `b` and adopting the tombstone is a change"
        );
        assert_eq!(hist_usernames(&base), vec!["a"], "`b` must stay scrubbed");
        assert_eq!(
            parse_tombstones(&base.custom_data).unwrap().len(),
            1,
            "the peer's tombstone must be adopted onto base"
        );
    }
}
