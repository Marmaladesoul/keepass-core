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

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use chrono::{DateTime, Utc};
use keepass_core::model::{Binary, CustomDataItem, Entry};
use serde::{Deserialize, Serialize};

use crate::hash::{entry_content_hash, entry_content_hash_with_attachments_protected};
use crate::or_set::{read_custom_data_slot, union_by_key, write_custom_data_slot};
use crate::time::second_resolution;

/// `<CustomData>` key under which the tombstone list lives on each entry,
/// as a [`TombstoneList`].
pub const TOMBSTONE_CUSTOM_DATA_KEY: &str = "keys.history_tombstones.v2";

/// Why a version left an entry's history, which decides what a copy that
/// still holds it does. Both say that this entry went through the version, so
/// it can be the common ancestor of a merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TombstoneKind {
    /// Someone deleted it: every copy drops it. Ordered first, as it wins
    /// over [`Self::Trimmed`] when both name one version.
    Removed,
    /// It was dropped to fit a copy's history limits. No other copy drops it
    /// for that.
    Trimmed,
}

/// The part of a version's content hash a tombstone stores. With the
/// version's second beside it, half the hash is ample to tell apart the
/// versions of one entry.
pub(crate) type Fingerprint = [u8; FINGERPRINT_LEN];
const FINGERPRINT_LEN: usize = 16;

/// The [`Fingerprint`] of a content hash.
pub(crate) fn fingerprint(hash: &[u8; 32]) -> Fingerprint {
    std::array::from_fn(|i| hash[i])
}

/// A version an entry went through and no longer holds in its history.
///
/// Identified by `(mtime, fingerprint)`: `mtime` alone is not a unique key
/// because `merge_histories` (crate-private) tolerates multiple
/// records sharing an mtime when their content differs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HistoryTombstone {
    /// Last-modification-time of the version, in whole seconds: what a
    /// KDBX file keeps of it.
    ///
    /// `None` is a legitimate value — KDBX permits history records
    /// without timestamps, and we tombstone them like any other.
    pub mtime: Option<DateTime<Utc>>,

    /// The first half of the version's content hash (the merge crate's
    /// internal `entry_content_hash`).
    pub fingerprint: [u8; FINGERPRINT_LEN],

    /// What another copy does about it.
    pub kind: TombstoneKind,
}

impl HistoryTombstone {
    /// The tombstone for `version`, whose attachments are in `binaries`.
    pub(crate) fn of(version: &Entry, binaries: &[Binary], kind: TombstoneKind) -> Self {
        Self {
            mtime: second_resolution(version.times.last_modification_time),
            fingerprint: fingerprint(&entry_content_hash(version, binaries)),
            kind,
        }
    }

    /// The version this names.
    fn identity(&self) -> VersionIdentity {
        (self.mtime, self.fingerprint)
    }
}

/// An entry's tombstones as stored: for each kind, its tombstones separated
/// by spaces, each the version's Unix second (nothing, if it has no time), a
/// colon and its fingerprint in unpadded base64. About 34 bytes each, as an
/// entry keeps them for good.
///
/// A kind this version doesn't know makes the list unreadable, not shorter:
/// one rewritten without it would lose it from every copy.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StoredTombstones", into = "StoredTombstones")]
pub(crate) struct TombstoneList(pub(crate) Vec<HistoryTombstone>);

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StoredTombstones {
    #[serde(skip_serializing_if = "String::is_empty")]
    removed: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    trimmed: String,
}

// Serde's `into` converts a clone.
impl Clone for TombstoneList {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl From<TombstoneList> for StoredTombstones {
    fn from(list: TombstoneList) -> Self {
        let of_kind = |kind| {
            let stored: Vec<String> = list
                .0
                .iter()
                .filter(|t| t.kind == kind)
                .map(|t| {
                    let second = t.mtime.map(|m| m.timestamp().to_string());
                    let fingerprint = STANDARD_NO_PAD.encode(t.fingerprint);
                    format!("{}:{fingerprint}", second.unwrap_or_default())
                })
                .collect();
            stored.join(" ")
        };
        Self {
            removed: of_kind(TombstoneKind::Removed),
            trimmed: of_kind(TombstoneKind::Trimmed),
        }
    }
}

impl TryFrom<StoredTombstones> for TombstoneList {
    type Error = String;

    fn try_from(stored: StoredTombstones) -> Result<Self, String> {
        let kinds = [
            (TombstoneKind::Removed, &stored.removed),
            (TombstoneKind::Trimmed, &stored.trimmed),
        ];
        let mut list = Vec::new();
        for (kind, tombstones) in kinds {
            for tombstone in tombstones.split_whitespace() {
                let (second, encoded) = tombstone.split_once(':').ok_or("no colon")?;
                let mtime = if second.is_empty() {
                    None
                } else {
                    let second = second.parse().map_err(|_| "bad second")?;
                    Some(DateTime::from_timestamp(second, 0).ok_or("second out of range")?)
                };
                let decoded = STANDARD_NO_PAD.decode(encoded).map_err(|e| e.to_string())?;
                let fingerprint = decoded.try_into().map_err(|_| "bad fingerprint length")?;
                list.push(HistoryTombstone {
                    mtime,
                    fingerprint,
                    kind,
                });
            }
        }
        Ok(Self(list))
    }
}

/// One version of an entry, as a [`HistoryTombstone`] names it: its
/// modification time, at second resolution, and content fingerprint.
pub(crate) type VersionIdentity = (Option<DateTime<Utc>>, Fingerprint);

/// A tombstone list as a lookup, by the second of the versions it names.
#[derive(Debug, Default)]
pub(crate) struct TombstoneSet(HashMap<Option<DateTime<Utc>>, HashSet<Fingerprint>>);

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
        let second = second_resolution(version.times.last_modification_time);
        let named = self.0.get(&second)?;
        let as_stored = fingerprint(&hash);
        let found = if named.contains(&as_stored) || version.attachments.is_empty() {
            as_stored
        } else {
            [true, false]
                .map(|p| entry_content_hash_with_attachments_protected(version, binaries, p))
                .iter()
                .map(fingerprint)
                .find(|found| named.contains(found))?
        };
        named.contains(&found).then_some((second, found))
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

/// The versions a tombstone list says were deleted, which every copy drops:
/// not those one copy trimmed. Whatever takes a version out of a history, or
/// keeps one from it, goes by this.
#[derive(Debug, Default)]
pub(crate) struct RemovedVersions(TombstoneSet);

impl RemovedVersions {
    pub(crate) fn among(tombstones: &[HistoryTombstone]) -> Self {
        let removed = tombstones
            .iter()
            .filter(|t| t.kind == TombstoneKind::Removed);
        Self(removed.map(HistoryTombstone::identity).collect())
    }

    /// Whether `version` was deleted (see [`TombstoneSet::naming`]).
    pub(crate) fn include(&self, version: &Entry, hash: [u8; 32], binaries: &[Binary]) -> bool {
        self.0.naming(version, hash, binaries).is_some()
    }
}

/// Errors that can occur while reading or modifying an entry's
/// tombstone list.
#[derive(Debug, thiserror::Error)]
pub enum TombstoneError {
    /// The entry's `keys.history_tombstones.v2` value couldn't be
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
    let list: TombstoneList = read_custom_data_slot(custom_data, TOMBSTONE_CUSTOM_DATA_KEY)?;
    Ok(list.0)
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
        &TombstoneList(tombstones.to_vec()),
        tombstones.is_empty(),
        last_modified,
    );
}

// ---------------------------------------------------------------------------
// Set-union semantics.
// ---------------------------------------------------------------------------

/// Union two tombstone lists by the version named. One that is deleted on
/// either side and only trimmed on the other is deleted.
///
/// Output is sorted by version so the stored representation is
/// stable for property tests and visual diffing.
#[must_use]
pub(crate) fn union_history_tombstones(
    a: &[HistoryTombstone],
    b: &[HistoryTombstone],
) -> Vec<HistoryTombstone> {
    union_by_key(a, b, HistoryTombstone::identity, |candidate, incumbent| {
        candidate.kind < incumbent.kind
    })
}

/// Every version a tombstone list names, deleted or trimmed: those the entry
/// went through ([`TombstoneSet`]). What drops a version from a history goes
/// by [`RemovedVersions`] instead.
#[must_use]
pub(crate) fn tombstone_set(tombstones: &[HistoryTombstone]) -> TombstoneSet {
    tombstones.iter().map(HistoryTombstone::identity).collect()
}

// ---------------------------------------------------------------------------
// Public action API.
// ---------------------------------------------------------------------------

/// Note that `version` left `entry`'s history: deleted, or trimmed to fit
/// the history limits.
///
/// Removes any record of it from `entry.history` and adds a
/// [`HistoryTombstone`] to the entry's list
/// ([`TOMBSTONE_CUSTOM_DATA_KEY`]).
///
/// Idempotent: a version already noted keeps its tombstone, except that
/// one noted as trimmed becomes deleted if it now is.
///
/// If `version` is not present in `entry.history` (e.g. already removed
/// by a prior merge, or by the caller), the tombstone is still added.
///
/// # Errors
///
/// Returns [`TombstoneError::Parse`] only if the entry already has
/// a malformed list. A fresh entry (no prior tombstones) never errors.
pub fn add_history_tombstone(
    entry: &mut Entry,
    version: &Entry,
    binaries: &[Binary],
    kind: TombstoneKind,
    now: DateTime<Utc>,
) -> Result<(), TombstoneError> {
    let existing = parse_tombstones(&entry.custom_data)?;
    let hash = entry_content_hash(version, binaries);
    let mtime = version.times.last_modification_time;
    entry.history.retain(|h| {
        h.times.last_modification_time != mtime || entry_content_hash(h, binaries) != hash
    });
    let added = HistoryTombstone::of(version, binaries, kind);
    let merged = union_history_tombstones(&existing, std::slice::from_ref(&added));
    write_tombstones_to_custom_data(&mut entry.custom_data, &merged, Some(now));
    Ok(())
}

/// `entry` as it goes into a history: without its own history, and without
/// its tombstone list. The list is about the entry, so only the live entry
/// has one; a copy in every old version would store it many times over.
#[must_use]
pub fn as_old_version(entry: &Entry) -> Entry {
    let mut version = entry.clone();
    version.history.clear();
    version
        .custom_data
        .retain(|item| item.key != TOMBSTONE_CUSTOM_DATA_KEY);
    version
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
/// 1. Union `entry`'s `keys.history_tombstones.v2` list with those of the
///    peer's that name a version `entry` holds
///    (`union_history_tombstones`).
/// 2. Drop from `entry.history` every record either side deleted
///    (`RemovedVersions`), but not one only trimmed.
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
/// malformed `keys.history_tombstones.v2` value.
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

    let peer_set = tombstone_set(&peer_ts);
    let held: HashSet<VersionIdentity> = entry
        .history
        .iter()
        .chain(std::iter::once(&*entry))
        .filter_map(|v| peer_set.naming(v, entry_content_hash(v, binaries), binaries))
        .collect();
    let peer_ts: Vec<HistoryTombstone> = peer_ts
        .into_iter()
        .filter(|t| held.contains(&t.identity()))
        .collect();

    let unioned = union_history_tombstones(&local_ts, &peer_ts);
    let removed = RemovedVersions::among(&unioned);

    // Prune local history records deleted on either side.
    let before = entry.history.len();
    entry
        .history
        .retain(|h| !removed.include(h, entry_content_hash(h, binaries), binaries));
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
/// 1. Union both sides' `keys.history_tombstones.v2` lists
///    (`union_history_tombstones`) and take the deleted versions
///    (`RemovedVersions`).
/// 2. Rebind the peer's history records into `base_binaries` via the crate's
///    `BinaryPoolRemap` (content-dedup'd), importing any peer-only attachment
///    bytes — exactly as `build_merged_entry` does for an auto-merge.
/// 3. Merge the two histories losslessly with `merge_histories`, which drops
///    every deleted version.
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
/// malformed `keys.history_tombstones.v2` value.
pub fn fold_entry_history(
    entry: &mut Entry,
    peer: &Entry,
    base_binaries: &mut Vec<Binary>,
    peer_binaries: &[Binary],
) -> Result<bool, TombstoneError> {
    let local_ts = parse_tombstones(&entry.custom_data)?;
    let peer_ts = parse_tombstones(&peer.custom_data)?;
    let unioned_ts = union_history_tombstones(&local_ts, &peer_ts);
    let removed = RemovedVersions::among(&unioned_ts);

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
        &removed,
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
// Hex serde helpers for the [u8; 32] fields.
// ---------------------------------------------------------------------------

pub(crate) mod hex_array_32 {
    use serde::Serializer;

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 32], ser: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in bytes {
            // Lower-case hex; deterministic JSON output for property tests.
            write!(s, "{b:02x}").expect("write to String is infallible");
        }
        ser.serialize_str(&s)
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

    fn tombstone(mtime: Option<DateTime<Utc>>, n: u8, kind: TombstoneKind) -> HistoryTombstone {
        HistoryTombstone {
            mtime,
            fingerprint: fingerprint(&fixed_hash(n)),
            kind,
        }
    }

    use TombstoneKind::{Removed, Trimmed};

    #[test]
    fn a_version_deleted_on_either_side_is_deleted() {
        let when = Some(ts(2026, 1, 15));
        for (a, b, expected) in [
            (Removed, Trimmed, Removed),
            (Trimmed, Removed, Removed),
            (Trimmed, Trimmed, Trimmed),
        ] {
            let unioned =
                union_history_tombstones(&[tombstone(when, 1, a)], &[tombstone(when, 1, b)]);
            assert_eq!(unioned, [tombstone(when, 1, expected)]);
        }
    }

    #[test]
    fn a_list_survives_storage_at_about_34_bytes_each() {
        let list: Vec<HistoryTombstone> = (0..100)
            .map(|n| {
                let when = (n != 0).then(|| ts(2026, 1, 15));
                tombstone(when, n, if n % 2 == 0 { Removed } else { Trimmed })
            })
            .collect();
        let mut cd: Vec<CustomDataItem> = Vec::new();
        write_tombstones_to_custom_data(&mut cd, &list, Some(ts(2026, 5, 24)));
        assert_eq!(cd.len(), 1);
        assert!(cd[0].value.len() < 3_500, "{} bytes", cd[0].value.len());
        let sorted = |list: &[HistoryTombstone]| union_history_tombstones(list, &[]);
        assert_eq!(sorted(&parse_tombstones(&cd).unwrap()), sorted(&list));
    }

    #[test]
    fn a_list_this_version_cannot_read_is_an_error_not_a_shorter_list() {
        let good = "1768435200:AAAAAAAAAAAAAAAAAAAAAA";
        for value in [
            "not a list".to_owned(),
            format!(r#"{{"trimmed":"{good}","a_future_kind":"{good}"}}"#),
            r#"{"trimmed":"1768435200"}"#.to_owned(),
            r#"{"trimmed":"yesterday:AAAAAAAAAAAAAAAAAAAAAA"}"#.to_owned(),
            r#"{"trimmed":"1768435200:AAAA"}"#.to_owned(),
        ] {
            let key = TOMBSTONE_CUSTOM_DATA_KEY.to_string();
            let cd = [CustomDataItem::new(key, value.clone(), None)];
            assert!(parse_tombstones(&cd).is_err(), "{value}");
        }
    }

    #[test]
    fn empty_list_removes_the_key() {
        let mut cd = vec![CustomDataItem::new(
            TOMBSTONE_CUSTOM_DATA_KEY.to_string(),
            "{}".to_string(),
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
        let tombstone = HistoryTombstone::of(&b, &[], Removed);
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
