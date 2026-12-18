//! OR-set CRDT primitives shared by the `<CustomData>`-hosted merge
//! surfaces: history / attachment / tag tombstones ([`crate::tombstone`])
//! and conflict resolutions ([`crate::conflict_resolution`]).
//!
//! Each of those surfaces stores a set of self-describing records in a
//! KDBX `<CustomData>` slot and set-unions them on merge, keeping one
//! representative per identity key chosen by an issue-time tiebreak. The
//! parse/write plumbing and the union skeleton were four near-identical
//! hand-rolled copies; a copy silently drifting on the collision tiebreak
//! is a convergence bug — two peers keeping different survivors for the
//! same key diverge, which is data loss. Housing the slot plumbing, the
//! union skeleton, and the two tiebreak policies here makes that drift
//! structurally impossible: there is one place each behaviour lives.

use std::collections::HashMap;
use std::hash::Hash;

use chrono::{DateTime, Utc};
use keepass_core::model::CustomDataItem;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::tombstone::TombstoneReason;

/// Read a JSON payload from the `<CustomData>` slot named `key`. Returns
/// `T::default()` when the slot is absent — the common case for
/// entries/vaults that never exercised the surface.
///
/// # Errors
///
/// Propagates the `serde_json` error when the slot exists but its value
/// isn't well-formed JSON for `T`. Each surface's public reader maps it
/// into that surface's error enum via `?`.
pub(crate) fn read_custom_data_slot<T: DeserializeOwned + Default>(
    custom_data: &[CustomDataItem],
    key: &str,
) -> Result<T, serde_json::Error> {
    match custom_data.iter().find(|i| i.key == key) {
        Some(item) => serde_json::from_str(&item.value),
        None => Ok(T::default()),
    }
}

/// One `<CustomData>` slot as both sides of a merge (of an entry, or of
/// the vault's Meta) hold it; see [`read_both_slots`].
pub(crate) struct BothSlots<T> {
    pub(crate) local: T,
    pub(crate) remote: T,
    /// Whether both sides' values parsed. A value that doesn't (corrupt,
    /// or written by a newer version in a form this one can't read)
    /// reads as empty in `local` or `remote`, and the merged result must
    /// then keep local's slot as it was ([`keep_local_slot`]): writing a
    /// union back would replace that value with the other side's.
    pub(crate) parsed: bool,
}

/// Read the `<CustomData>` slot named `key` from both sides of a merge,
/// as [`read_custom_data_slot`] does, without failing the merge
/// over a value that doesn't parse.
pub(crate) fn read_both_slots<T: DeserializeOwned + Default>(
    local: &[CustomDataItem],
    remote: &[CustomDataItem],
    key: &str,
) -> BothSlots<T> {
    let local = read_custom_data_slot(local, key);
    let remote = read_custom_data_slot(remote, key);
    BothSlots {
        parsed: local.is_ok() && remote.is_ok(),
        local: local.unwrap_or_default(),
        remote: remote.unwrap_or_default(),
    }
}

/// Make `merged`'s slot named `key` exactly what `local` holds there
/// (absent if `local` has none), for a merge in which a side's value
/// didn't parse ([`BothSlots::parsed`]).
pub(crate) fn keep_local_slot(
    merged: &mut Vec<CustomDataItem>,
    local: &[CustomDataItem],
    key: &str,
) {
    merged.retain(|item| item.key != key);
    merged.extend(local.iter().filter(|item| item.key == key).cloned());
}

/// Finish one slot of a merge: write `payload` (see
/// [`write_custom_data_slot`]) as `merged`'s slot `key` when both sides'
/// values parsed, else keep the slot as `local` holds it (see
/// [`BothSlots::parsed`]). The merge-apply path is pure, so no
/// `last_modified` is stamped.
pub(crate) fn settle_slot<T: Serialize + ?Sized>(
    merged: &mut Vec<CustomDataItem>,
    local: &[CustomDataItem],
    key: &str,
    parsed: bool,
    payload: &T,
    payload_is_empty: bool,
) {
    if parsed {
        write_custom_data_slot(merged, key, payload, payload_is_empty, None);
    } else {
        keep_local_slot(merged, local, key);
    }
}

/// Replace (or, when `payload_is_empty`, remove) the `<CustomData>` slot
/// named `key`. `last_modified` is stamped onto the written item when
/// `Some`; pass `None` from the pure merge-apply path where wall-clock
/// access is disallowed.
///
/// Removing the slot when the payload is empty keeps the KDBX free of
/// dead keys — the byte-stability invariant every surface's round-trip
/// test relies on.
pub(crate) fn write_custom_data_slot<T: Serialize + ?Sized>(
    custom_data: &mut Vec<CustomDataItem>,
    key: &str,
    payload: &T,
    payload_is_empty: bool,
    last_modified: Option<DateTime<Utc>>,
) {
    custom_data.retain(|item| item.key != key);
    if payload_is_empty {
        return;
    }
    let json = serde_json::to_string(payload)
        .expect("custom_data slot payload serialization is infallible");
    custom_data.push(CustomDataItem::new(key.to_string(), json, last_modified));
}

/// Set-union two slices into a fresh `Vec`, keeping one representative
/// per `key_fn` value chosen by `prefer`, sorted by `key_fn` for a
/// deterministic (per input pair) JSON representation.
///
/// `prefer(candidate, incumbent)` returns `true` when `candidate` should
/// displace the `incumbent` already held for that key. Supply a *strict*
/// comparison so an exact tie keeps the first-seen record (stable across
/// the `a`-then-`b` fold).
#[must_use]
pub(crate) fn union_by_key<T, K>(
    a: &[T],
    b: &[T],
    key_fn: impl Fn(&T) -> K,
    prefer: impl Fn(&T, &T) -> bool,
) -> Vec<T>
where
    T: Clone,
    K: Eq + Hash + Ord,
{
    let mut by_key: HashMap<K, T> = HashMap::new();
    for item in a.iter().chain(b.iter()) {
        by_key
            .entry(key_fn(item))
            .and_modify(|existing| {
                if prefer(item, existing) {
                    *existing = item.clone();
                }
            })
            .or_insert_with(|| item.clone());
    }
    let mut out: Vec<T> = by_key.into_values().collect();
    out.sort_by_cached_key(|t| key_fn(t));
    out
}

/// A record stored in an OR-set `<CustomData>` slot: it carries an issue
/// time and an optional originating device/user public key used only as
/// a deterministic tiebreaker on an exact issue-time tie.
pub(crate) trait OrSetMember {
    /// When the record was issued (`at` / `resolved_at`).
    fn issued_at(&self) -> DateTime<Utc>;
    /// Originating device/user public key, tiebreaker only.
    fn origin(&self) -> Option<[u8; 32]>;
}

/// A tombstone record: an [`OrSetMember`] that says why it was issued.
pub(crate) trait TombstoneMember: OrSetMember {
    /// Why the record was issued.
    fn reason(&self) -> TombstoneReason;
}

/// Earliest-issued-wins collision policy (history / attachment / tag
/// tombstones): the earlier deletion event is the canonical one, so
/// deletion-time provenance reflects when the user intent first
/// occurred; an exact tie is broken by the lexicographically smaller
/// `origin`, and then by the reason ([`TombstoneReason::tie_order`]):
/// any specific reason over [`TombstoneReason::Other`], which is what a
/// version that doesn't know a reason writes it back as, so one record
/// held with the reason by one replica and as `Other` by another
/// converges on the reason; and between two specific reasons, a fixed
/// order every version agrees on. Returns `true` when `candidate` should
/// displace `incumbent`.
pub(crate) fn earliest_wins<T: TombstoneMember>(candidate: &T, incumbent: &T) -> bool {
    (candidate.issued_at(), candidate.origin()) < (incumbent.issued_at(), incumbent.origin())
        || ((candidate.issued_at(), candidate.origin())
            == (incumbent.issued_at(), incumbent.origin())
            && candidate.reason().tie_order() < incumbent.reason().tie_order())
}

/// Latest-issued-wins collision policy (conflict resolutions): the most
/// recent decision is the one every peer must adopt; an exact tie is
/// broken by the lexicographically larger `origin`. The mirror of
/// [`earliest_wins`], kept beside it so the two directions can't drift.
/// Returns `true` when `candidate` should displace `incumbent`.
pub(crate) fn latest_wins<T: OrSetMember>(candidate: &T, incumbent: &T) -> bool {
    candidate.issued_at() > incumbent.issued_at()
        || (candidate.issued_at() == incumbent.issued_at()
            && candidate.origin() > incumbent.origin())
}
