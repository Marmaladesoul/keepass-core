//! Binary-pool reconciliation between two vaults.
//!
//! KDBX stores attachment payloads in a per-vault [`Binary`] pool;
//! [`Attachment::ref_id`] is an index into that pool. When merge moves
//! an entry from `remote` into `local` (via overwrite, history-merge,
//! or insertion), the entry's `ref_id` values are indices into
//! `remote.binaries` and become silently incorrect — or out-of-bounds —
//! when the entry is installed in `local` without remapping.
//!
//! [`BinaryPoolRemap`] is the small piece of plumbing that fixes this:
//! it owns `&mut local.binaries` plus a read-only `&remote.binaries`,
//! and translates a remote `ref_id` into a local `ref_id`, importing
//! the binary into `local.binaries` (with content-hash dedup) on
//! demand. A remap cache shared across calls means many entries
//! referencing the same remote binary all converge on the same local
//! index — both correctness (no accidental divergence) and economy
//! (one append per distinct binary).
//!
//! Scope: this module fixes the latent gap that affects every
//! cross-side attachment carry-over today (auto-merge buckets included).
//! The attachment-conflict resolution surface (per-attachment caller
//! choice with rename-on-collision) lives in a later slice.

use std::collections::HashMap;

use keepass_core::model::{Attachment, Binary, Entry};

use crate::hash::sha256;

/// Translates remote-vault [`Attachment::ref_id`] values to indices
/// into `local.binaries`, importing remote binaries on demand.
///
/// Dedup is by SHA-256 of the decoded payload bytes plus the
/// `protected` flag — two binaries with identical bytes but differing
/// `protected` are kept distinct so the round-trip preserves the
/// on-disk inner-header flag.
///
/// **Idempotency contract:** [`Self::rebind`] mutates `ref_id` values
/// from "remote-pool index" to "local-pool index". A second call on
/// the same attachments would interpret the now-local indices as
/// remote indices and produce wrong results. Call exactly once per
/// remote-sourced entry, before installing into `local`.
pub(crate) struct BinaryPoolRemap<'a> {
    local_binaries: &'a mut Vec<Binary>,
    remote_binaries: &'a [Binary],
    /// remote ref_id → local ref_id, populated lazily.
    cache: HashMap<u32, u32>,
    /// Local-pool dedup index by `(sha256, protected)`, populated on
    /// first need. Tracks every binary that exists in `local_binaries`
    /// — initial contents plus anything we've appended.
    local_index: Option<HashMap<([u8; 32], bool), u32>>,
}

impl<'a> BinaryPoolRemap<'a> {
    pub(crate) fn new(local_binaries: &'a mut Vec<Binary>, remote_binaries: &'a [Binary]) -> Self {
        Self {
            local_binaries,
            remote_binaries,
            cache: HashMap::new(),
            local_index: None,
        }
    }

    /// Read-only view of the local binary pool as it stands right
    /// now. Useful for callers that need to dereference attachment
    /// `ref_id`s for hashing without juggling another mutable borrow
    /// against `&mut local.binaries`.
    pub(crate) fn local_binaries(&self) -> &[Binary] {
        self.local_binaries
    }

    /// The remote pool remote-sourced `ref_id`s index (read-only).
    pub(crate) fn remote_binaries(&self) -> &[Binary] {
        self.remote_binaries
    }

    /// Rewrite every `ref_id` in `attachments` from a remote-pool index
    /// to the corresponding local-pool index, importing as needed.
    ///
    /// An attachment whose `ref_id` addresses nothing in
    /// `remote_binaries` is dropped (see [`Self::rebind_one`]). Left in
    /// place, its stale index would address whatever binary sits at that
    /// slot of the *local* pool, i.e. another entry's attachment.
    pub(crate) fn rebind(&mut self, attachments: &mut Vec<Attachment>) {
        attachments.retain_mut(|att| self.rebind_one(att));
    }

    /// Rebind one remote-sourced attachment into the local pool.
    ///
    /// Returns `false`, leaving `att` untouched, when its `ref_id`
    /// addresses no binary in `remote_binaries` (or the local pool can't
    /// address another slot): the attachment has no payload on the side
    /// it came from, and the caller must not install it. The content hash
    /// already treats such a reference as absent, so dropping it keeps
    /// the merged entry consistent with how it was classified.
    #[must_use]
    pub(crate) fn rebind_one(&mut self, att: &mut Attachment) -> bool {
        if let Some(new_id) = self.translate(att.ref_id) {
            att.ref_id = new_id;
            true
        } else {
            tracing::warn!(
                target: "keys.sync.merge",
                event = "dangling_attachment_ref",
                ref_id = att.ref_id,
                remote_pool_len = self.remote_binaries.len(),
                "Dropped a remote attachment whose reference addresses no binary"
            );
            false
        }
    }

    /// Rebind a remote-sourced entry in place: its own attachments and
    /// every history record's. Call once per entry, per the idempotency
    /// contract on the type.
    pub(crate) fn rebind_entry(&mut self, entry: &mut Entry) {
        self.rebind(&mut entry.attachments);
        for record in &mut entry.history {
            self.rebind(&mut record.attachments);
        }
    }

    /// Clone a remote-sourced history list with every record rebound into
    /// the local pool (history records hold no nested history per KDBX).
    pub(crate) fn rebound_history(&mut self, history: &[Entry]) -> Vec<Entry> {
        history
            .iter()
            .map(|h| {
                let mut clone = h.clone();
                self.rebind(&mut clone.attachments);
                clone
            })
            .collect()
    }

    fn translate(&mut self, remote_ref_id: u32) -> Option<u32> {
        if let Some(&hit) = self.cache.get(&remote_ref_id) {
            return Some(hit);
        }
        let idx = usize::try_from(remote_ref_id).ok()?;
        let remote_bin = self.remote_binaries.get(idx)?;
        let key = (sha256(&remote_bin.data), remote_bin.protected);

        // Build the local index lazily — many merges have zero
        // remote-sourced attachments and shouldn't pay the cost.
        if self.local_index.is_none() {
            let mut idx_map = HashMap::with_capacity(self.local_binaries.len());
            for (i, b) in self.local_binaries.iter().enumerate() {
                // Indices that don't fit in `u32` aren't addressable on
                // the KDBX wire (`<Binary Ref="N"/>` is a u32), so skip
                // them rather than substitute `u32::MAX` and corrupt
                // later lookups. Matches the existing
                // skip-malformed-records posture documented on
                // `rebind`.
                let Some(idx_u32) = u32_from_usize(i) else {
                    continue;
                };
                let k = (sha256(&b.data), b.protected);
                // First occurrence wins; later identical entries (legal
                // per KDBX, just refcount-redundant) keep their slot.
                idx_map.entry(k).or_insert(idx_u32);
            }
            self.local_index = Some(idx_map);
        }
        let local_index = self.local_index.as_mut().expect("just populated above");

        let local_id = if let Some(&existing) = local_index.get(&key) {
            existing
        } else {
            // Same overflow posture: if `local_binaries.len()` won't fit
            // in `u32`, we can't address the new slot on disk — refuse
            // to push and skip this attachment. `?` propagates the
            // `None` into `translate`'s caller, which leaves the
            // attachment's ref unchanged (matching the documented
            // skip-malformed posture on `rebind`).
            let new_idx = u32_from_usize(self.local_binaries.len())?;
            self.local_binaries.push(remote_bin.clone());
            local_index.insert(key, new_idx);
            new_idx
        };
        self.cache.insert(remote_ref_id, local_id);
        Some(local_id)
    }
}

fn u32_from_usize(n: usize) -> Option<u32> {
    // Binary-pool indices have to fit in `u32` because the on-disk
    // KDBX `<Binary Ref="N"/>` attribute is a `u32`. Pools approaching
    // that size are not a realistic vault, but the prior implementation
    // substituted `u32::MAX` for any oversize index — silently corrupting
    // every subsequent lookup that landed on the sentinel. Returning
    // `Option<u32>` lets callers propagate the overflow into their
    // existing skip-malformed-records flow instead.
    debug_assert!(
        u32::try_from(n).is_ok(),
        "binary-pool index exceeds u32::MAX — refusing to truncate",
    );
    u32::try_from(n).ok()
}

#[cfg(test)]
mod tests {
    use super::BinaryPoolRemap;
    use keepass_core::model::{Attachment, Binary};

    fn bin(data: &[u8], protected: bool) -> Binary {
        Binary::new(data.to_vec(), protected)
    }

    fn att(name: &str, ref_id: u32) -> Attachment {
        Attachment::new(name, ref_id)
    }

    #[test]
    fn imports_remote_binary_into_empty_local_pool() {
        let mut local = Vec::new();
        let remote = vec![bin(b"hello", false)];
        let mut remap = BinaryPoolRemap::new(&mut local, &remote);
        let mut atts = vec![att("greeting.txt", 0)];
        remap.rebind(&mut atts);
        assert_eq!(atts[0].ref_id, 0);
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].data, b"hello");
    }

    #[test]
    fn dedups_against_existing_local_binary_by_content() {
        let mut local = vec![bin(b"hello", false)];
        let remote = vec![bin(b"hello", false)];
        let mut remap = BinaryPoolRemap::new(&mut local, &remote);
        let mut atts = vec![att("greeting.txt", 0)];
        remap.rebind(&mut atts);
        assert_eq!(atts[0].ref_id, 0, "should reuse existing local index");
        assert_eq!(local.len(), 1, "pool must not grow");
    }

    #[test]
    fn protected_flag_distinguishes_dedup() {
        let mut local = vec![bin(b"x", false)];
        let remote = vec![bin(b"x", true)];
        let mut remap = BinaryPoolRemap::new(&mut local, &remote);
        let mut atts = vec![att("x", 0)];
        remap.rebind(&mut atts);
        assert_eq!(atts[0].ref_id, 1, "different protected flag → new slot");
        assert_eq!(local.len(), 2);
        assert!(local[1].protected);
    }

    #[test]
    fn cache_makes_repeated_translations_consistent() {
        let mut local = Vec::new();
        let remote = vec![bin(b"a", false), bin(b"b", false)];
        let mut remap = BinaryPoolRemap::new(&mut local, &remote);
        let mut first = vec![att("a", 0), att("b", 1)];
        let mut second = vec![att("a-again", 0), att("b-again", 1)];
        remap.rebind(&mut first);
        remap.rebind(&mut second);
        assert_eq!(first[0].ref_id, second[0].ref_id);
        assert_eq!(first[1].ref_id, second[1].ref_id);
        assert_eq!(local.len(), 2, "each distinct remote binary imported once");
    }

    #[test]
    fn out_of_bounds_remote_ref_id_is_dropped() {
        // Left in place, ref 1 would address the *local* pool's second
        // binary: another entry's attachment.
        let mut local = vec![bin(b"mine-0", false), bin(b"mine-1", false)];
        let remote = vec![bin(b"only", false)];
        let mut remap = BinaryPoolRemap::new(&mut local, &remote);
        let mut atts = vec![att("dangling", 1), att("good", 0)];
        remap.rebind(&mut atts);
        assert_eq!(atts.len(), 1, "dangling ref dropped: {atts:?}");
        assert_eq!(atts[0].name, "good");
        assert_eq!(local[atts[0].ref_id as usize].data, b"only");
        assert_eq!(local.len(), 3, "only the addressable binary imported");
    }

    #[test]
    fn local_pool_index_uses_first_occurrence_when_duplicates_present() {
        // KDBX allows duplicate binaries in the pool (refcount-redundant
        // but legal). Dedup should map to the first occurrence so the
        // import path doesn't append a third copy.
        let mut local = vec![bin(b"dup", false), bin(b"dup", false)];
        let remote = vec![bin(b"dup", false)];
        let mut remap = BinaryPoolRemap::new(&mut local, &remote);
        let mut atts = vec![att("d", 0)];
        remap.rebind(&mut atts);
        assert_eq!(atts[0].ref_id, 0);
        assert_eq!(local.len(), 2, "no new append for content-dedup hit");
    }

    /// Regression guard for the previous silent `u32::MAX` fallback.
    /// Now returns `Option<u32>` so the merge can skip an index that
    /// can't be addressed on disk rather than corrupting later lookups
    /// by routing them all to a sentinel slot.
    #[test]
    #[cfg(not(debug_assertions))]
    fn u32_from_usize_overflow_returns_none_in_release() {
        // Only meaningful in release builds — debug builds intentionally
        // panic via the `debug_assert!` so an overflow can't reach
        // production silently. Release builds degrade safely to `None`.
        let too_big = (u32::MAX as usize).saturating_add(1);
        assert_eq!(super::u32_from_usize(too_big), None);
    }

    #[test]
    fn u32_from_usize_accepts_in_range_values() {
        assert_eq!(super::u32_from_usize(0), Some(0));
        assert_eq!(super::u32_from_usize(42), Some(42));
        assert_eq!(
            super::u32_from_usize(u32::MAX as usize),
            Some(u32::MAX),
            "exactly at u32::MAX is the largest legal index",
        );
    }
}
