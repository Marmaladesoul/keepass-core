//! Master-key derivation: combines the outer-header master seed with the
//! KDF-produced transformed key to produce:
//!
//! - **Cipher key** (32 bytes) — handed to the outer payload cipher (AES-256
//!   or ChaCha20). Used by both KDBX3 and KDBX4.
//! - **HMAC base key** (64 bytes) — KDBX4 only. Per-block HMAC keys are
//!   derived from this base at block-verification time.
//!
//! ## Formulas (per the KeePass KDBX4 spec)
//!
//! ```text
//!   cipher_key    = SHA-256( master_seed || transformed_key )
//!   hmac_base_key = SHA-512( master_seed || transformed_key || 0x01 )
//! ```
//!
//! The trailing `0x01` byte in the HMAC derivation is KeePass's
//! domain-separation marker, ensuring the cipher key and HMAC key are not
//! merely truncations of one another.

// hmac 0.13: `new_from_slice` lives on `KeyInit`.
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::format::MasterSeed;
use crate::secret::{CipherKey, HmacBaseKey, TransformedKey};

type HmacSha256 = Hmac<Sha256>;

/// Domain-separation label for [`key_factor_check_value`], versioned so a
/// later change to the construction cannot be mistaken for this one.
const KEY_FACTOR_CHECK_LABEL: &[u8] = b"keepass-core:key-factor-check:v1";

/// Derive the 32-byte outer-cipher key.
///
/// Used by both KDBX3 (AES-256-CBC) and KDBX4 (AES-256-CBC or ChaCha20) as
/// the key for the outer payload cipher.
#[must_use]
pub fn derive_cipher_key(master_seed: &MasterSeed, transformed_key: &TransformedKey) -> CipherKey {
    let mut hasher = Sha256::new();
    hasher.update(master_seed.0);
    hasher.update(transformed_key.as_bytes());
    let mut digest = hasher.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    digest.zeroize();
    CipherKey::from_raw_bytes(out)
}

/// Derive the 64-byte HMAC base key used by KDBX4 block verification.
///
/// KDBX3 has no equivalent — the format pre-dates authenticated encryption
/// and relies on a plaintext stream-start-bytes sentinel for tamper
/// detection. Only call this function when the outer header declares
/// `Version::V4`.
#[must_use]
pub fn derive_hmac_base_key(
    master_seed: &MasterSeed,
    transformed_key: &TransformedKey,
) -> HmacBaseKey {
    let mut hasher = Sha512::new();
    hasher.update(master_seed.0);
    hasher.update(transformed_key.as_bytes());
    // Domain-separation marker per KDBX4 spec.
    hasher.update([0x01u8]);
    let mut digest = hasher.finalize();

    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    digest.zeroize();
    HmacBaseKey::from_raw_bytes(out)
}

/// Derive the per-block HMAC key for the KDBX4 block at `block_index`.
///
/// Formula: `SHA-512( block_index_u64_le || hmac_base_key )`.
///
/// The block index is the zero-based 64-bit counter; the header's HMAC
/// uses the sentinel index `u64::MAX` (i.e. `0xFFFFFFFF_FFFFFFFF`).
///
/// The key is returned in a [`Zeroizing`] wrapper, so it is wiped when the
/// caller drops it.
#[must_use]
pub fn per_block_hmac_key(base: &HmacBaseKey, block_index: u64) -> Zeroizing<[u8; 64]> {
    let mut hasher = Sha512::new();
    hasher.update(block_index.to_le_bytes());
    hasher.update(base.as_bytes());
    let mut digest = hasher.finalize();

    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&digest);
    digest.zeroize();
    out
}

/// A 32-byte value that lets a caller test *later* whether a set of key
/// factors (password + keyfile, under a specific KDF salt and settings) is the
/// one that produced `transformed_key`, without revealing the transformed key
/// or any key derived from it.
///
/// It is `HMAC-SHA-256(key = transformed_key, msg = label)`. A bare
/// `SHA-256(transformed_key)` would be poor hygiene: the file already hashes
/// the transformed key to make the outer cipher key
/// (`SHA-256(master_seed || transformed_key)`, [`derive_cipher_key`]) and the
/// KDBX4 HMAC base key (a SHA-512 over `master_seed || transformed_key ||
/// 0x01`, [`derive_hmac_base_key`]), so a plain hash of the transformed key
/// sits uncomfortably close to live key-derivation material. Keying an HMAC
/// with the transformed key over a distinct, versioned label domain-separates
/// the check value from every such derivation, and keeps the transformed key
/// in the HMAC key position (a PRF), not the message position.
///
/// The transformed key is the KDF output over the composite key AND the file's
/// KDF salt and settings, so the check value changes if the password, the
/// keyfile, or the KDF parameters change. To test candidate factors against a
/// file whose salt differs from the one recorded, re-derive the transformed
/// key under the recorded salt first
/// ([`derive_transformed_key`](crate::crypto::derive_transformed_key)) and compare
/// the check values — never the salts. Compare two check values in constant
/// time (e.g. `subtle::ConstantTimeEq`).
///
/// # Security
///
/// The check value together with the KDF salt and settings it was computed
/// under is a complete **offline password verifier**: anyone holding that
/// tuple can test a candidate password (or keyfile) at one KDF run per guess,
/// without the vault file. Against someone who already holds the KDBX file
/// this adds nothing — the file is the same oracle at the same cost — but a
/// caller that stores or transmits the tuple where the file does not reach
/// (a plaintext record, sync metadata, a peer or server) hands that party an
/// offline guessing oracle for a weak master password. So protect a stored
/// check value as you would the vault file, and discard one whose factors have
/// been superseded, lest it keep verifying an old password. (A keyfile-only or
/// password-plus-keyfile vault is not meaningfully exposed: the unknown is
/// 256-bit.)
///
/// # Panics
///
/// Does not panic under any input. The internal `new_from_slice` is
/// `.expect()`ed because HMAC-SHA-256 accepts a key of any length, so a
/// 32-byte transformed key never fails to initialise it.
#[must_use]
pub fn key_factor_check_value(transformed_key: &TransformedKey) -> [u8; 32] {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(transformed_key.as_bytes())
        .expect("HMAC-SHA-256 accepts any key length, so a 32-byte key never fails");
    mac.update(KEY_FACTOR_CHECK_LABEL);
    let mut tag = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    tag.zeroize();
    out
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(bytes));
        out
    }

    fn sha512(bytes: &[u8]) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(&Sha512::digest(bytes));
        out
    }

    fn fixed_seed() -> MasterSeed {
        MasterSeed([0x33u8; 32])
    }

    fn fixed_transformed() -> TransformedKey {
        TransformedKey::from_raw_bytes([0x77u8; 32])
    }

    #[test]
    fn cipher_key_matches_reference_formula() {
        let mut concat = Vec::with_capacity(64);
        concat.extend_from_slice(&[0x33; 32]);
        concat.extend_from_slice(&[0x77; 32]);
        let expected = sha256(&concat);

        let k = derive_cipher_key(&fixed_seed(), &fixed_transformed());
        assert_eq!(k.as_bytes(), &expected);
    }

    #[test]
    fn key_factor_check_value_matches_reference_hmac() {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&[0x77u8; 32]).unwrap();
        mac.update(KEY_FACTOR_CHECK_LABEL);
        let tag = mac.finalize().into_bytes();
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&tag);
        assert_eq!(key_factor_check_value(&fixed_transformed()), expected);
    }

    #[test]
    fn key_factor_check_value_pins_the_v1_label_and_construction() {
        // A hard-coded known-answer vector, independent of the label constant,
        // so that editing KEY_FACTOR_CHECK_LABEL (or the construction) can't
        // slip through green: every persisted check value would silently stop
        // matching, and a consumer would wrongly refuse the current vault as
        // opening under superseded factors.
        //
        // HMAC-SHA-256(key = [0x77; 32], msg = "keepass-core:key-factor-check:v1")
        // computed with an independent HMAC implementation:
        //   f35f172f911ded7a7c623ead2ed7ff0e8ce76a676be8ebee8d93cf0413644ff0
        let expected: [u8; 32] = [
            0xf3, 0x5f, 0x17, 0x2f, 0x91, 0x1d, 0xed, 0x7a, 0x7c, 0x62, 0x3e, 0xad, 0x2e, 0xd7,
            0xff, 0x0e, 0x8c, 0xe7, 0x6a, 0x67, 0x6b, 0xe8, 0xeb, 0xee, 0x8d, 0x93, 0xcf, 0x04,
            0x13, 0x64, 0x4f, 0xf0,
        ];
        assert_eq!(key_factor_check_value(&fixed_transformed()), expected);
    }

    #[test]
    fn key_factor_check_value_is_deterministic() {
        assert_eq!(
            key_factor_check_value(&fixed_transformed()),
            key_factor_check_value(&fixed_transformed()),
        );
    }

    #[test]
    fn key_factor_check_value_differs_for_a_different_transformed_key() {
        let other = TransformedKey::from_raw_bytes([0x78u8; 32]);
        assert_ne!(
            key_factor_check_value(&fixed_transformed()),
            key_factor_check_value(&other),
        );
    }

    #[test]
    fn key_factor_check_value_is_neither_a_bare_hash_nor_the_cipher_key() {
        let tk = fixed_transformed();
        let check = key_factor_check_value(&tk);
        // Not SHA-256(transformed_key): the construction the doc warns against.
        assert_ne!(check, sha256(tk.as_bytes()));
        // Not the outer cipher key derived from the same transformed key.
        assert_ne!(&check, derive_cipher_key(&fixed_seed(), &tk).as_bytes());
    }

    #[test]
    fn cipher_key_depends_on_seed() {
        let tk = fixed_transformed();
        let k1 = derive_cipher_key(&MasterSeed([0x01; 32]), &tk);
        let k2 = derive_cipher_key(&MasterSeed([0x02; 32]), &tk);
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn cipher_key_depends_on_transformed_key() {
        let seed = fixed_seed();
        let k1 = derive_cipher_key(&seed, &TransformedKey::from_raw_bytes([0xAA; 32]));
        let k2 = derive_cipher_key(&seed, &TransformedKey::from_raw_bytes([0xBB; 32]));
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn hmac_base_key_matches_reference_formula() {
        let mut concat = Vec::with_capacity(65);
        concat.extend_from_slice(&[0x33; 32]);
        concat.extend_from_slice(&[0x77; 32]);
        concat.push(0x01);
        let expected = sha512(&concat);

        let k = derive_hmac_base_key(&fixed_seed(), &fixed_transformed());
        assert_eq!(k.as_bytes(), &expected);
    }

    #[test]
    fn cipher_key_and_hmac_base_are_independent() {
        // The 0x01 domain-separation byte should mean even the first 32
        // bytes of the SHA-512 output differ from the SHA-256 output.
        let ck = derive_cipher_key(&fixed_seed(), &fixed_transformed());
        let hk = derive_hmac_base_key(&fixed_seed(), &fixed_transformed());
        assert_ne!(ck.as_bytes(), &hk.as_bytes()[..32]);
    }

    #[test]
    fn per_block_hmac_key_is_deterministic() {
        let base = derive_hmac_base_key(&fixed_seed(), &fixed_transformed());
        let a = per_block_hmac_key(&base, 0);
        let b = per_block_hmac_key(&base, 0);
        assert_eq!(a, b);
    }

    #[test]
    fn per_block_hmac_key_differs_by_block_index() {
        let base = derive_hmac_base_key(&fixed_seed(), &fixed_transformed());
        let a = per_block_hmac_key(&base, 0);
        let b = per_block_hmac_key(&base, 1);
        let c = per_block_hmac_key(&base, u64::MAX);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn per_block_hmac_key_matches_reference_formula() {
        let base = derive_hmac_base_key(&fixed_seed(), &fixed_transformed());
        let index: u64 = 7;
        let mut concat = Vec::with_capacity(8 + 64);
        concat.extend_from_slice(&index.to_le_bytes());
        concat.extend_from_slice(base.as_bytes());
        let expected = sha512(&concat);

        let k = per_block_hmac_key(&base, index);
        assert_eq!(*k, expected);
    }
}
