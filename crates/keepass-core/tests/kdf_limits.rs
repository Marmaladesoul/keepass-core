//! End-to-end tests for [`Kdbx::<HeaderRead>::with_kdf_limits`].
//!
//! Every unlock method must hold a file's KDF parameters to the caller's
//! limits before deriving anything, on KDBX3 and KDBX4 alike.

use std::fs;
use std::path::Path;

use keepass_core::crypto::{CryptoError, KdfLimits};
use keepass_core::format::KdfParams;
use keepass_core::kdbx::{HeaderRead, Kdbx, Sealed, Unlocked};
use keepass_core::model::SystemClock;
use keepass_core::{CompositeKey, Error};

/// All fixtures in the corpus share this master password — see
/// `tests/fixtures/README.md`.
const FIXTURE_PASSWORD: &str = "tëst pässwörd 🔑/\\";

const FIXTURES: [&str; 2] = [
    "keepassxc/kdbx3-minimal.kdbx",
    "kdbxweb/kdbx4-argon2d-p8.kdbx",
];

type Unlock = fn(Kdbx<HeaderRead>, &CompositeKey) -> Result<Kdbx<Unlocked>, Error>;

const UNLOCK_METHODS: [(&str, Unlock); 4] = [
    ("unlock", |file, key| file.unlock(key)),
    ("unlock_with_clock", |file, key| {
        file.unlock_with_clock(key, Box::new(SystemClock))
    }),
    ("unlock_with_protector", |file, key| {
        file.unlock_with_protector(key, None)
    }),
    ("unlock_with_clock_and_protector", |file, key| {
        file.unlock_with_clock_and_protector(key, Box::new(SystemClock), None)
    }),
];

fn read_header(fixture: &str) -> Kdbx<HeaderRead> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(fixture);
    Kdbx::<Sealed>::open_from_bytes(fs::read(path).expect("read fixture"))
        .and_then(Kdbx::<Sealed>::read_header)
        .expect("read header")
}

/// Limits that allow exactly what `file` asks for, and nothing of the KDF
/// it doesn't use.
fn exactly(file: &Kdbx<HeaderRead>) -> KdfLimits {
    let nothing = KdfLimits {
        max_argon2_memory_bytes: 0,
        max_argon2_iterations: 0,
        max_aes_kdf_rounds: 0,
    };
    match file.header().decode_kdf_params().expect("KDF parameters") {
        KdfParams::AesKdf { rounds, .. } => KdfLimits {
            max_aes_kdf_rounds: rounds,
            ..nothing
        },
        KdfParams::Argon2 {
            memory_bytes,
            iterations,
            ..
        } => KdfLimits {
            max_argon2_memory_bytes: memory_bytes,
            max_argon2_iterations: iterations,
            ..nothing
        },
        other => panic!("unexpected KDF: {other:?}"),
    }
}

/// `limits` with each limit that isn't zero lowered by one, one at a time.
fn each_one_lower(limits: KdfLimits) -> Vec<KdfLimits> {
    let mut lowered = Vec::new();
    if let Some(max_argon2_memory_bytes) = limits.max_argon2_memory_bytes.checked_sub(1) {
        lowered.push(KdfLimits {
            max_argon2_memory_bytes,
            ..limits
        });
    }
    if let Some(max_argon2_iterations) = limits.max_argon2_iterations.checked_sub(1) {
        lowered.push(KdfLimits {
            max_argon2_iterations,
            ..limits
        });
    }
    if let Some(max_aes_kdf_rounds) = limits.max_aes_kdf_rounds.checked_sub(1) {
        lowered.push(KdfLimits {
            max_aes_kdf_rounds,
            ..limits
        });
    }
    lowered
}

#[test]
fn a_file_at_its_limits_unlocks() {
    let key = CompositeKey::from_password(FIXTURE_PASSWORD.as_bytes());
    for fixture in FIXTURES {
        let file = read_header(fixture);
        let limits = exactly(&file);
        file.with_kdf_limits(limits)
            .unlock(&key)
            .unwrap_or_else(|e| panic!("{fixture}: refused at its limits: {e:?}"));
    }
}

/// The refusal must not depend on the credential, so it can't tell a right
/// key from a wrong one.
#[test]
fn every_unlock_method_refuses_a_file_over_a_limit_whatever_the_key() {
    let right = CompositeKey::from_password(FIXTURE_PASSWORD.as_bytes());
    let wrong = CompositeKey::from_password(b"definitely not the fixture password");
    for fixture in FIXTURES {
        let lowered = each_one_lower(exactly(&read_header(fixture)));
        assert_ne!(lowered, []);
        for limits in lowered {
            for (method, unlock) in UNLOCK_METHODS {
                for key in [&right, &wrong] {
                    let err = unlock(read_header(fixture).with_kdf_limits(limits), key)
                        .expect_err("over the limit");
                    assert!(
                        matches!(&err, Error::Crypto(CryptoError::KdfLimitExceeded(e))
                            if e.requested == e.limit + 1),
                        "{fixture} {method} {limits:?}: got {err:?}"
                    );
                }
            }
        }
    }
}
