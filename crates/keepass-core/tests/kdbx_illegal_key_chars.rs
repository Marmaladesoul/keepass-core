//! Opening a KDBX file whose keys hold characters XML 1.0 can't.
//!
//! A writer that doesn't clean its keys can store a custom field name or
//! a custom data key holding a C0 control, U+FFFE or U+FFFF. This crate's
//! encoder never does, so these tests seal hand-written inner XML into a
//! KDBX4 and a KDBX 3.1 file with the crate's public format and crypto
//! primitives, then pin the reader's side of the contract through the
//! public unlock path:
//!
//! * the file opens, and each such character in a key reads as U+FFFD;
//! * a replaced key that equals another key in the same collection gets
//!   a `" (2)"`-style suffix, and a key written legally keeps its name;
//! * the unlocked vault saves, and the saved file reopens with the same
//!   keys.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use keepass_core::CompositeKey;
use keepass_core::crypto::{
    aes_256_cbc_encrypt, chacha20_encrypt, compress, derive_cipher_key, derive_hmac_base_key,
    derive_transformed_key,
};
use keepass_core::format::{
    HASHED_BLOCK_DEFAULT_SIZE, HMAC_BLOCK_DEFAULT_SIZE, KnownCipher, VersionFields,
    compute_header_hash, compute_header_hmac, write_hashed_block_stream, write_hmac_block_stream,
};
use keepass_core::kdbx::{HeaderRead, Kdbx, Sealed, Unlocked};
use keepass_core::model::{CustomDataItem, Entry};

/// The KDBX 3.1 fixtures' master password — see `tests/fixtures/README.md`.
const FIXTURE_PASSWORD: &str = "tëst pässwörd 🔑/\\";

/// KDBX4 inner-header TLV tags.
const INNER_TAG_END: u8 = 0;
const INNER_TAG_STREAM_ID: u8 = 1;
const INNER_TAG_STREAM_KEY: u8 = 2;

/// `InnerRandomStreamID` for ChaCha20.
const INNER_STREAM_CHACHA20: u32 = 3;

/// The inner XML both files carry. The entry's fields, its custom data,
/// its history snapshot and the database's custom data each hold keys
/// with characters XML 1.0 forbids, as raw characters and as character
/// references. `{header_hash}` is the KDBX 3.1 `<Meta><HeaderHash>`.
fn inner_xml(header_hash: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\
         <KeePassFile><Meta><Generator>hand-written</Generator>{header_hash}\
         <CustomData>\
         <Item><Key>db&#x1;</Key><Value>meta</Value></Item>\
         </CustomData></Meta>\
         <Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><Name>Root</Name>\
         <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
         <String><Key>Title</Key><Value>crafted</Value></String>\
         <String><Key>Password</Key><Value>real</Value></String>\
         <String><Key>Password&#x1;</Key><Value>not the password</Value></String>\
         <String><Key>A\u{C}</Key><Value>form feed</Value></String>\
         <String><Key>A&#x2;</Key><Value>two</Value></String>\
         <String><Key>B&#xFFFE;</Key><Value>replaced</Value></String>\
         <String><Key>B\u{FFFD}</Key><Value>legal</Value></String>\
         <CustomData><Item><Key>k&#xFFFF;</Key><Value>v</Value></Item></CustomData>\
         <History><Entry><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID>\
         <String><Key>A&#x1;</Key><Value>old</Value></String>\
         </Entry></History>\
         </Entry></Group></Root></KeePassFile>"
    )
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

fn composite() -> CompositeKey {
    CompositeKey::from_password(FIXTURE_PASSWORD.as_bytes())
}

fn read_header(bytes: Vec<u8>) -> Kdbx<HeaderRead> {
    Kdbx::<Sealed>::open_from_bytes(bytes)
        .expect("open")
        .read_header()
        .expect("read header")
}

fn unlock(bytes: Vec<u8>) -> Kdbx<Unlocked> {
    read_header(bytes).unlock(&composite()).expect("unlock")
}

/// A KDBX4 file holding [`inner_xml`], sealed under the header of a
/// freshly created vault (so under its KDF, cipher and compression).
fn crafted_kdbx4() -> Vec<u8> {
    let template = Kdbx::<Unlocked>::create_empty_v4(&composite(), "template")
        .expect("create")
        .save_to_bytes()
        .expect("save template");
    let read = read_header(template);
    let header = read.header();
    let header_bytes = read.header_bytes().to_vec();
    let transformed = derive_transformed_key(
        &composite(),
        &header.decode_kdf_params().expect("kdf params"),
    )
    .expect("kdf");

    // Inner header: ChaCha20 inner stream (nothing here is protected, so
    // its key never matters), no binaries.
    let mut payload = Vec::new();
    for (tag, value) in [
        (
            INNER_TAG_STREAM_ID,
            INNER_STREAM_CHACHA20.to_le_bytes().to_vec(),
        ),
        (INNER_TAG_STREAM_KEY, vec![0x5A; 64]),
        (INNER_TAG_END, Vec::new()),
    ] {
        payload.push(tag);
        payload.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
        payload.extend_from_slice(&value);
    }
    payload.extend_from_slice(inner_xml("").as_bytes());

    let plaintext = compress(header.compression, &payload).expect("compress");
    let cipher_key = derive_cipher_key(&header.master_seed, &transformed);
    let ciphertext = match header.cipher_id.well_known() {
        Some(KnownCipher::Aes256Cbc) => {
            aes_256_cbc_encrypt(&cipher_key, &header.encryption_iv, &plaintext).expect("encrypt")
        }
        Some(KnownCipher::ChaCha20) => {
            chacha20_encrypt(&cipher_key, &header.encryption_iv, &plaintext).expect("encrypt")
        }
        other => panic!("template cipher {other:?} not handled here"),
    };
    let hmac_base = derive_hmac_base_key(&header.master_seed, &transformed);

    let mut out = header_bytes.clone();
    out.extend_from_slice(&compute_header_hash(&header_bytes));
    out.extend_from_slice(&compute_header_hmac(&header_bytes, &hmac_base));
    out.extend_from_slice(
        &write_hmac_block_stream(&ciphertext, &hmac_base, HMAC_BLOCK_DEFAULT_SIZE)
            .expect("block stream"),
    );
    out
}

/// A KDBX 3.1 file holding [`inner_xml`], sealed under the header of a
/// KeePassXC-written fixture, with a matching `<Meta><HeaderHash>`.
fn crafted_kdbx31() -> Vec<u8> {
    let fixture = fs::read(fixtures_root().join("keepassxc").join("kdbx3-minimal.kdbx"))
        .expect("read fixture");
    let read = read_header(fixture);
    let header = read.header();
    let header_bytes = read.header_bytes().to_vec();
    let VersionFields::V3 {
        stream_start_bytes, ..
    } = &header.version_fields
    else {
        panic!("premise: a KDBX3 fixture");
    };
    let transformed = derive_transformed_key(
        &composite(),
        &header.decode_kdf_params().expect("kdf params"),
    )
    .expect("kdf");

    let header_hash = format!(
        "<HeaderHash>{}</HeaderHash>",
        BASE64.encode(compute_header_hash(&header_bytes))
    );
    let compressed =
        compress(header.compression, inner_xml(&header_hash).as_bytes()).expect("compress");
    let mut plaintext = stream_start_bytes.0.to_vec();
    plaintext.extend_from_slice(
        &write_hashed_block_stream(&compressed, HASHED_BLOCK_DEFAULT_SIZE).expect("block stream"),
    );
    let cipher_key = derive_cipher_key(&header.master_seed, &transformed);
    let mut out = header_bytes;
    out.extend_from_slice(
        &aes_256_cbc_encrypt(&cipher_key, &header.encryption_iv, &plaintext).expect("encrypt"),
    );
    out
}

fn fields(entry: &Entry) -> Vec<(&str, &str)> {
    entry
        .custom_fields
        .iter()
        .map(|f| (f.key.as_str(), f.value.as_str()))
        .collect()
}

fn items(custom_data: &[CustomDataItem]) -> Vec<(&str, &str)> {
    custom_data
        .iter()
        .map(|i| (i.key.as_str(), i.value.as_str()))
        .collect()
}

/// What [`inner_xml`] must read as. `A&#x2;` sorts before `A\u{C}` as
/// written, so it keeps the bare `A\u{FFFD}` although it comes second; `B\u{FFFD}` was written legally, so it keeps its name and the
/// replaced `B&#xFFFE;` is numbered.
fn assert_keys(kdbx: &Kdbx<Unlocked>, context: &str) {
    let vault = kdbx.vault();
    let entry = &vault.root.entries[0];
    assert_eq!(entry.title, "crafted", "{context}");
    assert_eq!(entry.password, "real", "{context}: password replaced");
    assert_eq!(
        fields(entry),
        [
            ("Password\u{FFFD}", "not the password"),
            ("A\u{FFFD} (2)", "form feed"),
            ("A\u{FFFD}", "two"),
            ("B\u{FFFD} (2)", "replaced"),
            ("B\u{FFFD}", "legal"),
        ],
        "{context}: fields"
    );
    assert_eq!(
        items(&entry.custom_data),
        [("k\u{FFFD}", "v")],
        "{context}: entry custom data"
    );
    assert_eq!(
        fields(&entry.history[0]),
        [("A\u{FFFD}", "old")],
        "{context}: history snapshot"
    );
    assert_eq!(
        items(&vault.meta.custom_data),
        [("db\u{FFFD}", "meta")],
        "{context}: database custom data"
    );
}

fn assert_opens_and_round_trips(bytes: Vec<u8>, version: &str) {
    let opened = unlock(bytes);
    assert_keys(&opened, &format!("{version} as crafted"));
    let saved = opened
        .save_to_bytes()
        .expect("a vault with replaced keys saves");
    assert_keys(&unlock(saved), &format!("{version} after save and reopen"));
}

#[test]
fn kdbx4_with_illegal_key_characters_opens_and_round_trips() {
    assert_opens_and_round_trips(crafted_kdbx4(), "KDBX4");
}

#[test]
fn kdbx31_with_illegal_key_characters_opens_and_round_trips() {
    assert_opens_and_round_trips(crafted_kdbx31(), "KDBX 3.1");
}
