//! Known-answer test for the sealed website icon table in format v15.
//! The committed fixture was generated once. Its credentials are test data only.

use std::path::PathBuf;
use vault_core::{ItemData, KdfParams, SecretKey, Unlock, Vault};

const PASSWORD: &str = "fixture password v15";
const WEBSITE: &str = "fixture-icon.example";
// A 64 × 64 blue RGBA square made for this fixture.
const ICON: &[u8] = b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\
    \x00\x40\x00\x00\x00\x40\x08\x06\x00\x00\x00\xaa\x69\x71\xde\x00\x00\x00\
    \x65\x49\x44\x41\x54\x78\xda\xed\xd0\x41\x11\x00\x00\x04\x00\x30\x69\x44\
    \x93\x4b\x53\x72\x38\x7b\xac\xc0\x22\xab\xe7\xb3\x10\x20\x40\x80\x00\x01\
    \x02\x04\x08\x10\x20\x40\x80\x00\x01\x02\x04\x08\x10\x20\x40\x80\x00\x01\
    \x02\x04\x08\x10\x20\x40\x80\x00\x01\x02\x04\x08\x10\x20\x40\x80\x00\x01\
    \x02\x04\x08\x10\x20\x40\x80\x00\x01\x02\x04\x08\x10\x20\x40\x80\x00\x01\
    \x02\x04\x08\x10\x20\x40\x80\x00\x01\x02\xee\x5b\x65\xcf\xb1\xff\x8e\x1c\
    \x96\x07\x00\x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

#[test]
fn saving_the_v15_fixture_upgrades_to_the_current_format() {
    let dir = fixture_dir();
    let data = std::fs::read(dir.join("vault-v15.bin")).unwrap();
    let credentials = std::fs::read_to_string(dir.join("vault-v15.credentials.txt")).unwrap();
    let key = SecretKey::parse(
        credentials
            .lines()
            .find_map(|line| line.strip_prefix("secret_key = "))
            .unwrap(),
    )
    .unwrap();
    let open = |data| {
        Vault::open(
            data,
            Unlock::Password {
                password: PASSWORD,
                secret_key: &key,
            },
        )
        .unwrap()
    };
    let mut vault = open(&data);
    let saved = vault.to_bytes().unwrap();
    assert_eq!(&saved[8..10], &vault_core::FORMAT_VERSION.to_le_bytes());
    let updated = open(&saved);
    assert_eq!(updated.website_icon(WEBSITE), Some(ICON));
    assert_eq!(vault.summaries().unwrap(), updated.summaries().unwrap());
}

#[test]
fn reads_the_committed_v15_fixture() {
    let dir = fixture_dir();
    let bytes = std::fs::read(dir.join("vault-v15.bin")).unwrap();
    let credentials = std::fs::read_to_string(dir.join("vault-v15.credentials.txt")).unwrap();
    let key = credentials
        .lines()
        .find_map(|line| line.strip_prefix("secret_key = "))
        .unwrap();
    let key = SecretKey::parse(key).unwrap();
    assert_eq!(&bytes[8..10], &15u16.to_le_bytes());
    assert!(!bytes.windows(ICON.len()).any(|window| window == ICON));
    let vault = Vault::open(
        &bytes,
        Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap();
    assert_eq!(vault.revision(), 1);
    assert_eq!(vault.website_icon(WEBSITE), Some(ICON));
    assert_eq!(vault.item_ids().count(), 1);
}

#[test]
#[ignore = "writes the committed fixture"]
fn generate_fixture() {
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    assert!(vault.remember_website_icon(WEBSITE, ICON.to_vec()));
    vault
        .add_item(&ItemData::login(
            "Fixture login",
            "test",
            "fixture-password",
            "https://fixture-icon.example",
        ))
        .unwrap();
    let dir = fixture_dir();
    std::fs::write(dir.join("vault-v15.bin"), vault.to_bytes().unwrap()).unwrap();
    std::fs::write(
        dir.join("vault-v15.credentials.txt"),
        format!(
            "# Test credentials for vault-v15.bin (fixture only, not real secrets).\n\
         # password = see PASSWORD in tests/format_v15.rs\n\
         secret_key = {}\n",
            key.to_display_string().as_str()
        ),
    )
    .unwrap();
}
