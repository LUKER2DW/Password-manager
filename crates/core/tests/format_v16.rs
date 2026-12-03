//! Known-answer fixture with field clocks. All credentials are test data.

use std::path::PathBuf;
use vault_core::{ItemData, KdfParams, SecretKey, Unlock, Vault};

const PASSWORD: &str = "fixture password v16";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

#[test]
fn reads_the_committed_v16_fixture() {
    let dir = fixture_dir();
    let data = std::fs::read(dir.join("vault-v16.bin")).unwrap();
    let credentials = std::fs::read_to_string(dir.join("vault-v16.credentials.txt")).unwrap();
    let key = SecretKey::parse(
        credentials
            .lines()
            .find_map(|line| line.strip_prefix("secret_key = "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(&data[8..10], &16u16.to_le_bytes());
    let vault = Vault::open(
        &data,
        Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap();
    let id = vault.item_ids().next().unwrap();
    let item = vault.get_item(&id).unwrap();
    assert_eq!(item.username, "changed username");
    assert_eq!(item.notes, "a fixture note");
    assert_eq!(item.versions.len(), 2);
}

/// Format v17 added the critical mark to the item layout: a v16 file's items are read in their
/// layout, none critical, their versions kept, and saved in the current format.
#[test]
fn saving_the_v16_fixture_upgrades_its_items_to_the_current_format() {
    let dir = fixture_dir();
    let data = std::fs::read(dir.join("vault-v16.bin")).unwrap();
    let credentials = std::fs::read_to_string(dir.join("vault-v16.credentials.txt")).unwrap();
    let key = SecretKey::parse(
        credentials
            .lines()
            .find_map(|line| line.strip_prefix("secret_key = "))
            .unwrap(),
    )
    .unwrap();
    let open = |data: &[u8]| {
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
    let reopened = open(&saved);
    let id = reopened.item_ids().next().unwrap();
    let item = reopened.get_item(&id).unwrap();
    assert!(!item.critical);
    assert_eq!(item.username, "changed username");
    assert_eq!(item.versions.len(), 2);
    assert!(item.versions.iter().all(|version| !version.item.critical));
    assert_eq!(vault.summaries().unwrap(), reopened.summaries().unwrap());
}

#[test]
#[ignore = "writes the committed fixture"]
fn generate_fixture() {
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut item = ItemData::login(
        "Fixture item",
        "test",
        "fixture-password",
        "https://fixture.example",
    );
    let id = vault.add_item(&item).unwrap();
    item = vault.get_item(&id).unwrap();
    item.username = "changed username".into();
    vault.update_item(&id, &item).unwrap();
    item = vault.get_item(&id).unwrap();
    item.notes = "a fixture note".into();
    vault.update_item(&id, &item).unwrap();
    let dir = fixture_dir();
    std::fs::write(dir.join("vault-v16.bin"), vault.to_bytes().unwrap()).unwrap();
    std::fs::write(
        dir.join("vault-v16.credentials.txt"),
        format!(
            "# Test credentials for vault-v16.bin (fixture only, not real secrets).\n# password = see PASSWORD in tests/format_v16.rs\nsecret_key = {}\n",
            key.to_display_string().as_str(),
        ),
    ).unwrap();
}
