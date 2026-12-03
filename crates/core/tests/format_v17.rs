//! Known-answer fixture for format v17: the critical mark per item, last in the item layout, in
//! an item's earlier versions too and in the sealed secrets of an item behind the item lock (a
//! PIN). All credentials are test data.

use std::path::PathBuf;
use vault_core::{GuardCheck, ItemData, KdfParams, SecretKey, Unlock, Vault};

const PASSWORD: &str = "fixture password v17";
const GUARD_PIN: &str = "4821";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn open(data: &[u8]) -> Vault {
    let credentials =
        std::fs::read_to_string(fixture_dir().join("vault-v17.credentials.txt")).unwrap();
    let key = SecretKey::parse(
        credentials
            .lines()
            .find_map(|line| line.strip_prefix("secret_key = "))
            .unwrap(),
    )
    .unwrap();
    Vault::open(
        data,
        Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap()
}

fn item(vault: &Vault, title: &str) -> ItemData {
    vault
        .item_ids()
        .map(|id| vault.get_item(&id).unwrap())
        .find(|item| item.title == title)
        .unwrap()
}

#[test]
fn reads_the_committed_v17_fixture() {
    let data = std::fs::read(fixture_dir().join("vault-v17.bin")).unwrap();
    assert_eq!(&data[8..10], &17u16.to_le_bytes());
    let mut vault = open(&data);
    let mail = item(&vault, "Mail");
    assert!(mail.critical && mail.is_critical());
    assert_eq!(mail.username, "changed username");
    assert_eq!(mail.versions.len(), 2);
    assert!(mail.versions.iter().all(|version| version.item.critical));
    let forum = item(&vault, "Forum");
    assert!(!forum.critical && !forum.is_critical());
    // Behind the item lock: the mark shows while locked, the versions come with the secrets.
    let locked = item(&vault, "Locked mail");
    assert!(locked.is_locked() && locked.critical);
    assert!(locked.versions.is_empty());
    assert!(vault.unlock_secrets(GUARD_PIN).unwrap());
    let opened = item(&vault, "Locked mail");
    assert_eq!(opened.password, "locked-password");
    assert_eq!(opened.versions.len(), 1);
    assert!(opened.versions[0].item.critical);
    let summary = vault
        .summaries()
        .unwrap()
        .into_iter()
        .find(|summary| summary.title == "Mail")
        .unwrap();
    assert!(summary.critical);
}

/// A bank's login is critical whatever its mark says; so is a bank account.
#[test]
fn a_banks_login_is_always_critical() {
    let bank = ItemData::login("Itaú", "me", "pw", "https://www.itau.com.br/login");
    assert!(!bank.critical && bank.is_critical());
    let under = ItemData::login("Caixa", "me", "pw", "https://internetbanking.caixa.gov.br");
    assert!(under.is_critical());
    let lookalike = ItemData::login("Not a bank", "me", "pw", "https://notitau.com.br");
    assert!(!lookalike.is_critical());
    let elsewhere = ItemData::login(
        "Bank in a path",
        "me",
        "pw",
        "https://x.example/itau.com.br",
    );
    assert!(!elsewhere.is_critical());
    let account = vault_core::bank::new("My account", true);
    assert!(account.is_critical());
}

#[test]
#[ignore = "writes the committed fixture"]
fn generate_fixture() {
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut mail = ItemData::login("Mail", "test", "fixture-password", "https://mail.example");
    mail.critical = true;
    let id = vault.add_item(&mail).unwrap();
    mail = vault.get_item(&id).unwrap();
    mail.username = "changed username".into();
    vault.update_item(&id, &mail).unwrap();
    mail = vault.get_item(&id).unwrap();
    mail.notes = "a fixture note".into();
    vault.update_item(&id, &mail).unwrap();
    vault
        .add_item(&ItemData::login(
            "Forum",
            "test",
            "forum-password",
            "https://forum.example",
        ))
        .unwrap();
    let mut locked = ItemData::login(
        "Locked mail",
        "test",
        "earlier-password",
        "https://locked.example",
    );
    locked.critical = true;
    locked.reprompt = true;
    let id = vault.add_item(&locked).unwrap();
    locked = vault.get_item(&id).unwrap();
    locked.password = "locked-password".into();
    vault.update_item(&id, &locked).unwrap();
    vault
        .set_item_guard(false, GuardCheck::Pin, Some(GUARD_PIN), Some(PASSWORD))
        .unwrap();
    vault.lock_secrets();
    let dir = fixture_dir();
    std::fs::write(dir.join("vault-v17.bin"), vault.to_bytes().unwrap()).unwrap();
    std::fs::write(
        dir.join("vault-v17.credentials.txt"),
        format!(
            "# Test credentials for vault-v17.bin (fixture only, not real secrets).\n# password = see PASSWORD in tests/format_v17.rs, item lock PIN = GUARD_PIN\nsecret_key = {}\n",
            key.to_display_string().as_str(),
        ),
    )
    .unwrap();
}

#[test]
fn v17_defaults_to_the_existing_secret_lock_and_upgrades_on_save() {
    let mut vault = open(&std::fs::read(fixture_dir().join("vault-v17.bin")).unwrap());
    assert!(!vault.settings().lock_every_item);
    let bytes = vault.to_bytes().unwrap();
    assert_eq!(
        u16::from_le_bytes([bytes[8], bytes[9]]),
        vault_core::FORMAT_VERSION
    );
}
