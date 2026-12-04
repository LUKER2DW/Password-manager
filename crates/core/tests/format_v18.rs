//! An independent fixture for the v18 whole-item access setting.
use vault_core::{
    ItemData, KdfParams, SecretKey, Unlock, Vault, storage,
    sync::{DeviceId, SeenRevisions},
};

const PASSWORD: &str = "format v18 test password";

fn fixture() -> (&'static [u8], SecretKey) {
    let bytes = include_bytes!("fixtures/vault-v18.bin");
    let key = SecretKey::parse(
        std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/vault-v18.credentials.txt"
        ))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("secret_key = "))
        .unwrap(),
    )
    .unwrap();
    (bytes, key)
}

#[test]
fn reads_the_committed_v18_fixture() {
    let (bytes, key) = fixture();
    assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), 18);
    let vault = Vault::open(
        bytes,
        Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap();
    assert!(vault.settings().lock_every_item);
    assert!(vault.guards(&ItemData::login(
        "Demo",
        "demo",
        "demo",
        "https://example.test"
    )));
}

#[test]
fn an_existing_v18_vault_can_be_saved_reopened_and_synced() {
    let (fixture, key) = fixture();
    let open = |bytes: &[u8]| {
        Vault::open(
            bytes,
            Unlock::Password {
                password: PASSWORD,
                secret_key: &key,
            },
        )
        .unwrap()
    };
    let mut desktop = open(fixture);
    let mut phone = open(fixture);
    desktop.set_device(DeviceId::from_bytes([1; 16]));
    phone.set_device(DeviceId::from_bytes([2; 16]));
    let desktop_id = desktop
        .add_item(&ItemData::login(
            "Desktop test",
            "demo",
            "desktop test password",
            "",
        ))
        .unwrap();
    let phone_id = phone
        .add_item(&ItemData::login(
            "Phone test",
            "demo",
            "phone test password",
            "",
        ))
        .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    std::fs::write(&path, fixture).unwrap();
    let saved = desktop.to_bytes().unwrap();
    storage::write_vault(
        &path,
        &saved,
        &desktop,
        Some(&storage::fingerprint(fixture)),
    )
    .unwrap();
    let snapshot = dir.path().join("test.v18.vault");
    if vault_core::FORMAT_VERSION > 18 {
        assert_eq!(storage::read(&snapshot).unwrap(), fixture);
    } else {
        assert!(!snapshot.exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }
    let mut reopened = open(&storage::read(&path).unwrap());

    let mut desktop_seen = SeenRevisions::new();
    let mut phone_seen = SeenRevisions::new();
    reopened
        .merge(&phone.to_bytes().unwrap(), &mut desktop_seen)
        .unwrap();
    phone
        .merge(&reopened.to_bytes().unwrap(), &mut phone_seen)
        .unwrap();
    for vault in [&reopened, &phone] {
        assert!(vault.settings().lock_every_item);
        assert_eq!(
            vault.get_item(&desktop_id).unwrap().password,
            "desktop test password"
        );
        assert_eq!(
            vault.get_item(&phone_id).unwrap().password,
            "phone test password"
        );
    }
}

#[test]
#[ignore = "writes the committed fixture"]
fn generate_fixture() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut settings = vault.settings().clone();
    settings.lock_every_item = true;
    vault.set_settings(settings).unwrap();
    std::fs::write(dir.join("vault-v18.bin"), vault.to_bytes().unwrap()).unwrap();
    std::fs::write(
        dir.join("vault-v18.credentials.txt"),
        format!(
            "# Test credentials for the v18 fixture only.\nsecret_key = {}\n",
            key.to_display_string().as_str()
        ),
    )
    .unwrap();
}

#[test]
fn locked_display_hints_follow_the_exact_item_record() {
    use vault_core::{CustomField, GuardCheck};
    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(PASSWORD, &key, None, KdfParams::minimum().unwrap()).unwrap();
    let mut item = ItemData::login("Demo", "demo", "αβγδεζ", "https://example.test");
    item.totp = "otpauth://totp/demo?secret=JBSWY3DPEHPK3PXP&period=45".into();
    item.custom_fields.push(CustomField {
        name: "CVV".into(),
        value: "123".into(),
        sensitive: true,
    });
    let id = vault.add_item(&item).unwrap();
    vault
        .set_item_guard(true, GuardCheck::Pin, Some("4821"), Some(PASSWORD))
        .unwrap();
    vault.lock_secrets();
    let bytes = vault.to_bytes().unwrap();
    let opened = Vault::open(
        &bytes,
        Unlock::Password {
            password: PASSWORD,
            secret_key: &key,
        },
    )
    .unwrap();
    let hints = opened.display_hints(&id).unwrap();
    assert_eq!(
        (hints.password_length, hints.field_length(0), hints.period),
        (6, Some(3), Some(45))
    );
    let closed = opened.get_item(&id).unwrap();
    assert!(closed.is_locked() && closed.password.is_empty() && closed.totp.is_empty());
}
