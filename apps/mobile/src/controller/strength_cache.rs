//! The last measured strengths of this phone's protected logins.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use vault_core::{ItemId, Vault, storage};
use zeroize::Zeroizing;

pub(super) const PURPOSE: &str = "item-strengths-v1";

#[derive(Deserialize, Serialize)]
struct Measurement {
    stamp: [u8; 32],
    bits: i32,
}

pub(super) fn path(folder: &Path, vault_id: &str) -> PathBuf {
    folder.join(format!("health-strength-{vault_id}.bin"))
}

fn read(file: &Path, vault: &Vault) -> Option<BTreeMap<String, Measurement>> {
    let sealed = std::fs::read(file).ok()?;
    let plain = vault.open_local(PURPOSE, &sealed).ok()?;
    serde_json::from_slice(&plain).ok()
}

pub(super) fn get(file: &Path, vault: &Vault, id: ItemId, stamp: [u8; 32]) -> Option<i32> {
    let entries = read(file, vault)?;
    let entry = entries.get(&id.to_hex())?;
    (entry.stamp == stamp).then_some(entry.bits)
}

pub(super) fn remember(file: &Path, vault: &Vault, id: ItemId, stamp: [u8; 32], bits: i32) {
    let mut entries = read(file, vault).unwrap_or_default();
    let id = id.to_hex();
    if entries
        .get(&id)
        .is_some_and(|entry| entry.stamp == stamp && entry.bits == bits)
    {
        return;
    }
    entries.retain(|id, _| ItemId::from_hex(id).is_some_and(|id| vault.item_stamp(&id).is_some()));
    entries.insert(id, Measurement { stamp, bits });
    let Ok(plain) = serde_json::to_vec(&entries).map(Zeroizing::new) else {
        return;
    };
    if let Ok(sealed) = vault.seal_local(PURPOSE, &plain) {
        let _ = storage::write_atomic(file, &sealed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{ItemData, KdfParams, SecretKey};

    #[test]
    fn the_saved_strength_belongs_to_one_encrypted_item_version() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("strength.bin");
        let key = SecretKey::generate().unwrap();
        let mut vault =
            Vault::create("test master", &key, None, KdfParams::minimum().unwrap()).unwrap();
        let login = ItemData::login("Test", "example", "test-first", "https://example.test");
        let id = vault.add_item(&login).unwrap();
        let stamp = vault.item_stamp(&id).unwrap();
        remember(&file, &vault, id, stamp, 42);
        assert_eq!(get(&file, &vault, id, stamp), Some(42));
        let mut updated = vault.get_item(&id).unwrap();
        updated.password = "test-second".into();
        vault.update_item(&id, &updated).unwrap();
        assert_eq!(get(&file, &vault, id, vault.item_stamp(&id).unwrap()), None);
    }
}
