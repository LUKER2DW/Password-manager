//! Per-vault browser connections and their copy for the locked vault.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use vault_browser::pairing::PairingKey;
use vault_core::{Vault, storage};
use vault_platform::{dpapi, paths};
use zeroize::Zeroizing;

const PURPOSE: &str = "browser-pairing";
pub(super) const MAX_CONNECTIONS: usize = 16;
const MAGIC: &[u8; 4] = b"VBP1";
const HEADER: usize = 36;
const RECORD: usize = 33;
const MAX_FILE: u64 = 16 * 1024;

/// The advertised name is a label for the person, never proof of the browser's identity.
const BROWSERS: &[&str] = &["", "Chrome", "Edge", "Firefox", "Brave", "Opera", "Vivaldi"];

#[derive(Clone, Debug)]
pub(in crate::controller) struct Connection {
    pub(super) key: PairingKey,
    browser: u8,
}

impl Connection {
    pub(super) fn new(key: PairingKey, hint: Option<&str>) -> Self {
        let browser = BROWSERS
            .iter()
            .position(|name| hint.is_some_and(|hint| hint == name.to_ascii_lowercase()))
            .unwrap_or(0) as u8;
        Self { key, browser }
    }

    pub(in crate::controller) fn id(&self) -> [u8; 8] {
        self.key.id()
    }

    pub(in crate::controller) fn name(&self) -> &'static str {
        BROWSERS[usize::from(self.browser)]
    }
}

fn path(id: &str) -> Option<PathBuf> {
    Some(
        paths::app_dir()
            .ok()?
            .join(format!("browser-pairing-{id}.bin")),
    )
}

fn locked_path(id: &str) -> Option<PathBuf> {
    Some(
        vault_platform::install_mode::this_pc_dir()
            .ok()?
            .join(format!("browser-pairing-{id}.dpapi")),
    )
}

/// Key renewal changes the vault-sealed file only. The Windows user's copy stays usable.
pub(super) fn reseal(vault: &Vault, former: &vault_core::FormerKey) {
    if let Some(path) = path(&vault.id_hex()) {
        vault_platform::files::reseal(&path, vault, former, PURPOSE);
    }
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn decode(id: &str, bytes: &[u8]) -> Option<Vec<Connection>> {
    // The original file held just the key. Its pairing ID must stay the same.
    if let Some(key) = PairingKey::from_bytes(bytes) {
        return Some(vec![Connection::new(key, None)]);
    }
    let records = bytes.strip_prefix(MAGIC)?.strip_prefix(id.as_bytes())?;
    if records.len() % RECORD != 0 || records.len() > MAX_CONNECTIONS * RECORD {
        return None;
    }
    let mut result: Vec<Connection> = Vec::with_capacity(records.len() / RECORD);
    for record in records.as_chunks::<RECORD>().0 {
        let browser = record[0];
        if usize::from(browser) >= BROWSERS.len() {
            return None;
        }
        let key = PairingKey::from_bytes(&record[1..])?;
        if result.iter().any(|connection| connection.id() == key.id()) {
            return None;
        }
        result.push(Connection { key, browser });
    }
    Some(result)
}

fn encode(id: &str, connections: &[Connection]) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(HEADER + RECORD * connections.len()));
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(id.as_bytes());
    for connection in connections {
        bytes.push(connection.browser);
        bytes.extend_from_slice(connection.key.as_bytes());
    }
    bytes
}

/// The vault-sealed list is authoritative. A malformed file must not be replaced by pairing.
pub(super) fn load(vault: &Vault) -> Option<Vec<Connection>> {
    let id = vault.id_hex();
    let file = match read(&path(&id)?) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    let plain = vault.open_local(PURPOSE, &file).ok()?;
    decode(&id, &plain)
}

pub(super) fn load_locked(id: &str) -> Option<Vec<Connection>> {
    let file = read(&locked_path(id)?).ok()?;
    decode(id, &dpapi::unprotect(&file)?)
}

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Repair the locked copy after an unlock, including migration from a single raw key.
pub(super) fn refresh_locked(id: &str, connections: &[Connection]) {
    let Some(path) = locked_path(id) else { return };
    let plain = encode(id, connections);
    if read(&path)
        .ok()
        .and_then(|file| dpapi::unprotect(&file))
        .is_some_and(|current| current.as_slice() == plain.as_slice())
    {
        return;
    }
    if remove(&storage::backup_path(&path)).is_err() || remove(&path).is_err() {
        return;
    }
    if !connections.is_empty()
        && let Some(sealed) = dpapi::protect(&plain)
    {
        let _ = fs::create_dir_all(path.parent().expect("pairing folder"));
        let _ = storage::write_atomic(&path, &sealed);
    }
}

/// Revoke the locked copy first. A crash or a failed DPAPI write can suspend locked access
/// until the next unlock, but cannot resurrect a connection removed from the vault copy.
pub(super) fn save(vault: &Vault, connections: &[Connection]) -> Option<()> {
    let id = vault.id_hex();
    let path = path(&id)?;
    let locked = locked_path(&id)?;
    let sealed = vault.seal_local(PURPOSE, &encode(&id, connections)).ok()?;
    fs::create_dir_all(path.parent()?).ok()?;
    remove(&storage::backup_path(&locked)).ok()?;
    remove(&locked).ok()?;
    storage::write_atomic(&path, &sealed).ok()?;
    let _ = remove(&storage::backup_path(&path));
    refresh_locked(&id, connections);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: &str = "12121212121212121212121212121212";

    #[test]
    fn migrates_the_legacy_key_and_refuses_copies_for_another_vault() {
        let legacy = decode(VAULT, &[7; 32]).unwrap().pop().unwrap();
        let edge = Connection::new(PairingKey::from_bytes(&[8; 32]).unwrap(), Some("edge"));
        let encoded = encode(VAULT, &[legacy.clone(), edge.clone()]);
        let read = decode(VAULT, &encoded).unwrap();
        assert_eq!((read[0].id(), read[0].name()), (legacy.id(), ""));
        assert_eq!((read[1].id(), read[1].name()), (edge.id(), "Edge"));
        assert!(decode("99999999999999999999999999999999", &encoded).is_none());
        assert!(decode(VAULT, &encoded[..encoded.len() - 1]).is_none());
        assert!(decode(VAULT, &encode(VAULT, &[legacy.clone(), legacy])).is_none());
    }
}
