//! Completed password analysis retained for this vault on this computer.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vault_core::{FormerKey, ItemId, Vault, health::ItemHealth, storage};
use vault_platform::paths;
use zeroize::Zeroizing;

const PURPOSE: &str = "health-cache-v1";

#[derive(Default, Deserialize, Serialize)]
struct Saved {
    report: Option<Report>,
    strengths: BTreeMap<ItemId, Measurement>,
}

#[derive(Deserialize, Serialize)]
struct Report {
    scope: [u8; 32],
    logins: Vec<ItemHealth>,
}

#[derive(PartialEq, Eq, Deserialize, Serialize)]
struct Measurement {
    stamp: [u8; 32],
    bits: i32,
}

fn path(vault: &Vault) -> Option<PathBuf> {
    Some(
        paths::app_dir()
            .ok()?
            .join(format!("health-{}.bin", vault.id_hex())),
    )
}

/// Reuse depends on the entire set of active password items. The stamps are hashes
/// of encrypted item records, independent of whether the item lock is open.
pub(super) fn scope(vault: &Vault, ids: &[ItemId]) -> Option<[u8; 32]> {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    let mut digest = Sha256::new();
    for id in ids {
        digest.update(vault.item_stamp(&id)?);
    }
    Some(digest.finalize().into())
}

pub(super) fn load(vault: &Vault, scope: [u8; 32]) -> Option<Vec<ItemHealth>> {
    let report = read(vault)?.report?;
    (report.scope == scope).then_some(report.logins)
}

pub(super) fn save(vault: &Vault, scope: [u8; 32], logins: Vec<ItemHealth>) -> anyhow::Result<()> {
    let mut saved = read(vault).unwrap_or_default();
    saved
        .strengths
        .retain(|id, _| vault.item_stamp(id).is_some());
    for login in &logins {
        if let Some(stamp) = vault.item_stamp(&login.id) {
            saved.strengths.insert(
                login.id,
                Measurement {
                    stamp,
                    bits: login.strength.bits as i32,
                },
            );
        }
    }
    saved.report = Some(Report { scope, logins });
    write(vault, &saved)
}

pub(super) fn strength(vault: &Vault, id: ItemId) -> Option<i32> {
    let stamp = vault.item_stamp(&id)?;
    let saved = read(vault)?;
    let measurement = saved.strengths.get(&id)?;
    (measurement.stamp == stamp).then_some(measurement.bits)
}

pub(super) fn remember_strength(vault: &Vault, id: ItemId, bits: i32) -> anyhow::Result<()> {
    let Some(stamp) = vault.item_stamp(&id) else {
        return Ok(());
    };
    let mut saved = read(vault).unwrap_or_default();
    let measurement = Measurement { stamp, bits };
    if saved.strengths.get(&id) == Some(&measurement) {
        return Ok(());
    }
    saved.strengths.insert(id, measurement);
    write(vault, &saved)
}

fn read(vault: &Vault) -> Option<Saved> {
    let sealed = std::fs::read(path(vault)?).ok()?;
    let plain = vault.open_local(PURPOSE, &sealed).ok()?;
    postcard::from_bytes(&plain).ok()
}

fn write(vault: &Vault, saved: &Saved) -> anyhow::Result<()> {
    let path = path(vault).ok_or_else(|| anyhow::anyhow!("no app folder"))?;
    let plain = Zeroizing::new(postcard::to_allocvec(saved)?);
    let sealed = vault.seal_local(PURPOSE, &plain)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    storage::write_atomic(&path, &sealed)?;
    Ok(())
}

pub(super) fn reseal(vault: &Vault, former: &FormerKey) {
    if let Some(path) = path(vault) {
        vault_platform::files::reseal(&path, vault, former, PURPOSE);
    }
}
