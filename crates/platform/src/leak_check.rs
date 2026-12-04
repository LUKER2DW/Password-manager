//! The leak check: whether passwords appear in known breaches, asked of the "Have I Been Pwned"
//! range API without telling it the passwords (k-anonymity, `vault_core::health::BreachQuery`).
//!
//! Only the first 5 hex characters of each password's SHA-1 leave the device, once per
//! distinct prefix; the service answers with every suffix it knows in that range, padded so
//! that the answer's size doesn't tell which prefix was asked. It runs only when the person
//! asks for it (AGENTS.md §4.1, rule 5), and only over HTTPS: on a tap, or every day with the
//! leak watch turned on ([`Watch`]).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use vault_core::{ItemId, ItemKind, Vault, health::BreachQuery};
use zeroize::Zeroizing;

const BREACH_API: &str = "https://api.pwnedpasswords.com/range/";

/// How many times each password appears in the breaches, in the order of `queries`. Blocks:
/// call it off the UI thread. One request per distinct prefix.
pub fn lookup<K: Copy>(queries: &[(K, BreachQuery)]) -> Result<Vec<(K, u64)>, String> {
    lookup_with_progress(queries, |_, _| {})
}

/// [`lookup`], telling `progress(done, total)` after each password is checked (the passwords,
/// not the requests: two passwords may share a prefix).
pub fn lookup_with_progress<K: Copy>(
    queries: &[(K, BreachQuery)],
    mut progress: impl FnMut(usize, usize),
) -> Result<Vec<(K, u64)>, String> {
    let mut out = Vec::with_capacity(queries.len());
    lookup_each(queries, |key, count| {
        out.push((key, count));
        progress(out.len(), queries.len());
    })?;
    Ok(out)
}

fn lookup_each<K: Copy>(
    queries: &[(K, BreachQuery)],
    mut found: impl FnMut(K, u64),
) -> Result<(), String> {
    let agent = agent();
    let mut remaining = HashMap::new();
    for (_, query) in queries {
        *remaining.entry(query.prefix()).or_insert(0usize) += 1;
    }
    let mut answers = HashMap::new();
    for (key, query) in queries {
        let prefix = query.prefix();
        let answer = match answers.entry(prefix) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(range_with(&agent, prefix)?)
            }
        };
        found(*key, query.count_in(answer));
        // A large vault usually has a different range for almost every password. Release
        // each padded response as soon as the last password sharing its range is checked.
        if let Some(left) = remaining.get_mut(prefix) {
            *left -= 1;
            if *left == 0 {
                answers.remove(prefix);
            }
        }
    }
    Ok(())
}

/// The breach service's answer for one prefix (`BreachQuery::prefix`, 5 hex characters): every
/// suffix it knows in that range, padded. Blocks: call it off the UI thread. A prefix that isn't
/// 5 hex characters is refused before anything is sent.
pub fn range(prefix: &str) -> Result<String, String> {
    if prefix.len() != 5 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not a prefix".into());
    }
    range_with(&agent(), prefix)
}

fn agent() -> ureq::Agent {
    // No redirects: the prefixes go to the breach service and nowhere it might point at.
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .user_agent("vault-password-manager")
        .build()
        .into()
}

fn range_with(agent: &ureq::Agent, prefix: &str) -> Result<String, String> {
    let mut response = agent
        .get(format!("{BREACH_API}{prefix}"))
        // Padding makes every answer about the same size, so the traffic doesn't reveal which
        // prefix was asked for.
        .header("Add-Padding", "true")
        .call()
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("the breach service answered {}", response.status()));
    }
    response
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_string()
        .map_err(|e| e.to_string())
}

/// [`lookup`] for one password.
pub fn count(password: &str) -> Result<u64, String> {
    lookup(&[((), BreachQuery::new(password))]).map(|found| found[0].1)
}

/// How often the leak watch asks again: the breach service adds new leaks all the time.
pub const WATCH_EVERY: i64 = 24 * 60 * 60;

/// What the leak watch's memory is sealed for (`Vault::seal_local`).
pub const WATCH_PURPOSE: &str = "leak-watch";

/// Results for the exact encrypted revisions checked on this device. Separate timestamps let
/// a newly added login be checked without renewing the other entries' lifetimes.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Watch {
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    stamp: [u8; 32],
    count: u64,
    checked_at: i64,
}

#[derive(Default)]
pub struct Scan {
    queries: Vec<(usize, BreachQuery)>,
    items: Vec<(ItemId, [u8; 32])>,
    pub skipped: usize,
}

impl std::fmt::Debug for Scan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scan")
            .field("queries", &self.len())
            .field("skipped", &self.skipped)
            .finish_non_exhaustive()
    }
}

pub type Batch = fn(&[(usize, BreachQuery)]) -> Result<Vec<(usize, u64)>, String>;

#[derive(Debug)]
pub struct Answers {
    found: Vec<(ItemId, [u8; 32], u64)>,
    pub error: Option<String>,
    pub skipped: usize,
}

impl Answers {
    pub fn positive(&self) -> usize {
        self.found.iter().filter(|(_, _, count)| *count > 0).count()
    }
}

impl Scan {
    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn run(self, batch: Option<Batch>, mut progress: impl FnMut(usize)) -> Answers {
        let mut found = Vec::with_capacity(self.len());
        let mut answered = |index: usize, count| {
            if let Some(&(id, stamp)) = self.items.get(index) {
                found.push((id, stamp, count));
                progress(found.len());
            }
        };
        let result = match batch {
            Some(lookup) => lookup(&self.queries).map(|counts| {
                for (index, count) in counts {
                    answered(index, count);
                }
            }),
            None => lookup_each(&self.queries, answered),
        };
        Answers {
            found,
            error: result.err(),
            skipped: self.skipped,
        }
    }
}

impl Watch {
    /// Read the sealed device cache, including the older watch's id/prefix results.
    pub fn open(vault: &Vault, sealed: &[u8]) -> Self {
        let Ok(plain) = vault.open_local(WATCH_PURPOSE, sealed) else {
            return Self::default();
        };
        if let Ok(watch) = serde_json::from_slice(&plain) {
            return watch;
        }
        #[derive(Deserialize)]
        struct Legacy {
            checked_at: i64,
            counts: BTreeMap<String, u64>,
        }
        let mut watch = Self::default();
        if let Ok(old) = serde_json::from_slice::<Legacy>(&plain) {
            for (key, count) in old.counts {
                let Some((id, prefix)) = key.split_once(':') else {
                    continue;
                };
                let Some(item_id) = ItemId::from_hex(id) else {
                    continue;
                };
                let Ok(item) = vault.get_item(&item_id) else {
                    continue;
                };
                if item.kind == ItemKind::Login
                    && item.is_active()
                    && !item.password.is_empty()
                    && item.updated_at < old.checked_at
                    && BreachQuery::new(&item.password).prefix() == prefix
                    && let Some(stamp) = vault.item_stamp(&item_id)
                {
                    watch.entries.insert(
                        id.to_owned(),
                        Entry {
                            stamp,
                            count,
                            checked_at: old.checked_at,
                        },
                    );
                }
            }
        }
        watch
    }

    pub fn load(vault: &Vault, path: &std::path::Path) -> Self {
        std::fs::read(path)
            .ok()
            .map(|bytes| Self::open(vault, &bytes))
            .unwrap_or_default()
    }

    pub fn save(&self, vault: &Vault, path: &std::path::Path) -> vault_core::Result<()> {
        let plain =
            Zeroizing::new(serde_json::to_vec(self).map_err(|_| vault_core::Error::Malformed)?);
        let sealed = vault.seal_local(WATCH_PURPOSE, &plain)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        vault_core::storage::write_atomic(path, &sealed)
    }

    /// Drop results invalidated by edits, sync or removal, even while the item lock is closed.
    pub fn retain_current(&mut self, vault: &Vault) {
        self.entries.retain(|id, entry| {
            ItemId::from_hex(id).and_then(|id| vault.item_stamp(&id)) == Some(entry.stamp)
        });
    }

    pub fn counts(&self) -> impl Iterator<Item = (ItemId, u64)> + '_ {
        self.entries
            .iter()
            .filter_map(|(id, e)| Some((ItemId::from_hex(id)?, e.count)))
    }

    pub fn last_update(&self) -> Option<i64> {
        self.entries.values().map(|e| e.checked_at).max()
    }

    /// Automatic updates ask only for missing or expired entries. An explicit check may
    /// include guarded passwords after the controller has verified the person.
    pub fn scan(&self, vault: &Vault, include_guarded: bool, force: bool, now: i64) -> Scan {
        let mut scan = Scan::default();
        for id in vault.item_ids() {
            let Some(stamp) = vault.item_stamp(&id) else {
                continue;
            };
            if !force
                && self.entries.get(&id.to_hex()).is_some_and(|e| {
                    e.stamp == stamp && (0..WATCH_EVERY).contains(&now.saturating_sub(e.checked_at))
                })
            {
                continue;
            }
            let Ok(item) = vault.get_item(&id) else {
                continue;
            };
            if item.kind != ItemKind::Login || !item.is_active() {
                continue;
            }
            if item.is_locked() || (!include_guarded && vault.guards(&item)) {
                scan.skipped += 1;
                continue;
            }
            if item.password.is_empty() {
                continue;
            }
            scan.queries
                .push((scan.items.len(), BreachQuery::new(&item.password)));
            scan.items.push((id, stamp));
        }
        scan
    }

    /// Merge only answers still belonging to the vault. A skipped item or a failed request
    /// keeps its previous result and timestamp.
    pub fn record(&mut self, vault: &Vault, answers: &Answers, now: i64) -> usize {
        self.retain_current(vault);
        let mut newly = 0;
        for &(id, stamp, count) in &answers.found {
            if vault.item_stamp(&id) != Some(stamp) {
                continue;
            }
            let old = self.entries.insert(
                id.to_hex(),
                Entry {
                    stamp,
                    count,
                    checked_at: now,
                },
            );
            newly += usize::from(count > old.map_or(0, |entry| entry.count));
        }
        newly
    }
}

/// The leak watch's memory for one vault on this device: when it last asked, and how often each
/// login's password was found then. Keys are `<item id>:<prefix>` (the 5 hex characters the
/// check sends), so a password changed since starts afresh. Kept sealed with a vault subkey
/// (`Vault::seal_local`): without the vault key it says nothing.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyWatch {
    pub checked_at: i64,
    pub counts: BTreeMap<String, u64>,
}

impl LegacyWatch {
    /// The key a login's count is kept under.
    pub fn key(item_id: &str, query: &BreachQuery) -> String {
        format!("{item_id}:{}", query.prefix())
    }

    /// What [`LegacyWatch::seal`] kept, or a fresh watch when it doesn't open (another vault's, or
    /// damaged).
    pub fn open(vault: &Vault, sealed: &[u8]) -> Self {
        vault
            .open_local(WATCH_PURPOSE, sealed)
            .ok()
            .and_then(|plain| serde_json::from_slice(&plain).ok())
            .unwrap_or_default()
    }

    pub fn seal(&self, vault: &Vault) -> Option<Vec<u8>> {
        let plain = Zeroizing::new(serde_json::to_vec(self).ok()?);
        vault.seal_local(WATCH_PURPOSE, &plain).ok()
    }

    /// Never checked yet, or a day has passed since the last check (a clock set back counts
    /// as due too, so a wrong date never stops the watch).
    pub fn due(&self, now: i64) -> bool {
        self.checked_at == 0
            || now < self.checked_at
            || now.saturating_sub(self.checked_at) >= WATCH_EVERY
    }

    /// Folds in a fresh check of every login (`key`, times found): returns the keys found in
    /// more breaches than last time (every one found, the first time). Logins gone since are
    /// forgotten.
    pub fn record(&mut self, found: &[(String, u64)], now: i64) -> Vec<String> {
        let mut newly = Vec::new();
        let mut counts = BTreeMap::new();
        for (key, count) in found {
            if *count > self.counts.get(key).copied().unwrap_or(0) {
                newly.push(key.clone());
            }
            counts.insert(key.clone(), *count);
        }
        self.counts = counts;
        self.checked_at = now;
        newly
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::{ItemData, KdfParams, SecretKey};

    fn vault() -> Vault {
        Vault::create(
            "test",
            &SecretKey::generate().unwrap(),
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap()
    }

    fn answer(scan: Scan, count: u64) -> Answers {
        Answers {
            found: scan
                .items
                .into_iter()
                .map(|(id, stamp)| (id, stamp, count))
                .collect(),
            skipped: scan.skipped,
            error: None,
        }
    }

    #[test]
    fn cached_answers_survive_partial_checks_and_follow_the_item_revision() {
        let mut v = vault();
        let mut cache = Watch::default();
        let mut item = ItemData::login("First", "test", "password for testing", "");
        let first = v.add_item(&item).unwrap();
        let answers = answer(cache.scan(&v, false, false, 100), 7);
        assert_eq!(cache.record(&v, &answers, 100), 1);
        assert_eq!(cache.record(&v, &answers, 100), 0);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        cache.save(&v, &path).unwrap();
        let mut cache = Watch::load(&v, &path);
        assert_eq!(cache.counts().collect::<Vec<_>>(), [(first, 7)]);
        assert!(Watch::load(&vault(), &path).last_update().is_none());
        assert!(cache.scan(&v, false, false, 101).is_empty());
        assert_eq!(cache.scan(&v, false, true, 101).len(), 1);
        assert_eq!(cache.scan(&v, false, false, 99).len(), 1);

        let second = v.add_item(&item).unwrap();
        let missing = cache.scan(&v, false, false, 150);
        assert_eq!(
            missing.items.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [second]
        );
        cache.record(&v, &answer(missing, 0), 150);
        let due = cache.scan(&v, false, false, 100 + WATCH_EVERY);
        assert_eq!(due.len(), 1, "the second result has its own lifetime");
        let failure = due.run(Some(|_| Err("offline".into())), |_| unreachable!());
        cache.record(&v, &failure, 100 + WATCH_EVERY);
        assert_eq!(cache.counts().count(), 2);
        assert_eq!(cache.last_update(), Some(150));
        let in_flight = answer(cache.scan(&v, false, true, 200), 8);
        item.password = "replacement for testing".into();
        v.update_item(&first, &item).unwrap();
        v.trash_item(&second).unwrap();
        cache.record(&v, &in_flight, 200);
        assert!(cache.last_update().is_none());
        assert_eq!(cache.scan(&v, false, false, 201).len(), 1);
    }

    #[test]
    fn a_large_fresh_cache_only_checks_the_new_login() {
        let mut v = vault();
        let mut cache = Watch::default();
        for i in 0..500 {
            let item = ItemData::login("Test login", "", &format!("fixture-{i}"), "");
            v.add_item(&item).unwrap();
        }
        let initial = cache.scan(&v, false, false, 100);
        assert_eq!(initial.len(), 500);
        cache.record(&v, &answer(initial, 0), 100);
        assert!(cache.scan(&v, false, false, 101).is_empty());
        let added = v
            .add_item(&ItemData::login("New", "", "test-new", ""))
            .unwrap();
        let next = cache.scan(&v, false, false, 102);
        assert_eq!(next.items.len(), 1);
        assert_eq!(next.items[0].0, added);
        assert_eq!(
            cache.counts().count(),
            500,
            "saved results remain available during the refresh"
        );
    }

    #[test]
    fn reads_an_older_sealed_watch_for_unchanged_logins() {
        let mut v = vault();
        let item = ItemData::login("Legacy", "test", "password for testing", "");
        let id = v.add_item(&item).unwrap();
        let key = format!(
            "{}:{}",
            id.to_hex(),
            BreachQuery::new(&item.password).prefix()
        );
        let old = serde_json::json!({"checked_at": item.updated_at + 10, "counts": {key: 9}});
        let sealed = v
            .seal_local(WATCH_PURPOSE, &serde_json::to_vec(&old).unwrap())
            .unwrap();
        assert_eq!(
            Watch::open(&v, &sealed).counts().collect::<Vec<_>>(),
            [(id, 9)]
        );
        assert!(Watch::open(&v, b"damaged").last_update().is_none());
    }
}
