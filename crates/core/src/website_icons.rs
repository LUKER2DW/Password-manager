//! Bounded website icon storage inside the sealed vault body (format v15).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// Entries are sorted by the digest of the platform's icon cache key. Keeping the lowest
/// digests at capacity makes bounded merges independent of the order that copies arrive in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WebsiteIcons(Vec<WebsiteIcon>);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct WebsiteIcon {
    key: [u8; 32],
    fetched_at: i64,
    png: Vec<u8>,
}

impl std::fmt::Debug for WebsiteIcon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebsiteIcon").finish_non_exhaustive()
    }
}

/// A vault stores up to 256 of these at 8 KiB each (at most 2 MiB of icon payloads).
pub const MAX_WEBSITE_ICON_BYTES: usize = 8 * 1024;
/// The maximum number of website icons in a vault.
pub const MAX_WEBSITE_ICONS: usize = 256;

fn digest(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

fn fits(png: &[u8]) -> bool {
    !png.is_empty() && png.len() <= MAX_WEBSITE_ICON_BYTES
}

impl WebsiteIcons {
    pub(crate) fn validate(&self) -> Result<()> {
        if self.0.len() > MAX_WEBSITE_ICONS
            || self.0.iter().any(|entry| !fits(&entry.png))
            || self.0.windows(2).any(|pair| pair[0].key >= pair[1].key)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    pub(crate) fn get(&self, key: &str) -> Option<&[u8]> {
        let index = self
            .0
            .binary_search_by_key(&digest(key), |entry| entry.key)
            .ok()?;
        Some(&self.0[index].png)
    }

    pub(crate) fn can_remember(&self, key: &str) -> bool {
        !key.is_empty()
            && self
                .0
                .binary_search_by_key(&digest(key), |entry| entry.key)
                .is_err_and(|index| index < MAX_WEBSITE_ICONS)
    }

    /// Local cache entries fill missing slots. They may have been downloaded before a
    /// newer version that arrived from a peer and must never overwrite it.
    pub(crate) fn remember(&mut self, key: &str, png: Vec<u8>) -> bool {
        if key.is_empty() || !fits(&png) {
            return false;
        }
        let key = digest(key);
        let Err(index) = self.0.binary_search_by_key(&key, |entry| entry.key) else {
            return false;
        };
        self.insert(
            index,
            WebsiteIcon {
                key,
                png,
                fetched_at: crate::item::unix_now(),
            },
        )
    }

    fn insert(&mut self, index: usize, icon: WebsiteIcon) -> bool {
        if index >= MAX_WEBSITE_ICONS {
            return false;
        }
        if self.0.len() == MAX_WEBSITE_ICONS {
            self.0.pop();
        }
        self.0.insert(index, icon);
        true
    }

    pub(crate) fn fold(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for incoming in &other.0 {
            match self
                .0
                .binary_search_by_key(&incoming.key, |entry| entry.key)
            {
                Ok(index) => {
                    let ours = &mut self.0[index];
                    if (incoming.fetched_at, &incoming.png) > (ours.fetched_at, &ours.png) {
                        *ours = incoming.clone();
                        changed = true;
                    }
                }
                Err(index) => changed |= self.insert(index, incoming.clone()),
            }
        }
        changed
    }
}
