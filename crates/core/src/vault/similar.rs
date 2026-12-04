//! Logins that look like one about to be saved: the same account on the same site, or the
//! same name with the same username. The apps ask before saving a new login like that, so
//! the vault doesn't fill up with copies of one account.

use crate::{ItemData, ItemId, ItemKind, app_address, site_lists};

use super::Vault;

/// What identifies a login's sites: each website's host (without `www.`) and each Android
/// app's address, in lowercase.
fn sites(item: &ItemData) -> Vec<String> {
    item.urls
        .iter()
        .filter_map(|url| {
            if app_address::is_app(url) {
                return Some(url.trim().to_lowercase());
            }
            let host = site_lists::host_of(url)?;
            Some(
                host.strip_prefix("www.")
                    .map_or(host.clone(), str::to_owned),
            )
        })
        .collect()
}

fn folded(text: &str) -> String {
    text.trim().to_lowercase()
}

impl Vault {
    /// The logins in use (not in the trash, archived or templates) that `item` would repeat:
    /// the same username (ignoring case and spaces around it) and a site in common, or, for
    /// a login with no site, the same name. `except` is left out (the login being edited).
    /// Empty for anything but a login. Only names and addresses are compared, never secrets,
    /// so logins behind the item lock count too.
    pub fn similar_logins(&self, item: &ItemData, except: Option<&ItemId>) -> Vec<ItemId> {
        if item.kind != ItemKind::Login {
            return Vec::new();
        }
        let user = folded(&item.username);
        let title = folded(&item.title);
        let mine = sites(item);
        self.item_ids()
            .filter(|id| Some(id) != except)
            .filter(|id| {
                let Ok(other) = self.get_item(id) else {
                    return false;
                };
                if other.kind != ItemKind::Login
                    || !other.is_active()
                    || folded(&other.username) != user
                {
                    return false;
                }
                let theirs = sites(&other);
                if mine.iter().any(|site| theirs.contains(site)) {
                    return true;
                }
                mine.is_empty() && !title.is_empty() && folded(&other.title) == title
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use crate::{ItemData, ItemKind, KdfParams, SecretKey, Vault};

    fn login(title: &str, user: &str, urls: &[&str]) -> ItemData {
        let mut item = ItemData::new(ItemKind::Login, title);
        item.username = user.into();
        item.password = "test password".into();
        item.urls = urls.iter().map(|u| (*u).to_owned()).collect();
        item
    }

    #[test]
    fn the_same_account_on_the_same_site_is_found() {
        let key = SecretKey::generate().unwrap();
        let mut vault = Vault::create(
            "test master password",
            &key,
            None,
            KdfParams::minimum().unwrap(),
        )
        .unwrap();
        let github = vault
            .add_item(&login("GitHub", "Test.User", &["https://github.com/login"]))
            .unwrap();
        let app = vault
            .add_item(&login(
                "Demo app",
                "test.user",
                &["androidapp://com.example.demo"],
            ))
            .unwrap();
        let note_like = vault.add_item(&login("Router", "admin", &[])).unwrap();
        let mut trashed = login("Old", "old.user", &["https://old.example.com"]);
        trashed.trashed_at = 1;
        vault.add_item(&trashed).unwrap();

        // The same site (another page, www., another case) and the same username.
        let same = login("GitHub work", " test.user ", &["https://www.GitHub.com/"]);
        assert_eq!(vault.similar_logins(&same, None), vec![github]);
        // Being edited: not its own copy.
        assert!(vault.similar_logins(&same, Some(&github)).is_empty());
        // Another account on that site, or the same account elsewhere: not alike.
        assert!(
            vault
                .similar_logins(
                    &login("GitHub", "someone.else", &["https://github.com"]),
                    None
                )
                .is_empty()
        );
        assert!(
            vault
                .similar_logins(&login("GitLab", "test.user", &["https://gitlab.com"]), None)
                .is_empty()
        );
        // An app's address counts as its site.
        let in_app = login("Demo", "TEST.USER", &["androidapp://com.example.demo"]);
        assert_eq!(vault.similar_logins(&in_app, None), vec![app]);
        // No site: the same name and username.
        assert_eq!(
            vault.similar_logins(&login("router", "Admin", &[]), None),
            vec![note_like]
        );
        // What is in the trash doesn't count, nor anything but a login.
        assert!(
            vault
                .similar_logins(
                    &login("Old", "old.user", &["https://old.example.com"]),
                    None
                )
                .is_empty()
        );
        let mut note = login("Router", "admin", &[]);
        note.kind = ItemKind::SecureNote;
        assert!(vault.similar_logins(&note, None).is_empty());
    }
}
