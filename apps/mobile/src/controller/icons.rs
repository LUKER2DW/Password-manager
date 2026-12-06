//! Website icons on the phone, when turned on in Settings: the desktop's fetcher and cache
//! (`vault_platform::website_icons`, where its privacy model is written down). Each saved
//! site is asked directly if its icon isn't in the vault or the phone's sealed local cache.
//! In a browser (the web preview) there are none.

use slint::Image;

use super::Controller;

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::{
        collections::{BTreeMap, HashMap},
        path::PathBuf,
        sync::Arc,
    };

    use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
    use vault_core::storage;
    use vault_platform::website_icons::{self as icons, Fetched, IconCache, IconSource};

    use super::super::{CURRENT, Controller};

    #[derive(Debug, Default)]
    pub(in crate::controller) struct Icons {
        cache: IconCache,
        images: HashMap<String, Image>,
        installed: HashMap<String, Option<Image>>,
        // A worker holds only a weak reference. Locking the vault or turning icons off
        // cancels queued requests and discards late results from that batch.
        fetching: Option<Arc<()>>,
    }

    /// Where an item's icon comes from: the picture chosen for it (a site or a link to a
    /// picture, `icon_url`), else its website. A chosen line icon (`glyph:`) fetches nothing.
    pub(in crate::controller) fn source(url: &str, icon_url: &str) -> Option<IconSource> {
        let chosen = icon_url.trim();
        if chosen.starts_with(super::GLYPH) {
            return None;
        }
        if !chosen.is_empty() {
            return IconSource::parse(chosen);
        }
        icons::host_of(url).map(IconSource::Site)
    }

    impl Controller {
        fn icon_cache_path(&self) -> Option<PathBuf> {
            let state = self.state.borrow();
            let id = state.vault.as_ref()?.id_hex();
            Some(state.path.with_file_name(format!("icons-{id}.cache")))
        }

        /// Reads the sealed cache once the vault is open (nothing, if icons are off).
        pub(in crate::controller) fn load_icons(&self) {
            let loaded = self.icon_cache_path().and_then(|path| {
                let sealed = std::fs::read(path).ok()?;
                let state = self.state.borrow();
                let plain = state.vault.as_ref()?.open_local("icons", &sealed).ok()?;
                IconCache::from_bytes(&plain)
            });
            let mut icons = self.icons.borrow_mut();
            icons.cache = loaded.unwrap_or_default();
            icons.images.clear();
        }

        fn save_icons(&self) {
            let Some(path) = self.icon_cache_path() else {
                return;
            };
            let sealed = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                vault.seal_local("icons", &self.icons.borrow().cache.to_bytes())
            };
            if let Ok(sealed) = sealed {
                let _ = storage::write_atomic(&path, &sealed);
            }
        }

        /// Turning icons off forgets them on this phone too.
        pub(in crate::controller) fn forget_icons(&self) {
            if let Some(path) = self.icon_cache_path() {
                let _ = std::fs::remove_file(storage::backup_path(&path));
                let _ = std::fs::remove_file(path);
            }
            let mut icons = self.icons.borrow_mut();
            *icons = Icons::default();
        }

        /// An item's icon (its chosen picture or its website's), when icons are on and one
        /// was found.
        pub(in crate::controller) fn icon_for(&self, url: &str, icon_url: &str) -> Option<Image> {
            if icon_url.trim().is_empty() && vault_core::app_address::is_app(url) {
                return self.installed_icon(url);
            }
            if !self.state.borrow().prefs.website_icons {
                return None;
            }
            let key = source(url, icon_url)?.key();
            let mut icons = self.icons.borrow_mut();
            if let Some(image) = icons.images.get(&key) {
                return Some(image.clone());
            }
            let state = self.state.borrow();
            let pixels = icons.cache.get_with_vault(&key, state.vault.as_ref())?;
            let image = Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                &pixels,
                icons::ICON_SIZE,
                icons::ICON_SIZE,
            ));
            icons.images.insert(key, image.clone());
            Some(image)
        }

        pub(in crate::controller) fn installed_icon(&self, address: &str) -> Option<Image> {
            let package = vault_core::app_address::parse(address)?.package;
            let signer = super::super::apps::verified_signer(address)?;
            let key = vault_core::app_address::icon_key(address)?;
            let mut icons = self.icons.borrow_mut();
            let local = icons
                .installed
                .entry(key.clone())
                .or_insert_with(|| app_image(&self.system().installed_app_icon(package, &signer)?));
            if let Some(image) = local {
                return Some(image.clone());
            }
            let state = self.state.borrow();
            app_image(&icons.cache.get_with_vault(&key, state.vault.as_ref())?)
        }

        /// Copies verified launcher icons into the same sealed table as website icons.
        /// Local package lookup is independent of the network icon setting.
        pub(in crate::controller) fn keep_installed_icons(&self) {
            if !self.system().opens_android_apps() {
                return;
            }
            let work = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                let icons = self.icons.borrow();
                vault
                    .summaries()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|summary| summary.is_active())
                    .flat_map(|summary| summary.signed_apps.clone())
                    .filter_map(|address| {
                        Some((vault_core::app_address::icon_key(&address)?, address))
                    })
                    .filter(|(key, _)| {
                        vault.can_remember_website_icon(key)
                            && !icons.installed.get(key).is_some_and(Option::is_none)
                    })
                    .collect::<BTreeMap<_, _>>()
            };
            let found = work
                .into_iter()
                .filter_map(|(key, address)| {
                    let package = vault_core::app_address::parse(&address)?.package;
                    let signer = super::super::apps::verified_signer(&address)?;
                    let pixels = self.system().installed_app_icon(package, &signer);
                    let image = pixels.as_deref().and_then(app_image);
                    self.icons.borrow_mut().installed.insert(key.clone(), image);
                    Some((key, icons::synced_png(&pixels?)?))
                })
                .collect();
            self.remember_icons(found);
        }

        /// Android may have installed, updated or removed an app while Vault was in the background.
        pub(in crate::controller) fn invalidate_installed_icons(&self) -> bool {
            let mut icons = self.icons.borrow_mut();
            let had_icons = !icons.installed.is_empty();
            icons.installed.clear();
            had_icons
        }

        /// A verified form's site icon from the already loaded cache or the open vault.
        #[cfg(target_os = "android")]
        pub fn autofill_website_icon(&self, host: &str) -> Option<Vec<u8>> {
            let state = self.state.borrow();
            if !state.prefs.website_icons {
                return None;
            }
            Some(
                self.icons
                    .borrow()
                    .cache
                    .get_with_vault(&icons::cache_key(host), Some(state.vault.as_ref()?))?
                    .into_owned(),
            )
        }

        /// Asks the sites that have no icon yet, a few at a time, off the UI thread. Not
        /// while testing (`inline`): tests never go out to the network.
        pub(in crate::controller) fn fetch_icons(&self) {
            self.keep_installed_icons();
            let work = {
                let state = self.state.borrow();
                let Some(vault) = state.vault.as_ref() else {
                    return;
                };
                if !state.prefs.website_icons
                    || state.inline
                    || self.icons.borrow().fetching.is_some()
                {
                    return;
                }
                let icons = self.icons.borrow();
                let summaries = vault.summaries().unwrap_or_default();
                let sources = summaries.iter().filter_map(|item| {
                    let look = crate::view::bank_look(&item.bank);
                    source(
                        crate::view::bank_icon_site(&item.url, look.as_ref()),
                        &item.icon_url,
                    )
                });
                icons::VaultIconBatch::new(vault, &icons.cache, sources)
            };
            if work.is_empty() {
                return;
            }
            let batch = Arc::new(());
            let pending = Arc::downgrade(&batch);
            self.icons.borrow_mut().fetching = Some(batch);
            std::thread::spawn(move || {
                let encoded = work.run(
                    || pending.strong_count() != 0,
                    |site, icon| {
                        let result = pending.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if result.strong_count() != 0
                                && let Some(c) = CURRENT.with(|current| current.borrow().upgrade())
                            {
                                c.icon_fetched(site, icon);
                            }
                        });
                    },
                );
                if pending.strong_count() == 0 {
                    return;
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if pending.strong_count() != 0
                        && let Some(c) = CURRENT.with(|current| current.borrow().upgrade())
                    {
                        c.icons_done(encoded);
                    }
                });
            });
        }

        fn icon_fetched(&self, site: String, icon: Fetched) {
            if self.state.borrow().vault.is_none() {
                return; // locked meanwhile
            }
            let shows = {
                let mut icons = self.icons.borrow_mut();
                icons.images.remove(&site);
                icons.cache.insert(site, icon)
            };
            if shows {
                self.refresh_list();
            }
        }

        fn icons_done(&self, icons: Vec<(String, Vec<u8>)>) {
            self.icons.borrow_mut().fetching = None;
            self.save_icons();
            self.remember_icons(icons);
        }

        fn remember_icons(&self, icons: Vec<(String, Vec<u8>)>) {
            if icons.is_empty() {
                return;
            }
            let before = {
                let mut state = self.state.borrow_mut();
                let Some(vault) = state.vault.as_mut() else {
                    return;
                };
                let before = vault.snapshot();
                let changed = icons.into_iter().fold(false, |changed, (key, png)| {
                    vault.remember_website_icon(&key, png) | changed
                });
                if !changed {
                    return;
                }
                before
            };
            if self.save() {
                self.invalidate_icon_images();
                self.refresh_list();
            } else if let Some(vault) = self.state.borrow_mut().vault.as_mut() {
                vault.roll_back(before);
            }
        }

        pub(in crate::controller) fn invalidate_icon_images(&self) {
            self.icons.borrow_mut().images.clear();
        }
    }

    fn app_image(pixels: &[u8]) -> Option<Image> {
        let size = icons::ICON_SIZE;
        (pixels.len() == (size * size * 4) as usize).then(|| {
            Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                pixels, size, size,
            ))
        })
    }
}

#[cfg(target_arch = "wasm32")]
mod native {
    use slint::Image;

    use super::super::Controller;

    // Braces, so the controller resets it with `default()` as on a phone.
    #[derive(Debug, Default)]
    pub(in crate::controller) struct Icons {}

    impl Controller {
        pub(in crate::controller) fn load_icons(&self) {}
        pub(in crate::controller) fn forget_icons(&self) {}
        pub(in crate::controller) fn fetch_icons(&self) {}
        pub(in crate::controller) fn keep_installed_icons(&self) {}
        pub(in crate::controller) fn icon_for(&self, _url: &str, _icon_url: &str) -> Option<Image> {
            None
        }
        pub(in crate::controller) fn installed_icon(&self, _address: &str) -> Option<Image> {
            None
        }
        pub(in crate::controller) fn invalidate_installed_icons(&self) -> bool {
            false
        }
    }
}

pub(super) use native::Icons;

/// How a chosen line icon is kept in an item's `icon_url` (see `view::IconLook`).
pub(super) use crate::view::GLYPH;

/// The line icon chosen for an item and its colours, as the screens take them: its name ("" =
/// none), its colour and its tile's (0 = its own).
pub(super) fn look_of(icon_url: &str) -> (slint::SharedString, i32, i32) {
    crate::view::IconLook::of_icon_url(icon_url).map_or_else(Default::default, |look| {
        (look.name.as_str().into(), look.color, look.background)
    })
}

/// How a website is reached: 0 HTTPS (or nothing to say), 1 plain HTTP (nothing encrypted on
/// the way: the list shows an open padlock instead of an icon).
pub(super) fn plain_http(url: &str) -> bool {
    url.trim()
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
}

impl Controller {
    /// An item's picture: its chosen picture or its website's icon, or (`None`) its initial
    /// (or chosen line icon) on a colour.
    pub(super) fn picture(&self, url: &str, icon_url: &str) -> (Image, bool) {
        match self.icon_for(url, icon_url) {
            Some(image) => (image, true),
            None => (Image::default(), false),
        }
    }

    /// An explicit icon wins. Otherwise use the first linked app whose installed icon is available.
    pub(super) fn picture_with_apps(
        &self,
        url: &str,
        icon_url: &str,
        addresses: &[String],
    ) -> (Image, bool) {
        if icon_url.trim().is_empty()
            && let Some(icon) = addresses
                .iter()
                .find_map(|address| self.installed_icon(address))
        {
            return (icon, true);
        }
        self.picture(url, icon_url)
    }
}
