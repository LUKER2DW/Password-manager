//! Android autofill's questions, answered from the vault. The Java side
//! (`apps/mobile-android/java/…/VaultAutofillService.java`, `AutofillActivity.java`) finds a
//! form's fields and says what Android knows of who asks ([`Asker`]): the app's package and
//! signing certificate, and, for fields inside a web page, that page's own domain and scheme.
//!
//! - Who would receive a login ([`Recipient`]): a website only when a browser this app knows
//!   by its certificate names it, over https; else the app itself, by its package and signing
//!   identity; else nobody. A domain in any other app's view tree is only that app's word: it
//!   counts only when the site's Digital Asset Links file lists the app for its sign-ins
//!   ([`Recipient::of_linked`], `crate::asset_links`), and then the app gets the site's logins
//!   as well as its own.
//! - Which logins belong there: the website's exact domain (or everything under a saved
//!   `*.example.com`), or an app by the `androidapp://<certificate>@<package>` address saved in
//!   the login.
//! - A login behind the item lock is neither offered nor changed ([`behind_lock`]).
//! - Before anything is filled, the person confirms with a fingerprint or the phone's own lock
//!   (the Java side asks). With the vault locked, fingerprint unlock opens the vault file here
//!   just long enough to read the logins for that place.
//! - A login saved from another app while the vault is locked is sealed to the vault's drop box
//!   (CRYPTO.md §3.5: only the open vault reads it) and added at the next unlock.
//! - A critical item (format v17, U100: marked so, or a bank's) is never filled while the vault
//!   is locked: neither offered among the labels kept after the lock nor read from the vault
//!   the fingerprint opens for one fill ([`unlocked_only`]); only from the open vault.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vault_core::{
    ItemData, ItemId, ItemKind, Vault,
    app_address::{self, signed_identity as app_facet},
    drop_box::{self, DropBoxKey, PUBLIC_KEY_LEN},
    generator::{PasswordOptions, generate_password},
    totp::Totp,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{asset_links::Links, bio, platform::files, prefs};

/// A login offered to a form.
#[derive(Clone)]
pub struct Login {
    /// The item's id (hex).
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

// ---- who asks ----

/// What Android says of a form that asks for a login, or saves one. All of it is about one
/// request: the fields are of the page (or the app) it names, and of no other.
#[derive(Debug, Clone, Default)]
pub struct Asker {
    /// The app the form is in, which gets what is filled (the system's word, not the app's).
    pub app: String,
    /// SHA-256 of the certificate it is signed with first, then those it was rotated from, as
    /// the package manager proved them. Empty when it has several signers or isn't known.
    pub signers: Vec<[u8; 32]>,
    /// SHA-512 of those same certificates, in the same verified order.
    pub signers_sha512: Vec<[u8; 64]>,
    /// It opens any https link: a browser, whether this app knows it or not.
    pub browser: bool,
    /// For fields inside a web page: the page's domain, as the web view around exactly these
    /// fields gives it ("" when it gives none that can be read). `None` for the app's own.
    pub domain: Option<String>,
    /// The page's scheme, when the web view gives it.
    pub scheme: Option<String>,
}

/// Who would receive a login. Made only by [`Recipient::of`], so a website here was always
/// vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient(To);

#[derive(Debug, Clone, PartialEq, Eq)]
enum To {
    /// A website, named by a browser this app knows.
    Site(String),
    /// An app, by its package and Android-verified signing lineage.
    App(App),
    /// An app, and the website its fields name, which lists the app (Digital Asset Links).
    Linked(App, String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct App {
    package: String,
    /// Always nonempty: the current signer first, then the verified rotation history.
    signers: Vec<[u8; 32]>,
    signers_sha512: Vec<[u8; 64]>,
}

impl App {
    fn of(package: &str, signers: &[[u8; 32]], sha512: &[[u8; 64]]) -> Option<Self> {
        signers.first()?;
        if !app_address::valid_package(package) {
            return None;
        }
        Some(Self {
            package: package.to_owned(),
            signers: signers.to_vec(),
            signers_sha512: sha512.to_vec(),
        })
    }

    fn matches(&self, url: &str) -> bool {
        app_matches(url, &self.package, &self.signers)
            || app_address::signed_identity_sha512(url).is_some_and(|(package, signer)| {
                package == self.package && self.signers_sha512.contains(&signer)
            })
    }

    fn address(&self) -> String {
        app_address::credential_facet(&self.package, &self.signers[0])
            .expect("App::of verified the package and signing lineage")
    }

    /// Replaces package-only facets after Android's explicit save confirmation. They are never
    /// considered by [`Self::matches`], so this cannot happen as part of a fill.
    fn bind_legacy(&self, item: &mut ItemData) -> bool {
        let address = self.address();
        let mut rebound = false;
        for url in &mut item.urls {
            if legacy_app_matches(url, &self.package) {
                url.clone_from(&address);
                rebound = true;
            }
        }
        rebound
    }
}

impl To {
    /// The place an address made by [`place_of`] stands for.
    fn of_saved(url: &str, history: &[[u8; 32]], sha512: &[Vec<u8>]) -> Option<Self> {
        if let Some((package, signer)) = app_facet(url) {
            let mut signers = vec![signer];
            signers.extend_from_slice(history);
            return Some(Self::App(App {
                package: package.to_owned(),
                signers,
                signers_sha512: sha512
                    .iter()
                    .filter_map(|hash| hash.as_slice().try_into().ok())
                    .collect(),
            }));
        }
        url.strip_prefix("https://")
            .map(|domain| Self::Site(domain.to_owned()))
    }

    /// Whether `item` is saved for this place.
    fn fits(&self, item: &ItemData) -> bool {
        self.fits_urls(&item.urls)
    }

    fn fits_urls(&self, urls: &[String]) -> bool {
        urls.iter().any(|url| match self {
            Self::Site(domain) => site_matches(url, domain),
            Self::App(app) => app.matches(url),
            Self::Linked(app, domain) => app.matches(url) || site_matches(url, domain),
        })
    }

    /// The app, when an app is who receives it.
    fn app(&self) -> Option<&App> {
        match self {
            Self::Site(_) => None,
            Self::App(app) | Self::Linked(app, _) => Some(app),
        }
    }

    /// Whether `item` has the old package-only facet for this app. This is used only after the
    /// person explicitly accepts Android's save prompt, never when choosing what to fill.
    fn fits_legacy(&self, item: &ItemData) -> bool {
        self.app().is_some_and(|app| {
            item.urls
                .iter()
                .any(|url| legacy_app_matches(url, &app.package))
        })
    }
}

/// Includes guarded logins so saving a second copy can preserve their protection.
fn account_logins<'a>(
    vault: &'a Vault,
    username: &'a str,
) -> impl Iterator<Item = (ItemId, ItemData)> + 'a {
    vault
        .item_ids()
        .filter_map(|id| Some((id, vault.get_item(&id).ok()?)))
        .filter(move |(_, item)| item.kind == ItemKind::Login && item.username == username)
}

impl Recipient {
    /// Who `asker` stands for; `None` when nothing is offered, filled or saved there.
    ///
    /// - A page that isn't https gets nothing, in any app: anyone on the network could read
    ///   what is filled in it.
    /// - A website counts only from a browser known by package and certificate.
    /// - Any other browser gets nothing: its package says nothing about the page, so a login
    ///   saved "for the browser" would be offered on every site in it. The same goes for an
    ///   app that has a known browser's name and somebody else's certificate.
    /// - Any other app is only itself, whatever domain its view tree gives, and only when
    ///   Android supplies one current signer and its verified signing history.
    pub fn of(asker: &Asker) -> Option<Self> {
        let app = asker.app.trim();
        if app.is_empty() {
            return None;
        }
        if let Some(scheme) = &asker.scheme
            && !scheme.eq_ignore_ascii_case("https")
        {
            return None;
        }
        // A web page whose address can't be read belongs to nobody.
        let site = match &asker.domain {
            Some(domain) => Some(plain_host(domain)?),
            None => None,
        };
        match (known_browser(app), site) {
            (Some(certificates), Some(site))
                if asker.scheme.is_some() && signed_with(asker, certificates) =>
            {
                Some(Self(To::Site(site)))
            }
            (Some(_), _) => None,
            (None, _) if asker.browser => None,
            (None, _) => Some(Self(To::App(App::of(
                app,
                &asker.signers,
                &asker.signers_sha512,
            )?))),
        }
    }

    /// [`Self::of`], and for an app whose fields name a website (a web view's page, or the
    /// web domain an app gives its own fields), that website too when it lists the app for
    /// its sign-ins (`links`, Digital Asset Links). Without that, the app is only itself.
    pub fn of_linked(asker: &Asker, links: &dyn Links) -> Option<Self> {
        let found = Self::of(asker)?;
        let To::App(app) = &found.0 else {
            return Some(found);
        };
        let Some(site) = Self::linkable(asker) else {
            return Some(found);
        };
        if links.lists(&site, &app.package, &app.signers) {
            return Some(Self(To::Linked(app.clone(), site)));
        }
        Some(found)
    }

    /// The website an app's fields name, when one may be checked: a plain host name with a
    /// dot, of a page that is https (or that gives no scheme: an app's own fields).
    pub fn linkable(asker: &Asker) -> Option<String> {
        if asker.browser || known_browser(asker.app.trim()).is_some() {
            return None;
        }
        let site = plain_host(asker.domain.as_deref()?)?;
        let numeric = site.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        (site.contains('.') && !numeric).then_some(site)
    }

    /// The website's domain or the app's package, for the prompt that asks the person.
    pub fn name(&self) -> &str {
        match &self.0 {
            To::Site(domain) => domain,
            To::App(app) | To::Linked(app, _) => &app.package,
        }
    }
}

/// `domain` as a plain host name (or an IPv4 address), lower case; `None` for anything else.
/// It goes into a saved address, so nothing that could end a host or start another one.
/// "null" is what a browser gives for a sandboxed frame or another page with an opaque origin
/// (AutoFail, USENIX Security 2026): it is nobody's site, never one bucket for all of them.
fn plain_host(domain: &str) -> Option<String> {
    let host = domain.trim().trim_end_matches('.').to_lowercase();
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_');
    (!host.is_empty() && host != "null" && host.chars().all(plain)).then_some(host)
}

/// Whether a frame at `frame` inside a page at `top` (both as the browser gives them) are one
/// site's: the same registrable domain (`idmsa.example.com` in `www.example.com`). A login is
/// neither offered nor saved in a frame of another site than the page around it: the person
/// sees the page, not the frame, so a page could frame a site's sign-in to have it filled under
/// its own look (AutoFail's cross-site frames).
pub fn same_site(top: &str, frame: &str) -> bool {
    let (top, frame) = (
        top.trim().trim_end_matches('.'),
        frame.trim().trim_end_matches('.'),
    );
    if top.eq_ignore_ascii_case(frame) {
        return true;
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        vault_browser::lookalike::same_owner(top, frame)
    }
    // The browser preview has no public suffix list: only the same host counts there.
    #[cfg(target_arch = "wasm32")]
    {
        false
    }
}

/// Whether `asker` is signed with one of `certificates` (SHA-256, in hex).
fn signed_with(asker: &Asker, certificates: &[&str]) -> bool {
    asker.signers.iter().any(|signer| {
        let hex = certificate_hex(signer);
        certificates.contains(&hex.as_str())
    })
}

/// The certificates a browser's releases are signed with, when `package` is one known here.
fn known_browser(package: &str) -> Option<&'static [&'static str]> {
    BROWSERS
        .iter()
        .find(|(known, _)| *known == package)
        .map(|(_, certificates)| *certificates)
}

/// Whether `package` is a browser known here, signed with one of its release certificates.
// For passkeys (`crate::passkeys`), which the browser preview has none of.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn is_known_browser(package: &str, signers: &[[u8; 32]]) -> bool {
    known_browser(package).is_some_and(|certificates| {
        signers.iter().any(|signer| {
            let hex = certificate_hex(signer);
            certificates.contains(&hex.as_str())
        })
    })
}

/// Whether `package` has the name of a browser known here, whoever signed it.
// For passkeys (`crate::passkeys`), which the browser preview has none of.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn is_browser_package(package: &str) -> bool {
    known_browser(package).is_some()
}

/// The browsers known here: package, and the SHA-256 of their release certificates (hex).
// For passkeys (`crate::passkeys`), which the browser preview has none of.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn browser_certificates() -> impl Iterator<Item = (&'static str, &'static [&'static str])>
{
    BROWSERS.iter().copied()
}

const CHROME: &str = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83";
const CHROME_BETA: &str = "DA633D34B69E63AE2103B49D53CE052FC5F7F3C53AAB94FDC2A208BDFD14249C";
const CHROME_DEV: &str = "9044EE5FEE4BBC5E21DD44665431C4EB1F1F71A32716A0BC927BCBB39233CABF";
/// Chrome beta and dev: their other certificate.
const CHROME_CHANNELS: &str = "3D7A1223019AA39D9EA0E3436AB7C0896BFB4FB679F4DE5FE7C23F326C8F994A";
const CHROME_CANARY: &str = "2019DFA1FB23EFBF70C5BCD1443C5BEAB04F3F2FF4366E9AC1E3457639A24CFC";
const FIREFOX: &str = "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04";
const FIREFOX_NIGHTLY: &str = "5004779088E7F988D5BC5CC5F8798FEBF4F8CD084A1B2A46EFD4C8EE4AEAF211";
const FIREFOX_FOCUS: &str = "6203A473BE36D64EE37F87FA500EDBC79EAB930610AB9B9FA4CA7D5C1F1B4FFC";
const EDGE: &str = "01E1999710A82C2749B4D50C445DC85D670B6136089D0A766A73827C82A1EAC9";
const BRAVE: &str = "9C2DB70513515FDBFBBC585B3EDF3D7123D4DC67C94FFD306361C1D79BBF18AC";
const SAMSUNG: &str = "34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42";
const OPERA: &str = "5D6AFBF87F652AF04647ADA0DF634CF22370900B164B09D50BD23AA2CB5285B8";
const VIVALDI: &str = "E8A78544655BA8C09817F732768F5689B1662EC4B2BC5A0BC0EC138D33CA3D1E";
const DUCKDUCKGO: &str = "BB7BB31C573C46A1DA7FC5C528A6ACF432108456FEEC50810C7F33694EB3D2D4";
const VANADIUM: &str = "C6ADB8B83C6D4C17D292AFDE56FD488A51D316FF8F2C11C5410223BFF8A7DBB3";

/// The browsers whose word about the page counts: package, and SHA-256 of the certificates
/// its releases are signed with. They are the ones Google publishes for passkeys
/// (<https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json>), release keys only.
/// Adding one means comparing its certificate with a second source.
const BROWSERS: [(&str, &[&str]); 23] = [
    ("com.android.chrome", &[CHROME]),
    ("com.chrome.beta", &[CHROME_BETA, CHROME_CHANNELS]),
    ("com.chrome.dev", &[CHROME_DEV, CHROME_CHANNELS]),
    ("com.chrome.canary", &[CHROME_CANARY]),
    ("org.mozilla.firefox", &[FIREFOX]),
    ("org.mozilla.firefox_beta", &[FIREFOX]),
    ("org.mozilla.fenix", &[FIREFOX_NIGHTLY]),
    ("org.mozilla.focus", &[FIREFOX_FOCUS]),
    ("com.microsoft.emmx", &[EDGE]),
    ("com.microsoft.emmx.beta", &[EDGE]),
    ("com.microsoft.emmx.dev", &[EDGE]),
    ("com.microsoft.emmx.canary", &[EDGE]),
    ("com.brave.browser", &[BRAVE]),
    ("com.brave.browser_beta", &[BRAVE]),
    ("com.brave.browser_nightly", &[BRAVE]),
    ("com.sec.android.app.sbrowser", &[SAMSUNG]),
    ("com.sec.android.app.sbrowser.beta", &[SAMSUNG]),
    ("com.opera.browser", &[OPERA]),
    ("com.opera.browser.beta", &[OPERA]),
    ("com.vivaldi.browser", &[VIVALDI]),
    ("com.vivaldi.browser.snapshot", &[VIVALDI]),
    ("com.duckduckgo.mobile.android", &[DUCKDUCKGO]),
    ("app.vanadium.browser", &[VANADIUM]),
];

// ---- which logins belong there ----

/// A saved address's host, lower case, without scheme, user, port or path; `None` for an app's
/// address or nothing usable.
fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    if app_address::is_app(url) {
        return None;
    }
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    // A backslash ends the host too, as a browser reads a web address (`https://a\@b` is `a`).
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Whether a login's saved address `url` is the website `domain`: the same host, or `domain`
/// is under a saved `*.example.com`.
///
/// A `*.` entry follows the browser extension's rule (`vault_browser::origin`), decided again
/// each time a form asks: one over a public suffix (`*.co.uk`, `*.github.io`, `*.com`), where
/// anyone can have a site, covers nothing, whether it was typed or came in with an import.
pub fn site_matches(url: &str, domain: &str) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    let Some(host) = host_of(url) else {
        return false;
    };
    // A `*` in the host makes it a wildcard entry, decided by that rule alone: never a plain
    // name. One only in the path (`https://example.com/*`) is the host's, as in the extension.
    if host.contains('*') {
        return wildcard_covers(url, &domain);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // Android supplies a web domain here, without a trustworthy non-default port.
        // Never use a saved credential for a different HTTPS origin on the same host.
        use vault_browser::origin::Origin;
        let origin = Origin::of_page(&format!("https://{domain}")).ok();
        origin.is_some() && Origin::of_saved(url) == origin
    }
    #[cfg(target_arch = "wasm32")]
    {
        host == domain
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn wildcard_covers(saved: &str, domain: &str) -> bool {
    vault_browser::origin::wildcard_covers_host(saved, domain)
}

/// The browser preview fills nothing, and has no list of public suffixes: no `*.` entry
/// covers anything there.
#[cfg(target_arch = "wasm32")]
fn wildcard_covers(_saved: &str, _domain: &str) -> bool {
    false
}

/// Whether the saved website `url` is a `*` rule that covers no site at all, so autofill
/// skips it (the item page says so): one over a public suffix (`*.co.uk`, `*.github.io`,
/// where anyone can have a site), or one that isn't a plain name (`*.example.com/login`,
/// `http://*.example.com`). Judged by the same rule as [`site_matches`], each time, so a rule
/// typed or imported before is caught as well.
pub fn wildcard_unused(url: &str) -> bool {
    host_of(url).is_some_and(|host| host.contains('*')) && !wildcard_is_rule(url)
}

#[cfg(not(target_arch = "wasm32"))]
fn wildcard_is_rule(saved: &str) -> bool {
    vault_browser::origin::wildcard_base(saved).is_some()
}

#[cfg(target_arch = "wasm32")]
fn wildcard_is_rule(_saved: &str) -> bool {
    false
}

fn certificate_hex(certificate: &[u8; 32]) -> String {
    certificate
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect()
}

/// Whether a login's signed app facet names `package` and one of Android's verified `signers`.
pub fn app_matches(url: &str, package: &str, signers: &[[u8; 32]]) -> bool {
    app_facet(url).is_some_and(|(saved_package, signer)| {
        saved_package == package && signers.contains(&signer)
    })
}

/// Package-only app facets from older versions. These are deliberately separate from
/// [`app_matches`]: they can be rebound after an explicit save, but can never authorize a fill.
fn legacy_app_matches(url: &str, package: &str) -> bool {
    legacy_package(url) == Some(package)
}

fn legacy_package(url: &str) -> Option<&str> {
    let app = app_address::parse(url)?;
    (!app.signed).then_some(app.package)
}

/// Whether `item` is behind the item lock: its secrets are sealed, or they wait for the lock's
/// check (a PIN, a password, the master password), sealed already or not yet
/// ([`Vault::pending_seal`]), and whether or not that check was just passed on the item's page.
///
/// The one rule of autofill, both ways: such a login is not offered to another app, and its
/// password isn't changed from one. Only the app itself does that, after the item's check.
pub(crate) fn behind_lock(vault: &Vault, item: &ItemData) -> bool {
    item.is_locked() || vault.guards(item)
}

/// One field requested by Android. The Java service supplies native hints for contact and
/// cards. Only an HTTPS web control can select a document or banking field.
#[derive(Clone, Copy, Debug)]
pub enum FormField {
    Personal(vault_core::personal_fill::PersonalField),
    Address(&'static str),
    Name,
    GivenName,
    FamilyName,
    CardHolder,
    CardNumber,
    CardExpiry,
    CardMonth,
    CardYear,
}

impl FormField {
    pub fn parse(name: &str, https_web: bool) -> Option<Self> {
        use vault_core::identity as i;
        Some(match name {
            "name" => Self::Name,
            "given" => Self::GivenName,
            "family" => Self::FamilyName,
            "email" => Self::Address(i::EMAIL),
            "phone" => Self::Address(i::PHONE),
            "mobile" => Self::Address(i::MOBILE),
            "street" => Self::Address(i::ADDRESS),
            "street_number" => Self::Address(i::STREET_NUMBER),
            "complement" => Self::Address(i::COMPLEMENT),
            "neighbourhood" => Self::Address(i::NEIGHBOURHOOD),
            "city" => Self::Address(i::CITY),
            "region" => Self::Address(i::REGION),
            "postal" => Self::Address(i::POSTAL_CODE),
            "country" => Self::Address(i::COUNTRY),
            "company" => Self::Address(i::COMPANY),
            "card_holder" => Self::CardHolder,
            "card_number" => Self::CardNumber,
            "card_expiry" => Self::CardExpiry,
            "card_month" => Self::CardMonth,
            "card_year" => Self::CardYear,
            _ if https_web => Self::Personal(
                serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()?,
            ),
            _ => return None,
        })
    }

    fn kind(self) -> ItemKind {
        match self {
            Self::Personal(field) => field.kind(),
            Self::CardHolder
            | Self::CardNumber
            | Self::CardExpiry
            | Self::CardMonth
            | Self::CardYear => ItemKind::Card,
            _ => ItemKind::Identity,
        }
    }

    fn available(self, vault: &Vault, item: &ItemData) -> bool {
        item.kind == self.kind() && vault.reaches_browser(item, None) && !behind_lock(vault, item)
    }

    pub fn choices(self, vault: &Vault) -> Vec<String> {
        let mut result = Vec::new();
        for id in vault.item_ids() {
            if let Ok(item) = vault.get_item(&id)
                && self.available(vault, &item)
                && self.value(&item).is_some()
            {
                result.extend([id.to_hex(), item.title.clone()]);
            }
        }
        result
    }

    /// Re-read after device confirmation and re-apply the item's sharing and lock rules.
    pub fn read(self, vault: &Vault, id: &str) -> Option<(String, Zeroizing<String>)> {
        let item = vault.get_item(&ItemId::from_hex(id)?).ok()?;
        if !self.available(vault, &item) {
            return None;
        }
        Some((item.title.clone(), self.value(&item)?))
    }

    fn value(self, item: &ItemData) -> Option<Zeroizing<String>> {
        use vault_core::{card, identity};
        let value = match self {
            Self::Personal(field) => return field.value(item),
            Self::Address(name) => identity::get(item, name),
            Self::Name | Self::CardHolder => item.username.clone(),
            Self::GivenName => item.username.split_whitespace().next()?.to_owned(),
            Self::FamilyName => item
                .username
                .split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" "),
            Self::CardNumber => {
                let digits = card::digits(&identity::get(item, card::NUMBER));
                if !(12..=19).contains(&digits.len()) || !card::luhn_valid(&digits) {
                    return None;
                }
                digits
            }
            Self::CardMonth | Self::CardYear | Self::CardExpiry => {
                let expiry = card::parse_expiry(&identity::get(item, card::EXPIRY))?;
                match self {
                    Self::CardMonth => format!("{:02}", expiry.0),
                    Self::CardYear => expiry.1.to_string(),
                    _ => card::format_expiry(expiry),
                }
            }
        };
        (!value.trim().is_empty()).then(|| Zeroizing::new(value))
    }
}

/// The logins of `vault` saved for `to`, by title. None behind the item lock.
pub fn logins_for(vault: &Vault, to: &Recipient) -> Vec<Login> {
    let mut found: Vec<Login> = vault
        .item_ids()
        .filter_map(|id| {
            let item = vault.get_item(&id).ok()?;
            let usable = offerable_login(vault, &item) && to.0.fits(&item);
            usable.then(|| Login {
                id: id.to_hex(),
                title: item.title.clone(),
                username: item.username.clone(),
                password: Zeroizing::new(item.password.clone()),
            })
        })
        .collect();
    found.sort_by_key(|login| login.title.to_lowercase());
    found
}

/// A web login or a saved app entry whose declared package is the verified caller's.
#[cfg(not(target_arch = "wasm32"))]
fn manual_choice_title(item: &ItemData, app: &App) -> Option<String> {
    item.urls
        .iter()
        .find_map(|url| {
            vault_browser::origin::Origin::of_saved(url).map(|origin| origin.as_str().to_owned())
        })
        .or_else(|| {
            item.urls
                .iter()
                .any(|url| app_address::display_package(url) == Some(app.package.as_str()))
                .then(|| app.package.clone())
        })
}

/// Website or app choices are available only inside Vault's authenticated selector for a signed
/// native app. They are never used as automatic matches, persisted labels or IME suggestions.
#[cfg(not(target_arch = "wasm32"))]
pub fn website_choices(vault: &Vault, to: &Recipient) -> Vec<String> {
    let Some(app) = to.0.app() else {
        return Vec::new();
    };
    let mut choices = Vec::new();
    for id in vault.item_ids() {
        let Ok(item) = vault.get_item(&id) else {
            continue;
        };
        if !offerable_login(vault, &item) || item.password.is_empty() {
            continue;
        }
        let Some(origin) = manual_choice_title(&item, app) else {
            continue;
        };
        let Some(stamp) = vault.item_stamp(&id) else {
            continue;
        };
        choices.push((
            origin,
            item.username.clone(),
            format!(
                "{}:{}:{}:{}",
                vault.id_hex(),
                id.to_hex(),
                certificate_hex(&stamp),
                app.address()
            ),
        ));
    }
    choices.sort();
    choices
        .into_iter()
        .flat_map(|(origin, user, choice)| [choice, origin, user])
        .collect()
}

/// Recheck the vault, selected revision, eligibility and signed recipient after confirmation.
#[cfg(not(target_arch = "wasm32"))]
pub fn chosen_website(
    vault: &Vault,
    to: &Recipient,
    choice: &str,
) -> Option<(ItemId, Login, String)> {
    let app = to.0.app()?;
    let mut parts = choice.splitn(4, ':');
    if parts.next()? != vault.id_hex() {
        return None;
    }
    let id = ItemId::from_hex(parts.next()?)?;
    if parts.next()? != certificate_hex(&vault.item_stamp(&id)?) || parts.next()? != app.address() {
        return None;
    }
    let item = vault.get_item(&id).ok()?;
    if !offerable_login(vault, &item)
        || item.password.is_empty()
        || manual_choice_title(&item, app).is_none()
    {
        return None;
    }
    Some((
        id,
        Login {
            id: id.to_hex(),
            title: item.title.clone(),
            username: item.username.clone(),
            password: Zeroizing::new(item.password.clone()),
        },
        app.address(),
    ))
}

/// Matching account labels after quick unlock, including when no label snapshot was cached.
pub fn account_choices_with_secret(
    home: &Path,
    secret: &[u8],
    now: i64,
    to: &Recipient,
) -> Option<Vec<String>> {
    let vault = open_locked(home, secret, now)?;
    Some(LoginLabel::for_recipient(
        &LoginLabel::snapshot(&vault),
        to,
        false,
    ))
}

/// A device-authenticated quick unlock for the selection dialog. Listing returns labels only.
#[cfg(not(target_arch = "wasm32"))]
pub fn website_with_secret(
    home: &Path,
    secret: &[u8],
    now: i64,
    to: &Recipient,
    choice: Option<&str>,
) -> Option<Vec<String>> {
    let vault = open_locked(home, secret, now)?;
    if let Some(choice) = choice {
        let (_, login, _) = chosen_website(&vault, to, choice)?;
        Some(vec![login.username.clone(), login.password.to_string()])
    } else {
        Some(website_choices(&vault, to))
    }
}

fn offerable_login(vault: &Vault, item: &ItemData) -> bool {
    eligible_account(vault, item) && (!item.password.is_empty() || !item.username.is_empty())
}

fn eligible_account(vault: &Vault, item: &ItemData) -> bool {
    item.kind == ItemKind::Login
        && item.is_active()
        && !item.is_critical()
        && !behind_lock(vault, item)
}

/// An exact account match that Vault's item policy excludes from automatic fill.
pub fn has_protected_login(vault: &Vault, to: &Recipient) -> bool {
    vault.item_ids().any(|id| {
        vault.get_item(&id).is_ok_and(|item| {
            item.kind == ItemKind::Login
                && item.is_active()
                && (item.is_critical() || behind_lock(vault, &item))
                && to.0.fits(&item)
        })
    })
}

/// Login labels left in the running app after lock, empty of passwords and setup keys.
#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub(crate) struct LoginLabel {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) username: String,
    urls: Vec<String>,
    has_login: bool,
    has_code: bool,
}

/// Bounds the device-local snapshot. It contains labels and matching rules, no vault keys.
const MAX_ACCOUNT_LABELS_BYTES: usize = 8 * 1024 * 1024;

/// Identity of the file and quick-unlock enrollment the device-local labels were made for.
#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct AccountLabelRevision {
    vault_id: String,
    file_hash: [u8; 32],
    unlock_hash: [u8; 32],
}

#[derive(Deserialize, Serialize)]
struct StoredAccountLabels {
    revision: AccountLabelRevision,
    labels: Vec<LoginLabel>,
}

impl AccountLabelRevision {
    fn new(vault_id: String, file_hash: [u8; 32], unlock: &bio::BioUnlock) -> Self {
        Self {
            vault_id,
            file_hash,
            unlock_hash: vault_core::storage::fingerprint(&unlock.hardware),
        }
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Filters the Keystore-decrypted snapshot, but only for this exact vault revision.
    pub fn matching_accounts(
        &self,
        bytes: &[u8],
        to: &Recipient,
        code: bool,
    ) -> Option<Vec<String>> {
        if bytes.len() > MAX_ACCOUNT_LABELS_BYTES {
            return None;
        }
        let snapshot: StoredAccountLabels = serde_json::from_slice(bytes).ok()?;
        (snapshot.revision == *self).then(|| LoginLabel::for_recipient(&snapshot.labels, to, code))
    }
}

pub(crate) fn serialize_account_labels(
    vault: &Vault,
    file_hash: [u8; 32],
    unlock: &bio::BioUnlock,
) -> Option<Zeroizing<Vec<u8>>> {
    let snapshot = StoredAccountLabels {
        revision: AccountLabelRevision::new(vault.id_hex(), file_hash, unlock),
        labels: LoginLabel::snapshot(vault),
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&snapshot).ok()?);
    (bytes.len() <= MAX_ACCOUNT_LABELS_BYTES).then_some(bytes)
}

impl LoginLabel {
    pub(crate) fn snapshot(vault: &Vault) -> Vec<Self> {
        let mut labels: Vec<_> = vault
            .item_ids()
            .filter_map(|id| {
                let item = vault.get_item(&id).ok()?;
                if !eligible_account(vault, &item) {
                    return None;
                }
                let has_login = !item.username.is_empty() || !item.password.is_empty();
                let has_code = time_key(&item).is_some();
                if !has_login && !has_code {
                    return None;
                }
                let urls: Vec<_> = item
                    .urls
                    .iter()
                    .filter_map(|url| label_address(url))
                    .collect();
                (!urls.is_empty()).then(|| Self {
                    id: id.to_hex(),
                    title: item.title.clone(),
                    username: item.username.clone(),
                    urls,
                    has_login,
                    has_code,
                })
            })
            .collect();
        labels.sort_by_key(|label| label.title.to_lowercase());
        labels
    }

    pub(crate) fn for_recipient(labels: &[Self], to: &Recipient, code: bool) -> Vec<String> {
        labels
            .iter()
            .filter(|label| {
                (if code {
                    label.has_code
                } else {
                    label.has_login
                }) && to.0.fits_urls(&label.urls)
            })
            .flat_map(|label| {
                [
                    label.id.clone(),
                    label.title.clone(),
                    label.username.clone(),
                ]
            })
            .collect()
    }
}

/// A locked label needs only the same host rule or signed app facet, without URL paths,
/// queries or user information.
fn label_address(url: &str) -> Option<String> {
    if let Some((package, signer)) = app_facet(url) {
        return app_address::credential_facet(package, &signer);
    }
    if let Some((package, signer)) = app_address::signed_identity_sha512(url) {
        return app_address::credential_facet_sha512(package, &signer);
    }
    let host = host_of(url)?;
    if host.contains('*') {
        return wildcard_is_rule(url).then_some(host);
    }
    plain_host(&host)
}

/// One login of `vault` by its id, only if it still belongs to `to`.
pub fn login_by_id(vault: &Vault, id: &str, to: &Recipient) -> Option<Login> {
    let id = ItemId::from_hex(id)?;
    let item = vault.get_item(&id).ok()?;
    (offerable_login(vault, &item) && to.0.fits(&item)).then(|| Login {
        id: id.to_hex(),
        title: item.title.clone(),
        username: item.username.clone(),
        password: Zeroizing::new(item.password.clone()),
    })
}

// ---- one-time codes ----

/// A one-time code offered to a code field: whose it is, and (once chosen) the code.
#[derive(Clone)]
pub struct Code {
    /// The login's id (hex).
    pub id: String,
    pub title: String,
    pub username: String,
    /// The current code; empty in an offer.
    pub code: Zeroizing<String>,
}

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Code")
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

/// The time-based key a login has (its own, or the authenticator's linked into it). A
/// counter-based one isn't offered: each code moves its counter on, which only the app saves.
fn time_key(item: &ItemData) -> Option<Totp> {
    if item.totp.trim().is_empty() {
        return None;
    }
    Totp::parse(&item.totp)
        .ok()
        .filter(|totp| !totp.is_counter_based())
}

/// The logins of `vault` saved for `to` with a time-based code, by title, their codes at
/// `now` (seconds since 1970). The same rules as [`logins_for`]: none behind the item lock,
/// none kept out of autofill.
pub fn codes_for(vault: &Vault, to: &Recipient, now: u64) -> Vec<Code> {
    let mut found: Vec<Code> = vault
        .item_ids()
        .filter_map(|id| {
            let item = vault.get_item(&id).ok()?;
            let usable = eligible_account(vault, &item) && to.0.fits(&item);
            if !usable {
                return None;
            }
            let key = time_key(&item)?;
            Some(Code {
                id: id.to_hex(),
                title: item.title.clone(),
                username: item.username.clone(),
                code: key.code_at(now),
            })
        })
        .collect();
    found.sort_by_key(|code| code.title.to_lowercase());
    found
}

/// The current code of one login by its id, only if it still belongs to `to`.
pub fn code_by_id(vault: &Vault, id: &str, to: &Recipient, now: u64) -> Option<Code> {
    let id = ItemId::from_hex(id)?;
    codes_for(vault, to, now)
        .into_iter()
        .find(|code| ItemId::from_hex(&code.id) == Some(id))
}

/// Whether a form's text field takes a one-time code, from what the app or page says of it:
/// `hints` (Android's autofill hints, one per line: `smsOTPCode`, `2faAppOTPCode`,
/// `emailOTPCode`, `one-time-code`), `autocomplete` (HTML's attribute) and `names` (its id,
/// name, label and hint text). A name that says only "code" or "token" counts when the form
/// signs in too (`sign_in_nearby`); words of other codes (postal, promotion, card, phone…)
/// never do.
pub fn is_code_field(hints: &str, autocomplete: &str, names: &str, sign_in_nearby: bool) -> bool {
    const HINTS: [&str; 4] = [
        "smsotpcode",
        "2faappotpcode",
        "emailotpcode",
        "one-time-code",
    ];
    let hinted = hints.lines().map(|h| h.trim().to_lowercase()).any(|hint| {
        HINTS.contains(&hint.as_str()) || hint.contains("otp") || hint.contains("one-time")
    });
    if hinted
        || autocomplete
            .split_ascii_whitespace()
            .any(|token| token.eq_ignore_ascii_case("one-time-code"))
    {
        return true;
    }
    let names = names.to_lowercase();
    // Not "phone": an SMS code's field says where the code was sent.
    const OTHER: [&str; 16] = [
        "postal", "zip", "promo", "coupon", "voucher", "discount", "gift", "country", "area",
        "card", "cvc", "cvv", "csc", "captcha", "invite", "referral",
    ];
    if OTHER.iter().any(|word| names.contains(word)) {
        return false;
    }
    const STRONG: [&str; 14] = [
        "otp",
        "totp",
        "2fa",
        "mfa",
        "one-time",
        "onetime",
        "one_time",
        "two-factor",
        "twofactor",
        "two_factor",
        "authenticator",
        "verification code",
        "verificationcode",
        "verification_code",
    ];
    const STRONG_PT: [&str; 3] = [
        "código de verificação",
        "codigo de verificacao",
        "autenticador",
    ];
    if STRONG
        .iter()
        .chain(&STRONG_PT)
        .any(|word| names.contains(word))
    {
        return true;
    }
    sign_in_nearby
        && ["code", "token", "código", "codigo"]
            .iter()
            .any(|word| names.contains(word))
}

/// A strong password for a new-password field (the generator's defaults: 20 characters of
/// every kind).
pub fn suggest() -> Option<Zeroizing<String>> {
    generate_password(&PasswordOptions::default()).ok()
}

// ---- the locked app ----

/// Whether item `id` of `vault` may be filled only from the open vault: a critical item (U100),
/// never filled while the vault is locked.
fn unlocked_only(vault: &Vault, id: &str) -> bool {
    ItemId::from_hex(id)
        .and_then(|id| vault.get_item(&id).ok())
        .is_some_and(|item| item.is_critical())
}

/// The current vault file and the phone's master password session duration.
fn current_vault(home: &Path) -> (PathBuf, u32) {
    let prefs = prefs::Prefs::load(&prefs::path_for(&home.join(prefs::FIRST_VAULT)));
    let file = if prefs::is_vault_file(&prefs.current) {
        prefs.current
    } else {
        prefs::FIRST_VAULT.to_owned()
    };
    (home.join(file), prefs.master_session_hours)
}

/// The current file must still have a fresh quick unlock before Android reads any saved labels.
pub fn account_label_revision(home: &Path, now: i64) -> Option<AccountLabelRevision> {
    let (path, hours) = current_vault(home);
    let bytes = files::read(&path).ok()?;
    let id = Vault::inspect(&bytes).ok()?.id_hex;
    let unlock = bio::read(home, &id).filter(|b| b.fresh(now, hours))?;
    Some(AccountLabelRevision::new(
        id,
        vault_core::storage::fingerprint(&bytes),
        &unlock,
    ))
}

/// The vault the app opened last, when fingerprint unlock is on for it and the master password
/// isn't due: its id and its device secret as the secure hardware sealed it.
pub fn locked_unlock(home: &Path, now: i64) -> Option<(String, Vec<u8>)> {
    let (path, hours) = current_vault(home);
    let bytes = files::read(&path).ok()?;
    let id = Vault::inspect(&bytes).ok()?.id_hex;
    let unlock = bio::read(home, &id).filter(|b| b.fresh(now, hours))?;
    Some((id, unlock.hardware))
}

/// Reads the selected login's code after device authentication, checking its recipient again.
pub fn code_with_secret(
    home: &Path,
    secret: &[u8],
    to: &Recipient,
    id: &str,
    now: i64,
) -> Option<Code> {
    let vault = open_locked(home, secret, now)?;
    code_by_id(&vault, id, to, u64::try_from(now).ok()?)
        .filter(|code| !unlocked_only(&vault, &code.id))
}

/// Opens that vault with the device secret the fingerprint released and reads the logins for
/// `to`. The vault leaves memory when this returns.
pub fn open_with_secret(
    home: &Path,
    secret: &[u8],
    to: &Recipient,
    now: i64,
) -> Option<Vec<Login>> {
    let vault = open_locked(home, secret, now)?;
    let mut logins = logins_for(&vault, to);
    logins.retain(|login| !unlocked_only(&vault, &login.id));
    Some(logins)
}

/// Called only after a device-authenticated unlock returned no eligible login.
pub fn has_protected_login_after_unlock(
    home: &Path,
    secret: &[u8],
    to: &Recipient,
    now: i64,
) -> bool {
    open_locked(home, secret, now).is_some_and(|vault| has_protected_login(&vault, to))
}

/// Reads a single named login after device authentication, checking its recipient again.
pub fn login_with_secret(
    home: &Path,
    secret: &[u8],
    to: &Recipient,
    id: &str,
    now: i64,
) -> Option<Login> {
    let vault = open_locked(home, secret, now)?;
    login_by_id(&vault, id, to).filter(|login| !unlocked_only(&vault, &login.id))
}

/// Lists choices or reads the selected field from a vault opened for this fill only.
pub fn personal_with_secret(
    home: &Path,
    secret: &[u8],
    field: FormField,
    item: Option<&str>,
    now: i64,
) -> Option<Vec<Zeroizing<String>>> {
    let vault = open_locked(home, secret, now)?;
    match item {
        Some(id) if unlocked_only(&vault, id) => None,
        Some(id) => Some(vec![field.read(&vault, id)?.1]),
        // Choices come as (id, title) pairs.
        None => Some(
            field
                .choices(&vault)
                .chunks(2)
                .filter(|pair| !unlocked_only(&vault, &pair[0]))
                .flatten()
                .cloned()
                .map(Zeroizing::new)
                .collect(),
        ),
    }
}

/// The vault the app opened last, opened with the device secret its fingerprint unlock
/// released (while that unlock is fresh); `None` when it doesn't open that way.
pub(crate) fn open_locked(home: &Path, secret: &[u8], now: i64) -> Option<Vault> {
    open_locked_file(home, secret, now).map(|(vault, _, _)| vault)
}

/// [`open_locked`], with the file's path and the bytes it was opened from, for a change to be
/// written back only over that very file.
pub(crate) fn open_locked_file(
    home: &Path,
    secret: &[u8],
    now: i64,
) -> Option<(Vault, PathBuf, Vec<u8>)> {
    let (path, hours) = current_vault(home);
    let bytes = files::read(&path).ok()?;
    let id = Vault::inspect(&bytes).ok()?.id_hex;
    let unlock = bio::read(home, &id).filter(|b| b.fresh(now, hours))?;
    let vault = Vault::open_with_device(&bytes, secret, &unlock.sealed_key).ok()?;
    Some((vault, path, bytes))
}

// ---- the drop box: logins saved while the vault is locked ----

/// Entries kept at most while locked; later saves are refused.
const MAX_ENTRIES: usize = 200;
const MAX_DROP_FILE: usize = 8 * 1024 * 1024;
static DROP_BOX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `autofill-drop-<vault id>.json` next to the vault: the drop box's public key, its private key
/// sealed with the vault key, and the logins sealed to the public key since the last unlock.
#[derive(Serialize, Deserialize)]
struct DropFile {
    public_key: [u8; PUBLIC_KEY_LEN],
    sealed_key: Vec<u8>,
    entries: Vec<Vec<u8>>,
}

/// One login, as sealed in an entry.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Dropped {
    url: String,
    title: String,
    username: String,
    password: String,
    /// Needed only to preserve key-rotation matching while this signed app login is waiting.
    #[serde(default)]
    app_signer_history: Vec<[u8; 32]>,
    #[serde(default)]
    app_signer_history_sha512: Vec<Vec<u8>>,
    /// The website the app's fields named, when that site listed the app at the save
    /// ([`To::Linked`]): at the unlock, the offer to link the app to that site's login is made
    /// once the site's list says so again ([`DropLink`]). Absent in older entries.
    #[serde(default)]
    site: Option<String>,
}

fn drop_path(folder: &Path, vault_id: &str) -> PathBuf {
    folder.join(format!("autofill-drop-{vault_id}.json"))
}

/// After a renewal of the vault key: the drop box's key sealed again under the new one (the
/// key itself stays, so the logins sealed to it while locked still open).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reseal_drop_box(folder: &Path, vault: &Vault, former: &vault_core::FormerKey) {
    let Ok(_hold) = DROP_BOX.lock() else { return };
    let id = vault.id_hex();
    let Some(mut file) = read_drop(folder, &id) else {
        return;
    };
    let Ok(sealed_key) = DropBoxKey::reseal_with(vault, former, &file.sealed_key) else {
        return;
    };
    file.sealed_key = sealed_key;
    let _ = write_drop(folder, &id, &file);
}

fn read_drop(folder: &Path, vault_id: &str) -> Option<DropFile> {
    let path = drop_path(folder, vault_id);
    #[cfg(not(target_arch = "wasm32"))]
    let bytes = vault_platform::files::read_limited(&path, MAX_DROP_FILE).ok()?;
    #[cfg(target_arch = "wasm32")]
    let bytes = files::read_any(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_drop(folder: &Path, vault_id: &str, file: &DropFile) -> bool {
    serde_json::to_vec(file)
        .ok()
        .filter(|bytes| bytes.len() <= MAX_DROP_FILE)
        .is_some_and(|bytes| files::write_atomic(&drop_path(folder, vault_id), &bytes).is_ok())
}

/// The title and address a login saved from `from` gets.
fn place_of(from: &Recipient) -> (String, String) {
    match &from.0 {
        To::Site(domain) => {
            let title = domain.strip_prefix("www.").unwrap_or(domain).to_owned();
            (title, format!("https://{domain}"))
        }
        // An app's login is saved for the app, even when the site lists it.
        To::App(app) | To::Linked(app, _) => (app.package.clone(), app.address()),
    }
}

/// Seals a login saved from another app while the vault the app opened last is locked, for
/// the next unlock, when it becomes a login of its own (none is changed). `false` when that
/// vault has no drop box yet (it is made at an unlock) or it is full.
pub fn keep_locked(home: &Path, from: &Recipient, username: &str, password: &str) -> bool {
    if username.len() > 16 * 1024 || password.len() > 16 * 1024 {
        return false;
    }
    let Ok(_hold) = DROP_BOX.lock() else {
        return false;
    };
    let Ok(bytes) = files::read(&current_vault(home).0) else {
        return false;
    };
    let Ok(info) = Vault::inspect(&bytes) else {
        return false;
    };
    let Some(mut file) = read_drop(home, &info.id_hex) else {
        return false;
    };
    if file.entries.len() >= MAX_ENTRIES {
        return false;
    }
    let (title, url) = place_of(from);
    let dropped = Dropped {
        url,
        title,
        username: username.to_owned(),
        password: password.to_owned(),
        app_signer_history: from
            .0
            .app()
            .map(|app| app.signers[1..].to_vec())
            .unwrap_or_default(),
        app_signer_history_sha512: from
            .0
            .app()
            .map(|app| {
                app.signers_sha512
                    .iter()
                    .map(|hash| hash.to_vec())
                    .collect()
            })
            .unwrap_or_default(),
        site: match &from.0 {
            To::Linked(_, site) => Some(site.clone()),
            _ => None,
        },
    };
    let Ok(plain) = serde_json::to_vec(&dropped).map(Zeroizing::new) else {
        return false;
    };
    let Ok(entry) = drop_box::seal_entry(&file.public_key, &info.id_hex, &plain) else {
        return false;
    };
    file.entries.push(entry);
    write_drop(home, &info.id_hex, &file)
}

/// A login that waited in the drop box, as the unlock adds it.
pub(crate) struct Waiting {
    pub id: ItemId,
    pub item: ItemData,
    /// Saved from an app whose fields named a site that listed it then.
    pub link: Option<DropLink>,
}

/// An app's login that waited in the drop box, saved while the site its fields named listed
/// the app: once added, and once the site's list says so again ([`Self::proven`]), it may be
/// offered the site's login ([`Self::offer`]), as a save with the vault open is.
#[derive(Debug, Clone)]
pub(crate) struct DropLink {
    app: App,
    site: String,
}

impl DropLink {
    /// Whether the site lists the app for its sign-ins (the kept answer, or the site's file).
    pub fn proven(&self, links: &dyn Links) -> bool {
        links.lists(&self.site, &self.app.package, &self.app.signers)
    }

    /// The offer for the app's login `app_item`, added from the drop box, once [`Self::proven`].
    pub fn offer(&self, vault: &Vault, app_item: ItemId) -> Option<LinkOffer> {
        let own = vault.get_item(&app_item).ok()?;
        // Still the app's own login, as it was added.
        if own.kind != ItemKind::Login || !(own.urls.len() == 1 && self.app.matches(&own.urls[0])) {
            return None;
        }
        link_offer(vault, &self.app, &self.site, app_item)
    }
}

/// At unlock: the logins saved while the vault was locked, as items to add (the drop box is
/// made when there is none). One whose account has a login behind the item lock goes behind it
/// too. Call [`empty_drop_box`] once they are safely saved.
pub(crate) fn dropped_logins(folder: &Path, vault: &Vault) -> Vec<Waiting> {
    let Ok(_hold) = DROP_BOX.lock() else {
        return Vec::new();
    };
    let id = vault.id_hex();
    let Some(file) = read_drop(folder, &id) else {
        make_drop_box(folder, vault);
        return Vec::new();
    };
    let Ok(key) = DropBoxKey::open_with(vault, &file.sealed_key) else {
        return Vec::new();
    };
    file.entries
        .iter()
        .filter_map(|entry| {
            let plain = key.open_entry(vault, entry).ok()?;
            let dropped: Dropped = serde_json::from_slice(&plain).ok()?;
            let mut item = ItemData::new(ItemKind::Login, &dropped.title);
            item.username.clone_from(&dropped.username);
            item.password.clone_from(&dropped.password);
            item.urls = vec![dropped.url.clone()];
            let place = To::of_saved(
                &dropped.url,
                &dropped.app_signer_history,
                &dropped.app_signer_history_sha512,
            );
            let link = match (&place, &dropped.site) {
                (Some(To::App(app)), Some(site)) => Some(DropLink {
                    app: app.clone(),
                    site: site.clone(),
                }),
                _ => None,
            };
            item.reprompt = account_logins(vault, &dropped.username).any(|(_, saved)| {
                saved.reprompt
                    && match &place {
                        Some(place) => place.fits(&saved) || place.fits_legacy(&saved),
                        // Queued before the upgrade: keep the old guard and leave the facet unbound.
                        None => legacy_package(&dropped.url).is_some_and(|package| {
                            saved
                                .urls
                                .iter()
                                .any(|url| legacy_app_matches(url, package))
                        }),
                    }
            });
            Some(Waiting {
                id: drop_box::entry_id(entry),
                item,
                link,
            })
        })
        .collect()
}

/// Removes only the entries already accounted for by a successful vault commit.
pub(crate) fn remove_imported(folder: &Path, vault_id: &str, imported: &[ItemId]) {
    let Ok(_hold) = DROP_BOX.lock() else { return };
    if let Some(mut file) = read_drop(folder, vault_id) {
        file.entries
            .retain(|entry| !imported.contains(&drop_box::entry_id(entry)));
        write_drop(folder, vault_id, &file);
    }
}

fn make_drop_box(folder: &Path, vault: &Vault) {
    let id = vault.id_hex();
    let path = drop_path(folder, &id);
    // Preserve an existing box when it failed to read or decrypt.
    #[cfg(not(target_arch = "wasm32"))]
    if !path
        .symlink_metadata()
        .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
    {
        return;
    }
    #[cfg(target_arch = "wasm32")]
    if files::read_any(&path).is_ok() {
        return;
    }
    let Ok(key) = DropBoxKey::generate() else {
        return;
    };
    let Ok(sealed_key) = key.seal_with(vault) else {
        return;
    };
    write_drop(
        folder,
        &id,
        &DropFile {
            public_key: key.public_key(),
            sealed_key,
            entries: Vec::new(),
        },
    );
}

/// A new login `item` (one site or app address, a username, a password) given to the one login
/// already saved like it (`Vault::similar_logins`): `Same` when that one has its password
/// already, `Replaced` when its password changed (the old one goes into its history) and it
/// has `item`'s address too; `None` when there is none, several, or one behind the item lock
/// (that one isn't changed without its check: the caller adds `item` as a login of its own).
fn into_alike(vault: &mut Vault, item: &ItemData) -> vault_core::Result<Option<Kept>> {
    let alike: Vec<(ItemId, ItemData)> = vault
        .similar_logins(item, None)
        .into_iter()
        .filter_map(|id| Some((id, vault.get_item(&id).ok()?)))
        .collect();
    if alike.iter().any(|(_, saved)| behind_lock(vault, saved)) {
        return Ok(None);
    }
    if alike
        .iter()
        .any(|(_, saved)| saved.password == item.password)
    {
        return Ok(Some(Kept::Same));
    }
    let [(id, saved)] = alike.as_slice() else {
        return Ok(None);
    };
    let mut saved = saved.clone();
    saved.password.clone_from(&item.password);
    for url in &item.urls {
        if !saved.urls.contains(url) {
            saved.urls.push(url.clone());
        }
    }
    vault.update_item(id, &saved)?;
    Ok(Some(Kept::Replaced))
}

/// What a login saved while the vault was locked did at the unlock ([`bring_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    /// A login of its own.
    Added,
    /// The one login already saved like it took its password.
    Updated,
    /// It was there already (that login has its password, or an earlier unlock added it).
    There,
}

/// Brings a login from the drop box into the open `vault`: into the one login saved like it
/// when there is one ([`into_alike`]), else as a login of its own. Again for the same entry
/// (a save that failed before its entry left the drop box), it finds itself there.
pub(crate) fn bring_in(vault: &mut Vault, login: &Waiting) -> vault_core::Result<Arrival> {
    if !login.item.reprompt {
        match into_alike(vault, &login.item)? {
            Some(Kept::Same) => return Ok(Arrival::There),
            Some(_) => return Ok(Arrival::Updated),
            None => {}
        }
    }
    Ok(if vault.add_item_once(login.id, &login.item)? {
        Arrival::Added
    } else {
        Arrival::There
    })
}

/// What a login saved from another app did to the open vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// It was there already.
    Same,
    /// The login saved there for the same place and username has the new password (the old
    /// one went into its history), or its legacy app facet was explicitly rebound.
    Replaced,
    /// A new login.
    Added,
    /// A new login, beside one for the same place and username that is behind the item lock:
    /// that one stays as it is, and the new one is behind the lock as well.
    AddedBeside,
}

/// Adds a login saved from another app to the open `vault`: the password of a login already
/// saved there for the same place and username changes, else a new login is made. Android's
/// save confirmation may also rebind a legacy package-only app facet to the verified signer
/// shown in that confirmation; fills never use or change a legacy facet.
///
/// A login behind the item lock is never changed here ([`behind_lock`]), nor is its password
/// compared with the new one: the person's "Save" in another app isn't the item's check. The
/// new password is kept as a login of its own, so it isn't lost, and the person sorts the two
/// out in the app.
#[cfg(test)]
pub(crate) fn save_into(
    vault: &mut Vault,
    from: &Recipient,
    username: &str,
    password: &str,
) -> vault_core::Result<Kept> {
    save_offering_link(vault, from, username, password).map(|(kept, _)| kept)
}

/// [`save_into`], and when the new login is an app's that a site lists ([`To::Linked`]) and
/// the vault has logins of that site for the same username, the offer to link the app to one
/// of them ([`link_into`]). Nothing is linked here.
pub(crate) fn save_offering_link(
    vault: &mut Vault,
    from: &Recipient,
    username: &str,
    password: &str,
) -> vault_core::Result<(Kept, Option<LinkOffer>)> {
    let kept = save_kept(vault, from, username, password)?;
    let offer = match (&kept, &from.0) {
        (Kept::Added, To::Linked(app, site)) => {
            let address = app.address();
            account_logins(vault, username)
                .filter(|(_, saved)| saved.urls == [address.clone()])
                .map(|(id, _)| id)
                .last()
                .and_then(|app_item| link_offer(vault, app, site, app_item))
        }
        _ => None,
    };
    Ok((kept, offer))
}

/// Logins of a site that lists an app, which that app could use instead of the login of its
/// own saved just now: the one the person picks gets the app's address, the app's login goes
/// to the trash. Made only by [`save_offering_link`] and [`DropLink::offer`]: the site's list
/// was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkOffer {
    /// The app's login saved just now.
    app_item: ItemId,
    /// The app's signed address.
    address: String,
    /// The site, for the question.
    pub site: String,
    /// The app's package, for the question.
    pub package: String,
    /// The site's logins for that username, by title; never one behind the item lock.
    pub choices: Vec<LinkChoice>,
}

/// One of the site's logins a [`LinkOffer`] names: nothing secret, all of it shown while the
/// vault is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkChoice {
    item: ItemId,
    pub title: String,
    pub username: String,
    /// Its address that fits the site, as the list shows it (`bank.example`).
    pub website: String,
    /// It has the password the app saved: linking it changes no password.
    pub same_password: bool,
}

/// The offer for the app's login `app_item`, just added: the logins of `site` for its
/// username that it could share instead. A login behind the item lock is left out: its
/// password isn't compared nor is it changed without its check, which the save prompt of
/// another app (or the unlock) is not; the person can still add the app to it in the editor.
fn link_offer(vault: &Vault, app: &App, site: &str, app_item: ItemId) -> Option<LinkOffer> {
    let own = vault.get_item(&app_item).ok()?;
    if own.username.trim().is_empty() || behind_lock(vault, &own) {
        return None;
    }
    let at_site = To::Site(site.to_owned());
    let mut choices: Vec<LinkChoice> = account_logins(vault, &own.username)
        .filter(|(id, item)| {
            *id != app_item
                && item.is_active()
                && !item.is_critical()
                && at_site.fits(item)
                && !app.fits_any(item)
                && !behind_lock(vault, item)
        })
        .map(|(id, item)| LinkChoice {
            item: id,
            website: item
                .urls
                .iter()
                .find(|url| site_matches(url, site))
                .map(|url| url.strip_prefix("https://").unwrap_or(url))
                .unwrap_or(site)
                .trim_end_matches('/')
                .to_owned(),
            same_password: item.password == own.password,
            title: item.title.clone(),
            username: item.username.clone(),
        })
        .collect();
    if choices.is_empty() {
        return None;
    }
    choices.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then_with(|| a.website.cmp(&b.website))
    });
    Some(LinkOffer {
        app_item,
        address: app.address(),
        site: site.to_owned(),
        package: app.package.clone(),
        choices,
    })
}

impl App {
    /// Whether `item` has an address of this app already (its signer or another).
    fn fits_any(&self, item: &ItemData) -> bool {
        item.urls
            .iter()
            .any(|url| app_address::parse(url).is_some_and(|app| app.package == self.package))
    }
}

/// What the person's answer to a [`LinkOffer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Linked {
    /// The site login has the app's address (and, when asked, the app's password); the app's
    /// own login is in the trash.
    Linked,
    /// Nothing changed: the logins are no longer as they were offered, the choice isn't one of
    /// the offer's, or the passwords differ and the person didn't take the new one.
    Unchanged,
}

/// Links the app of `offer` to the site's login the person chose (`choice`, of
/// [`LinkOffer::choices`]): that login's password stays unless `take_password` (the app's then
/// replaces it, the old one in its history); with different passwords and no `take_password`,
/// nothing is linked. Everything is checked again: the two logins must still be what was
/// offered, out of the item lock.
pub(crate) fn link_into(
    vault: &mut Vault,
    offer: &LinkOffer,
    choice: usize,
    take_password: bool,
) -> vault_core::Result<Linked> {
    let Some(chosen) = offer.choices.get(choice) else {
        return Ok(Linked::Unchanged);
    };
    let (Ok(mut site), Ok(app)) = (
        vault.get_item(&chosen.item),
        vault.get_item(&offer.app_item),
    ) else {
        return Ok(Linked::Unchanged);
    };
    let at_site = To::Site(offer.site.clone());
    let still = site.kind == ItemKind::Login
        && app.kind == ItemKind::Login
        && site.is_active()
        && app.is_active()
        && !site.is_critical()
        && at_site.fits(&site)
        && site.username == app.username
        && app.urls == [offer.address.clone()]
        && !behind_lock(vault, &site)
        && !behind_lock(vault, &app);
    if !still {
        return Ok(Linked::Unchanged);
    }
    if site.password != app.password {
        if !take_password || app.password.is_empty() {
            return Ok(Linked::Unchanged);
        }
        site.password.clone_from(&app.password);
    }
    if !site
        .urls
        .iter()
        .any(|url| app_facet(url).is_some() && app_facet(url) == app_facet(&offer.address))
    {
        site.urls.push(offer.address.clone());
    }
    vault.update_item(&chosen.item, &site)?;
    vault.trash_item(&offer.app_item)?;
    Ok(Linked::Linked)
}

fn save_kept(
    vault: &mut Vault,
    from: &Recipient,
    username: &str,
    password: &str,
) -> vault_core::Result<Kept> {
    if password.is_empty() {
        return Ok(Kept::Same);
    }
    // A save from an app that a site lists changes only the app's own logins: the site's
    // word lets the app sign in with them, not rewrite them.
    let own;
    let from = match &from.0 {
        To::Linked(app, _) => {
            own = Recipient(To::App(app.clone()));
            &own
        }
        _ => from,
    };
    let mut current = Vec::new();
    let mut legacy = Vec::new();
    for (id, item) in account_logins(vault, username) {
        if from.0.fits(&item) {
            current.push((id, item));
        } else if from.0.fits_legacy(&item) {
            legacy.push((id, item));
        }
    }
    let (mut locked, open): (Vec<_>, Vec<_>) = current
        .into_iter()
        .partition(|(_, item)| behind_lock(vault, item));
    match open.into_iter().next() {
        Some((_, item)) if item.password == password => Ok(Kept::Same),
        Some((id, mut item)) => {
            item.password = password.to_owned();
            vault.update_item(&id, &item)?;
            Ok(Kept::Replaced)
        }
        None => {
            let (legacy_locked, mut legacy_open): (Vec<_>, Vec<_>) = legacy
                .into_iter()
                .partition(|(_, item)| behind_lock(vault, item));
            locked.extend(legacy_locked);
            // A save confirms the package and signer, but does not select among legacy items.
            if locked.is_empty()
                && legacy_open.len() == 1
                && let Some((id, mut item)) = legacy_open.pop()
                && let Some(app) = from.0.app()
                && app.bind_legacy(&mut item)
            {
                item.password = password.to_owned();
                vault.update_item(&id, &item)?;
                return Ok(Kept::Replaced);
            }
            let (title, url) = place_of(from);
            let mut item = ItemData::new(ItemKind::Login, &title);
            item.username = username.to_owned();
            item.password = password.to_owned();
            item.urls = vec![url];
            // The same account saved under another spelling of the place (`www.`, another
            // case of the username): that login takes the password, not a second copy.
            if locked.is_empty()
                && let Some(kept) = into_alike(vault, &item)?
            {
                return Ok(kept);
            }
            // The account is one the person keeps behind the item lock: so is its new password.
            item.reprompt = locked.iter().any(|(_, item)| item.reprompt);
            vault.add_item(&item)?;
            Ok(if locked.is_empty() {
                Kept::Added
            } else {
                Kept::AddedBeside
            })
        }
    }
}

#[cfg(test)]
mod tests;
