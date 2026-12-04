//! Website icons — opt-in (Settings → Website icons).
//!
//! Privacy model:
//! - Icons are requested **directly from each site** (no third-party icon service), HTTPS only,
//!   and only for sites saved in the vault. A site on its own port (`https://192.168.1.10:8443`)
//!   is asked on that port. When the saved address gives nothing, the same site under `www.`
//!   (or without it) and its registrable domain (`bank.example` for `login.bank.example`) are
//!   asked too.
//! - Each request is made as a browser makes it (a common browser's User-Agent, a fixed
//!   `en-US` language, the usual `Accept` and `Sec-Fetch-*` headers), so many sites that turn
//!   other programs away answer, and the request doesn't single out this app or the person's
//!   language. Cookies a site sets while it is asked are sent back to it during that one
//!   fetch only, in memory; none is kept or sent anywhere else.
//! - A site whose certificate isn't trusted (its own, self-signed one, as routers and NAS boxes
//!   have, or an expired or wrong one) gets no picture from it: nothing it sends is used. The
//!   item shows a globe with a warning mark instead ([`Fetched::Untrusted`]), so it reads as
//!   "a web address whose identity couldn't be checked". On Windows the system's own check
//!   decides, as for the browser extension's site check.
//! - When a site gives no icon (it turns the request away, or builds its page with scripts) and
//!   it is one of the well-known sites with a bundled brand mark (Simple Icons, CC0), that
//!   mark is shown instead, offline ([`marks`]).
//! - Downloaded icons go into the sealed vault and travel with its sync copies. A sealed
//!   per-device cache (`Vault::seal_local`) keeps downloads and fetch outcomes. Missing
//!   icons are retried after a week, unreachable sites after a day.
//! - Even so, someone watching the network can see which sites were contacted. That is why the
//!   feature is off until the user turns it on.
//! - A site on the internet can't send the fetcher into this computer or the local network:
//!   the links in its page and its redirects reach public addresses only, checked as each
//!   name is looked up ([`Reach`]). A site saved with a local address (a router, a NAS) is
//!   asked at the addresses its name had when the fetch began.
//!
//! Every downloaded image is untrusted input: size-limited, decoded by pure-Rust decoders with
//! allocation limits (SVG drawn without fetching anything it links to), and reduced to a
//! 64 × 64 RGBA bitmap.

mod client;
mod marks;
mod page;
mod picture;
#[cfg(test)]
mod tests;

use std::{
    borrow::Cow,
    collections::{BTreeMap, VecDeque},
    io::Cursor,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use client::{Client, Kind, NoAnswer, Profile, Setup};
pub use page::{icon_links, manifest_icons, resolve};
pub use picture::decode;
use serde::{Deserialize, Serialize};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};

pub const ICON_SIZE: u32 = 64;

/// A bundled site mark. This lookup never contacts a site.
pub fn bundled_mark(host: &str) -> Option<&'static [u8]> {
    marks::pixels(&cache_key(host))
}
/// The User-Agent every request carries: a current desktop Chrome's, as most visitors send.
/// Refresh it with the bundled lists (`tools/site-lists`), about twice a year.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
/// The User-Agent of the second, plain request, for the sites that refuse a browser's
/// User-Agent without a browser's handshake.
const PLAIN_USER_AGENT: &str = "Mozilla/5.0 (compatible; vault icon fetcher)";
/// Icon links tried from the page itself; the usual places (`/favicon.ico`…) are tried after
/// them in any case.
const MAX_PAGE_CANDIDATES: usize = 7;
/// A site that answered without an icon is asked again after a week; one that couldn't be
/// reached (no connection, a timeout, "too many requests", a server error) after a day.
const RETRY_MISSING_AFTER_SECS: u64 = 7 * 24 * 3600;
const RETRY_UNREACHABLE_AFTER_SECS: u64 = 24 * 3600;
/// How many sites are asked at once.
pub const PARALLEL_FETCHES: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Entry {
    /// 64 × 64 RGBA pixels.
    Rgba(Vec<u8>),
    /// Looked for and not found (retried after a week).
    Missing { checked_at: u64 },
    /// The site answers, but its certificate isn't trusted: shown as a globe (retried after a
    /// week, in case it gets a proper certificate).
    Untrusted { checked_at: u64 },
    /// The site couldn't be reached (retried after a day). Added after the others, so a cache
    /// written before it still reads.
    Unreachable { checked_at: u64 },
}

/// What looking for an icon found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// 64 × 64 RGBA pixels.
    Icon(Vec<u8>),
    /// The site answered only without the certificate check: no picture is taken from it.
    Untrusted,
    /// The site answered, with nothing usable.
    Missing,
    /// Nothing answered (no connection, a timeout, a site that asks to wait or fails).
    Unreachable,
}

impl Fetched {
    /// Something is drawn for it (its icon or the globe). A bundled mark may still stand for a
    /// site with nothing: [`IconCache::insert`] says whether something shows.
    pub fn shows(&self) -> bool {
        matches!(self, Self::Icon(_) | Self::Untrusted)
    }
}

/// The picture for a site whose certificate isn't trusted (self-signed, expired, for another
/// name): an amber shield with a warning mark on a slate tile (Lucide's "shield-alert"), so it
/// reads as "this site's certificate isn't one the system trusts", not as a missing icon.
fn untrusted_icon() -> &'static [u8] {
    static ICON: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    ICON.get_or_init(|| {
        const SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
            <rect width="24" height="24" rx="5.5" fill="#3E4A5A"/>
            <g transform="translate(3.6 3.6) scale(0.7)" fill="none" stroke="#E7A33E"
                stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>
                <path d="M12 8v4 M12 16h.01"/>
            </g>
        </svg>"##;
        picture::decode_svg(SVG.as_bytes())
            .unwrap_or_else(|| vec![0; (ICON_SIZE * ICON_SIZE * 4) as usize])
    })
}

/// Icons by host (lowercase, without `www.`).
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct IconCache {
    entries: BTreeMap<String, Entry>,
}

impl IconCache {
    /// What to draw for a key: its icon, the globe of an untrusted site, or the bundled mark of
    /// a well-known site that gave nothing.
    pub fn get(&self, host: &str) -> Option<&[u8]> {
        match self.entries.get(host)? {
            Entry::Rgba(pixels) if valid_pixels(pixels) => Some(pixels),
            Entry::Rgba(_) => None,
            Entry::Untrusted { .. } => Some(untrusted_icon()),
            Entry::Missing { .. } | Entry::Unreachable { .. } => marks::pixels(host),
        }
    }

    /// Draws a synced bitmap before local fallback, while preserving this device's
    /// certificate warning if it learned that the site is untrusted here.
    pub fn get_with_vault(
        &self,
        key: &str,
        vault: Option<&vault_core::Vault>,
    ) -> Option<Cow<'_, [u8]>> {
        if self.untrusted(key) {
            return self.get(key).map(Cow::Borrowed);
        }
        vault
            .and_then(|vault| vault.website_icon(key))
            .and_then(synced_pixels)
            .map(Cow::Owned)
            .or_else(|| self.get(key).map(Cow::Borrowed))
    }

    fn untrusted(&self, key: &str) -> bool {
        matches!(self.entries.get(key), Some(Entry::Untrusted { .. }))
    }

    fn downloaded(&self, key: &str) -> Option<&[u8]> {
        match self.entries.get(key) {
            Some(Entry::Rgba(pixels)) if valid_pixels(pixels) => Some(pixels),
            _ => None,
        }
    }

    pub fn needs_fetch(&self, host: &str) -> bool {
        let waited = |checked_at: u64, wait: u64| now().saturating_sub(checked_at) > wait;
        match self.entries.get(host) {
            None => true,
            Some(Entry::Missing { checked_at } | Entry::Untrusted { checked_at }) => {
                waited(*checked_at, RETRY_MISSING_AFTER_SECS)
            }
            Some(Entry::Unreachable { checked_at }) => {
                waited(*checked_at, RETRY_UNREACHABLE_AFTER_SECS)
            }
            // Kept by an older version, which took a site's wide logo (its name written out)
            // for its icon: looked for again.
            Some(Entry::Rgba(pixels)) => !valid_pixels(pixels),
        }
    }

    /// Keeps what a fetch found, and says whether something now shows for `host` (its icon,
    /// the globe, or a bundled mark).
    pub fn insert(&mut self, host: String, icon: Fetched) -> bool {
        let entry = match icon {
            Fetched::Icon(pixels) if pixels.len() == (ICON_SIZE * ICON_SIZE * 4) as usize => {
                Entry::Rgba(picture::on_plate_if_needed(pixels))
            }
            Fetched::Untrusted => Entry::Untrusted { checked_at: now() },
            Fetched::Unreachable => Entry::Unreachable { checked_at: now() },
            _ => Entry::Missing { checked_at: now() },
        };
        self.entries.insert(host.clone(), entry);
        self.get(&host).is_some()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    /// Reads a cache back. Icons kept by an older version that one of the themes would hide (a
    /// dark see-through mark) are put on their plate now.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut cache: Self = postcard::from_bytes(bytes).ok()?;
        for entry in cache.entries.values_mut() {
            if let Entry::Rgba(pixels) = entry {
                *pixels = picture::on_plate_if_needed(std::mem::take(pixels));
            }
        }
        Some(cache)
    }
}

/// Work for saved icon sources: re-use an existing vault image or a local download before
/// asking the site. Only successful downloads are kept in the synced vault body.
#[derive(Debug, Default)]
pub struct VaultIconBatch {
    cached: Vec<(String, Vec<u8>)>,
    fetch: Vec<(String, IconSource)>,
}

impl VaultIconBatch {
    pub fn new(
        vault: &vault_core::Vault,
        cache: &IconCache,
        sources: impl Iterator<Item = IconSource>,
    ) -> Self {
        let mut work = Self::default();
        let sources: BTreeMap<_, _> = sources.map(|source| (source.key(), source)).collect();
        for (key, source) in sources {
            if vault.website_icon(&key).is_some() && !cache.untrusted(&key) {
                continue;
            }
            if let Some(pixels) = cache.downloaded(&key) {
                if work.cached.len() < vault_core::MAX_WEBSITE_ICONS
                    && vault.can_remember_website_icon(&key)
                {
                    work.cached.push((key, pixels.to_vec()));
                }
            } else if cache.needs_fetch(&key) {
                work.fetch.push((key, source));
            }
        }
        work
    }

    pub fn is_empty(&self) -> bool {
        self.cached.is_empty() && self.fetch.is_empty()
    }

    /// Compress the local downloads and fetch missing ones off the UI thread.
    pub fn run(
        self,
        keep_going: impl Fn() -> bool + Sync,
        each: impl Fn(String, Fetched) + Sync,
    ) -> Vec<(String, Vec<u8>)> {
        let encoded = Mutex::new(
            self.cached
                .into_iter()
                .take_while(|_| keep_going())
                .filter_map(|(key, pixels)| synced_png(&pixels).map(|bytes| (key, bytes)))
                .collect::<Vec<_>>(),
        );
        if self.fetch.is_empty() {
            return encoded
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        fetch_many(self.fetch, &keep_going, |key, result| {
            if keep_going() {
                if let Fetched::Icon(pixels) = &result
                    && valid_pixels(pixels)
                    && let Some(bytes) = synced_png(&picture::on_plate_if_needed(pixels.clone()))
                {
                    let mut encoded = encoded
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if encoded.len() < vault_core::MAX_WEBSITE_ICONS {
                        encoded.push((key.clone(), bytes));
                    }
                }
                each(key, result);
            }
        });
        encoded
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn valid_pixels(pixels: &[u8]) -> bool {
    pixels.len() == (ICON_SIZE * ICON_SIZE * 4) as usize && !picture::is_banner(pixels)
}

/// Encodes a normalized icon for the bounded, synced table in the vault.
pub fn synced_png(pixels: &[u8]) -> Option<Vec<u8>> {
    use image::ImageEncoder as _;
    let picture = image::RgbaImage::from_raw(ICON_SIZE, ICON_SIZE, pixels.to_vec())?;
    let encode = |picture: &image::RgbaImage| {
        use image::codecs::png::{CompressionType, FilterType, PngEncoder};
        let mut bytes = Vec::new();
        PngEncoder::new_with_quality(&mut bytes, CompressionType::Best, FilterType::Adaptive)
            .write_image(
                picture,
                picture.width(),
                picture.height(),
                image::ExtendedColorType::Rgba8,
            )
            .ok()?;
        (bytes.len() <= vault_core::MAX_WEBSITE_ICON_BYTES).then_some(bytes)
    };
    encode(&picture).or_else(|| {
        encode(&image::imageops::resize(
            &picture,
            32,
            32,
            image::imageops::FilterType::Triangle,
        ))
    })
}

fn synced_pixels(bytes: &[u8]) -> Option<Vec<u8>> {
    use image::imageops::{FilterType, resize};
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), image::ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(ICON_SIZE);
    limits.max_image_height = Some(ICON_SIZE);
    limits.max_alloc = Some(64 * 1024);
    reader.limits(limits);
    let rgba = reader.decode().ok()?.into_rgba8();
    let pixels = match rgba.dimensions() {
        (ICON_SIZE, ICON_SIZE) => rgba.into_raw(),
        (32, 32) => resize(&rgba, ICON_SIZE, ICON_SIZE, FilterType::Triangle).into_raw(),
        _ => return None,
    };
    valid_pixels(&pixels).then_some(pixels)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Encodes a normalized site icon for a local consumer.
pub fn png(pixels: &[u8]) -> Option<Vec<u8>> {
    let picture = image::RgbaImage::from_raw(ICON_SIZE, ICON_SIZE, pixels.to_vec())?;
    let mut png = Vec::new();
    picture
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .ok()?;
    Some(png)
}

/// An icon of the cache (64 × 64 RGBA) as a `data:` address of a PNG, for the browser
/// extension's window: it shows the app's icons without fetching anything itself.
pub fn data_url(pixels: &[u8]) -> Option<String> {
    use base64::Engine as _;
    let png = png(pixels)?;
    Some(format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png)
    ))
}

/// The site part of a URL: its host, lowercase, with the port when it isn't the usual one
/// (`192.168.1.10:8443`). `None` for anything that isn't a plain web address.
pub fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") =>
        {
            rest
        }
        Some(_) => return None,
        None => url,
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()?
        .rsplit('@')
        .next()?
        .to_lowercase();
    let (host, port) = split_port(&authority)?;
    let valid = if let Some(inner) = host.strip_prefix('[') {
        // An IPv6 address in brackets.
        inner.strip_suffix(']').is_some_and(|address| {
            address.contains(':')
                && address
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        })
    } else {
        !host.is_empty()
            && host.contains('.')
            && !host.starts_with('.')
            && !host.ends_with('.')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    };
    if !valid {
        return None;
    }
    Some(match port {
        Some(port) if port != 443 && port != 80 => format!("{host}:{port}"),
        _ => host.to_owned(),
    })
}

/// `host:port` → host and port (`[::1]:8443` too). `None` for a port that isn't a number.
fn split_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        (host, rest.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port.filter(|port| !port.is_empty()) {
        Some(port) => Some(port.parse::<u16>().ok()?),
        None => None,
    };
    Some((host, port))
}

/// Cache key for a site: `www.github.com` and `github.com` share one icon.
pub fn cache_key(host: &str) -> String {
    host.strip_prefix("www.").unwrap_or(host).to_owned()
}

/// Where a chosen icon comes from: a website (its own icon) or a direct link to a picture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconSource {
    /// A site (host and port) whose icon is looked up like any saved site.
    Site(String),
    /// An `https://` link to a PNG, JPEG, GIF, WebP, BMP, ICO or SVG file.
    Image(String),
}

const IMAGE_EXTENSIONS: [&str; 8] = [
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svg",
];

impl IconSource {
    /// Reads what the user typed: a link whose path ends in a picture extension is a picture,
    /// anything else with a usable host is a website. HTTP links are upgraded to HTTPS.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let lower = text.to_ascii_lowercase();
        let path = lower.split(['?', '#']).next().unwrap_or_default();
        let after_host = path.split_once("://").map_or(path, |(_, rest)| rest);
        let has_path = after_host.contains('/');
        if has_path && IMAGE_EXTENSIONS.iter().any(|ext| path.ends_with(ext)) {
            host_of(text)?;
            let rest = match text.split_once("://") {
                Some((_, rest)) => rest,
                None => text,
            };
            return Some(Self::Image(format!("https://{rest}")));
        }
        host_of(text).map(Self::Site)
    }

    /// Key in the icon cache.
    pub fn key(&self) -> String {
        match self {
            Self::Site(host) => cache_key(host),
            Self::Image(url) => format!("img:{url}"),
        }
    }

    /// Downloads and decodes the picture. Blocking; call from a worker thread.
    pub fn fetch(&self) -> Fetched {
        match self {
            Self::Site(host) => fetch(host),
            Self::Image(url) => {
                let site = host_of(url).unwrap_or_default();
                let reach = Reach::of(&site);
                let setup = Setup::INTERNET;
                let client = Client::new(&setup, &reach, &site, Profile::Browser);
                match client.get(url, Kind::Image) {
                    Ok(answer) if answer.success() => {
                        decode(&answer.body).map_or(Fetched::Missing, Fetched::Icon)
                    }
                    Ok(_) => Fetched::Missing,
                    Err(why) => untrusted_or_unreachable(&setup, url, why, &reach),
                }
            }
        }
    }
}

/// Fetches the icons of many sources, [`PARALLEL_FETCHES`] at a time, handing each result to
/// `each` as it comes (from the worker that found it). Stops taking new sources once
/// `keep_going` says no. Blocking; call from a worker thread.
pub fn fetch_many<F, G>(sources: Vec<(String, IconSource)>, keep_going: G, each: F)
where
    F: Fn(String, Fetched) + Sync,
    G: Fn() -> bool + Sync,
{
    let queue = Mutex::new(sources.into_iter().collect::<VecDeque<_>>());
    std::thread::scope(|scope| {
        for _ in 0..PARALLEL_FETCHES {
            scope.spawn(|| {
                loop {
                    if !keep_going() {
                        return;
                    }
                    let next = queue
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .pop_front();
                    let Some((key, source)) = next else {
                        return;
                    };
                    let icon = source.fetch();
                    each(key, icon);
                }
            });
        }
    });
}

/// After a request refused on its certificate: [`Fetched::Untrusted`] when the address
/// answers once its certificate goes unchecked (nothing of that answer is used), else
/// [`Fetched::Unreachable`]. Other failures (a timeout, a cut connection) are only
/// unreachable: a site that was slow once isn't marked as untrusted.
fn untrusted_or_unreachable(setup: &Setup, url: &str, why: NoAnswer, reach: &Reach) -> Fetched {
    let site = page::origin_of(url)
        .and_then(|origin| origin.split_once("://"))
        .map_or("", |(_, site)| site);
    if why == NoAnswer::Certificate
        && Client::new(setup, reach, site, Profile::Unchecked)
            .get(url, Kind::Page)
            .is_ok()
    {
        Fetched::Untrusted
    } else {
        Fetched::Unreachable
    }
}

/// Which addresses one fetch may reach. A site on the internet can't send the fetcher into
/// this computer or the local network: the links in its page and its redirects reach public
/// addresses only, checked as each name is looked up (so a name that is made to point home
/// halfway is caught too). A saved local IP or localhost may be reached at its saved port.
#[derive(Debug, Clone)]
struct Reach {
    /// The saved site's host, lowercase, without brackets.
    host: String,
    /// Where a local site is; `None` for a site on the internet.
    local: Option<Vec<IpAddr>>,
    port: Option<u16>,
}

impl Reach {
    /// For a site given as `host[:port]`.
    fn of(site: &str) -> Self {
        let (host, port) = split_port(site).unwrap_or((site, None));
        let host = bare_host(host);
        let local = if let Ok(ip) = host.parse::<IpAddr>() {
            (!is_public(ip)).then(|| vec![ip])
        } else if host == "localhost" {
            Some(vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()])
        } else {
            None
        };
        Self { host, local, port }
    }

    fn is_local(&self) -> bool {
        self.local.is_some()
    }
}

fn bare_host(host: &str) -> String {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

impl Resolver for Reach {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().map(bare_host).unwrap_or_default();
        let default_port = if uri.scheme_str() == Some("http") {
            80
        } else {
            443
        };
        let port = uri.port_u16().unwrap_or(default_port);
        if let Some(local) = &self.local
            && host == self.host
            && port == self.port.unwrap_or(default_port)
        {
            let mut pinned = self.empty();
            for ip in local.iter().take(16) {
                pinned.push(SocketAddr::new(*ip, port));
            }
            return Ok(pinned);
        }
        PublicAddresses.resolve(uri, config, timeout)
    }
}

/// Filters the addresses returned to the connector, so it connects to one it checked.
#[derive(Debug)]
pub(crate) struct PublicAddresses;

impl Resolver for PublicAddresses {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let found = DefaultResolver::default().resolve(uri, config, timeout)?;
        let mut public = self.empty();
        for address in found.iter().filter(|address| is_public(address.ip())) {
            public.push(*address);
        }
        if public.is_empty() {
            Err(ureq::Error::HostNotFound)
        } else {
            Ok(public)
        }
    }
}

/// Whether an address is out on the internet: not this computer, not a private, local or
/// shared network (Tailscale's and carriers' 100.64.0.0/10 included), and not one set aside
/// (documentation, benchmarks, multicast, IPv6 forms that carry an IPv4 address).
fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && (18..20).contains(&b)))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // NAT64 (an IPv6-only network reaching IPv4 sites): the IPv4 address inside counts.
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
                let inside = (u32::from(s[6]) << 16) | u32::from(s[7]);
                return is_public(IpAddr::V4(Ipv4Addr::from(inside)));
            }
            // Global unicast, but not 6to4 or Teredo (an IPv4 address of any kind inside) or
            // documentation.
            (s[0] & 0xe000) == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8))
        }
    }
}

/// Fetches and decodes the best icon for `site` (a host, maybe with a port). Blocking; call
/// from a worker thread.
pub fn fetch(site: &str) -> Fetched {
    fetch_with(site, &Setup::INTERNET)
}

/// What asking one host found.
enum Look {
    Icon(Vec<u8>),
    /// It answered, without an icon; `busy` when its home asked to wait or failed (429, 5xx).
    Nothing {
        busy: bool,
    },
    NoAnswer(NoAnswer),
}

fn fetch_with(site: &str, setup: &Setup) -> Fetched {
    let reach = Reach::of(site);
    let hosts = hosts_to_try(site, &reach);
    let mut answered_without = Vec::new();
    let mut busy = false;
    let mut refused = None;
    let browser = Client::new(setup, &reach, site, Profile::Browser);
    for (index, host) in hosts.iter().enumerate() {
        match look_at(&browser, host) {
            Look::Icon(pixels) => return Fetched::Icon(pixels),
            Look::Nothing { busy: true } => busy = true,
            Look::Nothing { busy: false } => answered_without.push(host),
            Look::NoAnswer(why) if index == 0 => refused = Some(why),
            Look::NoAnswer(_) => {}
        }
    }
    // Asked plainly where the browser's request got an answer but no icon: some sites refuse
    // a browser's User-Agent that comes without a browser's handshake.
    if !answered_without.is_empty() {
        let plain = Client::new(setup, &reach, site, Profile::Plain);
        for host in &answered_without {
            if let Look::Icon(pixels) = look_at(&plain, host) {
                return Fetched::Icon(pixels);
            }
        }
        return Fetched::Missing;
    }
    if busy {
        Fetched::Unreachable
    } else {
        let home = format!("{}://{site}/", setup.scheme);
        untrusted_or_unreachable(setup, &home, refused.unwrap_or(NoAnswer::Other), &reach)
    }
}

/// The hosts asked for a site's icon, in turn until one gives it: the site; the same site
/// under `www.` (or without it); its registrable domain. A local site (a router, a NAS), an
/// address and a site on its own port are asked only as saved.
fn hosts_to_try(site: &str, reach: &Reach) -> Vec<String> {
    let mut hosts = vec![site.to_owned()];
    if reach.is_local() || site.contains([':', '[']) || site.parse::<IpAddr>().is_ok() {
        return hosts;
    }
    let bare = site.strip_prefix("www.").unwrap_or(site);
    let registrable = psl::domain_str(bare);
    if site.starts_with("www.") {
        hosts.push(bare.to_owned());
    } else if registrable == Some(site) {
        hosts.push(format!("www.{site}"));
    }
    if let Some(registrable) = registrable
        && !hosts.iter().any(|host| host == registrable)
    {
        hosts.push(registrable.to_owned());
    }
    hosts
}

/// Asks one host for its icon: its home page (and the page a `<meta refresh>` there sends to,
/// when the home names no icon), the icons it links to and those of its web app manifest,
/// then the usual places.
fn look_at(client: &Client, host: &str) -> Look {
    let scheme = client.scheme();
    let origin = format!("{scheme}://{host}");
    let home = match client.get(&format!("{origin}/"), Kind::Page) {
        Ok(home) => home,
        Err(why) => return Look::NoAnswer(why),
    };
    let busy = home.status == 429 || home.status >= 500;
    let mut page = home;
    let mut candidates: Vec<String> = Vec::new();
    for hop in 0..2 {
        let html = String::from_utf8_lossy(&page.body).into_owned();
        let base = page::base_href(&html)
            .and_then(|href| page::resolve_in(&page.url, &href, scheme))
            .unwrap_or_else(|| page.url.clone());
        let links = icon_links(&html);
        if links.is_empty()
            && hop == 0
            && let Some(next) =
                page::meta_refresh(&html).and_then(|href| page::resolve_in(&base, &href, scheme))
            && let Ok(next) = client.get(&next, Kind::Page)
        {
            page = next;
            continue;
        }
        candidates.extend(
            links
                .iter()
                .filter_map(|href| page::resolve_in(&base, href, scheme))
                .take(MAX_PAGE_CANDIDATES),
        );
        // A web app manifest lists icons too (self-hosted apps often have only those).
        if let Some(manifest) =
            page::manifest_link(&html).and_then(|href| page::resolve_in(&base, &href, scheme))
            && let Ok(answer) = client.get(&manifest, Kind::Manifest)
            && answer.success()
        {
            candidates.extend(
                manifest_icons(&answer.body)
                    .iter()
                    .filter_map(|src| page::resolve_in(&answer.url, src, scheme))
                    .take(3),
            );
        }
        break;
    }
    // The usual places, where the page ended up (after its redirects) and on the host asked.
    let mut origins = vec![origin];
    if let Some(landed) = page::origin_of(&page.url) {
        origins.insert(0, landed.to_owned());
    }
    for origin in &origins {
        for path in ["/favicon.ico", "/apple-touch-icon.png", "/favicon.svg"] {
            candidates.push(format!("{origin}{path}"));
        }
    }
    let mut seen = std::collections::HashSet::new();
    candidates.retain(|url| seen.insert(url.clone()));

    candidates
        .iter()
        .find_map(|url| match client.get(url, Kind::Image) {
            Ok(answer) if answer.success() => decode(&answer.body),
            _ => None,
        })
        .map_or(Look::Nothing { busy }, Look::Icon)
}
