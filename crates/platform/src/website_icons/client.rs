//! The requests of one site's icon fetch: asked as a browser asks (its User-Agent and
//! headers), redirects followed here (an `http://` one upgraded, each new address checked by
//! [`Reach`]), cookies kept for this one fetch only and in memory, bodies read within limits
//! (unpacked from gzip within the same limits).

use std::{
    cell::{Cell, RefCell},
    io::Read,
    time::{Duration, Instant},
};

use super::{PLAIN_USER_AGENT, Reach, USER_AGENT, page};

/// How many redirects one request follows.
const MAX_REDIRECTS: usize = 10;
/// How many requests (redirects included) one site's fetch makes at most.
const MAX_REQUESTS: u32 = 48;
/// How long one site's fetch may take in all.
const SITE_DEADLINE: Duration = Duration::from_secs(40);
/// A page is read up to this much (its icon links are in its head); what is past it is left.
const PAGE_LIMIT: u64 = 1024 * 1024;
/// A picture or manifest bigger than this is no icon.
pub(super) const FILE_LIMIT: u64 = 512 * 1024;
/// Cookies kept at most for one fetch, and the longest one.
const MAX_COOKIES: usize = 40;
const MAX_COOKIE_LEN: usize = 4096;

/// How the fetch reaches sites: `https` (the apps), or `http` for the tests' local server.
#[derive(Debug, Clone, Copy)]
pub(super) struct Setup {
    pub scheme: &'static str,
}

impl Setup {
    pub const INTERNET: Self = Self { scheme: "https" };
}

/// How the requests present themselves. Most sites answer a browser's request best, and some
/// (behind Akamai's bot checks) answer nothing else; others (behind Cloudflare's) refuse a
/// browser's User-Agent that comes without a browser's TLS handshake and answer a plain
/// program's request. So a site is asked as a browser first, and plainly where that got
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Profile {
    /// A browser's User-Agent and headers ([`USER_AGENT`], `en-US`, `Sec-Fetch-*`, `Referer`).
    Browser,
    /// The app's own User-Agent, `Accept` alone.
    Plain,
    /// [`Profile::Plain`] without the certificate check: only to tell an untrusted site from
    /// one that is down, never to take a picture.
    Unchecked,
}

/// What is asked for, which decides the headers sent and how much is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Page,
    Manifest,
    Image,
}

/// Why a request got no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoAnswer {
    /// The site's certificate was refused (self-signed, expired, for another name…).
    Certificate,
    /// Anything else: no connection, a timeout, a refused or cut connection, too many
    /// redirects, the fetch's own limits reached.
    Other,
}

/// An answer: where it finally came from, its status and its body (read only for a page, or
/// for a manifest or picture that came with a success).
#[derive(Debug)]
pub(super) struct Answer {
    pub url: String,
    pub status: u16,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Debug)]
pub(super) struct Client<'a> {
    agent: ureq::Agent,
    setup: &'a Setup,
    /// The saved site's host (without its port), for `Sec-Fetch-Site`.
    site_host: String,
    /// The saved site's home, sent as the `Referer` of its pictures (as a browser does).
    referer: String,
    profile: Profile,
    jar: RefCell<Jar>,
    requests: Cell<u32>,
    deadline: Instant,
}

impl<'a> Client<'a> {
    /// A client for the fetch of `site`'s icon (`host[:port]`), asking as `profile` says.
    pub fn new(setup: &'a Setup, reach: &Reach, site: &str, profile: Profile) -> Self {
        let referer = format!("{}://{site}/", setup.scheme);
        Self {
            agent: agent(setup, reach, profile),
            profile,
            setup,
            site_host: page::host_in(&referer).unwrap_or_default(),
            referer,
            jar: RefCell::default(),
            requests: Cell::new(0),
            deadline: Instant::now() + SITE_DEADLINE,
        }
    }

    pub fn scheme(&self) -> &'static str {
        self.setup.scheme
    }

    /// Asks for `url`, following redirects. `Err` when nothing answered.
    pub fn get(&self, url: &str, kind: Kind) -> Result<Answer, NoAnswer> {
        let mut url = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            if self.requests.get() >= MAX_REQUESTS || Instant::now() >= self.deadline {
                return Err(NoAnswer::Other);
            }
            self.requests.set(self.requests.get() + 1);
            let host = page::host_in(&url).ok_or(NoAnswer::Other)?;
            let mut request = self.agent.get(&url);
            for (name, value) in self.headers(kind, &host) {
                request = request.header(name, value);
            }
            if let Some(cookies) = self.jar.borrow().header_for(&host) {
                request = request.header("Cookie", cookies);
            }
            let mut response = request.call().map_err(|err| no_answer(&err))?;
            self.jar.borrow_mut().take(
                &host,
                response
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|value| value.to_str().ok()),
            );
            let status = response.status().as_u16();
            if (300..400).contains(&status) {
                let next = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|location| page::resolve_in(&url, location, self.setup.scheme));
                match next {
                    Some(next) => {
                        url = next;
                        continue;
                    }
                    None => {
                        return Ok(Answer {
                            url,
                            status,
                            body: Vec::new(),
                        });
                    }
                }
            }
            let gzip = response
                .headers()
                .get("content-encoding")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.to_ascii_lowercase().contains("gzip"));
            let body = if kind == Kind::Page || (200..300).contains(&status) {
                read_body(response.body_mut(), kind, gzip).unwrap_or_default()
            } else {
                Vec::new()
            };
            return Ok(Answer { url, status, body });
        }
        Err(NoAnswer::Other)
    }

    /// The headers sent for this kind of request: a browser's, or `Accept` alone.
    fn headers(&self, kind: Kind, host: &str) -> Vec<(&'static str, String)> {
        if self.profile != Profile::Browser {
            let accept = match kind {
                Kind::Page => "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
                Kind::Manifest => "*/*",
                Kind::Image => {
                    "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5"
                }
            };
            return vec![
                ("Accept", accept.to_owned()),
                ("Accept-Encoding", "gzip".to_owned()),
            ];
        }
        let site = if host == self.site_host {
            "same-origin"
        } else if registrable(host) == registrable(&self.site_host) {
            "same-site"
        } else {
            "cross-site"
        };
        let mut headers = vec![
            ("Accept-Language", "en-US,en;q=0.9".to_owned()),
            ("Accept-Encoding", "gzip".to_owned()),
        ];
        match kind {
            Kind::Page => headers.extend([
                (
                    "Accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,\
                     image/webp,image/apng,*/*;q=0.8"
                        .to_owned(),
                ),
                ("Sec-Fetch-Dest", "document".to_owned()),
                ("Sec-Fetch-Mode", "navigate".to_owned()),
                ("Sec-Fetch-Site", "none".to_owned()),
                ("Sec-Fetch-User", "?1".to_owned()),
                ("Upgrade-Insecure-Requests", "1".to_owned()),
            ]),
            Kind::Manifest | Kind::Image => {
                let (accept, dest, mode) = if kind == Kind::Image {
                    (
                        "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
                        "image",
                        "no-cors",
                    )
                } else {
                    ("*/*", "manifest", "cors")
                };
                headers.extend([
                    ("Accept", accept.to_owned()),
                    ("Sec-Fetch-Dest", dest.to_owned()),
                    ("Sec-Fetch-Mode", mode.to_owned()),
                    ("Sec-Fetch-Site", site.to_owned()),
                    ("Referer", self.referer.clone()),
                ]);
            }
        }
        headers
    }
}

fn registrable(host: &str) -> &str {
    psl::domain_str(host).unwrap_or(host)
}

/// The agent of one fetch: redirects left to [`Client::get`], statuses judged there (a sign-in
/// page often answers 401 or 403 with a page that still names its icon), the system's own
/// certificate check where there is one (Windows: its trust store, which also finds an
/// intermediate certificate a server leaves out, as browsers do).
fn agent(setup: &Setup, reach: &Reach, profile: Profile) -> ureq::Agent {
    let mut config = ureq::Agent::config_builder()
        .https_only(setup.scheme == "https")
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(15)))
        .timeout_connect(Some(Duration::from_secs(6)))
        .http_status_as_error(false)
        .user_agent(if profile == Profile::Browser {
            USER_AGENT
        } else {
            PLAIN_USER_AGENT
        });
    if profile == Profile::Unchecked {
        config = config.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        );
    } else {
        #[cfg(windows)]
        {
            config = config.tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            );
        }
    }
    ureq::Agent::with_parts(
        config.build(),
        ureq::unversioned::transport::DefaultConnector::default(),
        reach.clone(),
    )
}

/// Whether a failed request failed on the site's certificate, as rustls words it.
fn no_answer(err: &ureq::Error) -> NoAnswer {
    let text = format!("{err} {err:?}").to_ascii_lowercase();
    if text.contains("certificate")
        || text.contains("unknownissuer")
        || text.contains("badsignature")
    {
        NoAnswer::Certificate
    } else {
        NoAnswer::Other
    }
}

/// A body within its limit. A page is cut at its limit and kept; a picture or manifest over
/// its limit is refused. A gzip body (said so, or starting as one) is unpacked within the same
/// limit, so a small download can't grow into a big one.
fn read_body(body: &mut ureq::Body, kind: Kind, gzip: bool) -> Option<Vec<u8>> {
    let limit = if kind == Kind::Page {
        PAGE_LIMIT
    } else {
        FILE_LIMIT
    };
    let mut raw = Vec::new();
    let read = body
        .with_config()
        .reader()
        .take(limit + 1)
        .read_to_end(&mut raw);
    if read.is_err() && (kind != Kind::Page || raw.is_empty()) {
        return None;
    }
    let packed = gzip || raw.starts_with(&[0x1f, 0x8b]);
    let mut bytes = if packed {
        let mut unpacked = Vec::new();
        let unpacking = flate2::read::GzDecoder::new(&raw[..])
            .take(limit + 1)
            .read_to_end(&mut unpacked);
        if unpacking.is_err() && kind != Kind::Page {
            return None;
        }
        unpacked
    } else {
        raw
    };
    if bytes.len() as u64 > limit {
        if kind != Kind::Page {
            return None;
        }
        bytes.truncate(usize::try_from(limit).ok()?);
    }
    Some(bytes)
}

/// The cookies of one fetch, kept in memory while it runs: a site that sets one and sends the
/// reader on (to itself, or a page further) gets it back, as from a browser. Each goes back
/// only to the host that set it, or to the domain it names when that is the host's own
/// (never a public suffix such as `com.br`).
#[derive(Debug, Default)]
struct Jar {
    cookies: Vec<Cookie>,
}

#[derive(Debug)]
struct Cookie {
    domain: String,
    host_only: bool,
    name: String,
    value: String,
}

impl Jar {
    fn take<'v>(&mut self, host: &str, set_cookies: impl Iterator<Item = &'v str>) {
        for line in set_cookies {
            let mut parts = line.split(';');
            let Some((name, value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
                continue;
            };
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty()
                || name.len() + value.len() > MAX_COOKIE_LEN
                || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'=')
                || !value.bytes().all(|b| b.is_ascii_graphic() && b != b';')
            {
                continue;
            }
            let mut domain = None;
            let mut gone = false;
            for attribute in parts {
                let (key, val) = attribute.split_once('=').unwrap_or((attribute, ""));
                let key = key.trim().to_ascii_lowercase();
                if key == "domain" {
                    domain = Some(val.trim().trim_start_matches('.').to_ascii_lowercase());
                } else if key == "max-age" {
                    gone = val.trim().parse::<i64>().is_ok_and(|age| age <= 0);
                }
            }
            let (domain, host_only) = match domain {
                Some(domain)
                    if !domain.is_empty()
                        && (host == domain || host.ends_with(&format!(".{domain}")))
                        && psl::suffix_str(&domain) != Some(domain.as_str()) =>
                {
                    (domain, false)
                }
                Some(_) => continue,
                None => (host.to_owned(), true),
            };
            self.cookies
                .retain(|cookie| !(cookie.domain == domain && cookie.name == name));
            if !gone && self.cookies.len() < MAX_COOKIES {
                self.cookies.push(Cookie {
                    domain,
                    host_only,
                    name: name.to_owned(),
                    value: value.to_owned(),
                });
            }
        }
    }

    fn header_for(&self, host: &str) -> Option<String> {
        let sent: Vec<String> = self
            .cookies
            .iter()
            .filter(|cookie| {
                host == cookie.domain
                    || (!cookie.host_only && host.ends_with(&format!(".{}", cookie.domain)))
            })
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect();
        (!sent.is_empty()).then(|| sent.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_go_back_to_their_own_site_only() {
        let mut jar = Jar::default();
        jar.take(
            "www.bank.example.com.br",
            [
                "session=abc; Path=/; HttpOnly",
                "wide=1; Domain=.bank.example.com.br",
                "suffix=1; Domain=com.br",
                "other=1; Domain=elsewhere.example",
                "bad name=1",
                "gone=1; Max-Age=0",
            ]
            .into_iter(),
        );
        assert_eq!(
            jar.header_for("www.bank.example.com.br").as_deref(),
            Some("session=abc; wide=1")
        );
        assert_eq!(
            jar.header_for("cdn.bank.example.com.br").as_deref(),
            Some("wide=1")
        );
        assert_eq!(jar.header_for("elsewhere.example"), None);
        assert_eq!(jar.header_for("other.com.br"), None);
        // A cookie set again replaces the old one; one set to expire is removed.
        jar.take(
            "www.bank.example.com.br",
            [
                "session=new",
                "wide=; Max-Age=0; Domain=bank.example.com.br",
            ]
            .into_iter(),
        );
        assert_eq!(
            jar.header_for("www.bank.example.com.br").as_deref(),
            Some("session=new")
        );
    }
}
