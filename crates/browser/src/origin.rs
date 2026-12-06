//! Which saved website belongs to which page.
//!
//! The rule is the browser's own same-origin rule: scheme, host and port must all be equal.
//! `accounts.example.com` is not `example.com`, and a look-alike host is simply another host.
//! A verified toolbar can fill an exact local HTTP origin on explicit request. On HTTP
//! anyone on the network can read what is typed.
//!
//! A login can be used on more sites only by the person's choice: every website saved in the
//! item counts, and one written as `*.example.com` stands for `example.com` and every site
//! under it (default port only).
//!
//! Addresses are parsed with the WHATWG URL rules browsers use, so tricks such as
//! `https://good.example@evil.example/` or mixed-script hosts resolve here exactly as they do
//! in the address bar (international names compare in their punycode form).

use url::Url;

/// Why a page gets no logins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageProblem {
    /// Not an address a login can belong to (a browser page, a file, nonsense).
    NotAWebsite,
    /// A website without HTTPS.
    Insecure,
}

/// The origin of a page: `https://host` or `https://host:port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    text: String,
    host: String,
    default_port: bool,
}

impl Origin {
    /// The origin of the page at `url` (the tab's full address, as the browser reports it).
    pub fn of_page(url: &str) -> Result<Self, PageProblem> {
        let url = Url::parse(url).map_err(|_| PageProblem::NotAWebsite)?;
        match url.scheme() {
            "https" => {}
            "http" => return Err(PageProblem::Insecure),
            _ => return Err(PageProblem::NotAWebsite),
        }
        Self::of_https(&url).ok_or(PageProblem::NotAWebsite)
    }

    /// Explicit login fill from the verified toolbar window, for local-network HTTP only.
    pub fn of_local_http(text: &str) -> Option<Self> {
        let url = Url::parse(text).ok()?;
        if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
            return None;
        }
        let local = match url.host()? {
            url::Host::Ipv4(ip) => ip.is_private() || ip.is_loopback(),
            url::Host::Ipv6(ip) => ip.is_unique_local() || ip.is_loopback(),
            url::Host::Domain(host) => host == "localhost" || host.ends_with(".localhost"),
        };
        if local { Self::of_https(&url) } else { None }
    }

    pub fn is_http(&self) -> bool {
        self.text.starts_with("http://")
    }

    /// The host alone, as the browser writes it.
    pub fn host(&self) -> &str {
        &self.host
    }

    fn of_https(url: &Url) -> Option<Self> {
        let host = url.host_str().filter(|host| !host.is_empty())?;
        Some(Self {
            text: url.origin().ascii_serialization(),
            host: host.to_owned(),
            default_port: url.port().is_none(),
        })
    }

    /// The origin a saved website stands for. People save `example.com`, `http://example.com`
    /// or a full sign-in address: a missing scheme means HTTPS, and plain `http` (on its
    /// default port) is read as the HTTPS site of the same host, since only that is filled.
    pub fn of_saved(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        let with_scheme = if text.contains("://") {
            text.to_owned()
        } else {
            format!("https://{text}")
        };
        let mut url = Url::parse(&with_scheme).ok()?;
        if url.scheme() == "http" && url.port().is_none() {
            url.set_scheme("https").ok()?;
        }
        if url.scheme() != "https" {
            return None;
        }
        Self::of_https(&url)
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// The site a `*.example.com` entry is about (`example.com`, as the browser writes it), or
/// `None` when the text is not such an entry. The part after `*.` must be a name with at
/// least one dot (not `*.com`, not an IP address) that is not a public suffix (not
/// `*.co.uk`) nor right above one made by a `*` rule of the list (not `*.nom.br`, where every
/// `name.nom.br` is a suffix of its own), on HTTPS and its default port.
pub fn wildcard_base(saved: &str) -> Option<String> {
    let text = saved.trim();
    let rest = text.strip_prefix("https://").unwrap_or(text);
    let name = rest.strip_prefix("*.")?;
    // Only the name: no path, port, user or further wildcard may hide in it.
    let name = name.strip_suffix('/').unwrap_or(name);
    if name.is_empty() || name.contains(['/', ':', '@', '*', '?', '#', ' ']) {
        return None;
    }
    let url = Url::parse(&format!("https://{name}")).ok()?;
    match url.host()? {
        url::Host::Domain(domain)
            if domain.contains('.') && !domain.ends_with('.') && !is_public_suffix(domain) =>
        {
            Some(domain.to_owned())
        }
        _ => None,
    }
}

/// The site (relying party id) a page may make or use passkeys for, in its ASCII form; `None`
/// when it may not. As WebAuthn rules it (§5.1.4.1, §7.1, the HTML "registrable domain
/// suffix" check): the page's own host, or a domain its host is under that is not a public
/// suffix, so `login.example.com` may speak for `example.com` but never for `com`, `co.uk` or
/// `github.io`, and `evil.example` never for `example.com`. Empty means the page's host. Pages
/// on an IP address get no passkeys.
pub fn passkey_site(rp_id: &str, page: &Origin) -> Option<String> {
    let host = page.host.as_str();
    if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return None;
    }
    let rp_id = if rp_id.is_empty() {
        host.to_owned()
    } else {
        match url::Host::parse(rp_id).ok()? {
            url::Host::Domain(domain) => domain,
            _ => return None,
        }
    };
    if rp_id.is_empty() || rp_id.len() > 253 || rp_id.ends_with('.') {
        return None;
    }
    let under = host
        .strip_suffix(rp_id.as_str())
        .is_some_and(|rest| rest.ends_with('.'));
    (rp_id == host || (under && rp_id.contains('.') && !is_public_suffix(&rp_id))).then_some(rp_id)
}

/// Whether anyone can register a name right under `domain` (`co.uk`, `github.io`), or a name
/// right under every name under it (`nom.br`, `kawasaki.jp`, `replit.dev`: the list's `*`
/// rules): a `*.` entry over it would hand a login to sites of other people. (By the list's
/// own algorithm `nom.br` is no suffix, since `*.nom.br` needs one more label; a name under
/// it, any one, is.)
fn is_public_suffix(domain: &str) -> bool {
    let own = |name: &str| {
        psl::suffix(name.as_bytes()).is_some_and(|suffix| suffix.as_bytes() == name.as_bytes())
    };
    // The probe is a label no rule names, so only a `*` rule makes it a suffix.
    own(domain) || own(&format!("vault-probe.{domain}"))
}

/// Whether `host` is `base` or a name under it with the same owner: no public suffix between
/// them. `*.amazonaws.com` covers `www.amazonaws.com` but not `x.s3.amazonaws.com`, which its
/// own owner registered under the suffix `s3.amazonaws.com`, nor that suffix itself.
fn covers(base: &str, host: &str) -> bool {
    if host == base {
        return true;
    }
    if !host
        .strip_suffix(base)
        .is_some_and(|sub| sub.ends_with('.'))
    {
        return false;
    }
    // The host's registrable domain must be the base or above it.
    let Some(domain) = psl::domain(host.as_bytes()) else {
        return false;
    };
    let domain = domain.as_bytes();
    let base = base.as_bytes();
    base == domain
        || base
            .strip_suffix(domain)
            .is_some_and(|above| above.ends_with(b"."))
}

/// Whether one saved website covers the page: its exact origin, or by `*.` its site and
/// everything under it of the same owner.
pub fn saved_matches(saved: &str, page: &Origin) -> bool {
    if let Some(base) = wildcard_base(saved) {
        return page.default_port && covers(&base, &page.host);
    }
    Origin::of_saved(saved).as_ref() == Some(page)
}

/// Whether any of an item's saved websites covers the page.
pub fn item_matches<S: AsRef<str>>(saved: &[S], page: &Origin) -> bool {
    if page.is_http() {
        return saved
            .iter()
            .any(|url| Origin::of_local_http(url.as_ref()).as_ref() == Some(page));
    }
    saved.iter().any(|url| saved_matches(url.as_ref(), page))
}

#[cfg(test)]
#[test]
fn local_http_passwords_require_the_exact_scheme_host_and_port() {
    let page = Origin::of_local_http("http://192.168.10.20:8080/login").unwrap();
    assert!(item_matches(&["http://192.168.10.20:8080/account"], &page));
    assert!(!item_matches(&["http://192.168.10.20"], &page));
    assert!(!item_matches(&["https://192.168.10.20:8080"], &page));
    assert!(Origin::of_local_http("http://public.example").is_none());
}

/// Whether the `*.` entry `saved` covers a website known only by its host name, as a phone's
/// autofill reports one (a name, no scheme or port). The rule is [`saved_matches`]'s, so the
/// phone and the extension agree: an entry over a public suffix (`*.co.uk`, `*.github.io`,
/// where anyone can have a site) or one that is not a plain name covers nothing, and `false`
/// is also the answer for a saved website that is not a `*.` entry at all.
pub fn wildcard_covers_host(saved: &str, host: &str) -> bool {
    let Some(base) = wildcard_base(saved) else {
        return false;
    };
    // Parsed as the browser does: lower case, international names in their ASCII form.
    let Ok(url::Host::Domain(host)) = url::Host::parse(host.trim()) else {
        return false;
    };
    covers(&base, &host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_speaks_for_its_own_site_and_the_ones_it_is_under() {
        let page = |url: &str| Origin::of_page(url).unwrap();
        let login = page("https://login.example.com/sign-in");
        assert_eq!(
            passkey_site("", &login).as_deref(),
            Some("login.example.com")
        );
        assert_eq!(
            passkey_site("login.example.com", &login).as_deref(),
            Some("login.example.com")
        );
        assert_eq!(
            passkey_site("example.com", &login).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            passkey_site("EXAMPLE.com", &login).as_deref(),
            Some("example.com")
        );
        for refused in [
            "com",
            "other.example.com",
            "xample.com",
            "evil.example",
            "example.com.",
            "1.2.3.4",
            "[::1]",
            "https://example.com",
        ] {
            assert_eq!(passkey_site(refused, &login), None, "{refused}");
        }
        // Public suffixes: never a site of one's own.
        let pages = page("https://someone.github.io");
        assert_eq!(passkey_site("github.io", &pages), None);
        assert_eq!(
            passkey_site("", &pages).as_deref(),
            Some("someone.github.io")
        );
        assert_eq!(passkey_site("co.uk", &page("https://shop.co.uk")), None);
        // Nor right above a suffix made by a `*` rule: every `name.nom.br` has its own owner.
        assert_eq!(
            passkey_site("nom.br", &page("https://joao.silva.nom.br")),
            None
        );
        assert_eq!(
            passkey_site("shop.co.uk", &page("https://www.shop.co.uk:8443")).as_deref(),
            Some("shop.co.uk")
        );
        // International names compare in their ASCII form.
        assert_eq!(
            passkey_site("bücher.example", &page("https://www.bücher.example")).as_deref(),
            Some("xn--bcher-kva.example")
        );
        // No passkeys on an IP address.
        assert_eq!(passkey_site("", &page("https://192.168.1.10:8443")), None);
        assert_eq!(passkey_site("", &page("https://[::1]")), None);
    }

    fn page(url: &str) -> Origin {
        Origin::of_page(url).unwrap()
    }

    #[test]
    fn pages_have_an_origin_only_over_https() {
        assert_eq!(
            page("https://github.com/login?next=/").as_str(),
            "https://github.com"
        );
        assert_eq!(
            page("https://GitHub.com:443/").as_str(),
            "https://github.com"
        );
        assert_eq!(
            page("https://app.example:8443/x").as_str(),
            "https://app.example:8443"
        );
        assert_eq!(
            Origin::of_page("http://github.com/login"),
            Err(PageProblem::Insecure)
        );
        for other in [
            "chrome://extensions",
            "file:///C:/page.html",
            "about:blank",
            "data:text/html,<input type=password>",
            "javascript:alert(1)",
            "",
            "github.com",
        ] {
            assert_eq!(
                Origin::of_page(other),
                Err(PageProblem::NotAWebsite),
                "{other}"
            );
        }
    }

    #[test]
    fn saved_websites_match_their_exact_origin_only() {
        let github = page("https://github.com/login");
        for saved in [
            "https://github.com",
            "https://github.com/session",
            "github.com",
            "  GitHub.com/login ",
            "http://github.com",
            "https://github.com:443",
        ] {
            assert!(item_matches(&[saved], &github), "{saved}");
        }
        for other in [
            "https://gist.github.com",
            "https://www.github.com",
            "https://github.com.evil.example",
            "https://evil.example/github.com",
            "https://github.com@evil.example",
            "https://github.com:8443",
            "http://github.com:8080",
            "https://githab.com",
            "ftp://github.com",
            "",
            "not a url at all",
        ] {
            assert!(!item_matches(&[other], &github), "{other}");
        }
        // Any one of an item's websites is enough.
        assert!(item_matches(
            &["https://other.example", "https://github.com"],
            &github
        ));
        assert!(!item_matches::<&str>(&[], &github));
    }

    #[test]
    fn a_star_entry_covers_the_site_and_what_is_under_it_and_nothing_else() {
        let saved = ["*.example.com"];
        for url in [
            "https://example.com/",
            "https://accounts.example.com/login",
            "https://a.b.example.com/",
            "https://ACCOUNTS.Example.com/",
        ] {
            assert!(item_matches(&saved, &page(url)), "{url}");
        }
        for url in [
            "https://badexample.com/",
            "https://example.com.evil.example/",
            "https://example.org/",
            "https://accounts.example.com:8443/",
            "https://example.com@evil.example/",
        ] {
            assert!(!item_matches(&saved, &page(url)), "{url}");
        }
        assert!(item_matches(
            &["https://*.example.com/"],
            &page("https://x.example.com/")
        ));
        // Too wide, or not a plain name: such entries match nothing at all.
        let anywhere = page("https://accounts.example.com/");
        for bad in [
            "*.com",
            "*.co.uk",
            "*.com.br",
            "*.github.io",
            "*.",
            "*",
            "*.*.example.com",
            "*.example.com:8443",
            "*.example.com/path",
            "*.example.com@evil.example",
            "*.192.168.0.1",
            "http://*.example.com",
            "a.*.example.com",
            "*.example.com.",
        ] {
            assert_eq!(wildcard_base(bad), None, "{bad}");
            assert!(!item_matches(&[bad], &anywhere), "{bad}");
        }
        assert_eq!(
            wildcard_base(" *.Example.COM ").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn a_star_entry_covers_a_bare_host_by_the_same_rule() {
        for host in [
            "example.com",
            "accounts.example.com",
            "a.b.example.com",
            "ACCOUNTS.Example.com",
        ] {
            assert!(wildcard_covers_host("*.example.com", host), "{host}");
        }
        assert!(wildcard_covers_host(
            "https://*.example.com/",
            "x.example.com"
        ));
        for host in [
            "badexample.com",
            "example.com.evil.example",
            "example.org",
            "",
            "1.2.3.4",
            "accounts.example.com:8443",
        ] {
            assert!(!wildcard_covers_host("*.example.com", host), "{host}");
        }
        // Over a public suffix, a registry's or a hosting company's: other people's sites.
        for (saved, host) in [
            ("*.co.uk", "shop.co.uk"),
            ("*.com", "example.com"),
            ("*.com.br", "loja.com.br"),
            ("*.github.io", "someone.github.io"),
            ("*.blogspot.com", "someone.blogspot.com"),
            ("http://*.example.com", "x.example.com"),
            ("*.example.com:8443", "x.example.com"),
        ] {
            assert!(!wildcard_covers_host(saved, host), "{saved} {host}");
        }
        // A site of its own under a public suffix is fine.
        assert!(wildcard_covers_host("*.shop.co.uk", "www.shop.co.uk"));
        assert!(!wildcard_covers_host("*.shop.co.uk", "other.co.uk"));
        // Right above a suffix made by a `*` rule (`*.nom.br`: every `name.nom.br` is one),
        // and a suffix that lies below the entry: other people's sites again.
        for (saved, host) in [
            ("*.nom.br", "joao.silva.nom.br"),
            ("*.kawasaki.jp", "shop.x.kawasaki.jp"),
            ("*.replit.dev", "someone.replit.dev"),
            ("*.digitaloceanspaces.com", "a.b.digitaloceanspaces.com"),
            ("*.r.appspot.com", "app.x.r.appspot.com"),
            ("*.amazonaws.com", "evil.s3.amazonaws.com"),
            ("*.amazonaws.com", "s3.amazonaws.com"),
        ] {
            assert!(!wildcard_covers_host(saved, host), "{saved} {host}");
            assert!(
                !item_matches(&[saved], &page(&format!("https://{host}/"))),
                "{saved} {host}"
            );
        }
        for wide in [
            "*.nom.br",
            "*.kawasaki.jp",
            "*.replit.dev",
            "*.r.appspot.com",
        ] {
            assert_eq!(wildcard_base(wide), None, "{wide}");
        }
        // One owner's name stays usable: under an exception of a `*` rule, or above a suffix
        // only its own hosts are under.
        assert!(wildcard_covers_host(
            "*.city.kawasaki.jp",
            "www.city.kawasaki.jp"
        ));
        assert!(wildcard_covers_host("*.amazonaws.com", "www.amazonaws.com"));
        assert!(wildcard_covers_host(
            "*.silva.joao.nom.br",
            "www.silva.joao.nom.br"
        ));
        assert!(wildcard_covers_host(
            "*.a.b.example.com",
            "x.a.b.example.com"
        ));
        // Not a `*.` entry: no answer here.
        assert!(!wildcard_covers_host("example.com", "example.com"));
        // International names compare in their ASCII form.
        assert!(wildcard_covers_host(
            "*.bücher.example",
            "www.xn--bcher-kva.example"
        ));
        assert!(wildcard_covers_host(
            "*.bücher.example",
            "www.bücher.example"
        ));
    }

    #[test]
    fn address_tricks_resolve_like_in_the_address_bar() {
        // What looks like the host before an @ is only a user name.
        assert_eq!(
            page("https://github.com@evil.example/login").as_str(),
            "https://evil.example"
        );
        assert_eq!(
            page("https://github.com%2f@evil.example/").as_str(),
            "https://evil.example"
        );
        // A Cyrillic look-alike is another host (compared as punycode).
        let fake = page("https://g\u{0456}thub.com/");
        assert!(fake.as_str().starts_with("https://xn--"));
        assert!(!item_matches(&["https://github.com"], &fake));
        assert!(item_matches(&["https://g\u{0456}thub.com"], &fake));
        // Ports matter, and a non-default one never matches the plain site.
        assert!(!item_matches(
            &["https://github.com"],
            &page("https://github.com:444/")
        ));
        // A trailing dot is another name to the browser, so it is to us.
        assert!(!item_matches(
            &["https://github.com"],
            &page("https://github.com./")
        ));
    }

    #[test]
    fn an_android_app_s_address_matches_no_page() {
        let page = |url: &str| Origin::of_page(url).unwrap();
        let signed = format!("androidapp://{}@com.example.app", "AB".repeat(32));
        for saved in [
            signed.as_str(),
            "androidapp://com.example.app",
            "androidapp://example.com",
            "ANDROIDAPP://example.com/",
        ] {
            assert_eq!(Origin::of_saved(saved), None, "{saved}");
            assert_eq!(wildcard_base(saved), None, "{saved}");
            for at in [
                "https://example.com",
                "https://com.example.app",
                "https://example.app",
            ] {
                assert!(!item_matches(&[saved], &page(at)), "{saved} at {at}");
            }
            assert!(!wildcard_covers_host(saved, "example.com"));
        }
    }
}
