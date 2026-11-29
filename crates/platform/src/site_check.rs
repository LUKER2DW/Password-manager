//! A site's certificate, checked before the browser extension fills a login or a card there:
//! one HTTPS request to the page's own origin (its address only, no path, no cookies, nothing
//! of the vault), verified against Windows' own trust store, as the browser does. A browser lets
//! a person click past its warning about a certificate it doesn't trust (a self-signed one, a
//! network that intercepts the connection); the extension can't see that the person did, so the
//! app looks itself. A certificate Windows refuses makes the extension warn, and fill only once
//! the person says so again.
//!
//! Network: only to the site the person is on, once per site and run of the app, and only while
//! Settings → Browser extension → "Check a site's certificate before filling" is on
//! (docs/PRIVACY.md).

use std::time::Duration;

/// What Windows said of a site's certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Windows trusts it (or the site answered over a connection Windows trusts).
    Trusted,
    /// Windows refused it: self-signed, expired, for another name, an unknown authority.
    Untrusted,
    /// Not known: the site couldn't be reached, or the address isn't an `https` origin.
    Unknown,
}

/// The origin to check: `https://host[:port]` only (what the browser link's origins are).
fn checked_origin(origin: &str) -> Option<&str> {
    let rest = origin.strip_prefix("https://")?;
    let fine = !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    fine.then_some(origin)
}

/// Connects to `origin` (`https://host[:port]`) and says whether Windows trusts its
/// certificate. Blocks for at most a few seconds: call it off the UI thread.
pub fn check(origin: &str) -> Trust {
    let Some(origin) = checked_origin(origin) else {
        return Trust::Unknown;
    };
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(6)))
        .user_agent("Mozilla/5.0")
        .tls_config(tls)
        .build()
        .into();
    match agent.head(format!("{origin}/")).call() {
        Ok(_) => Trust::Trusted,
        Err(err) => judge(&err),
    }
}

/// A refused certificate, told apart from a site that is down.
fn judge(err: &ureq::Error) -> Trust {
    match err {
        ureq::Error::Rustls(rustls::Error::InvalidCertificate(_)) => Trust::Untrusted,
        _ => Trust::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_origins_are_checked() {
        assert!(checked_origin("https://example.com").is_some());
        assert!(checked_origin("https://186.193.36.222:18443").is_some());
        assert!(checked_origin("http://example.com").is_none());
        assert!(checked_origin("https://example.com/path?q").is_none());
        assert!(checked_origin("https://").is_none());
        assert_eq!(check("http://example.com"), Trust::Unknown);
    }

    #[test]
    fn a_refused_certificate_is_untrusted_and_a_dead_site_unknown() {
        let bad = ureq::Error::Rustls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert_eq!(judge(&bad), Trust::Untrusted);
        assert_eq!(judge(&ureq::Error::ConnectionFailed), Trust::Unknown);
        assert_eq!(judge(&ureq::Error::HostNotFound), Trust::Unknown);
    }
}
