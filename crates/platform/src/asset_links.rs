//! A website's Digital Asset Links file (`/.well-known/assetlinks.json`), fetched for the
//! phone's autofill and passkeys: an app that asks for a site's login or passkey gets it only
//! when the site lists that app (the decision is `vault_mobile::asset_links`).
//!
//! Asked only when the person asks to fill or sign in, in an app that names a website
//! (AGENTS.md §4.1, rule 5). The request is one HTTPS GET of the site's well-known file: no
//! cookie, nothing of the vault, nothing of the app but the address it named. No redirect is
//! followed (a file served from somewhere else isn't the site's word), the answer must be
//! JSON, and it is read up to [`LIMIT`] bytes within [`TIMEOUT`].
//!
//! A site's file may `include` another one (Digital Asset Links' statement lists). The phone
//! follows such an include one level only, through [`fetch_include`], under the same rules: an
//! HTTPS address on a plain host name, no redirect, JSON, [`LIMIT`] and [`TIMEOUT`].

use std::time::Duration;

/// The longest file read: a site's list of apps is a few kilobytes.
pub const LIMIT: usize = 128 * 1024;
/// How long the whole request may take.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// Why no file came back. Every one of them means "the site lists nobody".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Not a plain host name: nothing was sent.
    NotAHost,
    /// No answer (no network, a refused certificate, too slow).
    Network(String),
    /// An answer other than 200, a redirect among them.
    Status(u16),
    /// Not served as JSON.
    NotJson,
    /// More than [`LIMIT`] bytes.
    TooBig,
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAHost => f.write_str("not a host name"),
            Self::Network(why) => f.write_str(why),
            Self::Status(code) => write!(f, "the site answered {code}"),
            Self::NotJson => f.write_str("the site's answer isn't JSON"),
            Self::TooBig => f.write_str("the site's answer is too big"),
        }
    }
}

/// The site's `assetlinks.json`, as bytes. Blocks: call it off the UI thread.
pub fn fetch(host: &str) -> Result<Vec<u8>, FetchError> {
    let host = checked_host(host).ok_or(FetchError::NotAHost)?;
    get(
        &agent(true),
        &format!("https://{host}/.well-known/assetlinks.json"),
    )
}

/// The file an `include` statement names (`https://<host>/<path>`), as bytes. Blocks: call
/// it off the UI thread.
pub fn fetch_include(address: &str) -> Result<Vec<u8>, FetchError> {
    let address = checked_include(address).ok_or(FetchError::NotAHost)?;
    get(&agent(true), &address)
}

/// The longest include address taken.
const MAX_ADDRESS: usize = 2048;

/// `address` when it is `https://` (lower case), a plain host name ([`checked_host`]: no port,
/// user or IP address) and a path of plain characters: no query, fragment, backslash, space or
/// anything else that could make it another address.
fn checked_include(address: &str) -> Option<String> {
    let rest = address.trim().strip_prefix("https://")?;
    if address.len() > MAX_ADDRESS {
        return None;
    }
    let (host, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let host = checked_host(host)?;
    let plain = path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~' | b'%'));
    (plain && !path.contains("//")).then(|| format!("https://{host}{path}"))
}

/// `host` when it is a plain DNS name with a dot (letters, digits, `-`, `.`), lower case: no
/// port, user, path or IP address goes into the request's address.
fn checked_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let plain = host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let labels_ok = host
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63 && !label.starts_with('-'));
    let numeric = host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    (plain && labels_ok && host.contains('.') && !numeric && host.len() <= 253).then_some(host)
}

fn agent(https_only: bool) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .https_only(https_only)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(TIMEOUT))
        .user_agent("vault-password-manager")
        .build();
    if https_only {
        ureq::Agent::with_parts(
            config,
            ureq::unversioned::transport::DefaultConnector::default(),
            crate::website_icons::PublicAddresses,
        )
    } else {
        config.into()
    }
}

fn get(agent: &ureq::Agent, address: &str) -> Result<Vec<u8>, FetchError> {
    let mut response = agent
        .get(address)
        .call()
        .map_err(|e| FetchError::Network(e.to_string()))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(FetchError::Status(status));
    }
    let json = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err(FetchError::NotJson);
    }
    let bytes = response
        .body_mut()
        .with_config()
        .limit(LIMIT as u64 + 1)
        .read_to_vec()
        .map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => FetchError::TooBig,
            other => FetchError::Network(other.to_string()),
        })?;
    if bytes.len() > LIMIT {
        return Err(FetchError::TooBig);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use super::*;

    #[test]
    fn the_issuer_agent_cannot_use_a_proxy_or_a_private_address() {
        let agent = agent(true);
        assert!(agent.config().proxy().is_none());
        assert!(matches!(
            get(&agent, "https://127.0.0.1/.well-known/assetlinks.json"),
            Err(FetchError::Network(_))
        ));
    }

    /// A server on a local port that answers one request with `answer`; its address.
    fn serve_once(answer: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!(
            "http://{}/.well-known/assetlinks.json",
            listener.local_addr().unwrap()
        );
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(&answer);
            }
        });
        address
    }

    fn answer(status: &str, kind: &str, body: &[u8]) -> Vec<u8> {
        let mut answer = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        answer.extend_from_slice(body);
        answer
    }

    #[test]
    fn only_plain_host_names_are_asked() {
        assert_eq!(checked_host("Example.COM."), Some("example.com".into()));
        assert_eq!(
            checked_host("accounts.example.com"),
            Some("accounts.example.com".into())
        );
        for bad in [
            "",
            "localhost",
            "192.168.1.1",
            "example.com:8443",
            "user@example.com",
            "example.com/x",
            "-bad.example.com",
            "a..b",
            "exa mple.com",
        ] {
            assert_eq!(checked_host(bad), None, "{bad}");
        }
        assert_eq!(fetch("10.0.0.1"), Err(FetchError::NotAHost));
    }

    #[test]
    fn only_plain_https_addresses_are_included() {
        assert_eq!(
            checked_include("https://Example.com/.well-known/assetlinks.json").as_deref(),
            Some("https://example.com/.well-known/assetlinks.json")
        );
        assert_eq!(
            checked_include("https://example.com").as_deref(),
            Some("https://example.com/")
        );
        for bad in [
            "http://example.com/assetlinks.json",
            "HTTPS://example.com/x.json",
            "https://example.com:8443/x.json",
            "https://user@example.com/x.json",
            "https://10.0.0.1/x.json",
            "https://localhost/x.json",
            "https://example.com/x.json?y=1",
            "https://example.com/x.json#y",
            "https://example.com\\@evil.example/x.json",
            "https://example.com//evil.example/x.json",
            "https://example.com/a b.json",
            "file:///etc/passwd",
            "",
        ] {
            assert_eq!(checked_include(bad), None, "{bad}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_ADDRESS));
        assert_eq!(checked_include(&long), None);
        assert_eq!(
            fetch_include("http://example.com/x.json"),
            Err(FetchError::NotAHost)
        );
    }

    #[test]
    fn a_json_file_is_read() {
        let body = br#"[{"relation":[],"target":{}}]"#;
        let address = serve_once(answer("200 OK", "application/json; charset=utf-8", body));
        assert_eq!(get(&agent(false), &address).unwrap(), body.to_vec());
    }

    #[test]
    fn a_redirect_is_never_followed() {
        let redirect = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://elsewhere.example/.well-known/assetlinks.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let address = serve_once(redirect);
        assert_eq!(get(&agent(false), &address), Err(FetchError::Status(301)));
    }

    #[test]
    fn other_answers_are_refused() {
        let address = serve_once(answer("404 Not Found", "application/json", b"[]"));
        assert_eq!(get(&agent(false), &address), Err(FetchError::Status(404)));
        let address = serve_once(answer("200 OK", "text/html", b"[]"));
        assert_eq!(get(&agent(false), &address), Err(FetchError::NotJson));
        let huge = vec![b' '; LIMIT + 10];
        let address = serve_once(answer("200 OK", "application/json", &huge));
        assert_eq!(get(&agent(false), &address), Err(FetchError::TooBig));
    }

    #[test]
    fn plain_http_is_refused_for_the_real_request() {
        let address = serve_once(answer("200 OK", "application/json", b"[]"));
        assert!(matches!(
            get(&agent(true), &address),
            Err(FetchError::Network(_))
        ));
    }
}
