//! An Android app saved among a login's addresses: `androidapp://<certificate>@<package>`, the
//! app's package and the SHA-256 of the certificate it is signed with (64 hex digits), as the
//! phone's autofill saves it. An older form, `androidapp://<package>` with no certificate, is
//! still read: the phone never fills it until a login saved from that app confirms the signer
//! (the phone's `vault_mobile::autofill`).
//! Password exports may also carry `android://<base64url certificate>@<package>`;
//! both signed forms identify the same app and signing certificate.
//!
//! An app address is never a website or an arbitrary OS link. The phone can open a verified
//! installed app explicitly. Signed addresses also key its icon in the vault's sealed icon table.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

/// The scheme of an app's address as Vault writes it.
pub const SCHEME: &str = "androidapp://";
const EXPORTED_SCHEME: &str = "android://";

/// The longest package name taken (Android allows 255 bytes in a file name).
const MAX_PACKAGE: usize = 255;

/// One app address, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppAddress<'a> {
    /// The app's package (`com.example.app`).
    pub package: &'a str,
    /// The certificate's SHA-256 is saved with it (the address autofill uses); `false` for the
    /// older package-only form, which fills nothing until confirmed.
    pub signed: bool,
}

/// Whether `url` is an app's address (whatever follows the scheme).
pub fn is_app(url: &str) -> bool {
    let url = url.trim();
    strip_scheme(url, SCHEME).is_some() || strip_scheme(url, EXPORTED_SCHEME).is_some()
}

/// The app `url` names, when it is a well-formed app address.
pub fn parse(url: &str) -> Option<AppAddress<'_>> {
    let (package, signer) = identity(url)?;
    Some(AppAddress {
        package,
        signed: signer.is_some(),
    })
}

/// The signed package and the SHA-256 digest of its signing certificate.
pub fn signed_identity(url: &str) -> Option<(&str, [u8; 32])> {
    let (package, signer) = identity(url)?;
    Some((package, signer?))
}

/// A canonical icon key shared by both spellings of a signed Android app address.
pub fn icon_key(url: &str) -> Option<String> {
    let (package, signer) = signed_identity(url)?;
    let digest: String = signer.iter().map(|byte| format!("{byte:02X}")).collect();
    Some(format!("{SCHEME}{digest}@{package}"))
}

fn strip_scheme<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    let (prefix, rest) = url.split_at_checked(scheme.len())?;
    prefix.eq_ignore_ascii_case(scheme).then_some(rest)
}

fn identity(url: &str) -> Option<(&str, Option<[u8; 32]>)> {
    let url = url.trim();
    if let Some(rest) = strip_scheme(url, SCHEME) {
        let rest = rest.trim_end_matches('/');
        return match rest.split_once('@') {
            Some((digest, package)) if valid_package(package) => {
                Some((package, Some(hex_digest(digest)?)))
            }
            Some(_) => None,
            None => valid_package(rest).then_some((rest, None)),
        };
    }
    let rest = strip_scheme(url, EXPORTED_SCHEME)?;
    let (digest, package) = rest.strip_suffix('/').unwrap_or(rest).split_once('@')?;
    let digest = digest.strip_suffix('=').unwrap_or(digest);
    if !valid_package(package) || digest.len() != 43 {
        return None;
    }
    let mut signer = [0; 32];
    let written = URL_SAFE_NO_PAD.decode_slice(digest, &mut signer).ok()?;
    (written == signer.len()).then_some((package, Some(signer)))
}

fn hex_digest(digest: &str) -> Option<[u8; 32]> {
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut signer = [0; 32];
    for (byte, offset) in signer.iter_mut().zip((0..64).step_by(2)) {
        *byte = u8::from_str_radix(&digest[offset..offset + 2], 16).ok()?;
    }
    Some(signer)
}

/// Whether `name` is an Android package name: two parts or more split by dots, each starting
/// with a letter, then letters, digits and `_` (ASCII).
pub fn valid_package(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_PACKAGE {
        return false;
    }
    let mut parts = 0;
    for part in name.split('.') {
        let mut bytes = part.bytes();
        let starts = bytes.next().is_some_and(|b| b.is_ascii_alphabetic());
        if !starts || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        parts += 1;
    }
    parts >= 2
}

/// The package-only address of `package` (trimmed), as one typed in the editor is saved;
/// `None` when it isn't a package name.
pub fn package_only(package: &str) -> Option<String> {
    let package = package.trim();
    valid_package(package).then(|| format!("{SCHEME}{package}"))
}

/// The packages of the apps among `urls`, in order, each once.
pub fn packages<S: AsRef<str>>(urls: &[S]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for url in urls {
        if let Some(app) = parse(url.as_ref())
            && !found.iter().any(|known| known == app.package)
        {
            found.push(app.package.to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_addresses_are_read() {
        let signed = format!("androidapp://{}@com.example.app", "AB".repeat(32));
        assert_eq!(
            parse(&signed),
            Some(AppAddress {
                package: "com.example.app",
                signed: true
            })
        );
        assert_eq!(
            parse("ANDROIDAPP://com.example.app/"),
            Some(AppAddress {
                package: "com.example.app",
                signed: false
            })
        );
        for bad in [
            "https://example.com",
            "androidapp://",
            "androidapp://app",
            "androidapp://com..app",
            "androidapp://1com.app",
            "androidapp://com.exa-mple",
            "androidapp://abcd@com.example.app",
            "androidapp://a@b@com.example.app",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert!(is_app(" androidapp://whatever"));
        assert!(!is_app("https://androidapp.example"));
    }

    #[test]
    fn package_names_are_checked() {
        assert_eq!(
            package_only(" com.example.app_2 ").as_deref(),
            Some("androidapp://com.example.app_2")
        );
        for bad in [
            "",
            "app",
            "com.",
            ".com",
            "com.ex ample",
            "com.example/x",
            "é.app",
        ] {
            assert_eq!(package_only(bad), None, "{bad}");
        }
        assert!(!valid_package(&"a.".repeat(200)));
    }

    #[test]
    fn exported_app_addresses_require_a_complete_digest() {
        let digest = "__________________________________________8";
        for suffix in ["", "="] {
            let facet = format!("android://{digest}{suffix}@com.example.App/");
            assert_eq!(
                signed_identity(&facet),
                Some(("com.example.App", [255; 32]))
            );
            assert!(parse(&facet).unwrap().signed);
            assert_eq!(crate::site_lists::host_of(&facet), None);
            assert_eq!(
                icon_key(&facet),
                Some(format!("androidapp://{}@com.example.App", "FF".repeat(32)))
            );
        }
        assert_eq!(icon_key("androidapp://com.example.App"), None);
        for invalid in [
            "android://com.example.app/".into(),
            "android://AAAA@com.example.app/".into(),
            format!("android://{digest}==@com.example.app"),
            format!("android://{digest}@com.example.app/path"),
            format!("android://{digest}@com.example.app?other"),
        ] {
            assert!(is_app(&invalid));
            assert_eq!(parse(&invalid), None, "{invalid}");
        }
    }

    #[test]
    fn packages_come_once_each() {
        let urls = [
            "https://example.com".to_owned(),
            format!("androidapp://{}@com.example.app", "00".repeat(32)),
            "androidapp://com.example.app".to_owned(),
            "androidapp://org.example.other".to_owned(),
        ];
        assert_eq!(packages(&urls), ["com.example.app", "org.example.other"]);
    }
}
