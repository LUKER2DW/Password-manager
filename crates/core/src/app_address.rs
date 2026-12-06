//! Signed Android credential facets. New logins use `android://<base64url SHA-256>@<package>/`.
//! The older signed `androidapp://<hex SHA-256>@<package>` form identifies the same app.
//! Google exports Android facets with SHA-512 certificate digests.
//! Package-only addresses require an explicit binding to a signer before autofill.
//!
//! An app address is never a website or an arbitrary OS link. The phone can open a verified
//! installed app explicitly. Signed addresses also key its icon in the vault's sealed icon table.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

/// Vault's older app address scheme, also used for package-only editor entries.
pub const SCHEME: &str = "androidapp://";
const EXPORTED_SCHEME: &str = "android://";

/// The longest package name taken (Android allows 255 bytes in a file name).
const MAX_PACKAGE: usize = 255;

/// One app address, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppAddress<'a> {
    /// The app's package (`com.example.app`).
    pub package: &'a str,
    /// The certificate's digest is saved with it (the address autofill uses); `false` for the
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
    if let Some((package, _)) = signed_identity_sha512(url) {
        return Some(AppAddress {
            package,
            signed: true,
        });
    }
    let (package, signer) = identity(url)?;
    Some(AppAddress {
        package,
        signed: signer.is_some(),
    })
}

/// The package to show from a saved address, even when an imported facet uses a
/// certificate hash this app cannot verify. Use `signed_identity` to authorize filling.
pub fn display_package(url: &str) -> Option<&str> {
    if let Some(app) = parse(url) {
        return Some(app.package);
    }
    let (digest, package) = exported_parts(url)?;
    let encoded = digest.trim_end_matches('=');
    (!encoded.is_empty()
        && digest.len() - encoded.len() <= 2
        && encoded.len() % 4 != 1
        && encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
    .then_some(package)
}

/// The signed package and the SHA-256 digest of its signing certificate.
pub fn signed_identity(url: &str) -> Option<(&str, [u8; 32])> {
    let (package, signer) = identity(url)?;
    Some((package, signer?))
}

/// The signed package and the SHA-512 digest of its certificate, as exported by Google.
pub fn signed_identity_sha512(url: &str) -> Option<(&str, [u8; 64])> {
    let (digest, package) = exported_parts(url)?;
    let digest = digest
        .strip_suffix("==")
        .or_else(|| digest.strip_suffix("%3D%3D"))
        .or_else(|| digest.strip_suffix("%3d%3d"))
        .unwrap_or(digest);
    if digest.len() != 86 {
        return None;
    }
    let mut signer = [0; 64];
    (URL_SAFE_NO_PAD.decode_slice(digest, &mut signer).ok()? == signer.len())
        .then_some((package, signer))
}

/// Canonical spelling of a SHA-512 facet for local labels and app icon cache keys.
pub fn credential_facet_sha512(package: &str, signer: &[u8; 64]) -> Option<String> {
    valid_package(package)
        .then(|| format!("android://{}@{package}/", URL_SAFE_NO_PAD.encode(signer)))
}

/// A signed Android credential facet as used by password-manager CSV exports.
pub fn credential_facet(package: &str, signer: &[u8; 32]) -> Option<String> {
    valid_package(package)
        .then(|| format!("android://{}@{package}/", URL_SAFE_NO_PAD.encode(signer)))
}

/// A canonical icon key shared by both spellings of a signed Android app address.
pub fn icon_key(url: &str) -> Option<String> {
    if let Some((package, signer)) = signed_identity_sha512(url) {
        return credential_facet_sha512(package, &signer);
    }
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
    let (digest, package) = exported_parts(url)?;
    let digest = digest.strip_suffix('=').unwrap_or(digest);
    if digest.len() != 43 {
        return None;
    }
    let mut signer = [0; 32];
    let written = URL_SAFE_NO_PAD.decode_slice(digest, &mut signer).ok()?;
    (written == signer.len()).then_some((package, Some(signer)))
}

fn exported_parts(url: &str) -> Option<(&str, &str)> {
    let rest = strip_scheme(url.trim(), EXPORTED_SCHEME)?;
    let (digest, package) = rest.strip_suffix('/').unwrap_or(rest).split_once('@')?;
    valid_package(package).then_some((digest, package))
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
        if let Some(package) = display_package(url.as_ref())
            && !found.iter().any(|known| known == package)
        {
            found.push(package.to_owned());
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

    #[test]
    fn exported_packages_are_displayable_without_a_supported_signer() {
        use base64::engine::general_purpose::URL_SAFE;

        let long_hash = URL_SAFE.encode([0xb7; 48]);
        let address = format!("android://{long_hash}@com.example.App/");
        assert_eq!(display_package(&address), Some("com.example.App"));
        assert_eq!(parse(&address), None);
        assert_eq!(signed_identity(&address), None);
        for invalid in [
            "android://@com.example.app/",
            "android://ABC=:123@com.example.app/",
            "android://abcd@com.example.app/other",
            "android://abcd@com.example.app?other",
            "android://abc=d@com.example.app/",
        ] {
            assert_eq!(display_package(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn google_facets_keep_the_package_and_the_full_sha512_digest() {
        let digest = [0x81; 64];
        let encoded = URL_SAFE_NO_PAD.encode(digest);
        for padding in ["", "==", "%3D%3D", "%3d%3d"] {
            let facet = format!("android://{encoded}{padding}@com.example.App/");
            assert_eq!(
                signed_identity_sha512(&facet),
                Some(("com.example.App", digest))
            );
            assert_eq!(signed_identity(&facet), None);
            assert!(parse(&facet).unwrap().signed);
        }
        let invalid = format!("android://{encoded}=@com.example.App/");
        assert_eq!(signed_identity_sha512(&invalid), None);
    }
}
