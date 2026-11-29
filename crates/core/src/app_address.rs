//! An Android app saved among a login's addresses: `androidapp://<certificate>@<package>`, the
//! app's package and the SHA-256 of the certificate it is signed with (64 hex digits), as the
//! phone's autofill saves it. An older form, `androidapp://<package>` with no certificate, is
//! still read: the phone never fills it until a login saved from that app confirms the signer
//! (the phone's `vault_mobile::autofill`).
//!
//! An app address is never a website: it opens nothing, is never matched to a web page, and
//! has no host for icons, health or the sites' lists. This module only reads and writes the
//! form; which app may use a login is the phone's decision alone.

/// The scheme of an app's address.
pub const SCHEME: &str = "androidapp://";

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
    url.trim()
        .get(..SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
}

/// The app `url` names, when it is a well-formed app address.
pub fn parse(url: &str) -> Option<AppAddress<'_>> {
    let url = url.trim();
    if !is_app(url) {
        return None;
    }
    let rest = url.get(SCHEME.len()..)?.trim_end_matches('/');
    match rest.split_once('@') {
        Some((digest, package)) => {
            let hex = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
            (hex && valid_package(package)).then_some(AppAddress {
                package,
                signed: true,
            })
        }
        None => valid_package(rest).then_some(AppAddress {
            package: rest,
            signed: false,
        }),
    }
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
