//! Digital Asset Links: whether a website lists an app as allowed to use its sign-ins. An app
//! that isn't a browser may name a website (the web domain of its own fields or web view, or
//! the relying party of a passkey request); that is only the app's word. Its logins and
//! passkeys for that site are offered only when the site's own
//! `https://<site>/.well-known/assetlinks.json` says so:
//!
//! - a statement whose relations include `delegate_permission/common.get_login_creds`
//!   (`handle_all_urls`, which only opens links in the app, is not enough, for passkeys either);
//! - whose target is `android_app`, with the app's package name;
//! - and one of the SHA-256 fingerprints of the certificates Android proved the app is signed
//!   with (the current one or one it was rotated from).
//!
//! A statement `{"include": "https://…"}` names another file of statements: it is followed one
//! level only (an included file's own includes are not), at most [`MAX_INCLUDES`] of them per
//! file, each fetched under the site file's own rules (HTTPS on a plain host name, no
//! redirect, JSON, 128 KiB, 10 s). Nothing else counts: a file that isn't strict JSON lists
//! nobody, and so does a site that can't be reached. What the includes say is part of the
//! site's one answer, kept as one. The answers are kept in the
//! app's own folder ([`CACHE_FILE`]): a yes for 24 hours, a no (or a failure) for one hour.
//! The file is fetched only when the person asks to fill or sign in ([`Checked`]); the other
//! questions of the same request read only what was kept ([`Cached`]).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::platform::files;

/// The one relation that lets an app use a site's sign-ins.
pub const LOGIN_RELATION: &str = "delegate_permission/common.get_login_creds";
/// The file the answers are kept in, in the app's own folder.
pub const CACHE_FILE: &str = "asset-links.json";
/// How long a yes is kept.
pub const YES_FOR: i64 = 24 * 60 * 60;
/// How long a no, or a failure, is kept.
pub const NO_FOR: i64 = 60 * 60;
/// The most answers kept; the oldest go first.
const MAX_KEPT: usize = 256;
/// The longest file read (the fetch refuses more before this).
pub const MAX_FILE: usize = 128 * 1024;
/// The most statements looked at in one file.
const MAX_STATEMENTS: usize = 1000;
/// The most `include` statements of a site's file that are followed.
pub const MAX_INCLUDES: usize = 4;

/// Whether a site lists an app.
pub trait Links {
    /// Whether `site` lists `package`, signed with one of `signers`, for its sign-ins.
    fn lists(&self, site: &str, package: &str, signers: &[[u8; 32]]) -> bool;
}

/// Nobody is listed anywhere: the browser preview, and questions with no folder to read.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLinks;

impl Links for NoLinks {
    fn lists(&self, _: &str, _: &str, _: &[[u8; 32]]) -> bool {
        false
    }
}

/// Fetches a site's file, or one its file includes; any error means no file.
pub trait Fetch {
    fn fetch(&self, site: &str) -> Result<Vec<u8>, String>;
    /// The file at `address`, an `include` of a site's file ([`include_address`] took it).
    fn fetch_include(&self, address: &str) -> Result<Vec<u8>, String>;
}

/// No request at all: every fetch fails, so only an answer kept already counts.
#[derive(Debug, Clone, Copy, Default)]
pub struct Offline;

impl Fetch for Offline {
    fn fetch(&self, _: &str) -> Result<Vec<u8>, String> {
        Err("offline".into())
    }

    fn fetch_include(&self, _: &str) -> Result<Vec<u8>, String> {
        Err("offline".into())
    }
}

/// The real request (`vault_platform::asset_links`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct Online;

#[cfg(not(target_arch = "wasm32"))]
impl Fetch for Online {
    fn fetch(&self, site: &str) -> Result<Vec<u8>, String> {
        vault_platform::asset_links::fetch(site).map_err(|e| e.to_string())
    }

    fn fetch_include(&self, address: &str) -> Result<Vec<u8>, String> {
        vault_platform::asset_links::fetch_include(address).map_err(|e| e.to_string())
    }
}

/// The statements of the file `json`: `None` for a file over [`MAX_FILE`] or that isn't a
/// JSON array.
fn statements(json: &[u8]) -> Option<Vec<Value>> {
    if json.len() > MAX_FILE {
        return None;
    }
    match serde_json::from_slice::<Value>(json) {
        Ok(Value::Array(mut statements)) => {
            statements.truncate(MAX_STATEMENTS);
            Some(statements)
        }
        _ => None,
    }
}

/// Whether the file `json` itself lists `package` signed with one of `signers` for sign-ins
/// (its includes aren't followed). Strict: a file over [`MAX_FILE`], or that isn't a JSON
/// array, lists nobody; a statement of the wrong shape counts for nothing.
pub fn file_lists(json: &[u8], package: &str, signers: &[[u8; 32]]) -> bool {
    if package.is_empty() || signers.is_empty() {
        return false;
    }
    statements(json).is_some_and(|statements| {
        statements
            .iter()
            .any(|statement| statement_lists(statement, package, signers))
    })
}

/// Whether `site`'s file lists the app, itself or in a file it includes (one level, at most
/// [`MAX_INCLUDES`]); each file is fetched by `fetch`, and only until one lists it.
pub fn site_lists(fetch: &impl Fetch, site: &str, package: &str, signers: &[[u8; 32]]) -> bool {
    if package.is_empty() || signers.is_empty() {
        return false;
    }
    let Some(statements) = fetch.fetch(site).ok().and_then(|json| statements(&json)) else {
        return false;
    };
    if statements
        .iter()
        .any(|statement| statement_lists(statement, package, signers))
    {
        return true;
    }
    statements
        .iter()
        .filter_map(|statement| statement.get("include").and_then(Value::as_str))
        .take(MAX_INCLUDES)
        .filter_map(include_address)
        .any(|address| {
            fetch
                .fetch_include(&address)
                .is_ok_and(|json| file_lists(&json, package, signers))
        })
}

/// The address an `include` names, when it may be fetched: `https://`, a plain host name
/// (no port, user or IP address), and a path of plain characters (no query or fragment).
pub fn include_address(address: &str) -> Option<String> {
    let rest = address.trim().strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, "/"),
    };
    let host = site_of(host)?;
    let plain = path.len() <= 2048
        && !path.contains("//")
        && path.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~' | b'%')
        });
    plain.then(|| format!("https://{host}{path}"))
}

fn statement_lists(statement: &Value, package: &str, signers: &[[u8; 32]]) -> bool {
    let Some(relations) = statement.get("relation").and_then(Value::as_array) else {
        return false;
    };
    if !relations.iter().any(|r| r.as_str() == Some(LOGIN_RELATION)) {
        return false;
    }
    let Some(target) = statement.get("target").and_then(Value::as_object) else {
        return false;
    };
    if target.get("namespace").and_then(Value::as_str) != Some("android_app")
        || target.get("package_name").and_then(Value::as_str) != Some(package)
    {
        return false;
    }
    let Some(prints) = target
        .get("sha256_cert_fingerprints")
        .and_then(Value::as_array)
    else {
        return false;
    };
    prints
        .iter()
        .filter_map(Value::as_str)
        .filter_map(fingerprint)
        .any(|print| signers.contains(&print))
}

/// `AB:CD:…` (32 pairs of hex digits, either case) as bytes.
fn fingerprint(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 32 * 3 - 1 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in text.split(':').enumerate() {
        let to = out.get_mut(index)?;
        if pair.len() != 2 || !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *to = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

// ---- the answers kept ----

#[derive(Serialize, Deserialize, Clone, Copy)]
struct Kept {
    linked: bool,
    /// When it was found (seconds since 1970).
    at: i64,
}

impl Kept {
    fn fresh(&self, now: i64) -> bool {
        let lasts = if self.linked { YES_FOR } else { NO_FOR };
        // A time ahead of now (the clock was set back) isn't trusted.
        self.at <= now && now - self.at < lasts
    }
}

fn key(site: &str, package: &str, signers: &[[u8; 32]]) -> String {
    let prints: Vec<String> = signers
        .iter()
        .map(|s| s.iter().map(|b| format!("{b:02X}")).collect())
        .collect();
    format!(
        "{}|{package}|{}",
        site.to_ascii_lowercase(),
        prints.join(",")
    )
}

/// The site as asked about: a plain host name with a dot, lower case; `None` for anything else.
fn site_of(site: &str) -> Option<String> {
    let site = site.trim().trim_end_matches('.').to_ascii_lowercase();
    let plain = site
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let numeric = site.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    (plain && site.contains('.') && !numeric && !site.starts_with('.')).then_some(site)
}

fn read_kept(folder: &Path) -> BTreeMap<String, Kept> {
    files::read_any(&folder.join(CACHE_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn write_kept(folder: &Path, kept: &mut BTreeMap<String, Kept>, now: i64) {
    kept.retain(|_, k| k.fresh(now));
    while kept.len() > MAX_KEPT {
        let Some(oldest) = kept
            .iter()
            .min_by_key(|(_, k)| k.at)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        kept.remove(&oldest);
    }
    if let Ok(bytes) = serde_json::to_vec(kept) {
        let _ = files::write_atomic(&folder.join(CACHE_FILE), &bytes);
    }
}

/// Only what was kept: never a request.
#[derive(Debug, Clone)]
pub struct Cached<'a> {
    pub folder: &'a Path,
    pub now: i64,
}

impl Links for Cached<'_> {
    fn lists(&self, site: &str, package: &str, signers: &[[u8; 32]]) -> bool {
        let Some(site) = site_of(site) else {
            return false;
        };
        read_kept(self.folder)
            .get(&key(&site, package, signers))
            .is_some_and(|k| k.fresh(self.now) && k.linked)
    }
}

/// What was kept, else the site's file fetched once, and the answer kept.
#[derive(Debug, Clone)]
pub struct Checked<'a, F: Fetch> {
    pub folder: &'a Path,
    pub now: i64,
    pub fetch: F,
}

impl<F: Fetch> Links for Checked<'_, F> {
    fn lists(&self, site: &str, package: &str, signers: &[[u8; 32]]) -> bool {
        let Some(site) = site_of(site) else {
            return false;
        };
        if package.is_empty() || signers.is_empty() {
            return false;
        }
        let key = key(&site, package, signers);
        let mut kept = read_kept(self.folder);
        if let Some(found) = kept.get(&key).filter(|k| k.fresh(self.now)) {
            return found.linked;
        }
        let linked = site_lists(&self.fetch, &site, package, signers);
        kept.insert(
            key,
            Kept {
                linked,
                at: self.now,
            },
        );
        write_kept(self.folder, &mut kept, self.now);
        linked
    }
}

/// The tests: an answer kept in `folder`, as a check at `now` would have kept it.
#[cfg(test)]
pub(crate) fn keep_answer(
    folder: &Path,
    site: &str,
    package: &str,
    signers: &[[u8; 32]],
    linked: bool,
    now: i64,
) {
    let mut kept = read_kept(folder);
    kept.insert(key(site, package, signers), Kept { linked, at: now });
    write_kept(folder, &mut kept, now);
}

// ---- the folder the answers live in ----

/// The app's own folder, as the Android shell says it at each entry point (the autofill
/// service, the passkey provider, their screens), for questions that don't carry it.
static FOLDER: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Sets the folder the answers are kept in.
pub fn use_folder(folder: PathBuf) {
    if let Ok(mut current) = FOLDER.lock() {
        *current = Some(folder);
    }
}

/// The folder set by [`use_folder`], if any.
pub fn folder() -> Option<PathBuf> {
    FOLDER.lock().ok().and_then(|f| f.clone())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const PACKAGE: &str = "com.example.shop";

    fn signer() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap() * 7;
        }
        s
    }

    fn print_of(s: &[u8; 32]) -> String {
        s.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    fn file(relation: &str, package: &str, print: &str) -> Vec<u8> {
        serde_json::json!([
            {
                "relation": ["delegate_permission/common.handle_all_urls"],
                "target": { "namespace": "web", "site": "https://shop.example" }
            },
            {
                "relation": [relation],
                "target": {
                    "namespace": "android_app",
                    "package_name": package,
                    "sha256_cert_fingerprints": [print]
                }
            }
        ])
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_site_that_lists_the_app_for_sign_ins_is_believed() {
        let good = file(LOGIN_RELATION, PACKAGE, &print_of(&signer()));
        assert!(file_lists(&good, PACKAGE, &[signer()]));
        // Lower case fingerprints, and the app's older certificate in its lineage.
        let lower = file(LOGIN_RELATION, PACKAGE, &print_of(&signer()).to_lowercase());
        assert!(file_lists(&lower, PACKAGE, &[[9; 32], signer()]));
    }

    #[test]
    fn another_package_fingerprint_or_relation_lists_nobody() {
        let print = print_of(&signer());
        assert!(!file_lists(
            &file(LOGIN_RELATION, "com.example.other", &print),
            PACKAGE,
            &[signer()]
        ));
        assert!(!file_lists(
            &file(LOGIN_RELATION, PACKAGE, &print_of(&[1; 32])),
            PACKAGE,
            &[signer()]
        ));
        assert!(!file_lists(
            &file(
                "delegate_permission/common.handle_all_urls",
                PACKAGE,
                &print
            ),
            PACKAGE,
            &[signer()]
        ));
        // No signers known: nobody.
        assert!(!file_lists(
            &file(LOGIN_RELATION, PACKAGE, &print),
            PACKAGE,
            &[]
        ));
    }

    #[test]
    fn malformed_files_list_nobody() {
        let print = print_of(&signer());
        let shapes = [
            "".to_owned(),
            "not json".to_owned(),
            "{}".to_owned(),
            format!(
                r#"{{"relation":["{LOGIN_RELATION}"],"target":{{"namespace":"android_app","package_name":"{PACKAGE}","sha256_cert_fingerprints":["{print}"]}}}}"#
            ),
            // Trailing garbage after the array.
            format!(
                r#"[{{"relation":["{LOGIN_RELATION}"],"target":{{"namespace":"android_app","package_name":"{PACKAGE}","sha256_cert_fingerprints":["{print}"]}}}}] x"#
            ),
            // The relation as a string, not a list.
            format!(
                r#"[{{"relation":"{LOGIN_RELATION}","target":{{"namespace":"android_app","package_name":"{PACKAGE}","sha256_cert_fingerprints":["{print}"]}}}}]"#
            ),
            // A fingerprint without its colons.
            format!(
                r#"[{{"relation":["{LOGIN_RELATION}"],"target":{{"namespace":"android_app","package_name":"{PACKAGE}","sha256_cert_fingerprints":["{}"]}}}}]"#,
                print.replace(':', "")
            ),
            // An include of another file is not followed.
            r#"[{"include":"https://elsewhere.example/.well-known/assetlinks.json"}]"#.to_owned(),
        ];
        for shape in shapes {
            assert!(
                !file_lists(shape.as_bytes(), PACKAGE, &[signer()]),
                "{shape}"
            );
        }
        // A huge file, even a good one padded out.
        let mut huge = file(LOGIN_RELATION, PACKAGE, &print);
        huge.splice(1..1, std::iter::repeat_n(b' ', MAX_FILE));
        assert!(!file_lists(&huge, PACKAGE, &[signer()]));
    }

    struct Stub {
        answer: Result<Vec<u8>, String>,
        asked: Cell<u32>,
    }

    impl Fetch for &Stub {
        fn fetch(&self, site: &str) -> Result<Vec<u8>, String> {
            assert_eq!(site, "shop.example");
            self.asked.set(self.asked.get() + 1);
            self.answer.clone()
        }

        fn fetch_include(&self, address: &str) -> Result<Vec<u8>, String> {
            panic!("no include expected: {address}");
        }
    }

    /// A site's file, and the files at other addresses.
    struct Files {
        site: Vec<u8>,
        others: BTreeMap<String, Vec<u8>>,
        asked: std::cell::RefCell<Vec<String>>,
    }

    impl Files {
        fn new(site: &serde_json::Value, others: &[(&str, Vec<u8>)]) -> Self {
            Self {
                site: site.to_string().into_bytes(),
                others: others
                    .iter()
                    .map(|(address, file)| ((*address).to_owned(), file.clone()))
                    .collect(),
                asked: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl Fetch for &Files {
        fn fetch(&self, _: &str) -> Result<Vec<u8>, String> {
            Ok(self.site.clone())
        }

        fn fetch_include(&self, address: &str) -> Result<Vec<u8>, String> {
            self.asked.borrow_mut().push(address.to_owned());
            self.others
                .get(address)
                .cloned()
                .ok_or_else(|| "not found".to_owned())
        }
    }

    const LISTED: &str = "https://apps.example/statements.json";

    #[test]
    fn an_included_file_that_lists_the_app_counts() {
        let listing = file(LOGIN_RELATION, PACKAGE, &print_of(&signer()));
        let files = Files::new(
            &serde_json::json!([
                { "include": "https://apps.example/missing.json" },
                { "include": LISTED }
            ]),
            &[(LISTED, listing)],
        );
        assert!(site_lists(&&files, "shop.example", PACKAGE, &[signer()]));
        assert!(!site_lists(&&files, "shop.example", PACKAGE, &[[1; 32]]));
        // Kept as the site's one answer.
        let folder = tempfile::tempdir().unwrap();
        let checked = Checked {
            folder: folder.path(),
            now: 50,
            fetch: &files,
        };
        assert!(checked.lists("shop.example", PACKAGE, &[signer()]));
        assert!(
            Cached {
                folder: folder.path(),
                now: 60
            }
            .lists("shop.example", PACKAGE, &[signer()])
        );
    }

    #[test]
    fn includes_are_followed_one_level_and_only_a_few() {
        let listing = file(LOGIN_RELATION, PACKAGE, &print_of(&signer()));
        // The included file includes the one that lists the app: not followed.
        let nested = serde_json::json!([{ "include": LISTED }])
            .to_string()
            .into_bytes();
        let files = Files::new(
            &serde_json::json!([{ "include": "https://apps.example/nested.json" }]),
            &[
                ("https://apps.example/nested.json", nested),
                (LISTED, listing.clone()),
            ],
        );
        assert!(!site_lists(&&files, "shop.example", PACKAGE, &[signer()]));
        assert_eq!(*files.asked.borrow(), ["https://apps.example/nested.json"]);

        // Only the first few includes are followed.
        let mut many: Vec<serde_json::Value> = (0..MAX_INCLUDES)
            .map(|i| serde_json::json!({ "include": format!("https://apps.example/{i}.json") }))
            .collect();
        many.push(serde_json::json!({ "include": LISTED }));
        let files = Files::new(&serde_json::Value::Array(many), &[(LISTED, listing)]);
        assert!(!site_lists(&&files, "shop.example", PACKAGE, &[signer()]));
        assert_eq!(files.asked.borrow().len(), MAX_INCLUDES);
    }

    #[test]
    fn includes_elsewhere_than_plain_https_are_refused() {
        let listing = file(LOGIN_RELATION, PACKAGE, &print_of(&signer()));
        for address in [
            "http://apps.example/statements.json",
            "https://apps.example:8443/statements.json",
            "https://user@apps.example/statements.json",
            "https://10.0.0.1/statements.json",
            "https://apps.example/statements.json?x=1",
            "https://apps.example\\@evil.example/statements.json",
            "file:///data/statements.json",
        ] {
            let files = Files::new(
                &serde_json::json!([{ "include": address }]),
                &[(address, listing.clone())],
            );
            assert!(
                !site_lists(&&files, "shop.example", PACKAGE, &[signer()]),
                "{address}"
            );
            assert!(files.asked.borrow().is_empty(), "{address}");
        }
        // A huge included file lists nobody, even one that would.
        let mut huge = listing;
        huge.splice(1..1, std::iter::repeat_n(b' ', MAX_FILE));
        let files = Files::new(
            &serde_json::json!([{ "include": LISTED }]),
            &[(LISTED, huge)],
        );
        assert!(!site_lists(&&files, "shop.example", PACKAGE, &[signer()]));
        assert_eq!(
            include_address("https://Apps.Example/x.json").as_deref(),
            Some("https://apps.example/x.json")
        );
    }

    #[test]
    fn answers_are_kept_a_day_for_yes_and_an_hour_for_no() {
        let folder = tempfile::tempdir().unwrap();
        let good = Stub {
            answer: Ok(file(LOGIN_RELATION, PACKAGE, &print_of(&signer()))),
            asked: Cell::new(0),
        };
        let at = |now| Checked {
            folder: folder.path(),
            now,
            fetch: &good,
        };
        assert!(at(1000).lists("Shop.Example", PACKAGE, &[signer()]));
        assert!(at(1000 + YES_FOR - 1).lists("shop.example", PACKAGE, &[signer()]));
        assert_eq!(good.asked.get(), 1);
        // Only what was kept, never a request.
        let cached = Cached {
            folder: folder.path(),
            now: 2000,
        };
        assert!(cached.lists("shop.example", PACKAGE, &[signer()]));
        assert!(!cached.lists("shop.example", PACKAGE, &[[3; 32]]));
        assert!(!cached.lists("other.example", PACKAGE, &[signer()]));
        assert!(at(1000 + YES_FOR).lists("shop.example", PACKAGE, &[signer()]));
        assert_eq!(good.asked.get(), 2);

        let none = tempfile::tempdir().unwrap();
        let failing = Stub {
            answer: Err("no network".into()),
            asked: Cell::new(0),
        };
        let at = |now| Checked {
            folder: none.path(),
            now,
            fetch: &failing,
        };
        assert!(!at(1000).lists("shop.example", PACKAGE, &[signer()]));
        assert!(!at(1000 + NO_FOR - 1).lists("shop.example", PACKAGE, &[signer()]));
        assert_eq!(failing.asked.get(), 1);
        assert!(!at(1000 + NO_FOR).lists("shop.example", PACKAGE, &[signer()]));
        assert_eq!(failing.asked.get(), 2);
        // A clock set back doesn't keep an answer alive.
        assert!(
            !Cached {
                folder: folder.path(),
                now: 10
            }
            .lists("shop.example", PACKAGE, &[signer()])
        );
    }

    #[test]
    fn nothing_is_asked_for_an_address_that_isnt_a_site() {
        let folder = tempfile::tempdir().unwrap();
        let stub = Stub {
            answer: Ok(Vec::new()),
            asked: Cell::new(0),
        };
        let checked = Checked {
            folder: folder.path(),
            now: 1,
            fetch: &stub,
        };
        for bad in ["", "localhost", "10.0.0.1", "a/b.example", "x.example:443"] {
            assert!(!checked.lists(bad, PACKAGE, &[signer()]), "{bad}");
        }
        assert!(!checked.lists("shop.example", "", &[signer()]));
        assert!(!checked.lists("shop.example", PACKAGE, &[]));
        assert_eq!(stub.asked.get(), 0);
    }
}
