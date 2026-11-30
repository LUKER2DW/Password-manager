//! What a site's page and web app manifest say about its icons, read from untrusted HTML and
//! JSON: no script runs, nothing is fetched here.

use serde::Deserialize;

/// Icon URLs declared in a page's `<link>` tags, best first: Apple touch icons (usually 180 px),
/// then drawings (SVG, sharp at any size), then icons by declared size. Inline data URIs are
/// skipped.
pub fn icon_links(html: &str) -> Vec<String> {
    let mut found: Vec<(u32, String)> = Vec::new();
    for tag in tags(html, "<link") {
        let Some(rel) = attribute(tag, "rel").map(|r| r.to_ascii_lowercase()) else {
            continue;
        };
        let Some(href) = attribute(tag, "href") else {
            continue;
        };
        let href_lower = href.to_ascii_lowercase();
        if href_lower.starts_with("data:") {
            continue;
        }
        let svg = href_lower
            .split(['?', '#'])
            .next()
            .is_some_and(|p| p.ends_with(".svg"))
            || attribute(tag, "type").is_some_and(|t| t.eq_ignore_ascii_case("image/svg+xml"));
        let size = attribute(tag, "sizes")
            .and_then(|s| {
                s.split(['x', 'X'])
                    .next()
                    .and_then(|n| n.trim().parse::<u32>().ok())
            })
            .unwrap_or(0);
        let score = if rel.contains("apple-touch-icon") {
            10_000 + size.max(180)
        } else if rel
            .split_whitespace()
            .any(|r| r == "icon" || r == "mask-icon")
        {
            if rel.contains("mask-icon") {
                // A one-colour silhouette for pinned tabs: a last resort.
                1
            } else if svg {
                5_000
            } else {
                size.max(16)
            }
        } else {
            continue;
        };
        found.push((score, href));
    }
    found.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    found.into_iter().map(|(_, href)| href).collect()
}

/// The `href` of the page's `<link rel="manifest">`.
pub(super) fn manifest_link(html: &str) -> Option<String> {
    tags(html, "<link").find_map(|tag| {
        let rel = attribute(tag, "rel")?.to_ascii_lowercase();
        rel.split_whitespace()
            .any(|r| r == "manifest")
            .then(|| attribute(tag, "href"))
            .flatten()
    })
}

/// The `href` of the page's `<base>` tag, which relative links are resolved against.
pub(super) fn base_href(html: &str) -> Option<String> {
    tags(html, "<base").find_map(|tag| attribute(tag, "href"))
}

/// Where a `<meta http-equiv="refresh" content="0; url=…">` sends the reader, if anywhere.
pub(super) fn meta_refresh(html: &str) -> Option<String> {
    tags(html, "<meta").find_map(|tag| {
        let equiv = attribute(tag, "http-equiv")?;
        if !equiv.eq_ignore_ascii_case("refresh") {
            return None;
        }
        let content = attribute(tag, "content")?;
        let at = content.to_ascii_lowercase().find("url")?;
        let rest = content[at + 3..].trim_start().strip_prefix('=')?.trim();
        let target = rest.trim_matches(|c| c == '\'' || c == '"').trim();
        (!target.is_empty()).then(|| target.to_owned())
    })
}

/// Icon sources listed in a web app manifest, biggest first (drawings count as big).
pub fn manifest_icons(json: &[u8]) -> Vec<String> {
    #[derive(Deserialize)]
    struct Manifest {
        #[serde(default)]
        icons: Vec<Icon>,
    }
    #[derive(Deserialize)]
    struct Icon {
        src: String,
        #[serde(default)]
        sizes: String,
        #[serde(default, rename = "type")]
        kind: String,
    }
    let Ok(manifest) = serde_json::from_slice::<Manifest>(json) else {
        return Vec::new();
    };
    let mut icons: Vec<(u32, String)> = manifest
        .icons
        .into_iter()
        .filter(|icon| !icon.src.to_ascii_lowercase().starts_with("data:"))
        .map(|icon| {
            let size = if icon.sizes.eq_ignore_ascii_case("any") || icon.kind.contains("svg") {
                512
            } else {
                icon.sizes
                    .split_whitespace()
                    .filter_map(|s| s.split(['x', 'X']).next()?.parse::<u32>().ok())
                    .max()
                    .unwrap_or(0)
            };
            (size, icon.src)
        })
        .collect();
    icons.sort_by_key(|entry| std::cmp::Reverse(entry.0));
    icons.into_iter().map(|(_, src)| src).collect()
}

/// Each tag of a kind (`"<link"`), up to its `>`.
fn tags<'a>(html: &'a str, open: &'static str) -> impl Iterator<Item = &'a str> + 'a {
    let lower = html.to_ascii_lowercase();
    let mut start = 0;
    std::iter::from_fn(move || {
        loop {
            let offset = lower[start..].find(open)?;
            let tag_start = start + offset;
            let tag_len = lower[tag_start..].find('>')?;
            start = tag_start + tag_len;
            // `<linkfoo` is another tag.
            let next = lower.as_bytes().get(tag_start + open.len()).copied();
            if next.is_some_and(|c| c.is_ascii_whitespace() || c == b'/') {
                return Some(&html[tag_start..tag_start + tag_len]);
            }
        }
    })
}

/// Value of `name="…"`, `name='…'` or `name=…` inside a tag.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut search = 0;
    while let Some(offset) = lower[search..].find(name) {
        let at = search + offset;
        search = at + name.len();
        let before_ok = at == 0 || lower.as_bytes()[at - 1].is_ascii_whitespace();
        let rest = tag[at + name.len()..].trim_start();
        if !before_ok || !rest.starts_with('=') {
            continue;
        }
        let value = rest[1..].trim_start();
        let parsed = match value.chars().next()? {
            quote @ ('"' | '\'') => value[1..].split(quote).next()?.to_owned(),
            _ => value
                .split(|c: char| c.is_whitespace() || c == '/' && value.starts_with("/>"))
                .next()?
                .trim_end_matches('/')
                .to_owned(),
        };
        return Some(parsed.trim().replace("&amp;", "&"));
    }
    None
}

/// Resolves a link found at `base` (the address of the page or manifest), upgrading to HTTPS.
pub fn resolve(base: &str, href: &str) -> Option<String> {
    resolve_in(base, href, "https")
}

/// [`resolve`] for a fetch over `scheme` (`https`, or `http` for the tests' local server): a
/// link to the web, `http://` or `https://`, is asked over `scheme`; anything else is no link.
/// Spaces and other characters a URL can't hold are percent-encoded.
pub(super) fn resolve_in(base: &str, href: &str, scheme: &str) -> Option<String> {
    let href = href.trim();
    if href.is_empty() {
        return None;
    }
    let lower = href.to_ascii_lowercase();
    for web in ["https://", "http://", "//"] {
        if lower.starts_with(web) {
            return Some(encoded(&format!("{scheme}://{}", &href[web.len()..])));
        }
    }
    if href.contains("://") || href.starts_with('#') || lower.starts_with("javascript:") {
        return None;
    }
    let base = base.split(['?', '#']).next().unwrap_or(base);
    let after_scheme = base.strip_prefix(scheme)?.strip_prefix("://")?;
    let (authority, path) = match after_scheme.find('/') {
        Some(at) => after_scheme.split_at(at),
        None => (after_scheme, "/"),
    };
    let origin = format!("{scheme}://{authority}");
    if href.starts_with('/') {
        return Some(encoded(&format!("{origin}{href}")));
    }
    // Relative to the base's folder, with `./` and `../` worked out.
    let mut parts: Vec<&str> = path.split('/').collect();
    parts.pop(); // the file name (or "" after a final slash)
    for segment in href.split('/') {
        match segment {
            "." => {}
            ".." => {
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    Some(encoded(&if joined.starts_with('/') {
        format!("{origin}{joined}")
    } else {
        format!("{origin}/{joined}")
    }))
}

/// A URL with what it can't hold as such (spaces, quotes, angle brackets, letters outside
/// ASCII…) percent-encoded; `%` escapes already there are kept.
fn encoded(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for byte in url.bytes() {
        if byte.is_ascii_graphic()
            && !matches!(
                byte,
                b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )
        {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// `scheme://host[:port]` of a URL.
pub(super) fn origin_of(url: &str) -> Option<&str> {
    let after = url.find("://")? + 3;
    let end = url[after..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |at| after + at);
    (end > after).then(|| &url[..end])
}

/// The host of a URL, lowercase, without its port.
pub(super) fn host_in(url: &str) -> Option<String> {
    let origin = origin_of(url)?;
    let authority = &origin[origin.find("://")? + 3..];
    let authority = authority.rsplit('@').next()?;
    let host = if authority.starts_with('[') {
        &authority[..=authority.find(']')?]
    } else {
        authority.split(':').next()?
    };
    Some(host.to_ascii_lowercase())
}
