use std::io::Cursor;

use super::{
    page::{base_href, manifest_link},
    picture::is_banner,
    *,
};

#[test]
fn only_public_addresses_are_public() {
    for public in ["1.1.1.1", "2606:4700:4700::1111", "64:ff9b::101:101"] {
        assert!(is_public(public.parse().unwrap()), "{public}");
    }
    for local in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.101.102.103",
        "0.0.0.0",
        "224.0.0.1",
        "198.18.0.1",
        "203.0.113.10",
        "::1",
        "::",
        "fe80::1",
        "fd7a:115c:a1e0::1",
        "::ffff:192.168.1.1",
        "64:ff9b::c0a8:101",
        "2002:c0a8:101::1",
        "2001:db8::1",
    ] {
        assert!(!is_public(local.parse().unwrap()), "{local}");
    }
}

#[test]
fn a_local_site_is_reached_where_it_was() {
    let router = Reach::of("192.168.1.1:8443");
    assert_eq!(router.local, Some(vec!["192.168.1.1".parse().unwrap()]));
    assert_eq!(Reach::of("[fd00::1]:8443").host, "fd00::1");
    assert!(Reach::of("[fd00::1]:8443").is_local());
    assert!(!Reach::of("1.1.1.1").is_local());
}

#[test]
fn hosts_and_keys() {
    assert_eq!(
        host_of("https://www.GitHub.com/login?x").as_deref(),
        Some("www.github.com")
    );
    assert_eq!(host_of("github.com").as_deref(), Some("github.com"));
    assert_eq!(
        host_of("http://user@bank.example:8443/").as_deref(),
        Some("bank.example:8443"),
        "a site on its own port is asked on that port"
    );
    assert_eq!(
        host_of("https://203.0.113.10:18443/").as_deref(),
        Some("203.0.113.10:18443")
    );
    assert_eq!(
        host_of("https://github.com:443/x").as_deref(),
        Some("github.com")
    );
    assert_eq!(
        host_of("https://[fd00::1]:8443/").as_deref(),
        Some("[fd00::1]:8443")
    );
    assert_eq!(host_of("https://bank.example:port/"), None);
    assert_eq!(
        host_of("https://bank.example:/").as_deref(),
        Some("bank.example")
    );
    assert_eq!(host_of("android://hash@com.example.app/"), None);
    assert_eq!(host_of("Expires 12/29"), None);
    assert_eq!(host_of("localhost"), None);
    assert_eq!(cache_key("www.github.com"), "github.com");
}

#[test]
fn finds_and_ranks_icon_links() {
    let html = r#"<html><head>
        <link rel="stylesheet" href="/a.css">
        <link rel="icon" type="image/png" sizes="32x32" href="/icons/32.png">
        <LINK REL='shortcut icon' href=/favicon.ico>
        <link rel="icon" href="/logo.svg" type="image/svg+xml">
        <link rel="icon" href="data:image/png;base64,AAAA">
        <link href="https://cdn.example/apple.png" rel="apple-touch-icon">
        <link rel="icon" sizes="192x192" href="icons/192.png"/>
    </head></html>"#;
    assert_eq!(
        icon_links(html),
        [
            "https://cdn.example/apple.png",
            "/logo.svg",
            "icons/192.png",
            "/icons/32.png",
            "/favicon.ico"
        ]
    );
    assert_eq!(
        manifest_link(r#"<link rel="manifest" href="/site.webmanifest"><linked>"#).as_deref(),
        Some("/site.webmanifest")
    );
    assert_eq!(
        base_href(r#"<head><base href="/app/"></head>"#).as_deref(),
        Some("/app/")
    );
}

#[test]
fn reads_manifest_icons() {
    let json = br#"{"name": "App", "icons": [
        {"src": "icons/192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "icons/512.png", "sizes": "256x256 512x512"},
        {"src": "data:image/png;base64,AAAA", "sizes": "1024x1024"},
        {"src": "logo.svg", "sizes": "any", "type": "image/svg+xml"}
    ]}"#;
    assert_eq!(
        manifest_icons(json),
        ["icons/512.png", "logo.svg", "icons/192.png"]
    );
    assert!(manifest_icons(b"not json").is_empty());
}

#[test]
fn resolves_relative_links() {
    let origin = "https://github.com";
    assert_eq!(
        resolve(origin, "/favicon.ico").unwrap(),
        "https://github.com/favicon.ico"
    );
    assert_eq!(
        resolve(origin, "icons/a.png").unwrap(),
        "https://github.com/icons/a.png"
    );
    assert_eq!(
        resolve(origin, "//cdn.x/a.png").unwrap(),
        "https://cdn.x/a.png"
    );
    assert_eq!(
        resolve(origin, "http://x.example/a.png").unwrap(),
        "https://x.example/a.png"
    );
    assert_eq!(resolve(origin, "javascript://alert(1)"), None);
    // Relative to the page that named it, port kept.
    let page = "https://203.0.113.10:18443/app/login?next=/";
    assert_eq!(
        resolve(page, "favicon.png").unwrap(),
        "https://203.0.113.10:18443/app/favicon.png"
    );
    assert_eq!(
        resolve(page, "../static/i.png").unwrap(),
        "https://203.0.113.10:18443/static/i.png"
    );
    assert_eq!(
        resolve(page, "/i.svg").unwrap(),
        "https://203.0.113.10:18443/i.svg"
    );
    assert_eq!(
        resolve("https://a.example/app/", "./i.png").unwrap(),
        "https://a.example/app/i.png"
    );
}

#[test]
fn decodes_and_rejects() {
    let mut png = Vec::new();
    image::RgbaImage::from_pixel(60, 50, image::Rgba([10, 20, 30, 255]))
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let pixels = decode(&png).unwrap();
    assert_eq!(pixels.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
    // Letterboxed: top row transparent, middle row opaque.
    assert_eq!(pixels[3], 0);
    let middle = ((ICON_SIZE / 2) * ICON_SIZE * 4 + (ICON_SIZE / 2) * 4) as usize;
    assert_eq!(&pixels[middle..middle + 4], &[10, 20, 30, 255]);
    assert!(decode(b"<html>not an image</html>").is_none());
}

#[test]
fn a_wide_logo_is_no_icon() {
    // A site's name written out, as a wide picture or drawn across a square one.
    let mut wide = Vec::new();
    image::RgbaImage::from_pixel(200, 60, image::Rgba([200, 30, 30, 255]))
        .write_to(&mut Cursor::new(&mut wide), image::ImageFormat::Png)
        .unwrap();
    assert!(decode(&wide).is_none());
    let band = image::RgbaImage::from_fn(64, 64, |_, y| {
        image::Rgba([200, 30, 30, if (24..40).contains(&y) { 255 } else { 0 }])
    });
    let mut square = Vec::new();
    band.write_to(&mut Cursor::new(&mut square), image::ImageFormat::Png)
        .unwrap();
    assert!(decode(&square).is_none());
    assert!(is_banner(band.as_raw()));
    // One kept by an older version is looked for again, and not shown meanwhile.
    let mut cache = IconCache::default();
    cache.insert("wide.example".into(), Fetched::Icon(band.into_raw()));
    assert!(cache.get("wide.example").is_none());
    assert!(cache.needs_fetch("wide.example"));
}

#[test]
fn draws_svg_icons_without_reaching_out() {
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 14">
        <rect width="10" height="14" fill="#ff0000"/>
        <image href="file:///C:/Windows/win.ini" width="10" height="10"/>
    </svg>"##;
    let pixels = decode(svg).unwrap();
    assert_eq!(pixels.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
    let middle = ((ICON_SIZE / 2) * ICON_SIZE * 4 + (ICON_SIZE / 2) * 4) as usize;
    assert_eq!(&pixels[middle..middle + 4], &[255, 0, 0, 255]);
    // Pillarboxed: the left edge stays transparent.
    assert_eq!(pixels[(ICON_SIZE / 2 * ICON_SIZE * 4 + 3) as usize], 0);
    // Empty or compressed drawings are no icon.
    assert!(
        decode(br#"<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>"#).is_none()
    );
    assert!(decode(&[0x1f, 0x8b, 8, 0, 0, 0]).is_none());
}

#[test]
fn cache_round_trip_and_missing_entries() {
    let mut cache = IconCache::default();
    cache.insert(
        "github.com".into(),
        Fetched::Icon(vec![1; (ICON_SIZE * ICON_SIZE * 4) as usize]),
    );
    cache.insert("noicon.example".into(), Fetched::Missing);
    cache.insert("bad.example".into(), Fetched::Icon(vec![1, 2, 3]));
    cache.insert("203.0.113.10:18443".into(), Fetched::Untrusted);
    let restored = IconCache::from_bytes(&cache.to_bytes()).unwrap();
    assert!(restored.get("github.com").is_some());
    assert!(!restored.needs_fetch("github.com"));
    assert!(
        !restored.needs_fetch("noicon.example"),
        "recently missing: not retried yet"
    );
    assert!(
        restored.get("bad.example").is_none(),
        "wrong-size data is treated as missing"
    );
    assert!(restored.needs_fetch("never-seen.example"));
    // An untrusted site shows the globe, a drawn 64 × 64 picture.
    let globe = restored.get("203.0.113.10:18443").unwrap();
    assert_eq!(globe.len(), (ICON_SIZE * ICON_SIZE * 4) as usize);
    assert!(globe.as_chunks::<4>().0.iter().any(|pixel| pixel[3] == 255));
    assert!(!restored.needs_fetch("203.0.113.10:18443"));
}

/// Real network request; run manually: `cargo test -p vault-platform website_icons -- --ignored`
#[test]
#[ignore = "network"]
fn fetches_a_real_icon() {
    // VAULT_ICON_SITE=host[:port] tries one more site (for example one of your own).
    assert!(matches!(fetch("github.com"), Fetched::Icon(_)));
    assert_eq!(fetch("self-signed.badssl.com"), Fetched::Untrusted);
    if let Ok(site) = std::env::var("VAULT_ICON_SITE") {
        let site = host_of(&site).expect("a host, maybe with a port");
        let found = fetch(&site);
        println!(
            "{site}: untrusted {}, icon {}",
            found == Fetched::Untrusted,
            matches!(found, Fetched::Icon(_))
        );
    }
}

// ---------------------------------------------------------------------------------------------
// What the fetch reads, and the fetch itself against a local server
// ---------------------------------------------------------------------------------------------

fn png(width: u32, height: u32, color: [u8; 4]) -> Vec<u8> {
    let mut bytes = Vec::new();
    image::RgbaImage::from_pixel(width, height, image::Rgba(color))
        .write_to(&mut Cursor::new(&mut bytes), image::ImageFormat::Png)
        .unwrap();
    bytes
}

#[test]
fn links_are_resolved_encoded_and_upgraded() {
    assert_eq!(
        resolve(
            "https://caixa.example/",
            "/Style Library/images/favicon.ico"
        )
        .unwrap(),
        "https://caixa.example/Style%20Library/images/favicon.ico"
    );
    assert_eq!(
        resolve("https://a.example/", "/\u{ed}cone.png").unwrap(),
        "https://a.example/%C3%ADcone.png"
    );
    assert_eq!(
        resolve("https://a.example/", "/a%20b.png").unwrap(),
        "https://a.example/a%20b.png",
        "an escape already there is kept"
    );
    assert_eq!(
        resolve("https://a.example/", "HTTP://b.example/i.png").unwrap(),
        "https://b.example/i.png"
    );
    assert_eq!(resolve("https://a.example/", "javascript:alert(1)"), None);
    // The tests' local server is asked over plain HTTP, its links too.
    assert_eq!(
        page::resolve_in(
            "http://127.0.0.1:8080/x/",
            "https://127.0.0.1:8080/i.png",
            "http"
        )
        .unwrap(),
        "http://127.0.0.1:8080/i.png"
    );
    assert_eq!(
        page::resolve_in("https://a.example/", "/i.png", "http"),
        None
    );
    assert_eq!(
        page::origin_of("https://a.example:8443/p?q").unwrap(),
        "https://a.example:8443"
    );
    assert_eq!(
        page::host_in("https://user@A.example:8443/p").unwrap(),
        "a.example"
    );
}

#[test]
fn reads_a_meta_refresh() {
    let html = r#"<head><meta charset="utf-8"/>
        <meta http-equiv="refresh" content="0; URL='https://www.example.gov/receita/'"/></head>"#;
    assert_eq!(
        page::meta_refresh(html).as_deref(),
        Some("https://www.example.gov/receita/")
    );
    assert_eq!(
        page::meta_refresh(r#"<meta http-equiv=Refresh content="5;url=/next">"#).as_deref(),
        Some("/next")
    );
    assert_eq!(
        page::meta_refresh(r#"<meta http-equiv="refresh" content="30">"#),
        None
    );
    assert_eq!(
        page::meta_refresh(r#"<meta name="viewport" content="url=/x">"#),
        None
    );
}

#[test]
fn a_tall_mark_is_an_icon() {
    // A single tall letter, as some sites' marks are, drawn on a square or as a tall picture.
    let tall = image::RgbaImage::from_fn(64, 64, |x, _| {
        image::Rgba([229, 9, 20, if (20..44).contains(&x) { 255 } else { 0 }])
    });
    let mut square = Vec::new();
    tall.write_to(&mut Cursor::new(&mut square), image::ImageFormat::Png)
        .unwrap();
    assert!(decode(&square).is_some());
    assert!(decode(&png(30, 64, [229, 9, 20, 255])).is_some());
    assert!(
        decode(&png(10, 64, [229, 9, 20, 255])).is_none(),
        "a thin line is none"
    );
}

#[test]
fn reads_an_ico_with_a_grey_png_inside() {
    // An ICO whose biggest picture is a PNG in grey and alpha (the `image` crate's ICO reader
    // refuses it), next to a small bitmap.
    let mut grey = Vec::new();
    image::GrayAlphaImage::from_pixel(48, 48, image::LumaA([200, 255]))
        .write_to(&mut Cursor::new(&mut grey), image::ImageFormat::Png)
        .unwrap();
    let mut small = Vec::new();
    image::RgbaImage::from_pixel(16, 16, image::Rgba([1, 2, 3, 255]))
        .write_to(&mut Cursor::new(&mut small), image::ImageFormat::Ico)
        .unwrap();
    let small_picture = &small[22..];
    let mut ico = vec![0, 0, 1, 0, 2, 0];
    let first = 6 + 2 * 16;
    for (side, data, offset) in [
        (16u8, small_picture, first),
        (48u8, &grey[..], first + small_picture.len()),
    ] {
        ico.extend_from_slice(&[side, side, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        ico.extend_from_slice(&u32::try_from(offset).unwrap().to_le_bytes());
    }
    ico.extend_from_slice(small_picture);
    ico.extend_from_slice(&grey);
    let pixels = decode(&ico).unwrap();
    let middle = ((ICON_SIZE / 2) * ICON_SIZE * 4 + (ICON_SIZE / 2) * 4) as usize;
    assert_eq!(
        &pixels[middle..middle + 4],
        &[200, 200, 200, 255],
        "the biggest, the grey one"
    );
    // An entry that points outside the file is skipped; a directory claiming too many
    // pictures is no icon.
    let mut broken = ico.clone();
    broken[6 + 16 + 15] = 0xff;
    let small_only = decode(&broken).unwrap();
    assert_eq!(&small_only[middle..middle + 4], &[1, 2, 3, 255]);
    let mut too_many = ico;
    too_many[4] = 200;
    assert!(decode(&too_many).is_none());
}

#[test]
fn a_mark_a_theme_would_hide_goes_on_a_plate() {
    let mark = |color: [u8; 3]| {
        image::RgbaImage::from_fn(64, 64, |x, y| {
            let inside = (16..48).contains(&x) && (16..48).contains(&y);
            image::Rgba([color[0], color[1], color[2], if inside { 255 } else { 0 }])
        })
        .into_raw()
    };
    let corner = |pixels: &[u8]| pixels[3];
    let edge = |pixels: &[u8]| {
        let at = ((ICON_SIZE / 2) * ICON_SIZE * 4 + 2 * 4) as usize;
        pixels[at..at + 4].to_vec()
    };
    // Dark and see-through: on a light plate; light: on a dark one; coloured: as it is.
    let dark = picture::on_plate_if_needed(mark([0x24, 0x29, 0x2f]));
    assert_eq!(edge(&dark), [0xEE, 0xF0, 0xF3, 255]);
    assert_eq!(corner(&dark), 0, "rounded corners");
    let light = picture::on_plate_if_needed(mark([250, 250, 250]));
    assert_eq!(edge(&light), [0x2B, 0x31, 0x3A, 255]);
    let coloured = mark([30, 140, 230]);
    assert_eq!(picture::on_plate_if_needed(coloured.clone()), coloured);
    // Plating again changes nothing; a cache read back plates what an older version kept.
    assert_eq!(picture::on_plate_if_needed(dark.clone()), dark);
    let mut cache = IconCache::default();
    cache
        .entries
        .insert("dark.example".into(), Entry::Rgba(mark([0, 0, 0])));
    let restored = IconCache::from_bytes(&cache.to_bytes()).unwrap();
    assert_eq!(
        edge(restored.get("dark.example").unwrap()),
        [0xEE, 0xF0, 0xF3, 255]
    );
}

#[test]
fn a_bundled_mark_stands_for_a_known_site_with_nothing() {
    let mut cache = IconCache::default();
    assert!(cache.insert("stackoverflow.com".into(), Fetched::Missing));
    assert!(cache.insert("accounts.google.com".into(), Fetched::Unreachable));
    assert!(!cache.insert("nothing.example".into(), Fetched::Missing));
    assert!(cache.get("stackoverflow.com").is_some());
    assert!(cache.get("nothing.example").is_none());
    // Asked again later all the same: the site's own icon wins once it gives one.
    assert!(!cache.needs_fetch("stackoverflow.com"));
    let restored = IconCache::from_bytes(&cache.to_bytes()).unwrap();
    assert!(restored.get("accounts.google.com").is_some());
    assert!(!restored.needs_fetch("accounts.google.com"));
}

#[test]
fn hosts_asked_for_a_site() {
    let public = |host: &str| Reach {
        host: host.into(),
        local: None,
        port: None,
    };
    assert_eq!(
        hosts_to_try("github.com", &public("github.com")),
        ["github.com", "www.github.com"]
    );
    assert_eq!(
        hosts_to_try("www.github.com", &public("www.github.com")),
        ["www.github.com", "github.com"]
    );
    assert_eq!(
        hosts_to_try(
            "login.bank.example.com.br",
            &public("login.bank.example.com.br")
        ),
        ["login.bank.example.com.br", "example.com.br"]
    );
    assert_eq!(
        hosts_to_try("bank.example:8443", &public("bank.example")),
        ["bank.example:8443"]
    );
    assert_eq!(
        hosts_to_try("203.0.113.10", &public("203.0.113.10")),
        ["203.0.113.10"]
    );
    let router = Reach::of("192.168.1.1");
    assert_eq!(hosts_to_try("192.168.1.1", &router), ["192.168.1.1"]);
}

#[test]
fn local_icon_access_stays_at_the_saved_endpoint() {
    let reach = Reach::of("127.0.0.1:8443");
    let config = ureq::Agent::config_builder().proxy(None).build();
    let resolve = |url: &str| reach.resolve(&url.parse().unwrap(), &config, Default::default());
    assert!(resolve("https://127.0.0.1:8443/").is_ok());
    assert!(resolve("https://127.0.0.1:8444/").is_err());
    assert!(resolve("https://127.0.0.2:8443/").is_err());
    assert!(!Reach::of("internal.example").is_local());
}

/// A request as the local server read it.
#[derive(Debug, Clone)]
struct Request {
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn looks_like_a_browser(&self) -> bool {
        self.header("user-agent")
            .is_some_and(|ua| ua.contains("Chrome/"))
            && self.header("accept-language").is_some()
            && self.header("sec-fetch-dest").is_some()
    }
}

/// An answer of the local server: status, headers, body.
type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// The requests a local server saw.
type Seen = std::sync::Arc<Mutex<Vec<Request>>>;

/// A plain HTTP server on 127.0.0.1 answering each request with `route`, one connection per
/// request. Returns the site (`127.0.0.1:port`) and the requests it saw.
fn serve(route: impl Fn(&Request) -> Reply + Send + 'static) -> (String, Seen) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let site = listener.local_addr().unwrap().to_string();
    let seen = Seen::default();
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
            let mut headers = Vec::new();
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap_or(0) == 0 || header.trim().is_empty() {
                    break;
                }
                if let Some((key, value)) = header.trim_end().split_once(':') {
                    headers.push((key.trim().to_owned(), value.trim().to_owned()));
                }
            }
            let request = Request { path, headers };
            log.lock().unwrap().push(request.clone());
            let (status, extra, body) = route(&request);
            let mut head = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (key, value) in extra {
                head.push_str(&format!("{key}: {value}\r\n"));
            }
            head.push_str("\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    (site, seen)
}

const LOCAL: Setup = Setup { scheme: "http" };

fn html(text: &str) -> Reply {
    (
        200,
        vec![("Content-Type", "text/html".into())],
        text.as_bytes().to_vec(),
    )
}

fn not_found() -> Reply {
    (404, Vec::new(), b"<html>not here</html>".to_vec())
}

#[test]
fn asks_as_a_browser_and_keeps_cookies_for_the_fetch() {
    // The home sets a cookie and sends the reader back to itself (a loop without cookies),
    // and turns away anything that doesn't look like a browser; its icon's path has a space.
    let icon = png(32, 32, [10, 120, 200, 255]);
    let (site, seen) = serve(move |request| {
        let cookie = request.header("cookie").unwrap_or_default().to_owned();
        if !request.looks_like_a_browser() {
            return (403, Vec::new(), b"denied".to_vec());
        }
        match request.path.as_str() {
            "/" if !cookie.contains("visit=1") => (
                302,
                vec![
                    ("Location", "/".into()),
                    ("Set-Cookie", "visit=1; Path=/".into()),
                ],
                Vec::new(),
            ),
            "/" => html(r#"<link rel="icon" href="/Style Library/icon.png">"#),
            "/Style%20Library/icon.png" if cookie.contains("visit=1") => (
                200,
                vec![("Content-Type", "image/png".into())],
                icon.clone(),
            ),
            _ => not_found(),
        }
    });
    assert!(matches!(fetch_with(&site, &LOCAL), Fetched::Icon(_)));
    let seen = seen.lock().unwrap();
    let picture = seen
        .iter()
        .find(|r| r.path == "/Style%20Library/icon.png")
        .unwrap();
    assert_eq!(picture.header("sec-fetch-dest"), Some("image"));
    assert_eq!(picture.header("accept-language"), Some("en-US,en;q=0.9"));
    let home = format!("http://{site}/");
    assert_eq!(picture.header("referer"), Some(home.as_str()));
}

#[test]
fn cookies_are_not_kept_from_one_fetch_to_the_next() {
    let (site, seen) = serve(|request| match request.path.as_str() {
        "/" => (
            200,
            vec![("Set-Cookie", "id=42".into())],
            b"<html>no icon</html>".to_vec(),
        ),
        _ => not_found(),
    });
    assert_eq!(fetch_with(&site, &LOCAL), Fetched::Missing);
    assert_eq!(fetch_with(&site, &LOCAL), Fetched::Missing);
    let seen = seen.lock().unwrap();
    let homes: Vec<_> = seen.iter().filter(|r| r.path == "/").collect();
    // Each fetch asks as a browser, then plainly (no icon either way): four homes, each
    // asked with a jar of its own.
    assert_eq!(homes.len(), 4);
    assert!(homes.iter().all(|r| r.header("cookie").is_none()));
    assert_eq!(homes.iter().filter(|r| r.looks_like_a_browser()).count(), 2);
    // Within one fetch, the later requests carried it back.
    assert!(
        seen.iter()
            .any(|r| r.path == "/favicon.ico" && r.header("cookie") == Some("id=42"))
    );
}

#[test]
fn reads_the_head_of_a_long_page_and_unpacks_gzip() {
    use std::io::Write;
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    packed.write_all(&png(48, 48, [0, 160, 90, 255])).unwrap();
    let packed = packed.finish().unwrap();
    let mut long = String::from(
        r#"<html><head><link rel="apple-touch-icon" href="/touch.png">
        <link rel="icon" href="/unsaid.png">"#,
    );
    long.push_str(&"<!-- filler -->".repeat(200_000));
    let (site, seen) = serve(move |request| match request.path.as_str() {
        "/" => html(&long),
        // Packed: once said so; once not, as some servers send it even unasked.
        "/touch.png" => (
            200,
            vec![("Content-Encoding", "gzip".into())],
            packed.clone(),
        ),
        _ => not_found(),
    });
    assert!(matches!(fetch_with(&site, &LOCAL), Fetched::Icon(_)));
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|r| r.header("accept-encoding") == Some("gzip"))
    );
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    packed.write_all(&png(48, 48, [0, 160, 90, 255])).unwrap();
    let packed = packed.finish().unwrap();
    let (unsaid, _) = serve(move |request| match request.path.as_str() {
        "/favicon.ico" => (200, Vec::new(), packed.clone()),
        _ => not_found(),
    });
    assert!(matches!(fetch_with(&unsaid, &LOCAL), Fetched::Icon(_)));
}

#[test]
fn follows_a_meta_refresh_and_a_manifest() {
    let icon = png(64, 64, [200, 40, 40, 255]);
    let (site, _) = serve(move |request| match request.path.as_str() {
        "/" => html(r#"<meta http-equiv="refresh" content="0; URL='/home/'">"#),
        "/home/" => html(r#"<link rel="manifest" href="app/site.webmanifest">"#),
        "/home/app/site.webmanifest" => (
            200,
            Vec::new(),
            br#"{"icons": [{"src": "icons/512.png", "sizes": "512x512"}]}"#.to_vec(),
        ),
        "/home/app/icons/512.png" => (200, Vec::new(), icon.clone()),
        _ => not_found(),
    });
    assert!(matches!(fetch_with(&site, &LOCAL), Fetched::Icon(_)));
}

#[test]
fn a_site_that_cant_be_reached_is_asked_again_sooner() {
    // A redirect loop, a site that asks to wait, one with no icon.
    let (looping, seen) = serve(|_| (302, vec![("Location", "/again".into())], Vec::new()));
    assert_eq!(fetch_with(&looping, &LOCAL), Fetched::Unreachable);
    assert!(
        seen.lock().unwrap().len() <= 48,
        "within the fetch's limits"
    );
    let (busy, _) = serve(|_| (429, Vec::new(), b"slow down".to_vec()));
    assert_eq!(fetch_with(&busy, &LOCAL), Fetched::Unreachable);
    let (plain, _) = serve(|_| not_found());
    assert_eq!(fetch_with(&plain, &LOCAL), Fetched::Missing);
    // Nothing listening at all.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap().to_string();
    drop(closed);
    assert_eq!(fetch_with(&address, &LOCAL), Fetched::Unreachable);
}

#[test]
fn a_picture_too_big_is_none() {
    let mut big = png(64, 64, [1, 2, 3, 255]);
    big.resize(600 * 1024, 0);
    let (site, _) = serve(move |request| match request.path.as_str() {
        "/" => html(r#"<link rel="icon" href="/big.png">"#),
        "/big.png" => (200, Vec::new(), big.clone()),
        _ => not_found(),
    });
    assert_eq!(fetch_with(&site, &LOCAL), Fetched::Missing);
}

#[test]
fn many_sites_are_asked_side_by_side() {
    let (site, _) = serve(|_| not_found());
    let sources: Vec<_> = (0..6)
        .map(|n| (format!("key{n}"), IconSource::Site(site.clone())))
        .collect();
    // `IconSource::fetch` asks over HTTPS, which the local server doesn't speak: each is
    // unreachable, and all are handed back.
    let found = Mutex::new(Vec::new());
    fetch_many(
        sources,
        || true,
        |key, icon| found.lock().unwrap().push((key, icon)),
    );
    let found = found.into_inner().unwrap();
    assert_eq!(found.len(), 6);
    assert!(found.iter().all(|(_, icon)| *icon == Fetched::Unreachable));
    // Told to stop, it takes no more.
    let none = Mutex::new(0);
    fetch_many(
        vec![("k".into(), IconSource::Site(site))],
        || false,
        |_, _| *none.lock().unwrap() += 1,
    );
    assert_eq!(none.into_inner().unwrap(), 0);
}

#[test]
fn a_site_that_refuses_a_browser_is_asked_plainly() {
    // As some sites behind a bot check do: a browser's User-Agent without a browser's
    // handshake is refused, a plain program's request answered.
    let icon = png(32, 32, [240, 90, 10, 255]);
    let (site, seen) = serve(move |request| {
        if request.looks_like_a_browser() {
            return (
                403,
                Vec::new(),
                b"<html>checking your browser</html>".to_vec(),
            );
        }
        match request.path.as_str() {
            "/favicon.ico" => (200, Vec::new(), icon.clone()),
            _ => not_found(),
        }
    });
    assert!(matches!(fetch_with(&site, &LOCAL), Fetched::Icon(_)));
    let seen = seen.lock().unwrap();
    let plain = seen
        .iter()
        .find(|r| r.path == "/favicon.ico" && !r.looks_like_a_browser());
    assert!(
        plain.unwrap().header("accept-language").is_none(),
        "no language sent"
    );
}
#[test]
fn vault_icons_come_from_local_downloads_and_skip_a_second_fetch() {
    use vault_core::{KdfParams, SecretKey, Vault};

    let key = SecretKey::generate().unwrap();
    let mut vault = Vault::create(
        "icon test password",
        &key,
        None,
        KdfParams::minimum().unwrap(),
    )
    .unwrap();
    let site = "fixtures.example";
    let source = || IconSource::Site(site.into());
    let pixels: Vec<_> = [42, 120, 190, 255].repeat((ICON_SIZE * ICON_SIZE) as usize);
    let mut local = IconCache::default();
    assert!(local.insert(site.into(), Fetched::Icon(pixels.clone())));
    let work = VaultIconBatch::new(&vault, &local, std::iter::once(source()));
    assert!(!work.is_empty());
    let added = work.run(|| true, |_, _| panic!("no network fetch needed"));
    assert_eq!(added.len(), 1);
    for (key, png) in added {
        assert!(vault.remember_website_icon(&key, png));
    }

    let mut other_device = IconCache::default();
    assert!(VaultIconBatch::new(&vault, &other_device, std::iter::once(source())).is_empty());
    assert_eq!(
        other_device.get_with_vault(site, Some(&vault)).as_deref(),
        Some(pixels.as_slice())
    );
    assert!(other_device.insert(site.into(), Fetched::Untrusted));
    assert_eq!(
        other_device.get_with_vault(site, Some(&vault)).as_deref(),
        other_device.get(site)
    );
}
