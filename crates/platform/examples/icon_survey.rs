//! Website icons measured against real sites: runs the app's own fetcher
//! (`vault_platform::website_icons::fetch`) on a list of well-known sites and, for each one it
//! misses, looks again step by step to say why.
//!
//! It goes out to the network, so it is run by hand only, never in CI or by the tests:
//!
//! ```text
//! cargo run -p vault-platform --example icon_survey -- target/icon-survey
//! cargo run -p vault-platform --example icon_survey -- target/icon-survey github.com nubank.com.br
//! ```
//!
//! It writes `report.tsv` (one line per site), `index.html` (the icons found, to look at) and
//! one PNG per icon into the folder given.

use std::{
    fmt::Write as _,
    io::Cursor,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use vault_platform::website_icons::{self as icons, Fetched};

/// Well-known sites, global and Brazilian.
const SITES: &[&str] = &[
    // Global
    "google.com",
    "accounts.google.com",
    "youtube.com",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "microsoft.com",
    "login.microsoftonline.com",
    "live.com",
    "outlook.com",
    "office.com",
    "apple.com",
    "icloud.com",
    "account.apple.com",
    "amazon.com",
    "amazon.com.br",
    "aws.amazon.com",
    "netflix.com",
    "spotify.com",
    "discord.com",
    "store.steampowered.com",
    "steamcommunity.com",
    "epicgames.com",
    "reddit.com",
    "x.com",
    "twitter.com",
    "instagram.com",
    "facebook.com",
    "whatsapp.com",
    "web.whatsapp.com",
    "linkedin.com",
    "slack.com",
    "notion.so",
    "figma.com",
    "atlassian.com",
    "id.atlassian.com",
    "cloudflare.com",
    "dash.cloudflare.com",
    "digitalocean.com",
    "dropbox.com",
    "paypal.com",
    "booking.com",
    "airbnb.com",
    "airbnb.com.br",
    "uber.com",
    "stackoverflow.com",
    "wikipedia.org",
    "twitch.tv",
    "tiktok.com",
    "pinterest.com",
    "medium.com",
    "zoom.us",
    "trello.com",
    "asana.com",
    "canva.com",
    "adobe.com",
    "ebay.com",
    "aliexpress.com",
    "shein.com",
    "temu.com",
    "mozilla.org",
    "proton.me",
    "duckduckgo.com",
    "yahoo.com",
    "bing.com",
    "openai.com",
    "chatgpt.com",
    "claude.ai",
    "vercel.com",
    "netlify.com",
    "heroku.com",
    "npmjs.com",
    "docker.com",
    "hub.docker.com",
    "playstation.com",
    "xbox.com",
    "nintendo.com",
    "ea.com",
    "ubisoft.com",
    "battle.net",
    "riotgames.com",
    "roblox.com",
    "telegram.org",
    "signal.org",
    "binance.com",
    "coinbase.com",
    "stripe.com",
    "wise.com",
    "revolut.com",
    "max.com",
    "disneyplus.com",
    "primevideo.com",
    "crunchyroll.com",
    "deezer.com",
    "soundcloud.com",
    "imdb.com",
    "tripadvisor.com",
    "expedia.com",
    "godaddy.com",
    "namecheap.com",
    "hostinger.com",
    "wordpress.com",
    "shopify.com",
    "mailchimp.com",
    "salesforce.com",
    "hubspot.com",
    "samsung.com",
    "nvidia.com",
    "bitwarden.com",
    "1password.com",
    // Brazil
    "nubank.com.br",
    "itau.com.br",
    "bradesco.com.br",
    "bb.com.br",
    "caixa.gov.br",
    "santander.com.br",
    "inter.co",
    "bancointer.com.br",
    "c6bank.com.br",
    "picpay.com",
    "btgpactual.com",
    "xpi.com.br",
    "rico.com.vc",
    "sicoob.com.br",
    "sicredi.com.br",
    "banrisul.com.br",
    "pagbank.com.br",
    "mercadopago.com.br",
    "neon.com.br",
    "gov.br",
    "sso.acesso.gov.br",
    "meu.inss.gov.br",
    "receita.fazenda.gov.br",
    "correios.com.br",
    "mercadolivre.com.br",
    "ifood.com.br",
    "magazineluiza.com.br",
    "magalu.com.br",
    "americanas.com.br",
    "casasbahia.com.br",
    "olx.com.br",
    "shopee.com.br",
    "kabum.com.br",
    "netshoes.com.br",
    "latamairlines.com",
    "voegol.com.br",
    "voeazul.com.br",
    "99app.com",
    "uol.com.br",
    "globo.com",
    "globoplay.globo.com",
    "terra.com.br",
    "vivo.com.br",
    "claro.com.br",
    "tim.com.br",
    "serasa.com.br",
    "rappi.com.br",
    "sabesp.com.br",
    "enel.com.br",
];

const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
/// The User-Agent of the app before 0.6.2, to compare with.
const APP_UA: &str = "Mozilla/5.0 (compatible; vault icon fetcher)";

#[derive(Debug, Clone)]
struct Line {
    site: String,
    found: &'static str,
    millis: u128,
    why: String,
    details: String,
    png: Option<Vec<u8>>,
}

fn main() {
    let mut args = std::env::args().skip(1);
    let out = PathBuf::from(args.next().unwrap_or_else(|| "target/icon-survey".into()));
    let chosen: Vec<String> = args.collect();
    let sites: Vec<String> = if chosen.is_empty() {
        SITES.iter().map(|s| (*s).to_owned()).collect()
    } else {
        chosen
    };
    std::fs::create_dir_all(&out).expect("the output folder");

    let queue = Arc::new(Mutex::new(sites.clone()));
    let lines = Arc::new(Mutex::new(Vec::<Line>::new()));
    let workers: Vec<_> = (0..12)
        .map(|_| {
            let queue = Arc::clone(&queue);
            let lines = Arc::clone(&lines);
            std::thread::spawn(move || {
                loop {
                    let Some(site) = queue.lock().unwrap().pop() else {
                        return;
                    };
                    let line = survey(&site);
                    eprintln!("{:<28} {:<9} {}", line.site, line.found, line.why);
                    lines.lock().unwrap().push(line);
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }

    let mut lines = Arc::try_unwrap(lines).unwrap().into_inner().unwrap();
    let order = |site: &str| sites.iter().position(|s| s == site).unwrap_or(usize::MAX);
    lines.sort_by_key(|line| order(&line.site));

    let mut tsv = String::from("site\tfound\tms\twhy\tdetails\n");
    let mut html = String::from(
        "<!doctype html><meta charset=utf-8><title>Icon survey</title>\
         <style>body{font:13px sans-serif;background:#222;color:#ddd}\
         .s{display:inline-block;width:120px;margin:6px;text-align:center;vertical-align:top}\
         .s img,.s .n{width:64px;height:64px;background:#444;display:block;margin:auto}\
         .miss{color:#f88}</style>",
    );
    let hits = lines.iter().filter(|l| l.found == "icon").count();
    let marks = lines.iter().filter(|l| l.found == "mark").count();
    let _ = write!(
        html,
        "<h1>{hits} / {} icons, {marks} bundled marks</h1>",
        lines.len()
    );
    for line in &lines {
        let _ = writeln!(
            tsv,
            "{}\t{}\t{}\t{}\t{}",
            line.site, line.found, line.millis, line.why, line.details
        );
        if let Some(png) = &line.png {
            let name = format!("{}.png", line.site.replace([':', '/'], "_"));
            std::fs::write(out.join(&name), png).unwrap();
            let _ = write!(html, "<div class=s><img src='{name}'>{}</div>", line.site);
        } else {
            let _ = write!(
                html,
                "<div class='s miss'><span class=n></span>{}<br>{}</div>",
                line.site, line.why
            );
        }
    }
    std::fs::write(out.join("report.tsv"), &tsv).unwrap();
    std::fs::write(out.join("index.html"), &html).unwrap();

    let mut reasons = std::collections::BTreeMap::<String, Vec<String>>::new();
    for line in lines.iter().filter(|l| l.found != "icon") {
        reasons
            .entry(format!("[{}] {}", line.found, line.why))
            .or_default()
            .push(line.site.clone());
    }
    println!(
        "\n{hits} / {} sites have their own icon, {marks} more a bundled mark\n",
        lines.len()
    );
    for (why, sites) in &reasons {
        println!("{:>3}  {why}: {}", sites.len(), sites.join(", "));
    }
    println!("\nWritten to {}", out.display());
}

fn survey(site: &str) -> Line {
    let started = Instant::now();
    let fetched = icons::fetch(site);
    let millis = started.elapsed().as_millis();
    // What the apps would show: the cache adds the bundled mark of a known site with nothing.
    let mut cache = icons::IconCache::default();
    let key = icons::cache_key(site);
    let shown = cache.insert(key.clone(), fetched.clone());
    let png = cache.get(&key).filter(|_| shown).map(to_png);
    let found = match &fetched {
        Fetched::Icon(_) => "icon",
        Fetched::Untrusted => "untrusted",
        Fetched::Missing | Fetched::Unreachable if png.is_some() => "mark",
        Fetched::Missing => "missing",
        Fetched::Unreachable => "unreachable",
    };
    let (why, details) = if found == "icon" {
        (String::new(), String::new())
    } else {
        diagnose(site)
    };
    Line {
        site: site.to_owned(),
        found,
        millis,
        why,
        details,
        png,
    }
}

fn to_png(pixels: &[u8]) -> Vec<u8> {
    let picture = image::RgbaImage::from_raw(icons::ICON_SIZE, icons::ICON_SIZE, pixels.to_vec())
        .expect("64 × 64");
    let mut png = Vec::new();
    picture
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    png
}

fn agent(ua: &str) -> ureq::Agent {
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(10)
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .user_agent(ua)
        .build()
        .into()
}

struct Answer {
    status: u16,
    from: String,
    kind: String,
    encoding: String,
    body: Vec<u8>,
}

fn get(agent: &ureq::Agent, url: &str, accept: &str, browser: bool) -> Result<Answer, String> {
    use ureq::ResponseExt;
    let mut request = agent.get(url).header("Accept", accept);
    if browser {
        request = request
            .header("Accept-Language", "en-US,en;q=0.9,pt-BR;q=0.8")
            .header("Sec-Fetch-Mode", "navigate")
            .header("Sec-Fetch-Dest", "document")
            .header("Upgrade-Insecure-Requests", "1");
    }
    let mut response = request.call().map_err(|err| {
        let text = format!("{err}");
        let lower = text.to_ascii_lowercase();
        if lower.contains("timeout") || lower.contains("timed out") {
            format!("timeout ({text})")
        } else if lower.contains("certificate") || lower.contains("tls") || lower.contains("rustls")
        {
            format!("tls ({text})")
        } else if lower.contains("redirect") {
            format!("redirects ({text})")
        } else {
            format!("no answer ({text})")
        }
    })?;
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let kind = header("content-type");
    let encoding = header("content-encoding");
    let status = response.status().as_u16();
    let from = response.get_uri().to_string();
    let body = response
        .body_mut()
        .with_config()
        .limit(4 * 1024 * 1024)
        .read_to_vec()
        .unwrap_or_default();
    Ok(Answer {
        status,
        from,
        kind,
        encoding,
        body,
    })
}

const PAGE: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
const IMAGE: &str = "image/avif,image/webp,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5";

/// What a page's answer looks like, in a few words.
fn page_signs(answer: &Answer) -> Vec<&'static str> {
    let text = String::from_utf8_lossy(&answer.body).to_ascii_lowercase();
    let mut signs = Vec::new();
    if !answer.encoding.is_empty() && answer.encoding != "identity" {
        signs.push("compressed body");
    }
    if text.contains("cf-chl")
        || text.contains("just a moment")
        || text.contains("challenge-platform")
    {
        signs.push("cloudflare challenge");
    }
    if text.contains("captcha") {
        signs.push("captcha");
    }
    if text.contains("_incapsula_") || text.contains("incapsula") {
        signs.push("incapsula");
    }
    if text.contains("access denied") && text.contains("reference") {
        signs.push("akamai denied");
    }
    if text.contains("px-captcha") || text.contains("perimeterx") {
        signs.push("perimeterx");
    }
    if text.contains("consent") && text.contains("cookie") {
        signs.push("consent words");
    }
    if answer.body.len() > 512 * 1024 {
        signs.push("page over 512 KiB");
    }
    if answer.body.len() < 2048 {
        signs.push("tiny page");
    }
    if text.contains("<meta http-equiv=\"refresh\"") || text.contains("http-equiv=refresh") {
        signs.push("meta refresh");
    }
    if text.contains("window.location") || text.contains("location.href") {
        signs.push("script redirect");
    }
    signs
}

/// Looks at a missed site step by step and names the first thing that went wrong.
fn diagnose(site: &str) -> (String, String) {
    let app = agent(APP_UA);
    let browser = agent(BROWSER_UA);
    let home = format!("https://{site}/");
    let mut details = Vec::new();

    let as_app = get(&app, &home, PAGE, false);
    let as_browser = get(&browser, &home, PAGE, true);
    match (&as_app, &as_browser) {
        (Err(app_err), Err(browser_err)) => {
            return (
                if app_err.starts_with("timeout") {
                    "home: timeout".into()
                } else if app_err.starts_with("tls") {
                    "home: TLS".into()
                } else if app_err.starts_with("redirects") {
                    "home: redirect loop/limit".into()
                } else {
                    "home: no answer".into()
                },
                format!("app: {app_err}; browser: {browser_err}"),
            );
        }
        (Err(app_err), Ok(answer)) => {
            details.push(format!(
                "app: {app_err}; browser: {} {}",
                answer.status, answer.from
            ));
        }
        _ => {}
    }
    if let Ok(answer) = &as_app {
        details.push(format!(
            "app home: {} {} [{}] {} B {:?}",
            answer.status,
            answer.from,
            answer.kind,
            answer.body.len(),
            page_signs(answer)
        ));
    }
    if let Ok(answer) = &as_browser {
        details.push(format!(
            "browser home: {} {} {} B {:?}",
            answer.status,
            answer.from,
            answer.body.len(),
            page_signs(answer)
        ));
    }

    // The links as the app reads them (its first 512 KiB) and as a browser's page gives them.
    let links_of = |answer: &Answer, cut: bool| {
        let body = if cut {
            &answer.body[..answer.body.len().min(512 * 1024)]
        } else {
            &answer.body[..]
        };
        icons::icon_links(&String::from_utf8_lossy(body))
            .iter()
            .filter_map(|href| icons::resolve(&answer.from, href))
            .collect::<Vec<_>>()
    };
    let app_links = as_app
        .as_ref()
        .map(|a| links_of(a, true))
        .unwrap_or_default();
    let browser_links = as_browser
        .as_ref()
        .map(|a| links_of(a, false))
        .unwrap_or_default();
    details.push(format!(
        "links app {} / browser {}",
        app_links.len(),
        browser_links.len()
    ));

    // Every candidate a browser-like fetch would have: the page's links, the usual places of
    // the page's final origin and of the saved host.
    let mut candidates = browser_links.clone();
    for answer in [&as_app, &as_browser].into_iter().flatten() {
        if let Some(origin) = origin_of(&answer.from) {
            for path in ["/favicon.ico", "/apple-touch-icon.png", "/favicon.svg"] {
                candidates.push(format!("{origin}{path}"));
            }
        }
    }
    for path in ["/favicon.ico", "/apple-touch-icon.png"] {
        candidates.push(format!("https://{site}{path}"));
    }
    let mut seen = std::collections::HashSet::new();
    candidates.retain(|c| seen.insert(c.clone()));

    let mut first_good: Option<(String, bool)> = None;
    for url in candidates.iter().take(14) {
        for (who, agent, browser_like) in [("app", &app, false), ("browser", &browser, true)] {
            let verdict = match get(agent, url, IMAGE, browser_like) {
                Err(err) => format!("{who} {err}"),
                Ok(answer) if !(200..300).contains(&answer.status) => {
                    format!("{who} status {}", answer.status)
                }
                Ok(answer) => {
                    let size = answer.body.len();
                    let format = image::guess_format(&answer.body)
                        .map(|f| format!("{f:?}"))
                        .unwrap_or_else(|_| {
                            if String::from_utf8_lossy(&answer.body[..size.min(1024)])
                                .to_ascii_lowercase()
                                .contains("<svg")
                            {
                                "Svg".into()
                            } else {
                                format!("unknown [{}]", answer.kind)
                            }
                        });
                    let decoded = icons::decode(&answer.body).is_some();
                    let note = if decoded {
                        if size as u64 > 512 * 1024 {
                            "decodes but over 512 KiB".to_owned()
                        } else {
                            "decodes".to_owned()
                        }
                    } else {
                        "does not decode".to_owned()
                    };
                    if decoded && first_good.is_none() {
                        first_good = Some((url.clone(), browser_like));
                    }
                    format!("{who} {format} {size} B {note}")
                }
            };
            details.push(format!("{url}: {verdict}"));
        }
    }

    let why = match (&as_app, &first_good) {
        (_, Some((url, true))) if !candidates_ok_for_app(&details, url) => {
            "icon there, but only for a browser-like request".to_owned()
        }
        (_, Some((url, _)))
            if !app_links.iter().any(|l| l == url) && browser_links.contains(url) =>
        {
            "icon linked only in the browser's page".to_owned()
        }
        (_, Some((url, _))) => format!("icon decodes at {url}, fetcher missed it"),
        (Ok(answer), None) if answer.status >= 400 => format!("home {} and no icon", answer.status),
        (Ok(_), None) if app_links.is_empty() && browser_links.is_empty() => {
            "no icon link, no usual file".to_owned()
        }
        (Ok(_), None) => "links found, none decodes".to_owned(),
        (Err(_), None) => "app refused at home, no icon".to_owned(),
    };
    (why, details.join(" | "))
}

fn candidates_ok_for_app(details: &[String], url: &str) -> bool {
    details
        .iter()
        .any(|d| d.starts_with(&format!("{url}: app")) && d.ends_with("decodes"))
}

fn origin_of(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split('/').next()?;
    Some(format!("https://{host}"))
}
