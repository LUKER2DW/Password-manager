//! Brand marks bundled with the app (Simple Icons, CC0; `data/brand-marks.txt`, refreshed by
//! `tools/site-lists/brand-marks.ps1`): what a site's icon falls back on, offline, when Website
//! icons is on and the site gives none (it turns the request away, or builds its page with
//! scripts). Each is drawn in the brand's colour on a rounded square.

use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

use super::ICON_SIZE;

const MARKS: &str = include_str!("../../data/brand-marks.txt");

/// A site's mark: its colour (`RRGGBB`) and its SVG path on a 24 × 24 grid.
struct Mark {
    color: [u8; 3],
    path: &'static str,
}

fn marks() -> &'static HashMap<&'static str, Mark> {
    static MARKS_BY_DOMAIN: OnceLock<HashMap<&'static str, Mark>> = OnceLock::new();
    MARKS_BY_DOMAIN.get_or_init(|| {
        MARKS
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .filter_map(|line| {
                let mut fields = line.split('\t');
                let (domain, _slug, color, path) = (
                    fields.next()?,
                    fields.next()?,
                    fields.next()?,
                    fields.next()?,
                );
                let color = u32::from_str_radix(color, 16).ok()?.to_be_bytes();
                Some((
                    domain,
                    Mark {
                        color: [color[1], color[2], color[3]],
                        path,
                    },
                ))
            })
            .collect()
    })
}

/// The domain whose mark stands for `host` (a cache key: lowercase, without `www.`): the host
/// itself, else its registrable domain (`accounts.google.com` is `google.com`'s). A site on
/// its own port, an address or a picture link has none.
fn domain_for(host: &str) -> Option<&'static str> {
    if host.contains([':', '/', '[']) || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let marks = marks();
    if let Some((domain, _)) = marks.get_key_value(host) {
        return Some(domain);
    }
    let registrable = psl::domain_str(host)?;
    marks.get_key_value(registrable).map(|(domain, _)| *domain)
}

/// The mark for `host` drawn at 64 × 64 (RGBA), drawn once and kept for the program's life
/// (a few hundred marks at most).
pub(super) fn pixels(host: &str) -> Option<&'static [u8]> {
    static DRAWN: OnceLock<Mutex<HashMap<&'static str, &'static [u8]>>> = OnceLock::new();
    let domain = domain_for(host)?;
    let mut drawn = DRAWN
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(pixels) = drawn.get(domain) {
        return Some(pixels);
    }
    let pixels: &'static [u8] = Box::leak(draw(&marks()[domain])?.into_boxed_slice());
    drawn.insert(domain, pixels);
    Some(pixels)
}

/// A mark on a rounded square of its brand's colour, white, or near black on a light colour.
fn draw(mark: &Mark) -> Option<Vec<u8>> {
    let [r, g, b] = mark.color;
    let lightness = (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0;
    let ink = if lightness > 0.6 {
        "#1F2328"
    } else {
        "#FFFFFF"
    };
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
            <rect width="24" height="24" rx="5.3" fill="#{r:02X}{g:02X}{b:02X}"/>
            <g transform="translate(4.8 4.8) scale(0.6)"><path fill="{ink}" d="{}"/></g>
        </svg>"##,
        mark.path
    );
    let pixels = super::picture::decode_svg(svg.as_bytes())?;
    (pixels.len() == (ICON_SIZE * ICON_SIZE * 4) as usize).then_some(pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_bundled_mark_draws() {
        assert!(marks().len() > 150, "the list was read");
        for domain in marks().keys() {
            let pixels = pixels(domain).unwrap_or_else(|| panic!("{domain}'s mark"));
            // Opaque in the middle of the square (the tile), see-through in its corner.
            let middle = ((ICON_SIZE / 2) * ICON_SIZE * 4 + 2 * 4) as usize;
            assert_eq!(pixels[middle + 3], 255, "{domain}");
            assert_eq!(pixels[3], 0, "{domain}");
        }
    }

    #[test]
    fn a_mark_stands_for_its_site_and_subdomains_only() {
        let has = |host: &str| domain_for(host).is_some();
        assert!(has("github.com"));
        assert!(has("accounts.google.com"));
        assert!(has("store.steampowered.com"));
        assert!(!has("github.com:8443"));
        assert!(!has("img:https://github.com/a.png"));
        assert!(!has("example.com"));
        assert!(!has("203.0.113.10"));
        assert!(!has("com"));
    }
}
