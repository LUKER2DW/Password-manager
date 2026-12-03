//! QR codes read from a picture file (Authenticator → From a QR picture…) or a picture pasted
//! from the clipboard (Paste a QR picture, Ctrl+V): a screenshot of a site's two-step sign-in
//! code, another authenticator app's transfer code, or a backup sync server's invitation.
//!
//! The picture is decoded by the `image` crate within limits (a picture that claims to be
//! huge is refused before its pixels are read) and its codes found by `rqrr`.

use std::{io::Read as _, path::Path};
use zeroize::Zeroizing;

/// The largest picture file read, and the most pixels on a side.
const MAX_FILE_BYTES: usize = 20 * 1024 * 1024;
const MAX_SIDE: u32 = 8000;

/// Why a picture gave no key.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// Not a picture this reads, or past the limits (the text says which).
    Unreadable(String),
    /// A picture, with no QR code holding a key.
    NoCode,
}

/// The `otpauth://` or `otpauth-migration://` text of the first QR code in the picture that
/// holds one.
pub fn key_in_picture(bytes: &[u8]) -> Result<Zeroizing<String>, Problem> {
    text_in_picture(bytes, is_otp)
}

/// The invite line in a picture file. Read at most the image size limit plus one byte.
pub fn invite_in_file(path: &Path) -> Result<Zeroizing<String>, Problem> {
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|err| Problem::Unreadable(err.to_string()))?;
    text_in_picture(&bytes, |text| text.starts_with("vaultsync:"))
}

fn text_in_picture(bytes: &[u8], accepts: fn(&str) -> bool) -> Result<Zeroizing<String>, Problem> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(Problem::Unreadable("the file is larger than 20 MB".into()));
    }
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|err| Problem::Unreadable(err.to_string()))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let picture = reader
        .decode()
        .map_err(|err| Problem::Unreadable(err.to_string()))?;
    text_in_grey(&picture.to_luma8(), accepts)
}

/// [`key_in_picture`] for a picture already in pixels: `rgba` holds 4 bytes per pixel, row by
/// row (what the clipboard gives).
pub fn key_in_pixels(
    width: usize,
    height: usize,
    rgba: &[u8],
) -> Result<Zeroizing<String>, Problem> {
    let side = |n: usize| u32::try_from(n).ok().filter(|&n| n > 0 && n <= MAX_SIDE);
    let (Some(w), Some(h)) = (side(width), side(height)) else {
        return Err(Problem::Unreadable(
            "the picture is larger than 8000 pixels".into(),
        ));
    };
    if rgba.len() != width * height * 4 {
        return Err(Problem::Unreadable(
            "the picture's pixels don't add up".into(),
        ));
    }
    let grey = image::GrayImage::from_fn(w, h, |x, y| {
        let at = (y as usize * width + x as usize) * 4;
        let [r, g, b] = [rgba[at], rgba[at + 1], rgba[at + 2]].map(u32::from);
        // Luma as the image crate weighs it (Rec. 601), on a white background for transparency.
        let alpha = u32::from(rgba[at + 3]);
        let luma = (299 * r + 587 * g + 114 * b) / 1000;
        image::Luma([((luma * alpha + 255 * (255 - alpha)) / 255) as u8])
    });
    text_in_grey(&grey, is_otp)
}

/// The largest side a picture is enlarged to for a second look.
const MAX_ENLARGED_SIDE: u32 = 6000;

/// Looks for a key in the picture as it is and in plain black and white, then in the picture
/// enlarged and smoothed (a screenshot often shrinks a code to three or four pixels a module,
/// blended at the edges, which the finder misses at that size) and that in black and white,
/// then the same in its negative (a light code on a page in a dark theme).
fn text_in_grey(
    grey: &image::GrayImage,
    accepts: fn(&str) -> bool,
) -> Result<Zeroizing<String>, Problem> {
    let mut negative = grey.clone();
    image::imageops::invert(&mut negative);
    for picture in [grey, &negative] {
        let (width, height) = picture.dimensions();
        for scale in [1, 2, 3] {
            if scale > 1 && width.max(height) * scale > MAX_ENLARGED_SIDE {
                break;
            }
            let enlarged;
            let seen = if scale == 1 {
                picture
            } else {
                enlarged = image::imageops::resize(
                    picture,
                    width * scale,
                    height * scale,
                    image::imageops::FilterType::Triangle,
                );
                &enlarged
            };
            if let Some(key) =
                text_in(seen, accepts).or_else(|| text_in(&black_and_white(seen), accepts))
            {
                return Ok(key);
            }
        }
    }
    Err(Problem::NoCode)
}

/// The picture in black and white, split at the grey level that best parts its dark pixels
/// from its light ones (Otsu's method).
fn black_and_white(grey: &image::GrayImage) -> image::GrayImage {
    let mut counts = [0u64; 256];
    for pixel in grey.pixels() {
        counts[usize::from(pixel.0[0])] += 1;
    }
    let total: u64 = counts.iter().sum();
    let sum: f64 = (0..256)
        .map(|level| level as f64 * counts[level] as f64)
        .sum();
    let (mut dark_sum, mut dark_count, mut best, mut split) = (0f64, 0u64, 0f64, 128u8);
    for level in 0..=255u8 {
        let count = counts[usize::from(level)];
        dark_count += count;
        let light_count = total - dark_count;
        if dark_count == 0 {
            continue;
        }
        if light_count == 0 {
            break;
        }
        dark_sum += f64::from(level) * count as f64;
        let dark_mean = dark_sum / dark_count as f64;
        let light_mean = (sum - dark_sum) / light_count as f64;
        let between = dark_count as f64 * light_count as f64 * (dark_mean - light_mean).powi(2);
        if between > best {
            best = between;
            split = level;
        }
    }
    let mut out = grey.clone();
    for pixel in out.pixels_mut() {
        pixel.0[0] = if pixel.0[0] > split { 255 } else { 0 };
    }
    out
}

fn is_otp(text: &str) -> bool {
    text.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("otpauth:") || p.eq_ignore_ascii_case("otpauth-"))
}

/// The first QR text accepted by the caller, read as the picture is.
fn text_in(grey: &image::GrayImage, accepts: fn(&str) -> bool) -> Option<Zeroizing<String>> {
    let (width, height) = grey.dimensions();
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(width as usize, height as usize, |x, y| {
            grey.get_pixel(x as u32, y as u32).0[0]
        });
    for grid in prepared.detect_grids() {
        let mut text = Zeroizing::new(Vec::new());
        if grid.decode_to(&mut *text).is_err() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&text) else {
            continue;
        };
        let text = text.trim();
        if accepts(text) {
            return Some(Zeroizing::new(text.to_owned()));
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A QR code of `text` drawn as a PNG (black modules, 8 pixels each, a white border), the
    /// way a screenshot holds one.
    pub(crate) fn picture_of(text: &str) -> Vec<u8> {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let side = code.width();
        let scale = 8;
        let border = 4 * scale;
        let size = (side * scale + 2 * border) as u32;
        let colors = code.to_colors();
        let picture = image::GrayImage::from_fn(size, size, |x, y| {
            let (x, y) = (x as usize, y as usize);
            let inside = |v: usize| v >= border && v < border + side * scale;
            let dark = inside(x)
                && inside(y)
                && colors[(y - border) / scale * side + (x - border) / scale]
                    == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        let mut png = Vec::new();
        picture
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        png
    }

    #[test]
    fn a_key_is_read_from_a_picture_of_its_code() {
        let link = "otpauth://totp/Example:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        assert_eq!(key_in_picture(&picture_of(link)).unwrap().as_str(), link);
        let transfer = "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SGEV4YW1wbGU%3D";
        assert_eq!(
            key_in_picture(&picture_of(transfer)).unwrap().as_str(),
            transfer
        );
    }

    #[test]
    fn a_pasted_picture_is_read_from_its_pixels() {
        let link = "otpauth://totp/Example:me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let picture = image::load_from_memory(&picture_of(link))
            .unwrap()
            .to_rgba8();
        let (width, height) = picture.dimensions();
        let pixels = picture.into_raw();
        assert_eq!(
            key_in_pixels(width as usize, height as usize, &pixels)
                .unwrap()
                .as_str(),
            link
        );
        // Pixels that don't match the size, or a picture past the limit, are refused.
        assert!(matches!(
            key_in_pixels(width as usize + 1, height as usize, &pixels),
            Err(Problem::Unreadable(_))
        ));
        assert!(matches!(
            key_in_pixels(9000, 1, &vec![0; 9000 * 4]),
            Err(Problem::Unreadable(_))
        ));
    }

    /// A QR code of `text` one pixel a module with its quiet border, shrunk or grown to
    /// `tenths` / 10 pixels a module and smoothed, as a screenshot of a page holds one.
    fn soft_code(text: &str, tenths: u32) -> image::GrayImage {
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let (side, border) = (code.width(), 4);
        let size = (side + 2 * border) as u32;
        let colors = code.to_colors();
        let sharp = image::GrayImage::from_fn(size, size, |x, y| {
            let (x, y) = (x as usize, y as usize);
            let inside = |v: usize| v >= border && v < border + side;
            let dark = inside(x)
                && inside(y)
                && colors[(y - border) * side + (x - border)] == qrcode::Color::Dark;
            image::Luma([if dark { 0 } else { 255 }])
        });
        let to = size * tenths / 10;
        image::imageops::resize(&sharp, to, to, image::imageops::FilterType::Triangle)
    }

    #[test]
    fn small_soft_codes_and_light_ones_on_dark_are_read() {
        let link = concat!(
            "otpauth://totp/Example%20site:me%40example.com?issuer=Example%20site",
            "&secret=2J5FU4PXCJ6DIXZKKWGFYL62GXBJGLMJ&algorithm=SHA1&digits=6&period=30"
        );
        // From 2 to 5.5 pixels a module, smoothed, dark on light and light on dark: every
        // one is read, though the finder alone misses several of them.
        let mut missed_alone = 0;
        for tenths in (20..=55).step_by(3) {
            let soft = soft_code(link, tenths);
            if text_in(&soft, is_otp).is_none() {
                missed_alone += 1;
            }
            assert_eq!(
                text_in_grey(&soft, is_otp).unwrap().as_str(),
                link,
                "{tenths}"
            );
            let mut negative = soft.clone();
            image::imageops::invert(&mut negative);
            assert_eq!(
                text_in_grey(&negative, is_otp).unwrap().as_str(),
                link,
                "{tenths}"
            );
        }
        assert!(missed_alone > 0);
    }

    #[test]
    fn a_code_without_a_key_or_no_picture_says_so() {
        assert_eq!(
            key_in_picture(&picture_of("https://example.com")),
            Err(Problem::NoCode)
        );
        assert!(matches!(
            key_in_picture(b"not a picture"),
            Err(Problem::Unreadable(_))
        ));
        // A picture that claims to be larger than the limit is refused before it is read.
        let mut huge = Vec::new();
        image::GrayImage::new(1, 1)
            .write_to(
                &mut std::io::Cursor::new(&mut huge),
                image::ImageFormat::Png,
            )
            .unwrap();
        // Width and height in the IHDR chunk (bytes 16..24), then its CRC left wrong: the
        // decoder refuses it either way, never allocating 4 billion pixels.
        huge[16..20].copy_from_slice(&100_000u32.to_be_bytes());
        assert!(matches!(key_in_picture(&huge), Err(Problem::Unreadable(_))));
    }
}
