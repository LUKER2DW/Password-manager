//! Pictures downloaded from sites, all untrusted: decoded by pure-Rust decoders with size and
//! allocation limits, drawn into a 64 × 64 RGBA square.

use std::io::Cursor;

use super::ICON_SIZE;

const PIXELS: usize = (ICON_SIZE * ICON_SIZE * 4) as usize;

/// How much wider than tall an icon may be: a site's logo with its name written out (a banner)
/// is much wider, and shrunk into a square shows only as a small line of text.
const MAX_WIDE: f32 = 1.5;
/// How much taller than wide: tall marks are icons too (a single tall letter).
const MAX_TALL: f32 = 2.5;

/// Whether a picture this wide and this tall can be an icon.
pub(super) fn icon_shaped(width: f32, height: f32) -> bool {
    width > 0.0 && height > 0.0 && width <= height * MAX_WIDE && height <= width * MAX_TALL
}

/// Whether 64 × 64 pixels hold a banner rather than an icon: what is drawn (not see-through)
/// is a band much wider than tall across the square.
pub(super) fn is_banner(pixels: &[u8]) -> bool {
    let side = ICON_SIZE as usize;
    let (mut left, mut right, mut top, mut bottom) = (side, 0, side, 0);
    for (index, pixel) in pixels.as_chunks::<4>().0.iter().enumerate() {
        if pixel[3] > 24 {
            let (x, y) = (index % side, index / side);
            left = left.min(x);
            right = right.max(x);
            top = top.min(y);
            bottom = bottom.max(y);
        }
    }
    if left > right || top > bottom {
        return false;
    }
    #[allow(clippy::cast_precision_loss)]
    let (width, height) = ((right - left + 1) as f32, (bottom - top + 1) as f32);
    // Small marks drawn in the middle of a square are fine; a band across it isn't.
    width > height * MAX_WIDE && width > (side as f32) * 0.75
}

/// Decodes an untrusted image (PNG, JPEG, GIF, WebP, BMP, ICO or SVG) into a centered
/// 64 × 64 RGBA bitmap. `None` for one that isn't shaped like an icon (a wide logo, even one
/// drawn on a square).
pub fn decode(bytes: &[u8]) -> Option<Vec<u8>> {
    decode_picture(bytes).filter(|pixels| !is_banner(pixels))
}

fn decode_picture(bytes: &[u8]) -> Option<Vec<u8>> {
    if looks_like_svg(bytes) {
        return decode_svg(bytes);
    }
    let decoded = if bytes.starts_with(&[0, 0, 1, 0]) {
        decode_ico(bytes)?
    } else {
        decode_raster(bytes, None)?
    };
    fit(&decoded)
}

/// One raster picture, its format guessed from its bytes unless given.
fn decode_raster(bytes: &[u8], format: Option<image::ImageFormat>) -> Option<image::DynamicImage> {
    let mut reader = image::ImageReader::new(Cursor::new(bytes));
    match format {
        Some(format) => reader.set_format(format),
        None => reader = reader.with_guessed_format().ok()?,
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    reader.decode().ok()
}

/// An ICO file's biggest picture that decodes. Each entry is read on its own: a PNG inside (of
/// any colour type, which the ICO reader of `image` refuses unless it is RGBA) as a PNG, a
/// bitmap as a one-picture ICO.
fn decode_ico(bytes: &[u8]) -> Option<image::DynamicImage> {
    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let count = usize::from(u16::from_le_bytes([*bytes.get(4)?, *bytes.get(5)?]));
    if count == 0 || count > 64 {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let entry = bytes.get(6 + index * 16..6 + (index + 1) * 16)?;
        let side = |byte: u8| if byte == 0 { 256 } else { u32::from(byte) };
        let area = side(entry[0]) * side(entry[1]);
        let depth = u16::from_le_bytes([entry[6], entry[7]]);
        let size = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let offset = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        let Some(data) = offset
            .checked_add(size)
            .and_then(|end| bytes.get(offset..end))
        else {
            continue;
        };
        entries.push((area, depth, entry, data));
    }
    entries.sort_by_key(|(area, depth, _, _)| std::cmp::Reverse((*area, *depth)));
    entries.into_iter().find_map(|(_, _, entry, data)| {
        if data.starts_with(PNG) {
            decode_raster(data, Some(image::ImageFormat::Png))
        } else {
            let mut single = Vec::with_capacity(22 + data.len());
            single.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
            single.extend_from_slice(&entry[..12]);
            single.extend_from_slice(&22u32.to_le_bytes());
            single.extend_from_slice(data);
            decode_raster(&single, Some(image::ImageFormat::Ico))
        }
    })
}

/// A decoded picture scaled into the 64 × 64 square, centered. `None` when it is too small or
/// not shaped like an icon.
fn fit(decoded: &image::DynamicImage) -> Option<Vec<u8>> {
    if decoded.width() < 8 || decoded.height() < 8 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    if !icon_shaped(decoded.width() as f32, decoded.height() as f32) {
        return None;
    }
    let scaled = decoded
        .resize(ICON_SIZE, ICON_SIZE, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let mut canvas = image::RgbaImage::new(ICON_SIZE, ICON_SIZE);
    let x = i64::from((ICON_SIZE - scaled.width()) / 2);
    let y = i64::from((ICON_SIZE - scaled.height()) / 2);
    image::imageops::overlay(&mut canvas, &scaled, x, y);
    Some(canvas.into_raw())
}

fn looks_like_svg(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(1024)]).to_ascii_lowercase();
    head.contains("<svg")
}

/// Draws an SVG icon at 64 × 64. It may not reach anything outside itself: linked pictures and
/// files are refused, and compressed SVG (which could unpack into far more than was
/// downloaded) is not read.
pub(super) fn decode_svg(bytes: &[u8]) -> Option<Vec<u8>> {
    use resvg::{tiny_skia, usvg};
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return None;
    }
    let options = usvg::Options {
        image_href_resolver: usvg::ImageHrefResolver {
            resolve_data: Box::new(|_, _, _| None),
            resolve_string: Box::new(|_, _| None),
        },
        ..usvg::Options::default()
    };
    let tree = usvg::Tree::from_data(bytes, &options).ok()?;
    let size = tree.size();
    let longest = size.width().max(size.height());
    if !longest.is_finite() || longest <= 0.0 || !icon_shaped(size.width(), size.height()) {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let side = ICON_SIZE as f32;
    let scale = side / longest;
    let transform = tiny_skia::Transform::from_scale(scale, scale).post_translate(
        (side - size.width() * scale) / 2.0,
        (side - size.height() * scale) / 2.0,
    );
    let mut pixmap = tiny_skia::Pixmap::new(ICON_SIZE, ICON_SIZE)?;
    resvg::render(&tree, transform, &mut pixmap.as_mut());
    let mut pixels = Vec::with_capacity(PIXELS);
    for pixel in pixmap.pixels() {
        let color = pixel.demultiply();
        pixels.extend([color.red(), color.green(), color.blue(), color.alpha()]);
    }
    // Nothing drawn (an empty or unsupported file) is no icon.
    pixels
        .as_chunks::<4>()
        .0
        .iter()
        .any(|pixel| pixel[3] != 0)
        .then_some(pixels)
}

/// The plate drawn behind a see-through icon that one of the themes would hide: a light one
/// behind a dark mark (GitHub's cat on the dark theme), a dark one behind a light mark (a white
/// mark on the light theme).
const LIGHT_PLATE: [u8; 3] = [0xEE, 0xF0, 0xF3];
const DARK_PLATE: [u8; 3] = [0x2B, 0x31, 0x3A];

/// An icon as it is kept: on a plate when it is mostly see-through and its mark is very dark or
/// very light, else as it is. A plated icon is opaque, so plating again changes nothing.
pub(super) fn on_plate_if_needed(pixels: Vec<u8>) -> Vec<u8> {
    if pixels.len() != PIXELS {
        return pixels;
    }
    let (mut drawn, mut light) = (0u32, 0f32);
    for pixel in pixels.as_chunks::<4>().0 {
        if pixel[3] > 24 {
            drawn += 1;
            light += (0.2126 * f32::from(pixel[0])
                + 0.7152 * f32::from(pixel[1])
                + 0.0722 * f32::from(pixel[2]))
                / 255.0;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let (covered, total) = (drawn as f32, (ICON_SIZE * ICON_SIZE) as f32);
    if drawn == 0 || covered / total > 0.8 {
        return pixels;
    }
    let lightness = light / covered;
    let plate = if lightness < 0.25 {
        LIGHT_PLATE
    } else if lightness > 0.85 {
        DARK_PLATE
    } else {
        return pixels;
    };
    let Some(icon) = image::RgbaImage::from_raw(ICON_SIZE, ICON_SIZE, pixels.clone()) else {
        return pixels;
    };
    let inner = ICON_SIZE * 3 / 4;
    let small = image::imageops::resize(&icon, inner, inner, image::imageops::FilterType::Lanczos3);
    let mut canvas = rounded_square(plate);
    let margin = i64::from((ICON_SIZE - inner) / 2);
    image::imageops::overlay(&mut canvas, &small, margin, margin);
    canvas.into_raw()
}

/// A square of one colour with rounded corners, smoothed at their edge.
fn rounded_square(color: [u8; 3]) -> image::RgbaImage {
    #[allow(clippy::cast_precision_loss)]
    let side = ICON_SIZE as f32;
    let radius = side * 0.22;
    image::RgbaImage::from_fn(ICON_SIZE, ICON_SIZE, |x, y| {
        #[allow(clippy::cast_precision_loss)]
        let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
        let dx = (radius - px).max(px - (side - radius)).max(0.0);
        let dy = (radius - py).max(py - (side - radius)).max(0.0);
        let outside = (dx * dx + dy * dy).sqrt() - radius;
        let coverage = (0.5 - outside).clamp(0.0, 1.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let alpha = (coverage * 255.0).round() as u8;
        image::Rgba([color[0], color[1], color[2], alpha])
    })
}
