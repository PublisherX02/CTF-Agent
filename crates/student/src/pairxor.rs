//! Two files that came together and have the same size (or two pictures of the same dimensions)
//! may have been encrypted with the same pad. XOR-ing the two cancels the pad and leaves the
//! two plain contents mixed together, which is often readable (text, or a picture).

use crate::synth::gray_png;
use flate2::read::ZlibDecoder;
use std::io::Read;

pub struct Decoded {
    pub w: usize,
    pub h: usize,
    /// Bits per pixel (all channels together).
    pub bpp: usize,
    /// Unfiltered scanlines, each padded to whole bytes.
    pub rows: Vec<Vec<u8>>,
}

fn paeth(a: i32, b: i32, c: i32) -> i32 {
    let p = a + b - c;
    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// A non-interlaced PNG's pixels (any bit depth, no palette expansion).
pub fn decode_png(png: &[u8]) -> Option<Decoded> {
    if png.len() < 33 || &png[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let (mut w, mut h, mut depth, mut ctype, mut interlace) = (0usize, 0usize, 0usize, 0u8, 0u8);
    let mut idat = Vec::new();
    let mut i = 8;
    while i + 8 <= png.len() {
        let len = u32::from_be_bytes(png[i..i + 4].try_into().ok()?) as usize;
        let kind = &png[i + 4..i + 8];
        let body = png.get(i + 8..i + 8 + len)?;
        match kind {
            b"IHDR" if len >= 13 => {
                w = u32::from_be_bytes(body[0..4].try_into().ok()?) as usize;
                h = u32::from_be_bytes(body[4..8].try_into().ok()?) as usize;
                depth = body[8] as usize;
                ctype = body[9];
                interlace = body[12];
            }
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        i += 12 + len;
    }
    let channels = match ctype {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    if w == 0 || h == 0 || w > 20000 || h > 20000 || interlace != 0 || depth == 0 {
        return None;
    }
    let bpp = depth * channels;
    let stride = (w * bpp).div_ceil(8);
    let mut raw = Vec::new();
    ZlibDecoder::new(&idat[..])
        .take(256 << 20)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() < h * (stride + 1) {
        return None;
    }
    let step = bpp.div_ceil(8).max(1);
    let mut rows: Vec<Vec<u8>> = Vec::with_capacity(h);
    for y in 0..h {
        let line = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        let ft = line[0];
        let mut cur = line[1..].to_vec();
        let prev = rows.last();
        for x in 0..stride {
            let a = if x >= step { cur[x - step] as i32 } else { 0 };
            let b = prev.map_or(0, |p| p[x] as i32);
            let c = if x >= step {
                prev.map_or(0, |p| p[x - step] as i32)
            } else {
                0
            };
            let add = match ft {
                0 => 0,
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => paeth(a, b, c),
                _ => return None,
            };
            cur[x] = cur[x].wrapping_add(add as u8);
        }
        rows.push(cur);
    }
    Some(Decoded { w, h, bpp, rows })
}

/// The XOR of two same-sized pictures drawn black where they differ, white where they agree.
pub fn xor_picture(a: &Decoded, b: &Decoded) -> Option<Vec<u8>> {
    if (a.w, a.h, a.bpp) != (b.w, b.h, b.bpp) {
        return None;
    }
    let scale = (600 / a.w.max(1)).clamp(1, 4);
    let (pw, ph) = (a.w * scale, a.h * scale);
    let mut px = vec![255u8; pw * ph];
    let bytes = (a.bpp.div_ceil(8)).max(1);
    for y in 0..a.h {
        for x in 0..a.w {
            let diff = if a.bpp < 8 {
                let bit = x * a.bpp;
                let mask = ((1u16 << a.bpp) - 1) as u8;
                let sh = 8 - a.bpp - (bit % 8);
                ((a.rows[y][bit / 8] ^ b.rows[y][bit / 8]) >> sh) & mask != 0
            } else {
                (0..bytes).any(|k| a.rows[y][x * bytes + k] != b.rows[y][x * bytes + k])
            };
            if diff {
                for dy in 0..scale {
                    for dx in 0..scale {
                        px[(y * scale + dy) * pw + x * scale + dx] = 0;
                    }
                }
            }
        }
    }
    Some(gray_png(pw as u32, ph as u32, &px))
}

/// XOR of two byte strings of the same length.
pub fn xor_bytes(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    (a.len() == b.len() && !a.is_empty()).then(|| a.iter().zip(b).map(|(x, y)| x ^ y).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits_png(w: u32, h: u32, f: impl Fn(u32, u32) -> bool) -> Vec<u8> {
        // 1-bit grayscale, filter 0
        let stride = (w as usize).div_ceil(8);
        let mut raw = Vec::new();
        for y in 0..h {
            raw.push(0);
            let mut row = vec![0u8; stride];
            for x in 0..w {
                if f(x, y) {
                    row[x as usize / 8] |= 0x80 >> (x % 8);
                }
            }
            raw.extend(row);
        }
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(&raw).unwrap();
        let z = e.finish().unwrap();
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::new();
        ihdr.extend(w.to_be_bytes());
        ihdr.extend(h.to_be_bytes());
        ihdr.extend([1, 0, 0, 0, 0]);
        out.extend(crate::synth::png_chunk(b"IHDR", &ihdr));
        out.extend(crate::synth::png_chunk(b"IDAT", &z));
        out.extend(crate::synth::png_chunk(b"IEND", &[]));
        out
    }

    #[test]
    fn one_bit_pictures_are_decoded_and_their_difference_is_drawn() {
        let a = decode_png(&bits_png(16, 8, |x, _| x < 8)).unwrap();
        let b = decode_png(&bits_png(16, 8, |x, y| x < 8 || y == 0)).unwrap();
        assert_eq!((a.w, a.h, a.bpp), (16, 8, 1));
        let png = xor_picture(&a, &b).unwrap();
        assert_eq!(crate::triage::detect(&png), crate::triage::Kind::Png);
        let d = decode_png(&png).unwrap();
        // the differing row (y == 0, x >= 8) is black
        let scale = d.w / 16;
        assert_eq!(d.rows[0][8 * scale], 0);
        assert!(decode_png(b"not a png").is_none());
    }

    #[test]
    fn same_length_bytes_xor_and_others_do_not() {
        assert_eq!(xor_bytes(b"ab", b"ab").unwrap(), vec![0, 0]);
        assert!(xor_bytes(b"a", b"ab").is_none());
    }
}
