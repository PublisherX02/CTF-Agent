//! Builders for made-up practice files: PNG, ZIP, WAV tones. Used by the tutorial and by the
//! test-fixture generator. Everything here is plain Rust; no outside program is involved.

use flate2::{Compression, write::ZlibEncoder};
use std::io::Write;

fn crc_of(kind: &[u8], data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(kind);
    h.update(data);
    h.finalize()
}

pub fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut v = (data.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(kind);
    v.extend_from_slice(data);
    v.extend_from_slice(&crc_of(kind, data).to_be_bytes());
    v
}

/// An 8-bit grayscale PNG from `px` (w*h bytes, row by row).
pub fn gray_png(w: u32, h: u32, px: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(px.len() + h as usize);
    for row in px.chunks(w as usize) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&raw).expect("memory write");
    let idat = z.finish().expect("memory write");
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 0, 0, 0, 0]);
    let mut f = b"\x89PNG\r\n\x1a\n".to_vec();
    f.extend(png_chunk(b"IHDR", &ihdr));
    f.extend(png_chunk(b"IDAT", &idat));
    f.extend(png_chunk(b"IEND", b""));
    f
}

/// A small RGB picture with a recognisable gradient. Valid in every way.
pub fn synthetic_png(w: u32, h: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    for y in 0..h {
        raw.push(0);
        for x in 0..w {
            raw.extend_from_slice(&[(x * 7) as u8, (y * 13) as u8, 99]);
        }
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&raw).expect("memory write");
    let idat = z.finish().expect("memory write");
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut f = b"\x89PNG\r\n\x1a\n".to_vec();
    f.extend(png_chunk(b"IHDR", &ihdr));
    f.extend(png_chunk(b"IDAT", &idat));
    f.extend(png_chunk(b"IEND", b""));
    f
}

/// A PNG whose red channel least-significant bits spell `msg` (then a zero byte).
pub fn lsb_png(w: u32, h: u32, msg: &[u8]) -> Vec<u8> {
    let mut bits = msg
        .iter()
        .chain(std::iter::once(&0u8))
        .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1));
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut raw = Vec::new();
    for _ in 0..h {
        raw.resize(raw.len() + 1, 0);
        for _ in 0..w {
            let mut px = [0u8; 3];
            for c in &mut px {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *c = (state >> 24) as u8;
            }
            if let Some(bit) = bits.next() {
                px[0] = (px[0] & 0xfe) | bit;
            }
            raw.extend_from_slice(&px);
        }
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&raw).expect("memory write");
    let idat = z.finish().expect("memory write");
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    let mut f = b"\x89PNG\r\n\x1a\n".to_vec();
    f.extend(png_chunk(b"IHDR", &ihdr));
    f.extend(png_chunk(b"IDAT", &idat));
    f.extend(png_chunk(b"IEND", b""));
    f
}

/// Change the stored height of a PNG and recompute the header CRC, so the file looks undamaged.
pub fn lower_png_height(png: &mut [u8], new_h: u32) {
    png[20..24].copy_from_slice(&new_h.to_be_bytes());
    let crc = crc_of(&png[12..16], &png[16..29]);
    png[29..33].copy_from_slice(&crc.to_be_bytes());
}

/// A ZIP archive with one stored (uncompressed) file.
pub fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(data);
    let n = name.as_bytes();
    let mut z = Vec::new();
    let local_off = 0u32;
    z.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // version, flags, method=stored, time, date
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(n.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(n);
    z.extend_from_slice(data);
    let cd_start = z.len() as u32;
    z.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    z.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(n.len() as u16).to_le_bytes());
    z.extend_from_slice(&[0; 12]);
    z.extend_from_slice(&local_off.to_le_bytes());
    z.extend_from_slice(n);
    let cd_len = z.len() as u32 - cd_start;
    z.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    z.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
    z.extend_from_slice(&cd_len.to_le_bytes());
    z.extend_from_slice(&cd_start.to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z
}

pub fn tone(rate: u32, freqs: &[f32], ms: usize) -> Vec<f32> {
    (0..rate as usize * ms / 1000)
        .map(|i| {
            freqs
                .iter()
                .map(|f| (2.0 * std::f32::consts::PI * f * i as f32 / rate as f32).sin())
                .sum::<f32>()
                / freqs.len() as f32
                * 0.8
        })
        .collect()
}

pub fn wav_bytes(rate: u32, s: &[f32]) -> Vec<u8> {
    let data: Vec<u8> = s
        .iter()
        .flat_map(|x| ((x * 32767.0) as i16).to_le_bytes())
        .collect();
    let mut v = b"RIFF".to_vec();
    v.extend_from_slice(&(36 + data.len() as u32).to_le_bytes());
    v.extend_from_slice(b"WAVEfmt ");
    v.extend_from_slice(&16u32.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&rate.to_le_bytes());
    v.extend_from_slice(&(rate * 2).to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&16u16.to_le_bytes());
    v.extend_from_slice(b"data");
    v.extend_from_slice(&(data.len() as u32).to_le_bytes());
    v.extend(data);
    v
}

/// Phone keypad tones for each of `digits` (0-9, A-D, *, #).
pub fn dtmf_wav(rate: u32, digits: &str) -> Vec<u8> {
    const ROWS: [f32; 4] = [697.0, 770.0, 852.0, 941.0];
    const COLS: [f32; 4] = [1209.0, 1336.0, 1477.0, 1633.0];
    const KEYS: [[char; 4]; 4] = [
        ['1', '2', '3', 'A'],
        ['4', '5', '6', 'B'],
        ['7', '8', '9', 'C'],
        ['*', '0', '#', 'D'],
    ];
    let mut s = Vec::new();
    for c in digits.chars() {
        for (r, row) in KEYS.iter().enumerate() {
            for (cc, k) in row.iter().enumerate() {
                if *k == c {
                    s.extend(tone(rate, &[ROWS[r], COLS[cc]], 120));
                    s.extend(std::iter::repeat_n(0.0f32, rate as usize * 80 / 1000));
                }
            }
        }
    }
    wav_bytes(rate, &s)
}

/// Morse beeps for `code` made of '.', '-', ' ' (letter gap) and '/' (word gap).
pub fn morse_wav(rate: u32, code: &str) -> Vec<u8> {
    let unit_ms = 60usize;
    let mut s = Vec::new();
    let gap = |s: &mut Vec<f32>, n: usize| {
        s.extend(std::iter::repeat_n(
            0.0f32,
            rate as usize * unit_ms * n / 1000,
        ))
    };
    let mut first = true;
    for tok in code.split(' ') {
        if tok == "/" {
            gap(&mut s, 7);
            first = true;
            continue;
        }
        if !first {
            gap(&mut s, 3);
        }
        first = false;
        for (i, ch) in tok.chars().enumerate() {
            if i > 0 {
                gap(&mut s, 1);
            }
            s.extend(tone(
                rate,
                &[600.0],
                unit_ms * if ch == '.' { 1 } else { 3 },
            ));
        }
    }
    wav_bytes(rate, &s)
}

/// A tiny MP3: an ID3v2.3 tag with these frames, two empty audio frames, then `after`.
pub fn mp3(frames: &[(&str, &str)], after: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, value) in frames {
        // Text frames start with an encoding byte; a comment also has a language and a title.
        let mut data = vec![0u8];
        if *id == "COMM" {
            data.extend_from_slice(b"eng\0");
        }
        data.extend_from_slice(value.as_bytes());
        body.extend_from_slice(id.as_bytes());
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend(data);
    }
    let n = body.len() as u32;
    let mut out = b"ID3\x03\x00\x00".to_vec();
    out.extend([
        (n >> 21) as u8 & 0x7f,
        (n >> 14) as u8 & 0x7f,
        (n >> 7) as u8 & 0x7f,
        n as u8 & 0x7f,
    ]);
    out.extend(body);
    for _ in 0..2 {
        out.extend_from_slice(&[0xff, 0xfb, 0x90, 0x00]);
        out.extend_from_slice(&[0u8; 100]);
    }
    out.extend_from_slice(after);
    out
}

fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32 + 8).to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out
}

/// A tiny MP4 with a title, and `hidden` in a `free` box that players skip.
pub fn mp4(title: &str, hidden: &str) -> Vec<u8> {
    let mut value = vec![0, 0, 0, 1, 0, 0, 0, 0];
    value.extend_from_slice(title.as_bytes());
    let item = mp4_box(b"\xa9nam", &mp4_box(b"data", &value));
    let mut meta = vec![0u8; 4];
    meta.extend(mp4_box(b"ilst", &item));
    let moov = mp4_box(b"moov", &mp4_box(b"udta", &mp4_box(b"meta", &meta)));
    let mut out = mp4_box(b"ftyp", b"isom\0\0\x02\0isommp41");
    out.extend(moov);
    out.extend(mp4_box(b"free", hidden.as_bytes()));
    out.extend(mp4_box(b"mdat", &[0u8; 64]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stored_zip_is_a_valid_archive_that_triage_recognises() {
        let z = stored_zip("note.txt", b"hello zip");
        assert!(z.starts_with(b"PK\x03\x04"));
        assert_eq!(crate::triage::detect(&z), crate::triage::Kind::Zip);
        assert!(z.windows(9).any(|w| w == b"hello zip"));
    }

    #[test]
    fn the_synthetic_pictures_are_valid_and_the_lowered_one_is_repairable() {
        let p = synthetic_png(16, 20);
        assert!(crate::pngfix::check(&p).problems.is_empty());
        let mut q = p.clone();
        lower_png_height(&mut q, 4);
        assert!(!crate::pngfix::check(&q).problems.is_empty());
        let fixed = crate::pngfix::repair(&q).unwrap();
        assert!(crate::pngfix::check(&fixed.bytes).problems.is_empty());
        assert!(
            crate::pngfix::check(&lsb_png(64, 64, b"hi"))
                .problems
                .is_empty()
        );
    }

    #[test]
    fn dtmf_and_morse_builders_round_trip_through_the_decoders() {
        let w = crate::audio::parse_wav(&dtmf_wav(8000, "31337")).unwrap();
        assert_eq!(crate::audio::dtmf(&w), "31337");
        let m = crate::audio::parse_wav(&morse_wav(8000, "... --- ... / .-")).unwrap();
        let code = crate::audio::morse_from_audio(&m).unwrap();
        assert_eq!(crate::audio::morse_text(code.trim()), "SOS A", "{code:?}");
    }
}
