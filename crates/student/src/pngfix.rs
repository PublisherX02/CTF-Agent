//! PNG checker and repairer, built in (no outside tool).
//!
//! Two classic tricks hide part of a picture: a damaged header whose width or height was
//! changed (the stored CRC no longer matches), and a header whose height was lowered and its
//! CRC recomputed so the picture looks cropped. Both are detected here and fixed by restoring
//! the dimensions. The original file is never changed; a repaired copy is written elsewhere.

use flate2::read::ZlibDecoder;
use std::io::Read;

const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
/// Decompressed picture data above this size is not examined.
const MAX_INFLATED: u64 = 256 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub width: u32,
    pub height: u32,
    pub bit_depth: u8,
    pub color_type: u8,
    pub interlace: u8,
}

#[derive(Debug, Clone)]
pub struct ChunkInfo {
    pub kind: String,
    pub offset: usize,
    pub len: usize,
    pub crc_ok: bool,
}

#[derive(Debug, Default)]
pub struct Report {
    pub header: Option<Header>,
    pub chunks: Vec<ChunkInfo>,
    pub problems: Vec<String>,
    /// Rows of picture data actually present, when it could be worked out.
    pub rows_present: Option<u64>,
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn crc_of(kind: &[u8], data: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(kind);
    h.update(data);
    h.finalize()
}

fn parse_header(d: &[u8]) -> Option<Header> {
    if d.len() < 13 {
        return None;
    }
    Some(Header {
        width: be32(&d[0..4]),
        height: be32(&d[4..8]),
        bit_depth: d[8],
        color_type: d[9],
        interlace: d[12],
    })
}

fn row_bytes(h: &Header) -> Option<u64> {
    let channels: u64 = match h.color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return None,
    };
    Some((u64::from(h.width) * channels * u64::from(h.bit_depth)).div_ceil(8))
}

/// Walk the chunks. Stops quietly at the first chunk that does not fit in the file.
fn chunks(b: &[u8]) -> Vec<(ChunkInfo, usize, usize)> {
    let mut out = Vec::new();
    let mut p = 8usize;
    while p + 12 <= b.len() {
        let len = be32(&b[p..p + 4]) as usize;
        let end = match p.checked_add(12).and_then(|x| x.checked_add(len)) {
            Some(e) if e <= b.len() => e,
            _ => break,
        };
        let kind = &b[p + 4..p + 8];
        let data = &b[p + 8..p + 8 + len];
        let stored = be32(&b[p + 8 + len..end]);
        out.push((
            ChunkInfo {
                kind: String::from_utf8_lossy(kind).into_owned(),
                offset: p,
                len,
                crc_ok: crc_of(kind, data) == stored,
            },
            p + 8,
            p + 8 + len,
        ));
        p = end;
    }
    out
}

fn inflated_len(b: &[u8], parts: &[(ChunkInfo, usize, usize)]) -> Option<u64> {
    let mut z = Vec::new();
    for (c, s, e) in parts {
        if c.kind == "IDAT" {
            z.extend_from_slice(&b[*s..*e]);
        }
    }
    if z.is_empty() {
        return None;
    }
    let mut n = 0u64;
    let mut buf = [0u8; 65536];
    let mut dec = ZlibDecoder::new(&z[..]).take(MAX_INFLATED);
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => n += k as u64,
            Err(_) => break,
        }
    }
    Some(n)
}

pub fn check(b: &[u8]) -> Report {
    let mut r = Report::default();
    if !b.starts_with(SIG) {
        r.problems
            .push("the first 8 bytes are not the PNG signature (89 50 4E 47 0D 0A 1A 0A)".into());
        return r;
    }
    let parts = chunks(b);
    if let Some((c, s, e)) = parts.first()
        && c.kind == "IHDR"
    {
        r.header = parse_header(&b[*s..*e]);
    } else {
        r.problems.push("the first chunk is not IHDR".into());
    }
    for (c, _, _) in &parts {
        if !c.crc_ok {
            r.problems.push(format!(
                "chunk {} at offset {} has a wrong CRC",
                c.kind, c.offset
            ));
        }
    }
    match parts.last() {
        Some((c, _, e)) if c.kind == "IEND" => {
            if *e + 4 < b.len() {
                r.problems.push(format!(
                    "{} byte(s) of extra data follow IEND",
                    b.len() - (*e + 4)
                ));
            }
        }
        _ => r
            .problems
            .push("there is no IEND chunk at the end (file cut short or extra data inside)".into()),
    }
    if let Some(h) = &r.header
        && let Some(rb) = row_bytes(h)
        && h.interlace == 0
        && let Some(n) = inflated_len(b, &parts)
    {
        let line = rb + 1;
        let rows = n / line;
        r.rows_present = Some(rows);
        if rows > u64::from(h.height) {
            r.problems.push(format!(
                "the picture data holds {rows} rows but the header says height {}: part of the picture is hidden",
                h.height
            ));
        }
    }
    r.chunks = parts.into_iter().map(|(c, _, _)| c).collect();
    r
}

#[derive(Debug)]
pub struct Repair {
    pub bytes: Vec<u8>,
    pub notes: Vec<String>,
}

fn set_dims(out: &mut [u8], w: u32, h: u32) {
    // IHDR data starts at byte 16; its CRC covers the type and the 13 data bytes (bytes 12..29).
    out[16..20].copy_from_slice(&w.to_be_bytes());
    out[20..24].copy_from_slice(&h.to_be_bytes());
    let crc = crc_of(&out[12..16], &out[16..29]);
    out[29..33].copy_from_slice(&crc.to_be_bytes());
}

/// Returns a repaired copy, or None when nothing needed (or could be) fixed.
pub fn repair(b: &[u8]) -> Option<Repair> {
    if !b.starts_with(SIG) || b.len() < 33 || &b[12..16] != b"IHDR" {
        return None;
    }
    let mut out = b.to_vec();
    let mut notes = Vec::new();
    let h0 = parse_header(&b[16..29])?;
    let stored = be32(&b[29..33]);
    if crc_of(&b[12..16], &b[16..29]) != stored {
        // The header was altered after its CRC was written: search for the dimensions that match.
        let mut found = None;
        'search: for height in 1..=20000u32 {
            let mut d = b[16..29].to_vec();
            d[4..8].copy_from_slice(&height.to_be_bytes());
            if crc_of(b"IHDR", &d) == stored {
                found = Some((h0.width, height));
                break 'search;
            }
        }
        if found.is_none() {
            'w: for width in 1..=20000u32 {
                let mut d = b[16..29].to_vec();
                d[0..4].copy_from_slice(&width.to_be_bytes());
                if crc_of(b"IHDR", &d) == stored {
                    found = Some((width, h0.height));
                    break 'w;
                }
            }
        }
        if found.is_none() {
            'both: for width in 1..=1500u32 {
                for height in 1..=1500u32 {
                    let mut d = b[16..29].to_vec();
                    d[0..4].copy_from_slice(&width.to_be_bytes());
                    d[4..8].copy_from_slice(&height.to_be_bytes());
                    if crc_of(b"IHDR", &d) == stored {
                        found = Some((width, height));
                        break 'both;
                    }
                }
            }
        }
        match found {
            Some((w, h)) => {
                notes.push(format!(
                    "the header CRC did not match; the stored CRC fits {w}x{h} (the header said {}x{}), so the dimensions were restored",
                    h0.width, h0.height
                ));
                set_dims(&mut out, w, h);
            }
            None => notes.push("the header CRC does not match and no width/height up to 20000 fits it; the CRC was recomputed instead".into()),
        }
    }
    // Height lowered with a fresh CRC: the picture data holds more rows than the header admits.
    let cur = parse_header(&out[16..29])?;
    let parts = chunks(&out);
    if cur.interlace == 0
        && let Some(rb) = row_bytes(&cur)
        && let Some(n) = inflated_len(&out, &parts)
    {
        let rows = n / (rb + 1);
        if rows > u64::from(cur.height) && rows < u64::from(u32::MAX) {
            notes.push(format!("the picture data holds {rows} rows but the header said {}; the height was raised to {rows}", cur.height));
            set_dims(&mut out, cur.width, rows as u32);
        }
    }
    let cur2 = parse_header(&out[16..29])?;
    if crc_of(&out[12..16], &out[16..29]) != be32(&out[29..33]) {
        set_dims(&mut out, cur2.width, cur2.height);
        notes.push("the header CRC was recomputed".into());
    }
    if notes.is_empty() {
        None
    } else {
        Some(Repair { bytes: out, notes })
    }
}

pub fn render(r: &Report) -> String {
    let mut s = String::new();
    if let Some(h) = &r.header {
        s += &format!(
            "PNG header: {}x{}, bit depth {}, colour type {}, {}\n",
            h.width,
            h.height,
            h.bit_depth,
            h.color_type,
            if h.interlace == 0 {
                "not interlaced"
            } else {
                "interlaced"
            }
        );
    }
    s += &format!(
        "{} chunk(s): {}\n",
        r.chunks.len(),
        r.chunks
            .iter()
            .map(|c| c.kind.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    if r.problems.is_empty() {
        s += "No problems found.\n";
    }
    for p in &r.problems {
        s += &format!("Problem: {p}\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::ZlibEncoder};
    use std::io::Write;

    pub(crate) fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut v = (data.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(kind);
        v.extend_from_slice(data);
        v.extend_from_slice(&crc_of(kind, data).to_be_bytes());
        v
    }

    /// An RGB picture of width w and height h whose rows are filled with a recognisable pattern.
    pub(crate) fn make_png(w: u32, h: u32) -> Vec<u8> {
        let mut raw = Vec::new();
        for y in 0..h {
            raw.push(0);
            for x in 0..w {
                raw.extend_from_slice(&[(x * 7) as u8, (y * 13) as u8, 99]);
            }
        }
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&raw).unwrap();
        let idat = z.finish().unwrap();
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        let mut f = SIG.to_vec();
        f.extend(chunk(b"IHDR", &ihdr));
        f.extend(chunk(b"IDAT", &idat));
        f.extend(chunk(b"IEND", b""));
        f
    }

    #[test]
    fn a_good_png_has_no_problems_and_needs_no_repair() {
        let p = make_png(20, 10);
        let r = check(&p);
        assert!(r.problems.is_empty(), "{:?}", r.problems);
        assert_eq!(r.rows_present, Some(10));
        assert!(repair(&p).is_none());
    }

    #[test]
    fn a_changed_height_with_the_old_crc_is_restored_from_the_crc() {
        let mut p = make_png(20, 30);
        p[20..24].copy_from_slice(&5u32.to_be_bytes()); // height 30 -> 5, CRC left alone
        assert!(
            check(&p)
                .problems
                .iter()
                .any(|x| x.contains("IHDR") && x.contains("CRC"))
        );
        let fixed = repair(&p).expect("repairable");
        let h = parse_header(&fixed.bytes[16..29]).unwrap();
        assert_eq!((h.width, h.height), (20, 30));
        assert!(check(&fixed.bytes).problems.is_empty());
    }

    #[test]
    fn a_changed_width_with_the_old_crc_is_restored_too() {
        let mut p = make_png(40, 12);
        p[16..20].copy_from_slice(&3u32.to_be_bytes());
        let fixed = repair(&p).expect("repairable");
        let h = parse_header(&fixed.bytes[16..29]).unwrap();
        assert_eq!((h.width, h.height), (40, 12));
    }

    #[test]
    fn a_lowered_height_with_a_fresh_crc_is_found_from_the_picture_data() {
        let mut p = make_png(16, 24);
        set_dims(&mut p, 16, 6); // lowered, and the CRC recomputed so nothing looks broken
        let r = check(&p);
        assert!(
            r.problems.iter().any(|x| x.contains("24 rows")),
            "{:?}",
            r.problems
        );
        let fixed = repair(&p).expect("repairable");
        assert_eq!(parse_header(&fixed.bytes[16..29]).unwrap().height, 24);
        assert!(fixed.notes.iter().any(|n| n.contains("raised to 24")));
    }

    #[test]
    fn junk_and_truncated_input_never_panics() {
        let p = make_png(8, 8);
        for n in 0..p.len() {
            let _ = check(&p[..n]);
            let _ = repair(&p[..n]);
        }
        let mut seed = 12345u64;
        for _ in 0..60 {
            let mut q = p.clone();
            for _ in 0..4 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let i = (seed >> 33) as usize % q.len();
                q[i] ^= (seed >> 8) as u8;
            }
            let _ = check(&q);
            let _ = repair(&q);
        }
        assert!(check(b"not a png at all").problems[0].contains("signature"));
    }

    #[test]
    fn extra_data_after_iend_is_reported() {
        let mut p = make_png(4, 4);
        p.extend_from_slice(b"EXTRA");
        assert!(
            check(&p)
                .problems
                .iter()
                .any(|x| x.contains("5 byte(s) of extra data"))
        );
    }
}
