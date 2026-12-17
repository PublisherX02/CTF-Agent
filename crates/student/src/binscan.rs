//! Two static checks on a program or any other binary file, in pure Rust (no other program starts):
//!
//! 1. **Crypto constants.** Tables and start values that well-known algorithms need (the AES
//!    S-box, the SHA-256 round constants, the MD5 table...). Finding one tells a student which
//!    algorithm the program uses, even when the file has no readable text. This is the usual
//!    "data signature" method of tools such as FindCrypt and Signsrch. Its stated limit (Where's
//!    Crypto?, 2020): it cannot find unknown algorithms or ones that build their tables at run time.
//! 2. **Encoded flag start.** A flag stored with a simple transform is found by looking for the
//!    known start ("flag{", "csawctf{" ...) under the transform: one XOR byte, an added byte, a
//!    rotation, a key that counts up or down, or a short repeating key. The transform that turns
//!    the start into text is then applied to the bytes that follow.
//!
//! Neither check proves anything about the program's logic. They only point at where to look.

use regex::Regex;

const MAX_BYTES: usize = 24 << 20;

/// What a constant found in the file means, and the bytes to look for.
struct Sig {
    name: &'static str,
    meaning: &'static str,
    bytes: Vec<u8>,
}

fn words_le(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn words_be(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_be_bytes()).collect()
}
fn dwords_be(w: &[u64]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_be_bytes()).collect()
}
fn dwords_le(w: &[u64]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn signatures() -> Vec<Sig> {
    let mut v = Vec::new();
    let mut both = |name: &'static str, meaning: &'static str, w: &[u32]| {
        v.push(Sig {
            name,
            meaning,
            bytes: words_le(w),
        });
        v.push(Sig {
            name,
            meaning,
            bytes: words_be(w),
        });
    };
    both(
        "MD5 table",
        "MD5 hashing",
        &[0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee],
    );
    both(
        "MD5 / SHA-1 start values",
        "MD5 or SHA-1 hashing",
        &[0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
    );
    both(
        "SHA-1 round constants",
        "SHA-1 hashing",
        &[0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6],
    );
    both(
        "SHA-256 round constants",
        "SHA-256 hashing",
        &[0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5],
    );
    both(
        "SHA-256 start values",
        "SHA-256 hashing",
        &[0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a],
    );
    both(
        "CRC-32 table",
        "a CRC-32 checksum",
        &[0x0000_0000, 0x7707_3096, 0xee0e_612c, 0x9909_51ba],
    );
    both(
        "Blowfish P-array",
        "the Blowfish cipher",
        &[0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344],
    );
    both(
        "TEA delta",
        "TEA, XTEA or XXTEA (a small block cipher)",
        &[0x9e37_79b9],
    );
    both(
        "Mersenne Twister constants",
        "a Mersenne Twister random number generator (MT19937), often a predictable one",
        &[0x9908_b0df],
    );
    v.push(Sig {
        name: "SHA-512 round constants",
        meaning: "SHA-512 hashing",
        bytes: dwords_be(&[0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd]),
    });
    v.push(Sig {
        name: "SHA-512 round constants",
        meaning: "SHA-512 hashing",
        bytes: dwords_le(&[0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd]),
    });
    v.push(Sig {
        name: "AES S-box",
        meaning: "AES encryption",
        bytes: vec![
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ],
    });
    v.push(Sig {
        name: "AES inverse S-box",
        meaning: "AES decryption",
        bytes: vec![
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3,
            0xd7, 0xfb,
        ],
    });
    v.push(Sig {
        name: "DES initial permutation",
        meaning: "DES or 3DES encryption",
        bytes: vec![0x3a, 0x32, 0x2a, 0x22, 0x1a, 0x12, 0x0a, 0x02],
    });
    for s in ["expand 32-byte k", "expand 16-byte k"] {
        v.push(Sig {
            name: "ChaCha/Salsa20 text",
            meaning: "the ChaCha20 or Salsa20 stream cipher",
            bytes: s.as_bytes().to_vec(),
        });
    }
    v.push(Sig {
        name: "Base64 alphabet",
        meaning: "Base64 encoding",
        bytes: b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".to_vec(),
    });
    v
}

fn find_all(hay: &[u8], needle: &[u8], limit: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || hay.len() < needle.len() {
        return out;
    }
    let first = needle[0];
    let last = hay.len() - needle.len();
    let mut i = 0;
    while i <= last {
        match hay[i..=last].iter().position(|&b| b == first) {
            None => break,
            Some(p) => {
                let at = i + p;
                if &hay[at..at + needle.len()] == needle {
                    out.push(at);
                    if out.len() >= limit {
                        break;
                    }
                }
                i = at + 1;
            }
        }
    }
    out
}

/// Known algorithm constants found in the bytes, one line per algorithm.
pub fn crypto_constants(bytes: &[u8]) -> Vec<String> {
    let bytes = &bytes[..bytes.len().min(MAX_BYTES)];
    let mut seen: Vec<&'static str> = Vec::new();
    let mut lines = Vec::new();
    for s in signatures() {
        if seen.contains(&s.name) {
            continue;
        }
        let at = find_all(bytes, &s.bytes, 1);
        if let Some(&o) = at.first() {
            seen.push(s.name);
            lines.push(format!(
                "Crypto constants: the {} is at offset 0x{o:x}. The program probably uses {}.",
                s.name, s.meaning
            ));
        }
    }
    lines.extend(custom_alphabets(bytes));
    lines
}

/// A run of 64 different printable characters that is not the standard Base64 alphabet:
/// a custom Base64 table, a common puzzle.
fn custom_alphabets(bytes: &[u8]) -> Vec<String> {
    let std = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut i = 0;
    while i + 64 <= bytes.len() && out.len() < 3 {
        let w = &bytes[i..i + 64];
        if w.iter().all(|b| (0x21..0x7f).contains(b)) {
            let mut seen = [false; 256];
            let distinct = w
                .iter()
                .filter(|&&b| !std::mem::replace(&mut seen[b as usize], true))
                .count();
            if distinct == 64 && w != &std[..] {
                out.push(format!(
                    "Crypto constants: 64 different printable characters at offset 0x{i:x} ({}). It may be a custom Base64 alphabet; decode the data with it.",
                    String::from_utf8_lossy(w)
                ));
                i += 64;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// How the bytes of a hidden text were changed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Xor(u8),
    Add(u8),
    Rot(u32),
    /// xor with a key that goes up (+1) or down (-1) by one for every byte
    Counter(u8, u8),
    Repeat,
}

fn describe(c: Change, key: &[u8]) -> String {
    match c {
        Change::Xor(k) => format!("XOR with the byte 0x{k:02x}"),
        Change::Add(k) => format!("adding 0x{k:02x} to every byte"),
        Change::Rot(r) => format!("rotating every byte left by {r} bits"),
        Change::Counter(k, step) => format!(
            "XOR with a counter that starts at 0x{k:02x} and {} by one",
            if step == 1 { "goes up" } else { "goes down" }
        ),
        Change::Repeat => format!(
            "XOR with the repeating key {} (hex {})",
            String::from_utf8_lossy(key).escape_debug(),
            key.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
    }
}

/// The plain byte for the stored byte `d` at index `i` of the hidden text.
fn undo(c: Change, key: &[u8], d: u8, i: usize) -> u8 {
    match c {
        Change::Xor(k) => d ^ k,
        Change::Add(k) => d.wrapping_sub(k),
        Change::Rot(r) => d.rotate_left(r),
        Change::Counter(k, step) => d ^ k.wrapping_add(step.wrapping_mul(i as u8)),
        Change::Repeat => d ^ key[i % key.len()],
    }
}

const CRIBS: &[&str] = &[
    "flag{", "FLAG{", "ctf{", "CTF{", "csawctf{", "CSAW{", "picoCTF{", "HTB{", "key{", "DUCTF{",
];

/// Flag starts found under a simple transform, decoded to the end of the flag.
pub fn encoded_flags(bytes: &[u8], flag_pattern: &str) -> Vec<String> {
    let bytes = &bytes[..bytes.len().min(MAX_BYTES)];
    let re = Regex::new(flag_pattern).ok();
    let mut found: Vec<(usize, String, String)> = Vec::new();
    for crib in CRIBS {
        let c = crib.as_bytes();
        let l = c.len();
        if bytes.len() < l + 8 {
            continue;
        }
        for pos in 0..=bytes.len() - l {
            let d = &bytes[pos..pos + l];
            // A first cheap look at the first bytes rejects almost every position.
            let k0 = d[0] ^ c[0];
            let k1 = d[1] ^ c[1];
            let quick = k1 == k0
                || k1 == k0.wrapping_add(1)
                || k1 == k0.wrapping_sub(1)
                || d[1].wrapping_sub(c[1]) == d[0].wrapping_sub(c[0])
                || (1..8u32).any(|r| d[0].rotate_left(r) == c[0])
                || d[2] ^ c[2] == k0
                || (l >= 6 && d[3] ^ c[3] == k0)
                || (l >= 8 && d[4] ^ c[4] == k0);
            if !quick {
                continue;
            }
            let mut ks = [0u8; 8];
            for i in 0..l {
                ks[i] = d[i] ^ c[i];
            }
            let k = &ks[..l];
            let mut cands: Vec<(Change, Vec<u8>)> = Vec::new();
            if k.iter().all(|&x| x == k[0]) && k[0] != 0 {
                cands.push((Change::Xor(k[0]), vec![]));
            }
            let add0 = d[0].wrapping_sub(c[0]);
            if add0 != 0 && d.iter().zip(c).all(|(a, b)| a.wrapping_sub(*b) == add0) {
                cands.push((Change::Add(add0), vec![]));
            }
            for r in 1..8u32 {
                if d.iter().zip(c).all(|(a, b)| a.rotate_left(r) == *b) {
                    cands.push((Change::Rot(r), vec![]));
                }
            }
            for step in [1u8, 255] {
                if k.iter()
                    .enumerate()
                    .all(|(i, &x)| x == k[0].wrapping_add(step.wrapping_mul(i as u8)))
                    && k[0..2].windows(2).any(|w| w[0] != w[1])
                {
                    cands.push((Change::Counter(k[0], step), vec![]));
                }
            }
            // A repeating key needs at least 5 bytes of evidence beyond its own length, or random
            // data in a large file matches by chance.
            for p in 2..=l / 2 {
                if l - p >= 5
                    && k.iter().enumerate().all(|(i, &x)| x == k[i % p])
                    && !k[..p].iter().all(|&x| x == k[0])
                {
                    cands.push((Change::Repeat, k[..p].to_vec()));
                    break;
                }
            }
            for (ch, key) in cands {
                let window = &bytes[pos..bytes.len().min(pos + 200)];
                let plain: Vec<u8> = window
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| undo(ch, &key, b, i))
                    .collect();
                let Some(end) = plain.iter().position(|&b| b == b'}') else {
                    continue;
                };
                let text = &plain[..=end];
                if text.len() < l + 3 || !text.iter().all(|b| (0x20..0x7f).contains(b)) {
                    continue;
                }
                // The body must look like a flag, not like noise that happens to print.
                let inner = &text[l..text.len() - 1];
                let wordy = inner
                    .iter()
                    .filter(|b| b.is_ascii_alphanumeric() || matches!(**b, b'_' | b'-' | b' '))
                    .count();
                if inner.len() < 4 || wordy * 100 < inner.len() * 85 {
                    continue;
                }
                let s = String::from_utf8_lossy(text).into_owned();
                if re.as_ref().is_some_and(|re| !re.is_match(&s)) {
                    continue;
                }
                found.push((pos, describe(ch, &key), s));
            }
        }
    }
    found.sort();
    found.dedup_by(|a, b| a.2 == b.2);
    found
        .into_iter()
        .take(6)
        .map(|(pos, how, s)| format!("XOR-decoded: at offset 0x{pos:x}, {how}, the bytes read {s}"))
        .collect()
}

/// The text shown to the student and read by the engine.
/// A Linux program whose header contradicts itself was damaged on purpose or by accident. Tools
/// that trust the header then fail or mislead, so say what is wrong before anyone relies on them.
fn damaged_header(b: &[u8]) -> Vec<String> {
    if !b.starts_with(b"\x7fELF") {
        return Vec::new();
    }
    let wide = b.get(4) == Some(&2);
    let big = b.get(5) == Some(&2);
    let read = |at: usize, len: usize| -> Option<u64> {
        let part = b.get(at..at + len)?;
        let mut out = 0u64;
        for i in 0..len {
            out = out << 8 | u64::from(part[if big { i } else { len - 1 - i }]);
        }
        Some(out)
    };
    let word = if wide { 8 } else { 4 };
    let (phoff_at, shoff_at, sizes) = if wide { (32, 40, 52) } else { (28, 32, 40) };
    let mut wrong = Vec::new();
    if !matches!(b.get(4), Some(1 | 2)) || !matches!(b.get(5), Some(1 | 2)) {
        wrong.push("the class or byte order is not valid");
    }
    if read(20, 4) != Some(1) {
        wrong.push("the version is not 1");
    }
    if read(sizes, 2) != Some(if wide { 64 } else { 52 }) {
        wrong.push("the header gives a wrong size for itself");
    }
    let fits = |off: Option<u64>, size: Option<u64>, count: Option<u64>| match (off, size, count) {
        (Some(o), Some(s), Some(c)) => o.saturating_add(s.saturating_mul(c)) <= b.len() as u64,
        _ => false,
    };
    if !fits(read(phoff_at, word), read(sizes + 2, 2), read(sizes + 4, 2)) {
        wrong.push("the program headers point outside the file");
    }
    if !fits(read(shoff_at, word), read(sizes + 6, 2), read(sizes + 8, 2)) {
        wrong.push("the section headers point outside the file");
    }
    if wrong.is_empty() {
        return Vec::new();
    }
    vec![format!(
        "Damaged program header: {}. It will not load as it is: rebuild the header, or read the bytes directly.",
        wrong.join("; ")
    )]
}

pub fn analyse(bytes: &[u8], flag_pattern: &str) -> String {
    let mut lines = damaged_header(bytes);
    lines.extend(crypto_constants(bytes));
    lines.extend(encoded_flags(bytes, flag_pattern));
    if lines.is_empty() {
        return "Nothing found: no well-known crypto constants and no flag start hidden under a simple transform (XOR byte, added byte, rotation, counting key, short repeating key).\n".to_string();
    }
    lines.push(
        "These checks only point at where to look: open the function that uses the constant, or take the transform and apply it to the neighbouring bytes."
            .to_string(),
    );
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAT: &str = r"(?i)\b[a-z0-9_]{2,16}\{[\x20-\x7e&&[^{}]]{4,120}\}";

    #[test]
    fn a_header_that_contradicts_itself_is_reported() {
        let mut ok = vec![0u8; 200];
        ok[..6].copy_from_slice(b"\x7fELF\x02\x01");
        ok[20] = 1;
        ok[52] = 64;
        assert!(damaged_header(&ok).is_empty());
        ok[40..48].copy_from_slice(&9999u64.to_le_bytes());
        ok[60] = 3;
        ok[58] = 64;
        assert!(damaged_header(&ok)[0].contains("section headers"));
        assert!(damaged_header(b"just text").is_empty());
    }

    fn pad(mut v: Vec<u8>) -> Vec<u8> {
        let mut out = vec![0x41u8; 300];
        out.append(&mut v);
        out.extend(vec![0x42u8; 300]);
        out
    }

    #[test]
    fn well_known_constants_are_named_in_either_byte_order() {
        let sbox = [
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ];
        let r = crypto_constants(&pad(sbox.to_vec())).join("\n");
        assert!(r.contains("AES S-box") && r.contains("offset 0x12c"), "{r}");
        let le = words_le(&[0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]);
        let be = words_be(&[0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]);
        assert!(
            crypto_constants(&pad(le))
                .join("")
                .contains("SHA-256 round constants")
        );
        assert!(
            crypto_constants(&pad(be))
                .join("")
                .contains("SHA-256 round constants")
        );
        assert!(
            crypto_constants(&pad(0x9e37_79b9u32.to_le_bytes().to_vec()))
                .join("")
                .contains("TEA")
        );
    }

    #[test]
    fn ordinary_bytes_name_nothing() {
        assert!(crypto_constants(&vec![0x41u8; 5000]).is_empty());
        assert!(crypto_constants(&[]).is_empty());
        assert!(analyse(b"just text here, nothing more", PAT).starts_with("Nothing found"));
    }

    #[test]
    fn a_custom_base64_alphabet_is_reported_but_the_standard_one_is_not_called_custom() {
        let alpha = b"ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/";
        let r = crypto_constants(&pad(alpha.to_vec())).join("\n");
        assert!(r.contains("custom Base64"), "{r}");
        let std = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let r = crypto_constants(&pad(std.to_vec())).join("\n");
        assert!(
            r.contains("Base64 alphabet is at") && !r.contains("custom"),
            "{r}"
        );
    }

    fn enc(plain: &str, f: impl Fn(u8, usize) -> u8) -> Vec<u8> {
        pad(plain.bytes().enumerate().map(|(i, b)| f(b, i)).collect())
    }

    #[test]
    fn a_flag_under_each_simple_transform_is_decoded() {
        let flag = "flag{hidden_in_the_binary}";
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("XOR with the byte 0x5a", enc(flag, |b, _| b ^ 0x5a)),
            ("adding 0x07", enc(flag, |b, _| b.wrapping_add(7))),
            (
                "rotating every byte left by 3",
                enc(flag, |b, _| b.rotate_right(3)),
            ),
            (
                "goes up",
                enc(flag, |b, i| b ^ 0x10u8.wrapping_add(i as u8)),
            ),
            (
                "goes down",
                enc(flag, |b, i| b ^ 0x90u8.wrapping_sub(i as u8)),
            ),
            (
                "repeating key",
                enc("csawctf{hidden_in_the_binary}", |b, i| {
                    b ^ [0x11u8, 0x2e][i % 2]
                }),
            ),
        ];
        for (what, bytes) in cases {
            let r = encoded_flags(&bytes, PAT).join("\n");
            assert!(
                (r.contains(flag) || r.contains("csawctf{hidden_in_the_binary}"))
                    && r.contains(what),
                "{what}: {r}"
            );
        }
    }

    #[test]
    fn a_plain_flag_and_random_bytes_are_not_reported_as_encoded() {
        assert!(encoded_flags(&pad(b"flag{plain_text_flag}".to_vec()), PAT).is_empty());
        let mut x = 12345u32;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24) as u8
            })
            .collect();
        assert!(encoded_flags(&noise, PAT).is_empty());
    }

    #[test]
    fn another_flag_start_is_found_too() {
        let r = encoded_flags(&enc("csawctf{xor_me_please}", |b, _| b ^ 0x33), PAT).join("\n");
        assert!(r.contains("csawctf{xor_me_please}"), "{r}");
    }
}
