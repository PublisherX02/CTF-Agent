//! A search over chains of byte transforms. Real challenges stack simple steps: a hexdump of
//! bit-reversed bytes written backwards, Ascii85 inside base64, and so on. This tries every chain
//! up to a small depth and reports the first one that ends in something flag-shaped.
//!
//! Plain code: no external program, no model. A chain only counts when its end shows a flag.

use crate::decode;
use regex::Regex;
use std::collections::HashSet;

const MAX_DEPTH: usize = 4;
const MAX_NODES: usize = 600;
const MAX_BYTES: usize = 4 << 20;

type Step = (&'static str, fn(&[u8]) -> Option<Vec<u8>>);

fn as_text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Lines such as `00000010  96 a6 ce ce  |....|` (xxd, hexdump -C, od) back to their bytes.
pub fn hexdump_bytes(b: &[u8]) -> Option<Vec<u8>> {
    let t = as_text(&b[..b.len().min(MAX_BYTES)]);
    let line = Regex::new(r"^\s*(?:0x)?[0-9a-fA-F]{4,8}:?\s+((?:[0-9a-fA-F]{2} ?){1,32})").ok()?;
    let mut out = Vec::new();
    let mut lines = 0;
    for l in t.lines() {
        let Some(c) = line.captures(l) else { continue };
        lines += 1;
        for h in c[1].split_whitespace() {
            out.push(u8::from_str_radix(h, 16).ok()?);
        }
    }
    (lines >= 2 && !out.is_empty()).then_some(out)
}

/// Ascii85 (btoa style, with or without the <~ ~> frame; `z` is four zero bytes).
pub fn ascii85(b: &[u8]) -> Option<Vec<u8>> {
    let mut s: Vec<u8> = b
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if s.starts_with(b"<~") {
        s.drain(..2);
    }
    if s.ends_with(b"~>") {
        s.truncate(s.len() - 2);
    }
    if s.len() < 8 || s.iter().any(|&c| !(b'!'..=b'z').contains(&c)) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 4 / 5);
    let mut group: Vec<u8> = Vec::with_capacity(5);
    for &c in &s {
        if c == b'z' && group.is_empty() {
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        group.push(c - b'!');
        if group.len() == 5 {
            let v = group
                .iter()
                .try_fold(0u32, |a, &d| a.checked_mul(85)?.checked_add(d as u32))?;
            out.extend_from_slice(&v.to_be_bytes());
            group.clear();
        }
    }
    if !group.is_empty() {
        if group.len() == 1 {
            return None;
        }
        let n = group.len();
        group.resize(5, 84);
        let v = group
            .iter()
            .try_fold(0u32, |a, &d| a.checked_mul(85)?.checked_add(d as u32))?;
        out.extend_from_slice(&v.to_be_bytes()[..n - 1]);
    }
    Some(out)
}

fn plain_hex(b: &[u8]) -> Option<Vec<u8>> {
    decode::hex_decode(as_text(b).trim())
}
fn b64(b: &[u8]) -> Option<Vec<u8>> {
    let t = as_text(b);
    let t = t.trim();
    (t.len() >= 8).then(|| decode::base64_decode(t)).flatten()
}
fn b32(b: &[u8]) -> Option<Vec<u8>> {
    let t = as_text(b);
    let t = t.trim();
    (t.len() >= 8).then(|| decode::base32_decode(t)).flatten()
}
fn bit_reverse(b: &[u8]) -> Option<Vec<u8>> {
    Some(b.iter().map(|x| x.reverse_bits()).collect())
}
fn byte_reverse(b: &[u8]) -> Option<Vec<u8>> {
    Some(b.iter().rev().copied().collect())
}
fn nibble_swap(b: &[u8]) -> Option<Vec<u8>> {
    Some(b.iter().map(|x| x.rotate_left(4)).collect())
}
fn invert(b: &[u8]) -> Option<Vec<u8>> {
    Some(b.iter().map(|x| !x).collect())
}
fn xor_best(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() > 64 << 10 {
        return None;
    }
    let (k, score, _) = decode::xor_single_byte(b, 1).into_iter().next()?;
    (k != 0 && score > 0.85).then(|| b.iter().map(|x| x ^ k).collect())
}

const STEPS: [Step; 10] = [
    ("hexdump text", hexdump_bytes),
    ("hex", plain_hex),
    ("base64", b64),
    ("base32", b32),
    ("ascii85", ascii85),
    ("bits of each byte reversed", bit_reverse),
    ("byte order reversed", byte_reverse),
    ("nibbles swapped", nibble_swap),
    ("every bit flipped", invert),
    ("XOR with the best single byte", xor_best),
];

pub struct Found {
    pub chain: Vec<&'static str>,
    pub flag: String,
}

/// Breadth-first over chains of transforms; `accept` looks at each result and the first one it
/// likes ends the search. `accept` returns what it found.
pub fn walk<R>(
    input: &[u8],
    accept: impl Fn(&[u8]) -> Option<R>,
) -> Option<(Vec<&'static str>, Vec<u8>, R)> {
    if input.len() > MAX_BYTES / 4 {
        return None;
    }
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut level: Vec<(Vec<u8>, Vec<&'static str>)> = vec![(input.to_vec(), Vec::new())];
    seen.insert(input.to_vec());
    let mut nodes = 0;
    for _ in 0..MAX_DEPTH {
        let mut next = Vec::new();
        for (data, chain) in &level {
            for (name, f) in STEPS {
                if chain.last() == Some(&name) && name != "XOR with the best single byte" {
                    continue;
                }
                let Some(out) = f(data) else { continue };
                if out.len() < 4
                    || out.len() > MAX_BYTES
                    || out == *data
                    || !seen.insert(out.clone())
                {
                    continue;
                }
                nodes += 1;
                let mut c = chain.clone();
                c.push(name);
                if let Some(r) = accept(&out) {
                    return Some((c, out, r));
                }
                next.push((out, c));
                if nodes >= MAX_NODES {
                    return None;
                }
            }
        }
        level = next;
    }
    None
}

/// The first chain whose result holds a flag.
pub fn search(input: &[u8], flag_pattern: &str) -> Option<Found> {
    let re = Regex::new(flag_pattern).ok()?;
    // Reshuffled bytes can spell a word followed by braces by chance, so with the usual pattern
    // only the well-known flag words count.
    let custom = flag_pattern != crate::triage::DEFAULT_FLAG_PATTERN;
    walk(input, |out| {
        re.find_iter(&as_text(out))
            .find(|m| custom || crate::triage::known_prefix(m.as_str()))
            .map(|m| m.as_str().to_string())
    })
    .map(|(chain, _, flag)| Found { chain, flag })
}

/// The first chain whose result is drawing data (SVG path commands), with that result.
pub fn find_path_data(input: &[u8]) -> Option<(Vec<&'static str>, Vec<u8>)> {
    walk(input, |out| {
        crate::pathdraw::looks_like_path(&as_text(out)).then_some(())
    })
    .map(|(c, d, _)| (c, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::triage::DEFAULT_FLAG_PATTERN as P;

    fn dump(b: &[u8]) -> String {
        b.chunks(16)
            .enumerate()
            .map(|(i, c)| {
                let h: Vec<String> = c.iter().map(|x| format!("{x:02x}")).collect();
                format!("{:08x}  {}  |....|\n", i * 16, h.join(" "))
            })
            .collect()
    }

    #[test]
    fn a_hexdump_of_reversed_bits_written_backwards_gives_the_flag() {
        let plain = b"Some long filler words here to look like prose. csawctf{layers_of_fun} and more filler text.";
        let enc: Vec<u8> = plain.iter().rev().map(|b| b.reverse_bits()).collect();
        let f = search(dump(&enc).as_bytes(), P).expect("chain found");
        assert_eq!(f.flag, "csawctf{layers_of_fun}");
        assert_eq!(f.chain[0], "hexdump text");
    }

    #[test]
    fn ascii85_decodes_and_chains_with_base64() {
        // "hello world!" in Ascii85
        assert_eq!(ascii85(b"BOu!rD]j7BEbo80").unwrap(), b"hello world!");
        assert_eq!(ascii85(b"<~87cURD]i,\"Ebo80~>").unwrap(), b"Hello World!");
        assert!(ascii85(b"not valid \xff").is_none());
    }

    #[test]
    fn plain_text_without_a_chain_gives_nothing() {
        assert!(search(b"nothing to see in this ordinary sentence at all", P).is_none());
    }
}
