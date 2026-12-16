//! Classical ciphers on text, solved with letter statistics (no model, no word list):
//! Caesar shifts, Vigenère (key length from the index of coincidence), rail fence,
//! reversed text and repeating-key XOR when the start of the flag is known.
//!
//! Everything here is a guess that is checked, never trusted: a result is only reported when
//! it reads like English or reveals a flag-shaped string with a known start.

use crate::{decode, triage};
use regex::Regex;

/// Letter frequencies of English, in percent (a to z).
const ENGLISH: [f64; 26] = [
    8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153, 0.772, 4.025, 2.406,
    6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056, 2.758, 0.978, 2.360, 0.150, 1.974, 0.074,
];

const MIN_LETTERS: usize = 40;
const CRIBS: [&str; 4] = ["flag{", "CSAW{", "ctf{", "key{"];

fn letters(s: &str) -> Vec<u8> {
    s.bytes()
        .filter(u8::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase() - b'a')
        .collect()
}

/// Chi-squared distance from English per letter: about 0.1 to 0.5 for English, above 1.5 otherwise.
pub fn chi_per_letter(l: &[u8]) -> f64 {
    if l.is_empty() {
        return f64::MAX;
    }
    let mut counts = [0usize; 26];
    for &c in l {
        counts[c as usize] += 1;
    }
    let n = l.len() as f64;
    let sum: f64 = (0..26)
        .map(|i| {
            let exp = ENGLISH[i] / 100.0 * n;
            let d = counts[i] as f64 - exp;
            d * d / exp
        })
        .sum();
    sum / n
}

pub fn shift_text(s: &str, k: u8) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + k) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + k) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

fn index_of_coincidence(l: &[u8]) -> f64 {
    if l.len() < 2 {
        return 0.0;
    }
    let mut counts = [0usize; 26];
    for &c in l {
        counts[c as usize] += 1;
    }
    let n = l.len() as f64;
    counts
        .iter()
        .map(|&c| c as f64 * (c as f64 - 1.0))
        .sum::<f64>()
        / (n * (n - 1.0))
}

/// Subtract a repeating key from the letters of `s`; other characters pass through.
pub fn vigenere_decrypt(s: &str, key: &[u8]) -> String {
    let mut i = 0;
    s.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                let k = key[i % key.len()];
                i += 1;
                let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
                (((c as u8 - base) + 26 - k) % 26 + base) as char
            } else {
                c
            }
        })
        .collect()
}

fn best_vigenere(text: &str) -> Option<(Vec<u8>, String)> {
    let l = letters(text);
    if l.len() < 80 {
        return None;
    }
    let mut best_len = None;
    for m in 2..=16usize {
        let ic: f64 = (0..m)
            .map(|c| {
                let col: Vec<u8> = l.iter().skip(c).step_by(m).copied().collect();
                index_of_coincidence(&col)
            })
            .sum::<f64>()
            / m as f64;
        if ic >= 0.058 {
            best_len = Some(m);
            break;
        }
    }
    let m = best_len?;
    let key: Vec<u8> = (0..m)
        .map(|c| {
            let col: Vec<u8> = l.iter().skip(c).step_by(m).copied().collect();
            (0..26u8)
                .min_by(|&a, &b| {
                    let sa: Vec<u8> = col.iter().map(|&x| (x + 26 - a) % 26).collect();
                    let sb: Vec<u8> = col.iter().map(|&x| (x + 26 - b) % 26).collect();
                    chi_per_letter(&sa).total_cmp(&chi_per_letter(&sb))
                })
                .unwrap_or(0)
        })
        .collect();
    let plain = vigenere_decrypt(text, &key);
    (chi_per_letter(&letters(&plain)) < 0.9).then_some((key, plain))
}

/// Undo a rail-fence (zig-zag) transposition with `rails` rails.
pub fn rail_fence_decrypt(s: &str, rails: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    if rails < 2 || n < rails {
        return s.to_string();
    }
    let cycle = 2 * (rails - 1);
    let row_of = |i: usize| {
        let p = i % cycle;
        if p < rails { p } else { cycle - p }
    };
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| (row_of(i), i));
    let mut out = vec![' '; n];
    for (k, &pos) in order.iter().enumerate() {
        out[pos] = chars[k];
    }
    out.into_iter().collect()
}

fn first_flag(re: &Regex, s: &str) -> Option<String> {
    re.find_iter(s)
        .map(|m| m.as_str().to_string())
        .find(|m| triage::known_prefix(m))
}

fn show(s: &str) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    one.chars().take(300).collect()
}

/// Try the simple ciphers on a text file's bytes. Returns a report; empty findings say so.
pub fn analyse(bytes: &[u8], flag_pattern: &str) -> String {
    let re = Regex::new(flag_pattern)
        .unwrap_or_else(|_| Regex::new(triage::DEFAULT_FLAG_PATTERN).expect("static"));
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(2_000_000)]).into_owned();
    let mut out = String::new();
    let l = letters(&text);
    let orig = chi_per_letter(&l);

    // Text that is hex or base64 is decoded elsewhere; this checks ciphers on the words.
    if l.len() >= MIN_LETTERS && orig > 1.5 {
        let mut caesar_found = false;
        let mut best: Option<(u8, f64)> = None;
        for k in 1..26u8 {
            let c = chi_per_letter(&letters(&shift_text(&text, k)));
            if best.is_none_or(|(_, b)| c < b) {
                best = Some((k, c));
            }
        }
        if let Some((k, c)) = best.filter(|&(_, c)| c < 0.6) {
            let plain = shift_text(&text, k);
            out += &format!(
                "Caesar: shifting every letter forward by {k} gives readable English.\n  {}\n",
                show(&plain)
            );
            if let Some(f) = first_flag(&re, &plain) {
                out += &format!("  The decrypted text holds a flag: {f}\n");
            }
            let _ = c;
            caesar_found = true;
        }
        if !caesar_found && let Some((key, plain)) = best_vigenere(&text) {
            let word: String = key.iter().map(|&k| (b'A' + k) as char).collect();
            out += &format!(
                "Vigenere: a repeating key of {} letters ({word}) gives readable English.\n  {}\n",
                key.len(),
                show(&plain)
            );
            if let Some(f) = first_flag(&re, &plain) {
                out += &format!("  The decrypted text holds a flag: {f}\n");
            }
        }
    }
    for rails in 2..=12 {
        let t = rail_fence_decrypt(text.trim(), rails);
        if let Some(f) = first_flag(&re, &t) {
            out += &format!("Rail fence with {rails} rails reveals a flag: {f}\n");
            break;
        }
    }
    let reversed: String = text.trim().chars().rev().collect();
    if let Some(f) = first_flag(&re, &reversed) {
        out += &format!("The text read backwards holds a flag: {f}\n");
    }
    for (name, t) in [
        ("rot13", decode::rot(&text, 13)),
        ("atbash", decode::atbash(&text)),
    ] {
        if first_flag(&re, &t).is_some() && first_flag(&re, &text).is_none() {
            out += &format!(
                "{name} reveals a flag: {}\n",
                first_flag(&re, &t).unwrap_or_default()
            );
        }
    }
    // Repeating-key XOR on the raw bytes or on hex text, using the known start of a flag.
    let mut candidates: Vec<(String, Vec<u8>)> = vec![("the file bytes".into(), bytes.to_vec())];
    if let Some(h) = decode::hex_decode(text.trim()) {
        candidates.push(("the hex text".into(), h));
    }
    'x: for (what, data) in &candidates {
        if data.len() < 8 || data.len() > 2_000_000 {
            continue;
        }
        for crib in CRIBS {
            let c = crib.as_bytes();
            if data.len() < c.len() {
                continue;
            }
            let k: Vec<u8> = data.iter().zip(c).map(|(a, b)| a ^ b).collect();
            // A key as long as the known start proves nothing, so only shorter keys count.
            for p in 1..k.len() {
                // Only keys that repeat inside the known part are consistent.
                if !(p..k.len()).all(|i| k[i] == k[i - p]) {
                    continue;
                }
                let pt: Vec<u8> = data.iter().enumerate().map(|(i, b)| b ^ k[i % p]).collect();
                if decode::printable_ratio(&pt) > 0.97 {
                    let s = String::from_utf8_lossy(&pt).into_owned();
                    if let Some(f) = first_flag(&re, &s) {
                        out += &format!(
                            "XOR with a repeating key of {p} byte(s) ({}) over {what} reveals a flag: {f}\n",
                            k[..p]
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>()
                        );
                        break 'x;
                    }
                }
            }
        }
    }
    out += &xor_on_decoded(bytes, &text, &re);
    if out.is_empty() {
        out = "No simple cipher fits (Caesar, Vigenere, rail fence, reversal, XOR with a known flag start).\n"
            .to_string();
    }
    out
}

/// Text that is hex or base64 holds bytes; those bytes may be XOR-ed with one byte or with a short
/// repeating key. A result only counts when it reads like text, or shows a flag-shaped string.
fn xor_on_decoded(bytes: &[u8], text: &str, re: &Regex) -> String {
    let mut sources: Vec<(&str, Vec<u8>)> = Vec::new();
    let t = text.trim();
    if t.len() >= 16 {
        if let Some(h) = decode::hex_decode(t) {
            sources.push(("the hex text", h));
        }
        if t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-\r\n ".contains(c))
            && let Some(b) = decode::base64_decode(t)
        {
            sources.push(("the base64 text", b));
        }
    }
    if decode::printable_ratio(&bytes[..bytes.len().min(4096)]) < 0.8 {
        sources.push(("the file bytes", bytes.to_vec()));
    }
    let mut out = String::new();
    for (what, data) in sources {
        if data.len() < 16 || data.len() > 2_000_000 {
            continue;
        }
        // One byte.
        let best = decode::xor_single_byte(&data, 1);
        if let Some((k, score, _)) = best.first()
            && *k != 0
            && *score > 0.8
        {
            let pt: Vec<u8> = data.iter().map(|b| b ^ k).collect();
            let s = String::from_utf8_lossy(&pt).into_owned();
            out += &format!(
                "XOR with the single byte {k:#04x} over {what} gives readable text.\n  {}\n",
                show(&s)
            );
            if let Some(f) = first_flag(re, &s) {
                out += &format!("  The decrypted text holds a flag: {f}\n");
            }
            continue;
        }
        // A repeating key: for each length, the best byte per column; keep the most readable.
        let mut best_key: Option<(f64, Vec<u8>)> = None;
        for len in 2..=40usize.min(data.len() / 3) {
            let mut key = Vec::with_capacity(len);
            for i in 0..len {
                let col: Vec<u8> = data.iter().skip(i).step_by(len).copied().collect();
                let k = (0..=255u8)
                    .max_by(|a, b| {
                        let sa = decode::text_score(&col.iter().map(|x| x ^ a).collect::<Vec<_>>());
                        let sb = decode::text_score(&col.iter().map(|x| x ^ b).collect::<Vec<_>>());
                        sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .unwrap_or(0);
                key.push(k);
            }
            let pt: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % len])
                .collect();
            let score = decode::text_score(&pt);
            // A longer key always fits better, so a longer one must win clearly.
            if score > 0.9 && best_key.as_ref().is_none_or(|(s, _)| score > s + 0.02) {
                best_key = Some((score, key));
            }
        }
        if let Some((_, key)) = best_key {
            let pt: Vec<u8> = data
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % key.len()])
                .collect();
            let s = String::from_utf8_lossy(&pt).into_owned();
            out += &format!(
                "XOR with a repeating key of {} bytes over {what} gives readable text.\n  {}\n",
                key.len(),
                show(&s)
            );
            if let Some(f) = first_flag(re, &s) {
                out += &format!("  The decrypted text holds a flag: {f}\n");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &str = "The old lighthouse keeper climbed the spiral staircase every evening to light the great lamp, \
        and the ships that passed in the dark trusted that small flame to guide them safely past the rocks. \
        Nobody in the village ever thanked him, but when the storms came they all slept soundly knowing the light was burning. \
        The secret of the harbour was never the lamp itself but the habit of the man who tended it through every winter.";

    #[test]
    fn caesar_is_found_and_undone() {
        let enc = shift_text(PLAIN, 7);
        let r = analyse(enc.as_bytes(), triage::DEFAULT_FLAG_PATTERN);
        assert!(
            r.contains("Caesar: shifting every letter forward by 19"),
            "{r}"
        );
        assert!(r.contains("lighthouse keeper"), "{r}");
    }

    #[test]
    fn vigenere_is_found_with_its_key() {
        let key: Vec<u8> = b"lemon".iter().map(|c| c - b'a').collect();
        let mut i = 0;
        let enc: String = PLAIN
            .chars()
            .map(|c| {
                if c.is_ascii_alphabetic() {
                    let base = if c.is_ascii_lowercase() { b'a' } else { b'A' };
                    let k = key[i % key.len()];
                    i += 1;
                    (((c as u8 - base) + k) % 26 + base) as char
                } else {
                    c
                }
            })
            .collect();
        let r = analyse(enc.as_bytes(), triage::DEFAULT_FLAG_PATTERN);
        assert!(r.contains("Vigenere") && r.contains("LEMON"), "{r}");
        assert!(r.contains("lighthouse keeper"), "{r}");
    }

    #[test]
    fn rail_fence_reversal_and_xor_with_a_known_start_reveal_flags() {
        // rail fence: encrypt with 3 rails by inverting the decrypt permutation
        let flag = "flag{rails_are_fun}";
        let n = flag.len();
        let cycle = 4;
        let row = |i: usize| {
            let p = i % cycle;
            if p < 3 { p } else { cycle - p }
        };
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|&i| (row(i), i));
        let enc: String = order.iter().map(|&i| flag.as_bytes()[i] as char).collect();
        let r = analyse(enc.as_bytes(), triage::DEFAULT_FLAG_PATTERN);
        assert!(
            r.contains("Rail fence with 3 rails") && r.contains(flag),
            "{r}"
        );
        let rev: String = flag.chars().rev().collect();
        assert!(analyse(rev.as_bytes(), triage::DEFAULT_FLAG_PATTERN).contains("backwards"));
        let xored: Vec<u8> = b"flag{xor_with_key}"
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ [0x13, 0x37][i % 2])
            .collect();
        let r2 = analyse(&xored, triage::DEFAULT_FLAG_PATTERN);
        assert!(
            r2.contains("XOR with a repeating key of 2 byte(s) (1337)")
                && r2.contains("flag{xor_with_key}"),
            "{r2}"
        );
        let hex: String = xored.iter().map(|b| format!("{b:02x}")).collect();
        assert!(analyse(hex.as_bytes(), triage::DEFAULT_FLAG_PATTERN).contains("hex text"));
    }

    #[test]
    fn plain_english_and_short_text_are_left_alone() {
        let r = analyse(PLAIN.as_bytes(), triage::DEFAULT_FLAG_PATTERN);
        assert!(r.starts_with("No simple cipher fits"), "{r}");
        assert!(analyse(b"hi", triage::DEFAULT_FLAG_PATTERN).starts_with("No simple cipher"));
        assert!(analyse(&[], triage::DEFAULT_FLAG_PATTERN).starts_with("No simple cipher"));
    }

    #[test]
    fn base64_text_xored_with_one_byte_is_read_and_its_flag_found() {
        let plain = "Leon is a programmer who wants to put automation first. The key is flag{diffie-hellman-test} and nothing else matters here.";
        let enc: Vec<u8> = plain.bytes().map(|b| b ^ 0xff).collect();
        let b64 = {
            const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut o = String::new();
            for c in enc.chunks(3) {
                let n = (c[0] as u32) << 16
                    | (*c.get(1).unwrap_or(&0) as u32) << 8
                    | *c.get(2).unwrap_or(&0) as u32;
                for i in 0..4 {
                    if i <= c.len() {
                        o.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
                    } else {
                        o.push('=');
                    }
                }
            }
            o
        };
        let r = analyse(b64.as_bytes(), triage::DEFAULT_FLAG_PATTERN);
        assert!(r.contains("flag{diffie-hellman-test}"), "{r}");
    }
}
