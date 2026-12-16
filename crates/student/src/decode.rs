//! Built-in decoders for the usual CTF encodings. Plain code, no external program, no model.

pub struct Decoded {
    pub method: &'static str,
    pub text: String,
}

/// Fraction of bytes that are printable ASCII or common whitespace.
pub fn printable_ratio(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let ok = b
        .iter()
        .filter(|&&c| (0x20..0x7f).contains(&c) || c == b'\n' || c == b'\r' || c == b'\t')
        .count();
    ok as f64 / b.len() as f64
}

pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in s.trim().bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.len() < 4 || vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let n = chunk.iter().fold(0u32, |a, &v| (a << 6) | v as u32) << (6 * (4 - chunk.len()));
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&bytes[..chunk.len() - 1]);
    }
    Some(out)
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut nbits = 0;
    let mut out = Vec::new();
    let mut count = 0;
    for c in s.trim().bytes() {
        let v = match c.to_ascii_uppercase() {
            b'A'..=b'Z' => c.to_ascii_uppercase() - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            b'=' => break,
            b' ' | b'\n' | b'\r' => continue,
            _ => return None,
        };
        count += 1;
        bits = (bits << 5) | v as u64;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
            bits &= (1 << nbits) - 1;
        }
    }
    if count < 8 { None } else { Some(out) }
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    let cleaned = cleaned.strip_prefix("0x").unwrap_or(&cleaned);
    if cleaned.len() < 4
        || !cleaned.len().is_multiple_of(2)
        || !cleaned.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    (0..cleaned.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&cleaned[i..i + 2], 16).ok())
        .collect()
}

pub fn binary_decode(s: &str) -> Option<Vec<u8>> {
    let bits: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if bits.len() < 16
        || !bits.len().is_multiple_of(8)
        || !bits.bytes().all(|c| c == b'0' || c == b'1')
    {
        return None;
    }
    (0..bits.len())
        .step_by(8)
        .map(|i| u8::from_str_radix(&bits[i..i + 8], 2).ok())
        .collect()
}

pub fn url_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

pub fn rot(s: &str, shift: u8) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + shift) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + shift) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

pub fn atbash(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
            'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
            _ => c,
        })
        .collect()
}

/// How much a byte string looks like English text or a flag: letters and spaces count most,
/// common punctuation a little, control bytes count against it.
pub fn text_score(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let s: f64 = b
        .iter()
        .map(|&c| match c {
            b'a'..=b'z' | b'A'..=b'Z' | b' ' => 1.0,
            b'0'..=b'9' => 0.6,
            b'_' | b'{' | b'}' | b'.' | b',' | b'-' | b':' | b'\'' | b'\n' => 0.5,
            0x21..=0x7e => 0.1,
            b'\t' | b'\r' => 0.2,
            _ => -2.0,
        })
        .sum();
    (s / b.len() as f64).max(0.0)
}

/// Try every single-byte XOR key; return the best few by how much the result looks like text.
pub fn xor_single_byte(data: &[u8], top: usize) -> Vec<(u8, f64, String)> {
    let mut all: Vec<(u8, f64, String)> = (0..=255u8)
        .map(|k| {
            let out: Vec<u8> = data.iter().map(|b| b ^ k).collect();
            (
                k,
                text_score(&out),
                String::from_utf8_lossy(&out).chars().take(80).collect(),
            )
        })
        .collect();
    all.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    all.truncate(top);
    all
}

/// Invisible characters used to hide text: the two (or more) zero-width characters are read as bits.
const ZW: [char; 5] = ['\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}'];

pub fn has_zero_width(s: &str) -> bool {
    s.chars().any(|c| ZW.contains(&c))
}

/// Text hidden in zero-width characters. Tries the two most common schemes: two symbols as the
/// bits 0 and 1 (either way round), 8 bits per letter.
pub fn zero_width_decode(s: &str) -> Vec<String> {
    let syms: Vec<char> = s.chars().filter(|c| ZW.contains(c)).collect();
    let mut kinds: Vec<char> = Vec::new();
    for c in &syms {
        if !kinds.contains(c) {
            kinds.push(*c);
        }
    }
    let mut out = Vec::new();
    if kinds.len() == 2 && syms.len() >= 8 {
        for flip in [false, true] {
            let bits: Vec<u8> = syms
                .iter()
                .map(|c| u8::from((*c == kinds[1]) != flip))
                .collect();
            let bytes: Vec<u8> = bits
                .chunks(8)
                .filter(|b| b.len() == 8)
                .map(|b| b.iter().fold(0u8, |a, x| (a << 1) | x))
                .collect();
            if let Some(t) = readable(&bytes) {
                out.push(t);
            }
        }
    }
    out
}

/// PowerShell `-EncodedCommand` text: base64 of UTF-16LE.
/// Runs of at least four small numbers (decimal 0 to 255 or 0x00 to 0xff) separated by spaces or
/// commas, such as `{115, 51, 99, 114}` or `0x70 0x69 0x63 0x6f`.
pub fn number_runs(s: &str) -> Vec<String> {
    let re = regex::Regex::new(
        r"(?i)(?:0x[0-9a-f]{2}|\b\d{1,3}\b)(?:[\s,]+(?:0x[0-9a-f]{2}|\b\d{1,3}\b)){3,}",
    )
    .expect("static pattern");
    re.find_iter(s).map(|m| m.as_str().to_string()).collect()
}

/// Read a run of numbers as character codes. Needs printable results.
pub fn numbers_decode(run: &str) -> Option<String> {
    let mut bytes = Vec::new();
    for t in run
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
    {
        let n = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            Some(h) => u32::from_str_radix(h, 16).ok()?,
            None => t.parse::<u32>().ok()?,
        };
        bytes.push(u8::try_from(n).ok()?);
    }
    if bytes.len() < 4 || printable_ratio(&bytes) < 0.95 {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Text hidden in which whitespace character is used where (two kinds of space = 0 and 1).
pub fn whitespace_decode(s: &str) -> Vec<String> {
    let seq: Vec<char> = s
        .chars()
        .filter(|c| c.is_whitespace() && *c != '\n' && *c != '\r')
        .collect();
    let others = s.chars().filter(|c| !c.is_whitespace()).count();
    if seq.len() < 16 || others * 4 > seq.len() {
        return vec![];
    }
    let mut kinds: Vec<char> = Vec::new();
    for c in &seq {
        if !kinds.contains(c) {
            kinds.push(*c);
        }
    }
    if kinds.len() != 2 {
        return vec![];
    }
    let mut out = Vec::new();
    for zero in [kinds[0], kinds[1]] {
        let bits: String = seq
            .iter()
            .map(|c| if *c == zero { '0' } else { '1' })
            .collect();
        if let Some(b) = binary_decode(&bits[..bits.len() / 8 * 8])
            && let Some(t) = readable(&b)
        {
            out.push(t);
        }
    }
    out
}

pub fn powershell_b64(s: &str) -> Option<String> {
    let b = base64_decode(s.trim())?;
    if b.len() < 6 || b.len() % 2 != 0 || b.iter().skip(1).step_by(2).any(|&x| x != 0) {
        return None;
    }
    let units: Vec<u16> = b
        .chunks(2)
        .filter(|p| p.len() == 2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    let t = String::from_utf16(&units).ok()?;
    if printable_ratio(t.as_bytes()) >= 0.9 {
        Some(t)
    } else {
        None
    }
}

fn readable(bytes: &[u8]) -> Option<String> {
    if printable_ratio(bytes) >= 0.9 && bytes.len() >= 3 {
        Some(String::from_utf8_lossy(bytes).into_owned())
    } else {
        None
    }
}

/// One result of decoding several layers deep.
#[derive(Debug, Clone)]
pub struct Layered {
    pub chain: Vec<&'static str>,
    pub text: String,
}

/// Decode, then decode the result again, up to `max_depth` layers (base64 inside hex, and so on).
pub fn deep(input: &str, max_depth: usize) -> Vec<Layered> {
    let mut out: Vec<Layered> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut stack: Vec<(String, Vec<&'static str>)> = vec![(input.to_string(), Vec::new())];
    while let Some((text, chain)) = stack.pop() {
        if chain.len() >= max_depth {
            continue;
        }
        let stripped: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let mut inputs = vec![text.clone()];
        if stripped != text {
            inputs.push(stripped);
        }
        for i in inputs {
            for d in try_all(&i) {
                if d.method == "rot13" || d.method == "atbash" || !seen.insert(d.text.clone()) {
                    continue;
                }
                let mut c = chain.clone();
                c.push(d.method);
                out.push(Layered {
                    chain: c.clone(),
                    text: d.text.clone(),
                });
                if out.len() >= 200 {
                    return out;
                }
                stack.push((d.text, c));
            }
        }
    }
    out
}

/// Try every decoder on `input`. Returns the ones that give readable text.
pub fn try_all(input: &str) -> Vec<Decoded> {
    let mut out = Vec::new();
    let mut add = |method: &'static str, bytes: Option<Vec<u8>>| {
        if let Some(t) = bytes.as_deref().and_then(readable) {
            out.push(Decoded { method, text: t });
        }
    };
    add("base64", base64_decode(input));
    add("base32", base32_decode(input));
    add("hex", hex_decode(input));
    add("binary (8-bit groups)", binary_decode(input));
    if let Some(u) = url_decode(input) {
        out.push(Decoded {
            method: "url (%xx)",
            text: u,
        });
    }
    if let Some(t) = powershell_b64(input) {
        out.push(Decoded {
            method: "PowerShell base64 (UTF-16LE)",
            text: t,
        });
    }
    for t in zero_width_decode(input) {
        out.push(Decoded {
            method: "zero-width characters",
            text: t,
        });
    }
    let t = input.trim();
    if t.len() >= 3
        && t.chars().all(|c| matches!(c, '.' | '-' | ' ' | '/'))
        && t.contains(['.', '-'])
    {
        let m = crate::audio::morse_text(t);
        if !m.contains('?') {
            out.push(Decoded {
                method: "morse code",
                text: m,
            });
        }
    }
    out.push(Decoded {
        method: "rot13",
        text: rot(input, 13),
    });
    out.push(Decoded {
        method: "atbash",
        text: atbash(input),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrips_known_values() {
        assert_eq!(
            base64_decode("SGVsbG8sIHdvcmxkIQ==").unwrap(),
            b"Hello, world!"
        );
        assert_eq!(base64_decode("Zm9vYg").unwrap(), b"foob");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
        assert!(base64_decode("not base64!!").is_none());
    }

    #[test]
    fn base32_hex_binary() {
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert_eq!(hex_decode("666c61677b617d").unwrap(), b"flag{a}");
        assert_eq!(hex_decode("0x6869").unwrap(), b"hi");
        assert_eq!(
            binary_decode("01100110 01101100 01100001 01100111").unwrap(),
            b"flag"
        );
        assert!(hex_decode("xyz").is_none());
    }

    #[test]
    fn rot_atbash_url() {
        assert_eq!(rot("Uryyb", 13), "Hello");
        assert_eq!(rot(&rot("Hello", 5), 21), "Hello");
        assert_eq!(atbash("svool"), "hello");
        assert_eq!(url_decode("a%20b%3Dc").unwrap(), "a b=c");
        assert!(url_decode("plain").is_none());
        assert_eq!(url_decode("100%").unwrap(), "100%");
    }

    #[test]
    fn xor_brute_finds_the_key() {
        let plain = b"the flag is flag{xor_is_weak} and more text here";
        let enc: Vec<u8> = plain.iter().map(|b| b ^ 0x5a).collect();
        let best = xor_single_byte(&enc, 3);
        assert_eq!(best[0].0, 0x5a);
        assert!(best[0].2.starts_with("the flag"));
    }

    #[test]
    fn zero_width_text_powershell_and_morse_are_decoded() {
        let bits = "flag{zw}"
            .bytes()
            .flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1))
            .map(|x| if x == 1 { '\u{200c}' } else { '\u{200b}' });
        let hidden: String = format!("nothing to see{}here", bits.collect::<String>());
        assert!(has_zero_width(&hidden));
        assert!(
            zero_width_decode(&hidden).iter().any(|t| t == "flag{zw}"),
            "{:?}",
            zero_width_decode(&hidden)
        );
        assert!(zero_width_decode("plain text").is_empty());
        // "Write-Host hi" as UTF-16LE then base64
        let ps = "VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA=";
        assert_eq!(powershell_b64(ps).unwrap(), "Write-Host hi");
        assert!(powershell_b64("ZmxhZ3toaWRkZW59").is_none());
        let r = try_all(".... .. / - .... . .-. .");
        assert!(
            r.iter()
                .any(|d| d.method == "morse code" && d.text == "HI THERE")
        );
    }

    #[test]
    fn character_codes_in_code_or_lists_are_read() {
        let c = "char secret[] = {115, 51, 99, 114, 51, 116};";
        let runs = number_runs(c);
        assert_eq!(numbers_decode(&runs[0]).unwrap(), "s3cr3t");
        let h = number_runs("then 0x70 0x69 0x63 0x6f 0x43 end");
        assert_eq!(numbers_decode(&h[0]).unwrap(), "picoC");
        assert!(numbers_decode("1 2 3 4").is_none());
        assert!(number_runs("version 1 2 3").is_empty());
        assert!(numbers_decode("300 301 302 303").is_none());
    }

    #[test]
    fn two_kinds_of_space_spell_text() {
        let bits: String = "flag{spaces}".bytes().map(|b| format!("{b:08b}")).collect();
        let ws: String = bits
            .chars()
            .map(|c| if c == '0' { ' ' } else { '\u{2003}' })
            .collect();
        let r = whitespace_decode(&format!("{ws}\n"));
        assert!(r.iter().any(|t| t == "flag{spaces}"), "{r:?}");
        assert!(whitespace_decode("a normal sentence with spaces in it").is_empty());
        assert!(whitespace_decode("   \t  ").is_empty());
    }

    #[test]
    fn layers_are_peeled_one_after_another() {
        let inner = "flag{two_layers}";
        let b64 = "ZmxhZ3t0d29fbGF5ZXJzfQ==";
        let hexed: String = b64.bytes().map(|b| format!("{b:02x}")).collect();
        let d = deep(&hexed, 3);
        assert!(
            d.iter()
                .any(|l| l.text == inner && l.chain == vec!["hex", "base64"]),
            "{:?}",
            d.iter().map(|l| (&l.chain, &l.text)).collect::<Vec<_>>()
        );
        let bits: String = inner
            .bytes()
            .map(|b| format!("{b:08b}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(deep(&bits, 3).iter().any(|l| l.text == inner));
        assert!(deep("hello", 3).is_empty());
    }

    #[test]
    fn try_all_reports_only_readable_results() {
        let r = try_all("ZmxhZ3toaWRkZW59");
        assert!(
            r.iter()
                .any(|d| d.method == "base64" && d.text == "flag{hidden}")
        );
        assert!(!r.iter().any(|d| d.method == "hex"));
    }
}
