//! The terminal inside Practice: a small set of commands that work on the files of one problem.
//! It is not a shell: it runs only these commands, only on files in that problem's folder.

use crate::practice_methods as methods;
use crate::{audio, classic, decode, media, pngfix, triage};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const COMMANDS: &str = "\
  Look:     ls   cat FILE   identify FILE   strings FILE   strings16 FILE   hex FILE
  Decode:   from base64|base32|hex|binary|url|rot13|atbash|zerowidth|spaces FILE
            decode FILE (tries the usual ones)   reverse FILE   numbers FILE
  Break:    caesar FILE   xor FILE [KEY]   vigenere FILE KEY   rail FILE RAILS
  Extract:  unzip FILE   png FILE   lsb FILE   media FILE   tones FILE   carve FILE
  Measure:  freq FILE   keylen FILE   vkey FILE LENGTH   entropy FILE   pairs FILE
            crib FILE FILE WORD   vote FILE FILE FILE
  Numbers:  gcd FILE   rsa FILE PRIME   cuberoot FILE   common FILE   wiener FILE
  Patterns: repeats FILE
  Words:    what WORD    explains a word, for example: what hex
  Tools:    tool NAME FILE (in the tool lessons)
  Write:    echo TEXT > name
  Save the result of any command to a new file by adding:  > name";

const SHOWN: usize = 6000;

/// What a command printed, and whether it worked.
pub struct Outcome {
    pub text: String,
    pub ok: bool,
}

fn done(text: impl Into<String>) -> Outcome {
    Outcome {
        text: text.into(),
        ok: true,
    }
}

fn fail(text: impl Into<String>) -> Outcome {
    Outcome {
        text: text.into(),
        ok: false,
    }
}

fn file_in(dir: &Path, name: &str) -> Result<PathBuf, String> {
    if name.is_empty() || name.contains(['/', '\\', ':']) || name.starts_with('.') {
        return Err(format!("Use a file name from this folder, not '{name}'."));
    }
    Ok(dir.join(name))
}

fn save_as(dir: &Path, name: &str, data: &[u8]) -> Outcome {
    match file_in(dir, name) {
        Ok(p) if std::fs::write(&p, data).is_ok() => {
            done(format!("Saved {} bytes to {name}", data.len()))
        }
        _ => fail(format!("Cannot save to '{name}'.")),
    }
}

fn printable_runs(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for run in bytes
        .split(|b| !(0x20..0x7f).contains(b))
        .filter(|r| r.len() >= 4)
    {
        out.extend_from_slice(run);
        out.push(b'\n');
    }
    out
}

/// Text stored as 16-bit characters: a letter, a zero, a letter, a zero.
fn wide_runs(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut run = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if (0x20..0x7f).contains(&bytes[i]) && bytes.get(i + 1) == Some(&0) {
            run.push(bytes[i]);
            i += 2;
            continue;
        }
        if run.len() >= 4 {
            out.extend_from_slice(&run);
            out.push(b'\n');
        }
        run.clear();
        i += 1;
    }
    if run.len() >= 4 {
        out.extend_from_slice(&run);
        out.push(b'\n');
    }
    out
}

fn hex_dump(bytes: &[u8]) -> Vec<u8> {
    let mut out = String::new();
    for (i, line) in bytes.chunks(16).take(64).enumerate() {
        let hex: Vec<String> = line.iter().map(|b| format!("{b:02x}")).collect();
        let text: String = line
            .iter()
            .map(|b| {
                if (0x20..0x7f).contains(b) {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        out += &format!("{:06x}  {:<47}  {text}\n", i * 16, hex.join(" "));
    }
    out.into_bytes()
}

/// The longest list of numbers in a text, as bytes.
fn numbers(text: &str) -> Option<Vec<u8>> {
    let run = decode::number_runs(text)
        .into_iter()
        .max_by_key(String::len)?;
    run.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|t| !t.is_empty())
        .map(|t| {
            match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                Some(h) => u8::from_str_radix(h, 16),
                None => t.parse(),
            }
            .ok()
        })
        .collect()
}

fn rail_decode(s: &str, rails: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if rails < 2 || rails > chars.len() {
        return s.to_string();
    }
    let cycle = 2 * (rails - 1);
    let row = |i: usize| (i % cycle).min(cycle - i % cycle);
    // The order in which the positions were written out.
    let mut order: Vec<usize> = (0..chars.len()).collect();
    order.sort_by_key(|i| (row(*i), *i));
    let mut plain = vec![' '; chars.len()];
    for (c, i) in chars.iter().zip(order) {
        plain[i] = *c;
    }
    plain.into_iter().collect()
}

/// Every one-byte key: first any result shaped like a flag, then the most readable ones.
fn every_key(data: &[u8]) -> Vec<u8> {
    let tried = decode::xor_single_byte(data, 256);
    let shaped = |t: &str| {
        t.find('{').is_some_and(|i| {
            t[i..].contains('}') && t[..i].ends_with(|c: char| c.is_ascii_alphanumeric())
        })
    };
    tried
        .iter()
        .filter(|(_, _, t)| shaped(t))
        .take(8)
        .chain(tried.iter().take(3))
        .map(|(k, _, t)| format!("key 0x{k:02x}: {t}\n"))
        .collect::<String>()
        .into_bytes()
}

fn from(kind: &str, data: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(data);
    let t = text.trim();
    let joined = |v: Vec<String>| (!v.is_empty()).then(|| v.join("\n").into_bytes());
    match kind {
        "base64" => decode::base64_decode(t),
        "base32" => decode::base32_decode(t),
        "hex" => decode::hex_decode(t),
        "binary" => decode::binary_decode(t),
        "url" => decode::url_decode(t).map(String::into_bytes),
        "rot13" => Some(decode::rot(t, 13).into_bytes()),
        "atbash" => Some(decode::atbash(t).into_bytes()),
        "zerowidth" => joined(decode::zero_width_decode(t)),
        // The spaces are the message here, so nothing is trimmed.
        "spaces" => joined(decode::whitespace_decode(&text)),
        _ => None,
    }
}

fn unzip(dir: &Path, data: &[u8]) -> Outcome {
    let mut names = Vec::new();
    let mut at = 0;
    while let Some(i) = data[at..].windows(4).position(|w| w == b"PK\x03\x04") {
        let h = at + i;
        if h + 30 > data.len() || names.len() >= 20 {
            break;
        }
        let le16 = |o: usize| u16::from_le_bytes([data[h + o], data[h + o + 1]]) as usize;
        let le32 = |o: usize| {
            u32::from_le_bytes([
                data[h + o],
                data[h + o + 1],
                data[h + o + 2],
                data[h + o + 3],
            ]) as usize
        };
        let (method, size, name_len, extra) = (le16(8), le32(18), le16(26), le16(28));
        let start = h + 30 + name_len + extra;
        let end = start.saturating_add(size);
        if end > data.len() {
            break;
        }
        let full = String::from_utf8_lossy(&data[h + 30..h + 30 + name_len]).into_owned();
        let name = full
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("file")
            .to_string();
        let body = match method {
            0 => Some(data[start..end].to_vec()),
            8 => {
                let mut v = Vec::new();
                flate2::read::DeflateDecoder::new(&data[start..end])
                    .take(1 << 22)
                    .read_to_end(&mut v)
                    .ok()
                    .map(|_| v)
            }
            _ => None,
        };
        if let (Some(body), Ok(path)) = (body, file_in(dir, &name))
            && std::fs::write(path, body).is_ok()
        {
            names.push(name);
        }
        at = end.max(h + 4);
    }
    if names.is_empty() {
        return fail("No ZIP archive found in that file.");
    }
    done(format!("Extracted: {}", names.join(", ")))
}

/// The message in the lowest bit of the first colour of each pixel of an 8-bit PNG.
fn png_lsb(data: &[u8]) -> Option<Vec<u8>> {
    Some(
        png_first_channel(data)?
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| c.iter().fold(0, |n, v| (n << 1) | (v & 1)))
            .take_while(|b| *b != 0)
            .collect(),
    )
}

/// The first colour channel of every pixel.
fn png_first_channel(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 33 || !data.starts_with(b"\x89PNG") || data[24] != 8 {
        return None;
    }
    let be =
        |o: usize| u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) as usize;
    let (w, h) = (be(16), be(20));
    let bpp = match data[25] {
        0 => 1,
        2 => 3,
        6 => 4,
        _ => return None,
    };
    if w == 0 || h == 0 || w.saturating_mul(h) > 1 << 22 {
        return None;
    }
    let mut packed = Vec::new();
    let mut at = 8;
    while at + 12 <= data.len() {
        let n = be(at);
        if n > data.len() - at - 12 {
            break;
        }
        if &data[at + 4..at + 8] == b"IDAT" {
            packed.extend_from_slice(&data[at + 8..at + 8 + n]);
        }
        at += 12 + n;
    }
    let mut raw = Vec::new();
    flate2::read::ZlibDecoder::new(&packed[..])
        .take(1 << 25)
        .read_to_end(&mut raw)
        .ok()?;
    let stride = w * bpp;
    let mut prev = vec![0u8; stride];
    let mut values = Vec::new();
    for line in raw.chunks_exact(stride + 1).take(h) {
        let mut row = line[1..].to_vec();
        for i in 0..stride {
            let a = if i >= bpp { row[i - bpp] as i32 } else { 0 };
            let b = prev[i] as i32;
            let c = if i >= bpp { prev[i - bpp] as i32 } else { 0 };
            let add = match line[0] {
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => {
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
                _ => 0,
            };
            row[i] = row[i].wrapping_add(add as u8);
        }
        values.extend(row.chunks(bpp).map(|p| p[0]));
        prev = row;
    }
    Some(values)
}

/// Run one line typed in the practice terminal.
pub fn run(dir: &Path, line: &str) -> Outcome {
    let (line, save) = match line.rsplit_once('>') {
        Some((l, s)) => (l, Some(s.trim())),
        None => (line, None),
    };
    let words: Vec<&str> = line.split_whitespace().collect();
    let Some(&verb) = words.first() else {
        return fail("Type a command, or 'commands' for the list.");
    };
    if verb == "ls" {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .map(|e| {
                        let size = e.metadata().map_or(0, |m| m.len());
                        format!("{:<24} {size} bytes", e.file_name().to_string_lossy())
                    })
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        return done(names.join("\n"));
    }
    if verb == "echo" {
        let text = words[1..].join(" ");
        return match save {
            Some(to) => save_as(dir, to, text.as_bytes()),
            None => done(text),
        };
    }
    if verb == "what" {
        return done(crate::practice_words::explain(words.get(1).copied()));
    }
    let file_at = if verb == "from" { 2 } else { 1 };
    let Some(name) = words.get(file_at) else {
        return fail("Which file? Type 'ls' to see them.");
    };
    let data = match file_in(dir, name).and_then(|p| {
        std::fs::read(p).map_err(|_| format!("No file called '{name}' here. Type 'ls'."))
    }) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let arg = words.get(file_at + 1).copied();
    let text = || String::from_utf8_lossy(&data).into_owned();
    // Commands that read more than one file.
    let read = |n: &str| {
        file_in(dir, n)
            .and_then(|p| std::fs::read(p).map_err(|_| format!("No file called '{n}' here.")))
    };
    let out: Vec<u8> = match verb {
        "crib" => {
            let Some(other) = words.get(2) else {
                return fail("Type: crib FILE FILE WORD");
            };
            // The word may have spaces in it, and may be given in quotes.
            let word = line.splitn(4, ' ').nth(3).unwrap_or("").trim_matches('"');
            match read(other) {
                Ok(second) => methods::crib(&data, &second, word.as_bytes()).into_bytes(),
                Err(e) => return fail(e),
            }
        }
        "vote" => {
            let mut readings = vec![data.clone()];
            for n in &words[2..] {
                match read(n) {
                    Ok(d) => readings.push(d),
                    Err(e) => return fail(e),
                }
            }
            methods::vote(&readings).into_bytes()
        }
        "freq" => methods::freq(&data).into_bytes(),
        "repeats" => methods::repeats(&data).into_bytes(),
        "common" => methods::common(&data).into_bytes(),
        "wiener" => methods::wiener(&data).into_bytes(),
        "keylen" => methods::keylen(&data).into_bytes(),
        "vkey" => methods::vkey(&data, arg.and_then(|a| a.parse().ok()).unwrap_or(0)).into_bytes(),
        "gcd" => methods::gcd_of(&data).into_bytes(),
        "rsa" => methods::rsa(&data, arg.unwrap_or("")).into_bytes(),
        "cuberoot" => methods::cuberoot(&data).into_bytes(),
        "entropy" => methods::entropy(&data).into_bytes(),
        "pairs" => match png_first_channel(&data) {
            Some(values) => methods::pairs(&values).into_bytes(),
            None => return fail("pairs reads PNG pictures."),
        },
        "carve" => {
            let mut found = String::new();
            for (i, (at, ext, bytes)) in methods::carve(&data).into_iter().enumerate() {
                let to = format!("carved-{}.{ext}", i + 1);
                if let Err(e) = std::fs::write(dir.join(&to), bytes) {
                    return fail(e.to_string());
                }
                found += &format!(
                    "offset {at}: a {ext} file of {} bytes, saved as {to}\n",
                    bytes.len()
                );
            }
            if found.is_empty() {
                return fail("No PNG or ZIP found inside.");
            }
            found.into_bytes()
        }
        "cat" => data.clone(),
        "strings" => printable_runs(&data),
        "strings16" => wide_runs(&data),
        "hex" => hex_dump(&data),
        "identify" => match triage::triage(&data, name, triage::DEFAULT_FLAG_PATTERN) {
            // The first checks would print the answer; only say what the file is.
            Ok(r) => {
                let mut s = format!("{name}: {}\n", r.kind.label());
                if let Some(end) = crate::pngfix::check(&data).problems.first()
                    && data.starts_with(b"\x89PNG")
                {
                    s += &format!("Note: {end}\n");
                }
                s.into_bytes()
            }
            Err(e) => return fail(e.to_string()),
        },
        "from" => match from(words[1], &data) {
            Some(v) => v,
            None => return fail(format!("That does not read as {}.", words[1])),
        },
        "decode" => decode::try_all(text().trim())
            .iter()
            .map(|d| format!("[{}] {}\n", d.method, d.text))
            .collect::<String>()
            .into_bytes(),
        "reverse" => {
            let mut v = data.clone();
            while v.last() == Some(&b'\n') {
                v.pop();
            }
            v.reverse();
            v
        }
        "numbers" => match numbers(&text()) {
            Some(v) => v,
            None => return fail("No list of numbers in that file."),
        },
        "caesar" => (1..26u8)
            .map(|k| format!("{k:>2}: {}\n", classic::shift_text(text().trim(), k)))
            .collect::<String>()
            .into_bytes(),
        "xor" => match arg {
            Some(key) => {
                let key = match key.strip_prefix("0x") {
                    Some(h) => match u8::from_str_radix(h, 16) {
                        Ok(b) => vec![b],
                        Err(_) => return fail("A key that starts with 0x is one byte, like 0x5a."),
                    },
                    None => key.as_bytes().to_vec(),
                };
                data.iter()
                    .zip(key.iter().cycle())
                    .map(|(a, b)| a ^ b)
                    .collect()
            }
            None => every_key(&data),
        },
        "vigenere" => match arg {
            Some(key) if key.bytes().all(|b| b.is_ascii_alphabetic()) => {
                let shifts: Vec<u8> = key.bytes().map(|b| b.to_ascii_lowercase() - b'a').collect();
                classic::vigenere_decrypt(&text(), &shifts).into_bytes()
            }
            _ => return fail("Give the key word, for example: vigenere note.txt lemon"),
        },
        "rail" => match arg.and_then(|a| a.parse().ok()) {
            Some(n) => rail_decode(text().trim(), n).into_bytes(),
            None => return fail("Give the number of rails, for example: rail note.txt 3"),
        },
        "unzip" => return unzip(dir, &data),
        "png" => {
            let mut s = pngfix::render(&pngfix::check(&data));
            if let Some(r) = pngfix::repair(&data)
                && r.bytes.len() >= 24
            {
                let be = |o: usize| {
                    u32::from_be_bytes([r.bytes[o], r.bytes[o + 1], r.bytes[o + 2], r.bytes[o + 3]])
                };
                s += &format!(
                    "\nRepaired copy saved as fixed.png, size {} x {}.\n",
                    be(16),
                    be(20)
                );
                let _ = std::fs::write(dir.join("fixed.png"), &r.bytes);
            }
            s.into_bytes()
        }
        "lsb" => match png_lsb(&data) {
            Some(v) => v,
            None => return fail("This reads 8-bit PNG pictures only."),
        },
        "media" => media::explore(&data).into_bytes(),
        "tones" => match audio::parse_wav(&data) {
            Ok(w) => audio::render(name, &w).into_bytes(),
            Err(e) => return fail(e.to_string()),
        },
        _ => {
            return fail(format!(
                "Unknown command '{verb}'. Type 'commands' for the list."
            ));
        }
    };
    if let Some(to) = save {
        return save_as(dir, to, &out);
    }
    done(
        String::from_utf8_lossy(&out)
            .chars()
            .filter(|c| *c == '\n' || !c.is_control())
            .take(SHOWN)
            .collect::<String>(),
    )
}
