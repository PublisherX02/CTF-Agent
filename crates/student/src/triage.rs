//! First look at a file: plain rules, no model, no external program.
//!
//! It reads the file once, reports what it can see (type, extra data after the end of the
//! image, other files embedded inside, flag-shaped text, encoded strings), and suggests
//! which catalogue tools to try next, with the reason.

use crate::decode;
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Zip,
    Gzip,
    Xz,
    Bzip2,
    Tar,
    Fs,
    SevenZip,
    Rar,
    Pdf,
    Elf,
    Pe,
    Pcap,
    Pcapng,
    Sqlite,
    Wav,
    Mp3,
    Mp4,
    OleDoc,
    Text,
    Unknown,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Png => "PNG image",
            Kind::Jpeg => "JPEG image",
            Kind::Gif => "GIF image",
            Kind::Bmp => "BMP image",
            Kind::Zip => "ZIP archive (also Office files and APKs)",
            Kind::Gzip => "gzip data",
            Kind::Xz => "xz archive",
            Kind::Bzip2 => "bzip2 archive",
            Kind::Tar => "tar archive",
            Kind::Fs => "file system image (ext, FAT or NTFS)",
            Kind::SevenZip => "7-Zip archive",
            Kind::Rar => "RAR archive",
            Kind::Pdf => "PDF document",
            Kind::Elf => "Linux program (ELF)",
            Kind::Pe => "Windows program (PE)",
            Kind::Pcap => "packet capture (pcap)",
            Kind::Pcapng => "packet capture (pcapng)",
            Kind::Sqlite => "SQLite database",
            Kind::Wav => "WAV audio",
            Kind::Mp3 => "MP3 audio",
            Kind::Mp4 => "MP4 / QuickTime video",
            Kind::OleDoc => "old Office document (OLE)",
            Kind::Text => "plain text",
            Kind::Unknown => "unknown binary data",
        }
    }
}

const MAGICS: &[(&[u8], Kind)] = &[
    (b"\x89PNG\r\n\x1a\n", Kind::Png),
    (b"\xff\xd8\xff", Kind::Jpeg),
    (b"GIF87a", Kind::Gif),
    (b"GIF89a", Kind::Gif),
    (b"PK\x03\x04", Kind::Zip),
    (b"\x1f\x8b\x08", Kind::Gzip),
    (b"\xfd7zXZ\x00", Kind::Xz),
    (b"7z\xbc\xaf\x27\x1c", Kind::SevenZip),
    (b"Rar!\x1a\x07", Kind::Rar),
    (b"%PDF-", Kind::Pdf),
    (b"\x7fELF", Kind::Elf),
    (b"\xd4\xc3\xb2\xa1", Kind::Pcap),
    (b"\xa1\xb2\xc3\xd4", Kind::Pcap),
    (b"\x0a\x0d\x0d\x0a", Kind::Pcapng),
    (b"SQLite format 3\0", Kind::Sqlite),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", Kind::OleDoc),
];

pub fn detect(b: &[u8]) -> Kind {
    for (m, k) in MAGICS {
        if b.starts_with(m) {
            return *k;
        }
    }
    if (b.len() > 1082 && b[1080] == 0x53 && b[1081] == 0xef)
        || (b.len() > 512 && &b[3..11] == b"NTFS    ")
        || (b.len() > 512
            && b[510] == 0x55
            && b[511] == 0xaa
            && (&b[54..57] == b"FAT" || &b[82..85] == b"FAT"))
    {
        return Kind::Fs;
    }
    if b.len() > 262 && &b[257..262] == b"ustar" {
        return Kind::Tar;
    }
    if b.len() > 4 && b.starts_with(b"BZh") && (b'1'..=b'9').contains(&b[3]) {
        return Kind::Bzip2;
    }
    if b.len() > 12 && &b[4..8] == b"ftyp" {
        return Kind::Mp4;
    }
    if b.starts_with(b"ID3")
        || (b.len() > 4 && b[0] == 0xff && (b[1] & 0xe0) == 0xe0 && (b[1] & 0x06) != 0)
    {
        return Kind::Mp3;
    }
    if b.starts_with(b"BM") && b.len() > 14 {
        return Kind::Bmp;
    }
    if b.starts_with(b"MZ") && b.len() > 64 {
        return Kind::Pe;
    }
    if b.starts_with(b"RIFF") && b.len() > 12 && &b[8..12] == b"WAVE" {
        return Kind::Wav;
    }
    if decode::printable_ratio(&b[..b.len().min(4096)]) > 0.95 {
        return Kind::Text;
    }
    Kind::Unknown
}

pub fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &x in b {
        counts[x as usize] += 1;
    }
    let n = b.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// End of the image data for PNG (after IEND) and JPEG (after the last FFD9). Anything after
/// that is extra data.
pub fn end_of_image(b: &[u8], kind: Kind) -> Option<usize> {
    match kind {
        Kind::Png => {
            let needle = b"IEND";
            let pos = b.windows(4).rposition(|w| w == needle)?;
            Some((pos + 4 + 4).min(b.len()))
        }
        Kind::Jpeg => {
            let pos = b.windows(2).rposition(|w| w == [0xff, 0xd9])?;
            Some(pos + 2)
        }
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct Embedded {
    pub offset: usize,
    pub kind: Kind,
}

/// Other file signatures found after the start.
pub fn embedded(b: &[u8]) -> Vec<Embedded> {
    let mut out = Vec::new();
    for (m, k) in MAGICS {
        if matches!(k, Kind::Pcap | Kind::Pcapng) {
            continue;
        }
        let mut from = 1usize;
        while from + m.len() <= b.len() {
            match b[from..].windows(m.len()).position(|w| w == *m) {
                Some(p) => {
                    out.push(Embedded {
                        offset: from + p,
                        kind: *k,
                    });
                    from += p + m.len();
                    if out.len() > 200 {
                        return out;
                    }
                }
                None => break,
            }
        }
    }
    out.sort_by_key(|e| e.offset);
    out
}

pub fn ascii_strings(b: &[u8], min: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &c) in b.iter().enumerate() {
        let p = (0x20..0x7f).contains(&c) || c == b'\t';
        match (p, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= min {
                    out.push((s, String::from_utf8_lossy(&b[s..i]).into_owned()));
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start
        && b.len() - s >= min
    {
        out.push((s, String::from_utf8_lossy(&b[s..]).into_owned()));
    }
    out
}

pub const DEFAULT_FLAG_PATTERN: &str = r"(?i)\b[a-z0-9_]{2,16}\{[\x20-\x7e&&[^{}]]{4,120}\}";

#[derive(Debug, Clone)]
pub struct Hit {
    pub offset: usize,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Decoding {
    pub offset: usize,
    pub source: String,
    /// The decoders applied, in order, joined with " then ".
    pub method: String,
    pub result: String,
    /// True when `result` is a flag-shaped string found in the decoded text.
    pub is_flag: bool,
}

#[derive(Debug, Clone)]
pub struct Suggestion {
    pub tool_id: &'static str,
    pub reason: String,
}

#[derive(Debug)]
pub struct Report {
    pub size: usize,
    pub kind: Kind,
    pub entropy: f64,
    pub trailing: Option<(usize, usize)>,
    pub embedded: Vec<Embedded>,
    pub flags: Vec<Hit>,
    pub decodings: Vec<Decoding>,
    pub suggestions: Vec<Suggestion>,
}

/// Words that usually start a flag.
const FLAG_WORDS: &[&str] = &[
    "flag",
    "ctf",
    "htb",
    "thm",
    "pico",
    "picoctf",
    "csaw",
    "securinets",
    "key",
    "secret",
    "learn",
];

/// Flag-shaped text that says in its own words that it is not the real flag (a stand-in left in
/// a handout's source, a sample, a template).
pub fn looks_placeholder(m: &str) -> bool {
    let l = m.to_ascii_lowercase();
    // Stand-ins written into source code: {????}, {...}, {1234}.
    if let Some(inner) = m.split_once('{').and_then(|(_, r)| r.strip_suffix('}'))
        && (inner == "1234" || inner.chars().all(|c| "?.*".contains(c)))
    {
        return true;
    }
    [
        "placeholder",
        "fake_flag",
        "not_the_flag",
        "not_real",
        "for_real_flag",
        "your_flag",
        "yourflag",
        "example_flag",
        "test_flag",
        "dummy",
        "redacted",
        "xxxx",
        "flag{...}",
        "flag{flag}",
    ]
    .iter()
    .any(|w| l.contains(w))
}

pub fn known_prefix(m: &str) -> bool {
    let l = m.to_ascii_lowercase();
    FLAG_WORDS.iter().any(|w| l.starts_with(w))
}

fn looks_encoded(s: &str) -> bool {
    s.len() >= 12
        && s.len() <= 100_000
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=_-".contains(&c))
}

/// Decode `tok` up to three layers deep and keep what shows a flag or readable text.
fn push_layers(out: &mut Vec<Decoding>, flag_re: &Regex, offset: usize, tok: &str) {
    for d in decode::deep(tok, 3) {
        let method = d.chain.join(" then ");
        let found = flag_re.find(&d.text).map(|m| m.as_str().to_string());
        let readable = d.text.len() >= 8 && decode::printable_ratio(d.text.as_bytes()) > 0.97;
        if found.is_none() && !readable {
            continue;
        }
        let is_flag = found.is_some();
        let result = found.unwrap_or_else(|| d.text.chars().take(200).collect());
        if out.iter().any(|o| o.method == method && o.result == result) {
            continue;
        }
        out.push(Decoding {
            offset,
            source: tok.chars().take(60).collect(),
            method,
            result,
            is_flag,
        });
    }
}

pub fn triage(bytes: &[u8], file_name: &str, flag_pattern: &str) -> Result<Report, regex::Error> {
    let flag_re = Regex::new(flag_pattern)?;
    let kind = detect(bytes);
    let ent = entropy(bytes);
    let trailing = end_of_image(bytes, kind)
        .filter(|&e| e < bytes.len())
        .map(|e| (e, bytes.len() - e));
    let mut emb = embedded(bytes);
    // Signatures right inside the declared image are noise; keep those after the start only.
    emb.retain(|e| e.offset > 0);

    let strings = ascii_strings(bytes, 6);
    let mut flags = Vec::new();
    let mut decodings: Vec<Decoding> = Vec::new();
    let mut tokens_tried = 0usize;
    for (off, s) in &strings {
        for m in flag_re.find_iter(s) {
            flags.push(Hit {
                offset: off + m.start(),
                text: m.as_str().to_string(),
            });
        }
        for run in decode::number_runs(s) {
            if let Some(text) = decode::numbers_decode(&run) {
                let found = flag_re.find(&text).map(|m| m.as_str().to_string());
                let is_flag = found.is_some();
                decodings.push(Decoding {
                    offset: *off,
                    source: run.chars().take(60).collect(),
                    method: "ascii numbers".to_string(),
                    result: found.unwrap_or(text),
                    is_flag,
                });
            }
        }
        for tok in s.split(|c: char| c.is_whitespace() || ",;:\"'()[]<>".contains(c)) {
            if !looks_encoded(tok) {
                continue;
            }
            if tokens_tried >= 3000 {
                continue;
            }
            tokens_tried += 1;
            push_layers(&mut decodings, &flag_re, *off, tok);
        }
        // rot13 / atbash only count if they reveal a flag-shaped string.
        for (name, t) in [("rot13", decode::rot(s, 13)), ("atbash", decode::atbash(s))] {
            // The default pattern matches any NAME{...} shape, so a rotated string would match
            // too. Count it only if the result starts with a well-known flag word and the
            // original did not.
            if let Some(m) = flag_re.find_iter(&t).find(|m| known_prefix(m.as_str())) {
                if flag_re.find_iter(s).any(|o| known_prefix(o.as_str())) {
                    continue;
                }
                let method: &'static str = if name == "rot13" { "rot13" } else { "atbash" };
                decodings.push(Decoding {
                    offset: *off,
                    source: s.chars().take(60).collect(),
                    method: method.to_string(),
                    result: m.as_str().to_string(),
                    is_flag: true,
                });
            }
        }
        if flags.len() > 50 && decodings.len() > 50 {
            break;
        }
    }
    // A whole text file may be one encoded block wrapped over many lines.
    if kind == Kind::Text && bytes.len() <= 2_000_000 {
        let stripped: String = String::from_utf8_lossy(bytes)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if looks_encoded(&stripped) && !strings.iter().any(|(_, s)| s.trim() == stripped) {
            push_layers(&mut decodings, &flag_re, 0, &stripped);
        }
    }
    flags.truncate(50);
    decodings.truncate(50);

    let mut sug: Vec<Suggestion> = Vec::new();
    let mut add = |tool_id: &'static str, reason: &str| {
        if !sug.iter().any(|s| s.tool_id == tool_id) {
            sug.push(Suggestion {
                tool_id,
                reason: reason.to_string(),
            });
        }
    };
    let lname = file_name.to_ascii_lowercase();
    match kind {
        Kind::Png => {
            add(
                "pngcheck",
                "checks every chunk and reports data after the image end",
            );
            add("zsteg", "tries the usual ways of hiding text in PNG pixels");
            add("exiftool", "reads metadata such as comments and author");
        }
        Kind::Jpeg => {
            add("exiftool", "reads metadata and comments");
            add(
                "steghide_info",
                "asks whether steghide data is hidden in it",
            );
        }
        Kind::Bmp | Kind::Gif => add(
            "zsteg",
            "tries the usual pixel-hiding methods (BMP; PNG is the best fit)",
        ),
        Kind::Wav => add("steghide_info", "steghide can hide data in WAV audio"),
        Kind::Zip => {
            add(
                "unzip_list",
                "lists the archive contents; Office files and APKs are ZIPs too",
            );
            add("binwalk", "finds nested or appended files");
        }
        Kind::OleDoc => add("olevba", "extracts macros from old Office documents"),
        Kind::Elf => {
            add(
                "checksec",
                "shows which protections the program was built with",
            );
            add("readelf", "shows headers, sections and symbols");
            add("rizin_functions", "lists the functions it contains");
            add("objdump", "shows the assembly");
            add("ropgadget", "finds gadgets if this is a pwn challenge");
        }
        Kind::Pe => {
            add("rizin_functions", "lists the functions it contains");
            add("objdump", "shows the assembly");
        }
        Kind::Pcap | Kind::Pcapng => add(
            "tshark_summary",
            "summarises the capture: protocols, conversations, requests",
        ),
        Kind::Sqlite => add("strings", "database values are often readable as text"),
        Kind::Pdf => add("binwalk", "finds streams or files hidden inside the PDF"),
        _ => {}
    }
    if trailing.is_some() {
        add("binwalk", "there is extra data after the end of the image");
    }
    if emb.iter().any(|e| {
        matches!(
            e.kind,
            Kind::Zip
                | Kind::Png
                | Kind::Jpeg
                | Kind::Gzip
                | Kind::SevenZip
                | Kind::Rar
                | Kind::Pdf
                | Kind::Elf
        )
    }) {
        add("binwalk", "other file signatures appear inside this file");
    }
    if kind == Kind::Unknown && ent > 7.5 {
        add(
            "binwalk",
            "very high randomness: compressed or encrypted data may be packed inside",
        );
        add(
            "xortool",
            "random-looking data is sometimes just repeating-key XOR",
        );
    }
    if kind == Kind::Unknown
        && (lname.contains("mem")
            || lname.contains("dump")
            || lname.contains("vmem")
            || bytes.len() > 64 << 20)
    {
        add("vol3", "the name or size suggests a memory dump");
    }
    if kind == Kind::Unknown
        && bytes.len() > 1 << 20
        && bytes.len() >= 512
        && bytes[510] == 0x55
        && bytes[511] == 0xaa
    {
        add("mmls", "a boot sector signature suggests a disk image");
        add(
            "fls",
            "lists files, including deleted ones, once you know the partition start",
        );
    }
    add("exiftool", "metadata is worth a look on any file");
    add("strings", "readable text often holds hints or the flag");
    add("xxd", "shows the raw bytes if the type above looks wrong");

    Ok(Report {
        size: bytes.len(),
        kind,
        entropy: ent,
        trailing,
        embedded: emb,
        flags,
        decodings,
        suggestions: sug,
    })
}

pub fn render(r: &Report) -> String {
    let mut s = String::new();
    s += &format!(
        "Type: {}   Size: {} bytes   Randomness: {:.2} of 8.00\n",
        r.kind.label(),
        r.size,
        r.entropy
    );
    if r.entropy > 7.5 {
        s += "  (very high: the data is compressed or encrypted)\n";
    }
    if let Some((off, len)) = r.trailing {
        s += &format!(
            "Extra data: {len} bytes after the end of the image, starting at offset {off}\n"
        );
    }
    if !r.embedded.is_empty() {
        s += "Other file signatures inside this file:\n";
        for e in r.embedded.iter().take(20) {
            s += &format!("  offset {:>8}  {}\n", e.offset, e.kind.label());
        }
    }
    if r.flags.is_empty() {
        s += "Flag-shaped text: none found as plain text\n";
    } else {
        s += "Flag-shaped text:\n";
        for h in &r.flags {
            s += &format!("  offset {:>8}  {}\n", h.offset, h.text);
        }
    }
    if !r.decodings.is_empty() {
        s += "Encoded strings that decode to readable text:\n";
        for d in r.decodings.iter().take(15) {
            s += &format!(
                "  offset {:>8}  {} of \"{}\" gives \"{}\"\n",
                d.offset, d.method, d.source, d.result
            );
        }
    }
    s += "Suggested next steps:\n";
    for (i, g) in r.suggestions.iter().enumerate() {
        s += &format!("  {}. {} ({})\n", i + 1, g.tool_id, g.reason);
    }
    s
}

#[cfg(test)]
mod tests {
    #[test]
    fn stand_in_flags_are_recognised() {
        assert!(super::looks_placeholder(
            "flag{secret_placeholder_flag_decrypt_for_real_flag}"
        ));
        assert!(!super::looks_placeholder("flag{sti11_us3_da_x0r}"));
    }

    use super::*;
    use crate::catalogue::Catalogue;

    fn png_with_trailer(trailer: &[u8]) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n".to_vec();
        v.extend_from_slice(&[0, 0, 0, 13]);
        v.extend_from_slice(b"IHDR");
        v.extend_from_slice(&[0; 17]);
        v.extend_from_slice(&[0, 0, 0, 0]);
        v.extend_from_slice(b"IEND");
        v.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
        v.extend_from_slice(trailer);
        v
    }

    #[test]
    fn detects_common_types() {
        assert_eq!(detect(b"\x89PNG\r\n\x1a\nrest"), Kind::Png);
        assert_eq!(detect(b"\x7fELF\x02\x01"), Kind::Elf);
        assert_eq!(detect(b"PK\x03\x04abc"), Kind::Zip);
        assert_eq!(detect(b"hello world, this is text"), Kind::Text);
        assert_eq!(detect(&[0x00, 0xff, 0x13, 0x80, 0x01, 0x02]), Kind::Unknown);
    }

    #[test]
    fn finds_data_after_a_png_and_a_flag_inside_it() {
        let img = png_with_trailer(b"secret note: CTF{trailing_data_found}");
        let r = triage(&img, "pic.png", DEFAULT_FLAG_PATTERN).unwrap();
        assert_eq!(r.kind, Kind::Png);
        let (off, len) = r.trailing.unwrap();
        assert_eq!(off, img.len() - 37);
        assert_eq!(len, 37);
        assert!(r.flags.iter().any(|h| h.text == "CTF{trailing_data_found}"));
        assert!(
            r.suggestions
                .iter()
                .any(|s| s.tool_id == "binwalk" && s.reason.contains("extra data"))
        );
    }

    #[test]
    fn finds_an_embedded_zip_and_suggests_binwalk() {
        let mut data = png_with_trailer(b"");
        data.extend_from_slice(b"PK\x03\x04 hidden archive here");
        let r = triage(&data, "x.png", DEFAULT_FLAG_PATTERN).unwrap();
        assert!(r.embedded.iter().any(|e| e.kind == Kind::Zip));
        assert!(r.suggestions.iter().any(|s| s.tool_id == "binwalk"));
    }

    #[test]
    fn decodes_a_base64_flag_hidden_in_text() {
        let r = triage(
            b"note: ZmxhZ3toaWRkZW5fYjY0fQ== end",
            "n.txt",
            DEFAULT_FLAG_PATTERN,
        )
        .unwrap();
        assert!(
            r.decodings
                .iter()
                .any(|d| d.method == "base64" && d.result.contains("flag{hidden_b64}"))
        );
    }

    #[test]
    fn rot13_only_reported_when_it_reveals_a_flag() {
        let r = triage(
            b"synt{ebg13_jbexf} and some other words",
            "n.txt",
            DEFAULT_FLAG_PATTERN,
        )
        .unwrap();
        assert!(
            r.decodings
                .iter()
                .any(|d| d.method == "rot13" && d.result == "flag{rot13_works}")
        );
        let q = triage(
            b"just some ordinary words in a sentence",
            "n.txt",
            DEFAULT_FLAG_PATTERN,
        )
        .unwrap();
        assert!(q.decodings.iter().all(|d| d.method != "rot13"));
    }

    #[test]
    fn random_data_gets_high_entropy_advice() {
        let mut x: u64 = 0x1234_5678_9abc_def1;
        let data: Vec<u8> = (0..20000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let r = triage(&data, "blob.bin", DEFAULT_FLAG_PATTERN).unwrap();
        assert!(r.entropy > 7.5);
        assert!(r.suggestions.iter().any(|s| s.tool_id == "xortool"));
    }

    #[test]
    fn bad_flag_pattern_is_an_error_not_a_panic() {
        assert!(triage(b"abc", "a", "(").is_err());
    }

    #[test]
    fn every_suggested_tool_exists_in_the_catalogue() {
        let cat = Catalogue::embedded().unwrap();
        let samples: Vec<(Vec<u8>, &str)> = vec![
            (png_with_trailer(b"x"), "a.png"),
            (b"\xff\xd8\xff\xe0 jpeg".to_vec(), "a.jpg"),
            (b"GIF89a....".to_vec(), "a.gif"),
            (b"RIFF\0\0\0\0WAVEfmt ".to_vec(), "a.wav"),
            (b"PK\x03\x04zip".to_vec(), "a.zip"),
            (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1doc".to_vec(), "a.doc"),
            (b"\x7fELF\x02\x01\x01".to_vec(), "prog"),
            (b"\xd4\xc3\xb2\xa1pcap".to_vec(), "a.pcap"),
            (b"SQLite format 3\0db".to_vec(), "a.db"),
            (b"%PDF-1.4 x".to_vec(), "a.pdf"),
            (vec![0u8, 255, 3, 4, 5], "memory.dump"),
        ];
        for (data, name) in samples {
            let r = triage(&data, name, DEFAULT_FLAG_PATTERN).unwrap();
            for s in &r.suggestions {
                assert!(
                    cat.get(s.tool_id).is_some(),
                    "suggested tool '{}' is not in the catalogue",
                    s.tool_id
                );
            }
        }
    }
}

#[cfg(test)]
mod rotation_tests {
    use super::*;

    #[test]
    fn rot13_and_atbash_do_not_repeat_noise_on_a_plain_flag() {
        let r = triage(
            b"here is flag{already_plain} ok",
            "n.txt",
            DEFAULT_FLAG_PATTERN,
        )
        .unwrap();
        assert!(
            r.decodings
                .iter()
                .all(|d| d.method != "rot13" && d.method != "atbash"),
            "{:?}",
            r.decodings
        );
    }

    #[test]
    fn atbash_is_reported_when_it_reveals_a_flag() {
        let r = triage(b"uozt{zgyzhs_dliph}", "n.txt", DEFAULT_FLAG_PATTERN).unwrap();
        assert!(
            r.decodings
                .iter()
                .any(|d| d.method == "atbash" && d.result == "flag{atbash_works}"),
            "{:?}",
            r.decodings
        );
    }
}
