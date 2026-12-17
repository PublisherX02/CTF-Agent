//! A reasoning loop without AI: a rule-driven search over what the tools find.
//!
//! It works like a person peeling layers. Look at a file, run the tools that fit its type,
//! read their output for flags and leads, and treat every new file or lead as the next
//! thing to look at. The "reasoning" is a fixed rule table plus a few output readers, so
//! it is predictable, and every step records why it was taken.
//!
//! Limits, on purpose: depth, number of files and number of steps are capped; each file is
//! looked at once (by content hash); a tool that is not installed is skipped and reported.
//! It solves layered challenges. It does not do creative reasoning, and the report says so
//! when it finds nothing.

use crate::builder::Answers;
use crate::session::{Session, find_in_path};
use crate::triage::{self, Kind, Report};
use anyhow::Result;
use regex::Regex;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Config {
    pub max_depth: usize,
    pub max_artifacts: usize,
    pub max_steps: usize,
    /// Files that get tools run on them (every file is still read and checked for flags).
    pub max_tool_files: usize,
    /// The search stops (and reports what it has) after this many seconds.
    pub max_seconds: u64,
    /// Allow starting the challenge programs themselves (under gdb, and with guessed inputs).
    /// Off by default: only for challenge files inside a VM or container.
    pub run_programs: bool,
    /// Look for an input that reaches a success message by symbolic execution (angr, through
    /// the fixed script wrapper). The program is emulated, not started.
    pub symbolic: bool,
    pub flag_pattern: String,
    /// Also run the slow tools (Ghidra decompile).
    pub deep: bool,
    /// Files larger than this are noted and skipped.
    pub max_file_bytes: u64,
    /// The search stops if the output folder grows past this (guards against archive bombs).
    pub max_out_bytes: u64,
    /// The kind of challenge, if the player says; otherwise it is read from the files.
    pub category: Option<crate::category::Category>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_depth: 12,
            max_artifacts: 3000,
            max_steps: 600,
            max_tool_files: 80,
            max_seconds: 480,
            run_programs: false,
            symbolic: false,
            flag_pattern: triage::DEFAULT_FLAG_PATTERN.into(),
            deep: false,
            max_file_bytes: 256 << 20,
            max_out_bytes: 5 << 30,
            category: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Step {
    pub artifact: String,
    pub tool: String,
    pub why: String,
    pub result: String,
}

#[derive(Debug, Clone)]
pub struct FlagFound {
    pub text: String,
    pub how: String,
    /// The path from the start file to the flag, in plain words, one entry per move.
    pub chain: Vec<String>,
    /// False when the text only has the shape of a flag (unknown prefix) and may be noise.
    pub likely: bool,
}

/// Something worth following that this offline tool cannot follow itself (a link, for example).
#[derive(Debug, Clone)]
pub struct Lead {
    /// "link" or "remote service": things this offline tool cannot follow.
    pub kind: &'static str,
    pub text: String,
    pub how: String,
    pub chain: Vec<String>,
}

/// The report as plain data, for the benchmark harness and other programs.
pub fn to_json(r: &AutoReport) -> serde_json::Value {
    serde_json::json!({
        "flags": r.flags.iter().map(|f| serde_json::json!({"text": f.text, "likely": f.likely, "how": f.how})).collect::<Vec<_>>(),
        "leads": r.leads.iter().map(|l| serde_json::json!({"kind": l.kind, "text": l.text})).collect::<Vec<_>>(),
        "notes": r.notes,
        "steps": r.steps.len(),
        "artifacts": r.artifacts_seen,
        "stopped": r.stopped,
    })
}

#[derive(Debug, Default)]
pub struct AutoReport {
    pub steps: Vec<Step>,
    pub flags: Vec<FlagFound>,
    pub leads: Vec<Lead>,
    /// Things worth a look that are not flags: tones heard, repairs made, files to open.
    pub notes: Vec<String>,
    pub artifacts_seen: usize,
    pub stopped: String,
}

pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub exit: i32,
}

/// How the loop runs tools. The real one wraps a [`Session`]; tests use a fake.
pub trait Runner {
    fn available(&self, tool_id: &str) -> bool;
    fn run(&mut self, tool_id: &str, answers: &Answers) -> Result<Output>;
    fn out_dir(&self) -> PathBuf;
}

pub struct SessionRunner<'a>(pub &'a mut Session);

impl Runner for SessionRunner<'_> {
    fn available(&self, tool_id: &str) -> bool {
        self.0
            .catalogue
            .get(tool_id)
            .is_some_and(|t| find_in_path(&t.binary).is_some())
    }

    fn run(&mut self, tool_id: &str, answers: &Answers) -> Result<Output> {
        let (inv, _) = self.0.plan(tool_id, answers)?;
        let r = self.0.run(&inv)?;
        Ok(Output {
            stdout: r.stdout,
            stderr: r.stderr,
            exit: r.exit_code,
        })
    }

    fn out_dir(&self) -> PathBuf {
        self.0.out()
    }
}

#[derive(Debug, Clone)]
struct Action {
    tool: &'static str,
    answers: Vec<(&'static str, String)>,
    why: String,
}

fn act(tool: &'static str, file: &Path, why: &str) -> Action {
    Action {
        tool,
        answers: vec![("file", file.to_string_lossy().into_owned())],
        why: why.to_string(),
    }
}

/// Pictures the search made itself (spectrograms, video frames). Their pixels are not evidence.
fn is_rendered(path: &Path) -> bool {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .is_some_and(|n| {
            n.starts_with("spectrogram") || n.starts_with("frame_") || n.starts_with("drawing_")
        })
}

/// The rule table: which tools to try on a file, given what triage saw.
/// PyInstaller puts a Python program and its interpreter into one file; the file holds a
/// recognisable marker.
fn is_pyinstaller(path: &Path) -> bool {
    use std::io::Read;
    let mut buf = Vec::new();
    if std::fs::File::open(path)
        .and_then(|f| f.take(64 << 20).read_to_end(&mut buf))
        .is_err()
    {
        return false;
    }
    let has = |needle: &[u8]| buf.windows(needle.len()).any(|w| w == needle);
    has(b"MEI\x0c\x0b\x0a\x0b\x0e") || has(b"pyi-runtime-tmpdir") || has(b"PyInstaller")
}

/// Text that holds an RSA public key, or a labelled modulus (n=..., "N": ...).
fn looks_rsa(head: &[u8]) -> bool {
    let t = String::from_utf8_lossy(head);
    if t.contains("BEGIN PUBLIC KEY") || t.contains("BEGIN RSA PUBLIC KEY") {
        return true;
    }
    Regex::new(r#"(?i)["']?\bn[0-9]?["']?\s*[:=]\s*["']?(0x[0-9a-f]{30,}|[0-9]{30,})"#)
        .map(|r| r.is_match(&t))
        .unwrap_or(false)
}

/// Text with a power-and-modulus puzzle (g**x mod p) or a mention of DES: worth the crypto helper.
fn looks_crypto_puzzle(head: &[u8]) -> bool {
    let t = String::from_utf8_lossy(head);
    let big = Regex::new(r"[0-9]{20,}")
        .map(|r| r.is_match(&t))
        .unwrap_or(false);
    (big && (t.contains("**") || t.contains("pow(") || t.contains("g=") || t.contains("g =")))
        || t.contains("DES.new")
        || t.contains("des.new")
}

fn plan_for(rep: &Report, path: &Path, cfg: &Config) -> Vec<Action> {
    let mut a = Vec::new();
    if is_rendered(path) {
        // A picture this program made from audio or video: only look for a code or text in it.
        a.push(act(
            "zbarimg",
            path,
            "picture made from audio/video: look for a QR code",
        ));
        a.push(act(
            "tesseract",
            path,
            "picture made from audio/video: look for written text",
        ));
        return a;
    }
    match rep.kind {
        Kind::Png => {
            a.push(act(
                "builtin_pngfix",
                path,
                "PNG: check the header and chunk checksums and repair a lowered height",
            ));
            a.push(act(
                "pngcheck",
                path,
                "PNG: check the chunks for damage or extra data",
            ));
            a.push(act(
                "zsteg",
                path,
                "PNG: try the usual pixel-hiding methods",
            ));
            a.push(act("exiftool", path, "image: read the metadata"));
            a.push(act("zbarimg", path, "image: it may contain a QR code"));
        }
        Kind::Jpeg => {
            a.push(act("exiftool", path, "JPEG: read the metadata"));
            let mut s = act(
                "steghide_extract",
                path,
                "JPEG: try steghide with an empty passphrase",
            );
            s.answers.push(("pass", String::new()));
            a.push(s);
            a.push(act("zbarimg", path, "image: it may contain a QR code"));
        }
        Kind::Gif | Kind::Bmp => a.push(act("zbarimg", path, "image: it may contain a QR code")),
        Kind::Zip => a.push(act(
            "unzip_extract",
            path,
            "ZIP: extract it to look at the files inside",
        )),
        Kind::Pdf => {
            a.push(act("pdftotext", path, "PDF: read the text"));
            a.push(act("pdfid", path, "PDF: count scripts and embedded files"));
        }
        Kind::OleDoc => a.push(act("olevba", path, "Office document: read the macros")),
        Kind::Sqlite => a.push(act("sqlite_dump", path, "database: read all of it")),
        Kind::Pcap | Kind::Pcapng => {
            a.push(act(
                "tcpflow",
                path,
                "capture: rebuild the TCP conversations",
            ));
            a.push(act(
                "tshark_summary",
                path,
                "capture: summarise the protocols",
            ));
            a.push(act(
                "tshark_dns_names",
                path,
                "capture: list every DNS name (data can hide in subdomains)",
            ));
            a.push(act(
                "tshark_icmp",
                path,
                "capture: list ping packets (data can hide in TTL or payload)",
            ));
            a.push(act(
                "tshark_http_objects",
                path,
                "capture: save the files that were sent over HTTP",
            ));
            a.push(act(
                "tshark_http_forms",
                path,
                "capture: read what was sent in POST requests",
            ));
        }
        Kind::Mp4 => {
            a.push(act("ffprobe", path, "video: read every stream and tag"));
            a.push(act("exiftool", path, "video: read the metadata"));
            a.push(act(
                "ffmpeg_audio_wav",
                path,
                "video: pull the sound out to listen for tones and Morse",
            ));
            a.push(act(
                "ffmpeg_frames",
                path,
                "video: save one picture per second (a flag can show in one frame)",
            ));
        }
        Kind::Mp3 => {
            a.push(act("ffprobe", path, "MP3: read every stream and tag"));
            a.push(act(
                "ffmpeg_audio_wav",
                path,
                "MP3: convert to WAV to listen for tones and Morse",
            ));
            a.push(act(
                "exiftool",
                path,
                "MP3: read the tags (title, comment, lyrics, link frames)",
            ));
            a.push(act(
                "strings",
                path,
                "MP3: read the plain text inside, where tags and links can hide",
            ));
            a.push(act("mediainfo", path, "MP3: read the technical details"));
            a.push(act(
                "sox_spectrogram",
                path,
                "MP3: draw the spectrogram (open the picture yourself)",
            ));
        }
        Kind::Wav => {
            a.push(act(
                "builtin_audio",
                path,
                "audio: listen for phone keypad tones and Morse",
            ));
            a.push(act("mediainfo", path, "audio: read the tags"));
            a.push(act(
                "sox_spectrogram",
                path,
                "audio: draw the spectrogram (open the picture yourself)",
            ));
            a.push(act(
                "sstv_decode",
                path,
                "audio: it may be a slow-scan TV picture; turn the sound back into a picture",
            ));
        }
        Kind::Gzip | Kind::Xz | Kind::Bzip2 | Kind::Tar | Kind::SevenZip | Kind::Rar => {
            a.push(act(
                "sevenzip_extract",
                path,
                "archive: unpack this layer (the result may be another archive)",
            ));
        }
        Kind::Fs => {
            a.push(act(
                "tsk_recover",
                path,
                "file system image: copy out every file, deleted ones too",
            ));
            a.push(act(
                "fls",
                path,
                "file system image: list the files, including deleted ones",
            ));
        }
        Kind::Text => {
            let head = std::fs::read(path)
                .map(|b| b[..b.len().min(2048)].to_vec())
                .unwrap_or_default();
            if crate::ihex::looks_like_ihex(&head) {
                a.push(act(
                    "builtin_ihex",
                    path,
                    "Intel HEX text: convert the firmware to a binary file",
                ));
            }
            if crate::grid::parse(&String::from_utf8_lossy(&head)).is_some() {
                a.push(act(
                    "builtin_grid",
                    path,
                    "0/1 text, or one whole number per line, as a square: draw it as a picture (it may be a QR code)",
                ));
            }
            if crate::circ::looks_like_circ(&head) {
                a.push(act(
                    "builtin_circ",
                    path,
                    "Logisim circuit: find the input settings that light every LED",
                ));
            }
            if looks_rsa(&head) {
                a.push(act(
                    "script_rsa",
                    path,
                    "RSA key or numbers: try small exponent, broadcast, shared prime and close-prime attacks",
                ));
            }
            if looks_crypto_puzzle(&head) {
                a.push(act(
                    "script_crypto",
                    path,
                    "power-and-modulus puzzle or DES: try a discrete logarithm, the weak DES keys and repeated AES blocks",
                ));
            }
            a.push(act(
                "builtin_classic",
                path,
                "text: try Caesar, Vigenere, rail fence, reversal and XOR with a known flag start",
            ));
            a.push(act(
                "builtin_bytepipe",
                path,
                "text: try chains of byte steps (hexdump, hex, base64, Ascii85, bit or byte reversal, XOR)",
            ));
        }
        Kind::Elf | Kind::Pe => {
            a.push(act(
                "builtin_binscan",
                path,
                "program: look for crypto constants and a flag hidden under a simple XOR, add or rotate",
            ));
            a.push(act(
                "diec",
                path,
                "program: identify the compiler, language and any packer",
            ));
            a.push(act(
                "upx_test",
                path,
                "program: check whether it is packed with UPX",
            ));
            if is_pyinstaller(path) {
                a.push(act(
                    "pyinstxtractor",
                    path,
                    "program: it is a Python script packed with PyInstaller; take it apart",
                ));
            }
            a.push(act(
                "rizin_info",
                path,
                "program: read the strings it contains",
            ));
            let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            if cfg.deep || (rep.kind == Kind::Elf && size <= 1 << 20) {
                a.push(act(
                    "ghidra_decompile",
                    path,
                    "program: decompile it and read what it compares your input with",
                ));
            }
            if cfg.deep || (rep.kind == Kind::Elf && size <= 1 << 20) {
                a.push(act(
                    "capa",
                    path,
                    "program: list what it can do (XOR loops, known ciphers, string comparison)",
                ));
            }
            if cfg.symbolic && matches!(rep.kind, Kind::Elf | Kind::Pe) {
                a.push(act(
                    "script_angr",
                    path,
                    "program: symbolic execution looks for an input that reaches a success message",
                ));
            }
            if cfg.run_programs && rep.kind == Kind::Elf {
                a.push(act(
                    "gdb_memdump",
                    path,
                    "program: run it, stop it before it exits and list the text it built in memory",
                ));
            }
            if cfg.run_programs && rep.kind == Kind::Elf {
                a.push(act(
                    "gdb_trace",
                    path,
                    "program: run it under gdb with a dummy input and see what it compares the input with",
                ));
            }
        }
        _ => {}
    }
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    // Gates on the challenge text and on source, listings and ciphertexts (reads only).
    if matches!(rep.kind, Kind::Text) {
        a.push(act(
            "script_gates",
            path,
            "text: check the challenge wording, source checks, quoted keys and assembly listings",
        ));
    }
    if matches!(rep.kind, Kind::Text) {
        a.push(act(
            "script_math",
            path,
            "text: gather the numbers, blobs and source constants and try the textbook crypto attacks",
        ));
    }
    if matches!(
        rep.kind,
        Kind::Text | Kind::Unknown | Kind::Png | Kind::Jpeg | Kind::Wav | Kind::Pcap | Kind::Pcapng
    ) {
        a.push(act(
            "script_extra",
            path,
            "more readings for this file type: decoders, substitution, XOR from a header, USB input, hidden bytes",
        ));
    }
    if matches!(rep.kind, Kind::Text)
        && matches!(ext.as_str(), "java" | "c" | "cpp" | "js" | "py" | "cs")
    {
        a.push(act(
            "script_invert",
            path,
            "source: run the password check with the password unknown and solve for it",
        ));
    }
    if matches!(rep.kind, Kind::Text) && matches!(ext.as_str(), "c" | "cpp" | "java") {
        a.push(act(
            "script_checkfn",
            path,
            "source: compile the check and solve it with angr (C) or JBMC (Java)",
        ));
    }
    // Starting the challenge's own script needs the same opt-in as starting its programs.
    if cfg.run_programs && matches!(ext.as_str(), "py" | "sh" | "s") {
        a.push(act(
            "script_run",
            path,
            "script: run a copy of it and read what it prints",
        ));
    }
    if cfg.run_programs && ext == "py" {
        a.push(act(
            "script_blackbox",
            path,
            "cipher script: ask its own encrypt function what each key value does, then solve the key",
        ));
    }
    if matches!(rep.kind, Kind::Png | Kind::Bmp) {
        let mut all = act(
            "zsteg",
            path,
            "picture: try every bit plane and pixel order",
        );
        all.answers.push(("all", "yes".to_string()));
        a.push(all);
        a.push(act(
            "script_gates",
            path,
            "picture: split it into bit planes so hidden writing can be seen",
        ));
    }
    if matches!(rep.kind, Kind::Png | Kind::Jpeg | Kind::Bmp) {
        a.push(act("tesseract", path, "picture: read any writing in it"));
    }
    let is_archive = matches!(
        rep.kind,
        Kind::Gzip | Kind::Xz | Kind::Bzip2 | Kind::Tar | Kind::SevenZip | Kind::Rar | Kind::Zip
    );
    if !is_archive
        && (rep.trailing.is_some()
            || rep.embedded.iter().any(|e| {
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
            }))
    {
        a.push(act(
            "foremost",
            path,
            "other files are hidden inside it: carve them out",
        ));
    }
    // The name says WAV but the header does not read as one (it may even look like MP3): repair it.
    if (ext == "wav" || ext == "wave") && rep.kind != Kind::Wav {
        a.insert(
            0,
            act(
                "builtin_audio",
                path,
                "the name says WAV but the header is damaged: repair it and listen for tones and Morse",
            ),
        );
    }
    if rep.kind == Kind::Unknown {
        a.push(act(
            "builtin_bytepipe",
            path,
            "unknown data: try chains of byte steps (hexdump, hex, base64, Ascii85, bit or byte reversal, XOR)",
        ));
        a.push(act(
            "strings_utf16",
            path,
            "unknown data: look for 16-bit text",
        ));
        a.push(act(
            "builtin_binscan",
            path,
            "unknown data: look for crypto constants and a flag hidden under a simple XOR, add or rotate",
        ));
        if rep.suggestions.iter().any(|s| s.tool_id == "mmls") {
            a.push(act(
                "mmls",
                path,
                "a boot sector signature suggests a disk image: list its partitions",
            ));
        }
        if rep.suggestions.iter().any(|s| s.tool_id == "xortool") {
            a.push(act(
                "xortool",
                path,
                "random-looking data may be repeating-key XOR",
            ));
        }
    }
    a
}

/// Read a tool's output for leads and turn them into follow-up actions.
/// Passwords a challenge states in plain words ("the password is 'abc'", "passphrase: abc"). These
/// are given away by the challenge, not guessed.
pub fn find_passwords(text: &str) -> Vec<String> {
    let quoted = Regex::new(
        r#"(?i)\b(?:pass(?:word|phrase|wd)?|pwd)\b[^'"\n]{0,40}['"`]([^'"`\s]{3,64})['"`]"#,
    );
    let plain =
        Regex::new(r#"(?i)\bpass(?:word|phrase)\s*(?:is|=|:)\s*([A-Za-z0-9_!@#$%^&*.\-]{3,64})"#);
    let mut out: Vec<String> = Vec::new();
    for re in [quoted, plain].into_iter().flatten() {
        for c in re.captures_iter(text) {
            let p = c[1].to_string();
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out.truncate(10);
    out
}

/// Data can ride in the TTL, in the payload, or in the first byte of each ping. Write each reading
/// as a file so the usual text and encoding checks look at it.
fn icmp_files(stdout: &str, out_dir: &Path) -> Vec<PathBuf> {
    let (mut ttl, mut payload, mut first) = (Vec::new(), Vec::new(), Vec::new());
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 2 {
            continue;
        }
        if let Ok(t) = cols[1].trim().parse::<u16>() {
            ttl.push(t as u8);
        }
        if let Some(h) = cols.get(2) {
            let h = h.trim().replace(':', "");
            let bytes: Vec<u8> = (0..h.len() / 2)
                .filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok())
                .collect();
            if let Some(&b) = bytes.first() {
                first.push(b);
            }
            payload.extend(bytes);
        }
    }
    let mut out = Vec::new();
    for (name, data) in [
        ("icmp-ttl.bin", ttl),
        ("icmp-payload.bin", payload),
        ("icmp-first-bytes.bin", first),
    ] {
        let distinct = data.iter().collect::<HashSet<_>>().len();
        if data.len() >= 4 && distinct > 1 {
            let p = out_dir.join(name);
            if std::fs::write(&p, &data).is_ok() {
                out.push(p);
            }
        }
    }
    out
}

fn follow_ups(tool: &str, stdout: &str, exit: i32, artifact: &Path, out_dir: &Path) -> Vec<Action> {
    let mut v = Vec::new();
    match tool {
        "upx_test" if exit == 0 => v.push(act(
            "upx_unpack",
            artifact,
            "upx says it is packed: unpack it and look at the real program",
        )),
        "script_angr" => {
            if let Some(g) = crate::scripts::parse_angr_input(stdout) {
                let mut f = act(
                    "builtin_try",
                    artifact,
                    &format!("symbolic execution found the input '{g}': try it for real"),
                );
                f.answers.push(("guess", g));
                v.push(f);
            }
        }
        "ghidra_decompile" | "gdb_trace" => {
            for g in compared_strings(stdout) {
                let mut f = act(
                    "builtin_try",
                    artifact,
                    &format!("the program compares with '{g}': try it as the input"),
                );
                f.answers.push(("guess", g));
                v.push(f);
            }
        }
        "mmls" => {
            for start in parse_mmls(stdout) {
                let mut f = act(
                    "fls",
                    artifact,
                    &format!(
                        "mmls found a partition at sector {start}: list its files, including deleted ones"
                    ),
                );
                f.answers.push(("offset", start.to_string()));
                v.push(f);
                let mut r = act(
                    "tsk_recover",
                    artifact,
                    &format!(
                        "copy out every file of the partition at sector {start}, deleted ones too"
                    ),
                );
                r.answers.push(("offset", start.to_string()));
                v.push(r);
            }
        }
        "fls" => {
            let offset = out_dir.join(".last_offset");
            let off = std::fs::read_to_string(offset).unwrap_or_default();
            for (inode, name) in parse_fls_deleted(stdout) {
                let mut f = act(
                    "icat",
                    artifact,
                    &format!("fls shows deleted file '{name}': read it back"),
                );
                f.answers.push(("inode", inode));
                if !off.trim().is_empty() {
                    f.answers.push(("offset", off.trim().to_string()));
                }
                v.push(f);
            }
        }
        _ => {}
    }
    v
}

/// Strings a program compares its input with: from gdb's CMP lines and from `strcmp(x, "lit")`
/// style calls in decompiled code. Our own dummy input is left out.
pub fn compared_strings(out: &str) -> Vec<String> {
    let cmp = Regex::new(r"^CMP \w+ '((?:[^'\\]|\\.)*)' '((?:[^'\\]|\\.)*)'").expect("static");
    let lit =
        Regex::new(r#"(?:strn?cmp|strn?casecmp|memcmp|bcmp)\s*\([^"\n]*"((?:[^"\\]|\\.){3,64})""#)
            .expect("static");
    let lit2 = Regex::new(r#""((?:[^"\\]|\\.){3,64})"\s*,[^"\n]*\)\s*(?:==|!=)\s*0|(?:strn?cmp|memcmp)\s*\(\s*"((?:[^"\\]|\\.){3,64})""#).expect("static");
    let version = Regex::new(r"^[A-Za-z]+_\d+(\.\d+)+$").expect("static");
    let mut v: Vec<String> = Vec::new();
    let mut add = |s: &str| {
        let s = s.replace("\\n", "\n").replace("\\\\", "\\");
        let s = s.trim_end_matches('\n').to_string();
        if s.len() >= 3
            && !s.starts_with("AAAAAAAA")
            && !version.is_match(&s)
            && s.chars().all(|c| !c.is_control())
            && !v.contains(&s)
            && v.len() < 12
        {
            v.push(s);
        }
    };
    for l in out.lines() {
        if let Some(c) = cmp.captures(l) {
            for side in [&c[1], &c[2]] {
                add(side);
            }
        }
        for c in lit.captures_iter(l).chain(lit2.captures_iter(l)) {
            for i in 1..c.len() {
                if let Some(m) = c.get(i) {
                    add(m.as_str());
                }
            }
        }
    }
    v
}

/// Run the program with `guess` as its argument and as the first line of standard input.
/// Only called when the owner allowed starting programs.
#[cfg(unix)]
fn try_guess(path: &Path, out_dir: &Path, guess: &str) -> String {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let dir = out_dir.join("run");
    let _ = std::fs::create_dir_all(&dir);
    let exe = dir.join(path.file_name().unwrap_or_default());
    if std::fs::copy(path, &exe).is_err() {
        return "could not prepare the program\n".into();
    }
    let _ = std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700));
    let mut cmd = match crate::confine::command(&exe, &[guess.to_string()], out_dir, &[]) {
        Ok(c) => c,
        Err(e) => return format!("{e}\n"),
    };
    let mut child = match cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return format!("could not start it: {e}\n"),
    };
    if let Some(mut si) = child.stdin.take() {
        let _ = si.write_all(format!("{guess}\n").as_bytes());
    }
    let mut so = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(o) = so.as_mut() {
            let _ = o.take(65536).read_to_end(&mut s);
        }
        s
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > Duration::from_secs(10) => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(30)),
            Err(_) => break,
        }
    }
    crate::confine::remove_links(out_dir);
    let out = reader.join().unwrap_or_default();
    let printed: String = String::from_utf8_lossy(&out)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    format!(
        "Tried '{guess}'. The program printed: {}\n",
        printed.chars().take(1500).collect::<String>()
    )
}

#[cfg(not(unix))]
fn try_guess(_path: &Path, _out_dir: &Path, _guess: &str) -> String {
    "starting programs is only supported on Linux\n".into()
}

/// Partition start sectors from `mmls` output (skips the table itself and unallocated space).
pub fn parse_mmls(out: &str) -> Vec<u64> {
    let re = Regex::new(r"^\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*$")
        .expect("static pattern");
    out.lines()
        .filter_map(|l| re.captures(l))
        .filter(|c| {
            &c[1] != "Meta"
                && !c[1].starts_with("---")
                && !c[5].to_ascii_lowercase().contains("unallocated")
        })
        .filter_map(|c| c[2].parse().ok())
        .collect()
}

/// (file number, name) of deleted entries in `fls` output: lines like `r/r * 5:` then the name.
pub fn parse_fls_deleted(out: &str) -> Vec<(String, String)> {
    let re = Regex::new(r"^\s*\S+\s+\*\s+(\d+(?:-\d+)*):\s+(.+?)\s*$").expect("static pattern");
    out.lines()
        .filter_map(|l| re.captures(l))
        .map(|c| (c[1].to_string(), c[2].to_string()))
        .collect()
}

fn hash_bytes(b: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    b.hash(&mut h);
    h.finish()
}

fn snapshot(dir: &Path) -> HashSet<PathBuf> {
    let mut out = HashSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            // A link could point at any file of the user's (archives can hold them): never follow.
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(t) if t.is_file() => {
                    out.insert(p);
                }
                _ => {}
            }
        }
    }
    out
}

fn is_log_file(p: &Path, out_dir: &Path) -> bool {
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    p.parent() == Some(out_dir)
        && (name.starts_with('.')
            || Regex::new(r"^\d{3}-[a-z0-9_]+\.txt$")
                .expect("static")
                .is_match(&name))
}

/// Links in text. The student opens them; this tool never does.
pub fn find_links(text: &str) -> Vec<String> {
    let re = Regex::new(
        r"(?i)\b(?:https?://|www\.|youtu\.be/|youtube\.com/)[A-Za-z0-9\-._~:/?#@!$&*+,;=%]+",
    )
    .expect("static pattern");
    let mut v: Vec<String> = Vec::new();
    for m in re.find_iter(text) {
        let l = m
            .as_str()
            .trim_end_matches(['.', ',', ';', ':'])
            .to_string();
        if !is_boilerplate_link(&l) && !v.contains(&l) {
            v.push(l);
        }
    }
    v
}

/// Links that programs print about themselves (schemas, licences, home pages), not clues.
fn is_boilerplate_link(l: &str) -> bool {
    const HOSTS: &[&str] = &[
        "w3.org",
        "purl.org",
        "xmlsoap.org",
        "openxmlformats.org",
        "schemas.microsoft.com",
        "videolan.org",
        "upx.sf.net",
        "upx.github.io",
        "afflib.org",
        "ns.adobe.com",
        "gnu.org",
        "apache.org",
        "ietf.org",
        "creativecommons.org",
        "ffmpeg.org",
        "sleuthkit.org",
        "exiftool.org",
        "openssl.org",
        "mozilla.org",
    ];
    let low = l.to_ascii_lowercase();
    let rest = low.split("://").last().unwrap_or(&low);
    let host = rest
        .trim_start_matches("www.")
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("");
    HOSTS
        .iter()
        .any(|h| host == *h || host.ends_with(&format!(".{h}")))
}

/// Network services named in text: `nc host 1234` or `10.0.0.1:9000`.
pub fn find_services(text: &str) -> Vec<String> {
    let nc = Regex::new(r"(?i)\b(?:nc|ncat|netcat)\s+([A-Za-z0-9._-]+)\s+(\d{2,5})\b")
        .expect("static pattern");
    let ip = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b").expect("static pattern");
    let mut v: Vec<String> = Vec::new();
    for c in nc.captures_iter(text) {
        v.push(format!("{} {}", &c[1], &c[2]));
    }
    for m in ip.find_iter(text) {
        v.push(m.as_str().to_string());
    }
    v.sort();
    v.dedup();
    v
}

/// The same bytes read as 16-bit text, both byte orders. ID3 tags and Windows files store
/// text this way, so a plain-text scan would miss links inside them.
pub fn utf16_views(b: &[u8]) -> [String; 2] {
    let view = |skip: usize| {
        let units: Vec<u16> = b
            .get(skip..)
            .unwrap_or(&[])
            .chunks(2)
            .filter(|p| p.len() == 2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    [view(0), view(1)]
}

/// Links hidden inside encoded tokens (a base64 or hex string that decodes to a URL).
pub fn links_in_encoded(text: &str) -> Vec<(String, String)> {
    let tok = Regex::new(r"[A-Za-z0-9+/=_-]{16,400}").expect("static pattern");
    let mut out = Vec::new();
    for m in tok.find_iter(text).take(2000) {
        let s = m.as_str();
        let tries: [(&str, Option<Vec<u8>>); 2] = [
            ("base64", crate::decode::base64_decode(s)),
            ("hex", crate::decode::hex_decode(s)),
        ];
        for (method, bytes) in tries {
            if let Some(b) = bytes {
                for l in find_links(&String::from_utf8_lossy(&b)) {
                    out.push((method.to_string(), l));
                }
            }
        }
    }
    out
}

/// Tools that are part of this program (pure Rust). They never start another program.
fn run_builtin(
    tool: &str,
    path: &Path,
    out_dir: &Path,
    flag_pattern: &str,
    answers: &[(&'static str, String)],
    run_programs: bool,
) -> Result<Output> {
    let bytes = std::fs::read(path)?;
    let text = match tool {
        "builtin_pngfix" => {
            let mut s = crate::pngfix::render(&crate::pngfix::check(&bytes));
            if let Some(r) = crate::pngfix::repair(&bytes) {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "picture".into());
                let dst = out_dir.join(format!("{stem}-repaired.png"));
                std::fs::write(&dst, &r.bytes)?;
                for n in &r.notes {
                    s += &format!("Repair: {n}\n");
                }
                s += &format!(
                    "Repaired copy: {}\n",
                    dst.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                );
            }
            s
        }
        "builtin_audio" => match crate::audio::parse_wav(&bytes) {
            Ok(w) => crate::audio::render(
                &path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                &w,
            ),
            Err(e) => match crate::audio::repair_wav(&bytes) {
                Some((fixed, notes)) => {
                    let stem = path
                        .file_stem()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "audio".into());
                    let dst = out_dir.join(format!("{stem}-repaired.wav"));
                    std::fs::write(&dst, &fixed)?;
                    let mut s = format!("Not readable as given ({e}).\n");
                    for n in &notes {
                        s += &format!("Repair: {n}\n");
                    }
                    s += &format!("Repaired copy: {stem}-repaired.wav\n");
                    s
                }
                None => format!("not analysed: {e}\n"),
            },
        },
        "builtin_circ" => {
            // The challenge text next to the file often names the flag shape ("Flag format: Word{...}").
            let word = path
                .parent()
                .and_then(|d| std::fs::read_to_string(d.join("description.txt")).ok())
                .and_then(|t| {
                    Regex::new(r"(?i)flag format:\s*([A-Za-z0-9_]+)\{")
                        .ok()?
                        .captures(&t)
                        .map(|c| c[1].to_string())
                });
            crate::circ::analyse(&String::from_utf8_lossy(&bytes), word.as_deref())
        }
        "builtin_classic" => crate::classic::analyse(&bytes, flag_pattern),
        "builtin_binscan" => crate::binscan::analyse(&bytes, flag_pattern),
        "builtin_bytepipe" => match crate::bytepipe::search(&bytes, flag_pattern) {
            Some(f) => format!(
                "Byte chain: {} reveals a flag: {}\n",
                f.chain.join(", then "),
                f.flag
            ),
            None => {
                let drawn = crate::bytepipe::find_path_data(&bytes).and_then(|(chain, data)| {
                    let png = crate::pathdraw::render(&String::from_utf8_lossy(&data))?;
                    Some((chain, png))
                });
                match drawn {
                    Some((chain, png)) => {
                        let stem = path
                            .file_stem()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "data".into());
                        std::fs::write(out_dir.join(format!("drawing_{stem}.png")), png)?;
                        format!(
                            "Byte chain: {} gives drawing data (path commands); drew it as drawing_{stem}.png so its text can be read.\n",
                            chain.join(", then ")
                        )
                    }
                    None => "No chain of simple byte steps (hexdump, hex, base64, base32, Ascii85, bit or byte reversal, XOR) ends in a flag or a drawing.\n".to_string(),
                }
            }
        },
        "script_angr" => {
            let support = out_dir
                .parent()
                .map(|p| p.join("support"))
                .unwrap_or_else(|| out_dir.join("support"));
            // With the opt-in the script may start the program itself (compare tracer, instruction
            // counter); without it the script only reads the file.
            crate::scripts::run("angr_find.py", &support, path, out_dir, run_programs)?
        }
        "script_rsa" => {
            let support = out_dir
                .parent()
                .map(|p| p.join("support"))
                .unwrap_or_else(|| out_dir.join("support"));
            crate::scripts::run("rsa_find.py", &support, path, out_dir, false)?
        }
        "script_crypto" => {
            let support = out_dir
                .parent()
                .map(|p| p.join("support"))
                .unwrap_or_else(|| out_dir.join("support"));
            crate::scripts::run("crypto_find.py", &support, path, out_dir, false)?
        }
        "script_gates" | "script_run" | "script_math" | "script_extra" | "script_invert"
        | "script_checkfn" | "script_blackbox" => {
            let support = out_dir
                .parent()
                .map(|p| p.join("support"))
                .unwrap_or_else(|| out_dir.join("support"));
            let (script, native) = if tool == "script_run" {
                ("run_script.py", run_programs)
            } else if tool == "script_blackbox" {
                ("blackbox.py", run_programs)
            } else if tool == "script_checkfn" {
                ("checkfn.py", false)
            } else if tool == "script_invert" {
                ("invert.py", false)
            } else if tool == "script_extra" {
                ("extragates.py", false)
            } else if tool == "script_math" {
                ("cryptogates.py", false)
            } else {
                ("gates.py", false)
            };
            crate::scripts::run(script, &support, path, out_dir, native)?
        }
        "builtin_try" => {
            let guess = answers
                .iter()
                .find(|(k, _)| *k == "guess")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            try_guess(path, out_dir, &guess)
        }
        "builtin_grid" => match crate::grid::parse(&String::from_utf8_lossy(&bytes)) {
            Some(g) => {
                let stem = path
                    .file_stem()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "grid".into());
                std::fs::write(
                    out_dir.join(format!("{stem}-grid.png")),
                    crate::grid::render(&g, false),
                )?;
                std::fs::write(
                    out_dir.join(format!("{stem}-grid-inverted.png")),
                    crate::grid::render(&g, true),
                )?;
                let m = crate::grid::mirrored(&g);
                std::fs::write(
                    out_dir.join(format!("{stem}-grid-mirrored.png")),
                    crate::grid::render(&m, false),
                )?;
                std::fs::write(
                    out_dir.join(format!("{stem}-grid-mirrored-inverted.png")),
                    crate::grid::render(&m, true),
                )?;
                format!(
                    "Grid: drew the {}x{} squares as {stem}-grid.png and an inverted copy (open them, or let the QR reader try).\n",
                    g.first().map_or(0, |r| r.len()),
                    g.len()
                )
            }
            None => "not a grid of 0 and 1\n".to_string(),
        },
        "builtin_ihex" => {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            match crate::ihex::parse(&text) {
                Ok(img) => {
                    let stem = path
                        .file_stem()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "firmware".into());
                    let dst = out_dir.join(format!("{stem}-from-hex.bin"));
                    std::fs::write(&dst, &img.bytes)?;
                    format!(
                        "Converted: Intel HEX to {} ({} bytes, first address 0x{:x}).\n",
                        dst.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        img.bytes.len(),
                        img.base
                    )
                }
                Err(e) => format!("not converted: {e}\n"),
            }
        }
        other => anyhow::bail!("unknown built-in {other}"),
    };
    Ok(Output {
        stdout: text,
        stderr: String::new(),
        exit: 0,
    })
}

/// Text built from several lines of a tool's output.
fn derived_texts(tool: &str, stdout: &str) -> Vec<(String, String)> {
    match tool {
        "tshark_dns_names" => {
            let joined: String = stdout
                .lines()
                .filter_map(|l| l.trim().split('.').next())
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .concat();
            if joined.len() >= 8 {
                vec![(
                    joined,
                    "joined the first label of every DNS name".to_string(),
                )]
            } else {
                vec![]
            }
        }
        "tshark_icmp" => {
            let ttls: Vec<u8> = stdout
                .lines()
                .filter_map(|l| l.split_whitespace().nth(1))
                .filter_map(|t| t.parse::<u8>().ok())
                .collect();
            if ttls.len() >= 3 && ttls.iter().all(|t| (32..127).contains(t)) {
                vec![(
                    ttls.iter().map(|&t| t as char).collect(),
                    "read the TTL of each ping as an ASCII letter".to_string(),
                )]
            } else {
                vec![]
            }
        }
        _ => vec![],
    }
}

fn folder_size(dir: &Path) -> u64 {
    snapshot(dir)
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .sum()
}

fn short(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .chars()
        .take(100)
        .collect()
}

pub fn solve(runner: &mut dyn Runner, start: &Path, cfg: &Config) -> Result<AutoReport> {
    solve_many(runner, &[start.to_path_buf()], cfg)
}

/// Start from several files at once (a challenge often comes as a few files).
pub fn solve_many(runner: &mut dyn Runner, starts: &[PathBuf], cfg: &Config) -> Result<AutoReport> {
    let mut rep = AutoReport::default();
    let out_dir = runner.out_dir();
    let mut queue: VecDeque<(PathBuf, usize)> = starts.iter().map(|s| (s.clone(), 0)).collect();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut origin: HashMap<PathBuf, String> = HashMap::new();
    let mut chains: HashMap<PathBuf, Vec<String>> = HashMap::new();
    for start in starts {
        let start_name = start
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        origin.insert(start.clone(), format!("the file {start_name}"));
        chains.insert(
            start.clone(),
            vec![format!("Started with the file {start_name}.")],
        );
    }
    let mut flag_texts: HashSet<String> = HashSet::new();
    let mut lead_texts: HashSet<String> = HashSet::new();
    let mut tool_files = 0usize;
    let mut tried_guesses: HashSet<String> = HashSet::new();
    let mut classic_runs = 0usize;

    let custom_format = cfg.flag_pattern != triage::DEFAULT_FLAG_PATTERN;
    let note = |rep: &mut AutoReport,
                texts: &mut HashSet<String>,
                text: String,
                how: String,
                chain: Vec<String>| {
        if texts.insert(text.clone()) {
            let likely =
                (custom_format || triage::known_prefix(&text)) && !triage::looks_placeholder(&text);
            rep.flags.push(FlagFound {
                text,
                how,
                chain,
                likely,
            });
        }
    };
    let note_links = |rep: &mut AutoReport,
                      texts: &mut HashSet<String>,
                      body: &str,
                      how: String,
                      chain: Vec<String>| {
        for l in find_links(body) {
            if texts.insert(l.clone()) {
                rep.leads.push(Lead {
                    kind: "link",
                    text: l,
                    how: how.clone(),
                    chain: chain.clone(),
                });
            }
        }
        for s in find_services(body) {
            if texts.insert(format!("svc {s}")) {
                rep.leads.push(Lead {
                    kind: "remote service",
                    text: s,
                    how: how.clone(),
                    chain: chain.clone(),
                });
            }
        }
        for (method, l) in links_in_encoded(body) {
            if texts.insert(l.clone()) {
                rep.leads.push(Lead {
                    kind: "link",
                    text: l,
                    how: format!("{how}, hidden inside a {method} string"),
                    chain: chain.clone(),
                });
            }
        }
    };

    // Files that came together with the same size may share a pad: XOR each such pair.
    for (i, a) in starts.iter().enumerate() {
        for b in starts.iter().skip(i + 1) {
            let (Ok(da), Ok(db)) = (std::fs::read(a), std::fs::read(b)) else {
                continue;
            };
            if da.len() > 64 << 20 || db.len() > 64 << 20 {
                continue;
            }
            let na = a
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let nb = b
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let (what, produced): (String, Option<PathBuf>) = match (
                crate::pairxor::decode_png(&da),
                crate::pairxor::decode_png(&db),
            ) {
                (Some(pa), Some(pb)) => match crate::pairxor::xor_picture(&pa, &pb) {
                    Some(png) => {
                        let f = out_dir.join(format!("drawing_xor_{na}_{nb}.png"));
                        let _ = std::fs::write(&f, png);
                        (
                            format!(
                                "two pictures of the same size: drew where they differ as {}",
                                f.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                            ),
                            Some(f),
                        )
                    }
                    None => continue,
                },
                _ => match crate::pairxor::xor_bytes(&da, &db) {
                    Some(x) => {
                        let f = out_dir.join(format!("xor_{na}_{nb}.bin"));
                        let _ = std::fs::write(&f, x);
                        (
                            format!(
                                "two files of the same length: XOR of the bytes saved as {}",
                                f.file_name()
                                    .map(|n| n.to_string_lossy().into_owned())
                                    .unwrap_or_default()
                            ),
                            Some(f),
                        )
                    }
                    None => continue,
                },
            };
            if let Some(f) = produced {
                rep.steps.push(Step {
                    artifact: format!("{na} and {nb}"),
                    tool: "builtin_pairxor".into(),
                    why: "same size: they may share one pad, and XOR cancels it".into(),
                    result: what,
                });
                origin.insert(f.clone(), format!("the XOR of {na} and {nb}"));
                chains.insert(
                    f.clone(),
                    vec![format!(
                        "XOR-ed the files {na} and {nb}, which have the same size."
                    )],
                );
                queue.push_back((f, 1));
            }
        }
    }

    let started = std::time::Instant::now();
    let out_of_time = |s: &std::time::Instant| s.elapsed().as_secs() >= cfg.max_seconds;
    // New files go to the front: what a step just produced is looked at before older leftovers.
    let mut big: Vec<PathBuf> = Vec::new();
    let mut big_ok: HashSet<PathBuf> = HashSet::new();
    let mut raid_tried = false;
    let mut passwords: Vec<String> = Vec::new();
    let mut pw_files: Vec<(PathBuf, Kind)> = Vec::new();
    let mut pw_tried: HashSet<(PathBuf, String)> = HashSet::new();
    let mut facts = crate::facts::Facts::default();
    // Files the gate scripts ran on, with how many facts were known then.
    let mut gated: HashMap<PathBuf, (usize, usize)> = HashMap::new();
    let mut again: HashSet<PathBuf> = HashSet::new();
    let mut redone: HashSet<PathBuf> = HashSet::new();
    // Two stages: slow steps of other categories are held until the first pass finds no flag.
    let category = cfg
        .category
        .unwrap_or_else(|| crate::category::detect(starts));
    let mut held: Vec<(PathBuf, usize, Vec<Action>)> = Vec::new();
    let mut released: HashMap<PathBuf, Vec<Action>> = HashMap::new();
    let mut second_stage = false;
    'outer: loop {
        while let Some((path, depth)) = queue.pop_front() {
            if out_of_time(&started) {
                rep.stopped = format!("stopped: reached the time limit ({} s)", cfg.max_seconds);
                break;
            }
            if rep.steps.len() >= cfg.max_steps {
                rep.stopped = format!("stopped: reached the step limit ({})", cfg.max_steps);
                break;
            }
            if !big_ok.contains(&path)
                && std::fs::metadata(&path)
                    .map(|m| m.len() > cfg.max_file_bytes)
                    .unwrap_or(false)
            {
                big.push(path.clone());
                rep.steps.push(Step {
                    artifact: path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    tool: "(size check)".into(),
                    why: "very large file".into(),
                    result: format!("skipped: larger than {} bytes", cfg.max_file_bytes),
                });
                continue;
            }
            let bytes = if big_ok.contains(&path) {
                // A rebuilt disk image is far too big to read whole; its first megabytes say what it is.
                let mut head = Vec::new();
                match std::fs::File::open(&path).and_then(|f| {
                    std::io::Read::read_to_end(&mut std::io::Read::take(f, 4 << 20), &mut head)
                }) {
                    Ok(_) => head,
                    Err(_) => continue,
                }
            } else {
                match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(_) => continue,
                }
            };
            // Second visit: only the gate scripts, because new facts have turned up since.
            let second = again.remove(&path);
            let stage_two = released.remove(&path);
            if !seen.insert(hash_bytes(&bytes)) && !second && stage_two.is_none() {
                continue;
            }
            if rep.artifacts_seen >= cfg.max_artifacts {
                rep.stopped = format!("stopped: reached the file limit ({})", cfg.max_artifacts);
                break;
            }
            rep.artifacts_seen += 1;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let how_root = origin.get(&path).cloned().unwrap_or_else(|| name.clone());
            let chain_here = chains.get(&path).cloned().unwrap_or_default();
            let t = triage::triage(&bytes, &name, &cfg.flag_pattern)?;
            if matches!(
                t.kind,
                Kind::Jpeg | Kind::Bmp | Kind::Wav | Kind::Zip | Kind::SevenZip
            ) && !pw_files.iter().any(|(p, _)| *p == path)
            {
                pw_files.push((path.clone(), t.kind));
            }
            if t.kind == Kind::Text && bytes.len() < 200_000 {
                facts.absorb(&String::from_utf8_lossy(&bytes));
                for p in find_passwords(&String::from_utf8_lossy(&bytes)) {
                    if passwords.len() < 20 && !passwords.contains(&p) {
                        passwords.push(p);
                    }
                }
            }
            let with = |last: String| {
                let mut c = chain_here.clone();
                c.push(last);
                c
            };
            let rendered = is_rendered(&path);
            // The challenge text often shows the flag format (picoCTF{XXXX}); that is not a find.
            let is_description = name == "description.txt";
            for h in t.flags.iter().filter(|_| !rendered && !is_description) {
                note(
                    &mut rep,
                    &mut flag_texts,
                    h.text.clone(),
                    format!("readable text in {how_root} at offset {}", h.offset),
                    with(format!(
                        "Read the plain text of {name}: the flag was written there as readable text (offset {}).",
                        h.offset
                    )),
                );
            }
            for d in t.decodings.iter().filter(|d| d.is_flag && !rendered) {
                note(
                    &mut rep,
                    &mut flag_texts,
                    d.result.clone(),
                    format!("{} decoding of text in {how_root}", d.method),
                    with(format!(
                        "Noticed an encoded string in {name}; decoding it as {} gave the flag.",
                        d.method
                    )),
                );
            }
            for d in t
                .decodings
                .iter()
                .filter(|d| !d.is_flag && !rendered)
                .take(4)
            {
                if rep.notes.len() < 40 {
                    rep.notes.push(format!(
                        "{name}: an encoded string decodes ({}) to: {}",
                        d.method,
                        d.result.chars().take(120).collect::<String>()
                    ));
                }
            }
            let head = if rendered {
                String::new()
            } else {
                String::from_utf8_lossy(&bytes[..bytes.len().min(4 << 20)]).into_owned()
            };
            note_links(
                &mut rep,
                &mut lead_texts,
                &head,
                format!("text inside {how_root}"),
                with(format!(
                    "Read the plain text of {name} and found something it points to."
                )),
            );
            let hidden_texts: Vec<(&str, String)> = crate::decode::zero_width_decode(&head)
                .into_iter()
                .map(|h| ("zero-width characters", h))
                .chain(
                    crate::decode::whitespace_decode(&head)
                        .into_iter()
                        .map(|h| ("the pattern of whitespace characters", h)),
                )
                .collect();
            for (label, hidden) in hidden_texts {
                let re = Regex::new(&cfg.flag_pattern).ok();
                let found = re.as_ref().and_then(|r| {
                    r.find(&hidden).map(|m| m.as_str().to_string()).or_else(|| {
                        crate::decode::deep(&hidden, 3)
                            .iter()
                            .find_map(|l| r.find(&l.text).map(|m| m.as_str().to_string()))
                    })
                });
                match found {
                    Some(flag) => note(
                        &mut rep,
                        &mut flag_texts,
                        flag,
                        format!("{label} in {how_root}"),
                        with(format!(
                            "Noticed hidden data in {name} ({label}); read as bits it spells the flag."
                        )),
                    ),
                    None => {
                        if lead_texts.insert(format!("hidden {hidden}")) {
                            rep.leads.push(Lead {
                                kind: "hidden text",
                                text: hidden.chars().take(200).collect(),
                                how: format!("{label} in {how_root}"),
                                chain: with(format!(
                                    "Noticed hidden data in {name} ({label}) and read it as text."
                                )),
                            });
                        }
                    }
                }
            }
            for view in utf16_views(&bytes[..bytes.len().min(4 << 20)]) {
                note_links(
                    &mut rep,
                    &mut lead_texts,
                    &view,
                    format!("16-bit text inside {how_root}"),
                    with(format!(
                        "Read the 16-bit text stored in {name} (tags often use it) and found something it points to."
                    )),
                );
            }

            let mut planned = if tool_files < cfg.max_tool_files {
                plan_for(&t, &path, cfg)
            } else {
                Vec::new()
            };
            // Reports written by the tools themselves are not puzzles, and the cipher check on many
            // text files in a big archive would only fill the step list.
            planned.retain(|a| {
                if a.tool != "builtin_classic" {
                    return true;
                }
                let generated = matches!(name.as_str(), "audit.txt" | "report.xml");
                if generated || (depth > 0 && classic_runs >= 15) {
                    return false;
                }
                classic_runs += 1;
                true
            });
            if second {
                planned.retain(|a| matches!(a.tool, "script_math" | "script_gates"));
            }
            if let Some(actions) = stage_two {
                planned = actions;
            } else {
                // The maths attacks need something to work on, whatever the category.
                if category != crate::category::Category::Crypto
                    && !crate::category::crypto_evidence(&String::from_utf8_lossy(
                        &bytes[..bytes.len().min(256 << 10)],
                    ))
                {
                    planned.retain(|a| a.tool != "script_math");
                }
                if !second_stage {
                    let (later, now): (Vec<Action>, Vec<Action>) = planned
                        .into_iter()
                        .partition(|a| category.holds_back(a.tool));
                    planned = now;
                    if !later.is_empty() {
                        held.push((path.clone(), depth, later));
                    }
                }
            }
            if !planned.is_empty() {
                tool_files += 1;
            }
            // The open-ended search goes last: it can run for a very long time, and everything
            // quicker should have had its turn by then.
            planned.sort_by_key(|a| a.tool == "script_angr");
            let mut work: VecDeque<Action> = planned.into();
            while let Some(action) = work.pop_front() {
                if out_of_time(&started) {
                    rep.stopped =
                        format!("stopped: reached the time limit ({} s)", cfg.max_seconds);
                    break;
                }
                if rep.steps.len() >= cfg.max_steps {
                    rep.stopped = format!("stopped: reached the step limit ({})", cfg.max_steps);
                    break;
                }
                let step = |result: String| Step {
                    artifact: name.clone(),
                    tool: action.tool.to_string(),
                    why: action.why.clone(),
                    result,
                };
                let builtin =
                    action.tool.starts_with("builtin_") || action.tool.starts_with("script_");
                if action.tool.starts_with("script_") && facts.version() > 0 {
                    // Best effort: without the file the script simply knows less.
                    let _ = std::fs::write(out_dir.join(crate::facts::FILE), facts.text());
                }
                if matches!(action.tool, "script_math" | "script_gates") {
                    gated.insert(path.clone(), (depth, facts.version()));
                }
                if action.tool == "builtin_try" && !cfg.run_programs {
                    // Trying a guess starts the program, so it needs the same opt-in as the other
                    // steps that start programs.
                    rep.steps.push(step(
                        "skipped: this would start the program; run again with --run to allow it"
                            .into(),
                    ));
                    continue;
                }
                if action.tool == "builtin_try" {
                    let g = action
                        .answers
                        .iter()
                        .find(|(k, _)| *k == "guess")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default();
                    if !tried_guesses.insert(g) {
                        continue;
                    }
                }
                if !builtin && !runner.available(action.tool) {
                    rep.steps
                        .push(step("skipped: the program is not installed".into()));
                    continue;
                }
                let mut answers = Answers::new();
                for (k, v) in &action.answers {
                    answers.insert((*k).to_string(), v.clone());
                }
                if action.tool == "fls" {
                    let _ = std::fs::write(
                        out_dir.join(".last_offset"),
                        answers.get("offset").cloned().unwrap_or_default(),
                    );
                }
                let before = snapshot(&out_dir);
                let doing = crate::organise::plain_name(action.tool).to_string();
                crate::log::line(&format!(
                    "CHECK {doing} on {name} - because: {}",
                    action.why
                ));
                let began = std::time::Instant::now();
                let ran = if builtin {
                    run_builtin(
                        action.tool,
                        &path,
                        &out_dir,
                        &cfg.flag_pattern,
                        &action.answers,
                        cfg.run_programs,
                    )
                } else {
                    runner.run(action.tool, &answers)
                };
                let out = match ran {
                    Ok(o) => o,
                    Err(e) => {
                        crate::log::line(&format!("  could not run: {e}"));
                        rep.steps.push(step(format!("could not run: {e}")));
                        continue;
                    }
                };
                let after = snapshot(&out_dir);
                let mut fresh: Vec<PathBuf> = after
                    .difference(&before)
                    .filter(|p| !is_log_file(p, &out_dir))
                    .cloned()
                    .collect();
                fresh.sort();

                // Read the output for flags and encoded text.
                let combined = format!("{}\n{}", out.stdout, out.stderr);
                if let Ok(o) = triage::triage(combined.as_bytes(), "tool-output", &cfg.flag_pattern)
                {
                    for h in &o.flags {
                        note(
                            &mut rep,
                            &mut flag_texts,
                            h.text.clone(),
                            format!("{} on {how_root}", action.tool),
                            with(format!(
                                "Ran {} on {name} ({}). Its output contained the flag.",
                                action.tool, action.why
                            )),
                        );
                    }
                    for d in o.decodings.iter().filter(|d| d.is_flag) {
                        note(
                            &mut rep,
                            &mut flag_texts,
                            d.result.clone(),
                            format!(
                                "{} decoding of {}'s output on {how_root}",
                                d.method, action.tool
                            ),
                            with(format!(
                                "Ran {} on {name} ({}). Its output held an encoded string; decoding it as {} gave the flag.",
                                action.tool, action.why, d.method
                            )),
                        );
                    }
                }
                note_links(
                    &mut rep,
                    &mut lead_texts,
                    &combined,
                    format!("{} output on {how_root}", action.tool),
                    with(format!(
                        "Ran {} on {name} ({}). Its output contained a link.",
                        action.tool, action.why
                    )),
                );
                // Put pieces together that no single tool shows (DNS labels, ICMP TTL values).
                for (text, how) in derived_texts(action.tool, &out.stdout) {
                    if let Ok(o) = triage::triage(text.as_bytes(), "joined", &cfg.flag_pattern) {
                        for h in &o.flags {
                            note(
                                &mut rep,
                                &mut flag_texts,
                                h.text.clone(),
                                format!("{how} ({})", action.tool),
                                with(format!(
                                    "Ran {} on {name}; {how}. The result contained the flag.",
                                    action.tool
                                )),
                            );
                        }
                        for d in o.decodings.iter().filter(|d| d.is_flag) {
                            note(
                                &mut rep,
                                &mut flag_texts,
                                d.result.clone(),
                                format!("{} decoding after: {how}", d.method),
                                with(format!(
                                    "Ran {} on {name}; {how}. Decoding that as {} gave the flag.",
                                    action.tool, d.method
                                )),
                            );
                        }
                    }
                    if rep.notes.len() < 40 && !text.trim().is_empty() {
                        rep.notes.push(format!(
                            "{how}: {}",
                            text.chars().take(160).collect::<String>()
                        ));
                    }
                }
                if builtin {
                    for line in out.stdout.lines() {
                        let interesting = [
                            "Crypto constants:",
                            "XOR-decoded:",
                            "ANGR-TARGET",
                            "ANGR-INPUT",
                            "ANGR-NONE",
                            "Grid:",
                            "Tried '",
                            "Caesar:",
                            "Vigenere:",
                            "Rail fence",
                            "The text read",
                            "XOR with",
                            "Converted:",
                            "GATE-NOTE:",
                            "RUN-NOTE:",
                            "rot13 reveals",
                            "atbash reveals",
                        ]
                        .iter()
                        .any(|p| line.starts_with(p))
                            || line.starts_with("Repair:")
                            || line.starts_with("Repaired copy:")
                            || (line.starts_with("Phone keypad tones (DTMF): ")
                                && !line.ends_with("none heard."))
                            || (line.starts_with("Morse code: ") && !line.ends_with("none heard."))
                            || line.starts_with("  reads as:")
                            || line.starts_with("Problem:");
                        if interesting && rep.notes.len() < 40 {
                            rep.notes.push(format!("{name}: {line}"));
                        }
                    }
                }
                if action.tool == "gdb_memdump" {
                    for line in out
                        .stdout
                        .lines()
                        .filter(|l| l.starts_with("RUNTIME-STRING"))
                        .take(8)
                    {
                        if rep.notes.len() < 40 {
                            rep.notes.push(format!(
                                "{name}: {}",
                                line.chars().take(200).collect::<String>()
                            ));
                        }
                    }
                }
                if action.tool == "tshark_icmp" {
                    fresh.extend(icmp_files(&out.stdout, &out_dir));
                }
                facts.absorb(&out.stdout);
                for p in find_passwords(&out.stdout) {
                    if passwords.len() < 20 && !passwords.contains(&p) {
                        passwords.push(p);
                    }
                }
                // Some tools print a file's content (icat): keep it as a new file to look at.
                if action.tool == "icat" && !out.stdout.is_empty() {
                    let inode = answers.get("inode").cloned().unwrap_or_default();
                    let p = out_dir.join(format!("recovered-{inode}.bin"));
                    if std::fs::write(&p, out.stdout.as_bytes()).is_ok() {
                        fresh.push(p);
                    }
                }
                for p in follow_ups(action.tool, &out.stdout, out.exit, &path, &out_dir) {
                    work.push_back(p);
                }
                let kids = fresh.len();
                for p in fresh {
                    if depth < cfg.max_depth {
                        let child = p
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        origin.insert(
                            p.clone(),
                            format!("{child} (made by {} from {how_root})", action.tool),
                        );
                        chains.insert(
                            p.clone(),
                            with(format!(
                                "Ran {} on {name} ({}); that produced the new file {child}.",
                                action.tool, action.why
                            )),
                        );
                        queue.push_front((p, depth + 1));
                    }
                }
                let mut res = format!("exit {}", out.exit);
                if kids > 0 {
                    res += &format!(", {kids} new file(s)");
                }
                let line = short(&out.stdout);
                if !line.is_empty() {
                    res += &format!("; {line}");
                }
                crate::log::line(&format!(
                    "  done in {:.1}s, {} flag(s) so far: {res}",
                    began.elapsed().as_secs_f32(),
                    rep.flags.len()
                ));
                rep.steps.push(step(res));
                if folder_size(&out_dir) > cfg.max_out_bytes {
                    rep.stopped = format!(
                        "stopped: the output folder grew past {} bytes (possible archive bomb)",
                        cfg.max_out_bytes
                    );
                    return Ok(rep);
                }
            }
        }
        // Nothing likely yet: now run what was held back.
        if rep.stopped.is_empty() && !second_stage && !held.is_empty() {
            second_stage = true;
            if !rep.flags.iter().any(|f| f.likely) {
                for (p, d, actions) in held.drain(..) {
                    released.insert(p.clone(), actions);
                    queue.push_back((p, d));
                }
                continue 'outer;
            }
        }
        // Facts learnt after a gate ran: give it one more go with all of them.
        if rep.stopped.is_empty() {
            let late: Vec<(PathBuf, usize)> = gated
                .iter()
                .filter(|(p, (_, v))| *v < facts.version() && !redone.contains(*p))
                .map(|(p, (d, _))| (p.clone(), *d))
                .collect();
            if !late.is_empty() {
                for (p, d) in late {
                    redone.insert(p.clone());
                    again.insert(p.clone());
                    queue.push_back((p, d));
                }
                continue 'outer;
            }
        }
        // A password the challenge states in plain words is tried on the pictures, sounds and
        // archives seen so far (steghide, ZIP, 7z). Nothing is guessed: only what it says itself.
        if rep.stopped.is_empty() && !passwords.is_empty() {
            let mut any_new = false;
            for (f, k) in pw_files.clone() {
                let tool = match k {
                    Kind::Jpeg | Kind::Bmp | Kind::Wav => "steghide_extract",
                    Kind::Zip => "unzip_pass",
                    _ => "sevenzip_pass",
                };
                if !runner.available(tool) {
                    continue;
                }
                for pw in passwords.clone() {
                    if !pw_tried.insert((f.clone(), pw.clone())) {
                        continue;
                    }
                    let before = snapshot(&out_dir);
                    let mut ans = Answers::new();
                    ans.insert("file".to_string(), f.to_string_lossy().into_owned());
                    ans.insert("pass".to_string(), pw.clone());
                    let Ok(o) = runner.run(tool, &ans) else {
                        continue;
                    };
                    let fresh: Vec<PathBuf> = snapshot(&out_dir)
                        .difference(&before)
                        .filter(|p| !is_log_file(p, &out_dir))
                        .cloned()
                        .collect();
                    if o.exit == 0 && !fresh.is_empty() {
                        let fname = f
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        rep.steps.push(Step {
                            artifact: fname.clone(),
                            tool: tool.to_string(),
                            why: format!("the challenge states the password '{pw}': try it here"),
                            result: format!("exit 0, {} new file(s)", fresh.len()),
                        });
                        for p in fresh {
                            let child = p
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            origin.insert(
                                p.clone(),
                                format!("{child} (opened {fname} with the password '{pw}')"),
                            );
                            chains.insert(p.clone(), vec![format!("Found the password '{pw}' stated in the challenge and used it on {fname} ({tool}); that produced {child}.")]);
                            queue.push_front((p, 1));
                            any_new = true;
                        }
                    }
                }
            }
            if any_new {
                continue 'outer;
            }
        }
        // Two same-size disk images that were too big to read may be two of the three disks of a RAID 5.
        if rep.stopped.is_empty() && !raid_tried {
            raid_tried = true;
            let mut pair: Option<(PathBuf, PathBuf)> = None;
            for (i, a) in big.iter().enumerate() {
                for b in &big[i + 1..] {
                    let (la, lb) = (
                        std::fs::metadata(a).map(|m| m.len()).unwrap_or(0),
                        std::fs::metadata(b).map(|m| m.len()).unwrap_or(1),
                    );
                    if pair.is_none() && la == lb && la >= 1 << 20 {
                        pair = Some((a.clone(), b.clone()));
                    }
                }
            }
            if let Some((a, b)) = pair {
                let an = a
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let bn = b
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let why = "two disk images of the same size: they may be two of the three disks of a RAID 5 (the third is their XOR)";
                match crate::raid::find_layout(&a, &b) {
                    Ok(Some(f)) if f.score >= 3 => {
                        let dest = out_dir.join("raid5_rebuilt.img");
                        let res = match crate::raid::assemble(&a, &b, &f.layout, &dest) {
                            Ok(n) => {
                                big_ok.insert(dest.clone());
                                origin.insert(
                                    dest.clone(),
                                    format!("raid5_rebuilt.img (rebuilt from {an} and {bn})"),
                                );
                                chains.insert(
                                    dest.clone(),
                                    vec![format!(
                                        "Rebuilt a RAID 5 array from {an} and {bn}: {}.",
                                        f.layout.describe()
                                    )],
                                );
                                queue.push_front((dest, 1));
                                format!(
                                    "rebuilt {n} bytes as raid5_rebuilt.img: {}",
                                    f.layout.describe()
                                )
                            }
                            Err(e) => format!("could not write the rebuilt array: {e}"),
                        };
                        rep.steps.push(Step {
                            artifact: format!("{an}, {bn}"),
                            tool: "builtin_raid5".into(),
                            why: why.into(),
                            result: res,
                        });
                        continue 'outer;
                    }
                    other => {
                        let res = match other {
                        Ok(_) => "no disk order, parity layout and chunk size gave a readable partition table or file system".to_string(),
                        Err(e) => format!("could not read the images: {e}"),
                    };
                        rep.steps.push(Step {
                            artifact: format!("{an}, {bn}"),
                            tool: "builtin_raid5".into(),
                            why: why.into(),
                            result: res,
                        });
                    }
                }
            }
        }
        break;
    }
    if rep.stopped.is_empty() {
        rep.stopped = "finished: nothing left to look at".into();
    }
    Ok(rep)
}

pub fn render(r: &AutoReport) -> String {
    let mut s = String::new();
    s += &format!(
        "Looked at {} file(s), ran {} step(s). {}\n\n",
        r.artifacts_seen,
        r.steps.len(),
        r.stopped
    );
    if !r.flags.iter().any(|f| f.likely) && r.flags.is_empty() {
        s += "No flag found. This search only follows common layered tricks (hidden or nested files, encodings, metadata, deleted files).\nThe step list below shows what was tried; the next move is yours.\n";
    } else {
        let (likely, possible): (Vec<&FlagFound>, Vec<&FlagFound>) =
            r.flags.iter().partition(|f| f.likely);
        if !likely.is_empty() {
            s += "Found:\n";
            for f in &likely {
                s += &format!("  {}\n    how: {}\n", f.text, f.how);
            }
        }
        if !possible.is_empty() {
            s += "Possible flags (the shape fits but the start is not a usual flag word, so they may be noise):\n";
            for f in &possible {
                s += &format!("  {}\n    how: {}\n", f.text, f.how);
            }
        }
        s += "\nHow it was solved (the path, in order):\n";
        for (i, f) in r.flags.iter().enumerate() {
            if r.flags.len() > 1 {
                s += &format!("  For {}:\n", f.text);
            }
            for (n, line) in f.chain.iter().enumerate() {
                s += &format!("    {}. {line}\n", n + 1);
            }
            if i + 1 < r.flags.len() {
                s += "\n";
            }
        }
        s += "Next time you can repeat these moves by hand with the tool menu; each step above names its tool.\n";
    }
    if !r.notes.is_empty() {
        s += "\nThings worth a look:\n";
        for n in &r.notes {
            s += &format!("  {n}\n");
        }
    }
    if !r.leads.is_empty() {
        s += "\nLeads this tool cannot follow (it is offline and never opens or connects to anything):\n";
        for l in &r.leads {
            s += &format!("  [{}] {}\n    found in: {}\n", l.kind, l.text, l.how);
            for (n, c) in l.chain.iter().enumerate() {
                s += &format!("      {}. {c}\n", n + 1);
            }
        }
        if r.leads.iter().any(|l| l.kind == "hidden text") {
            s += "Hidden text: read it, and decode it further in the decode menu if it looks encoded.\n";
        }
        if r.leads.iter().any(|l| l.kind == "link") {
            s += "Links: open them yourself in a browser, only if the competition rules allow it. A video or page may hold the next clue or the flag (look at the video itself, its description, its captions and the comments). If you find an encoded string or a file there, bring it back to this tool.\n";
        }
        if r.leads.iter().any(|l| l.kind == "remote service") {
            s += "Remote services: connecting is an online step. Only connect to an address the competition gave you, and follow its rules.\n";
        }
    }
    s += "\nSteps (what was tried and why):\n";
    for (i, st) in r.steps.iter().enumerate() {
        s += &format!(
            "  {:>2}. {} on {}: {}\n      -> {}\n",
            i + 1,
            st.tool,
            st.artifact,
            st.why,
            st.result
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const MMLS: &str = "DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n      Slot      Start        End          Length       Description\n000:  Meta       0000000000   0000000000   0000000001   Primary Table (#0)\n001:  -------    0000000000   0000002047   0000002048   Unallocated\n002:  000:000    0000002048   0000032767   0000030720   DOS FAT16 (0x0e)\n";
    const FLS: &str = "r/r 4:\tkept.txt\nr/r * 6:\tgone.txt\nd/d 7:\tfolder\n";

    #[test]
    fn mmls_and_fls_are_read_correctly() {
        assert_eq!(parse_mmls(MMLS), vec![2048]);
        assert_eq!(
            parse_fls_deleted(FLS),
            vec![("6".to_string(), "gone.txt".to_string())]
        );
        assert!(parse_mmls("nothing useful").is_empty());
    }

    /// A fake set of tools with canned output, so the chaining can be tested without installing anything.
    struct Fake {
        out: PathBuf,
        calls: RefCell<Vec<String>>,
        missing: Vec<&'static str>,
    }

    impl Runner for Fake {
        fn available(&self, t: &str) -> bool {
            !self.missing.contains(&t)
        }
        fn out_dir(&self) -> PathBuf {
            self.out.clone()
        }
        fn run(&mut self, tool: &str, a: &Answers) -> Result<Output> {
            self.calls.borrow_mut().push(format!(
                "{tool} {:?}",
                a.iter().filter(|(k, _)| *k != "file").collect::<Vec<_>>()
            ));
            let ok = |s: &str| {
                Ok(Output {
                    stdout: s.into(),
                    stderr: String::new(),
                    exit: 0,
                })
            };
            match tool {
                "foremost" => {
                    std::fs::create_dir_all(self.out.join("foremost/zip"))?;
                    let mut z = Vec::new();
                    z.extend_from_slice(b"PK\x03\x04 layer two archive");
                    std::fs::write(self.out.join("foremost/zip/00000001.zip"), z)?;
                    ok("Foremost done")
                }
                "unzip_extract" => {
                    std::fs::create_dir_all(self.out.join("unzipped"))?;
                    std::fs::write(
                        self.out.join("unzipped/layer2.txt"),
                        "ZmxhZ3tsYXllcl90d29fZm91bmR9\n",
                    )?;
                    ok("inflating: layer2.txt")
                }
                "mmls" => ok(MMLS),
                "fls" => ok(FLS),
                "icat" => ok("flag{deleted_file}\n"),
                "ghidra_decompile" => {
                    ok("if (strcmp(param_1,\"open_sesame\") == 0) { puts(\"ok\"); }\n")
                }
                _ => ok(""),
            }
        }
    }

    fn fake(d: &Path, missing: Vec<&'static str>) -> Fake {
        std::fs::create_dir_all(d.join("out")).unwrap();
        Fake {
            out: d.join("out"),
            calls: RefCell::new(vec![]),
            missing,
        }
    }

    fn png_with(trailer: &[u8]) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        v.extend_from_slice(&[0; 17]);
        v.extend_from_slice(&[0, 0, 0, 0]);
        v.extend_from_slice(b"IEND\xae\x42\x60\x82");
        v.extend_from_slice(trailer);
        v
    }

    #[test]
    fn follows_a_png_to_a_zip_to_an_encoded_flag() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("layered.png");
        std::fs::write(&start, png_with(b"PK\x03\x04 data")).unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        let calls = f.calls.borrow().join(" | ");
        assert!(calls.contains("foremost"), "{calls}");
        assert!(calls.contains("unzip_extract"), "{calls}");
        assert!(
            r.flags.iter().any(|x| x.text == "flag{layer_two_found}"),
            "{:#?}",
            r.flags
        );
        let how = &r
            .flags
            .iter()
            .find(|x| x.text == "flag{layer_two_found}")
            .unwrap()
            .how;
        assert!(how.contains("layer2.txt"), "{how}");
    }

    #[test]
    fn chains_mmls_to_fls_to_icat_and_finds_the_deleted_file() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("disk.img");
        let mut img = vec![0u8; 2 << 20];
        img[510] = 0x55;
        img[511] = 0xaa;
        std::fs::write(&start, img).unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        let calls = f.calls.borrow().join(" | ");
        assert!(
            calls.contains("mmls") && calls.contains("fls") && calls.contains("icat"),
            "{calls}"
        );
        assert!(calls.contains("\"offset\", \"2048\""), "{calls}");
        assert!(calls.contains("\"inode\", \"6\""), "{calls}");
        assert!(
            r.flags.iter().any(|x| x.text == "flag{deleted_file}"),
            "{:#?}",
            r.flags
        );
    }

    #[test]
    fn a_missing_tool_is_skipped_and_reported_not_fatal() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("a.png");
        std::fs::write(&start, png_with(b"")).unwrap();
        let mut f = fake(
            d.path(),
            vec!["zsteg", "pngcheck", "exiftool", "zbarimg", "tesseract"],
        );
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        assert!(
            r.steps
                .iter()
                .filter(|s| !s.tool.starts_with("builtin_") && !s.tool.starts_with("script_"))
                .all(|s| s.result.starts_with("skipped"))
        );
        assert!(
            r.steps
                .iter()
                .any(|s| s.tool == "builtin_pngfix" && s.result.starts_with("exit 0")),
            "the built-in PNG check works without any outside tool"
        );
        assert!(render(&r).contains("No flag found"));
    }

    #[test]
    fn a_fact_learnt_later_gives_the_earlier_file_one_more_gate_run() {
        let d = tempfile::tempdir().unwrap();
        let first = d.path().join("first.txt");
        let later = d.path().join("later.txt");
        std::fs::write(&first, "nothing to learn here").unwrap();
        std::fs::write(&later, "the password is 'hunter22'").unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve_many(&mut f, &[first, later], &Config::default()).unwrap();
        let gates = |name: &str| {
            r.steps
                .iter()
                .filter(|s| s.artifact == name && s.tool == "script_gates")
                .count()
        };
        assert_eq!(gates("first.txt"), 2, "{:#?}", r.steps);
        assert_eq!(gates("later.txt"), 1, "{:#?}", r.steps);
    }

    #[test]
    fn the_same_content_is_not_examined_twice_and_depth_is_capped() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("loop.png");
        std::fs::write(&start, png_with(b"PK\x03\x04 data")).unwrap();
        let mut f = fake(d.path(), vec![]);
        let cfg = Config {
            max_depth: 0,
            ..Config::default()
        };
        let r = solve(&mut f, &start, &cfg).unwrap();
        assert_eq!(
            r.artifacts_seen, 1,
            "children must not be explored beyond max_depth"
        );
        let cfg2 = Config {
            max_steps: 2,
            ..Config::default()
        };
        let r2 = solve(&mut fake(d.path(), vec![]), &start, &cfg2).unwrap();
        assert!(r2.stopped.contains("step limit"));
        assert!(r2.steps.len() <= 2);
    }

    #[test]
    fn links_are_found_and_cleaned() {
        let v = find_links(
            "see https://youtu.be/abc123, and (www.example.test/x). also YOUTUBE.com/watch?v=1;",
        );
        assert_eq!(
            v,
            vec![
                "https://youtu.be/abc123",
                "www.example.test/x",
                "YOUTUBE.com/watch?v=1"
            ]
        );
        assert!(find_links("no links here").is_empty());
    }

    #[test]
    fn an_mp3_with_a_link_in_its_tags_gives_a_lead_not_a_fetch() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("song.mp3");
        let mut b = b"ID3\x03\x00\x00\x00\x00\x00\x20".to_vec();
        b.extend_from_slice(b"TXXXcomment https://youtu.be/dQw4w9WgXcQ more");
        b.extend_from_slice(&[0xff, 0xfb, 0x90, 0x00, 1, 2, 3, 4]);
        std::fs::write(&start, b).unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        let calls = f.calls.borrow().join(" | ");
        assert!(
            calls.contains("exiftool") && calls.contains("sox_spectrogram"),
            "{calls}"
        );
        assert_eq!(r.leads.len(), 1, "{:#?}", r.leads);
        assert!(r.leads[0].text.contains("youtu.be/dQw4w9WgXcQ"));
        let text = render(&r);
        assert!(text.contains("never opens or connects"), "{text}");
    }

    #[test]
    fn links_in_16_bit_text_in_encoded_strings_and_services_are_found() {
        // ID3 frames often store text as UTF-16LE.
        let mut b = b"ID3\x03\x00\x00\x00\x00\x00\x20WXXX\x01".to_vec();
        for u in "https://youtu.be/AAAAAAAAAAA".encode_utf16() {
            b.extend_from_slice(&u.to_le_bytes());
        }
        assert!(
            String::from_utf8_lossy(&b).find("youtu.be").is_none(),
            "plain scan alone must miss it"
        );
        assert!(utf16_views(&b).iter().any(|v| {
            find_links(v)
                .iter()
                .any(|l| l.contains("youtu.be/AAAAAAAAAAA"))
        }));
        // base64 of "see https://example.test/video"
        let enc = "c2VlIGh0dHBzOi8vZXhhbXBsZS50ZXN0L3ZpZGVv";
        let hidden = links_in_encoded(&format!("note: {enc} end"));
        assert_eq!(hidden.len(), 1, "{hidden:?}");
        assert!(hidden[0].1.contains("example.test/video"));
        let svc = find_services("connect with: nc pwn.ctf.test 31337 or 10.1.2.3:9000.");
        assert_eq!(svc, vec!["10.1.2.3:9000", "pwn.ctf.test 31337"]);
    }

    #[test]
    fn the_write_up_names_every_move_in_order() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("layered.png");
        std::fs::write(&start, png_with(b"PK\x03\x04 data")).unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        let flag = r
            .flags
            .iter()
            .find(|x| x.text == "flag{layer_two_found}")
            .unwrap();
        let joined = flag.chain.join("\n");
        assert!(
            flag.chain[0].starts_with("Started with the file layered.png"),
            "{joined}"
        );
        let i_fore = joined.find("foremost").unwrap();
        let i_unzip = joined.find("unzip_extract").unwrap();
        assert!(i_fore < i_unzip, "{joined}");
        assert!(joined.contains("base64"), "{joined}");
        assert!(render(&r).contains("How it was solved"));
    }

    #[test]
    fn boilerplate_links_and_binary_garbage_are_not_leads() {
        assert!(find_links("see http://www.w3.org/2001/XMLSchema-instance and http://upx.sf.net and http://afflib.org/tcpflow/").is_empty());
        let v = find_links("https://youtu.be/dQw4w9WgXcQ\u{0}TSSE\u{1}Lavf more");
        assert_eq!(v, vec!["https://youtu.be/dQw4w9WgXcQ"]);
        assert_eq!(
            find_links("go to https://ctf.example.org/clue now"),
            vec!["https://ctf.example.org/clue"]
        );
    }

    #[test]
    fn dns_labels_and_icmp_ttls_are_put_together() {
        let dns = "ZmxhZ3tkbnNf.exfil.test\nZXhmaWx9.exfil.test\n";
        let d = derived_texts("tshark_dns_names", dns);
        assert_eq!(d[0].0, "ZmxhZ3tkbnNfZXhmaWx9");
        let decoded = crate::decode::try_all(&d[0].0);
        assert!(
            decoded.iter().any(|x| x.text == "flag{dns_exfil}"),
            "{:?}",
            decoded.iter().map(|x| &x.text).collect::<Vec<_>>()
        );
        let icmp = "10.0.0.5\t73\t\n10.0.0.5\t67\t\n10.0.0.5\t77\t\n10.0.0.5\t80\t\n";
        assert_eq!(derived_texts("tshark_icmp", icmp)[0].0, "ICMP");
        assert!(derived_texts("tshark_icmp", "a\t1\t\n").is_empty());
        assert!(derived_texts("strings", "x").is_empty());
    }

    #[test]
    fn unknown_prefix_text_is_only_a_possible_flag_and_rendered_pictures_are_not_scanned() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("n.txt");
        std::fs::write(&start, "noise ubc{smnausk} and flag{real_one}").unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        let likely: Vec<_> = r
            .flags
            .iter()
            .filter(|x| x.likely)
            .map(|x| x.text.as_str())
            .collect();
        let possible: Vec<_> = r
            .flags
            .iter()
            .filter(|x| !x.likely)
            .map(|x| x.text.as_str())
            .collect();
        assert_eq!(likely, vec!["flag{real_one}"]);
        assert_eq!(possible, vec!["ubc{smnausk}"]);
        let text = render(&r);
        assert!(text.contains("Possible flags"), "{text}");
        // a picture the search drew itself is not scanned for flag-shaped noise
        let pic = d.path().join("spectrogram.png");
        std::fs::write(&pic, png_with(b"zzz ubc{noise_in_pixels} zzz")).unwrap();
        let mut f2 = fake(d.path(), vec![]);
        let r2 = solve(&mut f2, &pic, &Config::default()).unwrap();
        assert!(r2.flags.is_empty(), "{:?}", r2.flags);
        let calls = f2.calls.borrow().join(" | ");
        assert!(
            calls.contains("zbarimg") && calls.contains("tesseract") && !calls.contains("zsteg"),
            "{calls}"
        );
    }

    #[test]
    fn tones_and_repairs_show_up_as_notes() {
        let d = tempfile::tempdir().unwrap();
        let wav = d.path().join("call.wav");
        std::fs::write(&wav, crate::synth::dtmf_wav(8000, "31337")).unwrap();
        let mut f = fake(d.path(), vec!["mediainfo", "sox_spectrogram"]);
        let r = solve(&mut f, &wav, &Config::default()).unwrap();
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("DTMF") && n.contains("31337")),
            "{:?}",
            r.notes
        );
        let png = d.path().join("strip.png");
        let mut p = crate::synth::synthetic_png(20, 40);
        crate::synth::lower_png_height(&mut p, 5);
        std::fs::write(&png, p).unwrap();
        let mut g = fake(d.path(), vec![]);
        let r2 = solve(&mut g, &png, &Config::default()).unwrap();
        assert!(
            r2.notes.iter().any(|n| n.contains("raised to 40")),
            "{:?}",
            r2.notes
        );
        assert!(render(&r2).contains("Things worth a look"));
    }

    #[test]
    fn text_challenges_are_solved_with_built_in_checks_only() {
        let d = tempfile::tempdir().unwrap();
        let flag = "flag{binary_digits}";
        let bits: String = flag.bytes().map(|b| format!("{b:08b}")).collect();
        let plain = "The old lighthouse keeper climbed the spiral staircase every evening to light the great lamp, and the ships that passed in the dark trusted that small flame to guide them safely past the rocks. Nobody in the village ever thanked him, but when the storms came they all slept soundly knowing the light was burning, and the proof is flag{caesar_is_old} for anyone who looks.";
        let caesar = crate::classic::shift_text(plain, 7);
        let mut hex = String::new();
        let data = b"\x0c\x94 flag{from_firmware} \x00";
        for (i, c) in data.chunks(16).enumerate() {
            let mut raw = vec![c.len() as u8, 0, (i * 16) as u8, 0];
            raw.extend_from_slice(c);
            let sum = raw.iter().fold(0u8, |a, b| a.wrapping_add(*b));
            raw.push(0u8.wrapping_sub(sum));
            hex += &format!(
                ":{}\n",
                raw.iter().map(|b| format!("{b:02X}")).collect::<String>()
            );
        }
        hex += ":00000001FF\n";
        for (name, content, want) in [
            ("a.txt", bits, "flag{binary_digits}"),
            ("b.txt", caesar, "flag{caesar_is_old}"),
            ("c.hex", hex, "flag{from_firmware}"),
        ] {
            let p = d.path().join(name);
            std::fs::write(&p, content).unwrap();
            let mut f = fake(d.path(), vec![]);
            let r = solve(&mut f, &p, &Config::default()).unwrap();
            assert!(
                r.flags.iter().any(|x| x.likely && x.text == want),
                "{name}: {:?} notes {:?}",
                r.flags,
                r.notes
            );
        }
    }

    #[test]
    fn whitespace_text_and_bit_grids_are_handled_by_the_loop() {
        let d = tempfile::tempdir().unwrap();
        let bits: String = "flag{white_space}"
            .bytes()
            .map(|b| format!("{b:08b}"))
            .collect();
        let ws: String = bits
            .chars()
            .map(|c| if c == '0' { ' ' } else { '\u{2003}' })
            .collect();
        let p = d.path().join("blank.txt");
        std::fs::write(&p, ws + "\n").unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &p, &Config::default()).unwrap();
        assert!(
            r.flags
                .iter()
                .any(|x| x.likely && x.text == "flag{white_space}"),
            "{:?}",
            r.flags
        );
        let g = d.path().join("grid.txt");
        std::fs::write(&g, vec!["0110101101011010110"; 19].join("\n")).unwrap();
        let mut f2 = fake(d.path(), vec![]);
        let r2 = solve(&mut f2, &g, &Config::default()).unwrap();
        assert!(
            r2.notes.iter().any(|n| n.contains("Grid:")),
            "{:?}",
            r2.notes
        );
    }

    #[test]
    fn compared_strings_come_from_gdb_lines_and_decompiled_calls() {
        let gdb = "CMP strcmp 'AAAAAAAAAAAAAAAA' 's3cr3t_pw'\nCMP memcmp 'x' 'hello world' n=11\nTRACE-END\n";
        let v = compared_strings(gdb);
        assert_eq!(v, vec!["s3cr3t_pw", "hello world"]);
        let c = "  iVar1 = strcmp(param_1,\"open_sesame\");\n  if (iVar1 == 0) {\n  puts(\"x\");";
        assert_eq!(compared_strings(c), vec!["open_sesame"]);
        assert!(compared_strings("nothing here, strcmp only").is_empty());
        assert!(compared_strings("CMP strcmp 'C_2.2.5' 'GLIBC_2.34'").is_empty());
        let f = follow_ups("gdb_trace", gdb, 0, Path::new("p"), Path::new("."));
        assert_eq!(f.len(), 2);
        assert!(
            f.iter()
                .all(|a| a.tool == "builtin_try" && a.answers.iter().any(|(k, _)| *k == "guess"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_guess_is_tried_as_argument_and_standard_input() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        // Programs only start inside a sandbox; CI installs one, so this does run there.
        if crate::confine::command(Path::new("/usr/bin/true"), &[], d.path(), &[]).is_err() {
            return;
        }
        let prog = d.path().join("check");
        std::fs::write(&prog, "#!/bin/sh\nread line\nif [ \"$1\" = \"s3cr3t\" ] && [ \"$line\" = \"s3cr3t\" ]; then echo 'flag{guessed}'; else echo nope; fi\n").unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o644)).unwrap();
        let out = try_guess(&prog, d.path(), "s3cr3t");
        assert!(out.contains("flag{guessed}"), "{out}");
        assert!(try_guess(&prog, d.path(), "wrong").contains("nope"));
        assert!(
            !try_guess(&prog, d.path(), "wrong")
                .trim_end()
                .contains('\n')
        );
    }

    #[test]
    fn trying_a_guess_on_a_program_needs_the_run_opt_in() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("prog");
        let mut bytes = b"\x7fELF\x02\x01\x01".to_vec();
        bytes.extend(vec![0u8; 300]);
        std::fs::write(&p, &bytes).unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &p, &Config::default()).unwrap();
        let tried: Vec<_> = r.steps.iter().filter(|s| s.tool == "builtin_try").collect();
        assert_eq!(tried.len(), 1, "{:?}", r.steps);
        assert!(tried[0].result.contains("--run"), "{}", tried[0].result);
        let d2 = tempfile::tempdir().unwrap();
        let p2 = d2.path().join("prog");
        std::fs::write(&p2, &bytes).unwrap();
        let mut f2 = fake(d2.path(), vec![]);
        let cfg = Config {
            run_programs: true,
            ..Config::default()
        };
        let r2 = solve(&mut f2, &p2, &cfg).unwrap();
        let t2: Vec<_> = r2
            .steps
            .iter()
            .filter(|s| s.tool == "builtin_try")
            .collect();
        assert_eq!(t2.len(), 1);
        assert!(!t2[0].result.contains("--run"), "{}", t2[0].result);
    }

    #[test]
    fn a_flag_xored_inside_a_program_is_found_without_running_it() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("prog");
        let mut bytes = b"\x7fELF\x02\x01\x01".to_vec();
        bytes.extend(vec![0u8; 200]);
        bytes.extend("flag{xor_in_the_data}".bytes().map(|b| b ^ 0x5a));
        bytes.extend(vec![0u8; 64]);
        std::fs::write(&p, &bytes).unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &p, &Config::default()).unwrap();
        assert!(
            r.flags
                .iter()
                .any(|x| x.text == "flag{xor_in_the_data}" && x.likely),
            "{:?}",
            r.flags
        );
        assert!(r.steps.iter().any(|s| s.tool == "builtin_binscan"));
    }

    #[test]
    fn the_time_limit_stops_the_search_and_keeps_what_was_found() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.txt");
        std::fs::write(&p, "flag{found_before_the_clock}").unwrap();
        let mut f = fake(d.path(), vec![]);
        let cfg = Config {
            max_seconds: 0,
            ..Config::default()
        };
        let r = solve(&mut f, &p, &cfg).unwrap();
        assert!(r.stopped.contains("time limit"), "{}", r.stopped);
    }

    #[test]
    fn flag_formats_shown_in_the_challenge_text_are_not_finds() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("description.txt");
        std::fs::write(&p, "Submit it as picoCTF{XXXXXXXX} please").unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &p, &Config::default()).unwrap();
        assert!(r.flags.is_empty(), "{:?}", r.flags);
    }

    #[test]
    fn archives_get_the_extractor() {
        let rep = crate::triage::triage(
            b"\xfd7zXZ\x00\x00\x04rest of an xz file....",
            "a.xz",
            crate::triage::DEFAULT_FLAG_PATTERN,
        )
        .unwrap();
        assert_eq!(rep.kind, Kind::Xz);
        let a = plan_for(&rep, Path::new("a.xz"), &Config::default());
        assert!(a.iter().any(|x| x.tool == "sevenzip_extract"));
        let mut tar = vec![0u8; 600];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(crate::triage::detect(&tar), Kind::Tar);
        assert_eq!(crate::triage::detect(b"BZh91AY&SY...."), Kind::Bzip2);
    }

    #[test]
    fn upx_test_success_queues_the_unpack() {
        let v = follow_ups("upx_test", "[OK]", 0, Path::new("p"), Path::new("."));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].tool, "upx_unpack");
        assert!(follow_ups("upx_test", "not packed", 2, Path::new("p"), Path::new(".")).is_empty());
    }

    #[test]
    fn a_plain_text_flag_needs_no_tools() {
        let d = tempfile::tempdir().unwrap();
        let start = d.path().join("n.txt");
        std::fs::write(&start, "hello flag{plain_text_flag} bye").unwrap();
        let mut f = fake(d.path(), vec![]);
        let r = solve(&mut f, &start, &Config::default()).unwrap();
        assert!(r.flags.iter().any(|x| x.text == "flag{plain_text_flag}"));
        assert!(f.calls.borrow().is_empty());
    }

    #[test]
    fn rsa_keys_and_labelled_moduli_are_recognised() {
        assert!(looks_rsa(b"-----BEGIN PUBLIC KEY-----\nMIIB"));
        let n = "9".repeat(60);
        assert!(looks_rsa(format!("n1:{n}\nc1:12\ne:5\n").as_bytes()));
        assert!(looks_rsa(format!("{{\"N\": \"{n}\"}}").as_bytes()));
        assert!(!looks_rsa(b"hello world, nothing numeric here"));
        assert!(!looks_rsa(b"n=12"));
    }

    #[test]
    fn power_and_modulus_puzzles_are_recognised() {
        let p = "9".repeat(30);
        assert!(looks_crypto_puzzle(
            format!("p={p}\ng=2\nprint(pow(g,x,p))").as_bytes()
        ));
        assert!(looks_crypto_puzzle(b"c = DES.new(key, DES.MODE_ECB)"));
        assert!(!looks_crypto_puzzle(b"just a sentence"));
    }

    #[test]
    fn ping_readings_are_written_as_files() {
        let dir = std::env::temp_dir().join(format!("icmp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = "10.0.0.1\t102\t48\n10.0.0.1\t108\t49\n10.0.0.1\t97\t50\n10.0.0.1\t103\t51\n";
        let files = icmp_files(out, &dir);
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"icmp-ttl.bin".to_string()), "{names:?}");
        assert_eq!(std::fs::read(dir.join("icmp-ttl.bin")).unwrap(), b"flag");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn passwords_the_challenge_states_are_found() {
        let c = "Comment : I hid something with this password '5bdae6bb388d42ef73570336d8babd42'. Can you see it?";
        assert_eq!(
            find_passwords(c),
            vec!["5bdae6bb388d42ef73570336d8babd42".to_string()]
        );
        assert_eq!(
            find_passwords("the password is hunter2!"),
            vec!["hunter2!".to_string()]
        );
        assert!(find_passwords("nothing to see, no secrets here").is_empty());
    }
}
