//! Tool entries: one data file per tool, compiled into the binary.
//!
//! A student cannot add or change an entry at run time, because the entries are not read
//! from disk when the program runs. There is no parameter kind for a host, address or URL,
//! so no entry can ask the student for a target to reach.

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    /// A file on this machine. It is copied into the work folder before use.
    File,
    /// Free text. Never allowed to start with "-", so it cannot smuggle in an option.
    Text,
    /// One of a fixed list.
    Choice,
    /// yes or no.
    YesNo,
    /// A whole number, optionally bounded.
    Int,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Param {
    pub id: String,
    pub prompt: String,
    pub kind: ParamKind,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub choices: Vec<String>,
    /// For `choice`: what each choice adds to the command, as separate arguments.
    #[serde(default)]
    pub emit_by_choice: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    #[serde(default)]
    pub help: Option<String>,
}

/// One piece of the command line. Every piece becomes separate arguments: nothing is ever
/// joined into a shell string.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum ArgvItem {
    /// Text with optional `{param_id}` placeholders, as one argument.
    Plain(String),
    /// Add these arguments only if the yes/no parameter was answered yes.
    IfYes { if_yes: String, add: Vec<String> },
    /// Add these arguments only if the parameter has a non-empty value.
    IfSet { if_set: String, add: Vec<String> },
    /// Add the arguments listed for the chosen value of a choice parameter.
    ByChoice { by_choice: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolEntry {
    pub id: String,
    pub name: String,
    pub category: String,
    pub summary: String,
    pub binary: String,
    #[serde(default)]
    pub argv: Vec<ArgvItem>,
    #[serde(default)]
    pub params: Vec<Param>,
    #[serde(default)]
    pub output_hint: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// How to install it on Kali or Debian.
    #[serde(default)]
    pub install_hint: String,
    /// Licence note: the tool runs as a separate program, never embedded.
    #[serde(default)]
    pub license_note: String,
    /// True only after this exact command line has been run against a real install.
    #[serde(default)]
    pub command_verified: bool,
    /// Shown before the command runs, for tools that execute or modify things.
    #[serde(default)]
    pub warning: Option<String>,
    /// A made-up challenge and what the output must contain, used by `selftest`.
    #[serde(default)]
    pub selftest: Option<SelfTest>,
}

/// An imaginary analysis: run this tool on a fixture file and check the response.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfTest {
    /// Parameter answers. A value starting with `@` names a fixture file.
    pub answers: BTreeMap<String, String>,
    /// Every one of these must appear in the output (case-insensitive).
    #[serde(default)]
    pub expect: Vec<String>,
    /// Files that must exist in the output folder afterwards.
    #[serde(default)]
    pub expect_files: Vec<String>,
    #[serde(default)]
    pub expect_exit: Option<i32>,
}

fn default_timeout() -> u64 {
    60
}

/// The only programs an entry may start. A new one is refused until it is added here and the
/// entry's command line is approved in `tools.approved`, so both show up in review. Nothing on
/// the list may be a shell, an interpreter, a password cracker or a tool that talks to other
/// machines.
pub const ALLOWED_BINARIES: &[&str] = &[
    "7z",
    "ROPgadget",
    "RsaCtfTool",
    "analyzeHeadless",
    "apktool",
    "binwalk",
    "bulk_extractor",
    "capa",
    "capinfos",
    "diec",
    "exiftool",
    "factor",
    "ffmpeg",
    "ffprobe",
    "file",
    "fls",
    "foremost",
    "fsstat",
    "gdb",
    "gpg",
    "icat",
    "identify",
    "jadx",
    "mediainfo",
    "mmls",
    "nm",
    "nth",
    "objdump",
    "olevba",
    "openssl",
    "pdf-parser",
    "pdfid",
    "pdftotext",
    "pngcheck",
    "pwn",
    "pyinstxtractor",
    "readelf",
    "reglookup",
    "rizin",
    "rz-bin",
    "sox",
    "sqlite3",
    "sstv",
    "steghide",
    "stegsnow",
    "strings",
    "tcpflow",
    "tesseract",
    "tshark",
    "tsk_recover",
    "unzip",
    "upx",
    "vol",
    "xortool",
    "xxd",
    "zbarimg",
    "zsteg",
];

/// Files the tools need, written into the work folder's `support/` at start.
pub const SUPPORT_FILES: &[(&str, &str)] = &[
    (
        "DecompileAll.java",
        include_str!("../support/DecompileAll.java"),
    ),
    ("trace_cmp.py", include_str!("../support/trace_cmp.py")),
    ("dump_mem.py", include_str!("../support/dump_mem.py")),
    ("angr_find.py", include_str!("../support/angr_find.py")),
    ("rsa_find.py", include_str!("../support/rsa_find.py")),
    ("crypto_find.py", include_str!("../support/crypto_find.py")),
    ("extragates.py", include_str!("../support/extragates.py")),
    ("invert.py", include_str!("../support/invert.py")),
    ("checkfn.py", include_str!("../support/checkfn.py")),
    ("gates.py", include_str!("../support/gates.py")),
    ("cryptogates.py", include_str!("../support/cryptogates.py")),
    ("run_script.py", include_str!("../support/run_script.py")),
    ("blackbox.py", include_str!("../support/blackbox.py")),
    // C sources the script builds with gcc when the user allows programs to be started.
    ("native_trace.c", include_str!("../support/native_trace.c")),
    ("native_cmp.c", include_str!("../support/native_cmp.c")),
    (
        "trace_input.txt",
        include_str!("../support/trace_input.txt"),
    ),
];

/// Menu order of the groups.
pub const CATEGORY_ORDER: &[&str] = &[
    "First look",
    "Files and images",
    "Hidden data (stego)",
    "Forensics",
    "Reverse engineering",
    "Audio and video",
    "Crypto and decoding",
];

pub const ENTRY_SOURCES: &[(&str, &str)] = &[
    ("file", include_str!("../tools/file.json")),
    ("sstv_decode", include_str!("../tools/sstv_decode.json")),
    ("unzip_pass", include_str!("../tools/unzip_pass.json")),
    ("sevenzip_pass", include_str!("../tools/sevenzip_pass.json")),
    (
        "tshark_http_objects",
        include_str!("../tools/tshark_http_objects.json"),
    ),
    (
        "tshark_http_forms",
        include_str!("../tools/tshark_http_forms.json"),
    ),
    ("strings", include_str!("../tools/strings.json")),
    ("xxd", include_str!("../tools/xxd.json")),
    ("exiftool", include_str!("../tools/exiftool.json")),
    ("binwalk", include_str!("../tools/binwalk.json")),
    ("pngcheck", include_str!("../tools/pngcheck.json")),
    ("zsteg", include_str!("../tools/zsteg.json")),
    ("steghide_info", include_str!("../tools/steghide_info.json")),
    (
        "steghide_extract",
        include_str!("../tools/steghide_extract.json"),
    ),
    ("unzip_list", include_str!("../tools/unzip_list.json")),
    ("olevba", include_str!("../tools/olevba.json")),
    (
        "tshark_summary",
        include_str!("../tools/tshark_summary.json"),
    ),
    ("vol3", include_str!("../tools/vol3.json")),
    ("mmls", include_str!("../tools/mmls.json")),
    ("fls", include_str!("../tools/fls.json")),
    ("checksec", include_str!("../tools/checksec.json")),
    ("readelf", include_str!("../tools/readelf.json")),
    ("objdump", include_str!("../tools/objdump.json")),
    (
        "rizin_functions",
        include_str!("../tools/rizin_functions.json"),
    ),
    ("ropgadget", include_str!("../tools/ropgadget.json")),
    ("xortool", include_str!("../tools/xortool.json")),
    ("nth", include_str!("../tools/nth.json")),
    ("rsactftool", include_str!("../tools/rsactftool.json")),
    (
        "apktool_decode",
        include_str!("../tools/apktool_decode.json"),
    ),
    (
        "bulk_extractor",
        include_str!("../tools/bulk_extractor.json"),
    ),
    ("capinfos", include_str!("../tools/capinfos.json")),
    ("factor", include_str!("../tools/factor.json")),
    ("foremost", include_str!("../tools/foremost.json")),
    ("fsstat", include_str!("../tools/fsstat.json")),
    (
        "ghidra_decompile",
        include_str!("../tools/ghidra_decompile.json"),
    ),
    ("gpg_packets", include_str!("../tools/gpg_packets.json")),
    ("icat", include_str!("../tools/icat.json")),
    ("identify", include_str!("../tools/identify.json")),
    (
        "jadx_decompile",
        include_str!("../tools/jadx_decompile.json"),
    ),
    ("mediainfo", include_str!("../tools/mediainfo.json")),
    ("nm", include_str!("../tools/nm.json")),
    (
        "openssl_rsa_pub",
        include_str!("../tools/openssl_rsa_pub.json"),
    ),
    ("openssl_x509", include_str!("../tools/openssl_x509.json")),
    ("pdf_parser", include_str!("../tools/pdf_parser.json")),
    ("pdfid", include_str!("../tools/pdfid.json")),
    ("pdftotext", include_str!("../tools/pdftotext.json")),
    ("reglookup", include_str!("../tools/reglookup.json")),
    ("rizin_info", include_str!("../tools/rizin_info.json")),
    (
        "sox_spectrogram",
        include_str!("../tools/sox_spectrogram.json"),
    ),
    ("sqlite_dump", include_str!("../tools/sqlite_dump.json")),
    ("strings_utf16", include_str!("../tools/strings_utf16.json")),
    ("tcpflow", include_str!("../tools/tcpflow.json")),
    ("tesseract", include_str!("../tools/tesseract.json")),
    ("unzip_extract", include_str!("../tools/unzip_extract.json")),
    (
        "sevenzip_extract",
        include_str!("../tools/sevenzip_extract.json"),
    ),
    ("tsk_recover", include_str!("../tools/tsk_recover.json")),
    ("gdb_trace", include_str!("../tools/gdb_trace.json")),
    ("zbarimg", include_str!("../tools/zbarimg.json")),
    (
        "ffmpeg_audio_wav",
        include_str!("../tools/ffmpeg_audio_wav.json"),
    ),
    ("ffmpeg_frames", include_str!("../tools/ffmpeg_frames.json")),
    ("ffprobe", include_str!("../tools/ffprobe.json")),
    ("stegsnow", include_str!("../tools/stegsnow.json")),
    (
        "tshark_dns_names",
        include_str!("../tools/tshark_dns_names.json"),
    ),
    ("tshark_icmp", include_str!("../tools/tshark_icmp.json")),
    ("upx_test", include_str!("../tools/upx_test.json")),
    ("diec", include_str!("../tools/diec.json")),
    ("gdb_memdump", include_str!("../tools/gdb_memdump.json")),
    (
        "pyinstxtractor",
        include_str!("../tools/pyinstxtractor.json"),
    ),
    ("capa", include_str!("../tools/capa.json")),
    ("upx_unpack", include_str!("../tools/upx_unpack.json")),
];

#[derive(Debug, Clone)]
pub struct Catalogue {
    pub tools: Vec<ToolEntry>,
}

impl ToolEntry {
    pub fn param(&self, id: &str) -> Option<&Param> {
        self.params.iter().find(|p| p.id == id)
    }

    pub fn validate(&self) -> Result<()> {
        let ident = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        if !ident(&self.id) {
            bail!(
                "tool id '{}' must be lowercase letters, digits and underscores",
                self.id
            );
        }
        if self.binary.is_empty()
            || self.binary.contains(['/', '\\', ' ', '\t'])
            || self.binary.starts_with('-')
        {
            bail!("{}: binary must be a bare program name", self.id);
        }
        if !ALLOWED_BINARIES.contains(&self.binary.as_str()) {
            bail!(
                "{}: '{}' is not one of the programs the student edition may start",
                self.id,
                self.binary
            );
        }
        let mut seen = BTreeSet::new();
        for p in &self.params {
            if !ident(&p.id) {
                bail!("{}: parameter id '{}' is invalid", self.id, p.id);
            }
            if !seen.insert(p.id.clone()) {
                bail!("{}: duplicate parameter '{}'", self.id, p.id);
            }
            if p.kind == ParamKind::Choice {
                if p.choices.is_empty() {
                    bail!("{}: choice '{}' has no choices", self.id, p.id);
                }
                for (k, v) in &p.emit_by_choice {
                    if !p.choices.contains(k) {
                        bail!(
                            "{}: emit_by_choice names '{}' which is not a choice",
                            self.id,
                            k
                        );
                    }
                    self.check_pieces(v)?;
                }
            }
            if let Some(pat) = &p.pattern {
                regex::Regex::new(pat)
                    .with_context(|| format!("{}: bad pattern for '{}'", self.id, p.id))?;
            }
            if let Some(d) = &p.default
                && p.kind == ParamKind::Choice
                && !p.choices.contains(d)
            {
                bail!("{}: default '{}' is not one of the choices", self.id, d);
            }
        }
        for item in &self.argv {
            match item {
                ArgvItem::Plain(s) => self.check_pieces(std::slice::from_ref(s))?,
                ArgvItem::IfYes { if_yes, add } => {
                    match self.param(if_yes) {
                        Some(p) if p.kind == ParamKind::YesNo => {}
                        _ => bail!(
                            "{}: if_yes '{}' must name a yes_no parameter",
                            self.id,
                            if_yes
                        ),
                    }
                    self.check_pieces(add)?;
                }
                ArgvItem::IfSet { if_set, add } => {
                    if self.param(if_set).is_none() {
                        bail!("{}: if_set '{}' names no parameter", self.id, if_set);
                    }
                    self.check_pieces(add)?;
                }
                ArgvItem::ByChoice { by_choice } => match self.param(by_choice) {
                    Some(p) if p.kind == ParamKind::Choice && !p.emit_by_choice.is_empty() => {}
                    _ => bail!(
                        "{}: by_choice '{}' must name a choice parameter with emit_by_choice",
                        self.id,
                        by_choice
                    ),
                },
            }
        }
        if let Some(st) = &self.selftest {
            for k in st.answers.keys() {
                if self.param(k).is_none() {
                    bail!(
                        "{}: selftest answers '{}' which is not a parameter",
                        self.id,
                        k
                    );
                }
            }
            if st.expect.is_empty() && st.expect_files.is_empty() && st.expect_exit.is_none() {
                bail!("{}: a selftest must expect something", self.id);
            }
        }
        Ok(())
    }

    /// Every `{name}` placeholder must be a known parameter or `workdir`.
    fn check_pieces(&self, pieces: &[String]) -> Result<()> {
        let re = regex::Regex::new(r"\{([A-Za-z0-9_]*)\}").expect("static pattern");
        for s in pieces {
            for cap in re.captures_iter(s) {
                let name = &cap[1];
                if name != "workdir" && name != "support" && self.param(name).is_none() {
                    bail!("{}: placeholder {{{}}} names no parameter", self.id, name);
                }
            }
            if s.contains("://") {
                bail!("{}: an entry may not contain a URL", self.id);
            }
        }
        Ok(())
    }
}

impl Catalogue {
    pub fn embedded() -> Result<Self> {
        let mut tools = Vec::new();
        let mut ids = BTreeSet::new();
        for (name, src) in ENTRY_SOURCES {
            let e: ToolEntry =
                serde_json::from_str(src).with_context(|| format!("tools/{name}.json"))?;
            if e.id != *name {
                bail!("tools/{name}.json declares id '{}'", e.id);
            }
            e.validate()?;
            if !ids.insert(e.id.clone()) {
                bail!("duplicate tool id {}", e.id);
            }
            tools.push(e);
        }
        Ok(Self { tools })
    }

    pub fn get(&self, id: &str) -> Option<&ToolEntry> {
        self.tools.iter().find(|t| t.id == id)
    }

    pub fn categories(&self) -> Vec<String> {
        let mut c: Vec<String> = self.tools.iter().map(|t| t.category.clone()).collect();
        c.sort_by_key(|n| {
            (
                CATEGORY_ORDER
                    .iter()
                    .position(|o| o == n)
                    .unwrap_or(usize::MAX),
                n.clone(),
            )
        });
        c.dedup();
        c
    }

    pub fn in_category(&self, cat: &str) -> Vec<&ToolEntry> {
        self.tools.iter().filter(|t| t.category == cat).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalogue_loads_and_validates() {
        let c = Catalogue::embedded().unwrap();
        assert!(c.tools.len() >= 20);
    }

    #[test]
    fn every_category_has_a_place_in_the_menu_order() {
        let c = Catalogue::embedded().unwrap();
        for cat in c.categories() {
            assert!(
                CATEGORY_ORDER.contains(&cat.as_str()),
                "category '{cat}' is not in CATEGORY_ORDER"
            );
        }
    }

    #[test]
    fn every_file_in_tools_folder_is_registered() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tools");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".json"))
            .map(|n| n.trim_end_matches(".json").to_string())
            .collect();
        on_disk.sort();
        let mut listed: Vec<String> = ENTRY_SOURCES.iter().map(|(n, _)| n.to_string()).collect();
        listed.sort();
        assert_eq!(
            on_disk, listed,
            "a tool file is on disk but not compiled in, or the reverse"
        );
    }

    fn entry(json: &str) -> Result<()> {
        let e: ToolEntry = serde_json::from_str(json)?;
        e.validate()
    }

    #[test]
    fn shells_interpreters_and_network_tools_are_refused() {
        for bin in [
            "bash",
            "python3",
            "curl",
            "nmap",
            "nc",
            "ssh",
            "cmd.exe",
            "Powershell",
            "hashcat",
            "john",
            "stegseek",
            "python3.12",
            "busybox",
            "env",
            "find",
            "awk",
        ] {
            let j =
                format!(r#"{{"id":"x","name":"x","category":"c","summary":"s","binary":"{bin}"}}"#);
            assert!(entry(&j).is_err(), "{bin} should be refused");
        }
    }

    #[test]
    fn urls_and_unknown_fields_and_bad_placeholders_are_refused() {
        let base = |extra: &str| {
            format!(
                r#"{{"id":"x","name":"x","category":"c","summary":"s","binary":"file"{extra}}}"#
            )
        };
        assert!(entry(&base(r#","argv":["http://example.com"]"#)).is_err());
        assert!(entry(&base(r#","needs_network":true"#)).is_err());
        assert!(entry(&base(r#","argv":["{nothing}"]"#)).is_err());
        assert!(entry(&base(r#","params":[{"id":"u","prompt":"p","kind":"url"}]"#)).is_err());
        assert!(entry(&base("")).is_ok());
    }

    /// Every command line the app can run, locked. A changed option (`gdb -ex`, `openssl
    /// s_client`, `tshark -i`) fails here until someone approves it with CTFA_APPROVE=1.
    #[test]
    fn every_command_line_is_the_approved_one() {
        let mut lines: Vec<String> = Catalogue::embedded()
            .unwrap()
            .tools
            .iter()
            .map(|t| {
                let choices: Vec<_> = t
                    .params
                    .iter()
                    .filter(|p| !p.emit_by_choice.is_empty())
                    .map(|p| (&p.id, &p.emit_by_choice))
                    .collect();
                // What may be typed into it is part of the command line too.
                let inputs: Vec<_> = t
                    .params
                    .iter()
                    .map(|p| (&p.id, p.kind, &p.pattern))
                    .collect();
                format!(
                    "{} | {} | {:?} | {:?} | {:?}",
                    t.id, t.binary, t.argv, choices, inputs
                )
            })
            .collect();
        lines.sort();
        let now = lines.join("\n") + "\n";
        let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tools.approved");
        if std::env::var_os("CTFA_APPROVE").is_some() {
            std::fs::write(file, &now).unwrap();
        }
        let approved = std::fs::read_to_string(file).unwrap_or_default();
        assert_eq!(
            approved.lines().collect::<Vec<_>>(),
            now.lines().collect::<Vec<_>>(),
            "a tool's command line changed; if that is intended, run the tests once with CTFA_APPROVE=1"
        );
    }

    #[test]
    fn binary_must_be_a_bare_name() {
        for bin in ["/bin/ls", "..\\x", "a b", "-x"] {
            let j = format!(
                r#"{{"id":"x","name":"x","category":"c","summary":"s","binary":"{}"}}"#,
                bin.replace('\\', "\\\\")
            );
            assert!(entry(&j).is_err(), "{bin}");
        }
    }
}
