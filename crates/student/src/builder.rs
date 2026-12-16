//! Turns a student's answers into a command line, safely.
//!
//! The command is a program name plus a list of separate arguments. It is never joined
//! into a shell string, so nothing a student types can add a second command or an option.

use crate::catalogue::{ArgvItem, Param, ParamKind, ToolEntry};
use anyhow::{Result, bail};
use std::collections::BTreeMap;
use std::path::Path;

pub type Answers = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub tool_id: String,
    pub binary: String,
    pub argv: Vec<String>,
}

impl Invocation {
    /// The command as a student could paste it into a terminal. For display only: it is
    /// never executed through a shell.
    pub fn display(&self) -> String {
        let mut parts = vec![quote(&self.binary)];
        parts.extend(self.argv.iter().map(|a| quote(a)));
        parts.join(" ")
    }
}

fn quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=,@%+".contains(c));
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

const MAX_TEXT: usize = 4096;

/// Check one answer against its parameter. Returns the value to use.
pub fn validate_answer(p: &Param, raw: &str) -> Result<String> {
    let v = raw.trim_end_matches(['\r', '\n']);
    if v.is_empty() {
        if let Some(d) = &p.default {
            return validate_nonempty(p, d);
        }
        if p.required {
            bail!("an answer is required");
        }
        return Ok(String::new());
    }
    validate_nonempty(p, v)
}

fn validate_nonempty(p: &Param, v: &str) -> Result<String> {
    if v.len() > MAX_TEXT {
        bail!("too long");
    }
    if v.chars().any(|c| c.is_control()) {
        bail!("control characters are not allowed");
    }
    match p.kind {
        ParamKind::File => {
            let path = Path::new(v);
            let meta = std::fs::metadata(path).map_err(|_| anyhow::anyhow!("no such file: {v}"))?;
            if !meta.is_file() {
                bail!("not a regular file: {v}");
            }
            Ok(std::fs::canonicalize(path)?
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string())
        }
        ParamKind::Text => {
            if v.starts_with('-') {
                bail!("text may not start with '-'");
            }
            if let Some(pat) = &p.pattern
                && !regex::Regex::new(pat)?.is_match(v)
            {
                bail!("does not match the expected form");
            }
            Ok(v.to_string())
        }
        ParamKind::Choice => {
            if p.choices.iter().any(|c| c == v) {
                Ok(v.to_string())
            } else {
                bail!("choose one of: {}", p.choices.join(", "))
            }
        }
        ParamKind::YesNo => match v.to_ascii_lowercase().as_str() {
            "y" | "yes" => Ok("yes".into()),
            "n" | "no" => Ok("no".into()),
            _ => bail!("answer yes or no"),
        },
        ParamKind::Int => {
            let n: i64 = v
                .parse()
                .map_err(|_| anyhow::anyhow!("not a whole number"))?;
            if let Some(min) = p.min
                && n < min
            {
                bail!("must be at least {min}");
            }
            if let Some(max) = p.max
                && n > max
            {
                bail!("must be at most {max}");
            }
            Ok(n.to_string())
        }
    }
}

fn fill(template: &str, values: &Answers, workdir: &str, support: &str) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(j) = after.find('}') {
            let name = &after[..j];
            if name == "workdir" {
                out.push_str(workdir);
            } else if name == "support" {
                out.push_str(support);
            } else if let Some(v) = values.get(name) {
                out.push_str(v);
            }
            rest = &after[j + 1..];
        } else {
            out.push_str(&rest[i..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

/// Build the command for `entry` from the student's `answers` (parameter id to raw text).
/// Every answer is validated again here, so this is the one place that decides.
pub fn build(entry: &ToolEntry, answers: &Answers, workdir: &Path) -> Result<Invocation> {
    for k in answers.keys() {
        if entry.param(k).is_none() {
            bail!("unknown parameter '{k}'");
        }
    }
    let mut values = Answers::new();
    for p in &entry.params {
        let raw = answers.get(&p.id).map(String::as_str).unwrap_or("");
        let v = validate_answer(p, raw).map_err(|e| anyhow::anyhow!("{}: {e}", p.id))?;
        values.insert(p.id.clone(), v);
    }
    let wd = workdir.to_string_lossy().replace('\\', "/");
    // Support files (such as the Ghidra script) live in a sibling folder of the output folder.
    let sp = workdir
        .parent()
        .map(|p| p.join("support"))
        .unwrap_or_else(|| workdir.join("support"))
        .to_string_lossy()
        .replace('\\', "/");
    let mut argv = Vec::new();
    for item in &entry.argv {
        match item {
            ArgvItem::Plain(s) => argv.push(fill(s, &values, &wd, &sp)),
            ArgvItem::IfYes { if_yes, add } => {
                if values.get(if_yes).map(String::as_str) == Some("yes") {
                    argv.extend(add.iter().map(|a| fill(a, &values, &wd, &sp)));
                }
            }
            ArgvItem::IfSet { if_set, add } => {
                if values.get(if_set).is_some_and(|v| !v.is_empty()) {
                    argv.extend(add.iter().map(|a| fill(a, &values, &wd, &sp)));
                }
            }
            ArgvItem::ByChoice { by_choice } => {
                let p = entry.param(by_choice).expect("validated at load");
                let chosen = values.get(by_choice).cloned().unwrap_or_default();
                if let Some(pieces) = p.emit_by_choice.get(&chosen) {
                    argv.extend(pieces.iter().map(|a| fill(a, &values, &wd, &sp)));
                }
            }
        }
    }
    Ok(Invocation {
        tool_id: entry.id.clone(),
        binary: entry.binary.clone(),
        argv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::Catalogue;

    fn answers(pairs: &[(&str, &str)]) -> Answers {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn sample_file() -> tempfile::NamedTempFile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), b"data").unwrap();
        f
    }

    #[test]
    fn builds_separate_arguments_and_applies_defaults() {
        let cat = Catalogue::embedded().unwrap();
        let f = sample_file();
        let inv = build(
            cat.get("strings").unwrap(),
            &answers(&[("file", f.path().to_str().unwrap())]),
            Path::new("/w"),
        )
        .unwrap();
        assert_eq!(inv.binary, "strings");
        assert_eq!(&inv.argv[..3], ["-a", "-n", "6"]);
        assert_eq!(inv.argv.len(), 4);
    }

    #[test]
    fn a_shell_injection_attempt_stays_one_argument() {
        let cat = Catalogue::embedded().unwrap();
        let f = sample_file();
        let inv = build(
            cat.get("steghide_info").unwrap(),
            &answers(&[
                ("file", f.path().to_str().unwrap()),
                ("pass", "x; touch /tmp/pwned $(id) `id`"),
            ]),
            Path::new("/w"),
        )
        .unwrap();
        assert_eq!(inv.argv[2], "-p");
        assert_eq!(
            inv.argv[3], "x; touch /tmp/pwned $(id) `id`",
            "kept as a single argument"
        );
        assert!(
            inv.display().contains("'x; touch"),
            "display quotes it for pasting"
        );
    }

    #[test]
    fn option_smuggling_is_refused() {
        let cat = Catalogue::embedded().unwrap();
        let f = sample_file();
        let e = build(
            cat.get("steghide_info").unwrap(),
            &answers(&[("file", f.path().to_str().unwrap()), ("pass", "--help")]),
            Path::new("/w"),
        );
        assert!(e.is_err());
    }

    #[test]
    fn missing_file_choice_int_and_unknown_answers_are_refused() {
        let cat = Catalogue::embedded().unwrap();
        let strings = cat.get("strings").unwrap();
        assert!(
            build(
                strings,
                &answers(&[("file", "/no/such/file")]),
                Path::new("/w")
            )
            .is_err()
        );
        let f = sample_file();
        let fp = f.path().to_str().unwrap();
        assert!(
            build(
                strings,
                &answers(&[("file", fp), ("minlen", "abc")]),
                Path::new("/w")
            )
            .is_err()
        );
        assert!(
            build(
                strings,
                &answers(&[("file", fp), ("minlen", "9999")]),
                Path::new("/w")
            )
            .is_err()
        );
        assert!(
            build(
                strings,
                &answers(&[("file", fp), ("extra", "1")]),
                Path::new("/w")
            )
            .is_err()
        );
        let vol = cat.get("vol3").unwrap();
        assert!(
            build(
                vol,
                &answers(&[("file", fp), ("plugin", "windows.pslist; id")]),
                Path::new("/w")
            )
            .is_err()
        );
    }

    #[test]
    fn choices_flags_and_optional_pieces_expand() {
        let cat = Catalogue::embedded().unwrap();
        let f = sample_file();
        let fp = f.path().to_str().unwrap();
        let t = build(
            cat.get("tshark_summary").unwrap(),
            &answers(&[("file", fp), ("view", "tcp_conversations")]),
            Path::new("/w"),
        )
        .unwrap();
        assert_eq!(t.argv[0], "-r");
        assert_eq!(t.argv[2], "-q");
        assert_eq!(t.argv[3], "-z");
        assert!(t.argv.contains(&"conv,tcp".to_string()));
        let ex = build(
            cat.get("exiftool").unwrap(),
            &answers(&[("file", fp), ("everything", "y")]),
            Path::new("/w"),
        )
        .unwrap();
        assert!(ex.argv.contains(&"-a".to_string()));
        let ex2 = build(
            cat.get("exiftool").unwrap(),
            &answers(&[("file", fp)]),
            Path::new("/w"),
        )
        .unwrap();
        assert!(!ex2.argv.contains(&"-a".to_string()));
        let x = build(
            cat.get("xxd").unwrap(),
            &answers(&[("file", fp), ("length", "64")]),
            Path::new("/w"),
        )
        .unwrap();
        assert_eq!(&x.argv[..2], ["-l", "64"]);
        let x2 = build(
            cat.get("xxd").unwrap(),
            &answers(&[("file", fp)]),
            Path::new("/w"),
        )
        .unwrap();
        assert_eq!(x2.argv.len(), 1);
    }

    #[test]
    fn workdir_placeholder_is_filled() {
        let cat = Catalogue::embedded().unwrap();
        let f = sample_file();
        let inv = build(
            cat.get("steghide_extract").unwrap(),
            &answers(&[("file", f.path().to_str().unwrap())]),
            Path::new("C:\\w\\out"),
        )
        .unwrap();
        assert!(
            inv.argv
                .contains(&"C:/w/out/steghide-extracted.bin".to_string())
        );
    }
}
