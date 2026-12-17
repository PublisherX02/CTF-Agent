//! The "Tools practice" lessons run the app's real tools on small example files.
//!
//! When a tool is not installed, a recorded run of that tool on the same file is shown instead,
//! and labelled as recorded, so the lesson on reading its output still works.

use crate::builder::Answers;
use crate::session::{Session, find_in_path};
use std::path::Path;

pub struct Lab {
    /// What the student types after `tool`.
    pub name: &'static str,
    id: &'static str,
    /// Settings the lesson always uses, on top of the file.
    fixed: &'static [(&'static str, &'static str)],
    /// The setting a third word fills, if any.
    extra: Option<&'static str>,
    sample: &'static str,
}

macro_rules! lab {
    ($name:literal, $id:literal, $fixed:expr, $extra:expr) => {
        Lab {
            name: $name,
            id: $id,
            fixed: $fixed,
            extra: $extra,
            sample: include_str!(concat!("../lab_files/", $name, ".sample")),
        }
    };
}

pub const LABS: &[Lab] = &[
    lab!("file", "file", &[], None),
    lab!("strings", "strings", &[], None),
    lab!("exiftool", "exiftool", &[], None),
    lab!("binwalk", "binwalk", &[], None),
    lab!("zsteg", "zsteg", &[], None),
    lab!("steghide", "steghide_extract", &[], Some("pass")),
    lab!(
        "tshark",
        "tshark_summary",
        &[("view", "http_requests")],
        None
    ),
    lab!("rizin", "rizin_info", &[("view", "strings")], None),
    lab!("objdump", "objdump", &[], None),
    lab!("ghidra", "ghidra_decompile", &[], None),
    lab!("pngcheck", "pngcheck", &[("text", "yes")], None),
    lab!("sqlite", "sqlite_dump", &[], None),
    lab!("pdftotext", "pdftotext", &[], None),
    lab!("readelf", "readelf", &[("part", "symbols")], None),
];

const SHOWN: usize = 6000;

/// The lab and file a `tool NAME FILE [SETTING]` line asks for.
pub fn parse(line: &str) -> Result<(&'static Lab, &str, Option<&str>), String> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let names: Vec<&str> = LABS.iter().map(|l| l.name).collect();
    let help = format!("Type: tool NAME FILE. The names are: {}.", names.join(", "));
    let (Some(name), Some(file)) = (words.get(1), words.get(2)) else {
        return Err(help);
    };
    let lab = LABS.iter().find(|l| l.name == *name).ok_or(help)?;
    if file.contains(['/', '\\']) || file.starts_with('.') {
        return Err("Only the files of this problem. Type 'ls' to see them.".into());
    }
    Ok((lab, file, words.get(3).copied()))
}

/// What a lab shows when its tool is not there.
pub fn recorded(lab: &Lab) -> String {
    lab.sample.replace('\r', "")
}

/// The decompiler prints pages of its own log around the code. Its script marks where the code
/// begins (`// ===== name`) and ends (`// decompiled N functions`); keep only that.
fn code_only(text: &str) -> String {
    let Some(start) = text.find("// =====") else {
        return text.to_string();
    };
    let mut out = Vec::new();
    for line in text[start..].lines() {
        let line = line
            .split_once("DecompileAll.java>")
            .map_or(line, |(_, rest)| rest.trim_start());
        let line = line
            .trim_end()
            .trim_end_matches("(GhidraScript)")
            .trim_end();
        out.push(line);
        if line.starts_with("// decompiled") {
            break;
        }
    }
    out.join("\n")
}

fn shorten(text: &str) -> String {
    let mut s: String = text
        .lines()
        .map(|l| l.chars().take(160).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    if s.len() > SHOWN {
        let mut cut = SHOWN;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s += "\n... (shortened)";
    }
    s
}

/// Run the real tool on a file of the problem folder: what it printed, and whether it ended
/// well. `Ok(None)` means it is not installed.
fn real(
    session: &mut Session,
    lab: &Lab,
    path: &Path,
    extra: Option<&str>,
) -> anyhow::Result<Option<(String, bool)>> {
    let mut answers = Answers::new();
    answers.insert("file".into(), path.to_string_lossy().into_owned());
    for (k, v) in lab.fixed {
        answers.insert((*k).into(), (*v).into());
    }
    if let (Some(k), Some(v)) = (lab.extra, extra) {
        answers.insert(k.into(), v.into());
    }
    let (inv, _) = session.plan(lab.id, &answers)?;
    if find_in_path(&inv.binary).is_none() {
        return Ok(None);
    }
    let done = session.run(&inv)?;
    let mut text = done.stdout;
    if lab.name == "ghidra" {
        text = code_only(&text);
    } else {
        text.push_str(&done.stderr);
    }
    if lab.name == "steghide" {
        let got = session.out().join("steghide-extracted.bin");
        if let Ok(bytes) = std::fs::read(&got) {
            text.push_str(&String::from_utf8_lossy(&bytes));
            let _ = std::fs::remove_file(got);
        }
    }
    Ok(Some((text, done.exit_code == 0 && !done.timed_out)))
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\\', ':']) && !name.starts_with('.')
}

/// Do what a `tool` line says, in the problem folder `dir`. Returns what to show.
pub fn run(session: &mut Session, dir: &Path, line: &str) -> Result<String, String> {
    let (command, save) = match line.rsplit_once('>') {
        Some((c, s)) => (c, Some(s.trim())),
        None => (line, None),
    };
    let (lab, file, extra) = parse(command)?;
    let path = dir.join(file);
    if !path.is_file() {
        return Err(format!("No file called '{file}' here. Type 'ls'."));
    }
    // A tool that is missing, fails or says nothing must not leave the lesson stuck.
    let instead = |why: &str| {
        let note = format!(
            "({} {why}. This is a recorded run on the same file.)\n",
            lab.name
        );
        (recorded(lab), note)
    };
    let (text, note) = match real(session, lab, &path, extra) {
        Ok(Some((t, true))) if !t.trim().is_empty() => (t, String::new()),
        Ok(Some(_)) => instead("did not finish properly here"),
        Ok(None) => instead("is not installed here"),
        Err(_) => instead("could not be started here"),
    };
    match save {
        Some(to) if plain_name(to) => {
            std::fs::write(dir.join(to), &text).map_err(|e| e.to_string())?;
            Ok(format!("{note}Saved to {to}."))
        }
        Some(_) => Err("Give a plain file name after >.".into()),
        None => Ok(format!("{note}{}", shorten(&text))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_code_of_a_decompiler_run_is_kept() {
        let log = "openjdk version\nINFO  SCRIPT: x (HeadlessAnalyzer)\n\
                   INFO  DecompileAll.java> // ===== check at 00401000 (GhidraScript)\n\
                   int check(void)\n{\n}\n// decompiled 1 functions\nINFO  REPORT: done\n";
        assert_eq!(
            code_only(log),
            "// ===== check at 00401000\nint check(void)\n{\n}\n// decompiled 1 functions"
        );
        assert_eq!(code_only("no markers here"), "no markers here");
    }
}
