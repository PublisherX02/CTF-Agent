//! The terminal menus. Everything reads from `input` and writes to `output` so tests can
//! drive it with a script.

use crate::builder::{Answers, validate_answer};
use crate::catalogue::{ParamKind, ToolEntry};
use crate::session::Session;
use crate::stage;
use crate::{agreement, decode, guide, organise, screen, triage, ui};
use anyhow::Result;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

pub(crate) fn ask(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    prompt: &str,
) -> Result<Option<String>> {
    write!(out, "{prompt}")?;
    out.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim_end_matches(['\r', '\n']).to_string()))
}

fn item(key: String, label: &str, group: Option<&str>) -> stage::Item {
    stage::Item {
        key,
        label: label.to_string(),
        group: group.map(str::to_string),
    }
}

pub(crate) fn pick(
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    title: &str,
    items: &[String],
    back: &str,
) -> Result<Option<usize>> {
    let prompt = ui::accent(ui::PROMPT);
    loop {
        let shown = stage::send(stage::Event::Menu(
            title.to_string(),
            items
                .iter()
                .enumerate()
                .map(|(i, label)| item((i + 1).to_string(), label, None))
                .chain([item("0".to_string(), back, None)])
                .collect(),
        ));
        if !shown {
            writeln!(out, "\n{}", ui::header(title))?;
            for (i, it) in items.iter().enumerate() {
                entry_line(out, i + 1, it)?;
            }
            writeln!(out, "{} {} {}", ui::side(), ui::dim("[0]"), back)?;
            writeln!(out, "{}", ui::footer())?;
        }
        let Some(a) = ask(input, out, if shown { "" } else { &prompt })? else {
            return Ok(None);
        };
        match a.trim().parse::<usize>() {
            Ok(0) => return Ok(None),
            Ok(n) if n <= items.len() => return Ok(Some(n - 1)),
            _ => writeln!(out, "Please type a number from the list.")?,
        }
    }
}

pub fn main_menu(
    session: &mut Session,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    ui::intro(out)?;
    writeln!(out, "{}", ui::banner())?;
    writeln!(out, "Work folder: {}", session.root.display())?;
    writeln!(out, "New here? Choose 9 to learn how to play.")?;
    loop {
        stage::scene(stage::Scene::Home);
        let choice = pick_main(input, out)?;
        stage::scene(match choice {
            Some(2) => stage::Scene::Crypto,
            Some(3) => stage::Scene::Reverse,
            Some(1 | 4) => stage::Scene::Forensics,
            Some(5) => stage::Scene::Hidden,
            Some(6) => stage::Scene::Practice,
            _ => stage::Scene::Home,
        });
        match choice {
            None => return Ok(()),
            Some(0) => solve_flow(session, input, out)?,
            Some(1) => triage_flow(session, input, out)?,
            Some(n @ 2..=5) => category_flow(session, n - 2, input, out)?,
            Some(6) => crate::practice::practice_flow(session, input, out)?,
            Some(7) => write!(out, "\n{}", crate::doctor::report(&session.catalogue))?,
            Some(_) => guide::show(input, out)?,
        }
    }
}

fn entry_line(out: &mut dyn Write, n: usize, text: &str) -> std::io::Result<()> {
    writeln!(
        out,
        "{} {} {text}",
        ui::side(),
        ui::accent(&format!("[{n}]"))
    )
}

/// The main menu, in three groups. Numbers run straight through the groups.
const MAIN: &[(&str, &[&str])] = &[
    ("PLAY", &["SOLVE A CHALLENGE automatically"]),
    (
        "TOOLBOX",
        &[
            "Look at a file (not sure what it is? start here)",
            "Crypto",
            "Reverse engineering",
            "Forensics",
            "Hidden data (steganography)",
        ],
    ),
    (
        "ACADEMY",
        &[
            "Practice: lessons and 94 problems, from first steps to hard",
            "Check what is installed",
            "How to play: a tour of this program",
        ],
    ),
];

fn pick_main(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<Option<usize>> {
    let total: usize = MAIN.iter().map(|(_, items)| items.len()).sum();
    loop {
        let mut entries = Vec::new();
        let mut n = 0;
        for (group, items) in MAIN {
            for (i, label) in items.iter().enumerate() {
                n += 1;
                entries.push(item(n.to_string(), label, (i == 0).then_some(*group)));
            }
        }
        entries.push(item("0".to_string(), "Quit", None));
        let shown = stage::send(stage::Event::Menu(
            "What do you want to do?".to_string(),
            entries,
        ));
        if !shown {
            writeln!(out, "\n{}", ui::header("What do you want to do?"))?;
            let mut n = 0;
            for (group, items) in MAIN {
                writeln!(out, "{}  {}", ui::side(), ui::warn(group))?;
                for label in *items {
                    n += 1;
                    entry_line(out, n, label)?;
                }
            }
            writeln!(out, "{} {} Quit", ui::side(), ui::dim("[0]"))?;
            writeln!(out, "{}", ui::footer())?;
        }
        let prompt = ui::accent(ui::PROMPT);
        let Some(a) = ask(input, out, if shown { "" } else { &prompt })? else {
            return Ok(None);
        };
        match a.trim().parse::<usize>() {
            Ok(0) => return Ok(None),
            Ok(n) if n <= total => return Ok(Some(n - 1)),
            _ => writeln!(out, "Please type a number from the list.")?,
        }
    }
}

fn triage_flow(session: &mut Session, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let Some(path) = ask(input, out, "\nWhich file? (path) ")? else {
        return Ok(());
    };
    let path = path.trim().trim_matches('"').to_string();
    if path.is_empty() {
        return Ok(());
    }
    let p = Path::new(&path);
    let bytes = match std::fs::read(p) {
        Ok(b) => b,
        Err(e) => {
            writeln!(out, "Cannot read that file: {e}")?;
            return Ok(());
        }
    };
    let staged = session.stage(p)?;
    let name = p
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let pat = ask(
        input,
        out,
        "Flag format as a pattern (Enter for the usual NAME{...} shape): ",
    )?
    .unwrap_or_default();
    let pattern = if pat.trim().is_empty() {
        triage::DEFAULT_FLAG_PATTERN.to_string()
    } else {
        pat.trim().to_string()
    };
    match triage::triage(&bytes, &name, &pattern) {
        Ok(report) => {
            writeln!(out, "\nFirst look at {name}\n{}", triage::render(&report))?;
            writeln!(out, "A read-only copy is in {}", staged.display())?;
            let ids: Vec<&str> = report.suggestions.iter().map(|s| s.tool_id).collect();
            let labels: Vec<String> = ids
                .iter()
                .filter_map(|id| session.catalogue.get(id))
                .map(|t| t.name.clone())
                .collect();
            if let Some(i) = pick(
                input,
                out,
                "Run one of the suggestions now?",
                &labels,
                "No, back to the menu",
            )? {
                let id = ids[i].to_string();
                let mut preset = Answers::new();
                if let Some(entry) = session.catalogue.get(&id)
                    && let Some(fp) = entry.params.iter().find(|p| p.kind == ParamKind::File)
                {
                    preset.insert(fp.id.clone(), path.clone());
                }
                run_tool(session, &id, preset, input, out)?;
            }
        }
        Err(e) => writeln!(out, "That flag pattern is not valid: {e}")?,
    }
    Ok(())
}

/// The files of a challenge: the file itself, or everything in its folder (at most 64).
pub fn challenge_files(given: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if given.is_dir() {
        let mut stack = vec![given.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let mut entries: Vec<_> = std::fs::read_dir(&dir)?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .collect();
            entries.sort();
            for p in entries {
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    files.push(p);
                }
            }
        }
        files.sort();
        files.truncate(64);
    } else {
        files.push(given.to_path_buf());
    }
    Ok(files)
}

fn yes(answer: Option<String>) -> bool {
    answer
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .starts_with('y')
}

/// The word in front of the brace in "Flag format: word{...}".
fn flag_word(text: &str) -> Option<String> {
    let head = &text[..text.find('{')?];
    let word: String = head
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    (word.len() >= 2).then_some(word)
}

fn solve_flow(session: &mut Session, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    write!(
        out,
        "\n{}",
        agreement::window("WARNING", agreement::SOLVE_WARNING)
    )?;
    if !yes(ask(
        input,
        out,
        "Continue with automatic solving? (yes/no) ",
    )?) {
        return Ok(());
    }
    let Some(path) = ask(input, out, "\nChallenge file or folder? (path) ")? else {
        return Ok(());
    };
    let path = path.trim().trim_matches('"').to_string();
    if path.is_empty() {
        return Ok(());
    }
    let files = match challenge_files(Path::new(&path)) {
        Ok(f) if !f.is_empty() => f,
        Ok(_) => {
            writeln!(out, "That folder is empty.")?;
            return Ok(());
        }
        Err(e) => {
            writeln!(out, "Cannot use that: {e}")?;
            return Ok(());
        }
    };
    let text = ask(
        input,
        out,
        "Paste the challenge text or flag format, on one line (Enter to skip): ",
    )?
    .unwrap_or_default();
    let kind = ask(
        input,
        out,
        "Type of challenge: crypto, reverse or forensics? (Enter to let the program decide) ",
    )?
    .unwrap_or_default();
    let run_programs = yes(ask(
        input,
        out,
        "May the program START the challenge's programs to test them? Only say yes inside a VM. (yes/no) ",
    )?);
    let deep = yes(ask(
        input,
        out,
        "Also run the slow tools, such as the Ghidra decompiler? (yes/no) ",
    )?);
    // A folder of its own for each challenge, so nothing carries over from the last one.
    let mut n = 1;
    while std::fs::symlink_metadata(session.root.join(format!("solve-{n}"))).is_ok() {
        n += 1;
    }
    let mut own = Session::open(&session.root.join(format!("solve-{n}")))?;
    let mut staged = Vec::new();
    for f in &files {
        match own.stage(f) {
            Ok(s) => staged.push(s),
            Err(e) => writeln!(out, "Left out {}: {e}", f.display())?,
        }
    }
    if staged.is_empty() {
        writeln!(out, "There is no file to work on.")?;
        return Ok(());
    }
    let description = own.inputs().join("description.txt");
    if !text.trim().is_empty() && !description.exists() {
        std::fs::write(&description, format!("{}\n", text.trim()))?;
        staged.push(description);
    }
    let mut cfg = crate::autosolve::Config {
        category: crate::category::Category::parse(kind.trim()),
        run_programs,
        deep,
        ..Default::default()
    };
    // A flag format typed here decides what counts as a flag, whatever its first word.
    if let Some(word) = flag_word(&text) {
        cfg.flag_pattern = format!("{word}\\{{[ -~]{{1,200}}?\\}}");
    }
    writeln!(out, "Working (this can take a while)...")?;
    out.flush()?;
    let mut runner = crate::autosolve::SessionRunner(&mut own);
    let searched = screen::mission("MISSION: SOLVING", || {
        crate::autosolve::solve_many(&mut runner, &staged, &cfg)
    });
    let report = match searched {
        Ok(r) => r,
        Err(e) => {
            writeln!(out, "The search failed: {e}")?;
            return Ok(());
        }
    };
    let likely: Vec<_> = report.flags.iter().filter(|f| f.likely).collect();
    if likely.is_empty() {
        writeln!(out, "\n{}", ui::warn("No flag found."))?;
    }
    for flag in &likely {
        writeln!(out, "\n  {} {}", ui::title("FLAG:"), ui::accent(&flag.text))?;
        writeln!(out, "  how: {}", organise::friendly(&flag.how))?;
    }
    if yes(ask(
        input,
        out,
        "\nShow everything that was tried? (yes/no) ",
    )?) {
        writeln!(
            out,
            "\n{}",
            organise::friendly(&crate::autosolve::render(&report))
        )?;
    }
    Ok(())
}

fn png_flow(session: &mut Session, input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let Some(path) = ask(input, out, "\nWhich PNG file? (path) ")? else {
        return Ok(());
    };
    let path = path.trim().trim_matches('"').to_string();
    if path.is_empty() {
        return Ok(());
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            writeln!(out, "Cannot read that file: {e}")?;
            return Ok(());
        }
    };
    write!(
        out,
        "{}",
        crate::pngfix::render(&crate::pngfix::check(&bytes))
    )?;
    match crate::pngfix::repair(&bytes) {
        Some(r) => {
            let name = Path::new(&path)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "picture".into());
            let dst = session.out().join(format!("{name}-repaired.png"));
            std::fs::write(&dst, &r.bytes)?;
            for n in &r.notes {
                writeln!(out, "Repair: {n}")?;
            }
            writeln!(
                out,
                "A repaired copy was written to {}. Open it and look at the whole picture. Your original is unchanged.",
                dst.display()
            )?;
        }
        None => writeln!(out, "Nothing to repair.")?,
    }
    Ok(())
}

fn audio_flow(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let Some(path) = ask(
        input,
        out,
        "\nWhich WAV file? (path; convert other formats with ffmpeg first) ",
    )?
    else {
        return Ok(());
    };
    let path = path.trim().trim_matches('"').to_string();
    if path.is_empty() {
        return Ok(());
    }
    match std::fs::read(&path)
        .map_err(anyhow::Error::from)
        .and_then(|b| crate::audio::parse_wav(&b))
    {
        Ok(w) => write!(out, "{}", crate::audio::render(&path, &w))?,
        Err(e) => writeln!(out, "Cannot use that file: {e}")?,
    }
    Ok(())
}

fn media_flow(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let Some(path) = ask(input, out, "\nWhich MP3 or MP4 file? (path) ")? else {
        return Ok(());
    };
    let path = path.trim().trim_matches('"').to_string();
    if path.is_empty() {
        return Ok(());
    }
    match std::fs::read(&path) {
        Ok(bytes) => writeln!(out, "\n{}", crate::media::explore(&bytes))?,
        Err(e) => writeln!(out, "Cannot read that file: {e}")?,
    }
    Ok(())
}

fn decode_flow(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let Some(text) = ask(
        input,
        out,
        "\nPaste the text to decode (or the path of a text file): ",
    )?
    else {
        return Ok(());
    };
    if text.trim().is_empty() {
        return Ok(());
    }
    // A path to a small file is read instead, so hidden characters survive without copy and paste.
    let text = match std::fs::metadata(text.trim().trim_matches('"')) {
        Ok(m) if m.is_file() && m.len() <= (1 << 20) => {
            std::fs::read(text.trim().trim_matches('"'))
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or(text)
        }
        _ => text,
    };
    let results = decode::try_all(text.trim());
    writeln!(out, "\nReadable results:")?;
    for d in &results {
        writeln!(
            out,
            "  [{}] {}",
            d.method,
            d.text.chars().take(300).collect::<String>()
        )?;
    }
    let all: Vec<String> = (1..=25)
        .map(|n| format!("  shift {n:>2}: {}", decode::rot(text.trim(), n)))
        .collect();
    if let Some(a) = ask(input, out, "Show all 25 Caesar shifts? (yes/no) ")?
        && a.trim().to_ascii_lowercase().starts_with('y')
    {
        for l in all {
            writeln!(out, "{l}")?;
        }
    }
    let bytes = text.trim().as_bytes();
    if let Some(a) = ask(input, out, "Try every single-byte XOR key on it? (yes/no) ")?
        && a.trim().to_ascii_lowercase().starts_with('y')
    {
        for (k, score, prev) in decode::xor_single_byte(bytes, 5) {
            writeln!(
                out,
                "  key 0x{k:02x} ({:.0}% readable): {prev}",
                score * 100.0
            )?;
        }
    }
    Ok(())
}

pub(crate) fn tool_flow(
    session: &mut Session,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    let names: Vec<String> = organise::CATEGORIES
        .iter()
        .map(|c| c.name.to_string())
        .collect();
    if let Some(c) = pick(input, out, "What kind of challenge?", &names, "Back")? {
        category_flow(session, c, input, out)?;
    }
    Ok(())
}

/// The jobs of one kind of challenge, then the tools for the chosen job.
fn category_flow(
    session: &mut Session,
    category: usize,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    let category = &organise::CATEGORIES[category];
    let jobs: Vec<String> = category.jobs.iter().map(|j| j.0.to_string()).collect();
    loop {
        let title = format!("{}: what do you want to do?", category.name);
        let Some(j) = pick(input, out, &title, &jobs, "Back")? else {
            return Ok(());
        };
        let (job, tools) = category.jobs[j];
        loop {
            let labels: Vec<String> = tools
                .iter()
                .map(|(id, name)| match session.catalogue.get(id) {
                    Some(t) => format!("{name} {}", ui::dim(&format!("({})", t.binary))),
                    None => format!("{name} {}", ui::dim("(built in)")),
                })
                .collect();
            let title = format!("{}: {job}", category.name);
            let Some(t) = pick(input, out, &title, &labels, "Back")? else {
                break;
            };
            match tools[t].0 {
                "@decode" => decode_flow(input, out)?,
                "@png" => png_flow(session, input, out)?,
                "@audio" => audio_flow(input, out)?,
                "@media" => media_flow(input, out)?,
                id => run_tool(session, id, Answers::new(), input, out)?,
            }
        }
    }
}

/// Ask for one value. An empty answer clears it; a wrong one says why and changes nothing.
fn set_param(
    entry: &ToolEntry,
    idx: usize,
    answers: &mut Answers,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    let p = &entry.params[idx];
    let mut prompt = p.prompt.clone();
    if p.kind == ParamKind::Choice {
        prompt += &format!(" [{}]", p.choices.join(" / "));
    }
    if p.kind == ParamKind::YesNo {
        prompt += " (yes/no)";
    }
    if let Some(help) = &p.help {
        writeln!(out, "  {}", ui::dim(help))?;
    }
    prompt += " (Enter to clear): ";
    let Some(raw) = ask(input, out, &prompt)? else {
        return Ok(());
    };
    let raw = raw.trim().to_string();
    let raw = if p.kind == ParamKind::File {
        raw.trim_matches('"').to_string()
    } else {
        raw
    };
    if raw.is_empty() {
        answers.remove(&p.id);
        return Ok(());
    }
    match validate_answer(p, &raw) {
        Ok(_) => {
            answers.insert(p.id.clone(), raw);
        }
        Err(e) => writeln!(out, "  {}", ui::warn(&e.to_string()))?,
    }
    Ok(())
}

fn form(entry: &ToolEntry, answers: &Answers, out: &mut dyn Write) -> Result<()> {
    writeln!(out, "\n{}", ui::title(organise::plain_name(&entry.id)))?;
    writeln!(out, "{}", entry.summary)?;
    let mut heading = "";
    for (i, p) in entry.params.iter().enumerate() {
        let part = if p.required || p.kind == ParamKind::File {
            "Target"
        } else {
            "Options"
        };
        if part != heading {
            heading = part;
            writeln!(out, " {}", ui::title(heading))?;
        }
        let value = match (answers.get(&p.id), &p.default) {
            (Some(v), _) => ui::accent(v),
            (None, Some(d)) if !d.is_empty() => format!("{d} {}", ui::dim("(usual)")),
            (None, _) if p.required => ui::warn("not set, needed"),
            _ => ui::dim("off"),
        };
        writeln!(
            out,
            "  {} {}: {value}",
            ui::accent(&format!("[{}]", i + 1)),
            p.prompt.trim_end_matches([' ', ':', '?'])
        )?;
    }
    Ok(())
}

pub fn run_tool(
    session: &mut Session,
    id: &str,
    preset: Answers,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    let entry = match session.catalogue.get(id) {
        Some(e) => e.clone(),
        None => {
            writeln!(out, "No such tool.")?;
            return Ok(());
        }
    };
    if let Some(w) = &entry.warning {
        writeln!(out, "{}", ui::warn(&format!("WARNING: {w}")))?;
    }
    if !entry.command_verified {
        writeln!(
            out,
            "(Note: this command line has not yet been tested against a real install. If it fails, check the tool's --help.)"
        )?;
    }
    let mut answers = preset;
    loop {
        form(&entry, &answers, out)?;
        match session.plan(id, &answers) {
            Ok((inv, _)) => writeln!(out, " Command: {}", ui::accent(&inv.display()))?,
            Err(_) => writeln!(out, " Command: {}", ui::dim("set the target first"))?,
        }
        writeln!(
            out,
            "  {} run it   {} back   {}",
            ui::accent("[r]"),
            ui::dim("[0]"),
            ui::dim("or a number to change that line")
        )?;
        let Some(a) = ask(input, out, &ui::accent(ui::PROMPT))? else {
            return Ok(());
        };
        match a.trim() {
            "0" => return Ok(()),
            "r" | "R" => {}
            other => {
                match other.parse::<usize>() {
                    Ok(n) if (1..=entry.params.len()).contains(&n) => {
                        set_param(&entry, n - 1, &mut answers, input, out)?;
                    }
                    _ => writeln!(out, "Type a number from the list, r, or 0.")?,
                }
                continue;
            }
        }
        let inv = match session.plan(id, &answers) {
            Ok((inv, _)) => inv,
            Err(e) => {
                writeln!(out, "{}", ui::warn(&format!("Cannot run that yet: {e}")))?;
                continue;
            }
        };
        writeln!(out, "\nThis will run:\n  {}", inv.display())?;
        let go = ask(input, out, "Run it? (yes/no) ")?.unwrap_or_default();
        if !go.trim().to_ascii_lowercase().starts_with('y') {
            writeln!(out, "Not run.")?;
            continue;
        }
        let ran = screen::mission("TOOL RUNNING", || {
            crate::log::line(&format!("RUN {}", inv.display()));
            session.run(&inv)
        });
        match ran {
            Ok(r) => {
                if r.timed_out {
                    writeln!(out, "It took too long and was stopped.")?;
                }
                writeln!(out, "\n{}", r.as_observation(6000))?;
                if !entry.output_hint.is_empty() {
                    writeln!(out, "\nWhat to look for: {}", entry.output_hint)?;
                }
                writeln!(out, "Output also saved in {}", session.out().display())?;
            }
            Err(e) => writeln!(out, "{e}")?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn run_script(script: &str, d: &Path) -> String {
        let mut s = Session::open(&d.join("work")).unwrap();
        let mut input = Cursor::new(script.to_string());
        let mut out = Vec::new();
        main_menu(&mut s, &mut input, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn quit_works_and_bad_input_is_corrected() {
        let d = tempfile::tempdir().unwrap();
        let out = run_script("banana\n99\n0\n", d.path());
        assert!(out.contains("Please type a number"));
    }

    #[test]
    fn decode_flow_decodes_base64() {
        let d = tempfile::tempdir().unwrap();
        let out = run_script("3\n1\n1\nZmxhZ3toaWRkZW59\nno\nno\n0\n0\n0\n", d.path());
        assert!(out.contains("[base64] flag{hidden}"), "{out}");
    }

    #[test]
    fn triage_flow_reports_and_stages_a_copy() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("note.txt");
        std::fs::write(&f, "hello CTF{menu_triage_works} bye").unwrap();
        let script = format!("2\n{}\n\n0\n0\n", f.display());
        let out = run_script(&script, d.path());
        assert!(out.contains("CTF{menu_triage_works}"), "{out}");
        assert!(out.contains("Suggested next steps"));
        assert!(d.path().join("work/inputs/note.txt").exists());
    }

    #[test]
    #[cfg_attr(
        windows,
        ignore = "python3 on Windows is an installer stub that floods the search"
    )]
    fn solving_a_folder_uses_the_typed_flag_format_and_shows_the_flag() {
        let d = tempfile::tempdir().unwrap();
        let ch = d.path().join("challenge");
        std::fs::create_dir(&ch).unwrap();
        // base64 of "demo{from_the_menu}"
        std::fs::write(ch.join("note.txt"), "ZGVtb3tmcm9tX3RoZV9tZW51fQ==").unwrap();
        let script = format!(
            "1\nyes\n{}\nFlag format: demo{{}}\n\nno\nno\nno\n0\n",
            ch.display()
        );
        let out = run_script(&script, d.path());
        assert!(out.contains("FLAG: demo{from_the_menu}"), "{out}");
        assert!(
            d.path()
                .join("work/solve-1/inputs/description.txt")
                .exists()
        );
    }

    #[test]
    fn declining_the_warning_solves_nothing() {
        let d = tempfile::tempdir().unwrap();
        let out = run_script("1\nno\n0\n", d.path());
        assert!(out.contains("immediate disqualification"), "{out}");
        assert!(!out.contains("Challenge file or folder?"), "{out}");
    }

    #[test]
    fn declining_to_run_does_not_run() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.bin");
        std::fs::write(&f, [0u8, 1, 2, 250]).unwrap();
        // forensics -> what is this file -> identify -> set the target -> run -> no
        let script = format!("5\n1\n1\n1\n{}\nr\nno\n0\n0\n0\n0\n", f.display());
        let out = run_script(&script, d.path());
        assert!(out.contains("This will run:"), "{out}");
        assert!(out.contains("Not run."));
        assert!(!d.path().join("work/session.jsonl").exists());
    }

    #[test]
    fn a_wrong_value_is_rejected_with_a_reason() {
        let d = tempfile::tempdir().unwrap();
        let script = "5\n1\n1\n1\n/no/such/file\nr\n0\n0\n0\n0\n";
        let out = run_script(script, d.path());
        assert!(out.contains("no such file"), "{out}");
        assert!(out.contains("Cannot run that yet"), "{out}");
    }

    #[test]
    fn options_change_the_command() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.bin");
        std::fs::write(&f, [0u8, 1, 2, 250]).unwrap();
        // identify -> set the target -> option 2 (short answer) = yes
        let script = format!("5\n1\n1\n1\n{}\n2\nyes\n0\n0\n0\n0\n", f.display());
        let out = run_script(&script, d.path());
        assert!(out.contains("Command: file -b "), "{out}");
    }
}
