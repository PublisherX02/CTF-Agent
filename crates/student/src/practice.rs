//! Practice: made-up problems solved in a terminal inside the program.
//!
//! Get started: every step is told, with what to look for. Easy: the robot shows each command and explains it. Medium: hints, and the next command if
//! asked. Hard: no help.

use crate::menu::{ask, pick, tool_flow};
use crate::practice_set::{Level, Problem, all};
use crate::practice_shell::{COMMANDS, run};
use crate::session::Session;
use crate::stage;
use crate::ui;
use anyhow::Result;
use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

const LEVELS: &[(Level, &str)] = &[
    (
        Level::GetStarted,
        "Get started: told what to type, what to look for, and why",
    ),
    (
        Level::Easy,
        "Easy: a companion shows and explains every step",
    ),
    (Level::Medium, "Medium: hints, and help when you ask"),
    (Level::Hard, "Hard: you work it out yourself"),
];

fn solved(root: &Path) -> BTreeSet<usize> {
    std::fs::read_to_string(root.join("solved.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect()
}

fn mark_solved(root: &Path, number: usize) {
    let mut set = solved(root);
    set.insert(number);
    let text: String = set.iter().map(|n| format!("{n}\n")).collect();
    // Losing the tick only means the problem shows as open again.
    let _ = std::fs::write(root.join("solved.txt"), text);
}

/// The coach speaks: in a speech bubble when the window is open, as a line otherwise.
fn say(out: &mut dyn Write, text: &str) -> std::io::Result<()> {
    if stage::say(text) {
        return Ok(());
    }
    writeln!(out, "{} {}", ui::magic("Sage:"), text)
}

/// Whether this level walks the student through every step.
fn guided(level: Level) -> bool {
    matches!(level, Level::GetStarted | Level::Easy)
}

/// The companion's next instruction on a guided problem.
fn guide_step(out: &mut dyn Write, p: &Problem, at: usize) -> std::io::Result<()> {
    match p.steps.get(at) {
        Some(s) => {
            let text = format!(
                "Step {} of {}.\nType:  {}\nWhy:  {}\nLook for:  {}",
                at + 1,
                p.steps.len(),
                s.command,
                s.why,
                s.observe
            );
            say(out, &text)
        }
        None => say(
            out,
            "You have seen the flag. Now hand it in: type  submit  then a space, then the flag \
             exactly as it appeared, from learn{ to }.",
        ),
    }
}

fn same_command(a: &str, b: &str) -> bool {
    a.split_whitespace().eq(b.split_whitespace())
}

/// Play one problem. `Ok(false)` means input ended.
fn play(
    session: &mut Session,
    p: &Problem,
    number: usize,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<bool> {
    let root = session.root.join("practice");
    let dir = root.join(format!("{number:02}"));
    // A fresh folder each time, so an earlier attempt cannot give the answer away.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    for (name, bytes) in &p.files {
        std::fs::write(dir.join(name), bytes)?;
    }
    writeln!(
        out,
        "\n{}",
        ui::header(&format!("#{number} {} - {}", p.field, p.title))
    )?;
    writeln!(out, "{} Goal: {}", ui::side(), p.goal)?;
    let names: Vec<&str> = p.files.iter().map(|f| f.0).collect();
    writeln!(out, "{} Files: {}", ui::side(), names.join(", "))?;
    writeln!(out, "{} Folder: {}", ui::side(), dir.display())?;
    writeln!(out, "{}", ui::footer())?;
    let extra = match p.level {
        Level::Medium => "  hint  help",
        _ => "",
    };
    writeln!(
        out,
        "Practice terminal. Type:  commands  submit FLAG  toolbox  back{extra}"
    )?;
    stage::send(stage::Event::Buttons(match p.level {
        Level::GetStarted | Level::Easy => vec!["hint", "ls", "commands", "back"],
        Level::Medium => vec!["hint", "help", "ls", "commands", "back"],
        Level::Hard => vec!["ls", "commands", "back"],
    }));
    let mut step = 0;
    let mut hints = 0;
    if guided(p.level) {
        guide_step(out, p, step)?;
    }
    loop {
        let Some(line) = ask(input, out, &ui::accent("practice$ "))? else {
            return Ok(false);
        };
        let line = line.trim();
        let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
        match verb {
            "" => {}
            "back" | "exit" | "quit" => {
                stage::send(stage::Event::Buttons(Vec::new()));
                return Ok(true);
            }
            "commands" => writeln!(out, "{COMMANDS}")?,
            "toolbox" | "tool" => tool_flow(session, input, out)?,
            "submit" => {
                if rest.trim() == p.flag {
                    mark_solved(&root, number);
                    writeln!(out, "{}", ui::accent("CORRECT. Problem solved."))?;
                    say(out, "What you used:")?;
                    for s in &p.steps {
                        writeln!(out, "     {}  {}", ui::title(&s.command), ui::dim(s.why))?;
                    }
                    stage::send(stage::Event::Buttons(Vec::new()));
                    say(
                        out,
                        "Correct! Well done. Pick the next one when you are ready.",
                    )?;
                    return Ok(true);
                }
                say(
                    out,
                    "Not quite. Copy the flag exactly, from learn{ to the closing }.",
                )?;
                writeln!(
                    out,
                    "{}",
                    ui::warn("Not that. Flags here look like learn{...}.")
                )?;
            }
            "hint" | "help" if p.level == Level::Hard => {
                say(
                    out,
                    "No help at this level. 'commands' lists what you can type.",
                )?;
            }
            "hint" if p.level == Level::Medium => {
                // The idea first, then the reason behind each step, never the command.
                let idea = match hints {
                    0 => Some(p.nudge.to_string()),
                    n => p
                        .steps
                        .get(n - 1)
                        .map(|s| format!("{}\nYou are looking for: {}.", s.why, s.observe)),
                };
                match idea {
                    Some(text) => {
                        hints += 1;
                        say(out, &format!("Hint {hints}: {text}"))?;
                    }
                    None => say(out, "No more hints. Type 'help' for the next command.")?,
                }
            }
            "help" if p.level == Level::Medium => match p.steps.get(step) {
                Some(s) => say(
                    out,
                    &format!("{}\nTry:  {}\nLook for:  {}", s.why, s.command, s.observe),
                )?,
                None => say(out, "You have run every step. Look for the flag above.")?,
            },
            "hint" | "help" => guide_step(out, p, step)?,
            _ => {
                let result = run(&dir, line);
                if result.ok {
                    writeln!(out, "{}", result.text)?;
                } else {
                    writeln!(out, "{}", ui::warn(&result.text))?;
                }
                let done = p.steps.get(step);
                if result.ok && done.is_some_and(|s| same_command(&s.command, line)) {
                    step += 1;
                    if guided(p.level) {
                        if let Some(s) = done {
                            writeln!(out, "{}", ui::dim(&format!("Notice: {}.", s.observe)))?;
                        }
                        guide_step(out, p, step)?;
                    }
                } else if p.level == Level::GetStarted
                    && let Some(s) = done
                {
                    say(
                        out,
                        &format!(
                            "That was not the step we are on. No harm done. Type exactly:  {}",
                            s.command
                        ),
                    )?;
                }
            }
        }
    }
}

pub fn practice_flow(
    session: &mut Session,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<()> {
    let problems = all();
    let root = session.root.join("practice");
    std::fs::create_dir_all(&root)?;
    loop {
        let done = solved(&root);
        let labels: Vec<String> = LEVELS
            .iter()
            .map(|(level, text)| {
                let of = |p: &Problem| p.level == *level;
                let total = problems.iter().filter(|p| of(p)).count();
                let won = problems
                    .iter()
                    .enumerate()
                    .filter(|(i, p)| of(p) && done.contains(&(i + 1)))
                    .count();
                format!("{text}  ({won}/{total})")
            })
            .collect();
        let title = "Practice: choose your level";
        let Some(l) = pick(input, out, title, &labels, "Back")? else {
            return Ok(());
        };
        let level = LEVELS[l].0;
        loop {
            let done = solved(&root);
            let list: Vec<(usize, &Problem)> = problems
                .iter()
                .enumerate()
                .filter(|(_, p)| p.level == level)
                .map(|(i, p)| (i + 1, p))
                .collect();
            let labels: Vec<String> = list
                .iter()
                .map(|(n, p)| {
                    let tick = if done.contains(n) { "[done] " } else { "" };
                    format!("{tick}{} {}", ui::dim(&format!("{}:", p.field)), p.title)
                })
                .collect();
            let Some(i) = pick(input, out, "Which problem?", &labels, "Back")? else {
                break;
            };
            let (number, p) = list[i];
            if !play(session, p, number, input, out)? {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_level_has_its_problems_of_several_kinds() {
        let problems = all();
        for (level, want) in [
            (Level::GetStarted, 10),
            (Level::Easy, 20),
            (Level::Medium, 20),
            (Level::Hard, 10),
        ] {
            let these: Vec<&Problem> = problems.iter().filter(|p| p.level == level).collect();
            assert_eq!(these.len(), want, "{level:?}");
            let kinds: BTreeSet<&str> = these.iter().map(|p| p.field).collect();
            assert_eq!(kinds.len(), 4, "{level:?}: {kinds:?}");
        }
        let flags: BTreeSet<&str> = problems.iter().map(|p| p.flag.as_str()).collect();
        assert_eq!(flags.len(), problems.len(), "a flag is used twice");
    }

    #[test]
    fn every_problem_can_be_solved_in_the_practice_terminal() {
        let mut failed = Vec::new();
        for (i, p) in all().iter().enumerate() {
            let d = tempfile::tempdir().unwrap();
            for (name, bytes) in &p.files {
                std::fs::write(d.path().join(name), bytes).unwrap();
            }
            let mut printed = String::new();
            for step in &p.steps {
                let r = run(d.path(), &step.command);
                printed += &r.text;
                printed.push('\n');
            }
            if !printed.contains(&p.seen) {
                failed.push(format!("#{} {}: {printed}", i + 1, p.title));
            }
            // The goal or the file names must not simply hand over the answer.
            assert!(!p.goal.contains(&p.flag), "{}", p.title);
        }
        assert!(failed.is_empty(), "{}", failed.join("\n---\n"));
    }

    fn session_run(script: &str) -> String {
        let d = tempfile::tempdir().unwrap();
        let mut s = Session::open(&d.path().join("work")).unwrap();
        let mut out = Vec::new();
        let mut input = std::io::Cursor::new(script.to_string());
        practice_flow(&mut s, &mut input, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn easy_guides_medium_helps_on_request_and_hard_does_not() {
        let easy = session_run(
            "2\n1\nidentify noise.bin\nstrings noise.bin\nsubmit learn{strings_find_text}\n0\n0\n",
        );
        assert!(
            easy.contains("Step 1 of 2") && easy.contains("Step 2 of 2"),
            "{easy}"
        );
        assert!(
            easy.contains("CORRECT") && easy.contains("[done]"),
            "{easy}"
        );
        let medium = session_run("3\n1\nhint\nhelp\nsubmit no\nback\n0\n0\n");
        assert!(
            medium.contains("Hint 1:") && medium.contains("Try:  caesar"),
            "{medium}"
        );
        assert!(medium.contains("Not that"));
        let hard = session_run("4\n1\nhint\nhelp\nback\n0\n0\n");
        assert_eq!(hard.matches("No help at this level").count(), 2, "{hard}");
        assert!(!hard.contains("Try:"));
    }

    #[test]
    fn get_started_says_what_to_type_why_and_what_to_look_for() {
        let shown = session_run("1\n1\ncat welcome.txt\nls\nback\n0\n0\n");
        for want in [
            "Step 1 of 2",
            "Type:  ls",
            "Why:",
            "Look for:",
            "not the step we are on",
            "Notice:",
            "Step 2 of 2",
        ] {
            assert!(shown.contains(want), "{want} missing from {shown}");
        }
    }

    #[test]
    fn the_terminal_stays_inside_its_folder() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a.txt"), "hi").unwrap();
        for line in [
            "cat ../secret",
            "cat /etc/passwd",
            "cat a.txt > ../out",
            "echo x > C:\\out",
            "rm a.txt",
        ] {
            assert!(!run(d.path(), line).ok, "{line}");
        }
    }
}
