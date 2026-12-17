//! "How to play": what the program is, how to use it, and what it does not do.

use crate::menu::ask;
use crate::ui;
use anyhow::Result;
use std::io::{BufRead, Write};

const PAGES: &[(&str, &[&str])] = &[
    (
        "WELCOME, PLAYER",
        &[
            "I am Bit. I will show you around.",
            "",
            "This program helps you with CTF challenges: puzzles where you find a hidden",
            "text called a flag, such as flag{this_is_one}.",
            "",
            "It works on files that are on this computer. It uses no AI and no internet.",
        ],
    ),
    (
        "QUEST 1: SOLVE A CHALLENGE",
        &[
            "Choose 1 in the main menu and give the file or the folder of a challenge.",
            "Paste the flag format if the challenge states one, such as picoCTF{}.",
            "",
            "The program then tries tools one after another and follows what it finds.",
            "A waiting screen shows what it is checking and why. Hard ones take a long time.",
            "",
            "Say yes to \"START the challenge's programs\" only inside a virtual machine.",
        ],
    ),
    (
        "QUEST 2: THE TOOLBOX",
        &[
            "Choose 3, 4, 5 or 6 for the kind of challenge: crypto, reverse engineering,",
            "forensics or hidden data. Then:",
            "  1. pick what you want to do, such as decoding something,",
            "  2. pick a tool,",
            "  3. set the target file and its options, and type r to run.",
            "",
            "The command is shown before it runs, so you learn to type it yourself.",
            "Not sure what your file is? Choose 2 first.",
        ],
    ),
    (
        "QUEST 3: LEVEL UP",
        &[
            "Choose 7 for 60 practice problems. New? Start with Get started: it says what",
            "to type, what to look for and why. Easy ones walk you through every step,",
            "medium ones give hints when you ask, hard ones are yours alone.",
            "Choose 8 to see which outside tools are installed. A missing tool is skipped.",
            "",
            "To follow the log in a second window, open another terminal in the same folder",
            "and type:  ctfa-student watch",
        ],
    ),
    (
        "WHAT IT DOES NOT DO",
        &[
            "- It does not attack or connect to other computers or challenge servers.",
            "- It does not crack passwords.",
            "- It does not write exploits.",
            "- It does not promise a flag. Many challenges will stay unsolved.",
            "- A flag it prints can be wrong. Check it before you believe it.",
            "- It does not replace learning. Read \"how\" and try the steps yourself.",
        ],
    ),
    (
        "THE RULES OF THE GAME",
        &[
            "Use it only on files and targets you are allowed to.",
            "Some competitions forbid automatic solving and disqualify players for it.",
            "Read the rules of yours first.",
            "",
            "You are ready. Good luck, player.",
        ],
    ),
];

fn page(out: &mut dyn Write, n: usize) -> Result<()> {
    let (name, lines) = PAGES[n];
    writeln!(out)?;
    if ui::animated() {
        for l in ui::sprite(n) {
            writeln!(out, "      {l}")?;
        }
    }
    writeln!(
        out,
        "{}",
        ui::header(&format!("{name}  ({}/{})", n + 1, PAGES.len()))
    )?;
    for l in lines {
        writeln!(out, "{} {l}", ui::side())?;
        if ui::animated() {
            out.flush()?;
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
    }
    writeln!(out, "{}", ui::footer())?;
    Ok(())
}

pub fn show(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<()> {
    let mut n = 0;
    while n < PAGES.len() {
        page(out, n)?;
        let Some(a) = ask(input, out, "Enter = next, b = back, 0 = menu: ")? else {
            break;
        };
        match a.trim() {
            "0" => break,
            "b" | "B" => n = n.saturating_sub(1),
            _ => n += 1,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(typed: &str) -> String {
        let mut out = Vec::new();
        show(&mut std::io::Cursor::new(typed.to_string()), &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn pages_turn_both_ways_and_can_be_left() {
        let all = run(&"\n".repeat(PAGES.len()));
        assert!(all.contains("WHAT IT DOES NOT DO") && all.contains("Good luck"));
        assert_eq!(run("\nb\n0\n").matches("WELCOME, PLAYER").count(), 2);
        assert!(!run("0\n").contains("QUEST 1"));
    }
}
