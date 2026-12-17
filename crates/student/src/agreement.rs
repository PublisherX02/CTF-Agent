//! The user agreement shown at launch and the warning shown before automatic solving.

use crate::ui;
use anyhow::Result;
use std::io::{BufRead, Write};

/// Command-line switch for scripts that have already accepted the agreement.
pub const FLAG: &str = "--accept-agreement";

const AGREEMENT: &[&str] = &[
    "ctfa, Student Edition (the \"Software\")",
    "Copyright (c) 2026 Mohamed Mouelhi. All rights reserved.",
    "",
    "Please read this Agreement before using the Software. By typing \"I agree\", you",
    "(the \"User\") accept all of its terms. If you do not accept them, do not use it.",
    "",
    "1. OWNERSHIP. Mohamed Mouelhi (the \"Owner\") is the sole proprietor of the",
    "   Software. All right, title and interest in it remain with the Owner.",
    "2. LICENCE. The Owner grants the User a limited, non-exclusive, non-transferable and",
    "   revocable licence to use the Software for lawful educational purposes. No right",
    "   to copy, modify, redistribute or sell it is granted without the Owner's prior",
    "   written permission.",
    "3. THIRD-PARTY COMPONENTS. External programs and libraries used by the Software",
    "   remain the property of their respective authors and subject to their licences.",
    "4. PERMITTED USE. The User shall use the Software only on files and systems that",
    "   the User owns or is expressly authorised to test, in compliance with all",
    "   applicable laws and with the rules of any competition in which the User takes part.",
    "5. NO WARRANTY. The Software is provided \"AS IS\" and \"AS AVAILABLE\", without",
    "   warranty of any kind, express or implied, including fitness for a particular",
    "   purpose, accuracy of results and non-infringement.",
    "6. LIMITATION OF LIABILITY. To the maximum extent permitted by applicable law, the",
    "   Owner shall not be liable for any direct, indirect, incidental or consequential",
    "   damage, penalty, disqualification, sanction or claim arising out of the use or",
    "   misuse of the Software.",
    "7. USER RESPONSIBILITY. The User bears sole responsibility for any use of the",
    "   Software and shall hold the Owner harmless against claims arising from that use.",
];

pub const SOLVE_WARNING: &[&str] = &[
    "Certain CTF competitions prohibit automated solving. Use of this function may result",
    "in immediate disqualification.",
    "",
    "Proceed with prudence. Consult the rules of your competition and endeavour to",
    "understand the challenge yourself before relying on an automatic solution.",
    "The User assumes all risk arising from the use of this function.",
];

/// A framed "window" in the terminal.
pub fn window(title: &str, lines: &[&str]) -> String {
    let width = lines
        .iter()
        .map(|l| l.len())
        .chain([title.len() + 2])
        .max()
        .unwrap_or(0);
    let edge = format!("+{}+", "-".repeat(width + 2));
    let mut out = ui::warn(&edge) + "\n";
    let side = ui::warn("|");
    out += &format!("{side} {} {side}\n", ui::warn(&format!("{title:<width$}")));
    out += &format!("{}\n", ui::warn(&edge));
    for line in lines {
        out += &format!("{side} {line:<width$} {side}\n");
    }
    out + &ui::warn(&edge) + "\n"
}

fn answer(input: &mut dyn BufRead) -> Result<Option<String>> {
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_ascii_lowercase()))
}

const TRIES: usize = 3;

/// Ask for agreement. Only a clear yes accepts. An empty line or no input means no at once; an
/// answer that is neither gets asked again.
pub fn accept(input: &mut dyn BufRead, out: &mut dyn Write) -> Result<bool> {
    write!(out, "\n{}", window("USER AGREEMENT", AGREEMENT))?;
    let mut ok = false;
    for _ in 0..TRIES {
        write!(
            out,
            "Type \"I agree\" to continue, or press Enter to quit: "
        )?;
        out.flush()?;
        let Some(said) = answer(input)? else {
            break;
        };
        // Copied from the screen, the words often arrive with their quotes.
        match said.trim_matches(['"', '\'']).trim() {
            "i agree" | "agree" | "yes" => ok = true,
            "" | "no" | "quit" => {}
            _ => {
                writeln!(out, "\nThat was not \"I agree\".")?;
                continue;
            }
        }
        break;
    }
    if !ok {
        writeln!(out, "\nThe agreement was not accepted. Nothing was run.")?;
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(typed: &str) -> (bool, String) {
        let mut out = Vec::new();
        let ok = accept(&mut std::io::Cursor::new(typed.to_string()), &mut out).unwrap();
        (ok, String::from_utf8(out).unwrap())
    }

    #[test]
    fn only_a_clear_yes_accepts() {
        for yes in ["I agree\n", "agree\n", "YES\n"] {
            assert!(run(yes).0, "{yes}");
        }
        // A slip is asked again; quotes copied with the words do not matter.
        assert!(run("I agre\nI agree\n").0);
        assert!(run("\"I agree\"\n").0);
        assert!(!run("a\nb\nc\nI agree\n").0, "three tries only");
        assert!(!run("\nI agree\n").0, "Enter alone quits");
        for no in ["", "\n", "no\n", "i do not agree\n"] {
            assert!(!run(no).0, "{no:?}");
        }
        assert!(run("").1.contains("Mohamed Mouelhi"));
    }
}
