//! The look of the program: a pixel-game theme drawn with text characters. Colour and animation
//! are off unless the program turned them on for a real terminal, so piped output and tests stay
//! plain.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static COLOUR: AtomicBool = AtomicBool::new(false);
static ANIMATE: AtomicBool = AtomicBool::new(false);

pub const PROMPT: &str = "ctfa > ";

const LOGO: &str = r"
   ██████  ████████  ███████   █████
  ██          ██     ██       ██   ██
  ██          ██     █████    ███████
  ██          ██     ██       ██   ██
   ██████     ██     ██       ██   ██";

/// Bit, the helper robot. One letter is one pixel; `.` is empty.
const BIT: [[&str; 8]; 2] = [
    [
        "...yy...", "...cc...", ".cccccc.", ".cwccwc.", ".cccccc.", "..gggg..", ".cggggc.",
        "..c..c..",
    ],
    [
        "...mm...", "...cc...", ".cccccc.", ".cwccwc.", ".cccccc.", "..gggg..", "c.gggg.c",
        ".c....c.",
    ],
];

/// Turn colour and animation on when writing to a terminal. `NO_COLOR` turns both off and
/// `CTFA_NO_ANIM` only the animation.
pub fn use_terminal(is_terminal: bool) {
    let on = is_terminal && std::env::var_os("NO_COLOR").is_none();
    COLOUR.store(on, Ordering::Relaxed);
    ANIMATE.store(
        on && std::env::var_os("CTFA_NO_ANIM").is_none(),
        Ordering::Relaxed,
    );
}

pub fn animated() -> bool {
    ANIMATE.load(Ordering::Relaxed)
}

fn paint(code: &str, s: &str) -> String {
    if COLOUR.load(Ordering::Relaxed) {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

/// Text that may hold parts of a challenge, made safe for the terminal: every control character
/// but new line and tab becomes `?`. With colour on, the few codes this program itself writes
/// stay; hidden or blinking text and the like never do.
pub fn safe(text: &str) -> String {
    safe_with(text, COLOUR.load(Ordering::Relaxed))
}

fn safe_with(text: &str, keep_own: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if keep_own && let Some(code) = OWN.iter().find(|code| rest.starts_with(**code)) {
            out.push_str(code);
            rest = &rest[code.len()..];
            continue;
        }
        let keep = !c.is_control() || c == '\n' || c == '\t';
        out.push(if keep { c } else { '?' });
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// The colours of `paint`, and what the animation uses to redraw in place.
const OWN: [&str; 10] = [
    "\x1b[0m",
    "\x1b[2m",
    "\x1b[1;32m",
    "\x1b[1;33m",
    "\x1b[1;35m",
    "\x1b[1;36m",
    "\x1b[1;37m",
    "\x1b[K",
    "\x1b[J",
    "\x1b[8A",
];

/// A writer that passes everything through `safe`.
pub struct Safe<W: Write>(pub W);

impl<W: Write> Write for Safe<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        // The program writes whole pieces of text; a piece cut inside a character waits.
        let whole = match std::str::from_utf8(bytes) {
            Ok(_) => bytes.len(),
            Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => e.valid_up_to(),
            Err(_) => bytes.len(),
        };
        let text = String::from_utf8_lossy(&bytes[..whole]);
        self.0.write_all(safe(&text).as_bytes())?;
        Ok(whole)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

pub fn accent(s: &str) -> String {
    paint("1;32", s)
}

pub fn title(s: &str) -> String {
    paint("1;36", s)
}

pub fn dim(s: &str) -> String {
    paint("2", s)
}

pub fn warn(s: &str) -> String {
    paint("1;33", s)
}

pub fn magic(s: &str) -> String {
    paint("1;35", s)
}

/// The robot as eight lines of text, `frame` choosing which of its two poses.
pub fn sprite(frame: usize) -> Vec<String> {
    BIT[frame % 2]
        .iter()
        .map(|row| {
            row.chars()
                .map(|p| match p {
                    'c' => title("██"),
                    'g' => accent("██"),
                    'y' => warn("██"),
                    'm' => magic("██"),
                    'w' => paint("1;37", "██"),
                    _ => "  ".to_string(),
                })
                .collect()
        })
        .collect()
}

/// The top of a menu panel.
pub fn header(text: &str) -> String {
    let fill = 58usize.saturating_sub(text.chars().count());
    format!(
        "{} {} {}",
        magic("╔══"),
        title(text),
        magic(&"═".repeat(fill))
    )
}

pub fn footer() -> String {
    magic(&format!("╚{}", "═".repeat(62)))
}

pub fn side() -> String {
    magic("║")
}

/// The robot walks in before the title. Under a second, and only on a real terminal.
pub fn intro(out: &mut dyn Write) -> std::io::Result<()> {
    if !animated() {
        return Ok(());
    }
    for step in 0..10 {
        let pad = " ".repeat(step * 4);
        for line in sprite(step) {
            writeln!(out, "{pad}{line}\x1b[K")?;
        }
        out.flush()?;
        std::thread::sleep(Duration::from_millis(80));
        // Back to the top of the drawing.
        write!(out, "\x1b[8A")?;
    }
    write!(out, "\x1b[J")
}

pub fn banner() -> String {
    format!(
        "{}  {}\n{}",
        accent(LOGO),
        warn("student edition"),
        dim(
            " Offline helper for CTF challenges. Use it only on files and targets you are allowed to."
        )
    )
}

#[cfg(test)]
mod safe_tests {
    #[test]
    fn only_the_programs_own_codes_reach_the_terminal() {
        let hostile = "a\x1b]0;OWNED\x07b\x1b]52;c;eA==\x07\x1bPq\u{9b}2J\r\x08\x1b[6n\x1b[8mhid\x1b[H\x1b[2J";
        for colour in [false, true] {
            let clean = super::safe_with(hostile, colour);
            assert!(!clean.chars().any(char::is_control), "{clean:?}");
        }
        let own = "\x1b[1;32mok\x1b[0m\x1b[K\n\x1b[J";
        assert_eq!(super::safe_with(own, true), own);
        assert!(!super::safe_with(own, false).contains('\x1b'));
    }
}
