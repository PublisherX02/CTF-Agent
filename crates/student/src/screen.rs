//! The waiting screen: a second screen (the terminal's alternate one) that shows the robot at
//! work and the live log while a search or a tool runs, then gives the menu back.

use crate::{log, ui};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const ENTER: &str = "\x1b[?1049h\x1b[?25l";
const LEAVE: &str = "\x1b[?25h\x1b[?1049l";

/// Terminal size as (columns, rows).
fn size() -> (usize, usize) {
    #[cfg(unix)]
    {
        // SAFETY: TIOCGWINSZ only fills the struct we pass.
        unsafe {
            let mut w: libc::winsize = std::mem::zeroed();
            if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut w) == 0
                && w.ws_col > 20
                && w.ws_row > 10
            {
                return (w.ws_col as usize, w.ws_row as usize);
            }
        }
    }
    (80, 30)
}

/// Ctrl-C while the waiting screen is up must give the terminal back.
#[cfg(unix)]
extern "C" fn interrupted(_: libc::c_int) {
    // SAFETY: write and _exit are safe to call from a signal handler.
    unsafe {
        libc::write(libc::STDOUT_FILENO, LEAVE.as_ptr().cast(), LEAVE.len());
        libc::_exit(130);
    }
}

struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        print!("{LEAVE}");
        let _ = std::io::stdout().flush();
        #[cfg(unix)]
        // SAFETY: restoring the default handler.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
        }
        log::capture(false);
    }
}

fn cut(s: &str, width: usize) -> String {
    s.chars().take(width).collect()
}

/// One picture of the waiting screen.
fn frame(
    title: &str,
    tick: usize,
    seconds: u64,
    lines: &[String],
    cols: usize,
    rows: usize,
) -> String {
    let mut out = vec![ui::header(title), String::new()];
    let walk = " ".repeat(2 + (tick / 2 % 20).min(20 - tick / 2 % 20) * 2);
    if rows >= 24 {
        out.extend(
            ui::sprite(tick / 3)
                .into_iter()
                .map(|l| format!("{walk}{l}")),
        );
    }
    let now = lines
        .iter()
        .rev()
        .find_map(|l| l.split_once("CHECK ").or_else(|| l.split_once("RUN ")))
        .map_or("getting ready", |(_, what)| what);
    let (step, why) = now.split_once(" - because: ").unwrap_or((now, ""));
    let dots = tick % 24;
    let bar = format!("{}{}{}", "░".repeat(dots), "███", "░".repeat(23 - dots));
    out.push(String::new());
    out.push(format!(
        " {}  {}  time {:02}:{:02}",
        ui::accent(&bar),
        ui::dim("working"),
        seconds / 60,
        seconds % 60
    ));
    out.push(format!(
        " {} {}",
        ui::warn("NOW:"),
        cut(step, cols.saturating_sub(7))
    ));
    out.push(format!(
        " {} {}",
        ui::warn("WHY:"),
        cut(why, cols.saturating_sub(7))
    ));
    out.push(ui::header("MISSION LOG"));
    let room = rows.saturating_sub(out.len() + 2).max(3);
    for line in &lines[lines.len().saturating_sub(room)..] {
        let text = cut(line, cols.saturating_sub(3));
        let text = if text.contains("CHECK ") || text.contains("RUN ") {
            ui::title(&text)
        } else {
            ui::dim(&text)
        };
        out.push(format!("{} {text}", ui::side()));
    }
    out.push(ui::dim(" Ctrl-C stops the program."));
    format!("\x1b[H{}\x1b[K\x1b[J", out.join("\x1b[K\n"))
}

/// Run `job` with the waiting screen up. Without a real terminal it just runs.
pub fn mission<T>(title: &str, job: impl FnOnce() -> T) -> T {
    if !ui::animated() {
        return job();
    }
    log::capture(true);
    #[cfg(unix)]
    // SAFETY: the handler only calls async-signal-safe functions.
    unsafe {
        libc::signal(libc::SIGINT, interrupted as *const () as libc::sighandler_t);
    }
    print!("{ENTER}");
    let _restore = Restore;
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let began = Instant::now();
            let mut tick = 0;
            while !done.load(Ordering::Relaxed) {
                let (cols, rows) = size();
                print!(
                    "{}",
                    frame(
                        title,
                        tick,
                        began.elapsed().as_secs(),
                        &log::recent(),
                        cols,
                        rows
                    )
                );
                let _ = std::io::stdout().flush();
                tick += 1;
                std::thread::sleep(Duration::from_millis(150));
            }
        });
        // Stop the drawing even if the job panics, or the scope would never end.
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let _stop = Stop(&done);
        job()
    })
}

/// `ctfa-student watch`: follow the live log from a second terminal.
pub fn watch(file: &std::path::Path, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(out, "{}", ui::header("MISSION LOG"))?;
    writeln!(out, "Following {} (Ctrl-C to leave)", file.display())?;
    let mut seen = 0usize;
    loop {
        let text = std::fs::read(file).unwrap_or_default();
        // The menu starts a new log each time it is opened.
        if text.len() < seen {
            seen = 0;
            writeln!(out, "{}", ui::header("NEW SESSION"))?;
        }
        // Only whole lines, so a half-written one is not shown twice.
        if let Some(end) = text[seen..].iter().rposition(|b| *b == b'\n') {
            for line in String::from_utf8_lossy(&text[seen..seen + end]).lines() {
                let line = if line.contains("CHECK ") || line.contains("RUN ") {
                    ui::title(line)
                } else if line.contains("done in") {
                    ui::accent(line)
                } else {
                    line.to_string()
                };
                writeln!(out, "{line}")?;
            }
            seen += end + 1;
            out.flush()?;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_waiting_screen_shows_the_current_step_and_reason() {
        let lines = vec![
            "[  0:00] CHECK Show the readable text on a.bin - because: unknown file".to_string(),
            "[  0:01]     a note".to_string(),
        ];
        let f = frame("MISSION", 3, 65, &lines, 100, 30);
        for want in [
            "NOW: Show the readable text on a.bin",
            "WHY: unknown file",
            "01:05",
            "a note",
        ] {
            assert!(f.contains(want), "{want} missing from {f}");
        }
    }
}
