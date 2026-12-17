//! The live log: what is being checked, why, and how long it took. Written line by line, so a
//! run that is stopped half way still shows what it was doing.

use crate::ui;
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;

struct Sink {
    file: Option<File>,
    echo: bool,
    started: Instant,
    /// While the waiting screen is up, lines are kept for it instead of being printed.
    captured: Option<VecDeque<String>>,
}

/// Off until `start` is called, so tests and library use stay quiet.
static SINK: Mutex<Option<Sink>> = Mutex::new(None);

/// Start logging to the screen (`echo`, on standard error) and/or a file.
pub fn start(file: Option<&Path>, echo: bool) -> std::io::Result<()> {
    let file = file.map(File::create).transpose()?;
    if let Ok(mut s) = SINK.lock() {
        *s = Some(Sink {
            file,
            echo,
            started: Instant::now(),
            captured: None,
        });
    }
    Ok(())
}

/// Start or stop keeping lines for the waiting screen.
pub fn capture(on: bool) {
    if let Ok(mut guard) = SINK.lock() {
        let s = guard.get_or_insert_with(|| Sink {
            file: None,
            echo: false,
            started: Instant::now(),
            captured: None,
        });
        // Times in the log count from the start of the mission, like the clock above it.
        if on {
            s.started = Instant::now();
        }
        s.captured = on.then(VecDeque::new);
    }
}

/// The latest kept lines, oldest first.
pub fn recent() -> Vec<String> {
    SINK.lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(|s| s.captured.clone()))
        .map(Into::into)
        .unwrap_or_default()
}

pub fn line(text: &str) {
    let Ok(mut guard) = SINK.lock() else { return };
    let Some(s) = guard.as_mut() else { return };
    let t = s.started.elapsed().as_secs();
    // One line per entry, without the control characters a program under test might print.
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(220)
        .collect();
    let stamp = format!("[{:>3}:{:02}]", t / 60, t % 60);
    if let Some(f) = &mut s.file {
        // A log that cannot be written must not stop the search.
        let _ = writeln!(f, "{stamp} {clean}");
        let _ = f.flush();
    }
    if let Some(kept) = &mut s.captured {
        kept.push_back(format!("{stamp} {}", clean.replace("exit 0; ", "")));
        if kept.len() > 100 {
            kept.pop_front();
        }
    } else if s.echo && !crate::stage::send(crate::stage::Event::Log(format!("{stamp} {clean}"))) {
        eprintln!("{} {clean}", ui::dim(&stamp));
    }
}
