//! ctfa-student: menus for CTF challenges, on files on this computer only.
//!
//! Usage:
//!   ctfa-student                 open the menus
//!   ctfa-student triage FILE     automatic first checks on a file
//!   ctfa-student decode TEXT     try the usual decodings
//!   ctfa-student auto FILE [--deep] [--depth N]   automatic search: try the fitting tools, follow what they find
//!   ctfa-student pngfix FILE     check a PNG and write a repaired copy
//!   ctfa-student audio FILE      listen for keypad tones and Morse in a WAV file
//!   ctfa-student watch [FILE]    follow the live log from a second terminal
//!   ctfa-student media FILE      hidden tags and text in an MP3 or MP4
//!   ctfa-student tools           list the tools it can run
//!   ctfa-student selftest [--fixtures DIR] [--strict]   run every tool on made-up challenges
//! Option: --work FOLDER (default ./ctfa-work, or ~/ctfa-work where this folder is read-only)
//! Option: --accept-agreement (for scripts: the user agreement is otherwise asked at every launch)

use anyhow::Result;
use ctfa_student::{agreement, decode, menu, session::Session, triage};
use std::io::{self, BufReader};
use std::path::PathBuf;

fn main() {
    if let Err(e) = start() {
        eprintln!("Error: {}", ctfa_student::ui::safe(&format!("{e:?}")));
        std::process::exit(1);
    }
}

// Every printed text goes through `ui::safe`, even when it is already one string.
#[allow(clippy::useless_format)]
fn start() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut work = default_work();
    if let Some(i) = args.iter().position(|a| a == "--work") {
        if i + 1 < args.len() {
            work = PathBuf::from(args.remove(i + 1));
        }
        args.remove(i);
    }
    // Scripts accept the agreement with a switch; everyone else is asked at every launch.
    let accepted = match args.iter().position(|a| a == agreement::FLAG) {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    };
    // Checking an installation runs nothing of the player's, so it needs no agreement.
    // With a person at a terminal the whole program, agreement included, lives in one window.
    let windowed = args.is_empty()
        && io::IsTerminal::is_terminal(&io::stdin())
        && io::IsTerminal::is_terminal(&io::stdout())
        && std::env::var_os("CTFA_PLAIN").is_none()
        && std::env::var("TERM").is_ok_and(|t| t != "dumb");
    if !accepted
        && !windowed
        && !matches!(
            args.first().map(String::as_str),
            Some("selftest" | "doctor" | "watch")
        )
    {
        let mut input = io::stdin().lock();
        if !agreement::accept(&mut input, &mut io::stderr())? {
            std::process::exit(3);
        }
    }
    // Following the log runs nothing, so it needs neither the agreement nor a session.
    if args.first().map(String::as_str) == Some("watch") {
        ctfa_student::ui::use_terminal(std::io::IsTerminal::is_terminal(&io::stdout()));
        let file = args
            .get(1)
            .map_or_else(|| work.join("live.log"), PathBuf::from);
        ctfa_student::screen::watch(&file, &mut io::stdout())?;
        return Ok(());
    }
    let mut session = Session::open(&work)?;
    match args.first().map(String::as_str) {
        None if windowed => {
            ctfa_student::log::start(Some(&work.join("live.log")), true)?;
            if !ctfa_student::window::run(&mut session, accepted)? {
                std::process::exit(3);
            }
            Ok(())
        }
        None => {
            let stdin = io::stdin();
            let mut input = BufReader::new(stdin.lock());
            let mut out = ctfa_student::ui::Safe(io::stdout());
            ctfa_student::ui::use_terminal(std::io::IsTerminal::is_terminal(&io::stdout()));
            ctfa_student::log::start(Some(&work.join("live.log")), true)?;
            menu::main_menu(&mut session, &mut input, &mut out)
        }
        Some("triage") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: ctfa-student triage FILE");
                std::process::exit(2);
            };
            let bytes = std::fs::read(path)?;
            let name = std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let report = triage::triage(&bytes, &name, triage::DEFAULT_FLAG_PATTERN)?;
            print!(
                "{}",
                ctfa_student::ui::safe(&format!("{}", triage::render(&report)))
            );
            Ok(())
        }
        Some("decode") => {
            let text = args[1..].join(" ");
            for d in decode::try_all(&text) {
                println!(
                    "{}",
                    ctfa_student::ui::safe(&format!("[{}] {}", d.method, d.text))
                );
            }
            Ok(())
        }
        Some("pngfix") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: ctfa-student pngfix FILE");
                std::process::exit(2);
            };
            let bytes = std::fs::read(path)?;
            print!(
                "{}",
                ctfa_student::ui::safe(&format!(
                    "{}",
                    ctfa_student::pngfix::render(&ctfa_student::pngfix::check(&bytes))
                ))
            );
            if let Some(r) = ctfa_student::pngfix::repair(&bytes) {
                let dst = session.out().join(format!(
                    "{}-repaired.png",
                    std::path::Path::new(path)
                        .file_stem()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "picture".into())
                ));
                std::fs::write(&dst, &r.bytes)?;
                for n in &r.notes {
                    println!("{}", ctfa_student::ui::safe(&format!("Repair: {n}")));
                }
                println!(
                    "{}",
                    ctfa_student::ui::safe(&format!("Repaired copy written to {}", dst.display()))
                );
            }
            Ok(())
        }
        Some("audio") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: ctfa-student audio FILE");
                std::process::exit(2);
            };
            let w = ctfa_student::audio::parse_wav(&std::fs::read(path)?)?;
            print!(
                "{}",
                ctfa_student::ui::safe(&format!("{}", ctfa_student::audio::render(path, &w)))
            );
            Ok(())
        }
        Some("auto") => {
            let Some(path) = args.get(1) else {
                eprintln!(
                    "usage: ctfa-student auto FILE_OR_FOLDER [--deep] [--run] [--depth N] [--json]"
                );
                std::process::exit(2);
            };
            let mut cfg = ctfa_student::autosolve::Config {
                deep: args.iter().any(|a| a == "--deep"),
                run_programs: args.iter().any(|a| a == "--run"),
                symbolic: !args.iter().any(|a| a == "--no-symbolic"),
                ..Default::default()
            };
            // For measuring what the program can do when time is not the question: the search
            // limits are lifted (the output-size guard against archive bombs stays).
            if args.iter().any(|a| a == "--no-limits") {
                cfg.max_seconds = 7 * 24 * 3600;
                cfg.max_steps = 1_000_000;
                cfg.max_artifacts = 1_000_000;
                cfg.max_tool_files = 100_000;
                cfg.max_depth = 40;
            }
            if let Some(d) = args
                .iter()
                .position(|a| a == "--depth")
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse().ok())
            {
                cfg.max_depth = d;
            }
            // A folder means "all the files of this challenge".
            let value_of = |flag: &str| {
                args.iter()
                    .position(|a| a == flag)
                    .and_then(|i| args.get(i + 1))
            };
            if let Some(c) = value_of("--category") {
                cfg.category = ctfa_student::category::Category::parse(c);
            }
            let text_out = value_of("--text-out").map(PathBuf::from);
            eprint!("{}", agreement::window("WARNING", agreement::SOLVE_WARNING));
            let files = menu::challenge_files(std::path::Path::new(path))?;
            let mut staged = Vec::new();
            for f in &files {
                staged.push(session.stage(f)?);
            }
            // Progress goes to standard error, and to a file if asked; --quiet turns the screen off.
            ctfa_student::log::start(
                value_of("--log").map(std::path::Path::new),
                !args.iter().any(|a| a == "--quiet"),
            )?;
            let mut runner = ctfa_student::autosolve::SessionRunner(&mut session);
            let report = ctfa_student::autosolve::solve_many(&mut runner, &staged, &cfg)?;
            if let Some(out) = &text_out {
                std::fs::write(out, ctfa_student::autosolve::render(&report))?;
            }
            if args.iter().any(|a| a == "--json") {
                println!(
                    "{}",
                    ctfa_student::ui::safe(&format!(
                        "{}",
                        ctfa_student::autosolve::to_json(&report)
                    ))
                );
            } else {
                print!(
                    "{}",
                    ctfa_student::ui::safe(&format!(
                        "{}",
                        ctfa_student::autosolve::render(&report)
                    ))
                );
            }
            Ok(())
        }
        Some("media") => {
            let Some(path) = args.get(1) else {
                eprintln!("usage: ctfa-student media FILE");
                std::process::exit(2);
            };
            println!(
                "{}",
                ctfa_student::ui::safe(&format!(
                    "{}",
                    ctfa_student::media::explore(&std::fs::read(path)?)
                ))
            );
            Ok(())
        }
        Some("doctor") => {
            ctfa_student::ui::use_terminal(std::io::IsTerminal::is_terminal(&io::stdout()));
            print!(
                "{}",
                ctfa_student::ui::safe(&format!(
                    "{}",
                    ctfa_student::doctor::report(&session.catalogue)
                ))
            );
            Ok(())
        }
        Some("selftest") => {
            let fixtures = args
                .iter()
                .position(|a| a == "--fixtures")
                .and_then(|i| args.get(i + 1))
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/fixtures"));
            let strict = args.iter().any(|a| a == "--strict");
            let only = args
                .iter()
                .position(|a| a == "--only")
                .and_then(|i| args.get(i + 1))
                .cloned();
            let results = match only {
                Some(id) => vec![ctfa_student::selftest::Result1 {
                    outcome: ctfa_student::selftest::run_one(&mut session, &id, &fixtures),
                    tool_id: id,
                }],
                None => ctfa_student::selftest::run_all(&mut session, &fixtures),
            };
            print!(
                "{}",
                ctfa_student::ui::safe(&format!("{}", ctfa_student::selftest::render(&results)))
            );
            if !ctfa_student::selftest::passed(&results, strict) {
                std::process::exit(1);
            }
            Ok(())
        }
        Some("tools") => {
            for cat in session.catalogue.categories() {
                println!("{}", ctfa_student::ui::safe(&format!("{cat}")));
                for t in session.catalogue.in_category(&cat) {
                    println!(
                        "{}",
                        ctfa_student::ui::safe(&format!("  {:<18} {}", t.id, t.summary))
                    );
                }
            }
            Ok(())
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            std::process::exit(2);
        }
    }
}

/// The work folder here, or in the home folder when this one cannot be written to, such as a
/// Windows system folder seen from WSL.
fn default_work() -> PathBuf {
    let here = PathBuf::from("ctfa-work");
    let probe = here.join(".write-test");
    // A `ctfa-work` that is a link came from somewhere else: it is not used.
    if ctfa_student::workdir::own_dir(&here).is_ok()
        && ctfa_student::workdir::write_new(&probe, b"").is_ok()
    {
        let _ = std::fs::remove_file(probe);
        return here;
    }
    match std::env::var_os("HOME") {
        Some(home) => {
            let there = PathBuf::from(home).join("ctfa-work");
            eprintln!(
                "ctfa-work cannot be used here; working in {} instead.",
                there.display()
            );
            there
        }
        None => here,
    }
}
