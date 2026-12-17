//! Project-owned Python scripts, and the one fixed way they are started.
//!
//! The student edition's tool entries may not name a shell or an interpreter, so a menu entry can
//! never run arbitrary code. Some analysis (symbolic execution with angr) needs Python, so this
//! module is the narrow exception:
//!   - only scripts compiled into this program may run (`ALLOWED`; nothing typed or loaded can add one);
//!   - the command is always `python3 -I SCRIPT TARGET` (plus `--native` when the user has allowed
//!     programs to be started): `-I` keeps the script's folder, the current folder and the
//!     environment out of Python's search path, and TARGET is an absolute path, so it can never
//!     look like an option;
//!   - no shell is involved, the environment is emptied, and memory and CPU are limited when
//!     `prlimit` exists;
//!   - there is no network code here. The container the program runs in has its network cut.
//!
//! The tool-entry loader still refuses `python3` (see the catalogue tests); this module does not
//! change that.

use anyhow::{Context, Result, bail};
use ctfa_core::executor::{Watch, run_guarded};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The only scripts that may run. Each must also be a support file shipped with the program.
pub const ALLOWED: &[&str] = &[
    "angr_find.py",
    "rsa_find.py",
    "crypto_find.py",
    "gates.py",
    "cryptogates.py",
    "extragates.py",
    "invert.py",
    "checkfn.py",
    "run_script.py",
    "blackbox.py",
];

const TIMEOUT: Duration = Duration::from_secs(7 * 24 * 3600);

/// The full command line, as separate arguments. Pure, so it can be checked in tests.
///
/// `native` adds `--native`: the script may then start the target itself (a compare tracer, an
/// instruction counter). That is the same opt-in as `--run`, so it is off unless the user asked.
pub fn argv(name: &str, support_dir: &Path, target: &Path, native: bool) -> Result<Vec<String>> {
    if !ALLOWED.contains(&name) {
        bail!("'{name}' is not one of the scripts this program may run");
    }
    let script = support_dir.join(name);
    if !script.is_file() {
        bail!("the script {name} is missing from the support folder");
    }
    let target = target
        .canonicalize()
        .with_context(|| format!("the file {} does not exist", target.display()))?;
    let mut v = vec![
        python(),
        "-I".into(),
        script.to_string_lossy().into_owned(),
        target.to_string_lossy().into_owned(),
    ];
    if native {
        v.push("--native".into());
    }
    Ok(v)
}

/// The interpreter for the scripts. Installed with pip into a virtual environment, this program
/// sits next to that environment's Python, which holds the modules pip brought; use it then.
pub fn python() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|exe| venv_python(&exe))
        .map_or_else(|| "python3".into(), |p| p.to_string_lossy().into_owned())
}

fn venv_python(exe: &Path) -> Option<PathBuf> {
    let bin = exe.parent()?;
    let python = bin.join("python3");
    (bin.parent()?.join("pyvenv.cfg").is_file() && python.is_file()).then_some(python)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(name))
            .find(|f| f.is_file())
    })
}

fn command(args: &[String], work: &Path) -> Command {
    let mut cmd = match find_in_path("prlimit") {
        Some(p) => {
            let mut c = Command::new(p);
            c.args(["--as=6442450944", "--nofile=1024", "--core=0", "--"]);
            c.args(args);
            c
        }
        None => {
            let mut c = Command::new(&args[0]);
            c.args(&args[1..]);
            c
        }
    };
    cmd.env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", work)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(work);
    cmd
}

/// The script inside the room: it reads the challenge's files and writes only in `work`. With
/// `native` it will start the challenge's code, so it does not start at all without a room.
fn confined(args: &[String], work: &Path, target: &Path, native: bool) -> Result<Command> {
    // The session holds the script and the copied inputs.
    let session = work.parent().unwrap_or(work);
    let mut shown = vec![
        session.join("support"),
        session.join("inputs"),
        target.canonicalize()?,
    ];
    shown.extend(crate::confine::home_of(Path::new(&args[0])));
    let (program, rest) = match find_in_path("prlimit") {
        Some(prlimit) => {
            let mut all: Vec<String> = ["--as=6442450944", "--nofile=1024", "--core=0", "--"]
                .map(String::from)
                .to_vec();
            all.extend_from_slice(args);
            (prlimit, all)
        }
        None => (PathBuf::from(&args[0]), args[1..].to_vec()),
    };
    if native {
        crate::confine::command(&program, &rest, work, &shown)
    } else {
        Ok(crate::confine::boxed(&program, &rest, work, &shown)
            .unwrap_or_else(|| command(args, work)))
    }
}

/// Run an allowed script on one file and return what it printed.
pub fn run(
    name: &str,
    support_dir: &Path,
    target: &Path,
    work: &Path,
    native: bool,
) -> Result<String> {
    let mut args = argv(name, support_dir, target, native)?;
    args.insert(1, "-u".into()); // unbuffered, so progress lines arrive as they happen
    // The script's first lines go to the live log as they are printed.
    let shown = std::sync::atomic::AtomicUsize::new(0);
    let watch: Watch = std::sync::Arc::new(move |line: &str| {
        if !line.trim().is_empty() && shown.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 400
        {
            crate::log::line(&format!("    {line}"));
        }
    });
    let cmd = confined(&args, work, target, native)?;
    let guard = crate::confine::disk_guard(work);
    let r = run_guarded(cmd, TIMEOUT, Some(watch), Some(guard))?;
    crate::confine::remove_links(work);
    let mut text = r.stdout;
    if r.timed_out {
        text += "\n[the script did not finish in time and was stopped]\n";
    } else if r.exit_code != 0 {
        let tail: Vec<&str> = r.stderr.lines().rev().take(3).collect();
        text += &format!(
            "\n[the script stopped with exit code {}: {}]\n",
            r.exit_code,
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        );
    }
    Ok(text)
}

/// Decode the body of a Python `repr` of bytes (`b'...'`): \xNN, \\, \', \", \n, \r, \t.
fn unescape(body: &str) -> Option<String> {
    let b = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let c = *b.get(i + 1)?;
        match c {
            b'x' => {
                let h = std::str::from_utf8(b.get(i + 2..i + 4)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 4;
            }
            b'\\' | b'\'' | b'"' => {
                out.push(c);
                i += 2;
            }
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

/// The input angr found, from its `ANGR-INPUT mode=... input=b'...'` line. Only printable text
/// is accepted: the next step types it into the program as a guess.
pub fn parse_angr_input(stdout: &str) -> Option<String> {
    let line = stdout.lines().find(|l| l.starts_with("ANGR-INPUT "))?;
    let rest = line.split(" input=").nth(1)?.trim();
    let body = rest.strip_prefix("b'")?.strip_suffix('\'')?;
    let s = unescape(body)?;
    if s.is_empty() || s.len() > 200 || !s.chars().all(|c| (' '..='~').contains(&c)) {
        return None;
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::{ALLOWED_BINARIES, SUPPORT_FILES};

    #[test]
    fn every_allowed_script_is_a_shipped_support_file() {
        for name in ALLOWED {
            assert!(
                SUPPORT_FILES.iter().any(|(n, _)| n == name),
                "{name} is not in SUPPORT_FILES"
            );
        }
    }

    #[test]
    fn this_exception_does_not_open_the_tool_entries() {
        // Tool entries still cannot name an interpreter; the loader test in the catalogue
        // checks the refusal itself, this checks the list it relies on.
        for b in ["python", "python3", "bash", "sh", "perl", "node"] {
            assert!(!ALLOWED_BINARIES.contains(&b), "{b} must stay refused");
        }
    }

    fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let support = d.path().join("support");
        std::fs::create_dir_all(&support).unwrap();
        std::fs::write(support.join("angr_find.py"), "print(1)").unwrap();
        let t = d.path().join("-rf");
        std::fs::write(&t, "x").unwrap();
        (d, support, t)
    }

    #[test]
    fn the_command_is_fixed_and_the_target_is_one_absolute_argument() {
        let (_d, support, target) = setup();
        let a = argv("angr_find.py", &support, &target, false).unwrap();
        assert_eq!(a.len(), 4);
        assert_eq!(&a[..2], ["python3".to_string(), "-I".to_string()]);
        assert!(a[2].ends_with("angr_find.py"));
        // a file name that looks like an option is still passed as an absolute path
        assert!(
            Path::new(&a[3]).is_absolute() && !a[3].starts_with('-'),
            "{}",
            a[3]
        );
    }

    #[test]
    fn starting_the_program_needs_the_opt_in_and_adds_exactly_one_flag() {
        let (_d, support, target) = setup();
        let off = argv("angr_find.py", &support, &target, false).unwrap();
        let on = argv("angr_find.py", &support, &target, true).unwrap();
        assert!(!off.iter().any(|a| a == "--native"));
        assert_eq!(on.len(), off.len() + 1);
        assert_eq!(on.last().map(String::as_str), Some("--native"));
        assert_eq!(&on[..off.len()], &off[..]);
    }

    #[test]
    fn unknown_scripts_missing_scripts_and_missing_targets_are_refused() {
        let (d, support, target) = setup();
        assert!(argv("evil.py", &support, &target, false).is_err());
        assert!(argv("../angr_find.py", &support, &target, false).is_err());
        assert!(argv("angr_find.py", &support, &d.path().join("nope"), false).is_err());
        assert!(argv("angr_find.py", d.path(), &target, false).is_err());
    }

    #[test]
    fn the_input_angr_found_is_read_back_as_text() {
        let out = "ANGR-TARGET aiming for: 'Correct'\nANGR-INPUT mode=stdin input=b'pa55w0rd\\x21'\nANGR-OUTPUT b'Correct!'\n";
        assert_eq!(parse_angr_input(out).as_deref(), Some("pa55w0rd!"));
        assert_eq!(
            parse_angr_input("ANGR-INPUT mode=argv input=b'it\\'s\\\\ok'").as_deref(),
            Some("it's\\ok")
        );
    }

    #[test]
    fn odd_or_unprintable_input_is_not_used() {
        for bad in [
            "ANGR-INPUT mode=stdin input=b''",
            "ANGR-INPUT mode=stdin input=b'a\\x00b'",
            "ANGR-INPUT mode=stdin input=b'a\\nb'",
            "ANGR-INPUT mode=stdin input='not bytes'",
            "ANGR-INPUT mode=stdin input=b'\\q'",
            "ANGR-NONE nothing found",
            "",
        ] {
            assert!(parse_angr_input(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_python_of_a_virtual_environment_is_preferred() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("bin")).unwrap();
        std::fs::write(d.path().join("bin/python3"), "").unwrap();
        let exe = d.path().join("bin/ctfa-student");
        assert_eq!(
            super::venv_python(&exe),
            None,
            "no pyvenv.cfg: not a virtual environment"
        );
        std::fs::write(d.path().join("pyvenv.cfg"), "").unwrap();
        assert_eq!(super::venv_python(&exe), Some(d.path().join("bin/python3")));
    }
}
