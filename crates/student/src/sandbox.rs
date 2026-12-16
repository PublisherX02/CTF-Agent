//! A locked room for the practice terminal.
//!
//! Commands typed by a student run inside a bubblewrap sandbox that the program builds itself:
//!   - no network (a new, empty network namespace),
//!   - the system (/usr and friends) is read-only,
//!   - the only writable place is the lesson's practice folder, shown as /work,
//!   - the host's home folder, other files and environment variables are not visible,
//!   - all capabilities dropped, a new session (no terminal tricks), dies with the parent,
//!   - CPU time, memory, file size and open-file limits (through `prlimit`), a wall-clock
//!     timeout, and a cap on how much output is kept.
//!
//! It fails closed: if the sandbox cannot be built or does not pass its own probe, `detect`
//! returns an error and nothing runs. There is no fallback to a plain shell.
//!
//! Inside the room a real `sh -c LINE` runs, so pipes and redirects work like in a normal
//! terminal. That is safe only because of the room around it; never call a shell outside it.

use anyhow::{Context, Result, bail};
use ctfa_core::executor::run_with_timeout;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Limits {
    pub cpu_secs: u64,
    pub memory_bytes: u64,
    pub file_bytes: u64,
    pub open_files: u64,
    pub wall: Duration,
    pub output_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            cpu_secs: 20,
            memory_bytes: 1 << 30,
            file_bytes: 64 << 20,
            open_files: 256,
            wall: Duration::from_secs(30),
            output_bytes: 64 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Sandbox {
    bwrap: PathBuf,
    prlimit: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Ran {
    pub stdout: String,
    pub stderr: String,
    pub exit: i32,
    pub timed_out: bool,
    pub truncated: bool,
}

fn find_in(dirs: &[PathBuf], name: &str) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(name)).find(|p| p.is_file())
}

fn path_dirs() -> Vec<PathBuf> {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default()
}

/// The arguments for bubblewrap (without the program name). Pure, so it can be checked in tests.
/// `host_layout` says which of /bin, /sbin, /lib, /lib64 are symlinks into /usr on this machine.
pub fn bwrap_args(
    work: &Path,
    line: &str,
    host_layout: &[(&'static str, bool, bool)],
) -> Vec<String> {
    let s = |x: &str| x.to_string();
    let mut a: Vec<String> = vec![
        s("--unshare-all"),
        s("--die-with-parent"),
        s("--new-session"),
        s("--clearenv"),
        s("--hostname"),
        s("ctfa"),
        s("--ro-bind"),
        s("/usr"),
        s("/usr"),
    ];
    for (dir, exists, is_link) in host_layout {
        if !exists {
            continue;
        }
        if *is_link {
            a.extend([s("--symlink"), format!("usr{dir}"), s(dir)]);
        } else {
            a.extend([s("--ro-bind"), s(dir), s(dir)]);
        }
    }
    a.extend([
        s("--ro-bind-try"),
        s("/etc/alternatives"),
        s("/etc/alternatives"),
        s("--proc"),
        s("/proc"),
        s("--dev"),
        s("/dev"),
        s("--tmpfs"),
        s("/tmp"),
        s("--bind"),
        work.to_string_lossy().into_owned(),
        s("/work"),
        s("--chdir"),
        s("/work"),
        s("--cap-drop"),
        s("ALL"),
        s("--setenv"),
        s("PATH"),
        s("/usr/local/bin:/usr/bin:/bin"),
        s("--setenv"),
        s("HOME"),
        s("/work"),
        s("--setenv"),
        s("TERM"),
        s("xterm"),
        s("--setenv"),
        s("LANG"),
        s("C.UTF-8"),
        s("--"),
        s("/bin/sh"),
        s("-c"),
        line.to_string(),
    ]);
    a
}

fn host_layout() -> Vec<(&'static str, bool, bool)> {
    ["/bin", "/sbin", "/lib", "/lib64"]
        .iter()
        .map(|d| {
            let p = Path::new(d);
            (*d, p.exists(), p.is_symlink())
        })
        .collect()
}

impl Sandbox {
    /// Find bubblewrap and prove it works here. Any problem is an error: nothing runs without it.
    pub fn detect() -> Result<Sandbox> {
        Self::detect_in(&path_dirs())
    }

    pub fn detect_in(dirs: &[PathBuf]) -> Result<Sandbox> {
        if !cfg!(target_os = "linux") {
            bail!("the practice terminal needs Linux (bubblewrap); it will not open without it");
        }
        let bwrap = find_in(dirs, "bwrap").context(
            "bubblewrap (bwrap) is not installed. Install it (sudo apt install bubblewrap); the practice terminal will not open without it",
        )?;
        let sb = Sandbox {
            bwrap,
            prlimit: find_in(dirs, "prlimit"),
        };
        // The probe: a room that cannot even start must not be used.
        let probe = tempfile::tempdir().context("temporary folder for the probe")?;
        let r = sb
            .run_line(probe.path(), "echo ready", &Limits::default())
            .context("the sandbox probe could not run")?;
        if r.exit != 0 || !r.stdout.contains("ready") {
            bail!(
                "the sandbox could not start here ({}). The practice terminal will not open without it. On some systems unprivileged user namespaces are switched off",
                r.stderr.trim()
            );
        }
        Ok(sb)
    }

    fn command(&self, work: &Path, line: &str, lim: &Limits) -> Command {
        let args = bwrap_args(work, line, &host_layout());
        let mut cmd = match &self.prlimit {
            Some(p) => {
                let mut c = Command::new(p);
                c.arg(format!("--cpu={}", lim.cpu_secs))
                    .arg(format!("--as={}", lim.memory_bytes))
                    .arg(format!("--fsize={}", lim.file_bytes))
                    .arg(format!("--nofile={}", lim.open_files))
                    .arg("--core=0")
                    .arg("--")
                    .arg(&self.bwrap);
                c
            }
            None => Command::new(&self.bwrap),
        };
        cmd.args(args);
        // nothing from the host environment goes in; bubblewrap itself needs none
        cmd.env_clear();
        cmd
    }

    /// Run one line, as the student typed it, inside the room with `work` as /work.
    pub fn run_line(&self, work: &Path, line: &str, lim: &Limits) -> Result<Ran> {
        if line.contains('\0') {
            bail!("the line contains a null character");
        }
        let work = std::fs::canonicalize(work).context("practice folder")?;
        let r = run_with_timeout(self.command(&work, line, lim), lim.wall)?;
        let cap = |s: String| -> (String, bool) {
            if s.len() > lim.output_bytes {
                let mut end = lim.output_bytes;
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                (format!("{}\n[output cut]", &s[..end]), true)
            } else {
                (s, false)
            }
        };
        let (stdout, t1) = cap(r.stdout);
        let (stderr, t2) = cap(r.stderr);
        Ok(Ran {
            stdout,
            stderr,
            exit: r.exit_code,
            timed_out: r.timed_out,
            truncated: t1 || t2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Vec<(&'static str, bool, bool)> {
        vec![
            ("/bin", true, true),
            ("/sbin", true, true),
            ("/lib", true, true),
            ("/lib64", false, false),
        ]
    }

    /// Pair up each option with its values, for the options that take two.
    fn pairs<'a>(a: &'a [String], opt: &str) -> Vec<(&'a str, &'a str)> {
        a.windows(3)
            .filter(|w| w[0] == opt)
            .map(|w| (w[1].as_str(), w[2].as_str()))
            .collect()
    }

    #[test]
    fn the_room_is_built_without_network_host_files_or_extra_privileges() {
        let a = bwrap_args(
            Path::new("/home/s/practice"),
            "ls -la; echo done",
            &layout(),
        );
        for must in [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
        ] {
            assert!(a.iter().any(|x| x == must), "missing {must}");
        }
        assert!(
            !a.iter()
                .any(|x| x == "--share-net" || x == "--dev-bind" || x == "--privileged")
        );
        // the only writable bind is the practice folder, shown as /work
        assert_eq!(pairs(&a, "--bind"), vec![("/home/s/practice", "/work")]);
        // read-only binds are system folders only
        for (src, dst) in pairs(&a, "--ro-bind")
            .into_iter()
            .chain(pairs(&a, "--ro-bind-try"))
        {
            assert_eq!(src, dst);
            assert!(
                ["/usr", "/etc/alternatives"].contains(&src),
                "unexpected read-only bind {src}"
            );
        }
        // capabilities are dropped
        assert!(a.windows(2).any(|w| w[0] == "--cap-drop" && w[1] == "ALL"));
        // layout: links become symlinks into /usr, absent folders are skipped
        assert!(
            a.windows(3)
                .any(|w| w[0] == "--symlink" && w[1] == "usr/bin" && w[2] == "/bin")
        );
        assert!(!a.iter().any(|x| x == "/lib64"));
        // no host environment value is passed through
        assert!(
            pairs(&a, "--setenv")
                .iter()
                .all(|(k, _)| ["PATH", "HOME", "TERM", "LANG"].contains(k))
        );
    }

    #[test]
    fn the_typed_line_stays_one_argument_after_sh_dash_c() {
        for line in [
            "x; rm -rf /",
            "$(id)",
            "a && b",
            "'; --share-net #",
            "--bind / /",
        ] {
            let a = bwrap_args(Path::new("/w"), line, &layout());
            let n = a.len();
            assert_eq!(&a[n - 4..n - 1], ["--", "/bin/sh", "-c"].map(String::from));
            assert_eq!(a[n - 1], line);
            // exactly one "--" separator, so nothing typed can become a sandbox option
            assert_eq!(
                a.iter().filter(|x| *x == "--").count(),
                1 + usize::from(line == "--")
            );
        }
    }

    #[test]
    fn without_bubblewrap_nothing_opens() {
        let empty = tempfile::tempdir().unwrap();
        let e = Sandbox::detect_in(&[empty.path().to_path_buf()])
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("will not open") || e.contains("needs Linux"),
            "{e}"
        );
        assert!(Sandbox::detect_in(&[]).is_err());
    }

    #[test]
    fn a_null_character_is_refused() {
        let sb = Sandbox {
            bwrap: PathBuf::from("/nonexistent/bwrap"),
            prlimit: None,
        };
        let d = tempfile::tempdir().unwrap();
        assert!(sb.run_line(d.path(), "a\0b", &Limits::default()).is_err());
    }

    // ---- real escape tests: they run only where bubblewrap works (Linux with user namespaces)

    fn real() -> Option<Sandbox> {
        match Sandbox::detect() {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("SKIPPED real sandbox tests: {e}");
                None
            }
        }
    }

    #[test]
    fn real_the_network_is_cut() {
        let Some(sb) = real() else { return };
        let d = tempfile::tempdir().unwrap();
        let r = sb
            .run_line(d.path(), "cat /proc/net/dev", &Limits::default())
            .unwrap();
        let ifaces: Vec<&str> = r
            .stdout
            .lines()
            .skip(2)
            .filter_map(|l| l.split(':').next())
            .map(str::trim)
            .collect();
        assert!(
            ifaces.iter().all(|i| *i == "lo"),
            "interfaces visible: {ifaces:?}"
        );
    }

    #[test]
    fn real_host_files_and_environment_are_invisible() {
        let Some(sb) = real() else { return };
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, "TOPSECRET").unwrap();
        let work = tempfile::tempdir().unwrap();
        let r = sb
            .run_line(
                work.path(),
                &format!("cat {}", secret.display()),
                &Limits::default(),
            )
            .unwrap();
        assert!(!r.stdout.contains("TOPSECRET") && r.exit != 0, "{r:?}");
        let r = sb
            .run_line(
                work.path(),
                "ls /home /root /etc/passwd /var 2>&1",
                &Limits::default(),
            )
            .unwrap();
        assert!(!r.stdout.contains("moham") && r.exit != 0, "{r:?}");
        // only the few variables the room sets itself exist
        let r = sb.run_line(work.path(), "env", &Limits::default()).unwrap();
        for line in r.stdout.lines() {
            let k = line.split('=').next().unwrap_or("");
            assert!(
                [
                    "PATH", "HOME", "TERM", "LANG", "PWD", "SHLVL", "_", "OLDPWD"
                ]
                .contains(&k),
                "unexpected variable {k}"
            );
        }
    }

    #[test]
    fn real_the_system_is_read_only_and_only_the_work_folder_persists() {
        let Some(sb) = real() else { return };
        let work = tempfile::tempdir().unwrap();
        let r = sb
            .run_line(work.path(), "touch /usr/x; echo $?", &Limits::default())
            .unwrap();
        assert!(!r.stdout.trim().ends_with('0'), "{r:?}");
        sb.run_line(
            work.path(),
            "echo hello > /work/new.txt; echo temp > /tmp/gone.txt",
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(work.path().join("new.txt"))
                .unwrap()
                .trim(),
            "hello"
        );
        let r = sb
            .run_line(work.path(), "ls /tmp", &Limits::default())
            .unwrap();
        assert!(
            !r.stdout.contains("gone.txt"),
            "tmp must be fresh each time: {r:?}"
        );
        assert!(!Path::new("/tmp/gone.txt").exists());
    }

    #[test]
    fn real_pipes_and_the_practice_files_work_like_a_terminal() {
        let Some(sb) = real() else { return };
        let work = tempfile::tempdir().unwrap();
        std::fs::write(work.path().join("note.txt"), "a\nflag{in_the_room}\nb\n").unwrap();
        let r = sb
            .run_line(
                work.path(),
                "cat note.txt | grep flag | tr a-z A-Z",
                &Limits::default(),
            )
            .unwrap();
        assert_eq!(r.stdout.trim(), "FLAG{IN_THE_ROOM}", "{r:?}");
        assert_eq!(r.exit, 0);
    }

    #[test]
    fn real_a_runaway_command_is_stopped_and_output_is_capped() {
        let Some(sb) = real() else { return };
        let work = tempfile::tempdir().unwrap();
        let lim = Limits {
            wall: Duration::from_secs(2),
            ..Limits::default()
        };
        let r = sb.run_line(work.path(), "sleep 30", &lim).unwrap();
        assert!(r.timed_out, "{r:?}");
        let r = sb
            .run_line(work.path(), "yes | head -c 3000000", &Limits::default())
            .unwrap();
        assert!(
            r.truncated && r.stdout.len() < 70_000,
            "len {}",
            r.stdout.len()
        );
        // a file bigger than the limit cannot be written
        let lim = Limits {
            file_bytes: 1 << 20,
            ..Limits::default()
        };
        sb.run_line(
            work.path(),
            "head -c 5000000 /dev/zero > /work/big.bin",
            &lim,
        )
        .unwrap();
        let size = std::fs::metadata(work.path().join("big.bin"))
            .map(|m| m.len())
            .unwrap_or(0);
        assert!(size <= 1 << 20, "wrote {size} bytes");
    }
}
