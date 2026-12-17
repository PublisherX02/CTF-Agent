//! A work session: a folder with the student's input copies, the outputs, and a log.
//!
//! Input files are copied into `inputs/` and marked read-only, so the originals are never
//! touched. Tools run with `out/` as their working folder. Every run is appended to
//! `session.jsonl`.

use crate::builder::{Answers, Invocation, build};
use crate::catalogue::{Catalogue, ParamKind, ToolEntry};
use anyhow::{Context, Result, bail};
use ctfa_core::executor::{ExecResult, run_guarded};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub struct Session {
    pub root: PathBuf,
    pub catalogue: Catalogue,
    counter: usize,
}

impl Session {
    pub fn open(root: &Path) -> Result<Self> {
        // Tools run with the output folder as their working directory, so every path handed to
        // them must be absolute. A relative root would be resolved a second time from there.
        let root = &std::path::absolute(root)?;
        // The app tidies the work folder, so it must not be the home folder or one above it.
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        if home.is_some_and(|h| h.starts_with(root)) {
            anyhow::bail!("choose a folder of its own with --work, not your home folder");
        }
        std::fs::create_dir_all(root)?;
        for name in ["inputs", "out", "support"] {
            crate::workdir::own_dir(&root.join(name))?;
        }
        let practice = root.join("practice");
        if std::fs::symlink_metadata(&practice).is_ok() {
            crate::workdir::own_dir(&practice)?;
        }
        for name in ["session.jsonl", "live.log", "practice/solved.txt"] {
            crate::workdir::only_a_file(&root.join(name));
        }
        crate::confine::remove_links(&root.join("inputs"));
        crate::confine::remove_links(&root.join("out"));
        // The support folder is the app's alone: nothing else may stay beside the scripts.
        for entry in std::fs::read_dir(root.join("support"))?.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                std::fs::remove_dir_all(entry.path())?;
            } else {
                crate::workdir::remove_file(&entry.path())?;
            }
        }
        for (name, body) in crate::catalogue::SUPPORT_FILES {
            crate::workdir::write_new(&root.join("support").join(name), body.as_ref())?;
        }
        Ok(Self {
            root: root.to_path_buf(),
            catalogue: Catalogue::embedded()?,
            counter: 0,
        })
    }

    pub fn inputs(&self) -> PathBuf {
        self.root.join("inputs")
    }

    pub fn out(&self) -> PathBuf {
        self.root.join("out")
    }

    /// Copy a file into `inputs/` (read-only) and return the copy's path.
    pub fn stage(&self, original: &Path) -> Result<PathBuf> {
        let name = original.file_name().context("file has no name")?;
        let dst = self.inputs().join(name);
        // Never copy a file onto itself: that would empty it. A file already staged stays as is.
        if let (Ok(a), Ok(b)) = (std::fs::canonicalize(original), std::fs::canonicalize(&dst))
            && a == b
        {
            return Ok(dst);
        }
        // Whatever is there is removed, not written into: it could be a link.
        if std::fs::symlink_metadata(&dst).is_ok() {
            crate::workdir::remove_file(&dst)?;
        }
        std::fs::copy(original, &dst).with_context(|| format!("copying {}", original.display()))?;
        let mut perms = std::fs::metadata(&dst)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&dst, perms)?;
        Ok(dst)
    }

    /// Replace each file answer with a staged copy.
    pub fn stage_answers(&self, entry: &ToolEntry, answers: &Answers) -> Result<Answers> {
        let mut out = answers.clone();
        for p in &entry.params {
            if p.kind == ParamKind::File
                && let Some(v) = answers.get(&p.id).filter(|v| !v.is_empty())
            {
                let staged = self.stage(Path::new(v))?;
                out.insert(
                    p.id.clone(),
                    staged
                        .to_string_lossy()
                        .trim_start_matches(r"\\?\")
                        .to_string(),
                );
            }
        }
        Ok(out)
    }

    pub fn plan(&self, tool_id: &str, answers: &Answers) -> Result<(Invocation, Answers)> {
        let entry = self
            .catalogue
            .get(tool_id)
            .with_context(|| format!("no such tool: {tool_id}"))?;
        let staged = self.stage_answers(entry, answers)?;
        let inv = build(entry, &staged, &self.out())?;
        Ok((inv, staged))
    }

    pub fn run(&mut self, inv: &Invocation) -> Result<ExecResult> {
        let entry = self
            .catalogue
            .get(&inv.tool_id)
            .context("tool vanished from the catalogue")?;
        if find_in_path(&inv.binary).is_none() {
            bail!(
                "'{}' is not installed. Try: {}",
                inv.binary,
                if entry.install_hint.is_empty() {
                    "see the tool's website"
                } else {
                    &entry.install_hint
                }
            );
        }
        // Every tool reads hostile files, so each runs in the room: the copied inputs to read,
        // the output folder to write. gdb starts the challenge's program and RsaCtfTool would ask
        // online databases, so those two do not run at all without it.
        let program = find_in_path(&inv.binary).unwrap_or_else(|| inv.binary.clone().into());
        let read = [self.inputs(), self.root.join("support")];
        let cmd = if MUST_BE_CONFINED.contains(&inv.tool_id.as_str()) {
            crate::confine::command(&program, &inv.argv, &self.out(), &read)?
        } else {
            crate::confine::boxed(&program, &inv.argv, &self.out(), &read).unwrap_or_else(|| {
                let mut c = Command::new(&inv.binary);
                c.args(&inv.argv).current_dir(self.out());
                c
            })
        };
        let timeout = Duration::from_secs(entry.timeout_secs);
        let guard = crate::confine::disk_guard(&self.out());
        let res = run_guarded(cmd, timeout, None, Some(guard))?;
        crate::confine::remove_links(&self.out());
        self.counter += 1;
        let saved = self
            .out()
            .join(format!("{:03}-{}.txt", self.counter, inv.tool_id));
        std::fs::write(
            &saved,
            format!(
                "{}\n\n[exit {}]\n{}\n{}",
                inv.display(),
                res.exit_code,
                res.stdout,
                res.stderr
            ),
        )?;
        self.log(inv, &res, &saved)?;
        Ok(res)
    }

    fn log(&self, inv: &Invocation, res: &ExecResult, saved: &Path) -> Result<()> {
        let line = serde_json::json!({
            "tool": inv.tool_id,
            "command": inv.display(),
            "exit": res.exit_code,
            "timed_out": res.timed_out,
            "seconds": res.duration.as_secs_f64(),
            "saved": saved.file_name().map(|n| n.to_string_lossy().into_owned()),
        });
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join("session.jsonl"))?;
        writeln!(f, "{line}")?;
        Ok(())
    }
}

/// Tool entries that only run inside `confine`.
const MUST_BE_CONFINED: &[&str] = &["gdb_trace", "gdb_memdump", "rsactftool"];

pub fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(str::to_owned)
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        for ext in &exts {
            let cand = dir.join(format!("{binary}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
        let bare = dir.join(binary);
        if bare.is_file() {
            return Some(bare);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalogue::{ArgvItem, Param};

    fn sess() -> (tempfile::TempDir, Session) {
        let d = tempfile::tempdir().unwrap();
        let s = Session::open(&d.path().join("work")).unwrap();
        (d, s)
    }

    #[test]
    fn staging_copies_the_file_read_only_and_leaves_the_original() {
        let (d, s) = sess();
        let orig = d.path().join("chal.bin");
        std::fs::write(&orig, b"hello").unwrap();
        let staged = s.stage(&orig).unwrap();
        assert_eq!(std::fs::read(&staged).unwrap(), b"hello");
        assert!(std::fs::metadata(&staged).unwrap().permissions().readonly());
        assert_ne!(staged, orig);
        // staging the same name again must not fail
        s.stage(&orig).unwrap();
    }

    #[test]
    fn staging_an_already_staged_file_keeps_its_content() {
        let d = tempfile::tempdir().unwrap();
        let s = Session::open(&d.path().join("w")).unwrap();
        let src = d.path().join("a.bin");
        std::fs::write(&src, b"hello world").unwrap();
        let once = s.stage(&src).unwrap();
        let twice = s.stage(&once).unwrap();
        assert_eq!(once, twice);
        assert_eq!(std::fs::read(&twice).unwrap(), b"hello world");
    }

    #[test]
    fn a_relative_work_folder_becomes_absolute() {
        let d = tempfile::tempdir().unwrap();
        let prev = std::env::current_dir().unwrap();
        // Do not change the process directory (tests run in parallel); check the conversion directly.
        let rel = Path::new("some").join("relative");
        let abs = std::path::absolute(&rel).unwrap();
        assert!(abs.is_absolute());
        assert!(abs.starts_with(&prev));
        let s = Session::open(&d.path().join("w")).unwrap();
        assert!(s.root.is_absolute() && s.out().is_absolute());
    }

    #[test]
    fn plan_uses_the_staged_copy_not_the_original() {
        let (d, s) = sess();
        let orig = d.path().join("chal.bin");
        std::fs::write(&orig, b"hello").unwrap();
        let mut a = Answers::new();
        a.insert("file".into(), orig.to_string_lossy().into_owned());
        let (inv, _) = s.plan("file", &a).unwrap();
        let used = &inv.argv[0];
        assert!(used.replace('\\', "/").contains("/work/inputs/"), "{used}");
    }

    #[test]
    fn missing_tool_gives_an_install_hint() {
        let (d, mut s) = sess();
        let inv = Invocation {
            tool_id: "xortool".into(),
            binary: "definitely-not-installed-xyz".into(),
            argv: vec![],
        };
        let _ = d;
        let e = s.run(&inv).unwrap_err().to_string();
        assert!(
            e.contains("not installed") && e.contains("pip install xortool"),
            "{e}"
        );
    }

    /// Runs a real program to prove the run, the saved output and the log work.
    /// Uses the Rust toolchain's own binary, which exists wherever the tests run.
    #[test]
    fn a_real_run_is_saved_and_logged() {
        let (_d, mut s) = sess();
        // A system program: one installed under the home folder is not seen by the sandbox the
        // same way (cargo there also needs the user's settings).
        let program = if cfg!(windows) { "cargo" } else { "sort" };
        let found = find_in_path(program).expect("the program is on PATH when running tests");
        let name = found.file_stem().unwrap().to_string_lossy().into_owned();
        s.catalogue.tools.push(ToolEntry {
            id: "selftest".into(),
            name: "t".into(),
            category: "t".into(),
            summary: "t".into(),
            binary: name.clone(),
            argv: vec![ArgvItem::Plain("--version".into())],
            params: Vec::<Param>::new(),
            output_hint: String::new(),
            timeout_secs: 30,
            install_hint: String::new(),
            license_note: String::new(),
            command_verified: true,
            warning: None,
            selftest: None,
        });
        let (inv, _) = s.plan("selftest", &Answers::new()).unwrap();
        let r = s.run(&inv).unwrap();
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.starts_with(program), "{}", r.stdout);
        let log = std::fs::read_to_string(s.root.join("session.jsonl")).unwrap();
        assert!(log.contains("\"tool\":\"selftest\""));
        assert!(s.out().join("001-selftest.txt").exists());
    }
}
