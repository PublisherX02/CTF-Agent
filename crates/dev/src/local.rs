//! LocalExecutor: runs commands on THIS machine. Development and tests only, never released.

use anyhow::{Context, Result};
use ctfa_core::executor::{ExecResult, Executor, run_with_timeout};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// The shell LocalExecutor uses. On Windows a bare "bash" resolves to the WSL stub in
/// System32, so prefer `CTF_AGENT_BASH`, then a Git for Windows install, then "bash".
fn local_shell() -> std::ffi::OsString {
    #[cfg(windows)]
    {
        if let Some(p) = std::env::var_os("CTF_AGENT_BASH") {
            return p;
        }
        for p in [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
        ] {
            if Path::new(p).exists() {
                return p.into();
            }
        }
    }
    "bash".into()
}

// ---------------------------------------------------------------------------
// LocalExecutor
// ---------------------------------------------------------------------------

/// Runs commands in a temp directory on THIS machine.
///
/// NOT A SANDBOX. It exists for tests and for developing the agent loop against
/// harmless toy tasks. Never use it with untrusted binaries or a model you do not
/// trust with your shell. Use [`DockerExecutor`] for real challenges.
pub struct LocalExecutor {
    dir: tempfile::TempDir,
}

impl LocalExecutor {
    pub fn new() -> Result<Self> {
        Ok(Self {
            dir: tempfile::Builder::new()
                .prefix("ctfagent-local-")
                .tempdir()?,
        })
    }
}

impl Executor for LocalExecutor {
    fn name(&self) -> &str {
        "local"
    }

    fn put_file(&mut self, local: &Path, remote_name: Option<&str>) -> Result<String> {
        let name = remote_name
            .map(str::to_owned)
            .or_else(|| local.file_name().map(|n| n.to_string_lossy().into_owned()))
            .context("file has no name")?;
        let dst = self.dir.path().join(&name);
        std::fs::copy(local, &dst).with_context(|| format!("copying {}", local.display()))?;
        Ok(dst.to_string_lossy().into_owned())
    }

    fn run(&mut self, command: &str, timeout: Duration) -> Result<ExecResult> {
        let mut cmd = Command::new(local_shell());
        cmd.arg("-c").arg(command).current_dir(self.dir.path());
        run_with_timeout(cmd, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn local_runs_commands_in_its_workdir() {
        let mut ex = LocalExecutor::new().unwrap();
        let r = ex.run("echo hello && pwd", Duration::from_secs(5)).unwrap();
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.starts_with("hello"));
        assert!(r.stdout.contains("ctfagent-local-"));
    }

    #[test]
    fn local_reports_exit_code_and_stderr() {
        let mut ex = LocalExecutor::new().unwrap();
        let r = ex
            .run("echo oops >&2; exit 3", Duration::from_secs(5))
            .unwrap();
        assert_eq!(r.exit_code, 3);
        assert_eq!(r.stderr.trim(), "oops");
    }

    #[test]
    fn timeout_kills_the_whole_process_tree() {
        let mut ex = LocalExecutor::new().unwrap();
        let t0 = Instant::now();
        let r = ex
            .run("sleep 30 & sleep 30", Duration::from_millis(300))
            .unwrap();
        assert!(r.timed_out);
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "timeout did not return promptly"
        );
    }

    #[test]
    fn put_file_copies_into_workdir() {
        let src = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(src.path(), "data").unwrap();
        let mut ex = LocalExecutor::new().unwrap();
        ex.put_file(src.path(), Some("chal.txt")).unwrap();
        let r = ex.run("cat chal.txt", Duration::from_secs(5)).unwrap();
        assert_eq!(r.stdout, "data");
    }

}
