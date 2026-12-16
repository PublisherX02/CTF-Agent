//! ctfa-sandbox: the throwaway, locked-down Docker environment (network off by default).

use anyhow::{Context, Result, bail};
use ctfa_core::executor::{ExecResult, Executor, run_with_timeout};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct DockerConfig {
    pub image: String,
    /// "none" by default. Give a challenge network access only deliberately, to a
    /// specific target, via a user-defined Docker network that contains only that target.
    pub network: String,
    pub memory: String,
    pub cpus: String,
    pub pids_limit: u32,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            image: "ctfagent-base:latest".into(),
            network: "none".into(),
            memory: "1g".into(),
            cpus: "1.0".into(),
            pids_limit: 256,
        }
    }
}

/// The fast tier: one throwaway, locked-down container per challenge.
pub struct DockerExecutor {
    container: String,
    hostdir: tempfile::TempDir,
}

impl DockerExecutor {
    pub fn new(cfg: &DockerConfig) -> Result<Self> {
        let hostdir = tempfile::Builder::new()
            .prefix("ctfagent-docker-")
            .tempdir()?;
        let container = format!("ctfagent-{}", unique_suffix());
        let status = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &container,
                "--network",
                &cfg.network,
                "--memory",
                &cfg.memory,
                "--cpus",
                &cfg.cpus,
                "--pids-limit",
                &cfg.pids_limit.to_string(),
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "-v",
                &format!("{}:/work", hostdir.path().display()),
                "-w",
                "/work",
                &cfg.image,
                "sleep",
                "infinity",
            ])
            .output()
            .context("failed to run docker (is it installed and running?)")?;
        if !status.status.success() {
            bail!(
                "docker run failed: {}",
                String::from_utf8_lossy(&status.stderr).trim()
            );
        }
        Ok(Self { container, hostdir })
    }
}

fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:x}", std::process::id(), nanos & 0xffff_ffff)
}

impl Executor for DockerExecutor {
    fn name(&self) -> &str {
        "docker"
    }

    fn put_file(&mut self, local: &Path, remote_name: Option<&str>) -> Result<String> {
        let name = remote_name
            .map(str::to_owned)
            .or_else(|| local.file_name().map(|n| n.to_string_lossy().into_owned()))
            .context("file has no name")?;
        std::fs::copy(local, self.hostdir.path().join(&name))
            .with_context(|| format!("copying {}", local.display()))?;
        Ok(format!("/work/{name}"))
    }

    fn run(&mut self, command: &str, timeout: Duration) -> Result<ExecResult> {
        let mut cmd = Command::new("docker");
        cmd.args(["exec", &self.container, "bash", "-c", command]);
        run_with_timeout(cmd, timeout)
    }
}

impl Drop for DockerExecutor {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container])
            .output();
    }
}

