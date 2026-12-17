//! Executor layer: the only way the agent touches a machine.
//!
//! Every backend implements [`Executor`], so the agent loop never knows where
//! commands actually run. Environments are created in the constructor and torn
//! down on `Drop`, so a panic or early return cannot leak a container.

use anyhow::{Context, Result};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use wait_timeout::ChildExt;

/// Most bytes kept per stream. Anything beyond is discarded so a runaway command cannot eat memory.
const MAX_CAPTURE: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub duration: Duration,
    pub timed_out: bool,
}

impl ExecResult {
    /// Compact text the model sees. Truncated in the middle so one noisy command
    /// cannot consume the token budget.
    pub fn as_observation(&self, max_chars: usize) -> String {
        let mut text = String::new();
        if self.timed_out {
            text.push_str("[command timed out]\n");
        }
        text.push_str(&format!("[exit {}]\n", self.exit_code));
        text.push_str(&self.stdout);
        if !self.stderr.is_empty() {
            text.push_str("\n[stderr]\n");
            text.push_str(&self.stderr);
        }
        truncate_middle(&text, max_chars)
    }
}

pub fn truncate_middle(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        return text.to_string();
    }
    let half = max_chars / 2;
    let head: String = chars[..half].iter().collect();
    let tail: String = chars[chars.len() - half..].iter().collect();
    format!(
        "{head}\n...[{} chars truncated]...\n{tail}",
        chars.len() - 2 * half
    )
}

pub trait Executor {
    fn name(&self) -> &str;
    /// Copy a challenge file into the working directory; returns its path inside the environment.
    fn put_file(&mut self, local: &Path, remote_name: Option<&str>) -> Result<String>;
    /// Run a shell command inside the environment.
    fn run(&mut self, command: &str, timeout: Duration) -> Result<ExecResult>;
}

/// Every process started by `root`, directly or through others, from the Linux process table.
/// Empty where there is no `/proc`.
#[cfg(unix)]
fn descendants(root: libc::pid_t) -> Vec<libc::pid_t> {
    let table: Vec<(libc::pid_t, libc::pid_t)> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let pid = e.ok()?.file_name().to_str()?.parse().ok()?;
            // "pid (name) state parent ..."; the name may hold spaces, so start after it.
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let parent = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()?;
            Some((pid, parent))
        })
        .collect();
    let mut found = vec![root];
    let mut i = 0;
    while i < found.len() {
        let parent = found[i];
        found.extend(
            table
                .iter()
                .filter(|(pid, p)| *p == parent && !found.contains(pid))
                .map(|(pid, _)| *pid)
                .collect::<Vec<_>>(),
        );
        i += 1;
    }
    found.split_off(1)
}

/// Kill every process this one has started, for a program that is closing in a hurry.
pub fn end_children() {
    #[cfg(unix)]
    for pid in descendants(std::process::id() as libc::pid_t) {
        // SAFETY: kill only sends a signal, to our own processes.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
}

/// Called with each complete line a command prints, while it is still running.
pub type Watch = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

fn drain<R: Read + Send + 'static>(
    mut reader: R,
    watch: Option<Watch>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buf = [0u8; 8192];
        let mut line = Vec::new();
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Some(watch) = &watch {
                        for &b in &buf[..n] {
                            if b == b'\n' {
                                watch(&String::from_utf8_lossy(&line));
                                line.clear();
                            } else if line.len() < 1000 {
                                line.push(b);
                            }
                        }
                    }
                    if kept.len() < MAX_CAPTURE {
                        let take = n.min(MAX_CAPTURE - kept.len());
                        kept.extend_from_slice(&buf[..take]);
                    }
                }
            }
        }
        kept
    })
}

/// Windows job object: the child and everything it spawns die with the job, which
/// is the equivalent of the Unix process group used above.
#[cfg(windows)]
mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::*;

    pub struct Job(HANDLE);

    impl Job {
        pub fn new(child: &Child) -> Option<Job> {
            // SAFETY: plain Win32 calls on a handle we create; the child handle is live.
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 || AssignProcessToJobObject(h, child.as_raw_handle() as HANDLE) == 0 {
                    CloseHandle(h);
                    return None;
                }
                Some(Job(h))
            }
        }

        pub fn kill(&self) {
            // SAFETY: the handle is owned by self and still open.
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: closing the handle we own; KILL_ON_JOB_CLOSE reaps leftovers.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Run a command with a hard timeout. The child gets its own process group so a
/// timeout kills the whole tree, not just the shell.
pub fn run_with_timeout(cmd: Command, timeout: Duration) -> Result<ExecResult> {
    run_watched(cmd, timeout, None)
}

/// `run_with_timeout`, also handing each line of standard output to `watch` as it arrives.
pub fn run_watched(cmd: Command, timeout: Duration, watch: Option<Watch>) -> Result<ExecResult> {
    run_guarded(cmd, timeout, watch, None)
}

/// Asked twice a second while a command runs; `true` ends it, the same way the time limit does.
pub type Guard = Box<dyn FnMut() -> bool>;

/// `run_watched`, ending the command when `guard` says so.
pub fn run_guarded(
    mut cmd: Command,
    timeout: Duration,
    watch: Option<Watch>,
    mut guard: Option<Guard>,
) -> Result<ExecResult> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);
    let start = Instant::now();
    let mut child = cmd.spawn().context("failed to spawn command")?;
    #[cfg(windows)]
    let job = win_job::Job::new(&child);
    let out = drain(child.stdout.take().context("no stdout pipe")?, watch);
    let err = drain(child.stderr.take().context("no stderr pipe")?, None);

    let mut stopped = false;
    let finished = match &mut guard {
        None => child.wait_timeout(timeout)?,
        Some(guard) => loop {
            let left = timeout.saturating_sub(start.elapsed());
            let step = left.min(Duration::from_millis(500));
            if let Some(status) = child.wait_timeout(step)? {
                break Some(status);
            }
            stopped = guard();
            if stopped || left.is_zero() {
                break None;
            }
        },
    };
    let (exit_code, timed_out) = match finished {
        Some(status) => (status.code().unwrap_or(-1), false),
        None => {
            // The child leads its own process group (see process_group(0) above),
            // so signalling the group kills background jobs and grandchildren too.
            #[cfg(unix)]
            {
                // Found before anything is killed: once a parent dies, its children move to
                // another parent and can no longer be traced back to this command.
                let started = descendants(child.id() as libc::pid_t);
                // SAFETY: kill and killpg only send a signal, to our own child's processes.
                unsafe {
                    libc::killpg(child.id() as libc::pid_t, libc::SIGKILL);
                    // Those that made a group of their own are not reached by the line above.
                    for pid in started {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
            // Windows has no process groups: terminate everything in the job object.
            #[cfg(windows)]
            if let Some(j) = &job {
                j.kill();
            }
            let _ = child.kill();
            let _ = child.wait();
            (-1, !stopped)
        }
    };
    Ok(ExecResult {
        stdout: String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned(),
        stderr: String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned(),
        exit_code,
        duration: start.elapsed(),
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_guard_ends_a_command_long_before_its_time_limit() {
        let mut cmd = Command::new("sleep");
        cmd.arg("60");
        let r = run_guarded(cmd, Duration::from_secs(120), None, Some(Box::new(|| true))).unwrap();
        assert!(r.duration < Duration::from_secs(30));
        assert_eq!((r.exit_code, r.timed_out), (-1, false));
    }

    /// A grandchild in a session of its own must not outlive the time limit.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_timeout_ends_grandchildren_that_left_the_process_group() {
        let dir = std::env::temp_dir().join(format!("ctfa-exec-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let note = dir.join("pid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg(format!(
            "setsid sh -c 'echo $$ > {}; sleep 60' & wait",
            note.display()
        ));
        let r = run_with_timeout(cmd, Duration::from_secs(2)).unwrap();
        assert!(r.timed_out);
        std::thread::sleep(Duration::from_millis(300));
        let pid = std::fs::read_to_string(&note).unwrap().trim().to_string();
        // Gone, or dead and waiting to be collected.
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        assert!(state.is_empty() || state.contains(") Z"), "{state}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn observation_truncates_the_middle() {
        let long = "x".repeat(10_000);
        let out = truncate_middle(&long, 100);
        assert!(out.contains("truncated"));
        assert!(out.len() < 300);
    }
}
