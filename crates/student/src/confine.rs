//! The room that programs working on challenge files run in.
//!
//! Challenge files are hostile input, and `--run` starts code somebody else wrote. Both get a
//! bubblewrap room: no network, the system folders read-only, the copied inputs read-only, one
//! output folder to write in, and nothing else of the user's, so no home folder and no other
//! drives. Challenge code is refused when no room can be made. The analysis tools then run as
//! they always did, so that the app still works on a machine without bubblewrap. A container
//! that already has no network counts as the room.

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

const PATH: &str = "/usr/local/bin:/usr/bin:/bin";

fn find(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(name))
            .find(|f| f.is_file())
    })
}

/// Inside a container whose only network interface is the loopback one.
fn isolated_container() -> bool {
    let container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    let interfaces = std::fs::read_dir("/sys/class/net")
        .map(|d| d.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
        .unwrap_or_default();
    container && only_loopback(&interfaces)
}

/// A list that could not be read, or is empty, proves nothing.
fn only_loopback(interfaces: &[std::ffi::OsString]) -> bool {
    !interfaces.is_empty() && interfaces.iter().all(|i| i == "lo")
}

/// The folder to show so that `program` can start: its virtual environment, or its own folder.
pub fn home_of(program: &Path) -> Option<PathBuf> {
    // A bare name ("python3") has no folder to show.
    if !program.has_root() || program.starts_with("/usr") {
        return None;
    }
    let bin = program.parent()?;
    let dir = match bin.parent() {
        Some(env) if env.join("pyvenv.cfg").is_file() => env,
        _ => bin,
    };
    (!holds_the_home(dir)).then(|| dir.to_path_buf())
}

/// Everything a program needs shown besides the system: its own folder, the folder a link leads
/// to (pipx), and for `pip --user` programs the libraries beside them.
fn folders_of(program: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = home_of(program).into_iter().collect();
    if let Ok(real) = program.canonicalize() {
        found.extend(home_of(&real));
    }
    if let Some(dir) = program.parent()
        && dir.ends_with(".local/bin")
        && let Some(local) = dir.parent()
    {
        found.push(local.join("lib"));
    }
    found
}

/// The parts of /etc that programs need. The rest can hold secrets, so it stays out.
const ETC: &[&str] = &[
    "ImageMagick",
    "alternatives",
    "fonts",
    "foremost.conf",
    "gdb",
    "ghidra",
    "group",
    "java",
    "ld.so",
    "localtime",
    "magic",
    "mime.types",
    "nsswitch.conf",
    "passwd",
    "perl",
    "python",
    "tesseract",
    "wireshark",
];

fn etc_shown() -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir("/etc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| ETC.iter().any(|want| n.starts_with(want)))
        .map(|n| format!("/etc/{n}"))
        .collect();
    // OpenSSL's settings, never /etc/ssl/private.
    for file in ["openssl.cnf", "openssl.cnf.d", "kali.cnf"] {
        found.push(format!("/etc/ssl/{file}"));
    }
    found.sort();
    found
}

/// Never show the user's home folder, or a folder above it, because a program happens to lie
/// there.
fn holds_the_home(dir: &Path) -> bool {
    std::env::var_os("HOME").is_some_and(|h| Path::new(&h).starts_with(dir))
}

/// The bubblewrap arguments. Pure, so it can be checked in tests.
fn room(
    write: &Path,
    shown: &[PathBuf],
    links: &[(&str, bool, bool)],
    etc: &[String],
    small_tmp: bool,
) -> Vec<String> {
    let text = |p: &Path| p.to_string_lossy().into_owned();
    let mut a: Vec<String> = [
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    .map(String::from)
    .to_vec();
    for (dir, exists, is_link) in links {
        if !exists {
            continue;
        }
        if *is_link {
            a.extend(["--symlink".into(), format!("usr{dir}"), (*dir).into()]);
        } else {
            a.extend(["--ro-bind".into(), (*dir).into(), (*dir).into()]);
        }
    }
    for path in etc {
        a.extend(["--ro-bind-try".into(), path.clone(), path.clone()]);
    }
    a.extend(
        [
            "--ro-bind-try",
            "/opt",
            "/opt",
            // Ruby keeps its installed programs here (zsteg).
            "--ro-bind-try",
            "/var/lib/gems",
            "/var/lib/gems",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]
        .map(String::from),
    );
    if small_tmp {
        a.extend(["--size".into(), (1u64 << 30).to_string()]);
    }
    a.extend(["--tmpfs".into(), "/tmp".into()]);
    // Some programs (Java) insist that the home folder exists: an empty one, gone afterwards.
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| h.len() > 1 && h.starts_with('/'))
        .unwrap_or_else(|| "/tmp".into());
    if !home.starts_with("/tmp") {
        a.extend(["--tmpfs".into(), home.clone()]);
    }
    // After the empty /tmp, so that folders which live there are still seen.
    for p in shown {
        a.extend(["--ro-bind-try".into(), text(p), text(p)]);
    }
    a.extend(["--bind".into(), text(write), text(write)]);
    for (name, value) in [
        ("PATH", PATH),
        ("HOME", home.as_str()),
        ("LANG", "C.UTF-8"),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ] {
        a.extend(["--setenv".into(), name.into(), value.into()]);
    }
    a
}

/// bubblewrap and whether it can cap /tmp (older versions cannot), if a room can be made here.
fn bubblewrap() -> Option<&'static (PathBuf, bool)> {
    static FOUND: std::sync::OnceLock<Option<(PathBuf, bool)>> = std::sync::OnceLock::new();
    FOUND
        .get_or_init(|| {
            if !cfg!(target_os = "linux") {
                return None;
            }
            let bwrap = find("bwrap")?;
            [true, false].into_iter().find_map(|small_tmp| {
                let shown = room(Path::new("/tmp"), &[], &links(), &[], small_tmp);
                Command::new(&bwrap)
                    .args(shown)
                    .args(["--", "/usr/bin/true"])
                    .output()
                    .is_ok_and(|o| o.status.success())
                    .then(|| (bwrap.clone(), small_tmp))
            })
        })
        .as_ref()
}

fn links() -> Vec<(&'static str, bool, bool)> {
    ["/bin", "/sbin", "/lib", "/lib64"]
        .iter()
        .map(|d| (*d, Path::new(d).exists(), Path::new(d).is_symlink()))
        .collect()
}

fn resolve(program: &Path) -> PathBuf {
    if program.components().count() > 1 {
        program.to_path_buf()
    } else {
        find(&program.to_string_lossy()).unwrap_or_else(|| program.to_path_buf())
    }
}

/// `program` inside a room: writing only in `write`, reading also `read`. None when no room can
/// be made here.
pub fn boxed(program: &Path, args: &[String], write: &Path, read: &[PathBuf]) -> Option<Command> {
    let (bwrap, small_tmp) = bubblewrap()?;
    let program = resolve(program);
    let write = std::path::absolute(write).ok()?;
    let mut shown: Vec<PathBuf> = read
        .iter()
        .filter_map(|p| std::path::absolute(p).ok())
        .collect();
    shown.extend(folders_of(&program));
    let mut cmd = Command::new(bwrap);
    cmd.args(room(&write, &shown, &links(), &etc_shown(), *small_tmp))
        .arg("--chdir")
        .arg(&write)
        .arg("--");
    // A fork bomb or a runaway writer stops here. Time is not limited.
    if Path::new("/usr/bin/prlimit").is_file() {
        cmd.args([
            "/usr/bin/prlimit",
            "--nproc=4096",
            "--fsize=2147483648",
            "--core=0",
            "--",
        ]);
    }
    cmd.arg(&program).args(args).env_clear();
    Some(cmd)
}

/// The same for code that came with a challenge: it does not start without a room.
pub fn command(program: &Path, args: &[String], write: &Path, read: &[PathBuf]) -> Result<Command> {
    if let Some(cmd) = boxed(program, args, write, read) {
        return Ok(cmd);
    }
    if isolated_container() {
        let mut cmd = Command::new(resolve(program));
        cmd.args(args)
            .current_dir(write)
            .env_clear()
            .env("PATH", PATH)
            .env("HOME", write)
            .env("PYTHONDONTWRITEBYTECODE", "1");
        return Ok(cmd);
    }
    bail!(
        "not started: challenge code only runs in a sandbox. It needs bubblewrap (sudo apt install bubblewrap; some systems also block it), or the Kali container with --network none"
    )
}

/// What one run may add to the work folder.
const MOST_WRITTEN: u64 = 2 << 30;
/// The disk space that is always left free.
const LEAST_FREE: u64 = 512 << 20;

/// Ends a tool that fills the disk, as a decompression bomb makes an extractor do.
pub fn disk_guard(dir: &Path) -> ctfa_core::executor::Guard {
    let dir = dir.to_path_buf();
    let before = size(&dir);
    Box::new(move || {
        let over = size(&dir).saturating_sub(before) > MOST_WRITTEN
            || free_space(&dir).is_some_and(|free| free < LEAST_FREE);
        if over {
            crate::log::line("STOPPED: the tool was filling the disk (a decompression bomb?)");
        }
        over
    })
}

/// The bytes in plain files under `dir`. Links are not followed.
fn size(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => size(&e.path()),
            Ok(t) if t.is_file() => e.metadata().map_or(0, |m| m.len()),
            _ => 0,
        })
        .sum()
}

#[cfg(unix)]
fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs reads a terminated path and fills the zeroed struct given to it.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut s) == 0)
            .then(|| (s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
    }
}

#[cfg(not(unix))]
fn free_space(_: &Path) -> Option<u64> {
    None
}

/// Remove everything under `dir` that is not a plain file or folder. Called after a tool or a
/// challenge has run there: a link could send a later read or write somewhere else, and a named
/// pipe would make it wait for ever.
pub fn remove_links(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => remove_links(&e.path()),
            Ok(t) if t.is_file() => {}
            Ok(_) => {
                let _ = std::fs::remove_file(e.path());
            }
            Err(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_has_no_network_and_only_the_named_folders() {
        let a = room(
            Path::new("/w"),
            &[PathBuf::from("/c")],
            &[],
            &etc_shown(),
            true,
        );
        assert!(a.contains(&"--unshare-all".to_string()));
        assert!(a.contains(&"--clearenv".to_string()));
        assert!(
            !a.iter()
                .any(|x| x == "/home" || x == "/" || x == "/mnt" || x == "/etc")
        );
        assert!(!a.iter().any(|x| x.starts_with("/etc/shadow")));
    }

    #[test]
    fn an_unreadable_interface_list_is_not_no_network() {
        assert!(!only_loopback(&[]));
        assert!(!only_loopback(&["lo".into(), "eth0".into()]));
        assert!(only_loopback(&["lo".into()]));
    }

    #[test]
    fn the_real_home_is_never_bound() {
        let a = room(Path::new("/w"), &[], &[], &etc_shown(), false);
        let home = std::env::var("HOME").unwrap_or_default();
        assert!(
            !a.windows(2)
                .any(|w| w[0].ends_with("bind") && w[1] == home && !home.is_empty())
        );
    }

    #[test]
    fn a_bare_program_name_shows_no_folder() {
        assert_eq!(home_of(Path::new("python3")), None);
        assert_eq!(home_of(Path::new("/usr/bin/gdb")), None);
    }
}
