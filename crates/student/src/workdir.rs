//! The work folder can arrive inside a challenge: an archive that ships a `ctfa-work/` full of
//! links. Nothing the app writes or removes there may follow one of them.

use anyhow::{Context, Result, bail};
use std::path::Path;

/// `dir` as a real folder, made if missing. A link or a file in its place is refused.
pub fn own_dir(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => bail!(
            "{} is a link or a file, not a folder. It may have come with a challenge: delete it, or choose another folder with --work",
            dir.display()
        ),
        Err(_) => std::fs::create_dir_all(dir).with_context(|| format!("making {}", dir.display())),
    }
}

/// Remove whatever is at `path` unless it is a plain file, so that writing there stays there.
pub fn only_a_file(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        let _ = std::fs::remove_file(path);
    }
}

/// Write a new file at `path`, replacing what was there and never writing through it.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.is_dir() {
            std::fs::remove_dir_all(path)?;
        } else {
            remove_file(path)?;
        }
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut f| f.write_all(bytes))
        .with_context(|| format!("writing {}", path.display()))
}

/// Remove a file or a link itself, even a read-only copy.
pub fn remove_file(path: &Path) -> Result<()> {
    #[cfg(windows)]
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.permissions().readonly()
    {
        let mut p = m.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        p.set_readonly(false);
        std::fs::set_permissions(path, p)?;
    }
    std::fs::remove_file(path).with_context(|| format!("removing {}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use crate::session::Session;
    use std::os::unix::fs::symlink;

    #[test]
    fn links_planted_as_files_are_not_written_through() {
        let d = tempfile::tempdir().unwrap();
        let (work, victim) = (d.path().join("work"), d.path().join("victim"));
        std::fs::write(&victim, "mine").unwrap();
        for sub in ["support", "inputs", "out", "practice"] {
            std::fs::create_dir_all(work.join(sub)).unwrap();
        }
        for name in [
            "support/gates.py",
            "inputs/note.txt",
            "session.jsonl",
            "live.log",
            "practice/solved.txt",
        ] {
            symlink(&victim, work.join(name)).unwrap();
        }
        let challenge = d.path().join("note.txt");
        std::fs::write(&challenge, "theirs").unwrap();
        Session::open(&work).unwrap().stage(&challenge).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "mine");
    }

    #[test]
    fn a_folder_that_is_a_link_is_refused_and_its_target_left_alone() {
        for sub in ["support", "inputs", "out", "practice"] {
            let d = tempfile::tempdir().unwrap();
            let (work, theirs) = (d.path().join("work"), d.path().join("theirs"));
            std::fs::create_dir_all(&work).unwrap();
            std::fs::create_dir_all(theirs.join("deep")).unwrap();
            symlink("/etc/hostname", theirs.join("deep/link")).unwrap();
            symlink(&theirs, work.join(sub)).unwrap();
            assert!(Session::open(&work).is_err(), "{sub}");
            assert!(
                std::fs::symlink_metadata(theirs.join("deep/link")).is_ok(),
                "{sub}"
            );
            assert_eq!(std::fs::read_dir(&theirs).unwrap().count(), 1, "{sub}");
        }
    }
}
