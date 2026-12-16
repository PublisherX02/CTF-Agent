//! Assemble the release: a `student/` folder with the program, notices and checksums, and a
//! `professional/` folder that says what it is and is not.

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::path::Path;

fn sha256_file(p: &Path) -> Result<String> {
    let mut h = Sha256::new();
    h.update(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub fn make(bin: &Path, out: &Path, docs: Option<&Path>) -> Result<()> {
    if !bin.is_file() {
        bail!("{} is not a file", bin.display());
    }
    let student = out.join("student");
    let pro = out.join("professional");
    std::fs::create_dir_all(&student)?;
    std::fs::create_dir_all(&pro)?;
    let bin_name = bin.file_name().context("no file name")?;
    std::fs::copy(bin, student.join(bin_name))?;
    let docs = docs.unwrap_or(Path::new("."));
    for f in ["LICENSE", "README-student.md"] {
        let src = docs.join(f);
        if src.is_file() {
            std::fs::copy(&src, student.join(f))?;
        }
    }
    std::fs::write(
        pro.join("README.md"),
        "The professional edition is not part of this release.\n\nIt needs a signed manifest and proof of control of the target, and it is still being built. The student edition does not need it and does not contain its code.\n",
    )?;
    let mut sums = String::new();
    for entry in std::fs::read_dir(&student)? {
        let p = entry?.path();
        if p.is_file() && p.file_name().is_some_and(|n| n != "SHA256SUMS") {
            sums += &format!(
                "{}  {}\n",
                sha256_file(&p)?,
                p.file_name().unwrap().to_string_lossy()
            );
        }
    }
    std::fs::write(student.join("SHA256SUMS"), &sums)?;
    println!("release written to {}\n{sums}", out.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_has_both_folders_and_correct_checksums() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("ctfa-student");
        std::fs::write(&bin, b"pretend program").unwrap();
        std::fs::write(d.path().join("LICENSE"), b"licence text").unwrap();
        let out = d.path().join("rel");
        make(&bin, &out, Some(d.path())).unwrap();
        assert!(out.join("professional/README.md").is_file());
        let sums = std::fs::read_to_string(out.join("student/SHA256SUMS")).unwrap();
        let expected = sha256_file(&out.join("student/ctfa-student")).unwrap();
        assert!(sums.contains(&format!("{expected}  ctfa-student")));
        // a known value: sha256("pretend program") must match an independent computation
        let mut h = Sha256::new();
        h.update(b"pretend program");
        let direct: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(expected, direct);
        assert!(sums.contains("LICENSE"));
        assert!(make(&d.path().join("missing"), &out, None).is_err());
    }
}
