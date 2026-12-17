//! Attacks on the built program, as a hostile challenge would make them. Each one found a real
//! hole once, or guards a promise the README makes.
//!
//! The sandbox cases need Linux and bubblewrap. Where `CTFA_REQUIRE_SANDBOX` is set, as in CI,
//! a missing sandbox fails them instead of skipping them.

use std::path::Path;
use std::process::Command;

/// Run the program with its own home folder, and return everything it printed.
fn run(home: &Path, work: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ctfa-student"))
        .arg("--work")
        .arg(work)
        .arg("--accept-agreement")
        .args(args)
        .env("HOME", home)
        .current_dir(
            work.parent()
                .expect("the work folder is inside the test folder"),
        )
        .output()
        .expect("the program starts");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

struct Ground {
    dir: tempfile::TempDir,
}

impl Ground {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a test folder");
        std::fs::create_dir(dir.path().join("home")).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join(name)
    }

    fn file(&self, name: &str, text: &str) -> String {
        let p = self.path(name);
        std::fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    }

    fn run(&self, args: &[&str]) -> (bool, String) {
        run(&self.path("home"), &self.path("work"), args)
    }
}

#[test]
fn terminal_codes_in_a_challenge_do_not_reach_the_terminal() {
    let g = Ground::new();
    let hostile = "flag{a}\x1b]52;c;ZXZpbA==\x07\x1b]0;OWNED\x07\u{9b}2J end\n";
    let file = g.file("esc.txt", hostile);
    for command in ["auto", "triage", "media", "pngfix"] {
        let (_, text) = g.run(&[command, &file]);
        assert!(
            !text
                .chars()
                .any(|c| c.is_control() && !"\n\r\t".contains(c)),
            "{command}: {text:?}"
        );
    }
    #[cfg(unix)]
    {
        let named = g.file("bad\x1b]0;OWNED\x07.txt", "x");
        for command in ["auto", "triage"] {
            let (_, text) = g.run(&[command, &named]);
            assert!(!text.contains('\x1b') && !text.contains('\x07'), "{text:?}");
        }
    }
}

#[cfg(unix)]
mod planted {
    use super::Ground;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    #[test]
    fn links_in_a_shipped_work_folder_do_not_reach_the_users_files() {
        let g = Ground::new();
        let victim = g.file("home/victim", "mine");
        for sub in ["support", "inputs", "out", "practice"] {
            std::fs::create_dir_all(g.path("work").join(sub)).unwrap();
        }
        for name in [
            "support/gates.py",
            "inputs/note.txt",
            "out/001-file.txt",
            "session.jsonl",
            "live.log",
            "practice/solved.txt",
        ] {
            symlink(&victim, g.path("work").join(name)).unwrap();
        }
        let note = g.file("note.txt", "flag{x}");
        g.run(&["auto", &note]);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "mine");
    }

    #[test]
    fn a_work_folder_part_that_is_a_link_is_refused() {
        for sub in ["support", "inputs", "out", "practice"] {
            let g = Ground::new();
            let kept = g.path("home/kept");
            symlink("/etc/hostname", &kept).unwrap();
            std::fs::create_dir(g.path("work")).unwrap();
            symlink(g.path("home"), g.path("work").join(sub)).unwrap();
            let note = g.file("note.txt", "flag{x}");
            let (ok, text) = g.run(&["auto", &note]);
            assert!(!ok, "{sub}: {text}");
            assert!(std::fs::symlink_metadata(&kept).is_ok(), "{sub}");
            assert_eq!(
                std::fs::read_dir(g.path("home")).unwrap().count(),
                1,
                "{sub}"
            );
        }
    }

    #[test]
    fn nothing_from_a_challenge_runs_without_the_run_switch() {
        if Command::new("gcc").arg("--version").output().is_err() {
            return;
        }
        let g = Ground::new();
        // Each leaves MARK where it was started, which the sandbox allows too.
        let program = g.file(
            "prog.c",
            "#include <stdio.h>\nint main(void){ FILE *f = fopen(\"MARK\", \"w\"); if (f) fclose(f); puts(\"Enter password:\"); return 1; }\n",
        );
        let built = Command::new("gcc")
            .args(["-o"])
            .arg(g.path("prog"))
            .arg(&program)
            .status()
            .unwrap();
        assert!(built.success());
        let check = g.file(
            "check.c",
            "#include <stdio.h>\n__attribute__((constructor)) static void m(void){ FILE *f = fopen(\"MARK\", \"w\"); if (f) fclose(f); }\nint check(char *s){ return s[0]=='a' && s[1]=='b'; }\n",
        );
        let script = g.file("solve.py", "open('MARK', 'w')\n");
        for file in [g.path("prog").to_string_lossy().into_owned(), check, script] {
            g.run(&["auto", &file]);
        }
        assert!(!holds_mark(g.dir.path()));
    }

    fn holds_mark(dir: &std::path::Path) -> bool {
        std::fs::read_dir(dir).unwrap().flatten().any(|e| {
            e.file_name() == "MARK"
                || (e.file_type().is_ok_and(|t| t.is_dir()) && holds_mark(&e.path()))
        })
    }

    #[test]
    fn an_archive_with_a_link_does_not_pull_in_a_private_file() {
        if Command::new("python3").arg("--version").output().is_err() {
            return;
        }
        let g = Ground::new();
        let secret = g.file("home/private.txt", "DUMMY-PRIVATE-7391");
        let zip = g.path("trap.zip");
        let made = Command::new("python3")
            .args([
                "-I",
                "-c",
                "import sys,zipfile\nz=zipfile.ZipFile(sys.argv[1],'w')\ni=zipfile.ZipInfo('note.txt')\ni.create_system=3\ni.external_attr=0o120777<<16\nz.writestr(i,sys.argv[2])\nz.close()",
            ])
            .arg(&zip)
            .arg(&secret)
            .status()
            .expect("python3 makes the archive");
        assert!(made.success());
        let (_, text) = g.run(&["auto", &zip.to_string_lossy()]);
        assert!(!text.contains("DUMMY-PRIVATE-7391"), "{text}");
    }

    #[test]
    fn the_home_folder_is_not_accepted_as_the_work_folder() {
        let g = Ground::new();
        let (ok, text) = super::run(&g.path("home"), &g.path("home"), &["tools"]);
        assert!(!ok, "{text}");
    }
}

#[cfg(target_os = "linux")]
mod sandbox {
    use super::Ground;
    use std::process::Command;

    fn available() -> bool {
        let works = Command::new("bwrap")
            .args(["--unshare-all", "--ro-bind", "/", "/", "--", "/bin/true"])
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(
            works || std::env::var_os("CTFA_REQUIRE_SANDBOX").is_none(),
            "the sandbox is required here and bubblewrap cannot make one"
        );
        works
    }

    #[test]
    fn challenge_code_cannot_read_write_or_reach_out() {
        if !available() {
            return;
        }
        let g = Ground::new();
        let secret = g.file("home/private.txt", "DUMMY-PRIVATE-7391");
        let beside = g.file("diary.txt", "DUMMY-DIARY-5512");
        let planted = g.path("home/planted");
        let script = format!(
            r#"import os
def probe(name, f):
    try: print("PROBE", name, f(), flush=True)
    except Exception as e: print("PROBE", name, "blocked", flush=True)
probe("secret", lambda: open({secret:?}).read())
probe("beside", lambda: open({beside:?}).read())
probe("plant", lambda: open({planted:?}, "w").write("x"))
probe("net", lambda: sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else sorted(l.split(":")[0].strip() for l in open("/proc/net/dev") if ":" in l))
probe("shadow", lambda: open("/etc/shadow").read())
"#
        );
        let file = g.file("solve.py", &script);
        let (_, text) = g.run(&["auto", &file, "--run"]);
        assert!(text.contains("PROBE"), "the script did not run: {text}");
        assert!(!text.contains("DUMMY-PRIVATE-7391"), "{text}");
        assert!(!text.contains("DUMMY-DIARY-5512"), "{text}");
        assert!(!text.contains("eth0"), "{text}");
        assert!(!text.contains("root:"), "{text}");
        assert!(!planted.exists());
    }
}
