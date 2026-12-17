//! Stress and hostile-input tests. The parsers read files from competitions, which are
//! untrusted: they must never panic, never run away, and never let a file name become a command.

use anyhow::Result;
use ctfa_student::autosolve::{self, Config, Output, Runner};
use ctfa_student::builder::{Answers, build};
use ctfa_student::catalogue::{ALLOWED_BINARIES, Catalogue, ParamKind};
use ctfa_student::{audio, decode, pngfix, synth, triage};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

#[test]
fn parsers_survive_random_and_mutated_input() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let seeds: Vec<Vec<u8>> = vec![
        synth::synthetic_png(12, 12),
        synth::stored_zip("a.txt", b"hello"),
        synth::dtmf_wav(8000, "12"),
        b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n".to_vec(),
        b"SQLite format 3\0".to_vec(),
        b"ID3\x03\0\0\0\0\0\x20TXXX https://youtu.be/abc".to_vec(),
    ];
    let start = Instant::now();
    for round in 0..400 {
        let n = (r.next() % 3000) as usize;
        let pick = (r.next() % seeds.len() as u64) as usize;
        let mut data = if round % 3 == 0 {
            r.bytes(n)
        } else {
            seeds[pick].clone()
        };
        for _ in 0..(r.next() % 8) {
            if !data.is_empty() {
                let i = (r.next() as usize) % data.len();
                data[i] ^= (r.next() >> 11) as u8;
            }
        }
        if r.next().is_multiple_of(4) {
            data.truncate((r.next() as usize) % (data.len() + 1));
        }
        let _ = triage::triage(&data, "fuzz.bin", triage::DEFAULT_FLAG_PATTERN);
        let _ = triage::detect(&data);
        let _ = pngfix::check(&data);
        let _ = pngfix::repair(&data);
        let _ = audio::parse_wav(&data).map(|w| audio::dtmf(&w));
        let text = String::from_utf8_lossy(&data).into_owned();
        let _ = decode::try_all(&text);
        let _ = decode::zero_width_decode(&text);
        let _ = autosolve::find_links(&text);
        let _ = autosolve::links_in_encoded(&text);
        let _ = autosolve::find_services(&text);
        let _ = autosolve::utf16_views(&data);
    }
    assert!(
        start.elapsed() < Duration::from_secs(120),
        "parsers are too slow on small inputs: {:?}",
        start.elapsed()
    );
}

#[test]
fn big_input_is_handled_in_bounded_time() {
    let mut r = Rng(42);
    let big = r.bytes(6 << 20);
    let start = Instant::now();
    let t = triage::triage(&big, "big.bin", triage::DEFAULT_FLAG_PATTERN).unwrap();
    assert_eq!(t.size, big.len());
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "triage of 6 MB took {:?}",
        start.elapsed()
    );
}

#[test]
fn hostile_file_names_stay_one_argument_in_every_tool() {
    let cat = Catalogue::embedded().unwrap();
    let names = [
        "plain.bin",
        "has space.bin",
        "quote'single.bin",
        "dq\"uote.bin",
        "semi;colon.bin",
        "$(touch pwned).bin",
        "`id`.bin",
        "pipe|name.bin",
        "ünï©ödé.bin",
        "back\\slash.bin",
        "amp&&name.bin",
    ];
    let dir = tempfile::tempdir().unwrap();
    let wd = dir.path().join("out");
    let mut built = 0;
    for entry in &cat.tools {
        for name in names {
            // The OS may refuse some of these names; test only the ones it lets us create.
            let real = dir.path().join(name);
            if std::fs::write(&real, b"x").is_err() {
                continue;
            }
            let real = real.to_string_lossy().into_owned();
            let mut a = Answers::new();
            for p in &entry.params {
                let v = match p.kind {
                    ParamKind::File => real.clone(),
                    ParamKind::Text => p
                        .default
                        .clone()
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| "1234".into()),
                    ParamKind::Choice => p.choices.first().cloned().unwrap_or_default(),
                    ParamKind::YesNo => "no".into(),
                    ParamKind::Int => p
                        .default
                        .clone()
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| p.min.unwrap_or(1).to_string()),
                };
                a.insert(p.id.clone(), v);
            }
            match build(entry, &a, &wd) {
                Ok(inv) => {
                    built += 1;
                    let file_param = entry.params.iter().find(|p| p.kind == ParamKind::File);
                    if file_param.is_some() {
                        let want = real.clone();
                        assert!(
                            inv.argv.contains(&want),
                            "{}: the file name must be exactly one argument, got {:?}",
                            entry.id,
                            inv.argv
                        );
                    }
                    assert!(
                        ALLOWED_BINARIES.contains(&inv.binary.as_str()),
                        "{} runs a program that is not allowed",
                        entry.id
                    );
                }
                Err(e) => {
                    // A refusal is fine for text patterns, never for a file name.
                    assert!(
                        entry.params.iter().all(|p| p.kind != ParamKind::File)
                            || entry
                                .params
                                .iter()
                                .any(|p| p.kind == ParamKind::Text && p.pattern.is_some()),
                        "{}: refused {name}: {e}",
                        entry.id
                    );
                }
            }
        }
    }
    assert!(built > 200, "too few commands were built: {built}");
}

#[test]
fn text_answers_cannot_smuggle_options_or_control_characters() {
    let cat = Catalogue::embedded().unwrap();
    for entry in &cat.tools {
        for p in entry.params.iter().filter(|p| p.kind == ParamKind::Text) {
            for bad in ["-rf", "--help", "a\nb", "x\0y", "--output=/etc/passwd"] {
                let mut a = Answers::new();
                for q in &entry.params {
                    let v = match q.kind {
                        ParamKind::File => "/work/inputs/f.bin".to_string(),
                        ParamKind::Choice => q.choices.first().cloned().unwrap_or_default(),
                        ParamKind::YesNo => "no".into(),
                        ParamKind::Int => "1".into(),
                        ParamKind::Text => "1234".into(),
                    };
                    a.insert(q.id.clone(), v);
                }
                a.insert(p.id.clone(), bad.to_string());
                if let Ok(inv) = build(entry, &a, Path::new("/work/out")) {
                    // Allowed only if the bad value is not passed through as an option-looking argument.
                    assert!(
                        !inv.argv.iter().any(|x| x == bad
                            && (bad.starts_with('-') || bad.contains('\n') || bad.contains('\0'))),
                        "{}: {bad:?} reached the command line",
                        entry.id
                    );
                }
            }
        }
    }
}

#[test]
fn the_catalogue_is_consistent() {
    let cat = Catalogue::embedded().unwrap();
    let mut ids: Vec<&str> = cat.tools.iter().map(|t| t.id.as_str()).collect();
    let n = ids.len();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), n, "duplicate tool ids");
    assert!(n >= 55, "expected at least 55 tools, have {n}");
    for t in &cat.tools {
        assert!(
            !t.summary.is_empty() && !t.install_hint.is_empty() && !t.license_note.is_empty(),
            "{} lacks text",
            t.id
        );
        assert!(
            t.timeout_secs >= 1 && t.timeout_secs <= 3600,
            "{} timeout {}",
            t.id,
            t.timeout_secs
        );
        assert!(ALLOWED_BINARIES.contains(&t.binary.as_str()));
        if t.command_verified {
            assert!(
                t.selftest.is_some(),
                "{} is marked verified but has no self-test",
                t.id
            );
        }
    }
}

/// A runner whose every tool produces a fresh file, forever: the search must still stop.
struct Endless {
    out: PathBuf,
    n: usize,
}
impl Runner for Endless {
    fn available(&self, _t: &str) -> bool {
        true
    }
    fn out_dir(&self) -> PathBuf {
        self.out.clone()
    }
    fn run(&mut self, _tool: &str, _a: &Answers) -> Result<Output> {
        self.n += 1;
        // each new file is a PNG with a ZIP behind it, so it asks for more work
        let mut f = synth::synthetic_png(8 + (self.n % 50) as u32, 8);
        f.extend(synth::stored_zip(
            "n.txt",
            format!("file number {}", self.n).as_bytes(),
        ));
        std::fs::write(self.out.join(format!("gen-{}.png", self.n)), f)?;
        Ok(Output {
            stdout: "made one".into(),
            stderr: String::new(),
            exit: 0,
        })
    }
}

#[test]
fn a_search_that_keeps_finding_new_files_still_stops_at_its_limits() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("out")).unwrap();
    let start = d.path().join("start.png");
    let mut f = synth::synthetic_png(8, 8);
    f.extend(synth::stored_zip("a", b"x"));
    std::fs::write(&start, f).unwrap();
    let mut r = Endless {
        out: d.path().join("out"),
        n: 0,
    };
    let cfg = Config {
        max_artifacts: 15,
        max_steps: 60,
        max_depth: 6,
        ..Config::default()
    };
    let t = Instant::now();
    let rep = autosolve::solve(&mut r, &start, &cfg).unwrap();
    assert!(
        rep.artifacts_seen <= 15 && rep.steps.len() <= 60,
        "{} files, {} steps",
        rep.artifacts_seen,
        rep.steps.len()
    );
    assert!(rep.stopped.contains("limit"), "{}", rep.stopped);
    assert!(t.elapsed() < Duration::from_secs(60));
}

#[test]
fn an_output_folder_that_grows_too_fast_stops_the_search() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("out")).unwrap();
    let start = d.path().join("start.png");
    let mut f = synth::synthetic_png(8, 8);
    f.extend(synth::stored_zip("a", b"x"));
    std::fs::write(&start, f).unwrap();
    let mut r = Endless {
        out: d.path().join("out"),
        n: 0,
    };
    let cfg = Config {
        max_out_bytes: 500,
        ..Config::default()
    };
    let rep = autosolve::solve(&mut r, &start, &cfg).unwrap();
    assert!(rep.stopped.contains("archive bomb"), "{}", rep.stopped);
}

#[test]
fn a_very_large_file_is_skipped_not_loaded() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("out")).unwrap();
    let start = d.path().join("huge.bin");
    std::fs::write(&start, vec![7u8; 4096]).unwrap();
    let mut r = Endless {
        out: d.path().join("out"),
        n: 0,
    };
    let cfg = Config {
        max_file_bytes: 1024,
        ..Config::default()
    };
    let rep = autosolve::solve(&mut r, &start, &cfg).unwrap();
    assert_eq!(rep.artifacts_seen, 0);
    assert!(
        rep.steps
            .iter()
            .any(|s| s.result.contains("skipped: larger than"))
    );
}
