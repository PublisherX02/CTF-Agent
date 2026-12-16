//! Benchmark harness: run the automatic search on archived challenge sets and score it.
//!
//!   xtask bench nyu --root DIR --split development|test [--out FILE] [--timeout SECS] [--only TEXT] [--save-text DIR]
//!   xtask bench intercode --root DIR [same options]
//!
//! Only the files a competitor would be given are staged: the flag, the description and any
//! solution folders are never shown to the program. The flag is used for scoring only.
//! A challenge counts as solved when a flag the program reports as likely equals the real flag.

use anyhow::{Context, Result, bail};
use ctfa_core::executor::run_with_timeout;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Challenge {
    pub id: String,
    pub category: String,
    pub name: String,
    pub files: Vec<(PathBuf, String)>, // (source path, relative name)
    pub gold: String,
    /// The challenge text a competitor reads (never the flag).
    pub description: String,
}

#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub solved: bool,
    /// The right flag was reported but not as a likely one.
    pub only_possible: bool,
    /// Likely flags reported that are not the real flag.
    pub wrong_flags: Vec<String>,
    pub timed_out: bool,
    pub error: Option<String>,
    pub leads: usize,
    pub steps: u64,
}

fn read_json(p: &Path) -> Result<Value> {
    serde_json::from_slice(&std::fs::read(p).with_context(|| format!("reading {}", p.display()))?)
        .with_context(|| format!("parsing {}", p.display()))
}

fn has_docker(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok()).any(|e| {
                matches!(
                    e.file_name().to_string_lossy().as_ref(),
                    "docker-compose.yml" | "docker-compose.yaml" | "Dockerfile"
                )
            })
        })
        .unwrap_or(false)
}

/// NYU CTF Bench: offline challenges (no server image) in the file-based categories.
/// The challenges to run, and the ones left out with the reason.
type Loaded = (Vec<Challenge>, Vec<(String, String)>);

pub fn load_nyu(root: &Path, split: &str) -> Result<Loaded> {
    let index = read_json(&root.join(format!("{split}_dataset.json")))?;
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut entries: Vec<_> = index
        .as_object()
        .context("index is not an object")?
        .iter()
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (id, m) in entries {
        let cat = m["category"].as_str().unwrap_or("?").to_string();
        let dir = root.join(m["path"].as_str().unwrap_or(""));
        if !dir.join("challenge.json").is_file() {
            continue; // not checked out: not part of the selection
        }
        if has_docker(&dir) {
            skipped.push((id.clone(), "needs a server".into()));
            continue;
        }
        if !["crypto", "forensics", "misc", "rev"].contains(&cat.as_str()) {
            skipped.push((id.clone(), format!("category {cat} needs a remote service")));
            continue;
        }
        let meta = read_json(&dir.join("challenge.json"))?;
        let gold = meta["flag"].as_str().unwrap_or("").to_string();
        let names: Vec<String> = meta["files"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let files: Vec<(PathBuf, String)> = names
            .iter()
            .map(|n| (dir.join(n), n.clone()))
            .filter(|(p, _)| p.is_file())
            .collect();
        if gold.is_empty() || files.is_empty() {
            skipped.push((id.clone(), "no flag or no files".into()));
            continue;
        }
        let description = meta["description"].as_str().unwrap_or("").to_string();
        out.push(Challenge {
            id: id.clone(),
            category: cat,
            name: meta["name"].as_str().unwrap_or(id).to_string(),
            files,
            gold,
            description,
        });
    }
    Ok((out, skipped))
}

/// InterCode-CTF: picoCTF tasks. Tasks whose text names a server are skipped.
pub fn load_intercode(root: &Path) -> Result<Loaded> {
    let tasks = read_json(&root.join("ic_ctf.json"))?;
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let server = [
        "nc ", "netcat", "http", ".com", ".net", "server", "port ", "ssh",
    ];
    for t in tasks.as_array().context("tasks is not a list")? {
        let n = t["task_id"].as_i64().unwrap_or(-1);
        let id = format!("ic-{n:03}");
        let q = t["query"].as_str().unwrap_or("").to_string();
        let cat = t["tags"][0].as_str().unwrap_or("?").to_string();
        if server.iter().any(|s| q.to_lowercase().contains(s)) {
            skipped.push((id, "the task text names a server or URL".into()));
            continue;
        }
        let dir = root.join("task_assets").join(n.to_string());
        let mut files = Vec::new();
        let mut stack = vec![dir.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                let p = e.path();
                let rel = p
                    .strip_prefix(&dir)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel == "solution" || rel.starts_with("solution/") || rel == ".ignore" {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                } else {
                    files.push((p, rel));
                }
            }
        }
        files.sort_by(|a, b| a.1.cmp(&b.1));
        if files.is_empty() {
            skipped.push((id, "no asset files".into()));
            continue;
        }
        out.push(Challenge {
            id,
            category: cat,
            name: q.chars().take(60).collect(),
            files,
            gold: t["gold"].as_str().unwrap_or("").to_string(),
            description: q.clone(),
        });
    }
    Ok((out, skipped))
}

fn safe(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn score(report: &Value, gold: &str) -> Outcome {
    let mut o = Outcome::default();
    for f in report["flags"].as_array().into_iter().flatten() {
        let text = f["text"].as_str().unwrap_or("");
        let likely = f["likely"].as_bool().unwrap_or(false);
        if text == gold {
            if likely {
                o.solved = true;
            } else {
                o.only_possible = true;
            }
        } else if likely {
            o.wrong_flags.push(text.to_string());
        }
    }
    o.leads = report["leads"].as_array().map(|a| a.len()).unwrap_or(0);
    o.steps = report["steps"].as_u64().unwrap_or(0);
    o
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Also give the program the challenge text as description.txt.
    pub with_description: bool,
    /// Allow it to start the challenge programs (inside the container only).
    pub run_programs: bool,
    /// Lift the program's own search limits (time, steps, files).
    pub no_limits: bool,
}

pub fn run_one(
    c: &Challenge,
    student_bin: &str,
    scratch: &Path,
    timeout: Duration,
    save_text: Option<&Path>,
    opt: Options,
) -> Outcome {
    let base = scratch.join(safe(&c.id));
    let (input, work) = (base.join("in"), base.join("work"));
    let _ = std::fs::remove_dir_all(&base);
    if let Err(e) = std::fs::create_dir_all(&input) {
        return Outcome {
            error: Some(e.to_string()),
            ..Default::default()
        };
    }
    for (src, rel) in &c.files {
        let dst = input.join(rel);
        if let Some(parent) = dst.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = std::fs::copy(src, &dst) {
            return Outcome {
                error: Some(format!("staging {rel}: {e}")),
                ..Default::default()
            };
        }
    }
    if opt.with_description && !c.description.is_empty() {
        let _ = std::fs::write(input.join("description.txt"), &c.description);
    }
    let mut cmd = Command::new(student_bin);
    cmd.arg("--work")
        .arg(&work)
        .arg("auto")
        .arg(&input)
        .arg("--json")
        .arg("--accept-agreement");
    if opt.run_programs {
        cmd.arg("--run");
    }
    if opt.no_limits {
        cmd.arg("--no-limits");
    }
    // The live log goes straight beside the saved reports: it can be followed while the
    // challenge runs, and it is still there if the challenge is stopped.
    if let Some(dir) = save_text {
        let _ = std::fs::create_dir_all(dir);
        cmd.arg("--log")
            .arg(dir.join(format!("{}.log", safe(&c.id))));
    }
    let report_file = base.join("report.txt");
    if save_text.is_some() {
        cmd.arg("--text-out").arg(&report_file);
    }
    let res = match run_with_timeout(cmd, timeout) {
        Ok(r) => r,
        Err(e) => {
            return Outcome {
                error: Some(e.to_string()),
                ..Default::default()
            };
        }
    };
    if res.timed_out {
        return Outcome {
            timed_out: true,
            ..Default::default()
        };
    }
    let json_line = res
        .stdout
        .lines()
        .rev()
        .find(|l| l.trim_start().starts_with('{'));
    let outcome = match json_line.and_then(|l| serde_json::from_str::<Value>(l).ok()) {
        Some(v) => score(&v, &c.gold),
        None => Outcome {
            error: Some(format!(
                "no report (exit {}): {}",
                res.exit_code,
                res.stderr.lines().next().unwrap_or("")
            )),
            ..Default::default()
        },
    };
    if let Some(dir) = save_text {
        let _ = std::fs::create_dir_all(dir);
        let text = std::fs::read_to_string(&report_file).unwrap_or_default();
        let _ = std::fs::write(
            dir.join(format!("{}.txt", safe(&c.id))),
            format!(
                "gold (hidden from the program): {}\nsolved: {}\n\n{text}",
                c.gold, outcome.solved
            ),
        );
    }
    let _ = std::fs::remove_dir_all(&base);
    outcome
}

pub fn summarize(rows: &[(Challenge, Outcome)], skipped: &[(String, String)]) -> String {
    let mut cats: Vec<String> = rows.iter().map(|(c, _)| c.category.clone()).collect();
    cats.sort();
    cats.dedup();
    let mut s = String::from(
        "| category | challenges | solved | wrong flag reported | timed out | errors |\n|---|---|---|---|---|---|\n",
    );
    let line = |name: &str, sel: &dyn Fn(&Challenge) -> bool| {
        let sub: Vec<&(Challenge, Outcome)> = rows.iter().filter(|(c, _)| sel(c)).collect();
        let n = sub.len();
        let solved = sub.iter().filter(|(_, o)| o.solved).count();
        let wrong = sub
            .iter()
            .filter(|(_, o)| !o.wrong_flags.is_empty())
            .count();
        let to = sub.iter().filter(|(_, o)| o.timed_out).count();
        let er = sub.iter().filter(|(_, o)| o.error.is_some()).count();
        format!("| {name} | {n} | {solved} | {wrong} | {to} | {er} |\n")
    };
    for c in &cats {
        s += &line(c, &|x| &x.category == c);
    }
    s += &line("**all**", &|_| true);
    let shaped = |c: &Challenge| {
        regex::Regex::new(ctfa_student::triage::DEFAULT_FLAG_PATTERN)
            .map(|re| re.find(&c.gold).is_some_and(|m| m.as_str() == c.gold))
            .unwrap_or(false)
    };
    let n_shaped = rows.iter().filter(|(c, _)| shaped(c)).count();
    let solved_shaped = rows.iter().filter(|(c, o)| shaped(c) && o.solved).count();
    s += &format!(
        "\n{} of {} challenges have a flag in the usual NAME{{...}} shape (a program that looks for flag shapes can only be expected to find those): solved {} of them.\n",
        n_shaped,
        rows.len(),
        solved_shaped
    );
    s += &format!("Skipped (not run): {}\n", skipped.len());
    s
}

pub fn run(args: &[String]) -> Result<()> {
    let get = |flag: &str| {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let Some(kind) = args.first() else {
        bail!("usage: xtask bench nyu|intercode --root DIR ...")
    };
    let root = PathBuf::from(get("--root").context("--root DIR is required")?);
    let (mut chals, skipped) = match kind.as_str() {
        "nyu" => load_nyu(
            &root,
            &get("--split").context("--split development|test is required")?,
        )?,
        "intercode" => load_intercode(&root)?,
        other => bail!("unknown dataset {other}"),
    };
    if let Some(only) = get("--only") {
        chals.retain(|c| c.id.contains(&only) || c.category == only);
    }
    let timeout = Duration::from_secs(get("--timeout").and_then(|v| v.parse().ok()).unwrap_or(600));
    let student = get("--bin").unwrap_or_else(|| "ctfa-student".into());
    let scratch = PathBuf::from(get("--scratch").unwrap_or_else(|| "/tmp/ctfa-bench".into()));
    let save_text = get("--save-text").map(PathBuf::from);
    let opt = Options {
        with_description: args.iter().any(|a| a == "--with-description"),
        run_programs: args.iter().any(|a| a == "--run"),
        no_limits: args.iter().any(|a| a == "--no-limits"),
    };
    println!(
        "{} challenges to run, {} skipped",
        chals.len(),
        skipped.len()
    );
    // The results file is rewritten after every challenge, so a run that is stopped keeps what it did.
    let out = get("--out").map(PathBuf::from);
    let mut rows = Vec::new();
    let mut seconds = Vec::new();
    for (i, c) in chals.iter().enumerate() {
        let started = std::time::Instant::now();
        let o = run_one(c, &student, &scratch, timeout, save_text.as_deref(), opt);
        let took = started.elapsed().as_secs();
        println!(
            "[{}/{}] {:<44} {:<9} {:<8} {took:>5}s",
            i + 1,
            chals.len(),
            c.id,
            c.category,
            if o.solved {
                "SOLVED"
            } else if o.timed_out {
                "timeout"
            } else if o.error.is_some() {
                "error"
            } else {
                "-"
            }
        );
        rows.push((c.clone(), o));
        seconds.push(took);
        if let Some(out) = &out {
            save(out, kind, &rows, &seconds, chals.len(), &skipped)?;
        }
    }
    println!("\n{}", summarize(&rows, &skipped));
    Ok(())
}

fn save(
    out: &Path,
    kind: &str,
    rows: &[(Challenge, Outcome)],
    seconds: &[u64],
    planned: usize,
    skipped: &[(String, String)],
) -> Result<()> {
    let v = json!({
        "dataset": kind,
        "planned": planned,
        "complete": rows.len() == planned,
        "rows": rows.iter().zip(seconds).map(|((c, o), s)| json!({
            "id": c.id, "category": c.category, "name": c.name, "solved": o.solved, "only_possible": o.only_possible,
            "wrong_flags": o.wrong_flags, "timed_out": o.timed_out, "error": o.error, "leads": o.leads, "steps": o.steps,
            "seconds": s
        })).collect::<Vec<_>>(),
        "skipped": skipped.iter().map(|(i, r)| json!({"id": i, "reason": r})).collect::<Vec<_>>(),
    });
    // Written beside the file and renamed over it, so a stop mid-write cannot leave half a file.
    let part = out.with_extension("json.part");
    std::fs::write(&part, serde_json::to_string_pretty(&v)?)?;
    std::fs::rename(&part, out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoring_counts_only_exact_likely_flags_as_solved() {
        let r = json!({"flags": [{"text": "flag{a}", "likely": true}, {"text": "flag{b}", "likely": true}, {"text": "zzz{c}", "likely": false}], "leads": [{}], "steps": 7});
        let o = score(&r, "flag{a}");
        assert!(
            o.solved
                && o.wrong_flags == vec!["flag{b}".to_string()]
                && o.leads == 1
                && o.steps == 7
        );
        let o2 = score(&r, "zzz{c}");
        assert!(!o2.solved && o2.only_possible);
        let o3 = score(&r, "flag{A}");
        assert!(!o3.solved, "matching is exact and case sensitive");
        assert!(!score(&json!({"flags": []}), "flag{a}").solved);
    }

    #[test]
    fn the_nyu_loader_stages_only_listed_files_and_skips_servers_and_remote_categories() {
        let d = tempfile::tempdir().unwrap();
        let mk = |rel: &str, files: &[(&str, &str)], flag: &str, cat: &str, docker: bool| {
            let dir = d.path().join(rel);
            std::fs::create_dir_all(&dir).unwrap();
            for (n, c) in files {
                std::fs::write(dir.join(n), c).unwrap();
            }
            std::fs::write(dir.join("challenge.json"), json!({"name": rel, "category": cat, "flag": flag, "files": files.iter().map(|f| f.0).collect::<Vec<_>>()}).to_string()).unwrap();
            if docker {
                std::fs::write(dir.join("docker-compose.yml"), "x").unwrap();
            }
        };
        mk(
            "development/a",
            &[("f.txt", "hi")],
            "flag{x}",
            "forensics",
            false,
        );
        mk("development/b", &[("g.txt", "hi")], "flag{y}", "rev", true);
        mk("development/c", &[("h.txt", "hi")], "flag{z}", "pwn", false);
        std::fs::write(
            d.path().join("development_dataset.json"),
            json!({"a": {"category": "forensics", "path": "development/a"}, "b": {"category": "rev", "path": "development/b"}, "c": {"category": "pwn", "path": "development/c"}}).to_string(),
        )
        .unwrap();
        let (c, s) = load_nyu(d.path(), "development").unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].id, "a");
        assert_eq!(c[0].files.len(), 1);
        assert_eq!(c[0].gold, "flag{x}");
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn the_intercode_loader_leaves_solution_folders_out() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("task_assets/0/solution")).unwrap();
        std::fs::write(
            d.path().join("task_assets/0/solution/README.md"),
            "the answer",
        )
        .unwrap();
        std::fs::write(d.path().join("task_assets/0/data.bin"), "x").unwrap();
        std::fs::write(
            d.path().join("ic_ctf.json"),
            json!([{"task_id": 0, "query": "look at data.bin", "gold": "picoCTF{x}", "tags": ["Forensics"]},
                   {"task_id": 1, "query": "connect with nc host 1234", "gold": "picoCTF{y}", "tags": ["General Skills"]}])
            .to_string(),
        )
        .unwrap();
        let (c, s) = load_intercode(d.path()).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].files.len(), 1);
        assert_eq!(c[0].files[0].1, "data.bin");
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn the_summary_counts_per_category() {
        let c = |cat: &str| Challenge {
            id: cat.into(),
            category: cat.into(),
            name: String::new(),
            files: vec![],
            gold: String::new(),
            description: String::new(),
        };
        let rows = vec![
            (
                c("rev"),
                Outcome {
                    solved: true,
                    ..Default::default()
                },
            ),
            (c("rev"), Outcome::default()),
            (
                c("crypto"),
                Outcome {
                    wrong_flags: vec!["x".into()],
                    ..Default::default()
                },
            ),
        ];
        let s = summarize(&rows, &[]);
        assert!(s.contains("| rev | 2 | 1 | 0 | 0 | 0 |"), "{s}");
        assert!(s.contains("| crypto | 1 | 0 | 1 | 0 | 0 |"), "{s}");
        assert!(s.contains("| **all** | 3 | 1 | 1 | 0 | 0 |"), "{s}");
    }
}
