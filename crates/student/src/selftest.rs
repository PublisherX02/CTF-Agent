//! Self-test: run every tool that has a made-up challenge and check the response.
//!
//! This is how an entry earns "verified". It runs the real tool on a fixture file and
//! checks that the output contains what the challenge was built to reveal.

use crate::builder::Answers;
use crate::session::{Session, find_in_path};
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(String),
    /// The program is not installed here.
    Missing(String),
    /// No made-up challenge exists for this entry yet.
    NoTest,
}

pub struct Result1 {
    pub tool_id: String,
    pub outcome: Outcome,
}

pub fn run_all(session: &mut Session, fixtures: &Path) -> Vec<Result1> {
    let ids: Vec<String> = session
        .catalogue
        .tools
        .iter()
        .map(|t| t.id.clone())
        .collect();
    let mut results: Vec<Result1> = ids
        .iter()
        .map(|id| Result1 {
            tool_id: id.clone(),
            outcome: run_one(session, id, fixtures),
        })
        .collect();
    results.push(Result1 {
        tool_id: "script:angr_find.py".to_string(),
        outcome: script_angr(session, fixtures),
    });
    results
}

/// The project-owned angr script, on a made-up program whose password is checked one character
/// at a time (no string comparison for a debugger to catch). It must find the password.
pub fn script_angr(session: &Session, fixtures: &Path) -> Outcome {
    let target = fixtures.join("prog_chk");
    if !target.is_file() {
        return Outcome::NoTest;
    }
    if find_in_path("python3").is_none() {
        return Outcome::Missing("python3".into());
    }
    let support = session.root.join("support");
    match crate::scripts::run("angr_find.py", &support, &target, &session.out(), false) {
        Err(e) => Outcome::Fail(format!("could not run: {e:#}")),
        Ok(out) if out.contains("ANGR-MISSING") => Outcome::Missing("angr".into()),
        Ok(out) if crate::scripts::parse_angr_input(&out).as_deref() == Some("sym_exec_ok") => {
            Outcome::Pass
        }
        Ok(out) => Outcome::Fail(format!(
            "expected the password sym_exec_ok, got: {}",
            first_line(&out)
        )),
    }
}

pub fn run_one(session: &mut Session, id: &str, fixtures: &Path) -> Outcome {
    let entry = match session.catalogue.get(id) {
        Some(e) => e.clone(),
        None => return Outcome::Fail("not in catalogue".into()),
    };
    let Some(st) = entry.selftest.clone() else {
        return Outcome::NoTest;
    };
    if find_in_path(&entry.binary).is_none() {
        return Outcome::Missing(entry.binary.clone());
    }
    let mut answers = Answers::new();
    for (k, v) in &st.answers {
        let val = match v.strip_prefix('@') {
            Some(name) => fixtures.join(name).to_string_lossy().into_owned(),
            None => v.clone(),
        };
        answers.insert(k.clone(), val);
    }
    let (inv, _) = match session.plan(id, &answers) {
        Ok(x) => x,
        Err(e) => return Outcome::Fail(format!("cannot build the command: {e}")),
    };
    let res = match session.run(&inv) {
        Ok(r) => r,
        Err(e) => return Outcome::Fail(format!("{e}")),
    };
    if res.timed_out {
        return Outcome::Fail("timed out".into());
    }
    if let Some(code) = st.expect_exit
        && res.exit_code != code
    {
        return Outcome::Fail(format!(
            "exit {} (expected {code}); {}",
            res.exit_code,
            first_line(&res.stderr)
        ));
    }
    let hay = format!("{}\n{}", res.stdout, res.stderr).to_lowercase();
    for e in &st.expect {
        if !hay.contains(&e.to_lowercase()) {
            return Outcome::Fail(format!(
                "output lacks '{e}' (exit {}). First line: {}",
                res.exit_code,
                first_line(&format!("{}{}", res.stdout, res.stderr))
            ));
        }
    }
    for f in &st.expect_files {
        if !session.out().join(f).exists() {
            return Outcome::Fail(format!("expected output file '{f}' was not created"));
        }
    }
    Outcome::Pass
}

fn first_line(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .chars()
        .take(160)
        .collect()
}

pub fn render(results: &[Result1]) -> String {
    let mut s = String::new();
    for r in results {
        let (tag, note) = match &r.outcome {
            Outcome::Pass => ("PASS   ", String::new()),
            Outcome::Fail(m) => ("FAIL   ", m.clone()),
            Outcome::Missing(b) => ("MISSING", format!("'{b}' is not installed")),
            Outcome::NoTest => ("NO TEST", "no made-up challenge for this entry yet".into()),
        };
        s += &format!("{tag} {:<18} {note}\n", r.tool_id);
    }
    let count = |f: fn(&Outcome) -> bool| results.iter().filter(|r| f(&r.outcome)).count();
    s += &format!(
        "\n{} passed, {} failed, {} missing, {} without a test (of {})\n",
        count(|o| *o == Outcome::Pass),
        count(|o| matches!(o, Outcome::Fail(_))),
        count(|o| matches!(o, Outcome::Missing(_))),
        count(|o| *o == Outcome::NoTest),
        results.len()
    );
    s
}

/// No failures. In strict mode a missing program also counts as a failure.
pub fn passed(results: &[Result1], strict: bool) -> bool {
    results.iter().all(|r| match &r.outcome {
        Outcome::Fail(_) => false,
        Outcome::Missing(_) => !strict,
        _ => true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_and_pass_rules() {
        let rs = vec![
            Result1 {
                tool_id: "a".into(),
                outcome: Outcome::Pass,
            },
            Result1 {
                tool_id: "b".into(),
                outcome: Outcome::Missing("b".into()),
            },
            Result1 {
                tool_id: "c".into(),
                outcome: Outcome::NoTest,
            },
        ];
        assert!(passed(&rs, false));
        assert!(!passed(&rs, true));
        let text = render(&rs);
        assert!(
            text.contains("1 passed, 0 failed, 1 missing, 1 without a test (of 3)"),
            "{text}"
        );
        let bad = vec![Result1 {
            tool_id: "x".into(),
            outcome: Outcome::Fail("boom".into()),
        }];
        assert!(!passed(&bad, false));
    }

    #[test]
    fn a_selftest_with_nothing_to_check_is_rejected_at_load() {
        let j = r#"{"id":"x","name":"x","category":"c","summary":"s","binary":"file","selftest":{"answers":{}}}"#;
        let e: crate::catalogue::ToolEntry = serde_json::from_str(j).unwrap();
        assert!(e.validate().is_err());
    }
}
