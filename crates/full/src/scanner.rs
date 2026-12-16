//! Scanner adapters: run one open-source tool through the [`Executor`] and turn its
//! output into [`Finding`]s that cite the [`ToolRun`] they came from.
//!
//! Order of checks before anything runs: manifest allows the tool and tier, the
//! target is in scope, and the full command passes the [`ScopeGuard`](crate::scope::ScopeGuard).

use ctfa_core::executor::Executor;
use ctfa_core::finding::{Finding, FindingStatus, Severity, ToolRun};
use crate::target::{ActionTier, Manifest};
use anyhow::{Result, anyhow, bail};
use serde_json::Value;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// A path in a repo or working copy.
    Path,
    /// A URL or host; scope is checked against the manifest hosts.
    Host,
}

pub trait Scanner {
    fn name(&self) -> &str;
    fn tier(&self) -> ActionTier;
    fn target_kind(&self) -> TargetKind;
    /// Shell command for `target`. Must quote `target`.
    fn command(&self, target: &str) -> String;
    /// Exit codes that mean "ran fine" (many scanners exit 1 when they find something).
    fn ok_exit_codes(&self) -> &[i32] {
        &[0]
    }
    fn parse(&self, run: &ToolRun) -> Result<Vec<Finding>>;
}

pub struct ScanOutcome {
    pub run: ToolRun,
    pub findings: Vec<Finding>,
}

/// POSIX single-quote a value so it is one shell word.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn run_scanner(
    exec: &mut dyn Executor,
    manifest: &Manifest,
    scanner: &dyn Scanner,
    target: &str,
    run_id: &str,
    timeout: Duration,
) -> Result<ScanOutcome> {
    manifest.permit(scanner.name(), scanner.tier())?;
    if scanner.target_kind() == TargetKind::Path {
        manifest.permit_path(target)?;
    }
    let command = scanner.command(target);
    manifest.scope_guard().check(&command)?;

    let result = exec.run(&command, timeout)?;
    let run = ToolRun::from_exec(run_id, scanner.name(), &command, &result);
    if run.timed_out {
        bail!("{} timed out after {:?}", scanner.name(), timeout);
    }
    if !scanner.ok_exit_codes().contains(&run.exit_code) {
        bail!(
            "{} exited with {}: {}",
            scanner.name(),
            run.exit_code,
            run.stderr.chars().take(300).collect::<String>()
        );
    }
    let findings = scanner.parse(&run)?;
    for f in &findings {
        f.validate(std::slice::from_ref(&run))?;
    }
    Ok(ScanOutcome { run, findings })
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

// ---------------------------------------------------------------------------
// semgrep
// ---------------------------------------------------------------------------

pub struct Semgrep {
    /// Rule set, e.g. `p/security-audit` or a local rules directory.
    pub config: String,
}

impl Scanner for Semgrep {
    fn name(&self) -> &str {
        "semgrep"
    }
    fn tier(&self) -> ActionTier {
        ActionTier::Passive
    }
    fn target_kind(&self) -> TargetKind {
        TargetKind::Path
    }
    fn command(&self, target: &str) -> String {
        format!(
            "semgrep scan --json --quiet --metrics=off --config {} {}",
            shell_quote(&self.config),
            shell_quote(target)
        )
    }
    fn parse(&self, run: &ToolRun) -> Result<Vec<Finding>> {
        let v: Value = serde_json::from_str(&run.stdout)
            .map_err(|e| anyhow!("semgrep output is not JSON: {e}"))?;
        let results = v
            .get("results")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("semgrep JSON has no results array"))?;
        let mut out = Vec::new();
        for (i, r) in results.iter().enumerate() {
            let extra = r.get("extra").cloned().unwrap_or(Value::Null);
            let severity = match str_of(&extra, "severity") {
                "ERROR" => Severity::High,
                "WARNING" => Severity::Medium,
                _ => Severity::Low,
            };
            let line = r.pointer("/start/line").and_then(Value::as_u64).unwrap_or(0);
            let cwe = match extra.pointer("/metadata/cwe") {
                Some(Value::String(s)) => vec![s.clone()],
                Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                _ => vec![],
            };
            out.push(Finding {
                id: format!("{}-{}", run.id, i),
                tool: "semgrep".into(),
                rule_id: str_of(r, "check_id").to_string(),
                title: str_of(&extra, "message").to_string(),
                severity,
                location: Some(format!("{}:{}", str_of(r, "path"), line)),
                cwe,
                evidence: vec![run.id.clone()],
                status: FindingStatus::Candidate,
            });
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// gitleaks
// ---------------------------------------------------------------------------

pub struct Gitleaks;

impl Scanner for Gitleaks {
    fn name(&self) -> &str {
        "gitleaks"
    }
    fn tier(&self) -> ActionTier {
        ActionTier::Passive
    }
    fn target_kind(&self) -> TargetKind {
        TargetKind::Path
    }
    fn command(&self, target: &str) -> String {
        // --redact keeps secret values out of the output, and so out of logs and prompts.
        format!(
            "gitleaks detect --source {} --report-format json --report-path - --redact --no-banner --no-git",
            shell_quote(target)
        )
    }
    fn ok_exit_codes(&self) -> &[i32] {
        &[0, 1] // 1 means leaks were found
    }
    fn parse(&self, run: &ToolRun) -> Result<Vec<Finding>> {
        let text = run.stdout.trim();
        if text.is_empty() {
            return Ok(vec![]);
        }
        let v: Value =
            serde_json::from_str(text).map_err(|e| anyhow!("gitleaks output is not JSON: {e}"))?;
        let arr = v.as_array().ok_or_else(|| anyhow!("gitleaks JSON is not an array"))?;
        Ok(arr
            .iter()
            .enumerate()
            .map(|(i, r)| Finding {
                id: format!("{}-{}", run.id, i),
                tool: "gitleaks".into(),
                rule_id: str_of(r, "RuleID").to_string(),
                title: str_of(r, "Description").to_string(),
                severity: Severity::High,
                location: Some(format!(
                    "{}:{}",
                    str_of(r, "File"),
                    r.get("StartLine").and_then(Value::as_u64).unwrap_or(0)
                )),
                cwe: vec!["CWE-798".into()],
                evidence: vec![run.id.clone()],
                status: FindingStatus::Candidate,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctfa_core::executor::ExecResult;
    use anyhow::Result;
    use std::path::Path;

    struct Fake {
        out: String,
        code: i32,
        seen: Vec<String>,
    }

    impl Executor for Fake {
        fn name(&self) -> &str {
            "fake"
        }
        fn put_file(&mut self, _l: &Path, _r: Option<&str>) -> Result<String> {
            Ok(String::new())
        }
        fn run(&mut self, command: &str, _t: Duration) -> Result<ExecResult> {
            self.seen.push(command.to_string());
            Ok(ExecResult {
                stdout: self.out.clone(),
                stderr: String::new(),
                exit_code: self.code,
                duration: Duration::from_millis(5),
                timed_out: false,
            })
        }
    }

    fn manifest() -> Manifest {
        Manifest::from_json(
            r#"{"name":"t","authorised_by":"owner","hosts":["localhost"],
                "paths":["/work/app"],"allowed_tools":["semgrep","gitleaks"]}"#,
        )
        .unwrap()
    }

    const SEMGREP: &str = r#"{"results":[
      {"check_id":"python.flask.sqli","path":"app.py","start":{"line":12},
       "extra":{"severity":"ERROR","message":"SQL injection","metadata":{"cwe":["CWE-89: SQL Injection"]}}},
      {"check_id":"python.misc","path":"b.py","start":{"line":3},
       "extra":{"severity":"INFO","message":"note","metadata":{"cwe":"CWE-1"}}}],"errors":[]}"#;

    #[test]
    fn shell_quote_neutralises_metacharacters() {
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("x';rm -rf /;'"), "'x'\\'';rm -rf /;'\\'''");
    }

    #[test]
    fn semgrep_results_become_findings_citing_the_run() {
        let mut ex = Fake { out: SEMGREP.into(), code: 0, seen: vec![] };
        let s = Semgrep { config: "p/security-audit".into() };
        let o = run_scanner(&mut ex, &manifest(), &s, "/work/app", "r1", Duration::from_secs(5)).unwrap();
        assert_eq!(o.findings.len(), 2);
        assert_eq!(o.findings[0].severity, Severity::High);
        assert_eq!(o.findings[0].cwe, vec!["CWE-89: SQL Injection"]);
        assert_eq!(o.findings[0].location.as_deref(), Some("app.py:12"));
        assert_eq!(o.findings[1].cwe, vec!["CWE-1"]);
        assert!(o.findings.iter().all(|f| f.evidence == vec!["r1".to_string()]));
        assert!(ex.seen[0].contains("--metrics=off"));
    }

    #[test]
    fn gitleaks_exit_1_with_leaks_is_success_and_secrets_are_not_copied() {
        let out = r#"[{"RuleID":"aws-key","Description":"AWS key","File":"c.env","StartLine":4,"Secret":"REDACTED"}]"#;
        let mut ex = Fake { out: out.into(), code: 1, seen: vec![] };
        let o = run_scanner(&mut ex, &manifest(), &Gitleaks, "/work/app", "r2", Duration::from_secs(5)).unwrap();
        assert_eq!(o.findings.len(), 1);
        assert!(!format!("{:?}", o.findings[0]).contains("REDACTED"));
        assert!(ex.seen[0].contains("--redact"));
    }

    #[test]
    fn gitleaks_empty_output_means_no_findings() {
        let mut ex = Fake { out: String::new(), code: 0, seen: vec![] };
        let o = run_scanner(&mut ex, &manifest(), &Gitleaks, "/work/app", "r3", Duration::from_secs(5)).unwrap();
        assert!(o.findings.is_empty());
    }

    #[test]
    fn out_of_scope_path_never_reaches_the_executor() {
        let mut ex = Fake { out: SEMGREP.into(), code: 0, seen: vec![] };
        let s = Semgrep { config: "p/x".into() };
        assert!(run_scanner(&mut ex, &manifest(), &s, "/etc", "r4", Duration::from_secs(5)).is_err());
        assert!(run_scanner(&mut ex, &manifest(), &s, "/work/app/../x", "r5", Duration::from_secs(5)).is_err());
        assert!(ex.seen.is_empty());
    }

    #[test]
    fn disallowed_tool_never_reaches_the_executor() {
        let m = Manifest::from_json(
            r#"{"name":"t","authorised_by":"o","paths":["/work/app"],"allowed_tools":["gitleaks"]}"#,
        )
        .unwrap();
        let mut ex = Fake { out: SEMGREP.into(), code: 0, seen: vec![] };
        let s = Semgrep { config: "p/x".into() };
        assert!(run_scanner(&mut ex, &m, &s, "/work/app", "r6", Duration::from_secs(5)).is_err());
        assert!(ex.seen.is_empty());
    }

    #[test]
    fn config_pointing_at_an_outside_host_is_blocked_by_the_scope_guard() {
        let mut ex = Fake { out: SEMGREP.into(), code: 0, seen: vec![] };
        let s = Semgrep { config: "https://evil.example/rules.yml".into() };
        assert!(run_scanner(&mut ex, &manifest(), &s, "/work/app", "r7", Duration::from_secs(5)).is_err());
        assert!(ex.seen.is_empty());
    }

    #[test]
    fn nonzero_exit_and_bad_json_are_errors() {
        let s = Semgrep { config: "p/x".into() };
        let mut bad_exit = Fake { out: "{}".into(), code: 2, seen: vec![] };
        assert!(run_scanner(&mut bad_exit, &manifest(), &s, "/work/app", "r8", Duration::from_secs(5)).is_err());
        let mut bad_json = Fake { out: "not json".into(), code: 0, seen: vec![] };
        assert!(run_scanner(&mut bad_json, &manifest(), &s, "/work/app", "r9", Duration::from_secs(5)).is_err());
    }
}
