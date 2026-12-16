//! Evidence types: what a tool ran, and what it found.
//!
//! The rule that matters: a [`Finding`] must cite the [`ToolRun`]s that produced it.
//! `validate` rejects a finding with no evidence, so the LLM can rank and explain
//! findings but can never invent one.

use crate::executor::ExecResult;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingStatus {
    /// Reported by a scanner, not yet reproduced.
    Candidate,
    Confirmed,
    Unconfirmed,
    Refuted,
}

/// One execution of one tool, kept verbatim so every claim can be traced back to it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolRun {
    pub id: String,
    pub tool: String,
    pub command: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub stdout: String,
    pub stderr: String,
}

impl ToolRun {
    pub fn from_exec(id: &str, tool: &str, command: &str, r: &ExecResult) -> Self {
        Self {
            id: id.to_string(),
            tool: tool.to_string(),
            command: command.to_string(),
            exit_code: r.exit_code,
            duration_ms: r.duration.as_millis() as u64,
            timed_out: r.timed_out,
            stdout: r.stdout.clone(),
            stderr: r.stderr.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub tool: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    /// `path:line` or a URL.
    pub location: Option<String>,
    pub cwe: Vec<String>,
    /// Ids of the [`ToolRun`]s this finding came from. Never empty.
    pub evidence: Vec<String>,
    pub status: FindingStatus,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FindingError {
    NoEvidence(String),
    UnknownRun { finding: String, run: String },
}

impl fmt::Display for FindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoEvidence(id) => write!(f, "finding '{id}' cites no tool run"),
            Self::UnknownRun { finding, run } => {
                write!(f, "finding '{finding}' cites unknown tool run '{run}'")
            }
        }
    }
}

impl std::error::Error for FindingError {}

impl Finding {
    /// A finding is valid only if it cites at least one run, and every cited run exists.
    pub fn validate(&self, runs: &[ToolRun]) -> Result<(), FindingError> {
        if self.evidence.is_empty() {
            return Err(FindingError::NoEvidence(self.id.clone()));
        }
        for e in &self.evidence {
            if !runs.iter().any(|r| &r.id == e) {
                return Err(FindingError::UnknownRun {
                    finding: self.id.clone(),
                    run: e.clone(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn run(id: &str) -> ToolRun {
        ToolRun::from_exec(
            id,
            "semgrep",
            "semgrep scan",
            &ExecResult {
                stdout: "{}".into(),
                stderr: String::new(),
                exit_code: 0,
                duration: Duration::from_millis(1500),
                timed_out: false,
            },
        )
    }

    fn finding(evidence: Vec<&str>) -> Finding {
        Finding {
            id: "f1".into(),
            tool: "semgrep".into(),
            rule_id: "r".into(),
            title: "t".into(),
            severity: Severity::High,
            location: None,
            cwe: vec![],
            evidence: evidence.into_iter().map(String::from).collect(),
            status: FindingStatus::Candidate,
        }
    }

    #[test]
    fn finding_without_evidence_is_rejected() {
        assert_eq!(
            finding(vec![]).validate(&[run("r1")]),
            Err(FindingError::NoEvidence("f1".into()))
        );
    }

    #[test]
    fn finding_citing_a_missing_run_is_rejected() {
        assert!(matches!(
            finding(vec!["nope"]).validate(&[run("r1")]),
            Err(FindingError::UnknownRun { .. })
        ));
    }

    #[test]
    fn finding_citing_a_real_run_is_valid() {
        assert!(finding(vec!["r1"]).validate(&[run("r1")]).is_ok());
    }

    #[test]
    fn tool_run_records_duration_in_ms() {
        assert_eq!(run("r1").duration_ms, 1500);
    }

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Critical > Severity::High && Severity::Low > Severity::Info);
    }
}
