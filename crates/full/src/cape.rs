//! CAPEv2 client: the "deep tier".
//!
//! Detonation takes minutes, so the agent should call this rarely and only when
//! behavioural analysis is worth the wait (suspicious PE, malicious document,
//! obfuscated dropper). The Windows guest never talks to the host: this client
//! only sends a file to the CAPE controller and reads a JSON report back.
//!
//! Endpoint paths follow CAPEv2's `apiv2` REST layout from memory. Verify them
//! against your own install (open `/apiv2/` docs on your Ubuntu VM) before
//! relying on this; adjust the constants below if your version differs.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::path::Path;
use std::time::{Duration, Instant};

const CREATE_FILE: &str = "/apiv2/tasks/create/file/";
const STATUS: &str = "/apiv2/tasks/status/";
const REPORT: &str = "/apiv2/tasks/get/report/";

pub struct CapeClient {
    base_url: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl CapeClient {
    /// `base_url` is the controller on the Ubuntu VM, e.g. `http://192.168.56.10:8000`.
    pub fn new(base_url: &str, token: Option<String>) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            agent,
        }
    }

    fn auth(&self) -> Option<String> {
        self.token.as_ref().map(|t| format!("Token {t}"))
    }

    /// Submit a file for detonation; returns the task id.
    pub fn submit(&self, file: &Path) -> Result<u64> {
        let bytes = std::fs::read(file).with_context(|| format!("reading {}", file.display()))?;
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sample".into());
        let boundary = "----ctfagentboundary7MA4YWxkTrZu0gW";
        let body = multipart_body(boundary, "file", &name, &bytes);
        let mut req = self
            .agent
            .post(&format!("{}{}", self.base_url, CREATE_FILE))
            .header(
                "Content-Type",
                &format!("multipart/form-data; boundary={boundary}"),
            );
        if let Some(a) = self.auth() {
            req = req.header("Authorization", &a);
        }
        let mut resp = req.send(&body[..]).context("CAPE submit failed")?;
        let v: Value = resp.body_mut().read_json()?;
        extract_task_id(&v).with_context(|| format!("no task id in response: {v}"))
    }

    pub fn status(&self, task_id: u64) -> Result<String> {
        let mut req = self
            .agent
            .get(&format!("{}{}{}/", self.base_url, STATUS, task_id));
        if let Some(a) = self.auth() {
            req = req.header("Authorization", &a);
        }
        let v: Value = req.call()?.body_mut().read_json()?;
        Ok(v["data"].as_str().unwrap_or("unknown").to_string())
    }

    pub fn report(&self, task_id: u64) -> Result<Value> {
        let mut req = self
            .agent
            .get(&format!("{}{}{}/json/", self.base_url, REPORT, task_id));
        if let Some(a) = self.auth() {
            req = req.header("Authorization", &a);
        }
        Ok(req.call()?.body_mut().read_json()?)
    }

    /// Submit, poll until reported, and return a compact summary the agent can read.
    pub fn detonate(&self, file: &Path, poll: Duration, timeout: Duration) -> Result<String> {
        let id = self.submit(file)?;
        let start = Instant::now();
        loop {
            match self.status(id)?.as_str() {
                "reported" | "completed" => break,
                s if s.starts_with("failed") => bail!("CAPE task {id} failed: {s}"),
                _ => {}
            }
            if start.elapsed() > timeout {
                bail!("CAPE task {id} did not finish within {timeout:?}");
            }
            std::thread::sleep(poll);
        }
        Ok(summarize_report(&self.report(id)?))
    }
}

fn multipart_body(boundary: &str, field: &str, filename: &str, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!("Content-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

fn extract_task_id(v: &Value) -> Option<u64> {
    v["data"]["task_ids"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(Value::as_u64)
        .or_else(|| v["task_id"].as_u64())
}

/// Reduce a CAPE JSON report to what an agent needs: signature names, network hosts,
/// dropped files and spawned processes. Defensive about missing fields.
pub fn summarize_report(report: &Value) -> String {
    let mut out = String::new();
    let sigs: Vec<&str> = report["signatures"]
        .as_array()
        .map(|a| a.iter().filter_map(|s| s["name"].as_str()).collect())
        .unwrap_or_default();
    out.push_str(&format!(
        "signatures ({}): {}\n",
        sigs.len(),
        sigs.join(", ")
    ));

    let hosts: Vec<String> = report["network"]["hosts"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|h| h["ip"].as_str().or_else(|| h.as_str()).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    out.push_str(&format!(
        "network hosts ({}): {}\n",
        hosts.len(),
        hosts.join(", ")
    ));

    let dropped = report["dropped"].as_array().map(Vec::len).unwrap_or(0);
    out.push_str(&format!("dropped files: {dropped}\n"));

    let procs: Vec<&str> = report["behavior"]["processtree"]
        .as_array()
        .map(|a| a.iter().filter_map(|p| p["name"].as_str()).collect())
        .unwrap_or_default();
    out.push_str(&format!("processes: {}\n", procs.join(", ")));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn multipart_contains_boundary_filename_and_data() {
        let b = multipart_body("BND", "file", "a.exe", b"MZ\x90");
        let s = String::from_utf8_lossy(&b);
        assert!(s.starts_with("--BND\r\n"));
        assert!(s.contains("filename=\"a.exe\""));
        assert!(s.contains("MZ"));
        assert!(s.ends_with("--BND--\r\n"));
    }

    #[test]
    fn task_id_is_found_in_either_response_shape() {
        assert_eq!(
            extract_task_id(&json!({"data": {"task_ids": [42]}})),
            Some(42)
        );
        assert_eq!(extract_task_id(&json!({"task_id": 7})), Some(7));
        assert_eq!(extract_task_id(&json!({})), None);
    }

    #[test]
    fn summary_handles_full_and_empty_reports() {
        let r = json!({
            "signatures": [{"name": "injection_runpe"}, {"name": "persistence_autorun"}],
            "network": {"hosts": [{"ip": "10.0.0.9"}]},
            "dropped": [{}, {}],
            "behavior": {"processtree": [{"name": "dropper.exe"}]}
        });
        let s = summarize_report(&r);
        assert!(s.contains("signatures (2): injection_runpe, persistence_autorun"));
        assert!(s.contains("10.0.0.9"));
        assert!(s.contains("dropped files: 2"));
        assert!(summarize_report(&json!({})).contains("signatures (0)"));
    }
}
