//! Scope guard: a tool-layer allowlist that lives OUTSIDE the model.
//!
//! The model proposes commands; this check runs before anything executes. It is
//! best-effort (it scans for URLs and IPv4 addresses), so it is a seatbelt, not a
//! wall. Real enforcement is the executor's network: DockerExecutor starts with
//! `--network none`. Keep both layers.

use regex::Regex;
use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;

#[derive(Debug, PartialEq, Eq)]
pub struct ScopeViolation {
    pub target: String,
}

impl fmt::Display for ScopeViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "target '{}' is outside the permitted scope", self.target)
    }
}

impl std::error::Error for ScopeViolation {}

#[derive(Debug, Clone, Default)]
pub struct ScopeGuard {
    allowed: HashSet<String>,
}

fn url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]*://(?:[^/@\s'"]*@)?([^/:\s'"?#]+)"#).unwrap()
    })
}

fn ip_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").unwrap())
}

impl ScopeGuard {
    /// Loopback is always allowed; add every challenge target explicitly.
    pub fn new<I, S>(allowed_hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut allowed: HashSet<String> = ["localhost", "127.0.0.1", "::1"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        allowed.extend(allowed_hosts.into_iter().map(|h| h.as_ref().to_lowercase()));
        Self { allowed }
    }

    /// Returns the first out-of-scope target found in the command, if any.
    pub fn check(&self, command: &str) -> Result<(), ScopeViolation> {
        let urls = url_re().captures_iter(command).map(|c| c[1].to_lowercase());
        let ips = ip_re().captures_iter(command).map(|c| c[1].to_string());
        for target in urls.chain(ips) {
            if !self.allowed.contains(&target) {
                return Err(ScopeViolation { target });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_local_commands_pass() {
        let g = ScopeGuard::new(Vec::<String>::new());
        assert!(g.check("cat cipher.txt | tr 'A-Z' 'D-ZA-C'").is_ok());
        assert!(g.check("curl http://localhost:8000/flag").is_ok());
    }

    #[test]
    fn unlisted_hosts_and_ips_are_blocked() {
        let g = ScopeGuard::new(["ctf.example.org"]);
        assert!(g.check("curl https://ctf.example.org/login").is_ok());
        let err = g.check("curl https://evil.example.com/x").unwrap_err();
        assert_eq!(err.target, "evil.example.com");
        assert_eq!(g.check("nc 10.0.0.5 4444").unwrap_err().target, "10.0.0.5");
    }

    #[test]
    fn userinfo_tricks_do_not_hide_the_real_host() {
        let g = ScopeGuard::new(["ctf.example.org"]);
        let err = g
            .check("curl http://ctf.example.org@evil.example.com/")
            .unwrap_err();
        assert_eq!(err.target, "evil.example.com");
    }

    #[test]
    fn allowed_ip_is_accepted() {
        let g = ScopeGuard::new(["10.10.10.5"]);
        assert!(g.check("nmap 10.10.10.5").is_ok());
    }
}
