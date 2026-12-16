//! Target manifest: what the owner authorised, in a form code can enforce.
//!
//! Default deny. A manifest names the hosts and paths in scope, the tools allowed,
//! the highest action tier, and who authorised the test. Exploit-level actions
//! (tier 2) additionally need an explicit `exploit_enabled` flag.

use ctfa_core::scope::ScopeGuard;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ActionTier {
    /// Read-only: static analysis, version and config probes.
    #[default]
    Passive,
    /// Non-destructive active checks, intended for a staging copy.
    Active,
    /// Exploit-level validation. Off unless `exploit_enabled`.
    Exploit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    /// Who authorised testing this target. Must not be blank.
    pub authorised_by: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub max_tier: ActionTier,
    #[serde(default)]
    pub exploit_enabled: bool,
    #[serde(default)]
    pub rate_limit_per_min: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ManifestError {
    Invalid(String),
    ToolNotAllowed(String),
    TierTooHigh { tool: String, tier: ActionTier, max: ActionTier },
    PathOutOfScope(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid manifest: {m}"),
            Self::ToolNotAllowed(t) => write!(f, "tool '{t}' is not allowed by the manifest"),
            Self::TierTooHigh { tool, tier, max } => {
                write!(f, "tool '{tool}' needs tier {tier:?} but the manifest allows up to {max:?}")
            }
            Self::PathOutOfScope(p) => write!(f, "path '{p}' is outside the manifest paths"),
        }
    }
}

impl std::error::Error for ManifestError {}

fn norm(p: &str) -> String {
    p.replace('\\', "/").trim_end_matches('/').to_string()
}

impl Manifest {
    pub fn from_json(s: &str) -> Result<Self, ManifestError> {
        let m: Manifest =
            serde_json::from_str(s).map_err(|e| ManifestError::Invalid(e.to_string()))?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.name.trim().is_empty() {
            return Err(ManifestError::Invalid("name is blank".into()));
        }
        if self.authorised_by.trim().is_empty() {
            return Err(ManifestError::Invalid("authorised_by is blank".into()));
        }
        if self.hosts.is_empty() && self.paths.is_empty() {
            return Err(ManifestError::Invalid("no hosts or paths in scope".into()));
        }
        if self.hosts.iter().any(|h| h.contains('*') || h.trim().is_empty()) {
            return Err(ManifestError::Invalid("hosts must be explicit, no wildcards".into()));
        }
        if self.allowed_tools.is_empty() {
            return Err(ManifestError::Invalid("no tools allowed".into()));
        }
        if self.max_tier == ActionTier::Exploit && !self.exploit_enabled {
            return Err(ManifestError::Invalid(
                "max_tier exploit needs exploit_enabled: true".into(),
            ));
        }
        Ok(())
    }

    /// The guard that checks every command for out-of-scope hosts and IPs.
    pub fn scope_guard(&self) -> ScopeGuard {
        ScopeGuard::new(&self.hosts)
    }

    /// May this tool run at this tier?
    pub fn permit(&self, tool: &str, tier: ActionTier) -> Result<(), ManifestError> {
        if !self.allowed_tools.iter().any(|t| t == tool) {
            return Err(ManifestError::ToolNotAllowed(tool.to_string()));
        }
        if tier > self.max_tier {
            return Err(ManifestError::TierTooHigh {
                tool: tool.to_string(),
                tier,
                max: self.max_tier,
            });
        }
        Ok(())
    }

    /// A filesystem target must sit under one of the manifest paths, with no `..` escapes.
    pub fn permit_path(&self, path: &str) -> Result<(), ManifestError> {
        let p = norm(path);
        if p.split('/').any(|c| c == "..") {
            return Err(ManifestError::PathOutOfScope(path.to_string()));
        }
        let ok = self.paths.iter().map(|r| norm(r)).any(|root| p == root || p.starts_with(&format!("{root}/")));
        if ok { Ok(()) } else { Err(ManifestError::PathOutOfScope(path.to_string())) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"{"name":"juice","authorised_by":"owner","hosts":["localhost"],
        "paths":["/work/app"],"allowed_tools":["semgrep","gitleaks"]}"#;

    #[test]
    fn minimal_manifest_defaults_to_passive() {
        let m = Manifest::from_json(OK).unwrap();
        assert_eq!(m.max_tier, ActionTier::Passive);
        assert!(!m.exploit_enabled);
    }

    #[test]
    fn blank_authorisation_is_rejected() {
        let s = OK.replace("\"owner\"", "\"  \"");
        assert!(matches!(Manifest::from_json(&s), Err(ManifestError::Invalid(_))));
    }

    #[test]
    fn empty_scope_and_wildcard_hosts_are_rejected() {
        let s = r#"{"name":"x","authorised_by":"o","allowed_tools":["semgrep"]}"#;
        assert!(Manifest::from_json(s).is_err());
        let w = OK.replace("localhost", "*.example.com");
        assert!(Manifest::from_json(&w).is_err());
    }

    #[test]
    fn exploit_tier_needs_the_explicit_flag() {
        let s = OK.replace("\"hosts\"", "\"max_tier\":\"exploit\",\"hosts\"");
        assert!(Manifest::from_json(&s).is_err());
        let s2 = s.replace("\"hosts\"", "\"exploit_enabled\":true,\"hosts\"");
        assert!(Manifest::from_json(&s2).is_ok());
    }

    #[test]
    fn permit_checks_tool_and_tier() {
        let m = Manifest::from_json(OK).unwrap();
        assert!(m.permit("semgrep", ActionTier::Passive).is_ok());
        assert_eq!(m.permit("nmap", ActionTier::Passive), Err(ManifestError::ToolNotAllowed("nmap".into())));
        assert!(matches!(m.permit("semgrep", ActionTier::Active), Err(ManifestError::TierTooHigh { .. })));
    }

    #[test]
    fn paths_must_be_inside_and_cannot_escape() {
        let m = Manifest::from_json(OK).unwrap();
        assert!(m.permit_path("/work/app").is_ok());
        assert!(m.permit_path("/work/app/src/main.py").is_ok());
        assert!(m.permit_path("/work/application").is_err());
        assert!(m.permit_path("/work/app/../secrets").is_err());
        assert!(m.permit_path("/etc").is_err());
    }

    #[test]
    fn scope_guard_uses_manifest_hosts() {
        let m = Manifest::from_json(OK).unwrap();
        let g = m.scope_guard();
        assert!(g.check("curl http://localhost:3000").is_ok());
        assert!(g.check("curl http://evil.example").is_err());
    }
}
