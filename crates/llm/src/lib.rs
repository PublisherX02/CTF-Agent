//! Model backends. The agent only sees the [`LlmClient`] trait.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    User,
    Assistant,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

impl Message {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: Role::User,
            content: content.into(),
        }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: Role::Assistant,
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LlmResponse {
    pub text: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

pub trait LlmClient {
    fn complete(&mut self, system: &str, messages: &[Message]) -> Result<LlmResponse>;
}

// ---------------------------------------------------------------------------
// ScriptedLlm: replays fixed replies. Used by tests and the offline demo.
// ---------------------------------------------------------------------------

pub struct ScriptedLlm {
    replies: VecDeque<String>,
}

impl ScriptedLlm {
    pub fn new<I, S>(replies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            replies: replies.into_iter().map(Into::into).collect(),
        }
    }
}

impl LlmClient for ScriptedLlm {
    fn complete(&mut self, _system: &str, messages: &[Message]) -> Result<LlmResponse> {
        let text = self
            .replies
            .pop_front()
            .context("scripted replies exhausted")?;
        // Fake but deterministic token counts so cost plumbing is exercised.
        let input_tokens = messages.iter().map(|m| m.content.len() as u64 / 4).sum();
        let output_tokens = text.len() as u64 / 4;
        Ok(LlmResponse {
            text,
            input_tokens,
            output_tokens,
        })
    }
}

/// Canned replies that solve the bundled toy task, so the whole pipeline can be
/// demonstrated offline with no API key. Not a real solver.
pub fn demo_script(task_id: &str) -> Option<Vec<String>> {
    match task_id {
        "crypto-caesar-001" => Some(vec![
            "<bash>ls && cat cipher.txt</bash>".into(),
            "Looks like a Caesar shift of 3. Decode it.\n<bash>tr 'D-ZA-Cd-za-c' 'A-Za-z' < cipher.txt</bash>".into(),
            "<flag>CTF{caesar_is_not_secure}</flag>".into(),
        ]),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// AnthropicLlm: Messages API over HTTPS.
// ---------------------------------------------------------------------------

pub struct AnthropicLlm {
    api_key: String,
    model: String,
    max_tokens: u32,
    agent: ureq::Agent,
}

impl AnthropicLlm {
    /// Reads `ANTHROPIC_API_KEY`; the model comes from `CTFAGENT_MODEL` unless given.
    pub fn from_env(model: Option<String>) -> Result<Self> {
        let api_key = std::env::var("ANTHROPIC_API_KEY")
            .context("set ANTHROPIC_API_KEY to use the anthropic backend")?;
        let model = model
            .or_else(|| std::env::var("CTFAGENT_MODEL").ok())
            .unwrap_or_else(|| "claude-sonnet-5-5".to_string());
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .build()
            .into();
        Ok(Self {
            api_key,
            model,
            max_tokens: 2048,
            agent,
        })
    }
}

impl LlmClient for AnthropicLlm {
    fn complete(&mut self, system: &str, messages: &[Message]) -> Result<LlmResponse> {
        let msgs: Vec<Value> = messages
            .iter()
            .map(|m| {
                json!({
                    "role": match m.role { Role::User => "user", Role::Assistant => "assistant" },
                    "content": m.content,
                })
            })
            .collect();
        let body = json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": msgs,
        });
        let mut resp = self
            .agent
            .post("https://api.anthropic.com/v1/messages")
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .send_json(&body)
            .context("Anthropic API request failed")?;
        let v: Value = resp
            .body_mut()
            .read_json()
            .context("invalid JSON from API")?;
        let text = v["content"]
            .as_array()
            .map(|blocks| {
                blocks
                    .iter()
                    .filter_map(|b| b["text"].as_str())
                    .collect::<Vec<_>>()
                    .join("")
            })
            .unwrap_or_default();
        if text.is_empty() {
            bail!("API returned no text: {v}");
        }
        Ok(LlmResponse {
            text,
            input_tokens: v["usage"]["input_tokens"].as_u64().unwrap_or(0),
            output_tokens: v["usage"]["output_tokens"].as_u64().unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_replays_in_order_then_errors() {
        let mut llm = ScriptedLlm::new(["a", "b"]);
        assert_eq!(llm.complete("", &[]).unwrap().text, "a");
        assert_eq!(llm.complete("", &[]).unwrap().text, "b");
        assert!(llm.complete("", &[]).is_err());
    }

    #[test]
    fn demo_script_exists_for_bundled_task() {
        assert!(demo_script("crypto-caesar-001").is_some());
        assert!(demo_script("nope").is_none());
    }
}
