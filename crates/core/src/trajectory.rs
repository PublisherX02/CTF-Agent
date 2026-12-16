//! Trajectory log: every step as one JSON line, plus running token and cost totals.
//! This is the raw data for the research: solve rate per dollar, failure analysis, ablations.

use anyhow::Result;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;
use std::time::Instant;

/// Prices are supplied by you (per million tokens) because they change; nothing is hardcoded.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pricing {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
}

impl Pricing {
    pub fn cost(&self, input_tokens: u64, output_tokens: u64) -> f64 {
        (input_tokens as f64 * self.input_per_mtok + output_tokens as f64 * self.output_per_mtok)
            / 1_000_000.0
    }
}

pub struct Trajectory {
    sink: Option<BufWriter<File>>,
    start: Instant,
    pricing: Pricing,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub events: usize,
}

impl Trajectory {
    /// `path = None` keeps totals only (used in tests).
    pub fn new(path: Option<&Path>, pricing: Pricing) -> Result<Self> {
        let sink = match path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                Some(BufWriter::new(File::create(p)?))
            }
            None => None,
        };
        Ok(Self {
            sink,
            start: Instant::now(),
            pricing,
            input_tokens: 0,
            output_tokens: 0,
            cost_usd: 0.0,
            events: 0,
        })
    }

    pub fn add_usage(&mut self, input_tokens: u64, output_tokens: u64) {
        self.input_tokens += input_tokens;
        self.output_tokens += output_tokens;
        self.cost_usd = self.pricing.cost(self.input_tokens, self.output_tokens);
    }

    pub fn elapsed_ms(&self) -> u128 {
        self.start.elapsed().as_millis()
    }

    pub fn log(&mut self, step: usize, kind: &str, data: Value) {
        self.events += 1;
        if let Some(sink) = self.sink.as_mut() {
            let line = json!({
                "t_ms": self.start.elapsed().as_millis() as u64,
                "step": step,
                "kind": kind,
                "data": data,
                "tokens_in": self.input_tokens,
                "tokens_out": self.output_tokens,
                "cost_usd": self.cost_usd,
            });
            let _ = writeln!(sink, "{line}");
            let _ = sink.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_uses_supplied_prices() {
        let p = Pricing {
            input_per_mtok: 3.0,
            output_per_mtok: 15.0,
        };
        assert!((p.cost(1_000_000, 1_000_000) - 18.0).abs() < 1e-9);
        assert_eq!(Pricing::default().cost(5000, 5000), 0.0);
    }

    #[test]
    fn writes_one_json_line_per_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.jsonl");
        let mut t = Trajectory::new(
            Some(&path),
            Pricing {
                input_per_mtok: 1.0,
                output_per_mtok: 1.0,
            },
        )
        .unwrap();
        t.add_usage(1000, 500);
        t.log(1, "command", json!({"cmd": "ls"}));
        t.log(2, "flag", json!({"ok": true}));
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["kind"], "command");
        assert_eq!(first["tokens_in"], 1000);
    }
}
