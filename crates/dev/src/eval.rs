//! Evaluation harness: run a folder of tasks and report solve rate, cost and steps.
//!
//! Task layout: `tasks/<id>/task.json` plus any challenge files next to it.
//! ```json
//! { "id": "crypto-caesar-001", "category": "crypto",
//!   "prompt": "...", "flag": "CTF{...}", "files": ["cipher.txt"] }
//! ```

use ctfa_agent::agent::{Agent, Budget};
use ctfa_core::executor::Executor;
use ctfa_sandbox::{DockerConfig, DockerExecutor};
use crate::local::LocalExecutor;
use ctfa_llm::{AnthropicLlm, LlmClient, ScriptedLlm, demo_script};
use ctfa_core::scope::ScopeGuard;
use ctfa_core::trajectory::{Pricing, Trajectory};
use ctfa_core::verifier::FlagVerifier;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct Task {
    pub id: String,
    pub category: String,
    pub prompt: String,
    pub flag: String,
    #[serde(default)]
    pub files: Vec<String>,
    /// Regex for the competition's flag format; defaults to `CTF\{[^}]+\}`.
    #[serde(default)]
    pub flag_pattern: Option<String>,
}

pub struct LoadedTask {
    pub task: Task,
    pub dir: PathBuf,
}

pub fn load_tasks(root: &Path) -> Result<Vec<LoadedTask>> {
    let mut tasks = Vec::new();
    for entry in std::fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
        let dir = entry?.path();
        let spec = dir.join("task.json");
        if spec.is_file() {
            let task: Task = serde_json::from_str(&std::fs::read_to_string(&spec)?)
                .with_context(|| format!("parsing {}", spec.display()))?;
            tasks.push(LoadedTask { task, dir });
        }
    }
    tasks.sort_by(|a, b| a.task.id.cmp(&b.task.id));
    Ok(tasks)
}

#[derive(Debug, Clone)]
pub enum ExecKind {
    Local,
    Docker(DockerConfig),
}

#[derive(Debug, Clone)]
pub enum LlmKind {
    Demo,
    Anthropic { model: Option<String> },
}

pub struct EvalConfig {
    pub executor: ExecKind,
    pub llm: LlmKind,
    pub budget: Budget,
    pub pricing: Pricing,
    pub out_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskResult {
    pub id: String,
    pub category: String,
    pub solved: bool,
    pub steps: usize,
    pub commands: usize,
    pub cost_usd: f64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub wall_s: f64,
    pub reason: String,
}

fn make_executor(kind: &ExecKind) -> Result<Box<dyn Executor>> {
    Ok(match kind {
        ExecKind::Local => Box::new(LocalExecutor::new()?),
        ExecKind::Docker(cfg) => Box::new(DockerExecutor::new(cfg)?),
    })
}

fn make_llm(kind: &LlmKind, task_id: &str) -> Result<Box<dyn LlmClient>> {
    Ok(match kind {
        LlmKind::Demo => {
            let script = demo_script(task_id).with_context(|| {
                format!("no demo script for task '{task_id}'; use --llm anthropic")
            })?;
            Box::new(ScriptedLlm::new(script))
        }
        LlmKind::Anthropic { model } => Box::new(AnthropicLlm::from_env(model.clone())?),
    })
}

pub fn run_eval(tasks: &[LoadedTask], cfg: &EvalConfig) -> Result<Vec<TaskResult>> {
    std::fs::create_dir_all(&cfg.out_dir)?;
    let mut results = Vec::new();
    for lt in tasks {
        let t = &lt.task;
        eprintln!("-> {} [{}]", t.id, t.category);
        let mut exec = make_executor(&cfg.executor)?;
        for f in &t.files {
            exec.put_file(&lt.dir.join(f), None)?;
        }
        let mut llm = make_llm(&cfg.llm, &t.id)?;
        let scope = ScopeGuard::default();
        let pattern = t.flag_pattern.as_deref().unwrap_or(r"CTF\{[^}]+\}");
        let verifier = FlagVerifier::new(pattern, Some(&t.flag))?;
        let mut traj = Trajectory::new(
            Some(&cfg.out_dir.join(format!("{}.jsonl", t.id))),
            cfg.pricing,
        )?;

        let outcome = Agent {
            llm: llm.as_mut(),
            exec: exec.as_mut(),
            scope: &scope,
            verifier: &verifier,
            traj: &mut traj,
            budget: cfg.budget.clone(),
        }
        .run(&t.prompt);

        results.push(TaskResult {
            id: t.id.clone(),
            category: t.category.clone(),
            solved: outcome.solved,
            steps: outcome.steps,
            commands: outcome.commands,
            cost_usd: outcome.cost_usd,
            input_tokens: outcome.input_tokens,
            output_tokens: outcome.output_tokens,
            wall_s: outcome.wall.as_secs_f64(),
            reason: outcome.reason.label(),
        });
    }

    let mut lines = String::new();
    for r in &results {
        lines.push_str(&serde_json::to_string(r)?);
        lines.push('\n');
    }
    std::fs::write(cfg.out_dir.join("results.jsonl"), lines)?;
    Ok(results)
}

/// Per-category table: solved/total, mean steps and mean cost. Cost per solve is the
/// headline metric for the cost-aware angle.
pub fn summarize(results: &[TaskResult]) -> String {
    let mut by_cat: BTreeMap<&str, Vec<&TaskResult>> = BTreeMap::new();
    for r in results {
        by_cat.entry(r.category.as_str()).or_default().push(r);
    }
    let mut out = format!(
        "{:<12} {:>7} {:>10} {:>11} {:>14}\n",
        "category", "solved", "avg steps", "avg cost $", "cost / solve $"
    );
    let mut row = |name: &str, rs: &[&TaskResult]| {
        let n = rs.len() as f64;
        let solved = rs.iter().filter(|r| r.solved).count();
        let total_cost: f64 = rs.iter().map(|r| r.cost_usd).sum();
        let per_solve = if solved > 0 {
            format!("{:.4}", total_cost / solved as f64)
        } else {
            "-".into()
        };
        out.push_str(&format!(
            "{:<12} {:>7} {:>10.1} {:>11.4} {:>14}\n",
            name,
            format!("{}/{}", solved, rs.len()),
            rs.iter().map(|r| r.steps as f64).sum::<f64>() / n,
            total_cost / n,
            per_solve
        ));
    };
    for (cat, rs) in &by_cat {
        row(cat, rs);
    }
    let all: Vec<&TaskResult> = results.iter().collect();
    if !all.is_empty() {
        row("ALL", &all);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(cat: &str, solved: bool, cost: f64) -> TaskResult {
        TaskResult {
            id: "x".into(),
            category: cat.into(),
            solved,
            steps: 4,
            commands: 3,
            cost_usd: cost,
            input_tokens: 0,
            output_tokens: 0,
            wall_s: 1.0,
            reason: "r".into(),
        }
    }

    #[test]
    fn summary_reports_cost_per_solve() {
        let s = summarize(&[res("crypto", true, 0.10), res("crypto", false, 0.30)]);
        assert!(s.contains("1/2"));
        assert!(s.contains("0.4000")); // total cost 0.40 over 1 solve
    }

    #[test]
    fn summary_shows_dash_when_nothing_solved() {
        assert!(summarize(&[res("web", false, 0.2)]).contains(" -"));
    }
}
