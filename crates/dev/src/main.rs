use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use ctfa_agent::agent::Budget;
use ctfa_dev::eval::{EvalConfig, ExecKind, LlmKind, load_tasks, run_eval, summarize};
use ctfa_sandbox::DockerConfig;
use ctfa_core::trajectory::Pricing;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "ctf-agent",
    about = "Cost-aware hybrid CTF agent and evaluation harness"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Clone, ValueEnum)]
enum LlmArg {
    /// Offline canned replies for the bundled toy task (no API key needed).
    Demo,
    /// Anthropic Messages API (needs ANTHROPIC_API_KEY).
    Anthropic,
}

#[derive(Clone, ValueEnum)]
enum ExecArg {
    /// Temp dir on this machine. NOT a sandbox: toy tasks only.
    Local,
    /// Locked-down throwaway container (network off by default).
    Docker,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run every task under a folder and print a per-category summary.
    Eval {
        #[arg(long, default_value = "tasks")]
        tasks: PathBuf,
        #[arg(long, value_enum, default_value = "demo")]
        llm: LlmArg,
        #[arg(long, value_enum, default_value = "local")]
        executor: ExecArg,
        /// Docker image for --executor docker.
        #[arg(long, default_value = "ctfagent-base:latest")]
        image: String,
        /// Model name for --llm anthropic (default: $CTFAGENT_MODEL or claude-sonnet-5-5).
        #[arg(long)]
        model: Option<String>,
        #[arg(long, default_value = "runs/latest")]
        out: PathBuf,
        #[arg(long, default_value_t = 25)]
        max_steps: usize,
        #[arg(long, default_value_t = 1.0)]
        max_cost: f64,
        #[arg(long, default_value_t = 600)]
        max_seconds: u64,
        /// USD per million input tokens (you supply prices; none are built in).
        #[arg(long, default_value_t = 0.0)]
        price_in: f64,
        /// USD per million output tokens.
        #[arg(long, default_value_t = 0.0)]
        price_out: f64,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Cmd::Eval {
            tasks,
            llm,
            executor,
            image,
            model,
            out,
            max_steps,
            max_cost,
            max_seconds,
            price_in,
            price_out,
        } => {
            let cfg = EvalConfig {
                executor: match executor {
                    ExecArg::Local => ExecKind::Local,
                    ExecArg::Docker => ExecKind::Docker(DockerConfig {
                        image,
                        ..Default::default()
                    }),
                },
                llm: match llm {
                    LlmArg::Demo => LlmKind::Demo,
                    LlmArg::Anthropic => LlmKind::Anthropic { model },
                },
                budget: Budget {
                    max_steps,
                    max_cost_usd: max_cost,
                    max_wall: Duration::from_secs(max_seconds),
                    ..Budget::default()
                },
                pricing: Pricing {
                    input_per_mtok: price_in,
                    output_per_mtok: price_out,
                },
                out_dir: out.clone(),
            };
            let loaded = load_tasks(&tasks)?;
            eprintln!("{} task(s) from {}", loaded.len(), tasks.display());
            let results = run_eval(&loaded, &cfg)?;
            println!("\n{}", summarize(&results));
            println!(
                "trajectories and results.jsonl written to {}",
                out.display()
            );
        }
    }
    Ok(())
}
