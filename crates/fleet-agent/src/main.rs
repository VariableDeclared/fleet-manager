use anyhow::Result;
use clap::{Parser, Subcommand};
use fleet_agent::agent::Agent;
use fleet_agent::client::ServerClient;
use fleet_agent::config::{AgentConfig, DEFAULT_CONFIG_PATH};
use fleet_agent::exec::{CommandRunner, DryRunRunner, SystemRunner};
use fleet_agent::facts::SystemProbe;
use fleet_agent::jobs::JobExecutor;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "fleet-agent", version, about = "Fleet manager agent")]
struct Cli {
    /// Path to the agent configuration file.
    #[arg(short, long, env = "FLEET_AGENT_CONFIG", default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the agent (default).
    Run,
    /// Print the facts and metrics this host would report, as JSON, then exit.
    Facts,
    /// Run every configured check once and print the results, as JSON, then exit.
    /// Exits non-zero if any check is not OK.
    Checks,
}

#[tokio::main]
async fn main() -> Result<()> {
    // Logs go to stderr so stdout stays clean for command output (e.g. `fleet-agent facts`).
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Run) {
        Command::Run => run(&cli.config).await,
        Command::Facts => print_facts(&cli.config),
        Command::Checks => run_checks(&cli.config).await,
    }
}

async fn run(config: &std::path::Path) -> Result<()> {
    let cfg = AgentConfig::load(config)?;
    let runner: Arc<dyn CommandRunner> = if cfg.dry_run {
        Arc::new(DryRunRunner)
    } else {
        Arc::new(SystemRunner)
    };
    let client = ServerClient::new(&cfg)?;
    let probe = SystemProbe::default();
    let os = probe.os_info();
    tracing::info!(os = %os.pretty_name, support = ?os.support_level(), "detected operating system");
    let executor = JobExecutor::new(runner, os);
    let agent = Agent::new(cfg, probe, client, executor)?;
    agent.run(shutdown_signal()).await
}

/// Works without a config file so it can be used to debug a host before enrolment.
fn print_facts(config: &std::path::Path) -> Result<()> {
    let cfg = config
        .exists()
        .then(|| AgentConfig::load(config))
        .transpose()?;
    let probe = SystemProbe::default();
    let labels = cfg.as_ref().map(|c| c.labels.clone()).unwrap_or_default();
    let host_id = match cfg.as_ref().and_then(|c| c.host_id.clone()) {
        Some(id) => Ok(id),
        None => probe.machine_id().map_err(|e| e.to_string()),
    };
    let facts = probe.facts(&labels)?;
    let metrics = probe.metrics(facts.os.family);
    let out = serde_json::json!({
        "host_id": host_id.unwrap_or_else(|e| format!("<unavailable: {e}>")),
        "support_level": facts.os.support_level(),
        "effective_labels": facts.effective_labels(),
        "facts": facts,
        "metrics": metrics,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

async fn run_checks(config: &std::path::Path) -> Result<()> {
    let cfg = AgentConfig::load(config)?;
    if cfg.checks.is_empty() {
        anyhow::bail!("no [[checks]] in {}", config.display());
    }
    let runner = fleet_agent::checks::CheckRunner::new(cfg.checks, Arc::new(SystemRunner));
    let results = runner.run_all_once().await;
    println!("{}", serde_json::to_string_pretty(&results)?);
    let bad = results
        .iter()
        .filter(|r| r.status != fleet_common::check::CheckStatus::Ok)
        .count();
    if bad > 0 {
        anyhow::bail!("{bad} of {} check(s) not OK", results.len());
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
}
