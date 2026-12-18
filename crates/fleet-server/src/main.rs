use anyhow::{Context, Result};
use clap::Parser;
use fleet_server::config::{DEFAULT_CONFIG_PATH, ServerConfig, Settings};
use fleet_server::store::Store;
use fleet_server::{AppState, app, spawn_background};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "fleet-server", version, about = "Fleet manager control plane")]
struct Cli {
    /// Path to the server configuration file.
    #[arg(short, long, env = "FLEET_SERVER_CONFIG", default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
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
    let cfg = ServerConfig::load(&cli.config)?;
    let settings = Settings::from_config(&cfg)?;
    let store = Store::open(&cfg.database)
        .await
        .with_context(|| format!("opening database {}", cfg.database))?;
    let state = AppState::init(store, settings).await?;

    spawn_background(state.clone());

    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("binding {}", cfg.listen))?;
    tracing::info!(listen = %cfg.listen, database = %cfg.database, "fleet-server started");
    axum::serve(listener, app(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("fleet-server stopped");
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
