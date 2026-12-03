// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Samara endpoint agent.
//!
//! There is deliberately no local configuration surface: the agent is set up
//! once from an enrollment URL, and from then on all policy comes from the
//! backend. `status` is a read-only readout for end users and helpdesk.

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use samara_agent::{enroll, service, state, status};

#[derive(Parser)]
#[command(
    name = "samara-agent",
    version,
    about = "Samara endpoint EDR/DLP agent"
)]
struct Cli {
    /// Override the agent data directory (for development).
    #[arg(long, global = true, env = "SAMARA_DATA_DIR")]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// One-time setup from a deployment enrollment URL.
    Enroll {
        /// https://<host>[:port]/enroll/<token>?ca=sha256:<root-ca-hash>
        ///
        /// Prefer `-` (read from stdin) or SAMARA_ENROLL_URL: command-line
        /// arguments are visible to other local users while enrollment runs.
        #[arg(env = "SAMARA_ENROLL_URL", hide_env_values = true)]
        url: String,
    },
    /// Run the agent service in the foreground.
    Run,
    /// Show sync status and organization binding.
    Status,
    /// Scan a local file with the DLP engine (developer tool).
    Scan { path: PathBuf },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();
    let store = state::Store::new(cli.data_dir.unwrap_or_else(state::default_data_dir));

    match cli.command {
        Command::Enroll { url } => {
            let url = if url == "-" {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                line.trim().to_string()
            } else {
                url
            };
            enroll::enroll(&store, &url).await
        }
        Command::Run => service::run(store).await,
        Command::Status => status::print(&store),
        Command::Scan { path } => {
            let data =
                std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let detectors: Vec<_> = samara_dlp::DETECTORS.iter().collect();
            let matches = samara_dlp::scan(&data, &detectors);
            for m in &matches {
                println!("{:>8}  {:<16} {}", m.offset, m.detector, m.redacted);
            }
            println!("{} match(es)", matches.len());
            Ok(())
        }
    }
}
