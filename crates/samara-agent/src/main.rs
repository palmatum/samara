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
            use std::io::Read;
            // Larger files are scanned in part, and said so.
            const MAX_FILE: u64 = 256 << 20;
            let mut data = vec![];
            std::fs::File::open(&path)
                .and_then(|f| f.take(MAX_FILE + 1).read_to_end(&mut data))
                .with_context(|| format!("reading {}", path.display()))?;
            let cut = data.len() as u64 > MAX_FILE;
            data.truncate(MAX_FILE as usize);
            let x = samara_dlp::extract::text(&data, samara_dlp::extract::Limits::default());
            let findings = samara_dlp::Engine::all().scan(&x.text);
            println!(
                "{:?}, {} bytes of text{}{}",
                x.kind,
                x.text.len(),
                if cut || x.truncated {
                    ", cut off at a limit"
                } else {
                    ""
                },
                if x.skipped > 0 {
                    format!(", {} part(s) unreadable", x.skipped)
                } else {
                    String::new()
                },
            );
            for f in &findings {
                println!("{:<24} {:<9} {:>6}", f.detector, f.category.id(), f.count);
                for s in &f.samples {
                    println!("    {s}");
                }
            }
            println!("{} classifier(s) matched", findings.len());
            Ok(())
        }
    }
}
