// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Samara server: agent coordination, configuration, and alert intake.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use samara_server::{pki, store};

#[derive(Parser)]
#[command(name = "samara-server", version, about = "Samara backend")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a development PKI (root, intermediate, server cert).
    InitPki {
        #[arg(long, default_value = "pki")]
        dir: PathBuf,
        /// DNS name(s) agents use to reach the server. Repeatable.
        #[arg(long = "hostname", required = true)]
        hostnames: Vec<String>,
    },
    /// Generate an admin API token and print it with its config hash.
    AdminToken,
    /// Run the server.
    Serve {
        #[arg(
            long,
            short,
            default_value = "samara-server.toml",
            env = "SAMARA_CONFIG"
        )]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    match Cli::parse().command {
        Command::InitPki { dir, hostnames } => {
            let pin = pki::init_dev(&dir, &hostnames)?;
            println!("PKI written to {}", dir.display());
            println!("Root CA pin: {pin}");
            println!();
            println!(
                "WARNING: {}/root.key.pem is the root of trust for every agent.",
                dir.display()
            );
            println!("For production, move it offline (HSM / air-gapped) and delete it here.");
            Ok(())
        }
        Command::AdminToken => {
            let token = store::random_secret();
            println!("token:  {token}");
            println!("sha256: {}", hex::encode(store::token_hash(&token)));
            println!();
            println!("Put only the sha256 value in admin_token_sha256; keep the token secret.");
            Ok(())
        }
        Command::Serve { config } => {
            samara_server::serve(&samara_common::load_toml(&config)?).await
        }
    }
}
