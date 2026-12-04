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
    /// Replace the server's TLS certificate, keeping the root and
    /// intermediate: enrolled agents and enrollment pins keep working.
    /// List every name agents use, old and new. Restart the server after.
    ReissueServerCert {
        #[arg(long, default_value = "pki")]
        dir: PathBuf,
        /// DNS name or IP address agents connect to. Repeatable.
        #[arg(long = "hostname", required = true)]
        hostnames: Vec<String>,
        /// A name the current certificate has that agents no longer use.
        /// Agents enrolled with it are cut off. Repeatable.
        #[arg(long = "drop-name")]
        drop: Vec<String>,
    },
    /// Generate an admin API token and print it with its config hash.
    AdminToken,
    /// Check the audit log's hash chain and print its head (compare it with
    /// the latest `audit: recorded` hash in the server log). Exits non-zero
    /// if the chain is broken.
    VerifyAudit {
        #[arg(
            long,
            short,
            default_value = "samara-server.toml",
            env = "SAMARA_CONFIG"
        )]
        config: PathBuf,
    },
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
        Command::ReissueServerCert {
            dir,
            hostnames,
            drop,
        } => {
            let until = pki::reissue_server(&dir, &hostnames, &drop)?;
            println!(
                "Server certificate for {} written to {}",
                hostnames.join(", "),
                dir.display()
            );
            println!("Valid until {until}. Restart samara-server to use it.");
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
        Command::VerifyAudit { config } => {
            let cfg: samara_server::Config = samara_common::load_toml(&config)?;
            match store::Store::open(&cfg.database)?.verify_audit()? {
                store::AuditCheck::Intact { entries, head } => {
                    println!("audit log intact: {entries} entries, head {head}");
                    Ok(())
                }
                store::AuditCheck::Broken { seq } => {
                    anyhow::bail!("audit log BROKEN at entry {seq}: it was changed or truncated")
                }
            }
        }
        Command::Serve { config } => {
            samara_server::serve(&samara_common::load_toml(&config)?).await
        }
    }
}
