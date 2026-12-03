// SPDX-License-Identifier: AGPL-3.0-or-later
//! Hardened execution of OS inspection tools.
//!
//! The agent runs privileged, so spawning processes is a local attack
//! surface (boundary B6). Rules enforced here:
//!
//! * **Absolute paths only.** No `PATH` lookup, so no binary planting.
//! * **No shell.** Fixed argument vectors, never built from external input.
//! * stdin is closed. The environment is cleared and replaced with a
//!   minimal fixed one (on Unix the locale is pinned to `C` so output is
//!   parseable).
//! * **Timeout** with kill-on-drop, so a hung tool cannot stall the agent.
//! * At most [`MAX_OUTPUT`] bytes per stream are held in memory.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};

pub const MAX_OUTPUT: usize = 1 << 20;

/// Captured output of a finished command. A non-zero exit status is *not* an
/// error: several macOS tools signal "disabled" through their exit code, so
/// callers parse the text either way.
#[derive(Debug)]
pub struct Output {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {}

pub async fn run(program: &Path, args: &[&str], timeout: Duration) -> Result<Output> {
    ensure!(
        program.is_absolute(),
        "refusing to run non-absolute program path {}",
        program.display()
    );
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();
    #[cfg(unix)]
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("LANG", "C");
    #[cfg(windows)]
    {
        // A minimal, explicit environment: nothing inherited from the
        // service (e.g. COR_PROFILER, a widened PSModulePath) reaches the tool.
        let root = windows_root();
        let sys32 = root.join("System32");
        let ps = sys32.join(r"WindowsPowerShell\v1.0");
        cmd.env("SystemRoot", &root)
            .env("windir", &root)
            .env(
                "SystemDrive",
                root.components()
                    .next()
                    .map_or(root.as_os_str(), |c| c.as_os_str()),
            )
            .env("ComSpec", sys32.join("cmd.exe"))
            .env("PATH", std::env::join_paths([&sys32, &ps])?)
            .env("PSModulePath", ps.join("Modules"))
            .env("TEMP", root.join("Temp"))
            .env("TMP", root.join("Temp"))
            .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("starting {}", program.display()))?;
    let stdout = child.stdout.take().context("stdout not captured")?;
    let stderr = child.stderr.take().context("stderr not captured")?;
    // On timeout the future (and the child it owns) is dropped, and
    // kill_on_drop terminates the process.
    let work = async {
        let (out, err, status) =
            tokio::join!(read_capped(stdout), read_capped(stderr), child.wait());
        anyhow::Ok((out?, err?, status?))
    };
    let (stdout, stderr, status) = tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| anyhow!("{} timed out after {timeout:?}", program.display()))??;
    Ok(Output {
        success: status.success(),
        stdout,
        stderr,
    })
}

/// Keep at most [`MAX_OUTPUT`] bytes in memory; discard the rest (still
/// draining the pipe so the child can't block on a full buffer).
async fn read_capped(mut pipe: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    (&mut pipe)
        .take(MAX_OUTPUT as u64)
        .read_to_end(&mut buf)
        .await?;
    tokio::io::copy(&mut pipe, &mut tokio::io::sink()).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// `%SystemRoot%`, validated as absolute; only an administrator can change
/// a service's environment, and administrators are outside B6.
#[cfg(windows)]
pub fn windows_root() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh() -> &'static Path {
        Path::new("/bin/sh")
    }

    #[tokio::test]
    async fn rejects_relative_paths() {
        let err = run(Path::new("sh"), &["-c", "true"], Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("non-absolute"));
    }

    #[tokio::test]
    async fn captures_output_and_exit_status() {
        let out = run(
            sh(),
            &["-c", "echo hi; echo err >&2; exit 3"],
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!out.success);
        assert_eq!(out.stdout.trim(), "hi");
        assert_eq!(out.stderr.trim(), "err");
    }

    #[tokio::test]
    async fn environment_is_cleared_and_locale_pinned() {
        let out = run(sh(), &["-c", "env"], Duration::from_secs(5))
            .await
            .unwrap();
        let vars: Vec<&str> = out
            .stdout
            .lines()
            .filter_map(|l| l.split('=').next())
            .collect();
        assert!(vars.contains(&"LC_ALL"));
        assert!(
            !vars.contains(&"HOME"),
            "inherited environment leaked: {vars:?}"
        );
    }

    #[tokio::test]
    async fn hung_tools_time_out() {
        let started = std::time::Instant::now();
        let err = run(sh(), &["-c", "sleep 30"], Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn output_is_capped() {
        let script = format!("head -c {} /dev/zero", MAX_OUTPUT * 2);
        let out = run(sh(), &["-c", &script], Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(out.stdout.len(), MAX_OUTPUT);
    }
}
