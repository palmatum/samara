// SPDX-License-Identifier: AGPL-3.0-or-later
//! `samara-tray`: a read-only status indicator in the macOS menu bar and the
//! Windows notification area.
//!
//! It runs unprivileged in the user's session, polls the status files the
//! agent service writes (the same ones `samara-agent status` reads), and
//! shows them. It has no network access, no IPC with the service, writes
//! nothing, and offers no actions: endpoints have no local configuration.
//! On macOS it is an accessory app (no Dock icon, not in the app switcher);
//! on Windows it has no console and no taskbar button.

// No console window on Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod view;

#[cfg(any(windows, target_os = "macos"))]
mod app;

/// How often the status files are re-read.
pub const POLL_SECS: u64 = 5;

/// The account the agent service runs as: root (unused on Windows, where
/// the files must be SYSTEM's, Administrators' or TrustedInstaller's).
const SERVICE_UID: u32 = 0;

/// Current view, from the agent's status files. Files not demonstrably
/// written by the service are not shown (see `check_display_source`).
pub fn current(store: &samara_agent::state::Store) -> view::View {
    let r = store
        .check_display_source(SERVICE_UID)
        .and_then(|installed| {
            installed
                .then(|| samara_agent::status::readout(store, samara_common::now_ms()))
                .transpose()
        });
    match r {
        Ok(Some(r)) => view::view(&r),
        Ok(None) => view::unavailable("The Samara agent is not installed"),
        Err(e) => view::unavailable(&format!("{e:#}")),
    }
}

/// `--print`: write what the tray would show to stdout and exit (support
/// and testing; the same data as `samara-agent status`).
fn print() {
    let store = samara_agent::state::Store::new(samara_agent::state::default_data_dir());
    let v = current(&store);
    println!("[{:?}] {}", v.health, v.tooltip);
    for line in &v.lines {
        match line {
            view::Line::Text(t) => println!("  {t}"),
            view::Line::Separator => println!("  ---"),
        }
    }
}

fn main() -> anyhow::Result<()> {
    if std::env::args_os().nth(1).is_some_and(|a| a == "--print") {
        print();
        return Ok(());
    }
    #[cfg(any(windows, target_os = "macos"))]
    return app::run();
    #[cfg(not(any(windows, target_os = "macos")))]
    anyhow::bail!("the tray is only available on macOS and Windows; use `samara-agent status`")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Status files a non-root user planted (e.g. by pre-creating the data
    /// directory) must not be shown as the agent's status.
    #[cfg(unix)]
    #[test]
    fn status_not_written_by_the_service_is_not_shown() {
        use samara_agent::state::{Enrollment, Status, Store};
        let dir = std::env::temp_dir().join(format!("samara-tray-fake-{}", std::process::id()));
        let store = Store::new(dir.clone());
        store.ensure_dir().unwrap();
        store
            .save_enrollment(&Enrollment {
                agent_id: "fake".into(),
                organization_id: "o".into(),
                organization_name: "Fake Org".into(),
                server_addr: "x:1".into(),
                server_name: "x".into(),
                enrolled_at_ms: 0,
            })
            .unwrap();
        store.save_status(&Status::default()).unwrap();
        let v = current(&store);
        let shown = format!("{v:?}");
        let ours = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
        if ours == SERVICE_UID {
            return; // running as root: the files really are the service's
        }
        assert_eq!(v.health, samara_agent::status::Health::Inactive);
        assert!(!shown.contains("Fake Org"), "{shown}");
        assert!(shown.contains("untrusted"), "{shown}");
    }

    #[test]
    fn missing_agent_is_shown_not_fatal() {
        let dir = std::env::temp_dir().join(format!("samara-tray-{}", std::process::id()));
        let v = current(&samara_agent::state::Store::new(dir));
        assert_eq!(v.health, samara_agent::status::Health::Inactive);
    }
}
