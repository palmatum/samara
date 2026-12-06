// SPDX-License-Identifier: AGPL-3.0-or-later
//! `samara-browser-host`: the browser extension's native messaging host.
//!
//! The browser starts it as the signed-in user, with the calling
//! extension's origin as its argument, and talks to it on stdin and stdout.
//! It reads the files the agent service writes and answers, and hands
//! content uploaded or pasted to the service's local endpoint (only after
//! checking it is the service's). It writes no files and has no network
//! access. See `samara_agent::browser`.
//!
//! The user who runs it is the one a compliance rule is about, so nothing
//! they control picks the files it reads: the data directory is the
//! platform's fixed one (no `--data-dir`, no `SAMARA_DATA_DIR`; on Windows
//! `ProgramData` on the system drive, not `%ProgramData%`), and the files must be the
//! service's (see `check_display_source`). Nothing goes
//! to stdout but replies; errors go to stderr, which the browser logs.

use samara_agent::{browser, state};

/// The account the agent service runs as: root (unused on Windows, where
/// the files must be SYSTEM's, Administrators' or TrustedInstaller's).
const SERVICE_UID: u32 = 0;

fn main() {
    let store = state::Store::new(state::default_data_dir());
    #[cfg(unix)]
    let socket = store.path(browser::inbox::SOCKET);
    let submit = |msg: &[u8]| {
        #[cfg(unix)]
        return browser::inbox::submit_socket(&socket, SERVICE_UID, msg);
        #[cfg(windows)]
        return browser::inbox::submit_pipe(msg);
    };
    let r = browser::serve(
        &store,
        SERVICE_UID,
        samara_common::now_ms,
        submit,
        std::io::stdin().lock(),
        std::io::stdout().lock(),
    );
    if let Err(e) = r {
        eprintln!("samara-browser-host: {e:#}");
        std::process::exit(1);
    }
}
