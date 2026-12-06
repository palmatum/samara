// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Samara contributors
//! Samara endpoint agent library (the binary is a thin CLI over this).

pub mod browser;
pub mod collectors;
pub mod dlp;
pub mod enroll;
pub mod identity;
pub mod posture;
pub mod service;
pub mod state;
pub mod status;
pub mod transport;
#[cfg(windows)]
pub mod winfs;

/// Host facts reported at enrollment and on every heartbeat.
pub fn host_info() -> samara_proto::v1::HostInfo {
    samara_common::host_info(
        sysinfo::System::host_name().unwrap_or_default(),
        sysinfo::System::long_os_version().unwrap_or_default(),
    )
}
