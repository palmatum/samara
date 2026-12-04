// SPDX-License-Identifier: AGPL-3.0-or-later
//! Telemetry collectors.
//!
//! Each collector pushes [`Event`]s into a shared channel; the service batches
//! them up to the server. Which collectors run is decided by server policy.
//!
//! Process starts come from [`sensor`]: the native source below where it
//! can run (user mode, no entitlement or driver needed), else polling.
//!
//! Native sensor roadmap:
//!
//! | Capability       | Windows                                  | macOS                                         |
//! |------------------|------------------------------------------|-----------------------------------------------|
//! | Process exec     | ETW kernel process events ✔             | Endpoint Security exec via `eslogger` ✔       |
//! | Sign-ins         | Security event log (planned)             | ES session/SSH/sudo/su/auth via `eslogger` ✔  |
//! | File activity    | Filesystem minifilter driver             | Endpoint Security `NOTIFY_WRITE/RENAME/...`   |
//! | Block (DLP/EDR)  | Minifilter pre-op callbacks              | Endpoint Security `AUTH_OPEN` / `AUTH_EXEC`   |
//! | Network          | WFP callout driver                       | Network Extension (content filter)            |
//! | USB / removable  | `IOCTL` + minifilter on removable volumes| DiskArbitration + ES mount events             |
//!
//! Beyond observing process starts, macOS needs the
//! `com.apple.developer.endpoint-security.client` entitlement and a System
//! Extension; Windows kernel components need an EV-signed,
//! Microsoft-attested driver.

pub mod eslogger;
#[cfg(windows)]
pub mod etw;
pub mod process;
pub mod sensor;
pub mod wintext;

use samara_proto::v1::Event;
use tokio::sync::mpsc;

pub type EventSink = mpsc::Sender<Event>;
