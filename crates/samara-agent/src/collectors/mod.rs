// SPDX-License-Identifier: AGPL-3.0-or-later
//! Telemetry collectors.
//!
//! Each collector pushes [`Event`]s into a shared channel; the service batches
//! them up to the server. Which collectors run is decided by server policy.
//!
//! Native sensor roadmap (the portable poller below is a dev fallback only):
//!
//! | Capability       | Windows                                  | macOS                                         |
//! |------------------|------------------------------------------|-----------------------------------------------|
//! | Process exec     | ETW `Microsoft-Windows-Kernel-Process`   | Endpoint Security `ES_EVENT_TYPE_NOTIFY_EXEC` |
//! | File activity    | Filesystem minifilter driver             | Endpoint Security `NOTIFY_WRITE/RENAME/...`   |
//! | Block (DLP/EDR)  | Minifilter pre-op callbacks              | Endpoint Security `AUTH_OPEN` / `AUTH_EXEC`   |
//! | Network          | WFP callout driver                       | Network Extension (content filter)            |
//! | USB / removable  | `IOCTL` + minifilter on removable volumes| DiskArbitration + ES mount events             |
//!
//! macOS requires the `com.apple.developer.endpoint-security.client`
//! entitlement and a System Extension; Windows kernel components require an
//! EV-signed, Microsoft-attested driver.

pub mod process;

use samara_proto::v1::Event;
use tokio::sync::mpsc;

pub type EventSink = mpsc::Sender<Event>;
