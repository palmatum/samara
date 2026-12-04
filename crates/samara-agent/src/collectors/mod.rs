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
//! | Sign-ins         | Security event log via `wevtutil` ✔     | ES session/SSH/sudo/su/auth via `eslogger` ✔  |
//! | File activity    | Filesystem minifilter driver             | Endpoint Security `NOTIFY_WRITE/RENAME/...`   |
//! | Block (DLP/EDR)  | Minifilter pre-op callbacks              | Endpoint Security `AUTH_OPEN` / `AUTH_EXEC`   |
//! | Network          | WFP callout driver                       | Network Extension (content filter)            |
//! | USB / removable  | DLP file watch on removable drives ✔    | DLP file watch on external volumes ✔         |
//!
//! Beyond observing process starts, macOS needs the
//! `com.apple.developer.endpoint-security.client` entitlement and a System
//! Extension; Windows kernel components need an EV-signed,
//! Microsoft-attested driver.

pub mod eslogger;
#[cfg(windows)]
pub mod etw;
pub mod process;
pub mod seclog;
pub mod sensor;
pub mod wintext;

use samara_proto::v1::{Event, event};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

/// Room for sign-in events, kept apart from process starts.
pub const SIGN_IN_CAPACITY: usize = 1_000;
/// Room for DLP findings, kept apart from both.
pub const DLP_CAPACITY: usize = 1_000;

/// Where collectors put events. Sign-ins and DLP findings have lanes of
/// their own, so a user starting processes in a loop can fill the process
/// lane but can't crowd out the failed sign-ins or the file copies it
/// might be hiding, and a user writing files in a loop can't crowd out
/// sign-ins (boundary B6).
#[derive(Clone, Debug)]
pub struct EventSink {
    events: mpsc::Sender<Event>,
    sign_ins: mpsc::Sender<Event>,
    dlp: mpsc::Sender<Event>,
}

/// The uploader's end of an [`EventSink`].
#[derive(Debug)]
pub struct EventQueue {
    events: mpsc::Receiver<Event>,
    sign_ins: mpsc::Receiver<Event>,
    dlp: mpsc::Receiver<Event>,
}

/// A sink and queue with room for `capacity` events besides sign-ins.
pub fn queue(capacity: usize) -> (EventSink, EventQueue) {
    let (events, events_rx) = mpsc::channel(capacity);
    let (sign_ins, sign_ins_rx) = mpsc::channel(SIGN_IN_CAPACITY);
    let (dlp, dlp_rx) = mpsc::channel(DLP_CAPACITY);
    (
        EventSink {
            events,
            sign_ins,
            dlp,
        },
        EventQueue {
            events: events_rx,
            sign_ins: sign_ins_rx,
            dlp: dlp_rx,
        },
    )
}

/// Why an event wasn't queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Its lane is full: the event is dropped.
    Full,
    /// The agent is shutting down.
    Closed,
}

impl EventSink {
    fn lane(&self, ev: &Event) -> &mpsc::Sender<Event> {
        match ev.kind {
            Some(event::Kind::Session(_)) => &self.sign_ins,
            Some(event::Kind::DlpViolation(_)) => &self.dlp,
            _ => &self.events,
        }
    }

    pub fn try_send(&self, ev: Event) -> Result<(), Refused> {
        self.lane(&ev).try_send(ev).map_err(|e| match e {
            TrySendError::Full(_) => Refused::Full,
            TrySendError::Closed(_) => Refused::Closed,
        })
    }

    /// Wait for room; `Err` once the agent is shutting down.
    pub async fn send(&self, ev: Event) -> Result<(), Refused> {
        self.lane(&ev).send(ev).await.map_err(|_| Refused::Closed)
    }

    pub fn is_closed(&self) -> bool {
        self.events.is_closed()
    }
}

impl EventQueue {
    /// The next queued event: sign-ins, then DLP findings, then the rest.
    pub fn try_recv(&mut self) -> Option<Event> {
        self.sign_ins
            .try_recv()
            .or_else(|_| self.dlp.try_recv())
            .or_else(|_| self.events.try_recv())
            .ok()
    }

    /// Wait for the next event, in the same order; `None` once every sink
    /// is gone.
    pub async fn recv(&mut self) -> Option<Event> {
        tokio::select! {
            biased;
            Some(ev) = self.sign_ins.recv() => Some(ev),
            Some(ev) = self.dlp.recv() => Some(ev),
            ev = self.events.recv() => ev,
        }
    }

    /// Queued events besides sign-ins.
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Queued sign-ins.
    pub fn sign_ins(&self) -> usize {
        self.sign_ins.len()
    }

    /// Queued DLP findings.
    pub fn dlp(&self) -> usize {
        self.dlp.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty() && self.sign_ins.is_empty() && self.dlp.is_empty()
    }

    pub fn close(&mut self) {
        self.events.close();
        self.sign_ins.close();
        self.dlp.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use samara_proto::v1::SessionEvent;

    fn session() -> Event {
        Event {
            kind: Some(event::Kind::Session(SessionEvent::default())),
            ..Default::default()
        }
    }

    #[test]
    fn dlp_findings_have_their_own_lane() {
        let dlp = || Event {
            kind: Some(event::Kind::DlpViolation(Default::default())),
            ..Default::default()
        };
        let (tx, mut rx) = queue(10);
        while tx.try_send(Event::default()).is_ok() {}
        while tx.try_send(session()).is_ok() {}
        // Processes and sign-ins are full; findings still fit.
        for _ in 0..DLP_CAPACITY {
            tx.try_send(dlp()).unwrap();
        }
        assert_eq!(tx.try_send(dlp()), Err(Refused::Full));
        assert_eq!(rx.dlp(), DLP_CAPACITY);
        // And a flood of findings doesn't take the sign-ins' room.
        let (tx, mut rx2) = queue(10);
        while tx.try_send(dlp()).is_ok() {}
        tx.try_send(session()).unwrap();
        assert!(matches!(
            rx2.try_recv().unwrap().kind,
            Some(event::Kind::Session(_))
        ));
        // Sign-ins go up first, then findings, then the rest.
        for _ in 0..SIGN_IN_CAPACITY {
            assert!(matches!(
                rx.try_recv().unwrap().kind,
                Some(event::Kind::Session(_))
            ));
        }
        assert!(matches!(
            rx.try_recv().unwrap().kind,
            Some(event::Kind::DlpViolation(_))
        ));
    }

    #[test]
    fn a_process_flood_cannot_crowd_out_sign_ins() {
        let (tx, mut rx) = queue(10);
        for _ in 0..10 {
            tx.try_send(Event::default()).unwrap();
        }
        assert_eq!(tx.try_send(Event::default()), Err(Refused::Full));
        // The process lane is full; sign-ins still fit, and go first.
        for _ in 0..SIGN_IN_CAPACITY {
            tx.try_send(session()).unwrap();
        }
        assert_eq!(tx.try_send(session()), Err(Refused::Full));
        assert_eq!((rx.len(), rx.sign_ins()), (10, SIGN_IN_CAPACITY));
        for _ in 0..SIGN_IN_CAPACITY {
            assert!(matches!(
                rx.try_recv().unwrap().kind,
                Some(event::Kind::Session(_))
            ));
        }
        assert_eq!(rx.try_recv().unwrap().kind, None);
        rx.close();
        assert!(tx.is_closed());
        assert_eq!(tx.try_send(session()), Err(Refused::Closed));
    }
}
