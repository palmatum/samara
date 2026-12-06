// SPDX-License-Identifier: AGPL-3.0-or-later
//! The long-running agent service: sync with the server, rotate credentials,
//! apply policy, and ship telemetry.

use std::time::Duration;

use anyhow::{Context, Result};
use samara_proto::v1::agent_service_client::AgentServiceClient;
use samara_proto::v1::{
    Event, GetPolicyRequest, HeartbeatRequest, Policy, RenewCertificateRequest,
};
use std::sync::Arc;

use tokio::sync::watch;
use tonic::transport::Channel;
use tracing::{info, warn};

use crate::browser::manage;
use crate::collectors;
use crate::dlp;
use crate::identity;
use crate::posture;
use crate::state::{self, Status, Store};
use crate::transport::{self, ServerTarget};

const DEFAULT_HEARTBEAT_SECS: u32 = 60;
const MAX_BATCH: usize = 1_000;
const QUEUE_CAPACITY: usize = 10_000;

pub async fn run(store: Store) -> Result<()> {
    // Before anything in it is read: refuses a directory someone else
    // made, and on Windows puts the owner and DACL right (B6).
    store.ensure_dir()?;
    let enrollment = store
        .enrollment()?
        .context("agent is not enrolled; run `samara-agent enroll <url>` first")?;
    let target = ServerTarget {
        addr: enrollment.server_addr.clone(),
        server_name: enrollment.server_name.clone(),
    };
    info!(agent_id = %enrollment.agent_id, org = %enrollment.organization_name, "starting");

    let (tx, mut rx) = collectors::queue(QUEUE_CAPACITY);
    // TODO: start/stop collectors according to `Policy.collectors`.
    let sensor_status = collectors::sensor::SensorStatus::default();
    tokio::spawn(collectors::sensor::run(tx.clone(), sensor_status.clone()));
    // On macOS sign-ins come from the process sensor's eslogger.
    #[cfg(windows)]
    tokio::spawn(collectors::seclog::run(tx.clone(), sensor_status.clone()));
    // DLP watches removable drives, cloud-sync folders, the print spool
    // and mail clients' sent folders once a policy rule covers their
    // channel.
    let (scanner, scanner_rx) = watch::channel(Arc::new(dlp::Scanner::default()));
    tokio::spawn(dlp::watch::run(
        tx.clone(),
        scanner_rx.clone(),
        (
            (
                dlp::watch::Removable::default(),
                dlp::watch::CloudSync::default(),
            ),
            (dlp::watch::Print, dlp::watch::SentMail::default()),
        ),
    ));
    // Uploads and pastes the browser extension reports, through
    // samara-browser-host.
    #[cfg(target_os = "macos")]
    {
        let (sink, scanner) = (tx.clone(), scanner_rx.clone());
        let path = store.path(crate::browser::inbox::SOCKET);
        tokio::spawn(async move {
            // Retried: something in the way now may be gone later.
            loop {
                if let Err(e) = crate::browser::inbox::run_socket(
                    path.clone(),
                    0,
                    sink.clone(),
                    scanner.clone(),
                )
                .await
                {
                    warn!("browser DLP endpoint stopped: {e:#}");
                }
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });
    }
    #[cfg(windows)]
    {
        let (sink, scanner) = (tx.clone(), scanner_rx.clone());
        tokio::spawn(async move {
            // The name may be held by another process for a while (the
            // hosts refuse a pipe SYSTEM doesn't own); try again.
            loop {
                if let Err(e) = crate::browser::inbox::run_pipe(sink.clone(), scanner.clone()).await
                {
                    warn!("browser DLP endpoint stopped: {e:#}");
                }
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });
    }
    let (posture_interval, posture_interval_rx) = watch::channel(0u32);
    let outbox = posture::Outbox::default();
    let browser_health = manage::Health::default();
    tokio::spawn(posture::run(
        outbox.clone(),
        store.clone(),
        posture_interval_rx,
        browser_health.clone(),
    ));
    // Browser management follows the last policy actually received; until
    // then the setting from before a restart stands.
    let (managed, managed_rx) = watch::channel(None::<manage::Managed>);
    #[cfg(windows)]
    tokio::spawn(manage::run(
        manage::Registry::system(store.clone()),
        managed_rx,
        browser_health,
    ));
    #[cfg(target_os = "macos")]
    tokio::spawn(manage::run(
        manage::ManagedPrefs::system(store.clone()),
        managed_rx,
        browser_health,
    ));
    #[cfg(not(any(windows, target_os = "macos")))]
    drop((managed_rx, browser_health));

    let mut status = store.status()?;
    let mut policy = Policy::default();
    let mut client: Option<AgentServiceClient<Channel>> = None;
    // The policy version whose URL rules are on disk. Until the first sync
    // the file keeps the last rules received, so the extension still has
    // them while the server can't be reached.
    let mut browser_saved = 0;
    // The policy version the DLP scanner has.
    let mut scanner_version = 0;

    loop {
        status.last_attempt_ms = Some(samara_common::now_ms());
        let result = async {
            if client.is_none() {
                // Re-read every time: roots and identity may have been rotated.
                let roots = store.read_file(state::CA_FILE)?;
                let identity = store.read_file(state::IDENTITY_FILE)?;
                client = Some(transport::connect_anchored(&target, &roots, &identity).await?);
            }
            let c = client.as_mut().expect("connected above");
            let rotated = sync_once(&store, c, &mut policy, &mut rx, &outbox, &mut status).await?;
            if rotated {
                client = None; // reconnect with the new identity
            }
            anyhow::Ok(())
        }
        .await;
        // Apply a new policy even when a later step of the sync failed (a
        // posture upload, say): it was received, and the next sync won't
        // fetch it again.
        if scanner_version != policy.version {
            scanner.send_replace(Arc::new(dlp::Scanner::new(&policy)));
            scanner_version = policy.version;
        }
        save_browser_rules(&store, &policy, &mut browser_saved);
        if policy.version != 0 {
            let m = manage::Managed::from_policy(&policy);
            managed.send_if_modified(|v| {
                let changed = v.as_ref() != Some(&m);
                *v = Some(m);
                changed
            });
        }
        posture_interval.send_if_modified(|v| {
            let changed = *v != policy.posture_interval_secs;
            *v = policy.posture_interval_secs;
            changed
        });

        match result {
            Ok(()) => {
                status.last_sync_ms = status.last_attempt_ms;
                status.last_error = None;
            }
            Err(e) => {
                warn!("sync failed: {e:#}");
                status.last_error = Some(format!("{e:#}"));
                client = None;
            }
        }
        let sensor = sensor_status.get();
        status.sensor = (!sensor.is_empty()).then_some(sensor);
        if let Err(e) = store.save_status(&status) {
            warn!("could not write status: {e:#}");
        }
        let secs = match status.heartbeat_secs {
            0 => DEFAULT_HEARTBEAT_SECS,
            s => s,
        };
        // Sync early when a fresh posture report is waiting or the event
        // queue is filling up. After a failed sync keep the normal back-off
        // so a broken server isn't hammered.
        if status.last_error.is_none() {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(secs.into())) => {}
                _ = outbox.ready() => {}
                _ = filling(&rx) => {}
            }
        } else {
            tokio::time::sleep(Duration::from_secs(secs.into())).await;
        }
    }
}

/// Resolves once the event queue is at least half full.
async fn filling(rx: &collectors::EventQueue) {
    while rx.len() < QUEUE_CAPACITY / 2
        && rx.sign_ins() < collectors::SIGN_IN_CAPACITY / 2
        && rx.dlp() < collectors::DLP_CAPACITY / 2
    {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Empty the queue, a batch per request, so a busy machine (or a user
/// starting processes in a loop) can't outpace uploads. Bounded at one
/// queue's worth, so a flood can't keep a sync going forever.
async fn upload_queued(
    rx: &mut collectors::EventQueue,
    mut upload: impl AsyncFnMut(Vec<Event>) -> Result<()>,
) -> Result<()> {
    for _ in 0..(QUEUE_CAPACITY + collectors::SIGN_IN_CAPACITY + collectors::DLP_CAPACITY)
        .div_ceil(MAX_BATCH)
    {
        let mut batch = Vec::new();
        while batch.len() < MAX_BATCH {
            match rx.try_recv() {
                Some(ev) => batch.push(ev),
                None => break,
            }
        }
        let n = batch.len();
        if n == 0 {
            break;
        }
        upload(batch).await?;
        info!(events = n, "uploaded events");
    }
    Ok(())
}

/// Write the policy's URL rules for the browser extension when they're
/// from a policy not yet written, and try again next time if it fails.
fn save_browser_rules(store: &Store, policy: &Policy, saved: &mut u64) {
    if *saved == policy.version {
        return;
    }
    match store.save_browser_rules(&crate::browser::BrowserRules::from_policy(policy)) {
        Ok(()) => *saved = policy.version,
        Err(e) => warn!("could not write the browser rules: {e:#}"),
    }
}

/// One round-trip with the server. Returns true if the identity was rotated.
async fn sync_once(
    store: &Store,
    client: &mut AgentServiceClient<Channel>,
    policy: &mut Policy,
    rx: &mut collectors::EventQueue,
    outbox: &posture::Outbox,
    status: &mut Status,
) -> Result<bool> {
    let hb = client
        .heartbeat(HeartbeatRequest {
            host: Some(crate::host_info()),
            policy_version: policy.version,
        })
        .await?
        .into_inner();
    status.heartbeat_secs = hb.next_heartbeat_secs;
    if let Some(org) = hb.organization {
        status.organization_name = Some(org.name);
    }
    status.compliance = hb.compliance.map(state::Compliance::from);
    // TODO: when hb.trust_bundle_version changes, GetTrustBundle, verify its
    // signature against a currently-trusted root, then replace CA_FILE.

    if hb.latest_policy_version != policy.version {
        *policy = client
            .get_policy(GetPolicyRequest {
                current_version: policy.version,
            })
            .await?
            .into_inner();
        status.policy_version = policy.version;
        info!(
            version = policy.version,
            rules = policy.dlp_rules.len(),
            "applied policy"
        );
    }

    // Posture goes on its own stream so a problem with other telemetry can't
    // drop it, and stays in the outbox until the server has accepted it.
    if let Some(report) = outbox.peek() {
        let id = report.id.clone();
        let resp = client
            .report_events(tokio_stream::iter([report]))
            .await
            .context("uploading posture report")?
            .into_inner();
        outbox.ack(&id);
        // The verdict after this report (the heartbeat's predates it).
        if let Some(c) = resp.compliance {
            status.compliance = Some(state::Compliance::from(c));
        }
    }

    // TODO: durable on-disk queue so events survive restarts and outages.
    upload_queued(rx, async |batch| {
        client.report_events(tokio_stream::iter(batch)).await?;
        anyhow::Ok(())
    })
    .await?;

    renew_if_due(store, client, status).await
}

async fn renew_if_due(
    store: &Store,
    client: &mut AgentServiceClient<Channel>,
    status: &mut Status,
) -> Result<bool> {
    let current = store.read_file(state::IDENTITY_FILE)?;
    let (not_before, not_after) = identity::validity_ms(&current)?;
    status.cert_not_after_ms = Some(not_after);
    if !identity::needs_renewal(not_before, not_after, samara_common::now_ms()) {
        return Ok(false);
    }

    info!("agent certificate is due for renewal; rotating key");
    let (key, csr) = identity::new_key_and_csr()?;
    let resp = client
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await
        .context("certificate renewal rejected")?
        .into_inner();
    let (_, new_not_after) = identity::validity_ms(&resp.client_cert_pem)?;
    store.write_secret(
        state::IDENTITY_FILE,
        &format!("{}{}{}", resp.client_cert_pem, resp.chain_pem, key),
    )?;
    status.cert_not_after_ms = Some(new_not_after);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_rules_are_written_once_per_policy_and_retried() {
        let dir = std::env::temp_dir().join(format!("samara-svc-br-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(dir.clone());
        let file = dir.join("browser.toml");
        let mut saved = 0;
        // Before the first sync: the last rules stay as they are.
        save_browser_rules(&store, &Policy::default(), &mut saved);
        assert!(!file.exists());
        let policy = Policy {
            version: 3,
            ..Policy::default()
        };
        // The directory isn't there: the write fails and is tried again.
        save_browser_rules(&store, &policy, &mut saved);
        assert_eq!(saved, 0);
        store.ensure_dir().unwrap();
        save_browser_rules(&store, &policy, &mut saved);
        assert_eq!(saved, 3);
        assert_eq!(store.browser_rules().unwrap().unwrap().policy_version, 3);
        // Same policy: not written again.
        std::fs::remove_file(&file).unwrap();
        save_browser_rules(&store, &policy, &mut saved);
        assert!(!file.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_sync_empties_the_queue_in_batches() {
        let (tx, mut rx) = collectors::queue(QUEUE_CAPACITY);
        for _ in 0..QUEUE_CAPACITY {
            tx.try_send(Event::default()).unwrap();
        }
        let mut sizes = Vec::new();
        upload_queued(&mut rx, async |b: Vec<Event>| {
            sizes.push(b.len());
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(sizes, vec![MAX_BATCH; QUEUE_CAPACITY / MAX_BATCH]);
        assert!(rx.is_empty());
        // Refilled faster than it drains: still bounded to one queue's worth.
        for _ in 0..2_500 {
            tx.try_send(Event::default()).unwrap();
        }
        let mut sent = 0;
        upload_queued(&mut rx, async |b: Vec<Event>| {
            sent += b.len();
            for _ in 0..b.len() {
                let _ = tx.try_send(Event::default());
            }
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(
            sent,
            QUEUE_CAPACITY + collectors::SIGN_IN_CAPACITY + collectors::DLP_CAPACITY
        );
        // A failed upload stops the sync.
        let mut calls = 0;
        let r = upload_queued(&mut rx, async |_| {
            calls += 1;
            anyhow::bail!("down")
        })
        .await;
        assert!(r.is_err());
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn sign_ins_go_up_first_even_behind_a_full_queue() {
        let (tx, mut rx) = collectors::queue(QUEUE_CAPACITY);
        while tx.try_send(Event::default()).is_ok() {}
        let sign_in = Event {
            id: "s".into(),
            kind: Some(samara_proto::v1::event::Kind::Session(Default::default())),
            ..Default::default()
        };
        tx.try_send(sign_in).unwrap();
        let mut first = None;
        upload_queued(&mut rx, async |b: Vec<Event>| {
            first.get_or_insert(b[0].id.clone());
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(first.as_deref(), Some("s"));
        assert!(rx.is_empty());
    }
}
