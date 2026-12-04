// SPDX-License-Identifier: AGPL-3.0-or-later
//! Agent-facing gRPC service.
//!
//! Authentication is deny-by-default: every handler except `enroll` begins
//! with [`AgentApi::authenticate`], which derives the agent identity solely
//! from the TLS-verified client certificate and checks it is not revoked.

use std::sync::Arc;

use samara_proto::v1::agent_service_server::AgentService;
use samara_proto::v1::{
    Action, ComplianceSummary, EnrollRequest, EnrollResponse, Event, GetPolicyRequest,
    GetTrustBundleRequest, HeartbeatRequest, HeartbeatResponse, Organization, Policy,
    RenewCertificateRequest, RenewCertificateResponse, ReportEventsResponse, Severity, TrustBundle,
    event,
};
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, Streaming};
use tracing::{info, warn};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::compliance;
use crate::detect;
use crate::dlp;
use crate::pki::Pki;
use crate::posture;
use crate::signin;
use crate::store::{Agent, CertCheck, Store, StoreError, StoredEvent, TokenError};

/// Store failures fail the call closed. Details stay in the server log.
impl From<StoreError> for Status {
    fn from(e: StoreError) -> Self {
        tracing::error!(error = %e, "agent request failed");
        Status::unavailable("server storage unavailable")
    }
}

const HEARTBEAT_SECS: u32 = 60;
const TRUST_BUNDLE_VERSION: u64 = 1;
const MAX_EVENTS_PER_STREAM: u64 = 50_000;
/// DLP findings kept from one stream; the rest are counted and logged.
const MAX_DLP_PER_STREAM: usize = 1_000;
const REVOCATION_RECHECK_EVERY: u64 = 1_000;
const MAX_EVENT_ID: usize = 64;
const MAX_SUMMARY: usize = 4_096;
/// Detection hits kept from one stream; the rest are counted and dropped
/// (repeats of one rule on one device only add to its open alert anyway).
const MAX_HITS_PER_STREAM: usize = 1_000;

pub struct AgentApi {
    pub store: Arc<Store>,
    pub pki: Arc<Pki>,
}

/// An authenticated agent plus facts about the certificate it presented.
struct Authed {
    agent: Agent,
    serial: String,
    /// DER SubjectPublicKeyInfo of the presented certificate.
    spki: Vec<u8>,
}

impl AgentApi {
    fn authenticate<T>(&self, req: &Request<T>) -> Result<Authed, Status> {
        let certs = req
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let leaf = certs
            .first()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let (_, cert) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|_| Status::unauthenticated("unparseable client certificate"))?;
        let agent_id = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .and_then(samara_common::agent_id_from_cn)
            .ok_or_else(|| Status::unauthenticated("not an agent certificate"))?;
        let serial = hex::encode(cert.raw_serial());
        // Revocation and clone detection happen here, on every call, rather
        // than via CRLs: only the newest certificate (or the previous one
        // during a renewal hand-over) is accepted.
        let agent = self
            .store
            .check_agent_cert(agent_id, &serial)
            .map_err(|e| match e {
                CertCheck::Unavailable => Status::unavailable("server storage unavailable"),
                CertCheck::CloneDetected => {
                    warn!(agent_id = ?agent_id, serial = ?serial,
                        "audit: superseded certificate used, identity cloned; agent revoked");
                    Status::permission_denied("agent unknown or revoked")
                }
                CertCheck::Denied => Status::permission_denied("agent unknown or revoked"),
            })?;
        Ok(Authed {
            agent,
            serial,
            spki: cert.public_key().raw.to_vec(),
        })
    }

    fn org(&self, org_id: &str) -> Result<Option<Organization>, Status> {
        Ok(self.store.org(org_id)?.map(|o| Organization {
            id: o.id,
            name: o.name,
        }))
    }

    fn compliance_summary(&self, agent: &Agent) -> Result<ComplianceSummary, Status> {
        let eval = compliance::evaluate_agent(&self.store, agent, samara_common::now_ms())?;
        Ok(ComplianceSummary {
            state: eval.proto_state() as i32,
            failing_check_ids: eval.failing.clone(),
            ignored_check_ids: eval.ignored.clone(),
        })
    }
}

#[tonic::async_trait]
impl AgentService for AgentApi {
    async fn enroll(
        &self,
        req: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        // TODO: per-source-IP rate limiting of enrollment attempts.
        let req = req.into_inner();
        // Validate the CSR before spending a token use on it.
        let csr = self
            .pki
            .parse_csr(&req.csr_pem)
            .map_err(|_| Status::invalid_argument("invalid CSR"))?;
        let host = req.host.unwrap_or_default();
        // The certificate is issued inside the enrollment transaction, so a
        // failure burns no token use and leaves no half-enrolled agent.
        let (agent, org, cert) = self
            .store
            .enroll(
                &req.enrollment_token,
                &host,
                samara_common::now_ms(),
                |id| self.pki.issue_agent_cert(csr, id),
            )
            .map_err(|e| match e {
                TokenError::Invalid => Status::permission_denied("invalid enrollment token"),
                TokenError::Unavailable => Status::unavailable("server storage unavailable"),
                TokenError::Issue => Status::internal("could not issue certificate"),
            })?;
        // `?` (Debug) escapes control characters: these strings are
        // attacker-influenced and must not forge log lines.
        info!(agent_id = ?agent.id, org = ?org.name, hostname = ?host.hostname, "audit: agent enrolled");
        Ok(Response::new(EnrollResponse {
            agent_id: agent.id,
            client_cert_pem: cert,
            chain_pem: self.pki.intermediate_pem.clone(),
            organization: Some(Organization {
                id: org.id,
                name: org.name,
            }),
        }))
    }

    async fn heartbeat(
        &self,
        req: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let agent = self.authenticate(&req)?.agent;
        let req = req.into_inner();
        self.store
            .touch_agent(&agent.id, req.host.as_ref(), samara_common::now_ms())?;
        Ok(Response::new(HeartbeatResponse {
            latest_policy_version: self.store.policy(&agent.org_id)?.version,
            next_heartbeat_secs: HEARTBEAT_SECS,
            organization: self.org(&agent.org_id)?,
            trust_bundle_version: TRUST_BUNDLE_VERSION,
            compliance: Some(self.compliance_summary(&agent)?),
        }))
    }

    async fn get_policy(&self, req: Request<GetPolicyRequest>) -> Result<Response<Policy>, Status> {
        let agent = self.authenticate(&req)?.agent;
        Ok(Response::new(self.store.policy(&agent.org_id)?))
    }

    async fn report_events(
        &self,
        req: Request<Streaming<Event>>,
    ) -> Result<Response<ReportEventsResponse>, Status> {
        let agent = self.authenticate(&req)?.agent;
        let mut stream = req.into_inner();
        let mut batch = Vec::new();
        let mut accepted = 0u64;
        // Only the newest valid posture report in a stream is applied: the
        // agent sends one per interval, and applying (and re-evaluating)
        // each of up to MAX_EVENTS_PER_STREAM reports would let one agent
        // monopolise the store.
        let mut latest_posture: Option<(posture::Posture, StoredEvent)> = None;
        // The org's rules as of the start of the stream.
        let engine = detect::Engine::new(&self.store.detection(&agent.org_id)?);
        let mut hits = Vec::new();
        let mut dropped_hits = 0usize;
        let mut sign_ins = Vec::new();
        // DLP rules as of the start of the stream: what each one does when
        // it fires, as the org set it (the agent only names the rule).
        let dlp_rules: std::collections::HashMap<String, (Action, &'static str)> = self
            .store
            .policy(&agent.org_id)?
            .dlp_rules
            .iter()
            .map(|r| (r.id.clone(), (r.action(), severity_label(r.severity()))))
            .collect();
        let mut findings = Vec::new();
        let mut dropped_findings = 0usize;
        // Threshold rules matched by this stream's sign-ins, with the
        // earliest and latest matching event time.
        let mut pending: std::collections::BTreeMap<usize, (i64, i64)> = Default::default();
        while let Some(ev) = stream.next().await {
            let mut ev = ev?;
            let kind = ev.kind.take();
            accepted += 1;
            if accepted > MAX_EVENTS_PER_STREAM {
                return Err(Status::resource_exhausted("too many events in one stream"));
            }
            // Revocation must also cut off a stream that is already open.
            if accepted.is_multiple_of(REVOCATION_RECHECK_EVERY)
                && self.store.active_agent(&agent.id)?.is_none()
            {
                return Err(Status::permission_denied("agent unknown or revoked"));
            }
            let received_ms = samara_common::now_ms();
            let stored = |summary: &str| StoredEvent {
                id: samara_common::display_safe(&ev.id, MAX_EVENT_ID),
                agent_id: agent.id.clone(),
                org_id: agent.org_id.clone(),
                timestamp_ms: ev.timestamp_ms,
                received_ms,
                severity: ev.severity,
                // Bound per-event memory: summaries are kept for up to
                // MAX_EVENTS_PER_ORG events per tenant.
                summary: samara_common::display_safe(summary, MAX_SUMMARY),
            };
            let summary = match kind {
                Some(event::Kind::PostureReport(report)) => {
                    // An invalid report is dropped on its own; it must not
                    // take the rest of the stream's events down with it.
                    match posture::validate(report, ev.timestamp_ms, received_ms) {
                        Err(why) => {
                            warn!(agent_id = ?agent.id, why, "rejected posture report");
                            format!("invalid posture report: {why}")
                        }
                        Ok(p) => {
                            let s = p.summary();
                            let summary = format!(
                                "posture: {} fail, {} warn, {} pass, {} unknown",
                                s.fail, s.warn, s.pass, s.unknown
                            );
                            latest_posture = Some((p, stored(&summary)));
                            continue;
                        }
                    }
                }
                Some(event::Kind::Session(e)) => {
                    match signin::SignIn::from_report(&e, ev.timestamp_ms, received_ms) {
                        None => "invalid sign-in event".to_string(),
                        Some(s) => {
                            let (now, later) = engine.sign_in(&s);
                            for h in now {
                                if hits.len() < MAX_HITS_PER_STREAM {
                                    hits.push(h);
                                } else {
                                    dropped_hits += 1;
                                }
                            }
                            for rule in later {
                                let t = s.timestamp_ms;
                                let span = pending.entry(rule).or_insert((t, t));
                                *span = (span.0.min(t), span.1.max(t));
                            }
                            let summary = s.summary();
                            sign_ins.push(s);
                            summary
                        }
                    }
                }
                // Not a finding: files the agent couldn't scan. It always
                // alerts, whatever the policy, and isn't stored as a finding.
                Some(event::Kind::DlpViolation(mut d))
                    if d.matches.is_empty() && d.unscanned > 0 =>
                {
                    let f = dlp::Finding::from_report(&d, ev.timestamp_ms, received_ms);
                    d.channel = f.channel;
                    let k = event::Kind::DlpViolation(d);
                    for h in engine.evaluate(&k) {
                        if hits.len() < MAX_HITS_PER_STREAM {
                            hits.push(h);
                        } else {
                            dropped_hits += 1;
                        }
                    }
                    format!("{k:?}")
                }
                Some(event::Kind::DlpViolation(mut d)) => {
                    let mut f = dlp::Finding::from_report(&d, ev.timestamp_ms, received_ms);
                    let summary = f.summary();
                    // An unknown rule (not in the policy) alerts at high, so
                    // a report is never silently lost; an audit rule only
                    // records.
                    let (action, severity) = dlp_rules
                        .get(&f.rule_id)
                        .copied()
                        .unwrap_or((Action::Alert, "high"));
                    // What was done is the policy's, not the agent's claim
                    // (agents can't block yet, and the policy can't ask to).
                    f.action = if action == Action::Audit {
                        "audit"
                    } else {
                        "alert"
                    }
                    .into();
                    // The alert names the channel as the finding does.
                    d.channel = f.channel.clone();
                    if action != Action::Audit {
                        for mut h in engine.evaluate(&event::Kind::DlpViolation(d)) {
                            h.severity = severity;
                            if hits.len() < MAX_HITS_PER_STREAM {
                                hits.push(h);
                            } else {
                                dropped_hits += 1;
                            }
                        }
                    }
                    if findings.len() < MAX_DLP_PER_STREAM {
                        findings.push(f);
                    } else {
                        dropped_findings += 1;
                    }
                    summary
                }
                Some(k) => {
                    for h in engine.evaluate(&k) {
                        if hits.len() < MAX_HITS_PER_STREAM {
                            hits.push(h);
                        } else {
                            dropped_hits += 1;
                        }
                    }
                    format!("{k:?}")
                }
                None => String::new(),
            };
            batch.push(stored(&summary));
        }
        let mut compliance = None;
        if let Some((p, event)) = latest_posture {
            let received_ms = p.received_ms;
            match self.store.set_posture(&agent.id, p)? {
                None => return Err(Status::permission_denied("agent unknown or revoked")),
                // Unchanged reports refresh freshness and compliance but
                // don't fill the event log.
                Some(changed) => {
                    compliance::reevaluate(&self.store, &agent, received_ms)?;
                    compliance = Some(self.compliance_summary(&agent)?);
                    if changed {
                        batch.push(event);
                    }
                }
            }
        }
        // Threshold rules count over the device's stored sign-ins, so a
        // burst spread over several streams is seen too.
        if let Some(first_new) = self.store.add_sign_ins(&agent, &sign_ins)? {
            for (rule, (from, to)) in pending {
                let Some(window) = engine.window_ms(rule) else {
                    continue;
                };
                let recent: Vec<(i64, signin::SignIn)> = self
                    .store
                    .sign_ins_between(
                        &agent.id,
                        from.saturating_sub(window),
                        to.saturating_add(window),
                    )?
                    .into_iter()
                    .map(|r| (r.seq, r.sign_in))
                    .collect();
                if let Some(h) = engine.threshold(rule, &recent, first_new) {
                    if hits.len() < MAX_HITS_PER_STREAM {
                        hits.push(h);
                    } else {
                        dropped_hits += 1;
                    }
                }
            }
        }
        if dropped_findings > 0 {
            warn!(agent_id = ?agent.id, dropped_findings, "too many DLP findings in one stream");
        }
        self.store.add_dlp_findings(&agent, &findings)?;
        if dropped_hits > 0 {
            warn!(agent_id = ?agent.id, dropped_hits, "too many detection hits in one stream");
        }
        let (opened, counted, suppressed) =
            self.store
                .record_hits(&agent, &hits, samara_common::now_ms())?;
        if opened + suppressed > 0 {
            info!(agent_id = ?agent.id, opened, counted, suppressed, "detections");
        }
        self.store.add_events(batch)?;
        Ok(Response::new(ReportEventsResponse {
            accepted,
            compliance,
        }))
    }

    async fn renew_certificate(
        &self,
        req: Request<RenewCertificateRequest>,
    ) -> Result<Response<RenewCertificateResponse>, Status> {
        // Requires the agent's current (or hand-over previous) certificate.
        // The new certificate keeps the agent id, is bound to a *new* key,
        // and supersedes every older certificate (see `check_agent_cert`).
        let authed = self.authenticate(&req)?;
        let csr_pem = req.into_inner().csr_pem;
        let csr = self
            .pki
            .parse_csr(&csr_pem)
            .map_err(|_| Status::invalid_argument("invalid CSR"))?;
        if csr_spki(&csr_pem).as_deref() == Some(authed.spki.as_slice()) {
            return Err(Status::invalid_argument("renewal must use a new key"));
        }
        let agent_id = authed.agent.id;
        let (cert, serial) = self.pki.issue_agent_cert(csr, &agent_id).map_err(|e| {
            warn!("renewing agent cert: {e:#}");
            Status::internal("could not issue certificate")
        })?;
        // On failure the new certificate is not handed out; the current one
        // stays valid.
        self.store
            .set_cert_serial(&agent_id, serial, Some(authed.serial))?;
        info!(agent_id = ?agent_id, "agent certificate renewed");
        Ok(Response::new(RenewCertificateResponse {
            client_cert_pem: cert,
            chain_pem: self.pki.intermediate_pem.clone(),
        }))
    }

    async fn get_trust_bundle(
        &self,
        req: Request<GetTrustBundleRequest>,
    ) -> Result<Response<TrustBundle>, Status> {
        self.authenticate(&req)?;
        // Root rotation requires bundles signed by the offline root key; until
        // that signing tool exists, refuse rather than serve unsigned bundles.
        Err(Status::unimplemented(
            "trust bundle rotation is not implemented yet",
        ))
    }
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::Critical => "critical",
        Severity::High | Severity::Unspecified => "high",
    }
}

/// DER SubjectPublicKeyInfo from a (signature-verified) CSR PEM.
fn csr_spki(csr_pem: &str) -> Option<Vec<u8>> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(csr_pem.as_bytes()).ok()?;
    let (_, csr) =
        x509_parser::certification_request::X509CertificationRequest::from_der(&pem.contents)
            .ok()?;
    Some(csr.certification_request_info.subject_pki.raw.to_vec())
}
