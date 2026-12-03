// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundaries B1 (agent -> server authenticity) and B2 (server -> agent
//! authenticity, authorization, revocation). See docs/security/boundaries.md.

use samara_agent::identity;
use samara_agent::transport::{self, CaPin};
use samara_e2e::{Agent, Server, cert_cn};
use samara_proto::v1::{
    Event, GetPolicyRequest, HeartbeatRequest, Policy, RenewCertificateRequest, Severity,
};
use tonic::Code;

fn hb() -> HeartbeatRequest {
    HeartbeatRequest::default()
}

#[tokio::test]
async fn enroll_sync_and_report_happy_path() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();

    let e = agent.store.enrollment().unwrap().unwrap();
    assert_eq!(e.organization_id, org.id);
    assert_eq!(e.organization_name, "Acme");

    let mut c = agent.connect(&server.target()).await.unwrap();
    let resp = c.heartbeat(hb()).await.unwrap().into_inner();
    assert_eq!(resp.organization.unwrap().name, "Acme");
    assert_eq!(resp.latest_policy_version, 1);

    let ev = Event {
        id: "e1".into(),
        severity: Severity::Info as i32,
        ..Default::default()
    };
    let n = c
        .report_events(tokio_stream_iter(vec![ev]))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(n.accepted, 1);
    let stored = server.app.store.events(&org.id, 10).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].agent_id,
        agent.agent_id(),
        "server attributes events by cert identity"
    );
}

#[tokio::test]
async fn impostor_server_is_rejected_at_enrollment() {
    // MITM: the attacker answers on the enrollment host with its own PKI.
    let real = Server::start().await;
    let impostor = Server::start().await;
    let (_, real_url) = real.org_with_token("Acme", Some(1));
    // Same token & pin, but traffic lands on the impostor.
    let hijacked = real_url.replace(
        &real.agent_addr.port().to_string(),
        &impostor.agent_addr.port().to_string(),
    );
    let agent = Agent::new();
    let err = agent.enroll(&hijacked).await.unwrap_err();
    assert!(format!("{err:#}").contains("connecting"), "{err:#}");
    assert!(
        agent.store.enrollment().unwrap().is_none(),
        "nothing persisted"
    );

    // The single-use token was never presented to anyone, so it still works.
    agent.enroll(&real_url).await.unwrap();
}

#[tokio::test]
async fn enrollment_without_matching_pin_fails() {
    let server = Server::start().await;
    let (_, url) = server.org_with_token("Acme", None);
    let wrong = url.replace(server.pin(), &format!("sha256:{}", "00".repeat(32)));
    assert!(Agent::new().enroll(&wrong).await.is_err());
    let no_pin = url.split('?').next().unwrap().to_string();
    assert!(
        Agent::new().enroll(&no_pin).await.is_err(),
        "no TOFU fallback"
    );
}

#[tokio::test]
async fn impostor_server_is_rejected_after_enrollment() {
    let real = Server::start().await;
    let impostor = Server::start().await;
    let (_, url) = real.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    assert!(agent.connect(&impostor.target()).await.is_err());
    assert!(agent.connect(&real.target()).await.is_ok());
}

#[tokio::test]
async fn rpcs_without_client_certificate_are_unauthenticated() {
    let server = Server::start().await;
    let pin = CaPin::parse(server.pin()).unwrap();
    let (mut c, _) = transport::connect_pinned(&server.target(), pin)
        .await
        .unwrap();

    assert_eq!(
        c.heartbeat(hb()).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    assert_eq!(
        c.get_policy(GetPolicyRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    let (_, csr) = identity::new_key_and_csr().unwrap();
    assert_eq!(
        c.renew_certificate(RenewCertificateRequest { csr_pem: csr })
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        c.report_events(tokio_stream_iter(vec![]))
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
}

#[tokio::test]
async fn client_cert_from_foreign_ca_is_rejected() {
    // Attacker mints a cert claiming a real agent's id from their own CA.
    let server = Server::start().await;
    let attacker = Server::start().await;
    let (_, url) = server.org_with_token("Acme", None);
    let victim = Agent::new();
    victim.enroll(&url).await.unwrap();

    let (key, csr) = identity::new_key_and_csr().unwrap();
    let (forged, _) = attacker
        .app
        .pki
        .issue_agent_cert(
            attacker.app.pki.parse_csr(&csr).unwrap(),
            &victim.agent_id(),
        )
        .unwrap();
    let identity = format!("{forged}{}{key}", attacker.app.pki.intermediate_pem);
    let result = async {
        let mut c =
            transport::connect_anchored(&server.target(), &victim.roots(), &identity).await?;
        c.heartbeat(hb()).await?;
        anyhow::Ok(())
    }
    .await;
    assert!(
        result.is_err(),
        "forged client certificate must not be accepted"
    );
}

#[tokio::test]
async fn revoked_agent_is_denied_everywhere() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    c.heartbeat(hb()).await.unwrap();

    assert!(
        server
            .app
            .store
            .revoke_agent(&org.id, &agent.agent_id())
            .unwrap()
    );
    assert_eq!(
        c.heartbeat(hb()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    let (_, csr) = identity::new_key_and_csr().unwrap();
    assert_eq!(
        c.renew_certificate(RenewCertificateRequest { csr_pem: csr })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied,
        "revoked agents cannot renew their way back in"
    );
}

#[tokio::test]
async fn renewal_rotates_key_and_keeps_identity() {
    let server = Server::start().await;
    let (_, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let old_identity = agent.identity();
    let mut c = agent.connect(&server.target()).await.unwrap();

    let (key, csr) = identity::new_key_and_csr().unwrap();
    let resp = c
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(cert_cn(&resp.client_cert_pem), cert_cn(&old_identity));
    let new_identity = format!("{}{}{key}", resp.client_cert_pem, resp.chain_pem);
    assert_ne!(new_identity, old_identity);

    let mut c2 = transport::connect_anchored(&server.target(), &agent.roots(), &new_identity)
        .await
        .unwrap();
    c2.heartbeat(hb()).await.unwrap();
}

#[tokio::test]
async fn enrollment_tokens_are_bounded() {
    let server = Server::start().await;
    let (_, url) = server.org_with_token("Acme", Some(1));
    Agent::new().enroll(&url).await.unwrap();
    let err = Agent::new().enroll(&url).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("enrollment rejected"),
        "{err:#}"
    );

    let forged = format!(
        "{}/enroll/{}?ca={}",
        server.app.agent_public_url,
        "ab".repeat(32),
        server.pin()
    );
    assert!(Agent::new().enroll(&forged).await.is_err());
}

#[tokio::test]
async fn agents_only_see_their_own_organization() {
    let server = Server::start().await;
    let (_, url_a) = server.org_with_token("A", None);
    let (org_b, _) = server.org_with_token("B", None);
    let secret_policy = Policy {
        collectors: vec!["b-only".into()],
        ..Default::default()
    };
    server
        .app
        .store
        .set_policy(&org_b.id, secret_policy)
        .unwrap();

    let agent = Agent::new();
    agent.enroll(&url_a).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();
    let p = c
        .get_policy(GetPolicyRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert!(p.collectors.is_empty(), "org A agent received org B policy");
}

fn tokio_stream_iter(events: Vec<Event>) -> tokio_stream::Iter<std::vec::IntoIter<Event>> {
    tokio_stream::iter(events)
}

async fn renew(
    agent_identity_client: &mut samara_proto::v1::agent_service_client::AgentServiceClient<
        tonic::transport::Channel,
    >,
) -> String {
    let (key, csr) = identity::new_key_and_csr().unwrap();
    let resp = agent_identity_client
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await
        .unwrap()
        .into_inner();
    format!("{}{}{key}", resp.client_cert_pem, resp.chain_pem)
}

#[tokio::test]
async fn stolen_identity_is_detected_and_revoked() {
    // Attacker copies identity.pem, then both parties keep using the identity.
    let server = Server::start().await;
    let (_, url) = server.org_with_token("Acme", None);
    let victim = Agent::new();
    victim.enroll(&url).await.unwrap();
    let stolen = victim.identity();
    let t = server.target();

    // Attacker renews with the stolen cert and switches to its own new key.
    let mut attacker = transport::connect_anchored(&t, &victim.roots(), &stolen)
        .await
        .unwrap();
    let attacker_identity = renew(&mut attacker).await;
    let mut attacker2 = transport::connect_anchored(&t, &victim.roots(), &attacker_identity)
        .await
        .unwrap();
    attacker2.heartbeat(hb()).await.unwrap();

    // The real agent shows up with the superseded cert: clone detected.
    let mut real = victim.connect(&t).await.unwrap();
    assert_eq!(
        real.heartbeat(hb()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    // ...and the identity is revoked for everyone, attacker included.
    assert_eq!(
        attacker2.heartbeat(hb()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn old_certificate_is_dead_after_rotation_completes() {
    let server = Server::start().await;
    let (_, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let t = server.target();
    let mut old = agent.connect(&t).await.unwrap();
    let new_identity = renew(&mut old).await;

    // Hand-over grace: the old cert still works until the new one is used.
    old.heartbeat(hb()).await.unwrap();
    let mut new = transport::connect_anchored(&t, &agent.roots(), &new_identity)
        .await
        .unwrap();
    new.heartbeat(hb()).await.unwrap();
    assert_eq!(
        old.heartbeat(hb()).await.unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn renewal_with_the_same_key_is_rejected() {
    let server = Server::start().await;
    let (_, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();

    let identity = agent.identity();
    let key_pem = &identity[identity.find("-----BEGIN PRIVATE KEY-----").unwrap()..];
    let key = rcgen::KeyPair::from_pem(key_pem).unwrap();
    let csr = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .serialize_request(&key)
        .unwrap()
        .pem()
        .unwrap();
    let err = c
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn revocation_cuts_off_an_open_event_stream() {
    let server = Server::start().await;
    let (org, url) = server.org_with_token("Acme", None);
    let agent = Agent::new();
    agent.enroll(&url).await.unwrap();
    let mut c = agent.connect(&server.target()).await.unwrap();

    let (tx, rx) = tokio::sync::mpsc::channel::<Event>(16);
    let call = tokio::spawn(async move {
        c.report_events(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
    });
    let ev = || Event {
        id: "e".into(),
        ..Default::default()
    };
    for _ in 0..10 {
        tx.send(ev()).await.unwrap();
    }
    // Let the server authenticate and start consuming, then revoke.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(
        server
            .app
            .store
            .revoke_agent(&org.id, &agent.agent_id())
            .unwrap()
    );
    for _ in 0..2_000 {
        if tx.send(ev()).await.is_err() {
            break; // server already hung up
        }
    }
    drop(tx);
    let status = call.await.unwrap().unwrap_err();
    assert_eq!(status.code(), Code::PermissionDenied);
}
