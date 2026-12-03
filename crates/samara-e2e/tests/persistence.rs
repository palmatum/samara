// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundary B10: server state survives a restart, including the security
//! state (revocations, token use counts, certificate serials).

use samara_agent::{identity, transport};
use samara_e2e::{Agent, Server};
use samara_proto::v1::{HeartbeatRequest, RenewCertificateRequest};
use tonic::Code;

fn hb() -> HeartbeatRequest {
    HeartbeatRequest::default()
}

#[tokio::test]
async fn enrolled_agents_and_revocations_survive_restart() {
    let server = Server::start_persistent().await;
    let (org, url) = server.org_with_token("Acme", None);
    let keeper = Agent::new();
    keeper.enroll(&url).await.unwrap();
    let revoked = Agent::new();
    revoked.enroll(&url).await.unwrap();
    for a in [&keeper, &revoked] {
        a.connect(&server.target())
            .await
            .unwrap()
            .heartbeat(hb())
            .await
            .unwrap();
    }
    assert!(
        server
            .app
            .store
            .revoke_agent(&org.id, &revoked.agent_id())
            .unwrap()
    );
    let single_used = server.enrollment_url(&org.id, Some(1));
    Agent::new().enroll(&single_used).await.unwrap();
    let single_fresh = server.enrollment_url(&org.id, Some(1));

    let old_agent_port = server.agent_addr.port();
    let server = server.restart().await;
    assert_ne!(server.agent_addr.port(), old_agent_port);
    // Enrollment URLs issued before the restart name the old port.
    let fix = |u: &str| {
        u.replace(
            &format!(":{old_agent_port}/"),
            &format!(":{}/", server.agent_addr.port()),
        )
    };

    // The enrolled agent carries on with its existing identity.
    let resp = keeper
        .connect(&server.target())
        .await
        .unwrap()
        .heartbeat(hb())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.organization.unwrap().name, "Acme");

    // A revocation is not forgotten.
    let err = revoked
        .connect(&server.target())
        .await
        .unwrap()
        .heartbeat(hb())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    // Token use counts persist: a used single-use token stays used.
    assert!(Agent::new().enroll(&fix(&single_used)).await.is_err());
    Agent::new().enroll(&fix(&single_fresh)).await.unwrap();

    let agents = server.app.store.agents(&org.id).unwrap();
    assert_eq!(agents.len(), 4);
    assert_eq!(agents.iter().filter(|a| a.revoked).count(), 1);
}

/// Certificate serials persist, so a stolen pre-restart certificate is still
/// recognised as superseded, and the clone revocation itself persists.
#[tokio::test]
async fn clone_detection_survives_restart() {
    let server = Server::start_persistent().await;
    let (org, url) = server.org_with_token("Acme", None);
    let victim = Agent::new();
    victim.enroll(&url).await.unwrap();
    let stolen = victim.identity();

    // The thief renews, and uses the new certificate (ending the grace
    // period of the old one).
    let mut c = transport::connect_anchored(&server.target(), &victim.roots(), &stolen)
        .await
        .unwrap();
    let (key, csr) = identity::new_key_and_csr().unwrap();
    let resp = c
        .renew_certificate(RenewCertificateRequest { csr_pem: csr })
        .await
        .unwrap()
        .into_inner();
    let renewed = format!("{}{}{key}", resp.client_cert_pem, resp.chain_pem);
    transport::connect_anchored(&server.target(), &victim.roots(), &renewed)
        .await
        .unwrap()
        .heartbeat(hb())
        .await
        .unwrap();

    let server = server.restart().await;
    // The real agent shows up with the superseded certificate.
    let err = victim
        .connect(&server.target())
        .await
        .unwrap()
        .heartbeat(hb())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);

    // The revocation is durable: after another restart the renewed
    // certificate is dead too.
    let server = server.restart().await;
    let err = transport::connect_anchored(&server.target(), &victim.roots(), &renewed)
        .await
        .unwrap()
        .heartbeat(hb())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(server.app.store.agents(&org.id).unwrap()[0].revoked);
}
