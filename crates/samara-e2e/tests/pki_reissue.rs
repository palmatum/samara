// SPDX-License-Identifier: AGPL-3.0-or-later
//! Boundary B5: reissuing the server certificate keeps every enrolled agent
//! and enrollment pin working, over real TLS handshakes.

use samara_agent::transport::ServerTarget;
use samara_e2e::{Agent, HOST, Server};
use samara_proto::v1::HeartbeatRequest;
use samara_server::pki;

#[tokio::test]
async fn reissued_server_certificate_keeps_agents_and_pins() {
    let server = Server::start_persistent().await;
    let (org, _) = server.org_with_token("Acme", None);
    let enrolled = Agent::new();
    enrolled
        .enroll(&server.enrollment_url(&org.id, None))
        .await
        .unwrap();
    let pin = server.pin().to_string();
    let old_leaf = server.app.pki.server_cert_pem.clone();

    // Dropping the name enrolled agents use is refused...
    assert!(pki::reissue_server(&server.pki_dir, &["other.example.com".into()], &[]).is_err());
    // ...so keep it, and add an IP address.
    pki::reissue_server(&server.pki_dir, &[HOST.into(), "127.0.0.1".into()], &[]).unwrap();
    let server = server.restart().await;
    assert_ne!(
        server.app.pki.server_cert_pem, old_leaf,
        "the new leaf is served"
    );
    assert_eq!(server.pin(), pin, "same root, same pin");

    // The agent enrolled before carries on against the new leaf.
    let resp = enrolled
        .connect(&server.target())
        .await
        .unwrap()
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.organization.unwrap().name, "Acme");
    // New agents enroll with the unchanged pin, by name or by the new address.
    let fresh = Agent::new();
    fresh
        .enroll(&server.enrollment_url(&org.id, None))
        .await
        .unwrap();
    let by_ip = ServerTarget {
        addr: format!("127.0.0.1:{}", server.agent_addr.port()),
        server_name: "127.0.0.1".into(),
    };
    fresh
        .connect(&by_ip)
        .await
        .unwrap()
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap();
    // A name the certificate doesn't cover is still refused.
    let wrong = ServerTarget {
        addr: by_ip.addr.clone(),
        server_name: "other.example.com".into(),
    };
    let refused = match fresh.connect(&wrong).await {
        Err(_) => true,
        Ok(mut c) => c.heartbeat(HeartbeatRequest::default()).await.is_err(),
    };
    assert!(refused, "a name outside the certificate must not connect");
}
