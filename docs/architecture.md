# Architecture

```text
                       ┌──────────────────────── samara-server ────────────────────────┐
 samara-agent          │                                                               │
 ┌───────────────┐     │  agent listener :8443          admin listener (TLS optional)  │
 │ collectors    │     │  gRPC, TLS 1.3, mTLS            REST/JSON, token or OIDC SSO   │
 │ DLP engine    │◄───►│  ┌──────────────┐              ┌─────────────────┐            │
 │ sync loop     │     │  │ grpc.rs      │              │ admin.rs        │◄── admins  │
 │ identity.pem  │     │  │ authenticate │              │ authorize (RBAC)│            │
 │ roots.pem     │     │  └──────┬───────┘              └────────┬────────┘            │
 └───────────────┘     │         └──────────► store.rs ◄─────────┘                     │
                       │                      (orgs, tokens, agents, policy, events,   │
                       │                       posture, compliance, alerts)            │
                       │                      pki.rs (intermediate CA)                 │
                       └───────────────────────────────────────────────────────────────┘
```

## Agent lifecycle

1. **Enroll** (once): `samara-agent enroll '<url>'`. Pinned TLS, token + CSR
   in, certificate + organization out. See [security/pki.md](security/pki.md).
2. **Run** (service): every heartbeat (server-controlled, default 60 s):
   - `Heartbeat` → server reports latest policy version, org name, cadence,
     trust bundle version, and the device's compliance verdict (display only)
   - `GetPolicy` when the version changed
   - `ReportEvents` streams queued telemetry
   - `RenewCertificate` when ⅔ of cert lifetime has elapsed, with a fresh key
   - writes `status.toml` for the read-only status readout
   - separately, the posture scheduler checks device health on the policy
     interval and puts a `PostureReport` in a latest-wins outbox, which wakes
     the sync loop. The report is uploaded on its own stream and kept until
     the server accepts it. The server judges it against the org's
     compliance policy (`compliance.rs`) and opens or resolves alerts
     ([posture.md](posture.md))
3. **Status**: `samara-agent status` shows organization, sync state, last
   sync, policy version, cert expiry, compliance, and device health. The
   `samara-tray` helper shows the same readout in the macOS menu bar and
   the Windows notification area (unprivileged, read-only, polls the files).

## Protocol

`proto/samara/v1/agent.proto`. Compatibility rules:
- Never reuse or renumber fields. Add new fields as optional.
- Breaking changes go in a new package (`samara.v2`), served side by side.
- Protocol changes need two security approvals (see review process).

## Storage

Server state lives in one SQLite database (`store.rs`, `database` in
`samara-server.toml`). Every multi-step check, such as consuming an
enrollment token or detecting a cloned certificate, is a single
transaction, durable before the server acts on it. The file's permissions
are checked at startup (boundary B10). The store's method surface is the
contract for a future PostgreSQL backend, for running more than one server
process.

## Roadmap

1. **Native sensors**: process starts from ETW (Windows) and Endpoint
   Security via `eslogger` (macOS), user mode with polling as the fallback,
   done (boundary B6). Next: file hashes and signers, then minifilter + WFP
   and a System Extension + Network Extension, which need Microsoft and
   Apple sign-off (see `crates/samara-agent/src/collectors/mod.rs`).
2. **Admin hardening**: TLS, OIDC SSO, per-org roles and a hash-chained,
   append-only audit log done. Next: signed audit checkpoints and export,
   re-authentication for sensitive operations (boundary B4 gaps).
3. **Storage**: SQLite persistence done. Next: a PostgreSQL backend for
   multiple server processes, retention policies, encryption at rest.
4. **Detection engine**: per-org rules on process and file events with
   built-in rules for common ransomware and intrusion commands, DLP alerts,
   and notifications to webhooks, Slack and Splunk done (boundary B11).
   Device sign-ins (macOS and Windows) with threshold rules for repeated
   failures done ([sign-ins.md](sign-ins.md)). Next: sequence rules,
   email, sensor coverage.
5. **Web admin console**: dashboard and role-aware admin actions done
   in tabs (enrollment URLs, compliance and detection rules in forms or
   JSON, SOC 2 and HIPAA baselines mapped to requirements, acknowledge,
   revoke, organizations, audit log, DLP findings and DLP rules). Next: the rest
   of agent policy editing (collectors, posture interval) in forms, global audit view.
6. **Signed trust bundles** for root rotation; signed releases; agent
   self-update with pinned signing keys.
