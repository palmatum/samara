# Threat model

_Status: living document. Update it in the same PR as any change that alters
assets, adversaries, or assumptions._

## System overview

```text
 Endpoint (Windows / macOS)                     Samara backend
┌───────────────────────────┐   gRPC / mTLS   ┌────────────────────────────┐
│ samara-agent (privileged) │ ──────────────► │ agent listener   (B1,B2,B3)│
│  collectors, DLP engine   │   TLS 1.3 only  │                            │
│  identity.pem, roots.pem  │                 │ store: orgs, agents, policy│
└───────────────────────────┘                 │        events, tokens      │
                                              │                            │
 Administrator ── HTTPS (B4) ───────────────► │ admin listener (loopback)  │
                                              │ intermediate CA key (B5)   │
                                              └────────────────────────────┘
 Offline: root CA key (B5)
```

## Assets

| Asset | Why it matters |
|---|---|
| Agent control channel | Whoever controls it controls what every endpoint blocks, collects and reports. An EDR is a fleet-wide remote-code-adjacent capability. |
| Policy | Can disable protection or turn DLP into surveillance. |
| Telemetry & alerts | Contains process command lines, file paths, user names, redacted DLP samples. Sensitive and regulated (GDPR etc.). |
| Root CA private key | Root of trust for every agent. Compromise = ability to impersonate the server to every agent. |
| Intermediate CA private key | Can issue agent and server certs until rotated. |
| Agent private keys | Impersonate one endpoint (inject false telemetry, receive its policy). |
| Enrollment tokens | Enroll rogue agents into an organization. |
| Admin credentials | Full control of all organizations (today; see B4 gaps). |
| Raw sensitive data found by DLP | Must never leave the endpoint. |

## Adversaries

| Adversary | Capabilities we assume |
|---|---|
| **Network attacker** | Full on-path control: intercept, modify, replay, DNS hijack, TLS-inspecting proxy, can obtain certs from public CAs for our hostnames. |
| **Rogue endpoint** | Possesses a stolen enrollment URL, or a legitimately enrolled agent's key, and speaks the protocol directly. |
| **Malicious tenant** | A legitimate admin or agent in organization A trying to read or affect organization B. |
| **Local unprivileged user / malware** on an endpoint | Wants to read agent secrets, tamper with status, or blind the agent. |
| **Compromised server** | Attacker gains code execution on the backend. We aim to limit blast radius (root key offline, signed trust bundles). |
| **Supply-chain attacker** | Malicious dependency or tampered release artifact. |

## Assumptions

- The endpoint OS kernel and the local administrator / root account are
  trusted. A local admin can always disable an agent; tamper *resistance* (not
  prevention) is on the roadmap.
- The root CA private key is kept offline in production.
- Enrollment URLs are distributed through a channel the customer trusts (MDM,
  software deployment tooling), and treated as secrets.
- System clocks are roughly correct (±5 minutes tolerated).

## Out of scope (for now)

- Defending against a malicious local administrator on the endpoint.
- Side channels on the server host.
- Denial of service by a network attacker (they can always drop packets);
  we do aim to stop cheap application-level DoS (see B3/B2 gaps).

## Trust boundaries

Detailed in [boundaries.md](boundaries.md):

| ID | Boundary |
|---|---|
| B1 | Agent authenticates the server (anti-MITM) |
| B2 | Server authenticates and authorizes agents |
| B3 | Enrollment (unauthenticated → authenticated) |
| B4 | Admin API authentication and authorization |
| B5 | PKI and key custody |
| B6 | Endpoint local boundary (agent vs. local users and malware) |
| B7 | Tenant (organization) isolation |
| B8 | Sensitive data handling (DLP content, telemetry) |
| B9 | Supply chain and release integrity |
