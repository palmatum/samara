# For CISOs: security summary

An EDR and DLP agent runs with high privilege on every endpoint, and the
server can change what all of them do. This page summarizes how Samara
protects that position, what data it handles, and the risk that remains.
It is a summary: the [threat model](security/threat-model.md) and the
[trust boundaries](security/boundaries.md) are the source, and they list
every control with the code that enforces it, the tests that attack it,
and its known gaps.

!!! warning "Status"
    Samara is pre-alpha. Several gaps below are marked in the boundaries
    as required before production use.

## What is protected, and from whom

The [threat model](security/threat-model.md) names the assets (the agent
control channel, policy, telemetry, the CA keys, agent keys, enrollment
tokens, admin credentials, and the raw data DLP finds) and the adversaries
Samara is designed against:

- a network attacker with full on-path control, including a
  TLS-inspecting proxy and certificates from public CAs;
- a rogue endpoint holding a stolen enrollment URL or an agent's key;
- a malicious tenant, an admin or agent of one organization trying to
  reach another;
- an unprivileged local user or malware on an endpoint;
- a compromised server, whose blast radius should be limited;
- a supply-chain attacker.

It assumes the endpoint's OS kernel and local administrator are trusted, the
root CA key is kept offline, enrollment URLs are distributed through a
trusted channel (your MDM) and treated as secrets, and clocks are within
about five minutes. **Defending against a malicious local administrator on
the endpoint is out of scope.**

## Trust boundaries at a glance

| ID | Boundary | Key controls | Main residual risk |
|---|---|---|---|
| [B1](security/boundaries.md#b1-agent-authenticates-the-server-anti-mitm) | Agent authenticates the server | TLS 1.3 only; the agent trusts only the pinned Samara root, never the OS store | Root key compromise means re-enrolling the fleet |
| [B2](security/boundaries.md#b2-server-authenticates-and-authorizes-agents) | Server authenticates agents | Mutual TLS; identity only from the verified certificate; 30-day certificates; a cloned certificate revokes the agent | An agent's key on a compromised endpoint works until it rotates or is revoked |
| [B3](security/boundaries.md#b3-enrollment) | Enrollment | Tokens for one organization, stored as hashes, expiring (24 hours by default, 30 days at most), optionally use-limited, revocable; the URL carries the CA pin and is never fetched | Anyone with a live enrollment URL can enroll a device |
| [B4](security/boundaries.md#b4-admin-api) | Admin API and console | Deny by default; OIDC sign-in with PKCE; roles per organization; CSRF protection; hash-chained audit log | The audit chain is tamper-evident, not tamper-proof; MFA is left to your identity provider; admin tokens are global owners |
| [B5](security/boundaries.md#b5-pki-and-key-custody) | PKI and key custody | Offline root, online intermediate, short-lived leaves | The root ceremony is manual; Windows key files lack restrictive ACLs |
| [B6](security/boundaries.md#b6-endpoint-local-boundary) | Agent vs. local users and malware | Data owned by root (macOS) or SYSTEM and Administrators with a locked-down DACL (Windows), checked by every reader; hardened execution of OS tools; read-only tray | Posture is self-reported; a user who creates the Windows data directory before install stops the agent from starting |
| [B7](security/boundaries.md#b7-tenant-isolation) | Tenant isolation | Every query scoped to the caller's organization | One server and database serve all tenants |
| [B8](security/boundaries.md#b8-sensitive-data-handling) | Sensitive data | DLP matches never leave the endpoint unmasked; endpoint text sanitized | Telemetry isn't encrypted at rest |
| [B9](security/boundaries.md#b9-supply-chain-and-release-integrity) | Supply chain | `Cargo.lock`, `cargo-deny`, least-privilege CI | No signed releases or SBOM yet; Actions pinned by tag |
| [B10](security/boundaries.md#b10-server-state-at-rest) | Server database | Strict file permission checks at startup; durable transactions; no secrets stored | No encryption at rest; root on the server can change it |
| [B11](security/boundaries.md#b11-alert-notifications-outbound) | Outbound notifications | Destinations only in the config file; HTTPS; signed webhooks; no DLP samples | Self-reported endpoint data goes to the destination you choose |

## Data handling

What Samara collects, and where it goes:

- **Telemetry:** process starts with command lines and users, sign-ins
  with account names and sources, device posture, and host details. It
  is stored on your server, in its SQLite database, with per-device and
  per-organization caps. Command lines and failed sign-in names can
  contain secrets a user typed; treat the database as sensitive.
- **DLP findings:** the classifier, the count, up to three **masked**
  samples, the channel, the full file path, the process and the user.
  The raw matched value never leaves the endpoint: identifiers keep at
  most their last four characters, secrets only their length. Alerts,
  notifications and logs carry no samples. See
  [What leaves the device](dlp.md#what-leaves-the-device).
- **Secrets:** enrollment tokens are stored only as SHA-256 hashes, admin
  tokens only as hashes in the config file, and the OIDC client secret
  and notification credentials only in mode-0600 files. Agent private keys
  are generated on the endpoint and never leave it.
- **Notifications** send alert metadata and endpoint text (host names,
  command lines, file paths) to the destinations you configure. Choosing
  a SaaS destination shares that data with it.
- **Nothing is sent to the project.** The server and agents talk only to
  each other, your identity provider and your notification destinations.

There is no retention policy beyond the caps, and no encryption at rest:
put the server on an encrypted disk and protect its backups as you would
the database.

## Accountability

- Every admin change, and every refused attempt, is written to an
  append-only, hash-chained audit log, shown in the console. Check the
  chain with `samara-server verify-audit`. Ship the server's
  `audit: recorded` log lines off the host: they are what reveals a
  rewritten chain. Reads aren't audited.
- Each person signs in with your identity provider and gets one of four
  roles: viewer, operator, policy admin or owner. Non-owners can be
  limited to some organizations.
- Every change to Samara itself goes through a
  [mandatory security review](security/review-process.md), and every
  trust boundary has adversarial tests that try to cross it.

## Residual risk to accept or mitigate

- **Self-reported endpoints.** Posture, detections and DLP findings are
  evidence, not proof. A local administrator can blind or fool the
  agent. Gate sensitive applications at the identity provider as well.
- **Observe, not prevent.** Nothing is blocked except browser URLs.
  Samara tells you about data leaving; it doesn't stop it yet.
- **Coverage.** No kernel-level sensors, no Outlook or webmail (sent mail is
  seen only from Apple Mail and Thunderbird), no alert for silent devices, no macOS antivirus check. See the
  [coverage gaps](roadmap.md#coverage-gaps) and the blind spots in
  [DLP](dlp.md#blind-spots), [posture](posture.md#known-limitations),
  [sign-ins](sign-ins.md#limits) and [baselines](baselines.md#blind-spots-and-gaps).
- **The server is a high-value target.** Whoever controls it controls
  every endpoint's policy and reads all telemetry. Keep the admin listener
  on a private network, use SSO with MFA enforced at the provider, keep
  admin tokens for break-glass, keep the root key offline and the server
  disk encrypted.
- **Operational maturity.** No packages, signed releases or self-update;
  certificate reminders and intermediate rotation are manual. See the
  [roadmap](roadmap.md).

## Compliance mapping

The [SOC 2 and HIPAA baselines](baselines.md) map Samara's checks and rules
to framework requirements an endpoint can support. They cite control IDs,
they are a starting point rather than an attestation, and their
[blind spots](baselines.md#blind-spots-and-gaps) say what they don't
cover.

## Reporting a vulnerability

Follow [SECURITY.md](../SECURITY.md). Please don't open a public issue.
