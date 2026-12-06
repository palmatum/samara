# Samara

Samara is an open-source endpoint agent for Windows and macOS (EDR and
DLP), with a backend you host yourself. The backend enrolls the agents,
configures them, judges whether each device is compliant, and raises
alerts. It is licensed AGPL-3.0-or-later.

!!! warning "Pre-alpha: not for production use yet"
    The parts listed under [What it does](#what-it-does) exist and are
    tested, but Samara has no signed releases, installers or agent
    self-update yet, and the [trust boundaries](security/boundaries.md)
    list gaps that must close before production use. One of them is a
    Windows release blocker: the agent's data directory doesn't yet get a
    locked-down ACL ([B6](security/boundaries.md#b6-endpoint-local-boundary)).
    See the [roadmap](roadmap.md).

These pages are for the administrators who set up and run Samara, and for
the security leads who decide whether to trust it. They are built from the
`docs/` folder of the [repository](https://github.com/palmatum/samara),
the same files developers keep up to date with the code.

| If you want to | Read |
|---|---|
| Know what Samara does and doesn't do | This page |
| Weigh the risk of running it | [For CISOs](ciso.md) |
| Set it up | [Installation and setup](install.md) |
| Keep it running | [Operations and maintenance](operations.md), [Alerts](alerts.md), [Troubleshooting](troubleshooting.md) |
| Check the security design in detail | [Threat model](security/threat-model.md), [Trust boundaries](security/boundaries.md), [PKI](security/pki.md) |

## How it fits together

- **`samara-server`**, one process with one SQLite database. It has two
  listeners: one for agents (gRPC over mutual TLS 1.3, port 8443 by
  default) and one for administrators (the web console and the REST API
  under `/api/v1`, on loopback unless you give it TLS).
- **`samara-agent`** on each endpoint, running as root or SYSTEM. It
  enrolls once with an enrollment URL, then syncs with the server every
  heartbeat (60 seconds by default).
- **`samara-tray`**, a read-only status icon in the macOS menu bar or the
  Windows notification area.
- **`samara-browser-host`** and the browser extension, for Chrome and
  Edge.

Endpoints have no local settings: everything is configured on the server,
per organization. Several organizations (tenants) can share one server,
isolated from each other. See [Architecture](architecture.md).

## What it does

| Area | What is built | Details |
|---|---|---|
| Enrollment and trust | Agents pin your own root CA from first contact and never trust the OS certificate store. Agent certificates renew themselves every few weeks; the server certificate can be reissued without touching endpoints | [PKI](security/pki.md) |
| Device posture | Firewall, disk encryption, antivirus (Windows), Secure Boot, TPM, UAC, SIP, Gatekeeper, OS version and updates, screen lock, browser management | [Posture](posture.md) |
| Compliance | The server judges each device against the organization's policy (required, advisory or ignored per check, minimum OS versions, screen lock time), with per-device exceptions, and opens alerts | [Posture](posture.md#compliance-policy) |
| SOC 2 and HIPAA | Starter rulesets mapped to the frameworks' requirements, to load and adjust in the console | [Baselines](baselines.md) |
| Process monitoring | Every process start, from ETW on Windows and Endpoint Security (`eslogger`) on macOS, in user mode, with polling as the fallback | [Agent](agent.md#platform-sensors) |
| Detection rules | Built-in rules for common ransomware and intrusion commands, plus your own rules on processes and sign-ins | [Alerts](alerts.md) |
| Sign-ins | Sign-ins, sign-outs, locks, failures and `sudo`/`su` on both platforms, with an alert on repeated failures | [Sign-ins](sign-ins.md) |
| DLP (audit) | Content inspection for PHI/PII, financial data, secrets and your own patterns, in files written to USB drives and cloud-sync folders, in browser uploads and pastes, in print jobs, and in mail sent from Apple Mail and Thunderbird. Findings keep only masked samples | [DLP](dlp.md) |
| Browser | URL rules (always, or only while the device isn't compliant), a block page that says why, and a force-installed extension in Chrome and Edge | [Browser](browser.md) |
| Notifications | Signed JSON webhooks, Slack and Splunk HEC | [Alerts](alerts.md#notifications) |
| Admin access | Single sign-on with OpenID Connect, four roles, optionally per organization; static admin tokens for break-glass and automation; a hash-chained audit log of every admin change | [Installation](install.md#5-sign-in-for-people-oidc) |

## What it doesn't do (yet)

Samara is honest about its limits; each page has a *Limits* or *Blind
spots* section. The main ones:

- **It observes; it doesn't block.** DLP rules can audit or alert, not warn
  or block. Detection rules alert; they don't kill processes. The
  browser's URL rules are the one thing that is enforced. Warning,
  blocking and app blocking are on the [roadmap](roadmap.md#next).
- **Everything the agent reports is self-reported.** A local administrator
  on the endpoint, or malware running as one, can stop the agent, forge
  its posture or hide events. "Compliant" means the device says it is
  configured correctly. Don't make it the only input to an access
  decision ([B6](security/boundaries.md#b6-endpoint-local-boundary)).
- **No kernel-level sensors.** File, network and removable-media events,
  and knowing which program wrote a file, need a Windows driver and Apple
  entitlements that aren't in place yet.
- **DLP sees only data on its way out,** through the channels above.
  There's no discovery of data at rest, no Outlook or webmail, no OCR, and
  some formats are read only as raw bytes ([DLP blind spots](dlp.md#blind-spots)).
- **No alert for devices that go silent,** and no email notifications yet
  ([coverage gaps](roadmap.md#coverage-gaps)).
- **No packaging.** You build the binaries from source and run the agent
  under a service manager of your own; there are no installers, signed
  releases or self-update yet ([release readiness](roadmap.md#release-readiness)).
- **One server process.** The database is SQLite, unencrypted at rest; use
  full-disk encryption on the server. A PostgreSQL backend for more than
  one process is planned.
- **The production root CA ceremony is manual.** `init-pki` writes the
  root key to disk; you move it offline yourself
  ([B5](security/boundaries.md#b5-pki-and-key-custody)).
