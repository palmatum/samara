# The Samara endpoint agent

## What end users see

Nothing to configure. The only interface is a read-only status readout:

```text
$ samara-agent status
Samara agent 0.1.0
  Based on Samara (https://github.com/palmatum/samara)
  Organization:    Acme Corp
  Agent ID:        4f0c…
  Server:          agents.example.com:8443
  Status:          In sync
  Last sync:       12s ago
  Policy version:  4
  Cert expires:    in 27d
  Compliance:      Not compliant (see items marked FAIL)
  Device health:   2 items need attention (checked 3m ago)
    [ignored] Firewall                       Firewall is disabled. (State = 0)
    [FAIL   ] Disk encryption (FileVault)    FileVault is Off.
    [pass   ] System Integrity Protection    System Integrity Protection status: enabled.
    [warn   ] OS updates                     macOS 15.7 available for 4 days
```

Device health comes from the posture checks (firewall, disk encryption,
antivirus, Secure Boot / SIP, OS version and updates, screen lock, and so
on). **Compliance** is the backend's verdict under the org's policy, so the
user sees what the organization actually requires: `FAIL` marks a check
the org counts against compliance, and `ignored` marks one the org has
decided not to evaluate (for example a known third-party firewall). Ignored
checks don't count as needing attention. When the agent is out of sync, the
verdict is marked "(as of last sync)". See [posture.md](posture.md).

`In sync` means the last sync succeeded within 3 heartbeat intervals.
Otherwise the readout says `Out of sync` and shows the last error. A tray and
menu-bar indicator reading the same `status.toml` is planned.

## Deployment

Admins create an enrollment URL on the backend
(`POST /api/v1/orgs/{org}/enrollment-tokens`) and deploy the agent with it:

```sh
# Preferred: keep the token out of the process list
echo "$ENROLL_URL" | samara-agent enroll -
# or
SAMARA_ENROLL_URL="$ENROLL_URL" samara-agent enroll
```

- **Treat the URL as a secret.** Anyone holding it can enroll a device into
  that organization until it expires or is revoked. Use the shortest
  practical TTL. For MDM mass rollout, use an unlimited-use token with a TTL
  that covers the rollout window, then revoke it.
- The `ca=` pin makes first contact MITM-proof. Never strip it. The agent
  refuses URLs without it.
- Re-enrolling requires removing the data directory (uninstall).
- If an agent's identity is copied to another machine, the server detects
  it at the next certificate rotation and revokes the agent. Re-enroll it.

## Commands

| Command | Purpose |
|---|---|
| `enroll <url>` | One-time setup |
| `run` | Run the service in the foreground (service wrappers TBD) |
| `status` | Read-only status readout |
| `scan <path>` | Developer tool: run the DLP engine over a file |

`--data-dir` / `SAMARA_DATA_DIR` overrides the data directory (development
only).

## Files

| Platform | Data directory |
|---|---|
| Windows | `%ProgramData%\Samara` |
| macOS | `/Library/Application Support/Samara` |
| Linux (dev) | `/var/lib/samara` |

| File | Contents | Sensitivity |
|---|---|---|
| `identity.pem` | agent cert + intermediate + **private key** | Secret (0600) |
| `roots.pem` | pinned root CA(s): the agent's only trust anchors | Integrity-critical |
| `enrollment.toml` | agent id, org, server address | Low |
| `status.toml` | last sync, policy version, cert expiry | Low (display only) |
| `posture.toml` | latest device health snapshot | Low (display only) |

## Platform sensors (roadmap)

| Capability | Windows | macOS |
|---|---|---|
| Process exec | ETW Kernel-Process | Endpoint Security `NOTIFY_EXEC` |
| File activity | Minifilter driver | Endpoint Security file events |
| Blocking | Minifilter pre-op | ES `AUTH_*` events |
| Network | WFP callout | Network Extension |
| Removable media | Minifilter + volume events | DiskArbitration + ES mount |

macOS needs the `com.apple.developer.endpoint-security.client` entitlement
(granted by Apple on request) and ships as a System Extension. Windows kernel
components need an EV certificate and Microsoft attestation signing. The
current process collector polls the process table on every OS, as a
development fallback.
