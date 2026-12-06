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
Otherwise the readout says `Out of sync` and shows the last error.

## Menu bar and notification area

`samara-tray` shows the same readout as an icon in the macOS menu bar or
the Windows notification area. Click it for the details. The icon's colour
and shape show the overall state:

| Icon | Meaning |
|---|---|
| green disc | In sync and compliant |
| amber ring | Needs a look: compliance unknown, stale or not evaluated, or local warnings |
| red disc with a bar | Not compliant, or not syncing with the backend |
| grey ring | Not enrolled, waiting for the first sync, or status unreadable |

It is display-only. Every menu item is disabled, and there is no Quit,
settings or any other action. It is not a running app as far as the user
is concerned: on macOS it is an accessory process (no Dock icon, not in
Cmd-Tab), and on Windows it has no window or taskbar button. It runs as the
logged-in user, re-reads `enrollment.toml`, `status.toml` and
`posture.toml` every 5 seconds, and never talks to the network or the
service. Open menus update in place. `samara-tray --print` writes what it would show to stdout.

Start it at login for every user:

- **macOS:** install the binary root-owned at `/Library/Samara/samara-tray`
  (not under `/usr/local`, which Homebrew may hand to a user) and
  [`deploy/macos/io.github.palmatum.samara.tray.plist`](../deploy/macos/io.github.palmatum.samara.tray.plist)
  to `/Library/LaunchAgents` (root:wheel, 0644). launchd starts one per GUI
  login and restarts it after a crash.
- **Windows:** install `samara-tray.exe` under `Program Files` and run
  [`deploy/windows/install-tray.ps1`](../deploy/windows/install-tray.ps1)
  elevated. It adds a quoted `HKLM\...\Run` entry, and refuses a binary
  outside `Program Files`.

Neither the binary nor any directory above it may be writable by users: it
runs in every user's session.

The tray only shows status the service demonstrably wrote. On macOS the data
directory and display files must be owned by root, not symlinks, and not
group- or world-writable; otherwise it shows "Status unavailable" with the
reason. Files over 1 MiB are refused.

## Deployment

Admins create an enrollment URL in the console's Enrollment tab (or
`POST /api/v1/orgs/{org}/enrollment-tokens`), which also shows these steps,
and deploy the agent with it. The URL names the server's agent address:
`agent_public_url`, or the organization's own, which an owner sets in
Settings (it must be a name in the server certificate; see
[pki.md](security/pki.md#reissuing-the-server-certificate)). It can differ
from the console's address, which may sit behind a TLS proxy: the agent port
must not, because agents pin Samara's own CA.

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
| `status` | Read-only status readout (also shown by `samara-tray`) |
| `scan <path>` | Developer tool: run the DLP engine over a file |

`--data-dir` / `SAMARA_DATA_DIR` overrides the data directory (development
only).

## Files

| Platform | Data directory |
|---|---|
| Windows | `C:\ProgramData\Samara` (the system's ProgramData folder, whatever `%ProgramData%` says) |
| macOS | `/Library/Application Support/Samara` |
| Linux (dev) | `/var/lib/samara` |

| File | Contents | Sensitivity |
|---|---|---|
| `identity.pem` | agent cert + intermediate + **private key** | Secret (0600) |
| `roots.pem` | pinned root CA(s): the agent's only trust anchors | Integrity-critical |
| `enrollment.toml` | agent id, org, server address | Low |
| `status.toml` | last sync, policy version, cert expiry, process sensor | Low (display only) |
| `posture.toml` | latest device health snapshot | Low (display only) |
| `browser.toml` | the organization's URL rules, for the browser host | Low (display only) |

Only the service writes the directory. On macOS and Linux it is root's
(`0755`, `identity.pem` `0600`, the rest `0644`). On Windows it is owned
by Administrators with a DACL that gives SYSTEM and Administrators full
control and users only the right to list it; `identity.pem` and
`roots.pem` are SYSTEM's and Administrators' only, and the display files
(and the browsers' host manifests) are readable by users. The agent sets
this as it creates each file, and puts it right at every start; it
refuses to use a directory another account made, or one that is a link.
The tray, `status` and the browser host believe the files only if nobody
else could have changed them.

## Platform sensors

| Capability | Windows | macOS |
|---|---|---|
| Process exec | ETW kernel process events ✔ | Endpoint Security exec via `eslogger` ✔ |
| Sign-ins | Security event log via `wevtutil` ✔ | Endpoint Security session, SSH, screen sharing, `su`/`sudo` and authentication events via `eslogger` ✔ |
| File activity | Minifilter driver | Endpoint Security file events |
| Blocking | Minifilter pre-op | ES `AUTH_*` events |
| Network | WFP callout | Network Extension |
| Removable media | Minifilter + volume events | DiskArbitration + ES mount |

Process starts use what each OS offers in user mode, with no driver or
Apple entitlement:

- **Windows:** a private real-time ETW kernel session named
  `Samara-Process`, with the process provider. The agent must run as
  Administrator or SYSTEM (the service does). Each event carries the
  command line and user, so even processes that exit at once are reported
  in full. The full executable path is looked up in the process table.
- **macOS 13+:** Apple's `/usr/bin/eslogger exec`, run by the agent as a
  supervised child. It needs root and **Full Disk Access** for the agent:
  grant it with an MDM PPPC profile, or by hand in System Settings → Privacy
  & Security → Full Disk Access.
- **Elsewhere, or when the native sensor can't run:** polling the process
  table every 2 seconds, which misses short-lived processes.

A native sensor that dies is restarted. When it can't run at all, or after
three failures within a minute each, the agent falls back to polling. It
tries the native sensor again every 10 minutes, so granting Full Disk Access
takes effect without a restart. `status` shows which sensor is running, and
how many process starts couldn't be sent (queue full) or were left out as
rapid repeats of the same command:

```
Process sensor  ETW (kernel process events)
Process sensor  Endpoint Security (eslogger); 2410 repeats not sent
Process sensor  polling (native sensor unavailable: eslogger exited: ERR_NOT_PERMITTED ...)
```

On macOS the same `eslogger` also reports sign-ins: signing in and out
at the login window, locking and unlocking, SSH and screen sharing
sessions, `su` and `sudo`, and failed password checks. It subscribes only
to the events that macOS version offers. On Windows the agent reads
sign-ins from the Security event log every 10 seconds. See
[sign-ins.md](sign-ins.md).

Arguments are capped (128 per process, 32 KiB in total, 4,096 characters
each). A command line cut by the caps ends with a `[samara: truncated]`
argument.

Observing is all these do. Blocking and file, network and removable-media
events need the macOS `com.apple.developer.endpoint-security.client`
entitlement (granted by Apple on request) with a System Extension, and on
Windows a kernel driver with an EV certificate and Microsoft attestation
signing.
