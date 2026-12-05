# Device posture (health checks)

The agent periodically checks the security configuration of its endpoint
and reports the facts to the backend. The backend judges them against the
organization's [compliance policy](#compliance-policy) and opens
[alerts](#alerts) for devices that fall out of compliance. End users see
the result as **Compliance** and **Device health** in `samara-agent status`.

> **Posture is self-reported.** A local administrator, or malware running
> as administrator, can make every check read PASS (by stopping the agent,
> patching it, or tampering with the OS tools it calls). "Compliant" means
> "the device says it is configured correctly", not "the device is proven
> safe". Never make it the *only* input to an access decision. See boundary
> B6 in [security/boundaries.md](security/boundaries.md).

## Checks

| ID | Windows | macOS | Severity |
|---|---|---|---|
| `firewall` | Windows Firewall: every profile from `Get-NetFirewallProfile -PolicyStore ActiveStore` is enabled. WARN if a profile's default inbound action is Allow. A registered third-party firewall is named in the detail but doesn't change the result | Application Firewall global state (`socketfilterfw --getglobalstate`) | high |
| `firewall_third_party` | An enabled firewall product registered with Windows Security Center (SecurityCenter2). Registered but disabled = FAIL. None registered: `not_applicable` while Windows Firewall is on, FAIL when it is off | — | low (advisory by default) |
| `firewall_stealth` | — | Stealth mode (`socketfilterfw --getstealthmode`); off = WARN | low |
| `disk_encryption` | BitLocker on `%SystemDrive%` is `FullyEncrypted` with protection `On` | FileVault (`fdesetup status`) | high |
| `antivirus` | Microsoft Defender in Normal (active) mode with real-time protection on and signatures ≤ 7 days old; otherwise the best enabled product registered in SecurityCenter2 | — (XProtect is always on; no check) | high |
| `secure_boot` | `Confirm-SecureBootUEFI` | — | medium |
| `tpm` | `Get-Tpm`: present and ready | — | medium |
| `uac` | `EnableLUA` = 0 is FAIL (absent = `unknown`); `ConsentPromptBehaviorAdmin` = 0 (elevate without prompting) is WARN | — | high |
| `sip` | — | System Integrity Protection (`csrutil status`) | high |
| `gatekeeper` | — | `spctl --status` | medium |
| `os_version` | `Major.Minor.Build.UBR` from the registry, e.g. `10.0.26100.2314` | `sw_vers -productVersion` | medium |
| `os_updates` | Days since the newest installed hotfix (`Get-HotFix`): ≤ 35 PASS, ≤ 60 WARN, else FAIL. A pending reboot downgrades PASS to WARN | Pending macOS updates from the softwareupdate preferences: WARN while one is pending, FAIL once it has been offered for more than 30 days, `unknown` if the offer date can't be read. With nothing pending, WARN if the last successful check is older than 14 days | medium |
| `screen_lock` | Machine inactivity limit (`InactivityTimeoutSecs`) if set; otherwise the password-protected screen saver of every loaded user profile, worst case wins | `sysadminctl -screenLock status` delay plus `pmset` display sleep | medium |
| `browser_extension` | Browser management ([browser.md](browser.md#managed-browsers)): FAIL when the agent had to put the extension's install policy, its host or the private-window settings back since the last report, or couldn't set them; PASS while they're in place; `not_applicable` while the organization manages no browser | Same | high |

The agent's own pass mark for `screen_lock` is "locks within 900 s". For
`os_version` the agent only reports the version; the minimum is set by the
compliance policy.

Some checks also send a machine-readable `value`, which the server uses for
org thresholds:

| ID | `value` |
|---|---|
| `os_version` | The dotted version string |
| `screen_lock` | Idle seconds until the screen locks; `0` = never |
| `os_updates` | Windows: days since the last update. macOS: days the oldest pending update has been offered |

### States

| State | Meaning |
|---|---|
| `pass` | The control is in its recommended state |
| `fail` | The control is off |
| `warn` | On but weaker than recommended, e.g. encryption in progress, BitLocker suspended, stale signatures, SIP custom configuration, an update pending |
| `unknown` | The agent could not tell: the tool is missing, errored, timed out, needs privileges, or printed output it doesn't recognize |
| `not_applicable` | Not checked on this platform (Linux dev builds report a single `platform` check) |

The parsers are conservative: output they don't recognize is always
`unknown`, never `pass`. On macOS they match whole lines of stdout only.
The server applies the same rule: a state value it doesn't recognize is
stored as `unknown`.

### Privileges

Several checks need administrator rights: BitLocker, Secure Boot, TPM, and
some Defender fields on Windows; the screen-lock delay on macOS. In
production the agent runs as SYSTEM or root. A non-elevated development run
reports these as `unknown`.

## Schedule and delivery

- Checks run at service start, then every `posture_interval_secs` from the
  org policy. 0 means the default of 15 minutes. The agent clamps the value
  to the range [60 s, 24 h]. A policy change reschedules the next run.
  A change in `browser_extension` (something put back, a problem starting
  or ending) runs the checks at once, so it's reported and alerted
  straight away. A repair is reported once: the next run passes again
  unless something else had to be put back. Since the check is high, a
  repair makes the device non-compliant until then (at most one posture
  interval) unless the compliance policy makes it advisory.
- Every run produces a `PostureReport`. It goes into a latest-wins outbox,
  and the sync loop uploads it straight away (it doesn't wait for the next
  heartbeat). The report stays in the outbox until the server has accepted
  it, so a failed upload is retried rather than lost.
- The server refreshes the device's `received_ms` and re-evaluates
  compliance on every report. If a stream carries several reports, only
  the newest valid one is applied. It writes an event only when some check's
  **state** changed, so the event log is not filled with repeats.
- Event severity is the highest severity among failing checks. Any
  warnings make it `low`, and an all-clear report is `info`.
- The latest result is also written to `posture.toml` in the data directory
  for the status readout.

```sh
# Check every hour for this org
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"posture_interval_secs": 3600}' \
  http://127.0.0.1:8080/api/v1/orgs/$ORG/policy
```

Note that `PUT /policy` replaces the whole policy document. Include your
existing `dlp_rules` and `collectors` when you change the interval.

## Compliance policy

Compliance is decided **on the server only**. Agents report facts; the org
policy decides what they mean. The verdict is sent back to the agent in the
heartbeat and in the response to each posture upload, but only for
display: the agent never acts on it.

```sh
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/api/v1/orgs/$ORG/compliance -d '{
  "rules": [
    {"check": "firewall", "platform": "windows", "mode": "ignore"},
    {"check": "firewall_stealth", "mode": "required"},
    {"check": "tpm", "mode": "advisory"}
  ],
  "min_os_version": {"windows": "10.0.26100.2314", "macos": "15.6"},
  "max_screen_lock_secs": 300,
  "unknown_is_noncompliant": false,
  "stale_after_secs": 86400
}'
```

| Field | Meaning |
|---|---|
| `rules[].check` | A check id from the table above. Unrecognized ids are accepted (for newer agents) but returned as `warnings` in the PUT response, so a typo is visible |
| `rules[].mode` | `required`: a FAIL makes the device non-compliant and opens an alert. `advisory`: shown to admins, never affects compliance. `ignore`: not evaluated, shown as "ignored" to the user |
| `rules[].platform` | Optional `windows` or `macos`. A platform rule beats a general rule for the same check |
| default mode | Checks without a rule: severity medium or higher is `required`, low and info are `advisory` |
| `min_os_version` | Per platform; compared numerically per dotted component (`14` = `14.0`). Below the minimum is FAIL; an unparseable reported version is `unknown` |
| `max_screen_lock_secs` | 1–86400. Overrides the agent's 900 s pass mark; "never locks" is always FAIL |
| `unknown_is_noncompliant` | Treat a required check the agent couldn't determine as a failure (and alert on it) |
| `stale_after_secs` | 0 (= 24 h) or 300–2592000. A device whose last report is older is `stale` |

`PUT` replaces the whole compliance policy and returns its new `version`
plus any `warnings`. Unknown fields, unknown platforms, malformed check ids,
duplicate (check, platform) rules, more than 256 rules, and out-of-range
values are rejected with 422. Every device in the org is re-evaluated
immediately: ignoring a check closes its open alerts at once.

A required check can't pass by being absent. If a platform-specific
`required` rule, `min_os_version` or `max_screen_lock_secs` applies to a
device and the device doesn't report that check (an old or tampered
agent), it counts as `unknown`, and as a failure under
`unknown_is_noncompliant`.

Platform rules and minimums follow the platform the agent declared at
enrollment. Like all posture, that is self-reported (B6): an agent that
claims to be Linux escapes Windows and macOS rules. Set
`unknown_is_noncompliant` and watch for unexpected platforms in the agent
list.

A WARN never makes a required check fail. Use the thresholds (for example
`max_screen_lock_secs`) when you need something stricter than the agent's
own judgement.

### Device states

| State | Meaning |
|---|---|
| `compliant` | No required check fails (other than ones accepted by an exception) |
| `noncompliant` | At least one required check fails |
| `unknown` | No failures, but a required check is `unknown` |
| `stale` | The last report is older than `stale_after_secs`. Takes precedence over the others |
| `not_evaluated` | No posture report yet |

### Example: a third-party firewall on Windows

Some endpoint suites turn Windows Defender Firewall off and run their own.
`firewall` then fails. If the org has accepted that product, ignore
`firewall` on Windows and require `firewall_third_party` instead, so a
device with *no* firewall still fails:

```json
{"rules": [
  {"check": "firewall", "platform": "windows", "mode": "ignore"},
  {"check": "firewall_third_party", "platform": "windows", "mode": "required"}
]}
```

Security Center entries are registered by the products themselves and can
outlive an uninstall, which is why the agent never treats them as
equivalent to Windows Firewall on its own. If the product doesn't register
at all, ignore `firewall` on Windows and accept the risk.

### Exceptions for one device

Some devices can't pass a required check, and that is accepted: a virtual
machine without Secure Boot or a TPM, say. Rather than weakening the
policy for everyone, a policy admin accepts the check on that device
only, with a reason:

```json
POST /api/v1/orgs/{org}/exceptions
{"agent_id": "…", "check": "secure_boot", "reason": "VM: no Secure Boot", "expires_in_days": 365}
```

- While it is in force, the check's outcome is `excepted` (shown as
  *Accepted*, with who accepted it and why), it is listed under `excepted`
  in the evaluation, and it doesn't make the device non-compliant or
  unknown. Its open alert resolves at once.
- It applies only where the check would count against the device: a
  required check that fails, is undetermined, or isn't reported. A passing
  check still shows as passing, so a device that gets fixed is visible.
  Advisory and ignored checks are unaffected.
- It can be made for a check that passes now (say, for a VM before its
  first report), and an exception left in place covers the check if it
  fails again later. Revoke exceptions a device no longer needs, or give
  them an expiry.
- `reason` is required (1–500 characters, no control characters).
  `expires_in_days` (1–365) is optional; without it the exception lasts
  until revoked. One per device and check at a time, at most 64 per device.
- `POST /api/v1/orgs/{org}/exceptions/{id}/revoke` ends it, and the alert
  reopens at once. An expired exception stops counting when it expires;
  the alert reopens on the device's next posture report.
- Exceptions are never deleted: revoked and expired ones stay listed with
  who accepted and revoked them. Creating and revoking are audit-logged
  with the device, check and reason.

In the console: open the device and use *Accepted exceptions* under its
checks (policy admins and owners).

## Alerts

When a required check fails, the server opens an alert of kind
`posture_check_failed`:

- There is at most one open alert per (device, check). It is resolved
  automatically when the check passes, is ignored or made advisory by
  policy, is accepted on the device by an exception, or the device is
  revoked.
- At most 20 new alerts per device per hour; extra ones are counted and
  logged, not stored. This stops a flapping or hostile agent from flooding
  the org's alert list.
- Each org keeps at most 10,000 alerts. Resolved alerts are evicted
  oldest first. Open alerts are never evicted: if the org is full of open
  alerts, new ones are refused and logged (`posture alert rate limit
  reached`) until some resolve.
- Acknowledging an alert records when it was seen (`acknowledged_ms`); it
  doesn't resolve it. Admin tokens are not yet per-person, so there is no
  "who".

Alerts are sent to the webhook, Slack and Splunk destinations configured
in `samara-server.toml` ([notifications](alerts.md#notifications)). There
is no email destination yet.

## Admin API

| Route | |
|---|---|
| `GET /api/v1/orgs/{org}/agents` | Each agent includes a `posture` summary (`received_ms`, `pass`, `fail`, `warn`, `unknown`) and its `compliance` state |
| `GET /api/v1/orgs/{org}/agents/{id}/posture` | Full latest report |
| `GET /api/v1/orgs/{org}/agents/{id}/compliance` | Evaluation: state, failing, ignored and excepted checks, and per check the reported state, the outcome after policy and exceptions, and the reason |
| `GET /api/v1/orgs/{org}/exceptions?agent=ID` | Exceptions, newest first (max 1000), each with `state`: `active`, `expired` or `revoked` |
| `POST /api/v1/orgs/{org}/exceptions` | Accept a check on one device (policy admin). 201; 404 for a device not in this org or revoked; 409 if one is already in force or the device has 64 |
| `POST /api/v1/orgs/{org}/exceptions/{id}/revoke` | 204, or 404 if there's no unrevoked exception with that id in this org (policy admin) |
| `GET` / `PUT /api/v1/orgs/{org}/compliance` | The org's compliance policy |
| `GET /api/v1/orgs/{org}/alerts?status=open\|resolved\|all&limit=N` | Newest first; default `open`, limit 100 (max 1000) |
| `POST /api/v1/orgs/{org}/alerts/{id}/acknowledge` | 204, or 404 if the alert isn't in this org |

Use `received_ms` (server clock) for freshness, not `reported_ms` (agent
clock).

```json
{
  "reported_ms": 1764770000000,
  "received_ms": 1764770000412,
  "checks": [
    {"id": "disk_encryption", "title": "Disk encryption (FileVault)",
     "state": "fail", "severity": "high", "detail": "FileVault is Off."},
    {"id": "os_version", "title": "OS version", "state": "pass",
     "severity": "medium", "detail": "macOS 15.6", "value": "15.6"}
  ]
}
```

All text in these responses comes from endpoints and is untrusted. The
server strips control and invisible formatting characters, but anything
that renders it (a future web console, a SIEM) must still escape it for its
own output format.

## How the checks run safely

The agent is privileged, so running OS tools is attack surface
(`crates/samara-agent/src/posture/exec.rs`):

- **Absolute paths only.** There is no `PATH` lookup, so a planted binary
  can't hijack a check. Relative paths are refused.
- **No shell.** Argument vectors are fixed and never built from external
  input.
- On Windows, the PowerShell script is a compile-time constant passed via
  `-EncodedCommand` with `-NoProfile -NonInteractive`, from
  `%SystemRoot%\System32\WindowsPowerShell\v1.0`. It prints a single JSON
  object, so the agent never parses localized console text. No console
  window is created.
- **Minimal environment.** The environment is cleared on every OS. Unix
  gets a fixed `PATH` and the `C` locale; Windows gets only `SystemRoot`,
  `windir`, `SystemDrive`, `ComSpec`, a `PATH` of System32 and PowerShell,
  `PSModulePath` limited to the system modules, and `TEMP`. A hostile
  `PSModulePath` or similar can't inject code into a check.
- stdin is closed. Every run has a timeout (20 s per tool on macOS, 90 s
  for the PowerShell call) and kill-on-drop. At most 1 MiB per stream is
  kept in memory; the rest is read and discarded so the tool can't block.
- Text is collapsed to one line, stripped of control and invisible
  formatting characters (bidi overrides, zero-width, tag characters), and
  capped: 300 characters for detail, 64 for value. The server sanitizes it
  again, because it doesn't trust the agent's output either.

## Tested on

- macOS 27.0.1 (arm64): full test suite, plus a live server and root agent.
  Alerts opened and resolved as expected when the policy changed.
- Windows 11 Pro 26H2, PowerShell 5.1: the posture module's tests, plus a
  live `collect()` through the hardened runner. Every check gave a definite
  result in about 3 s.
- CI runs `real_agent_checks_are_accepted` on Windows and macOS runners.

## Known limitations

- Wording of the macOS tools varies between releases. Output the parsers
  don't recognize becomes `unknown`; check new OS releases before relying
  on them.
- Windows screen lock: sleep followed by "require sign-in on wake" is not
  credited, and only loaded user profiles are read. Settings applied by
  MDM/Intune CSPs, rather than group policy, may not be seen. Set
  `InactivityTimeoutSecs` (Interactive logon: machine inactivity limit)
  for a reliable result.
- macOS screen lock: the screensaver idle time and configuration profiles
  are not read, only display sleep plus the lock delay.
  The daemon reads the delay as root. On the test bed that matched the
  console user's value, but with several users, or nobody logged in, it
  may not reflect the person at the keyboard.
- BitLocker: only the system drive is checked.
- SecurityCenter2 data (third-party firewall and antivirus) is
  self-registered by those products. It decides `firewall_third_party`, and
  `antivirus` when Defender isn't the active product.
- macOS: the `pf` packet filter and third-party firewalls are not
  inspected. There is no antivirus check.
- Windows updates are judged by the newest hotfix date, not by querying
  Windows Update for available updates.
- `stale` is computed when a device is evaluated (on report, on policy
  change, or when an admin reads it); no alert is raised for a device that
  goes silent.
- Alerts are not delivered by email yet (webhooks, Slack and Splunk are,
  see [notifications](alerts.md#notifications)).
- The server keeps the last posture of a revoked agent for the record; it
  is no longer updated and its alerts are resolved.
