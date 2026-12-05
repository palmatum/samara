# Sign-ins

Samara records who signs in to each device, and how, and alerts on
repeated failures. This is log-in monitoring: HIPAA 164.308(a)(5)(ii)(C),
and SOC 2 CC6.1 and CC7.2.

## What is recorded

| Kind | Meaning |
|---|---|
| `logon` | Someone signed in |
| `logoff` | Someone signed out |
| `lock`, `unlock` | The screen was locked or unlocked |
| `logon_failed` | A sign-in was refused |
| `elevation` | Someone switched user (`sudo`, `su`) |
| `elevation_failed` | Switching user was refused |

Each sign-in has the account, the method (`console`, `remote_desktop`,
`ssh`, `screen_sharing`, `network`, `sudo`, `su` or `other`), where it came
from (an address, when there is one) and a short detail: why it failed,
who ran `sudo` and which program. Passwords are never collected, and nor
are `sudo` arguments.

The console shows a device's latest 50 sign-ins on its detail page. The API
lists them per organization or device, newest first:

```
GET /api/v1/orgs/{org}/sign-ins?agent={device}&limit=200
```

Any role can read them (viewer and up). At most 1,000 come back per call.
The server keeps the latest 5,000 per device and 100,000 per organization.
Each sign-in also appears in the event log as one line.

## Platforms

- **macOS 13+:** from Endpoint Security through `eslogger`, which the agent
  already runs for process starts (root and Full Disk Access, see
  [agent.md](agent.md)). It subscribes to the login window, SSH, screen
  sharing, `login`, `su`, `sudo` and authentication events that the
  installed macOS offers. Failed password checks at the login window,
  the screen saver and screen sharing come from authentication events. A
  refused SSH key isn't counted as a failure: clients offer keys in turn,
  so a key that doesn't fit is normal. A failed `sudo` counts once,
  however many of its three tries were wrong.
- **Windows:** from the Security event log, read every 10 seconds with
  `wevtutil` (the agent runs as SYSTEM). Console, remote desktop and
  OpenSSH sign-ins, unlocks, failed sign-ins (with the reason, such as
  "wrong password" or "account locked out") and sign-outs are recorded.
  Windows logs one sign-in several times (one per token, and twice per
  OpenSSH connection); Samara reports it once. OpenSSH sign-outs aren't
  reported on Windows. Locks need the "Other Logon/Logoff Events" audit policy, which
  is off by default:

  ```
  auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable
  ```

  "Logon" auditing (success and failure) is on by default and is
  required. Network logons to file shares aren't reported (there are too
  many), nor are failures of services and scheduled tasks started by the
  system. Sign-ins from before the agent started aren't read. Each is
  recorded at the time Windows logged it, not when the agent read it: a
  device that sleeps right after an unlock reports it on waking, with the
  time it happened. A domain
  account shows as `DOMAIN\user`, a Microsoft account as
  `MicrosoftAccount\name`.

A failed sign-in records the user name as it was typed. A
user who types their password into the name field leaves it in the
record, as the operating system's own log does; treat sign-in records as
sensitive.

## Alerts

The built-in rule `failed_sign_ins` ("Repeated failed sign-ins", medium)
raises an alert when a device reports 5 failed sign-ins or user switches
within 10 minutes. The failures can come from different syncs. Further
failures add to the open alert rather than opening new ones. The alert says
how many, over what time, and which users, methods and sources (up to
five of each).

Detection rules can match sign-ins too. In the console pick "Sign-ins" in
the rule editor, or in JSON:

```json
{"id": "rdp_any", "title": "Remote desktop sign-in", "severity": "low",
 "sign_in": {"kind": ["logon"], "method": ["remote_desktop"]}}

{"id": "service_fails", "title": "Service account failures", "severity": "high",
 "sign_in": {"kind": ["logon_failed"], "user": ["svc-*"],
             "at_least": 2, "within_minutes": 1}}
```

`user`, `method` and `source` take the same patterns as other rules
(exact, `abc*`, `*abc`, `*abc*`, case-insensitive). Without `at_least`
and `within_minutes` every matching sign-in alerts. With them (2-1,000
sign-ins within 1-1,440 minutes, both or neither) the rule alerts when
that many match on one device. Turn the built-in off with
`"disabled_builtin": ["failed_sign_ins"]`.

## Limits

Sign-ins are reported by the agent, like all telemetry: an administrator
of the device can stop or forge them, so an alert is evidence, not proof.
A timestamp later than when the event reached the server is treated as
arriving then. See boundaries B6 and B8 in
[security/boundaries.md](security/boundaries.md).
