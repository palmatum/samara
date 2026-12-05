# Alerts

The alerts Samara raises, what each means, how to handle it, and how to
send alerts to other systems. Alerts are per organization, in the
console's **Alerts** tab and at `GET /api/v1/orgs/{org}/alerts`.

## Kinds

| Kind | Raised when | Resolved |
|---|---|---|
| `posture_check_failed` | A **required** check fails on a device: one the compliance policy makes required, or, without a rule, any check of severity medium or higher | Automatically, when the check passes, is made advisory or ignored, is accepted by an exception, or the device is revoked. It can't be resolved by hand |
| `detection` | A detection rule matches a process start or sign-ins | By an operator |
| `dlp_violation` | A data loss rule with `action: alert` matches a file, upload, paste or print job | By an operator |

Every alert has a severity: `info`, `low`, `medium`, `high` or
`critical`. A detection alert that fires again while open counts the hits
rather than opening another. Acknowledging an alert (operators and up)
records that it was seen; it doesn't resolve it.

All text in an alert that comes from the endpoint (host names, check
details, command lines, file paths) is self-reported and untrusted. A
local administrator can forge or suppress it: an alert is evidence, not
proof.

## Posture alerts

At most one is open per device and check. The detail says what the device
reported, such as "FileVault is Off." To handle one:

- fix the device (the alert resolves at the next posture report, at most
  one posture interval later);
- or, for a known and accepted case, add an exception for that check on
  that device;
- or, if the check doesn't apply to your environment, make it advisory or
  ignored in the compliance policy.

`browser_extension` failing means the agent had to put the browser
policy back because someone changed or removed it, or couldn't set it.
See [Managed browsers](browser.md#managed-browsers).

A device opens at most 20 alerts an hour, and an organization keeps at most
10,000 (open ones are never evicted). See [Posture alerts](posture.md#alerts).

## Detection rules

Built in, on for every organization unless turned off:

| Id | Title | Severity |
|---|---|---|
| `encoded_powershell` | PowerShell run with an encoded command | high |
| `shadow_copy_deletion` | Volume shadow copies deleted | critical |
| `shadow_copy_deletion_wmic` | Volume shadow copies deleted (WMIC) | critical |
| `event_log_cleared` | Windows event log cleared | high |
| `recovery_disabled` | Windows recovery disabled | critical |
| `certutil_download` | certutil used to download a file | medium |
| `macos_sip_disabled` | System Integrity Protection disabled | critical |
| `macos_gatekeeper_disabled` | Gatekeeper disabled | high |
| `failed_sign_ins` | Repeated failed sign-ins (5 within 10 minutes on one device) | medium |

The SOC 2 and HIPAA [baselines](baselines.md) add 19 more. Your own
rules are set in **Policies** (policy admins), or with
`PUT /api/v1/orgs/{org}/detections`, and match one of:

- `process`: `executable`, `command_line`, `user`, `signer`, `sha256`;
- `sign_in`: kind, user, method, source, optionally a count within a
  time window ([Sign-ins](sign-ins.md#alerts));
- `file`: path and operation.

Patterns match exactly, by prefix (`abc*`), suffix (`*abc`) or substring
(`*abc*`), case-insensitively. They aren't regular expressions.

What agents report limits what rules can see:

- `signer` is reported on macOS (the team or signing id), not yet on
  Windows; agents don't compute `sha256` yet;
- agents don't report file events yet (they need the kernel-level
  sensors), so `file` rules don't match anything today;
- a command run inside a PowerShell session starts no process and isn't
  seen.

See the [baselines' blind spots](baselines.md#blind-spots-and-gaps) for
more. To handle a detection alert, look at the device's events in the
console, decide whether it was expected (an admin's own tool, say), and
resolve it. If a rule is noisy, narrow it or turn a built-in off with
`disabled_builtin`.

## Data loss alerts

A data loss alert names the rule, the classifiers, the counts, the channel
and the file. It never carries the masked samples: those are in the
finding, in the **Data loss** tab. A finding from a rule the organization's
policy no longer has (an agent with an older policy) still alerts, at
`high`. See [Findings on the server](dlp.md#findings-on-the-server).

Expect some findings for files coming in: a file a sync client downloads
is a write too, and is reported like one going up
([DLP blind spots](dlp.md#blind-spots)).

## Notifications

Every alert that opens, and unless `resolved = false` every one that
resolves, is posted to each `[[notify]]` destination in
`samara-server.toml`. Destinations are configured only there, never
through the API, and only over `https://`. Secrets live in mode-0600
files. The example config shows all three:

| `format` | Sends |
|---|---|
| `json` (default) | The alert as JSON, signed with HMAC-SHA256 when `secret_file` is set |
| `slack` | A Slack incoming-webhook message; keep the URL in `url_file` |
| `splunk` | A Splunk HTTP Event Collector event; the `Authorization` value in `authorization_file` |

Each destination can be limited with `min_severity` (default `medium`) and
`orgs`. A destination without `orgs` gets every organization's alerts.

A JSON notification has `type` (`alert.opened` or `alert.resolved`, also in
the `x-samara-event` header), a `delivery` id, `at_ms`, the `org` (id and
name) and the `alert`. With `secret_file`, verify the
`x-samara-signature: t=<ms>,v1=<hex>` header: an HMAC-SHA256 with the
secret over `<t>.<body>`. Refuse old timestamps, and de-duplicate on
`delivery`, since delivery is at least once.

Delivery is in order per destination, retried with backoff for up to a
day, and survives restarts. A destination that stays down long enough
misses the oldest alerts: watch for the `notify:` log lines listed in
[Monitoring](operations.md#monitoring). Details and gaps:
[B11](security/boundaries.md#b11-alert-notifications-outbound).

There's no email destination yet, and no alert for a device that stops
reporting ([coverage gaps](roadmap.md#coverage-gaps)).
