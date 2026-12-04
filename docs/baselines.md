# Framework baselines

Samara ships starter rulesets ("baselines") for SOC 2 and HIPAA. In the
console's **Policies** tab, pick a framework to see:

- its requirements that endpoints can support;
- the Samara checks, settings, detection rules and data loss rules that
  cover each one;
- whether the organization's policy has each requirement in place,
  counting unsaved edits.

**Load its ruleset into the forms** fills the compliance and detection
forms, and nothing is applied until you review them and save each one:

- Compliance settings are replaced.
- Detection rules and data loss rules are added to the organization's own
  rules. A rule that already exists with the same id is kept.
- Built-in rules you turned off stay off.

To take only part of a framework, use **Add** next to any item that isn't
in place, or **Add all** for everything a requirement still lacks. That
adds just those items to the forms and keeps the rest of your policy:

- A check is added with the baseline's mode for each platform only where
  it is weaker now. A stricter mode is kept. A check with no rule gets the
  server's default, which is at least advisory, so it already meets an
  advisory baseline rule.
- A setting is tightened to the baseline's value: a longer screen lock is
  shortened and an older minimum OS is raised. A stricter value is kept.
- A missing detection or data loss rule is added. Your own rule with the
  same id is kept. A rule counts as in place only if it is the same as the
  baseline's: the same classifiers, channels, action and severity.

Nothing is saved until you save each section.

After that, change anything to fit your environment, such as minimum OS
versions or screen lock time.

The baselines are compiled into the server (`crates/samara-server/src/baselines.json`)
and served read-only at `GET /api/v1/baselines` to any signed-in admin.
Tests check that each one passes the same validation as a policy you save
(data loss rules included),
that every requirement is backed by at least one check or rule, and that
HIPAA is at least as strict as SOC 2.

## What this is and isn't

The baselines cite control IDs only: SOC 2 Trust Services Criteria and
HIPAA Security Rule sections (45 CFR Part 164, Subpart C). Requirement
titles and summaries are written for Samara. HIPAA section titles follow
the regulation's headings. SOC 2 titles are short labels of our own, and
the AICPA criteria text is not reproduced.

A baseline is technical evidence for some requirements, not compliance by
itself. Posture is reported by the device (boundary B6). What Samara gives
an auditor:

- per-device compliance state over time;
- alerts with open, acknowledge and resolve times;
- the hash-chained audit log of every policy change.

Most framework requirements are organizational (policies, training,
vendors, physical security) and outside what an endpoint agent can show.

## SOC 2 (Security) endpoint baseline

SOC 2 (Trust Services Criteria, Security). Laptop and desktop hardening and tamper detection that supports SOC 2 Security criteria: encryption, firewall, malware protection, patching, screen lock.

Minimum OS: Windows 10.0.26100, macOS 15.0. Screen lock within 15 minutes. Undetermined required checks are unknown, not failures. 19 detection rules besides the built-in ones, and 3 data loss rules.

| Requirement | How Samara supports it |
|---|---|
| CC4.1 Ongoing evaluation of controls | Every device is re-evaluated continuously against a versioned policy. |
| CC6.1 Logical access security | Encryption, screen lock and firewall are required; credential theft raises an alert. |
| CC6.3 Least privilege | Admin rights need an explicit elevation (UAC). |
| CC6.6 Protection at the system boundary | The host firewall must be on; turning it off raises an alert. |
| CC6.7 Protecting data in transit and on devices | Disks are encrypted, and removing encryption raises an alert. Sensitive data copied off devices is recorded, and secrets and card data raise alerts. |
| CC6.8 Preventing malicious software | Anti-malware and platform protections are required; tampering raises an alert. |
| CC7.1 Detecting configuration changes | Security settings are checked continuously; weakening them raises an alert. |
| CC7.2 Monitoring for anomalies | Detections for attacker behaviour, routed to your alert destinations. |
| CC7.3 Evaluating security events | Alerts carry the evidence (device, process, command line) for triage. |
| CC7.5 Recovery from incidents | Deleting backups or shadow copies raises an alert. |
| CC8.1 Change management (patching) | OS updates and a minimum OS version are enforced. |

## HIPAA Security Rule endpoint baseline

HIPAA Security Rule (45 CFR Part 164, Subpart C). Stricter baseline for workstations that handle ePHI: encryption and malware protection on every platform, 10-minute screen lock, undetermined checks fail.

Minimum OS: Windows 10.0.26100, macOS 15.0. Screen lock within 10 minutes. Undetermined required checks fail. 19 detection rules besides the built-in ones, and 4 data loss rules.

| Requirement | How Samara supports it |
|---|---|
| 164.308(a)(1)(ii)(B) Risk management | Patch level and supported OS versions are enforced on every device. |
| 164.308(a)(1)(ii)(D) Information system activity review | Detections raise alerts for review; devices that stop reporting go stale; undetermined checks count as failures. |
| 164.308(a)(3)(i) Workforce security | Admin rights need an explicit elevation (UAC). |
| 164.308(a)(5)(ii)(A) Security reminders | Pending OS updates are flagged on each device. |
| 164.308(a)(5)(ii)(B) Protection from malicious software | Anti-malware and platform protections are required; tampering with them raises an alert. |
| 164.308(a)(5)(ii)(D) Password management | Attempts to steal stored passwords (keychain dumps, fake password prompts) raise alerts. |
| 164.308(a)(7)(ii)(A) Data backup plan | Deleting backups or shadow copies raises an alert. |
| 164.308(a)(8) Evaluation | Every device is re-evaluated continuously against a versioned policy. |
| 164.310(b) Workstation use | Workstations lock when idle. |
| 164.310(c) Workstation security | Host firewall and platform integrity are required on workstations. |
| 164.310(d)(1) Device and media controls | Disks are encrypted, so lost or stolen devices don't expose ePHI. ePHI and identifiers copied to removable media are recorded and raise alerts. |
| 164.312(a)(1) Access control | Least privilege is enforced, and credential theft attempts raise alerts. |
| 164.312(a)(2)(iii) Automatic logoff | The screen locks after at most 10 minutes idle. |
| 164.312(a)(2)(iv) Encryption and decryption | Full-disk encryption is required; turning it off raises an alert. |
| 164.312(b) Audit controls | Process activity is recorded; clearing logs or killing the agent raises an alert. |
| 164.312(c)(1) Integrity | Platform integrity protections are required; destroying backups raises an alert. |
| 164.312(e)(1) Transmission security | The host firewall must be on. ePHI and card data sent off devices (cloud sync, uploads, email) raise alerts. |

## Data loss rules

Both baselines look for sensitive data leaving devices on every channel,
with built-in classifiers only:

| Rule | Classifiers | SOC 2 | HIPAA |
|---|---|---|---|
| ePHI leaving devices (`dlp_ephi`) | SSN, Medicare MBI, medical record number | | alert, high |
| Keys and tokens leaving devices (`dlp_secrets`) | cloud, code-hosting, chat and payment keys, private keys, credentials in URLs (HIPAA: also password assignments) | alert, high | alert, high |
| Card and bank data leaving devices (`dlp_financial`) | card numbers, IBAN, ABA routing, bank accounts | alert, medium | alert, medium |
| Personal identifiers leaving devices (`dlp_personal`) | SSN, passport, ITIN | record only | alert, medium |

Agents don't scan channels yet (see the [roadmap](roadmap.md)), so these
rules record and alert once they do. See [dlp.md](dlp.md) for the
classifiers and how findings are kept.

## Judgement calls

- Every check is set per platform (`required`, `advisory` or `ignore` on
  Windows and macOS). Only a per-platform required rule makes a check the
  agent didn't report count as unknown, and as a failure under HIPAA's
  "undetermined checks fail". So an old or tampered agent can't pass by
  leaving a check out.
- HIPAA requires Secure Boot, which VMs and legacy-BIOS machines may fail.
  Per-device exceptions for known, accepted violations are planned.
- TPM stays advisory in both baselines, because disk encryption covers the
  requirement.
- The detection rules match process starts on the executable path and
  command line. Windows process events don't carry signer or hash yet.
  There are no file rules, because agents don't send file events yet.

## Blind spots and gaps

Known blind spots of the detection rules:

- **PowerShell commands inside a running session.** These start no new
  process, so the rules don't see them. Script-block logging would close
  this.
- **Agent kills.** The alert for killing the agent is best effort: the
  event may not leave the device before the agent dies. Alerting on
  devices that stop reporting is the backstop.
- **Command-line-only rules.** Some rules match the command line of any
  program, so an admin searching for "mimikatz" triggers them.
- **Unusual spacing.** Patterns allow `*` only at the start or end, so
  spacing variants can evade the MiniDump rule.

Requirements an endpoint could support, but Samara doesn't yet:

- removable media control;
- DLP channels on the agents (the baselines' data loss rules are ready
  for them);
- software inventory;
- failed-login monitoring;
- password and MFA policy checks;
- inventory reconciliation against an MDM or asset register;
- VPN, time sync and login banner checks;
- macOS antivirus;
- alerts for silent devices;
- file activity rules.
