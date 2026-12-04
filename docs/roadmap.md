# Roadmap

What Samara has, what is being built now, and what comes next, in order.
Check items off in the PR that lands them, and add new ones where they
belong. Every item goes through the usual process: a security review,
adversarial tests that fail when the control is removed, and updates to
`docs/security/boundaries.md` (see `AGENTS.md`).

## Shipped

**Foundation**
- [x] Agent and server with mutual TLS, a pinned CA and enrollment
- [x] Persistent SQLite store (B10) (#7)
- [x] Windows check of the server database's owner and DACL (B10) (#12)
- [x] Reissue the server certificate without re-enrolling agents (#15)
- [x] Tray status indicator, menu bar and notification area (#4)

**Admin console and API**
- [x] Read-only web console (#6)
- [x] Admin TLS, OIDC single sign-on and per-org roles (B4) (#8)
- [x] Append-only audit log and admin actions in the console (#9)
- [x] Console tabs and form editors for compliance and detection rules (#13)
- [x] Per-org agent address, Settings tab and enrollment instructions (#16)
- [x] Single sign-on as the default way in, admin token as the fallback (#17)

**Compliance**
- [x] Device posture checks and compliance evaluation
- [x] SOC 2 and HIPAA starter rulesets mapped to requirements (#14)
- [x] Per-device check exceptions, for known and accepted cases such as VMs (#18)
- [x] Add baseline items one at a time or per requirement, not only the whole framework (#22)

**Detection**
- [x] Detection rules and alert notifications: signed JSON webhooks, Slack and Splunk HEC (#10)
- [x] Native process sensors: ETW on Windows, Endpoint Security on macOS (#11)
- [x] Sign-in and sign-out monitoring with alerts on repeated failures, macOS (#19)
- [x] Windows sign-ins from the Security event log (#20, #21)

## Now: DLP core

Goal: know what sensitive data leaves a device, and through which channel.
The first stage is visibility (audit). Warning and blocking come later.
Only data leaving the device is scanned; there is no discovery of data at
rest.

- [x] **Engine** (`samara-dlp`, #24):
  - classifiers for PHI/PII (HIPAA), secrets (HIPAA and SOC 2), financial
    (SOC 2) and the organization's own;
  - findings with counts and masked samples;
  - text from Office files, zips and UTF-16;
  - see [dlp.md](dlp.md).
  - Follow-up: text from PDFs, RTF and OpenDocument (now scanned raw), and
    a fuzz target for `extract::text`.
- [ ] **Server and console:**
  - DLP policy, including custom classifiers, in the Policies tab;
  - findings stored with masked samples and full file paths (organizations
    host the server themselves);
  - an API, and a DLP view in the console;
  - DLP classifiers mapped into the SOC 2 and HIPAA baselines.
- [ ] **Agent channels:** files copied to USB and other removable drives, and
  to cloud-sync folders (OneDrive, Dropbox, iCloud Drive, Google Drive).

## Next

- [ ] **Browser extension,** starting with monitoring uploads and pastes. It
  moved ahead of email and print because uploads are a major way data leaves.
- [ ] **Email attachments and printing** as DLP channels.
- [ ] **Warn:** tell the user at the moment of the action, with a reason.
- [ ] **Block:** stop the action, per policy and per channel.

## Coverage gaps

Blind spots found while mapping the frameworks, to close after DLP core:

- [ ] Software inventory per device
- [ ] Alerts for devices that stop reporting
- [ ] Antivirus status on macOS
- [ ] PowerShell script-block logging (what runs inside a PowerShell session)
- [ ] Reporting when the agent is killed or stopped
- [ ] Posture check for the Windows "Other Logon/Logoff" audit setting
- [ ] Map the built-in `failed_sign_ins` rule into the baselines
- [ ] Email alert notifications (today: webhooks, Slack, Splunk)
- [ ] Reminder before the server certificate expires
- [ ] Tooling to rotate intermediate certificates

## Release readiness

- [ ] Signed releases and self-update for the agent
- [ ] GitHub Actions pinned by commit SHA
- [ ] Lock down `%ProgramData%\Samara` on Windows (owner and DACL, as the
  server's database already is) (B6)

## Later

- [ ] Kernel-level sensors: a Windows minifilter and WFP, and a macOS
  Network Extension. The current sensors run in user mode.
- [ ] Browser activity monitoring beyond DLP (pinned)
- [ ] **Polished installers for both platforms** that just work, with no
  terminal needed:
  - The enrollment token is taken on the command line for MDM installs
    (Intune, Group Policy, Jamf, Kandji), or asked for in the installer's
    own window when someone installs by hand.
  - Windows: a signed MSI that installs the agent service and tray.
  - macOS: a signed, notarized `.pkg` with the launch daemon and tray,
    plus an MDM profile for the permissions the agent needs (Full Disk
    Access, Endpoint Security).
  - Both: clean uninstall and upgrade in place. Today there are only the
    tray's launch files in `deploy/`.
- [ ] **Reporting engine:** compliance reports against any framework (SOC 2,
  HIPAA, and those added later), as polished PDF and XLSX. Each report
  covers requirement-by-requirement status with the checks and rules
  behind it, per-device compliance, exceptions and their reasons, alerts,
  and DLP findings over a chosen period, ready to hand to an auditor.
