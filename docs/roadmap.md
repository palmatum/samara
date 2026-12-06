# Roadmap

What Samara has, what is being built now, and what comes next, in order.
Check items off in the PR that lands them, and add new ones where they
belong. Every item goes through the usual process: a security review,
adversarial tests that fail when the control is removed, and updates to
`docs/security/boundaries.md` (see `AGENTS.md`).

Items marked **needs you** need something only the maintainers can provide,
such as Apple or Microsoft sign-off or signing certificates. Work goes on
around them, in order, and they stay listed until they are done.

PR numbers up to #35 are from the repository before 2026-12-05, when it
was recreated to remove data from its history; those PRs are gone. Later
items cite the new repository's PRs as `r2#N`.

## Shipped

**Foundation**
- [x] Agent and server with mutual TLS, a pinned CA and enrollment
- [x] Persistent SQLite store (B10) (#7)
- [x] Windows check of the server database's owner and DACL (B10) (#12)
- [x] Reissue the server certificate without re-enrolling agents (#15)
- [x] Tray status indicator, menu bar and notification area (#4)
- [x] No data from real machines in the repository: a CI check and
  commit hooks (B9) (#34)
- [x] A documentation site for administrators and CISOs, built from
  `docs/` with MkDocs and published to GitHub Pages, with overview, CISO,
  setup, operations, alerts and troubleshooting guides; every change now
  updates all the documentation it affects (AGENTS.md) (r2#12).
  Follow-ups: Pages set to "GitHub Actions" in the repository settings
  (**needs you**); Material for MkDocs reaches end of life in May 2027,
  so move to its successor before then.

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
- [x] Windows sign-ins from the Security event log (#20, #21), dated by the log (#35)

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
- [x] **Server and console:**
  - [x] DLP policy, including custom classifiers, in the Policies tab (#25);
  - [x] findings stored with masked samples and full file paths (organizations
    host the server themselves) (#25);
  - [x] an API, and a DLP view in the console (#25);
  - [x] DLP rules in the SOC 2 and HIPAA baselines, mapped to their
    requirements (#26).
- [x] **Agent channels:**
  - [x] files written to USB and other removable drives (#27);
  - [x] files written to cloud-sync folders (OneDrive, Dropbox, iCloud
    Drive, Google Drive, Box) (#28).
  - Follow-up: scan files already on a drive when it is plugged in, and
    files missed in a gap (a bounded walk that follows no links); say which
    program wrote a file (with the kernel-level sensors), which also tells
    files a sync client downloads from files going up; Google Drive's
    drive letter on Windows; a Full Disk Access profile for macOS in the
    deployment docs.

## Next

- [ ] **Browser extension** (Chrome and Edge first). It moved ahead of email
  and print because uploads are a major way data leaves.
  - DLP: monitoring uploads and pastes, starting with audit.
    - [x] The agent's side: the host hands content to the service, which
      scans it (channels `browser_upload`, `browser_paste`) and reports
      the user and the page's origin; the device state tells the
      extension which channels to send, see
      [browser.md](browser.md#dlp-uploads-and-pastes) (r2#1).
    - [x] The extension's content script: pastes, file inputs and drops,
      tested in headless Chrome (r2#2).
    - [x] File inputs inside shadow roots, open or closed
      (`chrome.dom.openOrClosedShadowRoot`) (r2#3).
  - URL blocking, by exact URL or domain, and by regular expression.
  - Conditional blocking: a rule either always blocks, or blocks only while
    the device is out of compliance. For example, the EMR opens only on a
    compliant device. The extension asks the agent for the device's
    compliance through native messaging, so a page can't fake it.
  - [x] URL rules (domain, prefix, regex; always or while not compliant)
    validated by the server and edited in a **Browser** tab, see
    [browser.md](browser.md) (#29).
  - [x] The agent's side of native messaging: `samara-browser-host`
    reports the URL rules and whether the device is compliant (failing
    closed), from the service's files, see [browser.md](browser.md) (#30).
    Follow-ups done: on Windows the files are owner- and DACL-checked and
    the data directory is found without the environment (B6,
    r2#18).
  - [x] The extension (Manifest V3): the rules become the browser's own
    blocking rules, matching every URL form a prefix could miss; failing
    closed when the agent can't be reached; tested in headless Chrome, see
    [browser.md](browser.md) (#31). Follow-ups: close open pages when a
    rule comes into force, report rules the browser refuses, the release
    key and publishing (**needs you**).
  - [x] A block page that says why in both cases (#31): the rule's name, and for a
    compliance block, which checks are failing and how to fix them.
  - A **Browser** tab in the console to configure all of this per
    organization: DLP channels, URL rules and the compliance condition
    (URL rules done, #29; managed browsers, #32).
  - [x] Installation that can't be removed (#32): per organization, the
    agent force-installs the extension through browser policy (the
    registry on Windows, managed preferences on macOS), registers the host
    machine-wide with the policy that ignores per-user hosts, and turns off
    incognito and guest mode. It puts the policy back if it is changed or
    removed, and reports it as the `browser_extension` posture check and
    an alert, see [browser.md](browser.md#managed-browsers). Follow-ups: a
    configuration profile for MDM-managed Macs; a store ID once the
    extension is published (**needs you**); checking the extension is
    actually present in each profile. Done: the Windows host manifest
    stays in the data directory, which only administrators can now write
    (r2#18).
  - Later: browsing activity beyond DLP (sites visited, when, from which
    device), for investigations.
- [ ] **Email attachments and printing** as DLP channels.
  - [x] PDF text, which print jobs on macOS are, and which closes a blind
    spot for every channel (r2#4).
  - [x] Encrypted PDFs that open without a password (an empty user
    password), and the LZW and ASCII85 filters (r2#21).
    - [ ] Follow-up: `RunLengthDecode` streams (skipped and counted).
    - [ ] Follow-up: count as skipped a file whose trailers name different
      `/Encrypt` dictionaries (the first is used now).
  - [x] Printing on macOS: documents spooled by CUPS, named by the job's
    title, printer and user, see [dlp.md](dlp.md#printing) (r2#5).
  - [x] EMF and EMF spool file text, and XPS pages, which Windows print
    jobs are (r2#6).
  - [x] Printing on Windows: the spooler's jobs (EMF or XPS spool
    files), held open from the first write since it deletes them once
    printed, and named from their shadow files, see
    [dlp.md](dlp.md#printing) (r2#7).
  - [x] Text drawn as glyph indices in EMF (some drivers, browsers),
    through the fonts the spool file embeds (subsets and their deltas,
    whole fonts), and EMF+ text; pages it can't read count as skipped
    (r2#23).
  - [ ] Glyph indices in fonts a spool file doesn't embed (fonts installed
    on the device, the usual case): the agent, which has I/O, hands the
    engine the installed font's character map by face name and style
    (from `%WINDIR%\Fonts` and the per-user fonts). There is no
    standard glyph layout to fall back on: glyph indices are each font's
    own.
  - [ ] EMF glyph indices checked against real spool files: the order of
    the spooler's font-id records against font selection follows the spec
    but hasn't been seen from real drivers; and EMF+ dual-mode pages may
    give their text twice (once from EMF+, once from the EMF records).
  - [x] Windows print jobs named by the spooler: the spooler often keeps
    a job's shadow file locked from writing it to deleting it, so a job
    that prints fast goes unnamed. Ask the spooler for the job's title,
    user and printer while it is held (spool file pooling means a file's
    number isn't its job's), see [dlp.md](dlp.md#printing) (r2#16).
    Follow-ups: jobs to another computer's shared printer; keep one of
    the spooler questions (`MAX_ASKING`) free for a job's first
    question, so re-asks about other jobs can't use them all.
  - [x] Scanning not held up by one file (on Windows, an oplock a user
    keeps on a file they wrote holds up the open, on any channel): open
    with a time limit, off the scanning worker, and report the file, see
    [dlp.md](dlp.md#on-the-device-removable-drives-and-cloud-sync-folders) (r2#19).
    Follow-up: on Windows, open without waiting on an oplock at all
    (`NtCreateFile` with `FILE_COMPLETE_IF_OPLOCKED`), so a held file is
    scanned rather than reported unscanned after 2 seconds.
  - [ ] Email attachments.
    - [x] Email messages read on every channel: each base64 or
      quoted-printable part decoded and read as a file, and encoded words
      in headers (`.eml`, `.emlx`, mailboxes), see
      [dlp.md](dlp.md#documents) (r2#13).
    - [x] Sent mail as a channel (`email`): what mail clients keep of
      messages sent as files (Apple Mail's `.emlx`, Thunderbird's
      mailboxes), see [dlp.md](dlp.md#sent-mail) (r2#14).
    - [ ] Outlook's sent mail: it keeps mail in its own store, so it
      needs an add-in.
- [ ] **Warn:** tell the user at the moment of the action, with a reason.
- [ ] **Block:** stop the action, per policy and per channel.
- [ ] **App blocking:** a per-organization list of apps that must not run,
  matched by path, SHA-256, code signer or bundle id, set in the console.
  - First, stop on sight: the agent kills a blocked app as soon as its
    sensor sees it start (ETW on Windows, Endpoint Security events on
    macOS), tells the user why, and raises an alert. The app runs briefly
    before it is killed, so this stops use, not every effect of launching.
  - Then, prevent the launch:
    - Windows: the agent writes the list as an App Control for Business
      (WDAC) policy, which the OS enforces before the app runs, on every
      edition.
    - macOS: Endpoint Security's authorization events let the agent refuse
      the launch. This needs Apple's Endpoint Security entitlement
      (**needs you**).
  - Later: allow-list mode (only approved apps run) for kiosks and shared
    devices.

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

- [ ] Signed releases and self-update for the agent. Self-update with
  pinned signing keys can be built first; the release signing
  certificates (Authenticode, Apple Developer ID) **need you**.
- [x] GitHub Actions pinned by commit SHA, and CI refuses one that
  isn't (r2#15)
- [x] Lock down `%ProgramData%\Samara` on Windows (owner and DACL, as the
  server's database already is) (B6, r2#18)

## Later

- [ ] Kernel-level sensors: a Windows minifilter and WFP, and a macOS
  Network Extension. The current sensors run in user mode. Driver signing
  (Microsoft) and the Network Extension entitlement (Apple) **need you**.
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
  - Signing and notarization **need you** (as for signed releases); the
    installers themselves can be built first.
- [ ] **Reporting engine:** compliance reports against any framework (SOC 2,
  HIPAA, and those added later), as polished PDF and XLSX. Each report
  covers requirement-by-requirement status with the checks and rules
  behind it, per-device compliance, exceptions and their reasons, alerts,
  and DLP findings over a chosen period, ready to hand to an auditor.
