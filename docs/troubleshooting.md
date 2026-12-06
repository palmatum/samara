# Troubleshooting and FAQ

## The server doesn't start

The server checks its configuration, PKI and database at start, and stops
with a message rather than run half-configured.

| Message (or part of it) | Fix |
|---|---|
| `admin API must bind to loopback unless admin_tls is configured` | Set `[admin_tls]`, or bind `admin_listen` to `127.0.0.1` |
| `agent_public_url must be https://` | Use an `https://` URL |
| `agent_public_url host ... is not in the server certificate` | Use a name the certificate has, or add it with `reissue-server-cert`, listing every name agents already use ([PKI](security/pki.md#reissuing-the-server-certificate)) |
| `server.key.pem does not match server.pem` | The key and certificate in `pki_dir` aren't a pair: restore both from the same issue |
| `admin_tls.key ... must not be accessible by group or others` | `chmod 600` the key |
| `admin TLS certificate and key don't match` | Use the key that belongs to the certificate |
| `[[admins]] needs [oidc] to sign in` / `[oidc] is configured but no [[admins]] may sign in` | Configure both, or neither (then at least one admin token) |
| `oidc needs client_secret_file or SAMARA_OIDC_CLIENT_SECRET` | Give the client secret in a file of mode 0600 or in that variable, not both |
| `admins: ... owner is always global; remove orgs` | Owners can't be limited to organizations |
| The database is refused (owner, permissions, links) | Make the file and its directory owned by the server's user, not writable by others, with no group- or world-writable directory above them. On Windows, the message gives the `icacls` command. See [B10](security/boundaries.md#b10-server-state-at-rest) |
| The database's schema is newer than the server | You started an older build on a newer database. Run the newer build, or restore a backup taken before the upgrade |

The warning `root CA private key found in ...` isn't an error: it means
`root.key.pem` is still in `pki_dir`. Move it offline.

## An endpoint won't enroll

The server gives one indistinguishable error for every enrollment failure,
so a stolen or guessed token can't be probed. Check, in order:

- **The URL:** it must be the whole URL with its `ca=sha256:` pin. The
  agent refuses a URL without the pin or not over `https`.
- **The token:** it may have expired (24 hours by default), run out of
  uses or been revoked. Create a new one in the Enrollment tab.
- **The pin:** `TLS handshake completed without matching the CA pin`
  means the agent reached a server whose chain doesn't contain the pinned
  root: a different PKI, or something in between terminating TLS (a
  TLS-inspecting proxy or a load balancer). The agent port must reach
  `samara-server` with its own TLS intact.
- **The name:** the host in the URL must be in the server certificate.
  Check `agent_public_url`, or the organization's agent address in
  Settings.
- **Already enrolled:** `already enrolled as ... uninstall to re-enroll`.
  Remove the data directory first.
- **Privileges:** enroll as root (`sudo`) or from an elevated prompt; the
  data directory is a system location.
- **`refusing data directory`:** on Windows, `C:\ProgramData\Samara` was
  there already and isn't the agent's: another account owns it, it is a
  link or junction, or something in it is. Someone may have made it to
  plant files, so the agent won't use it. Check what is in it, delete it
  from an elevated prompt (`rd /s /q C:\ProgramData\Samara`), and enroll
  or start the agent again. `data directory ancestor ...` means a folder
  above it is a link or lets other users rename its entries.

## An endpoint is out of sync

`samara-agent status` says `Out of sync` when the last successful sync is
older than three heartbeats, and shows the last error.

- **Network:** the agent must reach `agent_public_url`'s host and port.
- **`agent unknown or revoked`:** the device was revoked, by an admin or
  because its identity was seen on two machines (a cloned or restored
  identity). It also happens to agents that renewed after the backup a
  server was [restored](operations.md#restoring) from. Re-enroll it.
- **Expired certificate:** a device offline for more than 30 days can't
  reconnect. Re-enroll it.
- **Clock:** a clock more than a few minutes off breaks certificate
  checks. Fix the device's time sync.

## The process sensor is polling

`status` shows `Process sensor  polling (native sensor unavailable: ...)`
with the reason.

- **macOS:** the agent needs root and Full Disk Access for `eslogger`
  (`ERR_NOT_PERMITTED` means Full Disk Access is missing). Grant it with a
  PPPC profile; the agent retries every 10 minutes, so no restart is needed.
  Without it, sign-ins aren't recorded either.
- **Windows:** the agent must run as SYSTEM or Administrator for the ETW
  session.

## Checks show `unknown`

The agent couldn't tell: the tool is missing, timed out, needs privileges,
or printed something the parser doesn't recognize. Several checks need
administrator rights, so a non-elevated run reports them as `unknown`.
Output from a new macOS release can also read as `unknown` until the parser
learns it. Whether `unknown` counts against compliance is the policy's
`unknown_is_noncompliant`. See [Posture](posture.md#states).

## No alert for a failing check

Only **required** checks open alerts, and only when they fail (a `warn`
never does). A check without a rule in the compliance policy is required
if its severity is medium or higher, and advisory if it is low, such as
`firewall_stealth` or `firewall_third_party`. Check the policy for an
`advisory` or `ignore` rule, and the device for an accepted exception. An
`unknown` result alerts only with `unknown_is_noncompliant`. See
[Compliance policy](posture.md#compliance-policy).

## The tray says "Status unavailable"

The tray shows only files the service demonstrably wrote: on macOS the
data directory and its files must be owned by root, not symlinks, and not
group- or world-writable; on Windows owned by SYSTEM or Administrators,
not links or junctions, and not changeable by anyone else (the agent sets
this when it starts). The reason is shown with the message. Files over
1 MiB are refused. See [Menu bar and notification area](agent.md#menu-bar-and-notification-area).

## Console sign-in

- **The provider refuses the redirect:** the redirect URI registered with
  the provider must equal `redirect_url` exactly.
- **Sign-in refused** (the server logs `audit: admin sign-in refused`): the
  verified email isn't in `[[admins]]`, the provider didn't assert
  `email_verified`, or, with Google, the account isn't in
  `allowed_domain`. A personal Google account has no domain and is always
  refused.
- **Signed out after a restart:** sessions are in memory. Sign in again.
- **Signed out while the console is open:** automatic refreshes don't count
  as use, so an unattended console idles out after `idle_minutes`.

## Sign-ins are missing

- **Windows locks:** turn on the "Other Logon/Logoff Events" audit policy
  ([Sign-ins](sign-ins.md#platforms)). OpenSSH sign-outs, network logons
  to file shares and sign-ins from before the agent started aren't
  reported.
- **macOS:** they come from `eslogger`: see the process sensor above.

## No DLP findings

- The agent watches a channel only while a data loss rule covers it.
- Only what is written while the agent watches is scanned, not files
  already on a drive or in a folder.
- Google Drive on Windows (its own drive letter), sync folders outside the
  home directory, and other browsers aren't covered. Nor is mail sent from
  Outlook or webmail, or a sent folder with another name, and on macOS
  Apple Mail's sent mail is read only with Full Disk Access.
- Encrypted files and some formats can't be read (a PDF that opens
  without a password is, one that asks for a password isn't).

The full list is in [DLP blind spots](dlp.md#blind-spots). To test a rule
on a device, `samara-agent scan <file>` runs the engine over a file.

## The browser extension isn't installed

The extension isn't published in a store yet, so there is no store ID to
manage. From your own update URL, browsers install it only on devices
joined to a domain or enrolled in MDM. On a Mac enrolled in MDM, the
profile service may rewrite the managed preferences, and the agent's
put-backs then show as `browser_extension` failures. See
[Managed browsers](browser.md#managed-browsers).

## FAQ

**Can users change the agent's settings?**
No. There is no local configuration; the only interface is the read-only
status. A local administrator can still stop or remove the agent, which is
outside the threat model.

**Does Samara block anything?**
Only browser pages, through URL rules. DLP and detection rules record and
alert. Warning and blocking are on the [roadmap](roadmap.md#next).

**Does any data go to the Samara project?**
No. Agents talk only to your server. The server talks to your identity
provider and the notification destinations you configure.

**Can I use a certificate from a public CA for the agent port?**
No. Agents trust only Samara's own root, pinned at enrollment; that is what
makes them immune to TLS interception. The console can, and should, use a
public or company CA (`[admin_tls]`).

**Can I put the agent port behind a load balancer or proxy?**
Not one that terminates TLS: agents check the server's chain against the
pinned root, and use mutual TLS. The console can sit behind a TLS proxy.

**Is Linux supported?**
For development only. Endpoints are macOS (13 or later for the native
sensor) and Windows.

**Can I run more than one server for availability?**
Not yet. One server process per SQLite database; a PostgreSQL backend is
planned.

**How do I rotate the root CA?**
Root rollover through signed trust bundles is specified but not built
([PKI](security/pki.md#root-rollover-via-signed-trust-bundle-specified-not-yet-implemented)).
Until then, a new root means re-enrolling every device.

**Where do I report a security issue?**
Privately, as described in [SECURITY.md](../SECURITY.md). Not in a public
issue.
