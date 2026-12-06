# Installation and setup

This guide sets up a Samara server, enrolls macOS and Windows endpoints, and
configures the first policies. It uses `agents.example.com` for the name
agents connect to, `samara.example.com` for the console, and `192.0.2.10`
for the server's address: replace them with your own.

!!! warning "Before you start"
    Samara is pre-alpha ([roadmap](roadmap.md)). There are no installers,
    packages or signed releases: you build the binaries from source and
    run them under a service manager of your own. On Windows, the agent's
    data directory doesn't get a locked-down ACL yet, a known release
    blocker ([B6](security/boundaries.md#b6-endpoint-local-boundary)).
    Try it on test devices first.

## 1. Build the binaries

You need Rust 1.88 or later. Build each binary on the platform it runs on:

```sh
# The server (Linux, macOS or Windows)
cargo build --release --locked -p samara-server

# On a Mac, and on a Windows machine, for the endpoints
cargo build --release --locked -p samara-agent -p samara-tray
```

The binaries are in `target/release/`:

| Binary | Where it runs |
|---|---|
| `samara-server` | The server |
| `samara-agent` | Every endpoint, as root or SYSTEM |
| `samara-browser-host` | Every endpoint, installed next to `samara-agent` (the agent looks for it there), for the browser extension |
| `samara-tray` | Every endpoint, in each user's session (optional) |

## 2. Create the PKI

Agents trust only Samara's own root CA, never the operating system's
certificate store. Create the root, an intermediate and the server's
certificate, naming **every** host name or IP address agents will use to
reach the server:

```sh
samara-server init-pki --dir /etc/samara/pki \
  --hostname agents.example.com --hostname 192.0.2.10
```

It prints the **root CA pin** (`sha256:...`), which every enrollment URL
carries. Then:

- **Move `root.key.pem` offline** (an HSM or an offline, encrypted
  medium) and delete it from the server. The server doesn't need it to
  run, and warns at every start while it is there. It is the root of trust
  for every agent: whoever has it can impersonate the server to your whole
  fleet. You need it again only to issue a new intermediate.
- Keep the other files in `pki_dir`: `root.pem`, `intermediate.pem`,
  `intermediate.key.pem`, `server.pem` and `server.key.pem`.

`init-pki` is the only tool there is for now; it was written for
development, and a production ceremony for an offline or HSM root is still
to come ([B5](security/boundaries.md#b5-pki-and-key-custody)). The
hierarchy, lifetimes and rotation are in [PKI](security/pki.md).

## 3. Configure the server

Copy [`samara-server.example.toml`](../samara-server.example.toml) to
`samara-server.toml` and edit it. Every key is commented there. The ones
to set first:

| Key | What to put |
|---|---|
| `agent_listen` | Where agents connect, e.g. `0.0.0.0:8443`. Agents must reach this port directly, not through a TLS-terminating proxy, since they pin Samara's CA |
| `agent_public_url` | How agents reach it, e.g. `https://agents.example.com:8443`. Its host must be one of the `--hostname` names, or the server refuses to start |
| `admin_listen` | The console and admin API. Loopback unless `[admin_tls]` is set: the server refuses anything else without TLS |
| `pki_dir` | The directory from step 2 |
| `database` | An **absolute** path, e.g. `/var/lib/samara/samara.db` |
| `admin_token_sha256` | Hashes of admin tokens (step 4) |

The server checks the database's permissions at startup and refuses it if
other users could change it, its directory, or any directory above it
([B10](security/boundaries.md#b10-server-state-at-rest)). Run the server as
a dedicated user that owns the database directory, with mode 0700. On
Windows the error message gives the `icacls` command that fixes a
directory's ACL. Put the server's disk under full-disk encryption: the
database isn't encrypted at rest.

## 4. Create an admin token

```sh
samara-server admin-token
```

It prints a token and its SHA-256. Put **only the hash** in
`admin_token_sha256` and keep the token in your password manager. A token
acts as an owner of every organization. Keep tokens for break-glass and
automation, and give people single sign-on (next step).

## 5. Sign-in for people (OIDC)

The console signs people in with any OpenID Connect provider. Google
Workspace is the tested example.

1. At the provider, create an OAuth client of type "Web application" and
   register exactly your `redirect_url`, e.g.
   `https://samara.example.com/auth/callback`, as its redirect URI.
2. Put the client secret in a file of mode 0600 (or the
   `SAMARA_OIDC_CLIENT_SECRET` environment variable), never in the config.
3. Add `[oidc]` and one `[[admins]]` entry per person:

```toml
[oidc]
issuer = "https://accounts.google.com"
client_id = "1234567890-abc.apps.googleusercontent.com"
client_secret_file = "/etc/samara/oidc-client-secret"
redirect_url = "https://samara.example.com/auth/callback"
allowed_domain = "example.com"   # required with Google
session_hours = 8                # 1-24
idle_minutes = 60                # 5-480

[[admins]]
email = "it-lead@example.com"
role = "owner"

[[admins]]
email = "helpdesk@example.com"
role = "operator"
orgs = ["<organization id>"]     # omit for all organizations
```

| Role | Can |
|---|---|
| `viewer` | Read everything in its organizations |
| `operator` | Also create enrollment URLs, acknowledge and resolve alerts, revoke agents |
| `policy_admin` | Also change policy, compliance and detection rules |
| `owner` | Also create organizations; always all organizations |

People are matched on the verified email the provider asserts. Samara
doesn't check MFA itself: require it in your provider. Changing
`[[admins]]` needs a restart. The details, and the gaps, are in
[B4](security/boundaries.md#b4-admin-api).

To serve the console beyond loopback, which the redirect needs, give it a
certificate from a public or company CA for the console's name (this is
not the agent PKI), with the key at mode 0600:

```toml
admin_listen = "192.0.2.10:443"

[admin_tls]
cert = "/etc/samara/admin-cert.pem"
key = "/etc/samara/admin-key.pem"
```

Binding port 443 needs the privilege to bind low ports (on Linux,
`CAP_NET_BIND_SERVICE`). Keep the console on a private network, and don't
host other web services on the same name.

## 6. Run the server

```sh
samara-server serve --config /etc/samara/samara-server.toml
# or: SAMARA_CONFIG=/etc/samara/samara-server.toml samara-server serve
```

There is no packaged service unit yet: run it under your service manager
(systemd, launchd or a Windows service wrapper) as the dedicated user,
restarting on failure. It logs to stdout; set `RUST_LOG` (for example
`RUST_LOG=info`, the default) to change the level. At start it logs
`samara-server listening` with both addresses and the root pin. Check
the admin listener with `GET /healthz`, which answers `ok`.

## 7. Create an organization

Open the console at `https://samara.example.com/` and sign in with single
sign-on (or with the admin token). Owners create organizations at the top
of the console, or with the API:

```sh
curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"Acme"}' https://samara.example.com/api/v1/orgs
```

An organization can have its own agent address, set by an owner in the
**Settings** tab; it must be a name in the server certificate.

## 8. Create an enrollment URL

In the **Enrollment** tab (operators and up), create a URL. It is shown
once, with the steps to deploy it. With the API:

```sh
curl -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"ttl_hours": 72, "max_uses": 50}' \
  https://samara.example.com/api/v1/orgs/$ORG/enrollment-tokens
```

`ttl_hours` defaults to 24 and is capped at 30 days; leave out `max_uses`
for unlimited uses until it expires. The URL looks like
`https://agents.example.com:8443/enroll/<token>?ca=sha256:<root pin>`.

**Treat it as a secret:** anyone who has it can enroll a device into the
organization until it expires or is revoked. For an MDM rollout, use one
URL with a TTL that covers the rollout, then revoke it. Never strip the
`ca=` pin; the agent refuses a URL without it. See
[Deployment](agent.md#deployment).

## 9. Enroll macOS endpoints

macOS 13 or later.

1. Install `samara-agent` and `samara-browser-host` in a root-owned
   directory that no user can write, such as `/Library/Samara/` (not
   `/usr/local`, which Homebrew may give to a user).
2. Grant the agent **Full Disk Access**, with an MDM PPPC profile or in
   System Settings → Privacy & Security → Full Disk Access. Without it,
   the Endpoint Security sensor (`eslogger`) can't run: the agent falls
   back to polling for processes, which misses short-lived ones, and
   records no sign-ins, and DLP can't read cloud-sync folders or Apple
   Mail's sent mail.
3. Enroll, keeping the token out of the process list:

    ```sh
    echo "$ENROLL_URL" | sudo /Library/Samara/samara-agent enroll -
    ```

4. Run `samara-agent run` as root, at boot, restarted if it exits: a
   LaunchDaemon you deploy with your MDM. The project doesn't ship one
   yet. Data lives in `/Library/Application Support/Samara`.
5. Optionally, the tray: install `samara-tray` root-owned at
   `/Library/Samara/samara-tray` and
   [`io.github.palmatum.samara.tray.plist`](../deploy/macos/io.github.palmatum.samara.tray.plist)
   in `/Library/LaunchAgents` (root:wheel, 0644). See
   [Menu bar and notification area](agent.md#menu-bar-and-notification-area).

## 10. Enroll Windows endpoints

1. Install `samara-agent.exe` and `samara-browser-host.exe` under
   `C:\Program Files\Samara\`.
2. Enroll from an elevated PowerShell:

    ```powershell
    $env:SAMARA_ENROLL_URL = '<enrollment URL>'
    & 'C:\Program Files\Samara\samara-agent.exe' enroll
    Remove-Item Env:SAMARA_ENROLL_URL
    ```

3. Run `samara-agent.exe run` as SYSTEM at startup, restarted if it
   exits, for example as a scheduled task or with a service wrapper. A
   native Windows service isn't built yet. Data lives in
   `C:\ProgramData\Samara`, owned by Administrators: SYSTEM and
   Administrators have full control, users can only read the status
   files. If that folder exists already and Samara didn't make it (another
   account owns it, or it is a link), the agent refuses to start: delete
   it as an administrator first.
4. For screen-lock events in the sign-in log, turn on the "Other
   Logon/Logoff Events" audit policy (it is off by default):

    ```powershell
    auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable
    ```

5. Optionally, the tray: install `samara-tray.exe` under `Program Files`
   and run [`install-tray.ps1`](../deploy/windows/install-tray.ps1)
   elevated.

## 11. Check the endpoint

On the endpoint, `samara-agent status` shows the organization, sync state,
policy version, certificate expiry, compliance and device health. The
device appears in the console's **Devices** tab after its first sync. See
[What end users see](agent.md#what-end-users-see).

## 12. Set policies

Everything below is per organization, in the console (policy admins and
owners), or through the admin API.

1. **Start from a baseline.** In **Policies**, pick SOC 2 or HIPAA and load
   its ruleset into the forms, or add items one at a time; nothing is
   applied until you save each section. See [Baselines](baselines.md).
2. **Compliance:** which checks are required, advisory or ignored,
   minimum OS versions and the longest screen lock. Accept known cases
   (a VM without a TPM, say) as exceptions on the device itself. See
   [Compliance policy](posture.md#compliance-policy).
3. **Detection rules:** the built-in rules are on by default; add your own
   for processes and sign-ins. See [Alerts](alerts.md#detection-rules) and
   [Sign-ins](sign-ins.md#alerts).
4. **Data loss rules:** which classifiers, on which channels, `audit` or
   `alert`. The agent watches a channel only while a rule covers it. See
   [DLP policy](dlp.md#policy).
5. **Browser:** URL rules and managed browsers, in the **Browser** tab. The
   extension isn't published in a store yet. See [Browser](browser.md).
6. **Posture interval:** how often devices check, 15 minutes by default.
   `PUT /api/v1/orgs/{org}/policy` replaces the whole agent policy, so
   include your DLP rules when you change it. See
   [Schedule and delivery](posture.md#schedule-and-delivery).

## 13. Send alerts somewhere

Add `[[notify]]` destinations to `samara-server.toml` (signed JSON
webhooks, Slack, Splunk HEC) and restart. They are only configurable
there, never through the API. See [Notifications](alerts.md#notifications).
