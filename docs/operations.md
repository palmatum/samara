# Operations and maintenance

How to keep a Samara deployment healthy once it is
[set up](install.md): upgrades, certificates, backups, monitoring, and
managing devices and admins. Paths follow the examples in the setup guide.

## Configuration changes

The server reads `samara-server.toml` only at start. Changes to it,
including `[[admins]]`, `[oidc]`, `[admin_tls]`, `[[notify]]` and admin
token hashes, take effect after a restart. Sessions are kept in memory, so
a restart signs every admin out; agents simply reconnect.

Everything per organization (compliance, detection and data loss rules,
browser rules, the agent address) is changed in the console or the API,
takes effect without a restart, and is recorded in the audit log. Agents
pick up a new policy at their next heartbeat (60 seconds by default).

## Upgrades

There are no packages or self-update yet; you replace the binaries.

**Server**

1. Back up the database (below).
2. Stop the server, replace `samara-server`, start it.
3. Check the log for `samara-server listening`.

The database schema is upgraded on open. A server refuses a database whose
schema is newer than it knows, so you can't downgrade in place: to roll
back, restore the backup taken before the upgrade (and read
[Restoring](#restoring) first).

**Agents**

Replace `samara-agent`, `samara-browser-host` and `samara-tray` with your
deployment tool and restart the agent. Its identity and enrollment stay in
the data directory, so it doesn't re-enroll. Within the `samara.v1`
protocol, fields are only ever added, never reused or renumbered
([Protocol](architecture.md#protocol)), so a server can serve agents of
different versions. Try a new build on a few devices before the fleet.

## Certificates

| Certificate | Lifetime | What you do |
|---|---|---|
| Agent certificates | 30 days | Nothing: each agent renews at two thirds of its lifetime, with a new key |
| Server certificate (`server.pem`) | 90 days | Reissue before it expires (below). Nothing reminds you yet |
| Intermediate CA | about 1 year | Replace by hand from the offline root; no tooling yet |
| Root CA | about 15 years | Rollover through signed trust bundles is specified, not built |
| Console certificate (`[admin_tls]`) | Your CA's | Renew it with your CA, then restart |

Check expiry dates with OpenSSL:

```sh
openssl x509 -noout -enddate -in /etc/samara/pki/server.pem
openssl x509 -noout -enddate -in /etc/samara/pki/intermediate.pem
```

### Reissuing the server certificate

```sh
samara-server reissue-server-cert --dir /etc/samara/pki \
  --hostname agents.example.com --hostname 192.0.2.10
# then restart samara-server
```

List every name agents use, old and new: an agent checks the certificate
against the host it enrolled with. The command refuses to drop a name the
current certificate has unless you pass `--drop-name` for it, and refuses
to issue when the intermediate expires within 7 days. Enrolled agents and
the enrollment pin keep working. See
[Reissuing the server certificate](security/pki.md#reissuing-the-server-certificate).

### The intermediate and the root

Rotating the intermediate is a manual offline ceremony with the root key;
agents pick up the new chain at their next renewal. The steps, and the
root rollover that isn't built yet, are in
[Rotation](security/pki.md#rotation-what-changes-and-who-notices). Tooling
for both is on the [roadmap](roadmap.md#coverage-gaps).

### Devices offline for more than 30 days

An expired agent certificate is never accepted. Such a device must be
re-enrolled: remove its data directory and enroll it again with a fresh
URL. See [Agents offline longer than 30 days](security/pki.md#agents-offline-longer-than-30-days).

## Backups

Back up, and protect as well as the live system:

| What | Why |
|---|---|
| The database (`database`) | All state: organizations, agents, policies, alerts, findings, audit log |
| `samara-server.toml` and the secret files it names | Configuration, OIDC secret, notification credentials |
| `pki_dir` | Includes `intermediate.key.pem`, which can issue agent and server certificates |
| The root key, offline | Kept apart from everything else |

The database uses SQLite's write-ahead log, so copying the file while the
server runs isn't consistent. Use SQLite's online backup:

```sh
sqlite3 /var/lib/samara/samara.db ".backup '/var/backups/samara/samara-$(date +%F).db'"
```

A backup is as sensitive as the database: it holds host names, command
lines, sign-ins and masked DLP samples, unencrypted. Deleted rows can
survive in backups.

### Restoring

Stop the server, put the backup in place as the database file (owned by
the server's user, mode 0600, in a directory only it can change), and
start it. The server runs a `quick_check` and its permission checks at
start.

!!! warning "A restored database is behind the fleet"
    The server accepts only the newest certificate it knows for each agent,
    and treats any other as a cloned identity, which revokes the agent. An
    agent that renewed its certificate after the backup was taken is
    revoked when it next connects, and an agent enrolled after the backup
    is unknown. Both must be re-enrolled. Agents renew about every 20
    days, so back up at least daily to keep the number small.

## Monitoring

- **Liveness:** `GET /healthz` on the admin listener answers `ok`
  without authentication. It shows the process answers, not that the
  database or the agent listener work.
- **Logs:** the server logs to stdout. Collect them, and ship them off the
  host. Lines worth alerting on:

    | Log message | Meaning |
    |---|---|
    | `audit: superseded certificate used, identity cloned; agent revoked` | Two machines held one agent identity; the agent was revoked |
    | `audit: admin sign-in refused` | Someone failed to sign in to the console |
    | `audit: FAILED to record an admin action` | An admin action happened but its audit entry wasn't written |
    | `certificate check failed: store unavailable`, `enrollment failed: store unavailable` | The database is failing; agents are refused |
    | `notify: delivery failed`, `notify: giving up after a day`, `notify: rejected by destination; skipped` | A notification destination isn't receiving alerts |
    | `notify: journal entries were trimmed before delivery` | A destination was down long enough to miss alerts |
    | `posture alert rate limit reached` | An organization is full of open alerts |
    | `root CA private key found in ...` | The root key is on the server |

- **The audit chain:** keep the `audit: recorded` lines (sequence and
  hash) off the host, and check the chain regularly:

    ```sh
    samara-server verify-audit --config /etc/samara/samara-server.toml
    ```

    It exits non-zero if the chain is broken. Compare the head it prints
    with the latest `audit: recorded` line you shipped: a database rewritten
    consistently is only revealed that way
    ([B4](security/boundaries.md#b4-admin-api)).

- **Silent devices:** there is no alert yet for a device that stops
  reporting. Watch `last_seen_ms` in `GET /api/v1/orgs/{org}/agents`, or
  the Devices tab, and set `stale_after_secs` in the compliance policy so
  silent devices show as stale.
- **Certificate expiry:** monitor the server and intermediate dates
  above, since nothing warns yet.

## Devices

- **Revoke** a lost, retired or compromised device in the console
  (operators and up) or with
  `POST /api/v1/orgs/{org}/agents/{id}/revoke`. It is refused on every
  call from then on, open streams included, and its open alerts are
  resolved. Its history stays.
- **Re-enroll** a device: remove its data directory
  (`/Library/Application Support/Samara` or `C:\ProgramData\Samara`), then
  enroll with a fresh URL. A revoked device can come back only this way,
  as a new agent.
- **Revoke enrollment URLs** you no longer need in the Enrollment tab, or
  `POST /api/v1/orgs/{org}/enrollment-tokens/{id}/revoke`.
- **Uninstalling:** there is no uninstaller yet. Stop the agent, remove its
  binaries, the tray's launch files and the data directory, and revoke the
  device. If the organization manages browsers, the policies the agent
  set stay behind on a device you uninstall; turn management off for
  the organization, or remove them by hand
  ([Managed browsers](browser.md#managed-browsers)).

## Admins

- Add, remove or change someone's role in `[[admins]]` and restart. To cut
  off someone at once, remove them and restart: disabling the account at
  your provider doesn't end a session that is already open until it idles
  out or reaches `session_hours`.
- Rotate an admin token: generate a new one, add its hash, remove the old
  hash, and restart.
- Rotate the OIDC client secret at the provider, update the secret file,
  and restart.
- The audit log is in the console's **Audit log** tab and at
  `GET /api/v1/orgs/{org}/audit` (all organizations, for owners:
  `GET /api/v1/audit`).
