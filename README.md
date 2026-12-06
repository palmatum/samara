# Samara

**Open-source, cross-platform endpoint EDR and DLP for Windows and macOS,
with a self-hostable backend to coordinate, configure, and receive alerts from
your fleet.**

> A *samara* is a maple seed: carried far from the tree, each one still
> carries the tree's DNA. Samara agents spread across your endpoints, and every
> one of them is anchored to the backend that configured it.

> **Status: early scaffolding (pre-alpha).** The secure agent ⇄ server
> channel, enrollment, certificate rotation, persistent server state (SQLite),
> admin API, and DLP content engine
> exist and are tested. Native Windows/macOS sensors are next. Not for
> production use yet.

## Design principles

- **Security first.** Agents are not MITM-able: they pin an offline root CA
  from first contact and never trust the OS certificate store. Every trust
  boundary is [documented](docs/security/boundaries.md) and covered by
  adversarial tests. Every change goes through a
  [mandatory security review](docs/security/review-process.md).
- **Zero local configuration.** Endpoints show only a read-only status
  (organization, sync state, compliance) on the command line and in the
  menu bar or notification area. Everything is configured centrally
  and securely on the backend.
- **One-URL deployment.** Push the agent with an enrollment URL through your
  MDM or deployment tool. That is all the setup there is.
- **Rotation without re-touching endpoints.** Agent certs renew themselves,
  and intermediates and server certs rotate freely. See [PKI](docs/security/pki.md).
- **Multi-tenant.** Organizations are isolated end to end.

## Components

| Crate | What it is |
|---|---|
| `samara-agent` | Endpoint agent (Rust). Device posture checks, collectors, DLP enforcement, sync |
| `samara-tray` | Read-only status indicator for the macOS menu bar and Windows notification area |
| `samara-server` | Backend: agent gRPC endpoint (mTLS), admin REST API, web console, audit log, compliance policy, posture alerts, detection rules, alert notifications (webhook, Slack, Splunk) |
| `samara-dlp` | Platform-independent content inspection engine |
| `samara-proto` | Wire protocol (`proto/samara/v1/agent.proto`) |
| `samara-common` | Shared types |
| `samara-e2e` | End-to-end and adversarial security tests |

See [docs/architecture.md](docs/architecture.md), [docs/agent.md](docs/agent.md) and [docs/dlp.md](docs/dlp.md) (what DLP finds and reports). Where the project is headed: [docs/roadmap.md](docs/roadmap.md).

**Documentation for administrators and security leads**, from what Samara
does and doesn't do to setting it up and running it, is published at
<https://palmatum.github.io/samara/>. It is built from [docs/](docs/)
([docs/index.md](docs/index.md) is its home page); preview it with
`mkdocs serve` (see [mkdocs.yml](mkdocs.yml)).

## Quick start (development)

```sh
# 1. Dev PKI (root, intermediate, server cert) for the name agents will use
cargo run -p samara-server -- init-pki --hostname localhost --dir pki

# 2. Admin token: put the printed sha256 into samara-server.toml
cargo run -p samara-server -- admin-token
cp samara-server.example.toml samara-server.toml   # edit admin_token_sha256

# 3. Run the server
cargo run -p samara-server -- serve

# 4. Create an organization and an enrollment URL
TOKEN=...   # the admin token from step 2
ORG=$(curl -s -H "Authorization: Bearer $TOKEN" -d '{"name":"Acme"}' \
  -H 'content-type: application/json' localhost:8080/api/v1/orgs | jq -r .id)
URL=$(curl -s -H "Authorization: Bearer $TOKEN" -d '{"ttl_hours":1}' \
  -H 'content-type: application/json' \
  localhost:8080/api/v1/orgs/$ORG/enrollment-tokens | jq -r .enrollment_url)

# 5. Enroll and run an agent (dev data dir instead of the system location)
echo "$URL" | cargo run -p samara-agent -- --data-dir dev-data enroll -
cargo run -p samara-agent -- --data-dir dev-data run &
cargo run -p samara-agent -- --data-dir dev-data status

# 6. Web console: open http://localhost:8080/ and sign in with
#    the admin token. From another machine, tunnel it:
#    ssh -L 8080:127.0.0.1:8080 <server-host>
```

For people, configure single sign-on instead of sharing admin tokens:
`[oidc]` (any OpenID Connect provider; Google Workspace is the tested
example) and `[[admins]]` with a role per person, optionally limited to some
organizations. To serve the console beyond loopback, set `[admin_tls]`; the
server refuses a non-loopback `admin_listen` without it. See
`samara-server.example.toml` and boundary B4 in `docs/security/boundaries.md`.

The console's Policies tab has SOC 2 and HIPAA starter rulesets, mapped to
the framework's requirements, to load, adjust and save: see
[docs/baselines.md](docs/baselines.md).

Every admin change (and every refused attempt) is recorded in an append-only,
hash-chained audit log, shown in the console and at `/api/v1/orgs/{org}/audit`.
Check the chain with `samara-server verify-audit --config samara-server.toml`.

## Testing

```sh
cargo test --workspace                       # unit + e2e + adversarial tests
cargo clippy --all-targets -- -D warnings
cargo deny check

# Web console in headless Chrome against hostile data (needs Node 22+)
SAMARA_CONSOLE_FIXTURE=/tmp/fx.json \
  cargo test -p samara-e2e --test console_browser -- --ignored &
node scripts/console-browser-test.mjs /tmp/fx.json
```

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md). Security issues go to
[SECURITY.md](SECURITY.md), never to public issues.

## License

Samara is licensed under the **GNU Affero General Public License v3.0 or
later** ([LICENSE](LICENSE)), with an additional attribution requirement
under AGPL §7(b) ([NOTICE](NOTICE)).

In short: you can use, modify, and self-host Samara freely. If you distribute
it, or run a modified version as a network service, you must publish your
source under the same license **and** keep the attribution
"Based on Samara (https://github.com/palmatum/samara)".
