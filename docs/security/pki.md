# PKI, pinning and rotation

## Hierarchy

```text
Samara Root CA           offline, ~15 years, pathlen:1
│                        SHA-256 of this cert = the "ca=" pin in enrollment URLs
└── Intermediate CA      online on the server, ~1 year, pathlen:0
    ├── server TLS leaf  serverAuth, SAN = agent hostname(s), 90 days
    └── agent certs      clientAuth, CN = samara-agent:<uuid>, 30 days
```

Agents trust **only the root**. That single decision is what makes rotation
cheap: anything below the root can change without touching endpoints.

## Enrollment (first contact)

1. An admin creates an enrollment token for an organization. The API returns
   `https://<agent-host>[:port]/enroll/<token>?ca=sha256:<root-hash>`.
2. The installer runs `samara-agent enroll '<url>'`. The URL is parsed
   locally and is **never fetched**.
3. The agent opens TLS 1.3 to `<agent-host>`. The server sends
   `leaf + intermediate + root`. The agent accepts only if the chain contains a
   certificate whose SHA-256 equals the pin, and the chain validates to it.
4. Only then does the agent send the token and a CSR (key generated locally).
5. The server returns a 30-day agent cert plus the intermediate. The agent
   stores the matched root as `roots.pem` and `cert + chain + key` as
   `identity.pem`.

## Rotation: what changes and who notices

| What rotates | How | Endpoint impact |
|---|---|---|
| Agent cert + key | Automatic: at ⅔ of lifetime the agent generates a new key and calls `RenewCertificate` over its current mTLS session. The new cert supersedes all older ones; a superseded cert being used later revokes the agent (clone detection) | None |
| Server TLS leaf | `samara-server reissue-server-cert --dir pki --hostname <name> ...`, then restart (below) | None (agents anchor on root) |
| Intermediate CA | Issue a new intermediate from the root (offline ceremony), deploy it, and issue new server leaf from it. Agents pick up the new chain at their next renewal | None. Old-intermediate agent certs remain valid until they expire (≤30 days), because the server trusts the root |
| Root CA | Trust-bundle rollover (below) | None if agents are online during the overlap window |
| Root CA **compromise** | Emergency: trust-bundle rollover signed by the old root may be attacker-controlled. Treat as full re-enrollment | Re-enrollment |

### Reissuing the server certificate

The server leaf lasts 90 days, and it lists the names agents connect to.
Reissue it before it expires, or to add a name:

```sh
samara-server reissue-server-cert --dir pki \
  --hostname agents.example.com --hostname 10.0.0.5
```

- **List every name agents use, old and new.** An agent checks the
  certificate against the host in the URL it enrolled with, so dropping a
  name cuts off the agents that use it. The command refuses to leave out a
  name the current certificate has unless you also pass
  `--drop-name <name>` for it.
- Names must be IP addresses or DNS names agents can match: no trailing
  dot, and a wildcard only as a whole leftmost label (`*.example.com`).
- The root and intermediate are untouched: the enrollment pin and every
  enrolled agent keep working. The new leaf gets a new key.
- It refuses to issue when the intermediate isn't signed by the pinned root,
  its key doesn't match, or it expires within 7 days (the leaf never
  outlives it).
- The new key and certificate are written beside the old ones and renamed
  over them. The server checks at start that the key matches the
  certificate, so a crash between the two renames can't make it serve a
  broken pair.
- The server refuses to start when `agent_public_url`'s host isn't in the
  certificate, since agents would refuse to connect, and names this command.

### Root rollover via signed trust bundle (specified, not yet implemented)

1. Offline: generate root R2. Sign a bundle `{version: n+1, roots: [R1, R2]}`
   with R1's key.
2. The server advertises `trust_bundle_version` in heartbeats. Agents fetch
   the bundle with `GetTrustBundle`, verify the signature against a root they
   **already** trust, then atomically replace `roots.pem`.
3. Wait until the fleet reports the new bundle version (visible per agent).
4. Move server TLS and agent issuance to an intermediate under R2. New
   enrollment URLs pin R2.
5. After all agent certs from R1's hierarchy have expired, publish
   `{version: n+2, roots: [R2]}` signed by R2 (or by both R1 and R2).

Requiring the bundle to be signed by an offline root key means that someone who
compromises the *server* cannot permanently re-anchor the fleet to their own CA.
Until this exists, the server answers `UNIMPLEMENTED` and agents keep their
current roots.

## Agents offline longer than 30 days

Expired client certificates are never accepted, so such agents must re-enroll
(the installer or MDM can re-run `enroll` with a fresh URL after removing the
data directory). This is a deliberate trade-off favouring short credential
lifetimes. If it becomes an operational burden, the preferred fix is a longer
lifetime with a renewal threshold, not acceptance of expired certificates.

## Development PKI

`samara-server init-pki --hostname localhost --dir pki` creates all three
tiers *including the root key on disk*. The server warns about this on every
start. Never use a dev PKI in production.
