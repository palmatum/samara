# Browser extension

The Samara browser extension (Chrome and Edge first) enforces an
organization's browser rules on its devices: pages that don't open, and
later, DLP for uploads and pastes. It is built in stages; this page says
what each does and what is still to come ([roadmap](roadmap.md)).

## Blocked pages

A URL rule names pages the browser doesn't open, either **always** or only
**while the device isn't compliant**. For example, the EMR opens only on a
compliant device. Instead of the page, the browser shows one saying why:
the rule's name and the organization's message, and for a compliance
block, which checks are failing and how to fix them.

Rules are set per organization in the console's **Browser** tab (policy
admins), or through the admin API:

```
GET  /api/v1/orgs/{org}/browser
PUT  /api/v1/orgs/{org}/browser
{"url_rules": [
  {"id": "emr", "name": "EMR on compliant devices only",
   "match": "prefix", "pattern": "https://emr.example.com/",
   "when": "not_compliant",
   "message": "The EMR opens only on a compliant device."},
  {"id": "paste", "name": "Paste sites", "match": "domain",
   "pattern": "paste.example"}
]}
```

They are part of the organization's policy, which agents fetch, so a save
takes effect at the agents' next sync. `GET /orgs/{org}/policy` includes
them as `browser`. A policy saved without that section keeps the current
rules, so a tool that only knows the DLP rules can't drop them.

| `match` | `pattern` | Blocks |
|---|---|---|
| `domain` | A host name: `example.com` | The host and every name under it (`www.example.com`). |
| `prefix` | An `http(s)` URL: `https://example.com/admin` | Every address that starts with it. |
| `regex` | An RE2 regular expression | Every address it matches. |

`when` is `always` (the default) or `not_compliant`. `message` is
optional, up to 500 characters.

The server checks every rule before agents get it, and stores patterns in
the form the browser matches: host names in lower case and punycode
(`bücher.example` is `xn--bcher-kva.example`), prefixes normalized as the
browser shows URLs (`https://EMR.example.com` is
`https://emr.example.com/`). The extension turns each rule into one of the
browser's own blocking rules (`declarativeNetRequest`), so the browser
itself refuses the page. A pattern that would mean something else there is
refused, not passed on:

- A domain has no scheme, port, path or wildcard (`*.example.com`: a
  domain already covers the names under it).
- A prefix has no user name, password or `#fragment`, and none of `*`,
  `^` and `|`, which the browser's URL filters treat as wildcards and
  anchors with no way to escape them. Use a regular expression for those.
- A regular expression must compile and stay small: at most 1,000 bytes,
  50 such rules per organization. Rust's regex syntax is RE2's plus a few
  forms, and those are refused, since RE2 would read some of them as
  something else (`[a-z&&[^x]]` is literal text to it): classes inside
  classes, class set operations (`&&`, `--`, `~~`), the `x`, `R` and `u`
  flags, and assertions other than `^`, `$`, `\A`, `\z`, `\b` and `\B`.
  The browser checks each expression again when the extension adds it (it
  has a smaller memory limit), and the extension reports any it refuses.

There are at most 500 rules per organization.

### Matching in the browser

A rule must not be weaker in the browser than it reads in the console. A
prefix rule for `https://emr.example.com/` is matched on the host and the
path, not as a plain string, so these all count as the same address: the
host with a trailing dot (`emr.example.com.`), a user name in the address
(`https://u@emr.example.com/`), and an explicit default port. A domain rule
covers the trailing-dot form too. An address by IP instead of the name
isn't covered by a name rule; add a rule for the address if the site
answers on it.

## How the extension learns the device's compliance

Coming in the next stage. The extension asks the Samara agent on the device,
through the browser's native messaging, never the page. The host is
registered for the whole machine, and the agent sets the browser policy that
ignores per-user hosts, so a user can't put a host of their own in its
place. The agent is the one that already knows the server's verdict.

## Still to come

- The extension itself: blocking, the block page, and asking the agent.
- Installation that can't be removed: the agent force-installs the
  extension through browser policy and puts the policy back if it is
  changed.
- DLP for uploads and pastes, starting with audit (channels
  `browser_upload` and `browser_paste`, see [dlp.md](dlp.md)).
