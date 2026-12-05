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

The extension asks the Samara agent on the device, through the browser's
native messaging, never the page. The browser starts
`samara-browser-host` as the signed-in user. The host reads what the agent
service has written, and answers:

- `{"type": "state"}`: whether the device counts as compliant, a reason if
  not, the failing checks (title and how to fix it) for the block page,
  and the policy version the rules are from.
- `{"type": "rules", "from": 0}`: the URL rules from index `from`, as many
  as fit in one reply, and where the next page starts (`next`, or `null`).

It fails closed: the device is compliant only when the agent is enrolled
and in sync (its last sync worked, within three heartbeats), and the
server's last verdict was compliant. An old verdict, a check that couldn't
run, a missing agent, or files the service didn't write all count as not
compliant, so a "while not compliant" rule blocks.

The host reads only the agent's own directory, whatever its environment
says, and only files owned by the service and not writable by others
(macOS and Linux; on Windows that check is still to come, see boundary B6).
What it reports is the agent's view. A local administrator can change
that, so a compliance rule keeps ordinary users off a site from a
non-compliant device; it isn't proof of compliance.

The extension must show rule names, messages and check details as text,
never as HTML. When a page of rules carries a different `policy_version`
from the first, it starts again from 0. A rule condition the agent doesn't
know (from a newer server) blocks always.

## The extension

The extension is in [`extension/`](../extension) (Manifest V3, Chrome 120
and later, Edge). Its service worker asks the host for the device's state
every 30 seconds and when the browser starts, fetches the rules when their
policy version changes, and replaces the browser's blocking rules
(`declarativeNetRequest` dynamic rules). The browser itself then refuses
the page, before any request is sent, and opens the block page instead.
Frames from a blocked site are blocked inside the page. Every other
request to it is refused outright: API calls, sockets and beacons from
any page, objects and embeds, images and scripts. So another site's page
can't send data to a blocked one, and a blocked site's service worker
can't fetch its data.

A site's service worker can serve its pages from its cache without the
browser asking the network, so the blocking rules never see them. The
extension handles that in three ways:

- When a rule comes into force, or is edited, service workers and caches
  are removed for the origins it names, and for the origins of pages it
  matched while it wasn't in force (a compliance rule on a compliant
  device). If the removal fails, it's tried again at the next check.
- Every page that opens is checked against the rules (`webNavigation`).
  One that a rule in force matches got past the blocking rules, so a
  worker served it (one installed before the rule existed, or on an
  origin it doesn't name, such as a name under a domain or another port).
  Its origin's workers and caches are removed and the tab goes to the
  block page. A frame served this way isn't replaced, but its worker is
  removed, so the next load is blocked.
- What's kept for this: the origins (never whole URLs) of pages that a
  rule not in force matches, at most 200, in the extension's storage.
  Entries go when their rules leave the policy. A broad compliance regex
  (`^https://`) would make that the last 200 sites visited. Nothing else
  of the browsing is kept.

- A **domain** or **prefix** rule becomes a regular expression over the
  whole URL that also matches a user name in the address, the host with a
  trailing dot, and an explicit default port (`extension/rules.js`).
  Matching ignores case. A prefix's path also matches runs of slashes
  (`//admin`), which servers read as one; the browser already folds dot
  segments and backslashes before matching. A prefix covers the site's
  sockets too (`ws://` for an `http://` prefix, `wss://` for `https://`).
  Some characters let a path be spelled another way: a percent-encoded
  letter (`/%61dmin` is `/admin`), a `;` parameter, which Java servers
  drop from each segment (`/admin;x`, `/..;/admin`), and in a query, `+`
  for a space. So a prefix with a path also blocks every page on its host
  whose path has a `%` or `;`, and if the prefix has a query, whose query
  has a `%`, `;` or `+`. That blocks more than the rule says
  (`/files/a%20b`), and is meant to.
- A **regex** rule is passed on as written, and matched against the URL
  as the browser has it. It must allow for a user name, a trailing dot or
  encoded characters itself, so a domain or prefix rule is the better
  choice for a site. Only ASCII is allowed: the browser refuses anything
  else, and it could never match, since URLs reach it in punycode and
  percent-encoded. The browser checks each
  expression (`isRegexSupported`); it has a memory limit per expression,
  and takes at most 1,000 expression rules in all (each of our rules is
  two, a prefix with a path four). Regex rules have the first call on
  that limit, since they have no fallback (the server allows at most 50,
  so 100 expression rules), then compliance rules, then the rest. A prefix
  whose expression is refused or over the limit falls back to blocking its
  host, and every name under it, wherever the path or one of the
  characters above appears in the URL, which blocks more. A domain's falls
  back to the browser's domain match. A refused regex rule, or one over
  the limit, can't be enforced. Each
  problem is logged in the service worker's console and kept in the
  extension's storage (`problems`). Reporting them to the server is still
  to come.
- **Failing closed:** if the host can't be started, exits, or answers with
  anything but a well-formed state, the device counts as not compliant.
  The last rules received stay in force: they are kept in the extension's
  storage, and the browser keeps its rules across restarts. An agent with
  no rules yet (policy version 0) never replaces them. If the browser
  refuses the rules as a set, they are added one at a time, so one it
  can't take doesn't hold back the others.
- The **block page** shows the rule's name and message, and for a
  compliance block, the reason and each failing check with how to fix it.
  All of it is set as text, never as markup. The block page must be
  loadable in frames to replace a blocked frame. Its address changes with
  each browser session (`use_dynamic_url`), so a page can't use it to
  learn that the extension is there.
- A change in compliance reaches the browser within about 30 seconds.
  Pages already open stay open.
- **Not covered yet:** incognito windows (a force-installed extension
  isn't allowed in them, and policy can't change that), guest mode, and
  other browsers (Firefox, Safari, Brave). Installation through policy
  will turn incognito and guest mode off; until then, and in browsers
  without the extension, nothing is blocked.

The extension's ID comes from the public key in its manifest
(`obefcpabjbpggpgcdomaniopjclhlppj`). That key is a development key; the
release key, and publishing the extension, are still to come.

Tests: `node --test extension/test/*.test.mjs` checks the translation
against URLs in every form. `node scripts/extension-browser-test.mjs`
loads the extension into headless Chrome with a stand-in host and checks
the blocking, the compliance changes, failing closed, frames, and that the
agent's strings stay text. Both run in CI.

## Still to come

- Registering the host (machine-wide, for Chrome and Edge) and the policy
  that ignores per-user hosts, so a user can't put a host of their own in
  its place.
- Installation that can't be removed: the agent force-installs the
  extension through browser policy for every profile, and puts the policy
  back if it is changed. The same policy turns off incognito
  (`IncognitoModeAvailability`, Edge `InPrivateModeAvailability`) and
  guest mode (`BrowserGuestModeEnabled`).
- Closing open pages when a rule comes into force, reporting rules the
  browser refuses, and the release key.
- DLP for uploads and pastes, starting with audit (channels
  `browser_upload` and `browser_paste`, see [dlp.md](dlp.md)).
