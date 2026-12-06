# Trust boundaries

Every place where data or control crosses from a less-trusted to a
more-trusted context is listed here. Each entry states:

- **Controls**: what enforces the boundary today.
- **Code**: where that enforcement lives (reviewers: changes here are
  boundary changes).
- **Tests**: adversarial tests that try to cross it illegitimately.
- **Gaps**: known weaknesses, with their planned fix. Gaps are bugs we
  have chosen to write down instead of hiding.

A PR that touches a boundary must update its entry here in the same PR.

---

## B1: Agent authenticates the server (anti-MITM)

**Threat:** a network attacker (including one holding a publicly-trusted
certificate for our hostname, a corporate TLS-inspection proxy, or malware that
installed a local root CA) impersonates the server, so they can push policy,
harvest telemetry, or steal enrollment tokens.

**Controls**
- The agent **never consults the OS trust store** and has no native-roots
  code path compiled in.
- **First contact is pinned.** The enrollment URL carries
  `ca=sha256:<hex>`, the SHA-256 of the root CA certificate. During
  enrollment the server's chain must contain a CA certificate with exactly
  that hash, and the chain must fully validate (signature, validity, hostname)
  with that certificate as the *sole* trust anchor. The leaf cannot be the
  pinned certificate. There is no fallback when the pin is missing or wrong.
- **After enrollment, the pinned root is the only anchor** (`roots.pem`).
- TLS 1.3 only on the agent; TLS 1.2 signatures are refused outright.
  (The server listener still *accepts* TLS 1.2 from other clients; agents
  never offer it. Tracked under gaps.)
- The server name is verified against the enrollment URL host.
- The enrollment token is sent only after the pinned handshake succeeds,
  so a MITM never sees it.

**Code:** `crates/samara-agent/src/transport.rs` (`PinnedCaVerifier`,
`connect_pinned`, `connect_anchored`), `crates/samara-agent/src/enroll.rs`
(`parse_url`).

**Tests:** `samara-e2e/tests/agent_channel.rs`:
`impostor_server_is_rejected_at_enrollment`,
`enrollment_without_matching_pin_fails`,
`impostor_server_is_rejected_after_enrollment`; unit tests in `enroll.rs`
and `transport.rs`. Mutation-checked: disabling the pin comparison makes the
first two fail.

**Gaps**
- Root CA rotation (`GetTrustBundle`) is specified but returns
  `UNIMPLEMENTED`. It must verify bundle signatures by a currently-trusted
  root before it ships (see [pki.md](pki.md)).
- No OCSP or CRL checking of the server cert; we rely on short server-cert
  lifetimes.
- Server-side TLS 1.2 is not disabled (tonic does not expose it). Fix
  with a custom rustls acceptor.

## B2: Server authenticates and authorizes agents

**Threat:** a rogue client calls agent RPCs, impersonates another agent,
or keeps using a revoked or stolen identity.

**Controls**
- mTLS: client certificates must chain to the Samara root and carry the
  `clientAuth` EKU (verified by rustls/webpki in the TLS layer).
- **Deny by default:** every RPC except `Enroll` starts with
  `AgentApi::authenticate`. The agent id is taken **only** from the verified
  certificate's CN (`samara-agent:<id>`), never from request fields.
- **Revocation and clone detection on every call.** The store tracks the
  serial of the newest certificate per agent. Only that serial is accepted,
  plus the previous one during the renewal hand-over, until the new cert is
  first used. Presenting any older (superseded) certificate means two parties
  hold the identity. The agent is **revoked** and the event is audit-logged.
  So a stolen `identity.pem` cannot be renewed into a permanent parallel
  identity: as soon as the thief or the real agent uses a superseded cert,
  the identity dies for both.
- Long-lived event streams re-check revocation every
  `REVOCATION_RECHECK_EVERY` (1,000) events, so revocation also cuts off an
  open stream.
- Agent certificates live 30 days. Renewal requires an accepted certificate,
  a CSR with valid proof-of-possession, and a **different key** from the
  presented certificate (enforced). Serial numbers are random, so they stay
  unique even if a key is reused.
- Events are attributed to the authenticated agent and its organization,
  not to anything the agent claims.
- Per-stream event cap (`MAX_EVENTS_PER_STREAM`), plus tonic's default 4 MiB
  message limit.

**Code:** `crates/samara-server/src/grpc.rs`, `crates/samara-server/src/lib.rs`
(`serve_agents` TLS config), `crates/samara-common/src/lib.rs`
(`agent_id_from_cn`).

**Tests:** `rpcs_without_client_certificate_are_unauthenticated`,
`client_cert_from_foreign_ca_is_rejected`,
`revoked_agent_is_denied_everywhere`,
`renewal_rotates_key_and_keeps_identity`,
`stolen_identity_is_detected_and_revoked`,
`old_certificate_is_dead_after_rotation_completes`,
`renewal_with_the_same_key_is_rejected`,
`revocation_cuts_off_an_open_event_stream`,
`store::tests::superseded_certificate_revokes_agent`. All four new e2e tests
were mutation-checked (each fails when its control is disabled).
`enroll_sync_and_report_happy_path` (attribution).

**Gaps**
- The TLS layer accepts connections without a client cert, because `Enroll`
  needs them. Enforcement is in the application layer. Splitting `Enroll` onto
  its own listener would make mTLS mandatory at the TLS layer. Consider this
  before 1.0.
- No per-agent rate limiting.
- Clone detection only fires once a superseded cert is *used*. A thief who
  copies the key and never renews can act as the agent until the real
  agent's next renewal, or until revocation. Hardware-bound keys (B5 gaps)
  are the real fix.
- In-memory store: a server restart forgets every agent, so the whole fleet
  must re-enroll. **The persistent store is a prerequisite for any real
  deployment.**
- An agent offline for longer than its cert lifetime must re-enroll. This is
  deliberate: expired credentials are never accepted.

## B3: Enrollment

**Threat:** an attacker enrolls rogue agents (to inject false telemetry or
learn policy), brute-forces tokens, or obtains a certificate with a
privileged identity.

**Controls**
- Tokens are 256-bit random values, stored **only as SHA-256 hashes**, and
  shown to the admin once.
- Tokens are scoped to a single organization, expire (default 24 h, max 30
  days), can be use-limited, and can be revoked.
- Consumption is atomic: validate, increment uses, and register the agent
  happen under one lock (one transaction in the future DB store).
- Every failure mode returns one indistinguishable error, so there is no
  token oracle.
- The CSR is parsed and its signature verified *before* a token use is
  spent.
- **The server decides everything in the certificate** except the public key:
  CN, EKU (`clientAuth` only), no SANs, not a CA, lifetime. Requested
  extensions are ignored.
- The private key is generated on the endpoint and never transmitted.
- The enrollment URL can be passed via stdin (`enroll -`) or
  `SAMARA_ENROLL_URL`, keeping the token out of the process list (other
  local users can read argv).
- Attacker-influenced strings (hostname, org names) are logged with
  `Debug` escaping, so they cannot inject forged `audit:` log lines.
- Organization names are validated by the admin API: 1–100 characters, no
  control characters. As defense in depth, the agent passes every
  server-supplied string through `display_safe` before printing, so even a
  compromised server cannot inject terminal escape sequences on endpoints.

**Code:** `crates/samara-server/src/store.rs` (`enroll`, `create_token`),
`crates/samara-server/src/grpc.rs` (`enroll`),
`crates/samara-server/src/pki.rs` (`issue_agent_cert`).

**Tests:** `enrollment_tokens_are_bounded`;
`pki::tests::issues_agent_cert_with_server_chosen_identity`;
`store::tests::token_lifecycle`; `admin_flow_issues_working_enrollment_url`.

**Gaps**
- No rate limiting on `Enroll` per source address.
- Unlimited-use tokens, needed for MDM mass deployment, are bearer secrets
  until they expire. Recommend short TTLs. Future: optional device
  attestation (TPM / Apple Managed Device Attestation) at enrollment.

## B4: Admin API

**Threat:** an unauthenticated or under-privileged party changes policy,
revokes agents, mints enrollment tokens, or reads telemetry. Includes
forged or replayed sign-ins, CSRF against a signed-in admin, and an admin
scoped to one organization reaching another.

**Controls**
- **Deny by default:** every `/api/*` route sits behind `authorize`, and
  every route needs an entry in the central `auth::required_role` table:
  a route missing from it gets 403 even for owners. The public routes are
  `/healthz`, the web console's three static files (`/`, `/console.js`,
  `/console.css`, no data) and the sign-in routes `/auth/login`,
  `/auth/callback`, `/auth/session` and `POST /auth/logout`. Without SSO
  configured, login and callback are 404 and `/auth/session` only says
  `{"signed_in": false, "sso": false}`. A test calls every `/api` route
  without credentials. Another probes the paths a scanner would try, so a
  new public route has to be added there deliberately; a router can't be
  fully enumerated. A third checks the static files carry no tenant data.
- **Two ways in.** (1) Static admin tokens, configured only as SHA-256
  hashes, compared in constant time across all hashes, exact `Bearer`
  scheme only. A token acts as a global owner (break-glass and
  automation). (2) OpenID Connect single sign-on (`[oidc]`) for people,
  with a role per person (`[[admins]]`). The server refuses to start with
  neither, with admins but no `[oidc]`, or with `[oidc]` but no admins. If
  an `Authorization` header is present it alone decides: a wrong token is
  401 even alongside a valid session cookie.
- **Sign-in (authorization code flow).** `/auth/login` creates a pending
  login with a random `state`, `nonce` and PKCE verifier (S256), and a
  random binding value set as the `__Host-samara_login` cookie (Secure,
  HttpOnly, SameSite=Lax, 10 minutes). The callback needs the `state` and
  the matching binding cookie, which defeats login CSRF (an attacker can't
  make a victim's browser finish the attacker's sign-in). Pending logins
  are single use, expire after 10 minutes and are capped at 1024 (oldest
  dropped first). The code
  is redeemed with the client secret and the verifier, so a code stolen
  from another sign-in is useless. The client secret is read from a 0600
  file or the `SAMARA_OIDC_CLIENT_SECRET` environment variable, never from
  the config file.
- **ID token validation** (`oidc.rs`, our own code on `ring`, no JWT
  library): RS256 and ES256 only (no `none`, no HMAC, so no key
  confusion); the JWK's type and declared `alg` must match the header; a
  `kid` is required; tokens with `crit` headers or over 16 KiB are
  refused. Claims: exact `iss`; `aud` contains the client id, and with
  several audiences `azp` must be the client; `exp`, `nbf` and `iat` with
  60 s skew, and `iat` no older than 10 minutes; the `nonce` matches
  (constant time); `email_verified` is the boolean `true`; `hd` equals
  `allowed_domain` when set (Google Workspace: a personal Google account
  with an allowlisted address has no `hd`). With Google as the issuer,
  `allowed_domain` is required: the server refuses to start without it. The email is then looked up
  in `[[admins]]` case-insensitively. The provider's discovery document
  must name the configured issuer. Metadata and keys (JWKS) are cached
  for an hour, keys refetched on an unknown `kid` at most once a minute,
  and a failed metadata fetch makes sign-ins fail fast for 15 s instead
  of each waiting on the provider. The client secret is redacted from
  `Debug` output.
- **Talking to the provider:** a minimal HTTPS client with the public web
  roots (`webpki-roots`, allowed for the server only in `deny.toml`), no
  redirects, 10 s timeout, 256 KiB response limit. Provider URLs must be
  `https`, except loopback for tests.
- **Sessions** are server-side: the browser holds a random 256-bit id in
  `__Host-samara_session` (Secure, HttpOnly, SameSite=Strict, Path=/); the
  server keeps only its SHA-256. Sessions end after `idle_minutes`
  (default 60) without use and after `session_hours` (default 8) in any
  case, and on sign-out, which removes them on the server. The console's
  automatic refreshes carry `X-Samara-Background` and don't count as use,
  so an unattended console still idles out (`/auth/session` reports
  `idle_seconds_left`). At most 1024
  live sessions. The callback answers with a page that moves on to the
  console, so the Strict cookie is first sent on a same-site navigation.
- **CSRF:** every session request other than GET/HEAD needs the session's
  CSRF token in `X-Samara-CSRF` (constant-time compare), and is refused if
  the browser says `Sec-Fetch-Site` is anything but `same-origin`. The
  Strict cookie is a second layer. Bearer-token requests need no CSRF
  token, since browsers never attach them on their own. The API sends no
  CORS headers, so other origins can't read `/auth/session` (where the
  console gets the CSRF token).
- **Roles,** each including the ones before: `viewer` (read),
  `operator` (enrollment tokens, acknowledging and resolving alerts,
  revoking agents), `policy_admin` (policy, compliance and detection
  rules), `owner` (creating
  organizations, and an organization's agent address). Owners are always global; other roles may be limited to
  organization ids with `orgs`. An organization outside the admin's scope
  answers 404 like an unknown one, and the organization list is filtered.
  `GET /baselines` (the compiled-in framework starter rulesets,
  docs/baselines.md) is readable by any signed-in admin: it holds no tenant
  data and has no write route. Reading one changes nothing. A baseline
  reaches an organization only when a policy admin saves the forms through
  the usual validated PUTs.
- **Per-org agent address** (`/orgs/{org}/settings`, owner to change,
  viewer to read): the host an organization's enrollment URLs name. Only
  `https://host[:port]` is accepted (no user, path, query, fragment or
  trailing dot, at
  most 255 bytes), normalized, and its host must be in the server
  certificate. It is checked again whenever an enrollment URL is made,
  before the token is created, so a certificate reissued without that name
  gives 409 rather than URLs agents would refuse. The pin in the URL is the
  server's whatever the address, so a wrong address can only fail to
  enroll: an impostor at it can't pass the pinned handshake, and the token
  is sent only after it. Changes are audit-logged with the new address.
- **Per-device exceptions** (`/orgs/{org}/exceptions`, policy admin to
  create or revoke, viewer to read): accept one required check failing on
  one device. The device must be in the org in the path and not revoked,
  checked in the same transaction as the write, as are the limits (one in
  force per device and check, 64 per device). Input is strict: check ids
  as for rules, a reason of 1–500 characters with no control characters,
  an expiry of 1–365 days, unknown fields refused. An exception only stops
  a check counting against the device; it never makes a passing check
  fail or touches other devices. It may name a check that passes today
  (e.g. set up for a VM before it reports), and then also covers that
  check failing later: the console lists every exception in force on the
  device so this stays visible. Creating or revoking re-evaluates the
  device at once, so its alert resolves or reopens immediately; an expiry
  takes effect at the device's next evaluation (its next posture report). Rows are
  never deleted; revoking records who and when, and both actions are
  audit-logged with the reason. Reasons and actor names are shown in the
  console as text only.
- **TLS on the admin listener** (`[admin_tls]`): rustls with TLS 1.3 and
  1.2, HTTP/1.1 only (HTTP/2 isn't offered). Connection limits
  (`admin::ConnLimits`): 10 s for the handshake and 10 s for request
  headers; a connection with no bytes moving for 30 s is closed (that
  includes idle keep-alive); every connection ends after 10 minutes; at
  most 32 connections per client address and 512 in total. HSTS is sent
  only when TLS is on. The listener **refuses a non-loopback address
  without TLS**.
- **Web console.** It reads the API with either a bearer token the user
  types in or the SSO session. The token is held in a JavaScript closure
  only: never in storage, cookies or URLs, and token requests use
  `credentials: "omit"`, so the token and the session cookie are never
  sent together. In session mode it uses `credentials: "same-origin"` and
  keeps the CSRF token in the closure, sent on every write. Writes go
  through one helper, to a fixed list of existing POST/PUT admin routes
  (acknowledge or resolve an alert, revoke a device, create and revoke
  enrollment tokens, save compliance, detection, data loss or browser
  rules, create an organization) plus the sign-out
  POST; never DELETE or PATCH. Buttons for actions the signed-in role
  lacks are hidden, but only as a convenience: the server checks the role,
  organization and CSRF token on every request. Revoking a device asks for
  confirmation. A new enrollment URL is shown once, in a read-only input,
  and cleared on org switch and sign-out. Compliance and detection rules
  are edited in forms, or as JSON in an expert mode. Both are loaded on
  demand rather than polled, so a refresh never overwrites an edit. The
  forms only build the same JSON for the same two PUTs; their checks are
  hints, and the server validates every policy. Rule titles and patterns,
  which any policy admin of the organization can set, are rendered as
  text like endpoint data. JSON the form can't represent (an unknown
  field) stays in the JSON editor rather than losing the field, and the
  form never trims or rewrites a pattern (one with an outer space is
  refused). Only the latest load renders, so a slow reload can't show,
  and a later save restore, an older policy. The
  sections are tabs, which are page state only (never in the URL); the
  Policies tab is hidden below policy admin, as a convenience. Loading a
  framework baseline, or adding one of its items or requirements at a
  time, only fills the forms; adding never weakens what the form already
  has (a stricter mode or setting, the server's at-least-advisory default
  for a check with no rule, or the organization's own detection or data
  loss rule with the same id, is kept). Baseline data loss rules use
  built-in classifiers only and pass the same `dlp::validate` as a saved
  policy (tested), so none can ask for `block`. Its "in place" status for each
  requirement is computed in the page from the policy shown and is
  informational: the server's compliance evaluation is authoritative. Server error text (for example why a policy was rejected) is
  shown as text, capped at 300 characters. Endpoint-controlled strings (hostnames, OS versions, check
  titles and details) are rendered only as text nodes, never parsed as
  HTML. The page's one link is the sign-on link to `/auth/login`. When
  SSO is configured it is the default way in and the admin token form is
  folded away beneath it; `/auth/session` says whether SSO is offered
  whether or not you are signed in (the same flag anyone can read signed
  out), so the link is back when a session ends. The
  token field is a CSS-masked text input, not `type="password"`, so
  browsers don't offer to save it in a (possibly cloud-synced) password
  manager. Each refresh carries a generation number: a response that
  comes back after an org switch or sign-out is dropped, so it can't show
  the wrong org's data or restart polling. Sign-out also clears
  everything the dashboard showed.
- **Browser hardening on every admin response:** a CSP of
  `default-src 'none'` with scripts, styles and fetches from this origin
  only (no inline code, no eval), `frame-ancestors 'none'` and
  `form-action 'none'`, and Trusted Types with no policies
  (`require-trusted-types-for 'script'; trusted-types 'none'`), so every
  HTML and script sink (`innerHTML`, `eval`, ...) throws at runtime; plus
  `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cache-Control: no-store` and same-origin COOP/CORP. These headers cover
  responses axum generates itself too (404, 405, extractor rejections).
  An injection bug therefore can't run script. It could still inject inert
  markup (for example a misleading link) in browsers without Trusted Types,
  which is why rendering stays text-only.
- **Audit log.** Every authenticated mutation, allowed or refused (role,
  CSRF, organization scope), is appended to the `audit` table: time, actor
  (the admin's email, or `admin-token:` plus the first 12 hex digits of
  the token's configured hash), organization, action (method and route
  pattern), target id, HTTP status and a small detail object. Successful
  sign-ins, sign-ins by verified accounts that aren't admins, and sign-outs
  are recorded too; a sign-in that fails verification (anyone can send
  one) is only logged. Details never carry
  secrets: an enrollment token's id is recorded, never the token or its
  URL, and nothing from request headers. Details over 4 KiB are replaced
  by their size. The table is append-only: SQLite triggers abort any
  `UPDATE` or `DELETE`. Each entry is hash-chained (SHA-256 over a domain
  tag, the previous entry's hash, its sequence number and every field,
  length-prefixed), and sequence numbers must be consecutive, so a change,
  deletion, insertion or reorder by someone who bypasses the triggers
  breaks the chain; so does deleting the newest entries, once anything is
  appended after them. `samara-server verify-audit` checks the whole chain.
  Each entry is also logged as `audit: recorded` with its sequence number
  and hash, so a log shipped off the host anchors the chain. Entries are
  readable at `/orgs/{org}/audit` (viewers, within their organizations)
  and `/audit` (owners: includes sign-ins and new organizations), newest
  first, at most 500 per page. Unauthenticated requests (anyone can send
  them) and reads are not recorded. Error pages
  shown to the browser are generic.
- Policy input is validated. Unknown actions and severities are rejected,
  and the server assigns policy versions.
- Posture, compliance, detection and alert routes (`/agents/{id}/posture`,
  `/agents/{id}/compliance`, `/compliance`, `/detections`, `/alerts`,
  `/alerts/{id}/acknowledge`, `/alerts/{id}/resolve`) are org-scoped: an id under the wrong org
  path returns 404, the same as an unknown id. All of them are covered by
  the route-enumeration test.
- Device sign-ins (`GET /orgs/{org}/sign-ins`, optionally `?agent=`) are a
  viewer read and the route answers nothing else. It lists only the
  path's org (another org's device id gives an empty list), newest first,
  200 by default and never more than 1,000 however many are asked for.
- Detection rules (`PUT /detections`, `detect.rs`) are strict too:
  unknown fields, invalid or duplicate ids, ids that shadow a built-in
  rule, unknown built-in names to disable, rules with no or both matchers,
  and more than 200 rules, 32 patterns per field or 256 characters per
  pattern are refused with 422. Patterns are not regular expressions: a
  value matches exactly, by prefix (`abc*`), suffix (`*abc`) or substring
  (`*abc*`), case-insensitively, so matching is linear in the input and an
  admin can't write a pattern that stalls ingestion. A `*` inside a
  pattern is refused rather than guessed at. A rule has exactly one of
  `process`, `file` and `sign_in`. A `sign_in` rule needs at least one
  field, takes only known kinds, and gives a count (`at_least`, 2-1,000)
  and window (`within_minutes`, 1-1,440) together or not at all, so a
  threshold rule only ever looks at one device's last day.
- Resolving by hand applies only to detection and DLP alerts: posture
  alerts resolve when the device passes again, and resolving one is 409.
  Resolving searches only the path's org (another org's id is 404).
- Compliance policy input is strict: unknown fields (`deny_unknown_fields`),
  unknown platforms, invalid or duplicate rules, and out-of-range thresholds
  are rejected with 422. Rules naming a check no agent reports are accepted
  but returned as `warnings`, so a typo'd check id is visible.
- **Browser URL rules are validated and normalized before agents get them**
  (`browser.rs`, `PUT /orgs/{org}/browser` or the `browser` section of
  `PUT /orgs/{org}/policy`, policy admin to write, viewer to read). Input
  is strict (`deny_unknown_fields`); ids and names are checked as for DLP
  rules, messages are at most 500 characters with no control or invisible
  characters, and there are at most 500 rules, 50 of them regular
  expressions. The extension turns each into a browser blocking rule, so
  a pattern that would mean something else there is refused, never passed
  on:
  - a domain is a host name (punycode, lower case, IPv4 allowed), with no
    scheme, port, path or wildcard;
  - a prefix is an `http(s)` URL with no credentials or fragment, and none
    of the filter syntax `*`, `^` or `|`, which can't be escaped. It is
    stored normalized, and refused if normalizing makes it longer than
    1,000 bytes;
  - a regular expression compiles within a 64 KiB program and is at most
    1,000 bytes, and uses only syntax RE2 reads the same way: classes
    inside classes, class set operations, the `x`, `R` and `u` flags and
    extended word boundaries are refused (`[a-z&&[^x]]` would be literal
    text to RE2, a different and weaker rule).
- **Managed browsers are validated the same way** (`manage` in the
  browser section, `deny_unknown_fields`). The agent writes each into the
  browser's policy as `ID;URL`, so the extension ID is exactly 32 letters
  a-p, and the update URL is `https` with a domain or IPv4 host, no
  credentials or fragment, at most 512 bytes, and no `;`, quote,
  backslash, whitespace or control character, before and after
  normalizing. Empty means the browser's store. The agent checks both
  again and reports a refused one as a problem; the browser keeps its last
  good setting, so a refused one never uninstalls the extension.
- **Whoever can save the browser section chooses what agents
  force-install.** That is any admin with policy rights for the
  organization, through either `PUT /browser` or `PUT /policy`: the
  extension ID and update URL are a privileged setting, as powerful as
  the DLP rules. Every save that sets them records both, before and
  after, in the audit log.
- **Saving one part of the policy never drops another.** The browser rules
  and the DLP rules are saved from different tabs; each save is a
  read-modify-write in one store transaction (`update_policy`), and a
  policy saved without a `browser` section keeps the current one. The
  console's DLP form leaves the section out. A browser section without
  `manage` keeps the managed browsers; `{}` manages none.

**Code:** `crates/samara-server/src/admin.rs`, `auth.rs`, `oidc.rs`,
`browser.rs`.

**Tests:** `samara-e2e/tests/sign_ins.rs` (`sign_ins_are_recorded_and_listed_per_device`:
limits clamped, a negative one refused; `sign_ins_are_org_scoped`: read-only, and
another org's path lists nothing even naming the device; `the_failure_rule_can_be_turned_off_and_tuned`),
`detect::tests::sign_in_rules_are_validated`, `auth::tests` (sign-ins are a viewer read, no writes);
`samara-e2e/tests/exceptions.rs`
(`an_accepted_failure_stops_counting_until_revoked`, `an_expired_exception_counts_again`,
`exception_input_is_validated_and_org_scoped`), `store::tests::exceptions_are_per_device_and_kept_on_record`,
`exceptions_in_force_per_device_are_capped`, `compliance::tests::exceptions_*`,
`expired_and_revoked_exceptions_do_not_count`; `samara-e2e/tests/org_settings.rs`
(`only_addresses_the_certificate_covers_are_accepted`,
`enrollment_urls_use_the_orgs_address_and_keep_the_pin`), `tests::agent_addresses_are_checked_and_normalized`,
`scoped_admins_see_and_change_only_their_orgs` (another org's settings and exceptions answer 404, and no exception can be made there);
`samara-e2e/tests/admin_sso.rs`, against a mock provider
(`samara-e2e/src/idp.rs`) that checks client authentication, redirect URI,
single-use codes and PKCE like a real one:
- sign-in sets hardened cookies, sign-out ends the session server-side
  (`sign_in_session_and_sign_out`);
- wrong issuer, audience, nonce, missing nonce, expired, foreign key,
  unknown `kid`, `alg: none`, a payload modified to escalate a viewer to
  owner, and HS256 signed with the client secret are all refused
  (`forged_or_wrong_id_tokens_are_refused`);
- unverified email, wrong or missing `hd`, an account not in `[[admins]]`
  (`only_verified_allowlisted_accounts_in_the_domain_get_in`);
- login CSRF, another browser's binding cookie, replayed callbacks, code
  injection across sign-ins, unknown or missing state, provider errors
  (`login_csrf_replay_and_code_injection_are_refused`);
- a discovery document naming another issuer;
- missing, wrong or empty CSRF tokens, `Sec-Fetch-Site: cross-site` and
  `same-site`, CSRF on sign-out, and no fallback from a bad bearer token
  to the cookie (`session_mutations_need_the_csrf_token`);
- each role against every mutating route (`roles_gate_every_mutation`),
  and a request missing from the role table refused even for an owner
  (`unclassified_requests_are_refused_even_for_owners`);
- a scoped admin sees only its organizations and gets 404 for others
  (`scoped_admins_see_and_change_only_their_orgs`);
- TLS: HTTPS with HSTS, plain HTTP and untrusted clients get nothing, no
  HSTS without TLS (`admin_listener_serves_tls_with_hsts`);
- connections can't be held: no HTTP/2, no handshake, idle after the
  handshake, headers trickled in, idle keep-alive, a stalled request body
  and a busy connection
  past its lifetime are all closed (`admin_tls_connections_cant_be_held_open`),
  and one address can't take more than its share
  (`one_address_cant_take_every_admin_connection`);
- background refreshes don't extend a session
  (`background_refreshes_dont_keep_a_session_alive`);
- a failed provider lookup is cached (in
  `provider_metadata_must_name_the_configured_issuer`).

Unit tests in `oidc.rs` (an RS256 vector and tampering, the algorithm
allowlist, malformed tokens, a table of claim failures, URL and secret file
rules, PKCE) and `auth.rs` (config validation, the role table including
unknown routes, session idle and absolute expiry, caps, single-use logins,
cookie parsing with duplicates).

Also `samara-e2e/tests/admin_api.rs` (including
`org_names_with_control_characters_are_rejected`,
`only_healthz_and_console_files_are_public`,
`admin_listener_refuses_non_loopback_without_tls`,
`console_is_public_static_and_hardened`, `admin_api_sends_no_cors_grants`);
`admin.rs` `console_tests` (no HTML sinks, eval, storage, navigation or
cookie access in the console's code; one `fetch` call; the exact list of
writes it can make, no DELETE or PATCH, one confirmation; the enrollment
URL only ever placed in its read-only input; the token never sent with cookies; one link,
to `/auth/login`; no inline or external code in its page; the CSP pinned
exactly). These are string checks, a tripwire only: Trusted Types is the
runtime guarantee. Also the CI `console` job, which runs
`scripts/console-browser-test.mjs` in headless Chrome against
`samara-e2e/tests/console_browser.rs`. That fixture puts XSS payloads in
every endpoint-controlled field. The browser test checks:
- every payload is shown as text in every column it was planted in;
- no element the console doesn't create exists in the page, and the only
  link is the sign-on link (hidden without SSO);
- per-device exceptions: the failing checks offered (hostile titles shown as
  text), none saved without a reason, a payload reason shown as text, the
  check shown as Accepted, revoking keeps the record, a revoked device
  offers none, and sign-out clears them;
- device sign-ins: a payload in every sign-in field is shown as text, and
  sign-out clears the table; a sign-in rule saved through the form (a
  count without a window is refused in the editor) is summarised in words
  and opens back in the editor;
- a single sign-on session that ends (simulated: `/auth/session` answered
  as signed in, the next API call then gets 401) returns to a login offering SSO first, with the
  token form folded away;
- there are no CSP violations;
- Trusted Types blocks `innerHTML`;
- there is no password field;
- nothing is in storage or cookies;
- one tab panel is shown at a time, by click or arrow key;
- a framework's requirements are listed with what covers them; loading
  its ruleset fills the forms without saving (the server still has the
  old policy), every requirement is then in place, weakening one check
  makes its requirement "partly", and saving deploys it;
- as owner, every admin action works through the UI (acknowledge, resolve
  a detection alert (and no Resolve button on posture alerts), save
  compliance and detection rules through the forms (a rule whose title is
  a payload is shown as text after reloading from the server; a bad
  pattern is refused in the editor; the form's JSON is exactly what the
  server saved) and as JSON (an invalid pattern shows the 422), create
  and revoke an enrollment URL, reject invalid JSON locally, show the
  server's 422 text with a payload in it as text, save rules, revoke the
  device, create an organization with a payload name) and each appears in
  the audit table; no payload runs or becomes markup;
- the enrollment URL is read-only, never page text, and forgotten on org
  switch;
- sign-out clears the page (including the URL, the rule forms and editors)
  and stops polling;
- a response held in flight across sign-out is dropped.

The audit log: `store.rs` (`audit_log_is_append_only_and_chained`;
`audit_tampering_breaks_the_chain`: with the triggers dropped, changing
each field, deleting the first or a middle entry, swapping two entries,
and deleting the newest then appending are all detected;
`version_1_databases_are_upgraded`); `samara-e2e/tests/audit.rs`
(`every_mutation_is_recorded_without_secrets`: the exact entries for each
route, the token's actor name, neither the enrollment token nor the admin
token anywhere in the log; `refusals_and_sign_ins_are_recorded`: role and
CSRF refusals, a non-admin sign-in, a forged sign-in not recorded;
`audit_entries_are_visible_only_within_the_readers_orgs`: survives a
restart, another org's log is 404, `/audit` is owners only, paging,
unknown query parameters refused).

Also
`samara-e2e/tests/posture.rs` (`posture_is_org_scoped_and_unauthenticated_reports_fail`),
`samara-e2e/tests/compliance.rs` (`compliance_policy_input_is_validated`,
`compliance_and_alerts_are_org_scoped`).

**Gaps (high priority, required before production use)**
- **The audit chain is tamper-evident, not tamper-proof.** Anyone who can
  write the database file can drop the triggers and rewrite the whole
  chain consistently, or delete its newest entries with nothing appended
  after. Only the `audit: recorded` log lines (seq and hash), if shipped
  off the host, reveal that. Planned: signed checkpoints and export to a
  SIEM.
- **Recording is not transactional with the action.** The entry is
  written after the handler ran; if that write fails, the action stands
  and only an `audit: FAILED` error is logged.
- Audit retention is unbounded (no trimming yet); entries are small, and
  only authenticated admins can create them.
- Reads are not audited, so who looked at which device isn't recorded.
- Disabling an account at the provider doesn't end its Samara session
  until it idles out or expires (at most `session_hours`). Remove the
  person from `[[admins]]` and restart to end it at once.
- Sessions live in memory: a restart signs everyone out, and several
  server replicas wouldn't share them.
- Identity is the verified email, not the provider's `sub`. If the
  provider reassigns an address (Workspace admins can), the new holder
  gets the role.
- Samara doesn't check MFA itself (no `acr`/`amr` requirement): enforce
  2-step verification in the Workspace (or other provider) policy.
- Cookies are shared between ports of the same host, and browsers allow
  Secure cookies on `http://localhost`. Another web service on the admin
  host (or on localhost, while testing) can plant Samara's cookies: that
  allows login CSRF or fixing a victim into the attacker's own admin
  session. Don't co-host other web services on the admin hostname.
- Many addresses together can still fill the 512 connections (32 each).
  Put the listener on a private network or behind a proxy for exposure
  beyond it.
- No per-client rate limit. Anyone who can reach the listener can start
  sign-ins faster than people finish them; past 1024 pending, the oldest
  are dropped, so a flood makes real sign-ins fail and need a retry.
  Existing sessions are not affected (only allowlisted admins can create
  them). Keep the listener on a private network or behind a proxy that
  rate-limits.
- Groups and role changes need a config edit and restart; there is no
  role management in the API.
- Admin tokens are global owners. Keep them for break-glass and
  automation, and prefer SSO for people.
- No Host-header check. DNS rebinding can reach a loopback listener, but
  the rebinding origin gets no Samara cookies, so only the static files
  and `/auth/session` (signed out) are readable without a token.
- The SSO round trip is tested in-process against the mock provider, not
  yet in a real browser; a live test against Google is pending.
- Sensitive operations (CA operations, org deletion) should require
  re-authentication or two-person approval.

## B5: PKI and key custody

**Threat:** theft or misuse of CA or agent private keys; an inability to
rotate keys without re-touching every endpoint.

**Controls**
- Three tiers: offline **root** (pinned by agents) → online **intermediate**
  → short-lived leaves (server TLS 90 days, agents 30 days). The server
  process never needs the root key.
- Path-length constraints: root `pathlen:1`, intermediate `pathlen:0`.
- Agent: keys are written with `0600` permissions (on Windows a SYSTEM-
  and Administrators-only DACL, B6) *at creation*, with no
  window where they are readable by others. Writes are atomic: temp file,
  fsync, rename. Server `init-pki`: keys are created `0600` with
  `create_new` (never overwrites). That write is not atomic, which is
  acceptable for one-time init.
- Agent certificate serials are random (127-bit), never derived from the key.
- The agent key and cert share one file (`identity.pem`), so rotation is one
  atomic rename. A crash cannot leave a mismatched key/cert pair.
- Agents rotate their key at every renewal.
- `reissue-server-cert` replaces the server leaf under the existing
  intermediate, refusing an intermediate the pinned root didn't sign, whose
  key doesn't match, or that expires within 7 days. The root (and so every
  pin) is unchanged. It refuses to drop a name the current certificate has
  (enrolled agents keep the name they enrolled with) unless told with
  `--drop-name`, and names agents couldn't match.
- At start the server refuses a server key that isn't the certificate's,
  and an `agent_public_url` host the certificate doesn't cover (DNS names
  matched as agents match them: case-insensitive, wildcard only as one
  whole leftmost label).
- Rotation runbooks: [pki.md](pki.md).

**Code:** `crates/samara-server/src/pki.rs`, `crates/samara-agent/src/state.rs`,
`crates/samara-agent/src/identity.rs`.

**Tests:** `pki::tests::*` (including `reissue_keeps_the_root_and_changes_the_leaf`,
`reissue_refuses_a_broken_pki`, `load_refuses_a_key_that_is_not_the_certificates`,
`server_names_match_like_agents_check_them`, `reissue_refuses_to_drop_names_unless_told`,
`names_agents_cannot_match_are_refused`, `reissue_refuses_an_intermediate_about_to_expire`),
e2e `reissued_server_certificate_keeps_agents_and_pins` (real handshakes, old and new agents),
`tests::agent_url_must_be_covered_by_the_server_certificate`, `identity::tests::*`,
`state::tests::file_modes_are_exact_regardless_of_umask`,
`renewal_rotates_key_and_keeps_identity`.

**Gaps**
- `init-pki` writes the root key to disk, which is for development only. It
  warns at init and on every server start. Production tooling for an offline
  or HSM root is needed.
- No tooling yet to rotate the intermediate (manual). The server leaf has
  `reissue-server-cert`, but nothing reminds you before it expires.
- Windows: keys are files (SYSTEM and Administrators only, set as they
  are created, B6), not yet CNG/TPM-backed non-exportable keys. macOS:
  Keychain or Secure Enclave planned.

## B6: Endpoint local boundary

**Threat:** a local unprivileged user or malware reads the agent identity,
alters its state, or silences it.

**Controls**
- The agent has **no local configuration surface**. Everything is managed on
  the backend. The `status` readout is read-only.
- Unix: the agent refuses a data directory that is a symlink or is owned by
  a different account, which defeats pre-creation by a local user. Modes are set
  explicitly, independent of umask: directory `0755` (so users can run
  `status`), `identity.pem` `0600`, everything else `0644`. In particular,
  `roots.pem` (the trust anchor) is never group- or world-writable.
- **Windows: the data directory is SYSTEM's and Administrators' only**
  (`state.rs`, `winfs.rs`, the policy shared with the server's database
  in `samara_common::winacl`). It is `ProgramData\Samara` on the drive
  Windows runs from (`GetSystemWindowsDirectoryW`), not `%ProgramData%`
  or `%SystemDrive%`, which anyone who starts a program can set. Not the
  known folder either: in Windows CI, `SHGetKnownFolderPath` followed the
  caller's environment to a planted directory. At every start the service
  (as SYSTEM; `enroll` as an administrator) checks that no directory
  above it is a link or junction or lets anyone else rename, delete or
  take over its entries. A new directory is created with its descriptor
  from the start: owned by Administrators, full control for SYSTEM and
  Administrators (passed on to new files), users may only list it, and
  nothing is inherited from `C:\ProgramData` (which lets users create
  entries and read files). A directory that exists must be a real
  directory (not a link or junction) owned by SYSTEM, Administrators or
  TrustedInstaller. One owned by anyone else is **refused, not
  repaired** (the service stops with a message saying how to remove it):
  whoever made it may have put a `roots.pem` of their own in it, or kept
  a handle open. One with a trusted owner (made before this control,
  with `C:\ProgramData`'s ACL) gets its DACL reset, with the low-level
  call that doesn't walk into the directory, so it never follows a link
  left there. Then every entry must not be a link or junction, must have
  a trusted owner, and if a file, no other hard links (a link to a
  system file would otherwise get its DACL changed); anything else is
  refused. Each file gets the DACL of its name. Every file is written
  with its owner and DACL set as it is created (`CreateFileW` with a
  descriptor, then renamed into place): `identity.pem` and `roots.pem`
  SYSTEM and Administrators only; `enrollment.toml`, `status.toml`,
  `posture.toml`, `browser.toml` and the browsers' host manifests
  readable by users, writable by nobody else. Readers (the tray,
  `status`, the browser host) believe the directory and those files only
  if they aren't links or junctions, are owned by SYSTEM, Administrators
  or TrustedInstaller (not the user reading), and grant nobody else any
  right to change them, here or passed on (`check_display_source`).
  Tests: `state::windows_tests` in Windows CI, with real ACLs (a new
  directory and its files; a junction at or above it, a file there, an
  ancestor others can rename in, a directory another account owns; an
  old directory put right, then a junction, a hard link and a file
  another account owns in it; readers refusing writable files and
  directories, inherited write, a file the user owns, junctions),
  `winacl::tests::shared_files_are_read_only_for_others`, and
  `tests/browser_host.rs` (the host started with `%ProgramData%` pointing
  at a directory of fakes that would pass the owner checks).
- **Posture checks run OS tools as a privileged process** (`posture/exec.rs`):
  absolute paths only (relative paths are refused), no shell, fixed argument
  vectors, stdin closed, a timeout with kill-on-drop, and at most 1 MiB per
  stream held in memory (the rest is drained and discarded). The environment
  is cleared on every OS and replaced with a fixed minimum: on Unix `PATH`
  and the `C` locale; on Windows `SystemRoot`, `windir`, `SystemDrive`,
  `ComSpec`, System32-only `PATH`, system-only `PSModulePath`, and `TEMP`.
  On Windows a constant PowerShell script runs via `-EncodedCommand
  -NoProfile -NonInteractive` and returns JSON, so nothing external is ever
  interpolated into a command. On macOS parsers match whole lines of stdout
  only. Tool output that isn't recognized maps to UNKNOWN, never PASS.
  Verified on macOS 27 and Windows 11 hosts (see posture.md).
- **The tray helper (`samara-tray`) is outside the trusted agent.** It runs
  as the logged-in user and only reads the display files the agent already
  makes readable for `status` (`enrollment.toml`, `status.toml`,
  `posture.toml`). It has no network access, no IPC with the service, writes
  nothing, takes no input from them beyond display, and offers no actions
  (every menu item is disabled). So compromising it, or a user faking its
  icon, grants nothing. It has no data-directory flag (on Windows the
  directory is fixed, above). Before reading, it checks that
  the data directory and display files are owned by root, are not
  symlinks and are not group- or world-writable (on Windows: the owner
  and DACL check above) (`Store::check_display_source`), so a user who pre-creates
  the directory can't show other users a fake "Compliant". State files over
  1 MiB are refused (`MAX_STATE_FILE`), for every reader. Displayed strings
  are `display_safe` and capped (tooltip 100 UTF-16 units; lines 100
  characters before `&` is doubled to stop it forming menu mnemonics; at
  most 30 check rows). Launch-at-login entries point at a binary in a
  root/admin-only tree: `/Library/Samara` via a LaunchAgent in
  `/Library/LaunchAgents`, and a quoted `Program Files` path in
  `HKLM\...\Run` (the install script refuses anything else).
- **The browser host (`samara-browser-host`) is outside the trusted agent
  too** (`browser.rs`). The browser starts it as the signed-in user to tell
  the extension the organization's URL rules and whether the device is
  compliant. Like the tray, it only reads display files (now including
  `browser.toml`, the rules, written by the sync loop), writes nothing and
  has no network access. The user who starts it is the one a "not while
  non-compliant" rule is about, so it takes no data directory from its
  arguments or `SAMARA_DATA_DIR`, and it believes the files only after
  `check_display_source`. It **fails closed**: the device counts as
  compliant only if it is enrolled, the files are the service's, the last
  sync succeeded within three heartbeats, and the server's verdict was
  `compliant`. Anything else, including an unreadable or oversized file,
  is "not compliant" with a reason. Requests are capped at what a 16 MiB
  scan request takes in base64 (`MAX_REQUEST`; a longer length prefix ends
  the session unread). Replies stay under 512 KiB, half
  the browser's limit, with rules sent in pages. Unknown request types
  get an error. The agent checks the server's rules again before writing
  them: unknown match kinds or conditions and over-long or control-
  character patterns are dropped, and names and messages are made
  `display_safe`. A condition the agent doesn't know blocks always; a
  match kind it doesn't know is left out and logged. The rules file may be
  up to 4 MiB (`MAX_BROWSER_FILE`); every other state file stays at 1 MiB.
  A last sync more than a minute in the future (the clock went back) isn't
  "in sync".
- **The browser extension enforces the URL rules in the browser itself**
  (`extension/`). It talks only to the native host, never to pages or the
  network. The rules become `declarativeNetRequest` redirects to its block
  page for whole pages and frames, so the browser refuses a blocked page
  before any request goes out. Every other request type to the site
  (fetch, XHR, sockets, beacons, objects, embeds, subresources) is
  blocked. When a rule comes into force or is edited (rules are compared
  by content, not id), service workers and caches are removed for the
  origins it names and the origins of pages it matched while not in force
  (noted through `webNavigation`: origins only, at most 200, only pages a
  rule matches, pruned when rules go); a failed removal is retried. A
  page that opens although a rule in force matches it was served by a
  worker: its origin's workers are removed and the tab goes to the block
  page (a frame served this way stays until reloaded). Domain and prefix
  rules are translated to expressions that also match a user name, a
  trailing dot and an explicit default port; a prefix also covers its
  site's sockets (`ws`/`wss`). Prefix paths also match repeated slashes,
  and a prefix with a path also blocks every URL on its host with a `%`
  or `;` in the path (and `%`, `;` or `+` in the query, if it has one), so
  an encoded or `;`-parameter spelling of the path can't get past it.
  Expressions are counted against the browser's limit of 1,000: regex
  rules first (they have no fallback), then compliance rules. The server
  refuses non-ASCII regular expressions; the extension drops any that
  still arrive. If the browser refuses the whole rule set, the rules are
  added one at a time. A rule the browser can't take as an expression falls
  back to blocking more (a domain match; a prefix's host where the path or
  one of those characters appears), or is reported if it can't be enforced (a regex over the
  browser's limits). An unknown condition applies always.
  The extension fails closed: an unreachable host or a malformed answer
  means "not compliant", and the last rules received stay in force.
  **Its DLP content script runs in the page's process** (`content.js`,
  every http(s) page and frame), so the service worker trusts nothing it
  sends (`dlp.js`). The script reads only events the browser marks as the
  user's (`isTrusted`: a paste, a file input's choice, a drop; the choice
  is read on `input`, in a listener that runs before any of the page's,
  so a page can't swap the files first; for an input inside a shadow
  root, open or closed, the script adds the same listener to the root when
  the event passes its host, where the page's own listeners in the root
  can run first), reads
  nothing until the worker says a rule covers the channel, and never
  stops or changes an event. The worker takes messages only from its own
  content scripts in tabs on http(s) pages (no `externally_connectable`,
  so pages can't message it). It uses the origin the browser gives for
  the sender, never one in the message, sends only for the channels the
  agent's last state lists, checks the content is base64 within 16 MiB,
  the size no less than what was sent, an upload's name within 255 bytes
  and a paste's empty, and has at most four scans in hand at once. A page
  learns only that something was sent. Residual: a compromised renderer
  can send anything through the content script, which is the spoofing B6
  already records (a false finding in the user's own name); a page can
  keep content from being seen (below, and in `docs/dlp.md`). An
  agent reporting policy version 0 never replaces them. The
  block page sets every string from the agent as text, under a CSP that
  allows only the extension's own scripts and styles.
- **The agent keeps the extension installed through browser policy**
  (`browser/manage.rs`), for each browser the organization manages (off
  by default). Every minute it force-installs the extension
  (`ExtensionInstallForcelist`), registers `samara-browser-host` for every
  user (pointing only at the binary next to the agent, and answering
  only the managed extension's ID), sets `NativeMessagingUserLevelHosts`
  off so a user's own host can't answer for the agent, and turns off
  private windows and guest mode, where the extension doesn't run. On
  Windows it writes `HKLM\SOFTWARE\Policies` and the browsers'
  `NativeMessagingHosts` keys through `System32\reg.exe` with the
  hardened runner above. The host is registered in both the 64- and
  32-bit views (Chrome reads the 32-bit one first), and counts as in
  place only when both point at the agent's manifest, kept in its data
  directory. A forcelist entry goes under the first number no value of
  any type has, and is added without `/f`, so another's value is never
  overwritten. On macOS it writes root-owned `0644` plists in
  `/Library/Managed Preferences` with `/usr/bin/plutil`, which keeps
  every other key, and manifests under `/Library/Google/Chrome` and
  `/Library/Microsoft/Edge`. Before writing as root it checks that the
  file and every directory on the way are not symlinks, are owned by
  root (or the base's owner), and aren't world-writable (nor
  group-writable, except by wheel or admin), so a user who
  could create `/Library/Google` can't point the write elsewhere. Arguments are fixed or validated (the entry
  can't carry a separator, see B4). What it had to put back, or couldn't
  set, fails the high `browser_extension` posture check at once, which
  raises an alert. It records what it wrote, so turning management off
  removes only that, and only what is still as it left it (an identical
  forcelist entry someone else added goes too). It acts only
  on a policy it actually received: the last setting is kept, so a
  restart without the server never removes anything, and nothing is
  touched before the first policy. **Both records are kept where only
  administrators can write:** on Windows in
  `HKLM\SOFTWARE\Samara\Browser` (hex-encoded TOML); on macOS in the
  root-owned data directory. A forged
  record could otherwise make the service delete GPO policy or
  force-install an extension of the user's choosing. A record that can't
  be read counts as missing: nothing is removed on the strength of it.
  On Windows the host manifest stays in the data directory: with its
  DACL above, only SYSTEM and Administrators can write it or the
  directory, and users (the browsers, which load it as the user) can
  only read it, which is what `Program Files` would give. A directory
  someone else made first is refused, so a user can't replace the
  manifest and point the host at their own program. A registry query that fails counts as empty, so what the agent
  wrote is then forgotten rather than removed: policy is left in place,
  never deleted on a guess.
- **The browser DLP endpoint takes input from any local user**
  (`browser/inbox.rs`). The extension hands uploads and pastes to the
  host, which passes them to the service to scan (the policy's own
  classifiers are secret, so the user-run host never sees the scanner).
  On macOS the endpoint is `browser.sock` in the root-owned data
  directory, mode `0666`; the service binds only after checking that the
  directory is root's and not group- or world-writable, replaces only an
  old socket there, and refuses to start if anything else holds the
  name. On Windows it is
  `\\.\pipe\samara-browser`, created by the service as the first
  instance, refusing remote clients, owned by SYSTEM, with a DACL that
  gives users read and write but not `FILE_CREATE_PIPE_INSTANCE`, so no
  user can serve an instance to other users' hosts. **The host checks
  the endpoint before sending anything:** on macOS a socket owned by
  root, in the directory `check_display_source` already vouched for; on
  Windows a pipe whose owner is SYSTEM (a user can't make SYSTEM the
  owner of a pipe they create), opened at identification level so a
  squatter can't act as the user; when every instance is busy it waits
  for one, up to 30 seconds, then answers "unavailable". Everything is
  bounded before it is
  read: a 4 KiB header (channel, URL up to 2,048 bytes, file name up to
  255), at most 16 MiB of content, a declared
  length checked before anything is allocated, 30 seconds per message,
  four connections at once (more wait, on Windows, or are closed), one
  message per connection. A malformed message is refused and the
  connection closed. **The answer is no oracle:** one byte (taken, not
  covered, refused) sent and the connection closed before the scan, the
  same whatever matches, so a user can't probe a secret classifier
  through it, nor time it: scanning runs off the connection in a single
  worker with a queue of two, and findings go to the DLP lane without
  waiting; when the lane is full they are dropped, with a warning,
  rather than holding anything up. A finding names the user the OS reports for the connection (the
  socket's peer uid; on Windows the client process's user, looked up by
  the SYSTEM service), not a name in the message, and only the page's
  origin, never its path or query (which can hold tokens). Content is
  scanned with the same extraction limits as files (B8).
  Residual (spoofing, out of scope for now): a user can submit content
  that never went near a browser, or omit what did, so findings are as
  good as the extension; a false finding is in their own name. On
  Windows the client is identified by process id, which a process that
  exits right after sending could in theory have reused. The host waits
  up to 30 seconds for the answer on macOS; on Windows its pipe read has
  no timeout (the server is SYSTEM's, already trusted). A connection
  whose job is waiting for the queue keeps its slot, so a user flooding
  the endpoint sees it busy for as long as scans take; scan time follows
  the content's size and type far more than what matched, and is shared
  by every user, so this is a coarse signal at best.
- **Native process sensors are untrusted input** (`collectors/sensor.rs`,
  `etw.rs`, `eslogger.rs`, `wintext.rs`). They are user mode only: no
  driver, no entitlement, no `unsafe` in the sensors (ETW goes through
  `ferrisetw`'s safe API). On macOS the agent runs `/usr/bin/script -q
  /dev/null /usr/bin/eslogger exec` (the pseudo-terminal stops `eslogger`
  buffering output) after checking that both are root-owned regular files
  that aren't group- or world-writable, with a cleared environment, no
  shell and kill-on-drop. Output lines are capped at 16 MiB: above the
  worst case an exec can produce, 1 MiB of arguments and environment
  (`kern.argmax`) with six-fold JSON escaping. A longer line is still
  reported, as a flagged "oversized event". Invalid UTF-8 is replaced, not
  rejected. Each line is parsed into a fixed serde shape: unknown fields
  are ignored, and an out-of-range pid, parent pid or uid rejects the
  event. **The event's `env` (environment variables, which can hold
  secrets) is never read.** On Windows the agent runs its own real-time
  kernel session, `Samara-Process`, with the process provider (a private
  system-logger session, not the shared NT Kernel Logger). It takes over
  a leftover session with that name, which only administrators can
  create. The ETW callback copies the event's pid, parent pid, command
  line (at most 64 KiB), user SID and image name into a bounded queue. The
  command line is split per Windows rules and the SID decoded in safe,
  strict Rust. The full executable path comes from the process table, and
  only when parent, start time (within 2 s) and image name match. The
  image name is compared as raw code-page bytes, so non-ASCII names still
  match, and below the kernel's 15-byte cut it must match in full.
  Otherwise the image name stands in, with non-ASCII shown as `?`, or
  `(unknown)` if there is none. Every string from either
  sensor is `display_safe`, and capped: 4,096 characters per field, at
  most 128 arguments and 32 KiB per process. **When the caps cut a
  command line, a final `[samara: truncated]` argument marks it.** Starts
  by the agent's own helper processes are skipped.
- **Sign-in events are untrusted input too** (`eslogger.rs`). On macOS the
  same `eslogger` also subscribes to the login-window session, SSH, screen
  sharing, `login`, `su`, `sudo` and authentication events, but only the
  ones `eslogger --list-events` offers (run the same way, with a 10 s
  timeout), so an older macOS still gets process events. Each event is
  parsed into a fixed shape; only names, method, source address, a reason
  and the program path are read. **The environment `su` carries is never
  read**, and `sudo` reports only the program, not its arguments.
  Authentication events are kept only for failures, and only from
  directory checks not made by `sshd`, `su`, `sudo`, `login` or Screen
  Sharing (those report their own, matched by full path), so one wrong
  password counts once. Strings are `display_safe` and capped like
  process fields, and identical sign-in events are counted after the
  first 10 in 10 s like process starts. **Sign-ins have their own queue
  lane** (1,000 events, `collectors::EventSink`), uploaded first, so a
  user who fills the process queue with starts can't make the agent drop
  the failed sign-ins it is hiding (`a_process_flood_cannot_crowd_out_sign_ins`,
  `sign_ins_go_up_first_even_behind_a_full_queue`).
- **Windows sign-ins come from the Security event log** (`seclog.rs`).
  Every 10 s the agent runs `%SystemRoot%\System32\wevtutil.exe qe
  Security` through the hardened runner (no shell, cleared environment,
  30 s timeout, 1 MiB output cap), at most 100 events per query. The
  query is constant except for the last record number, an integer the
  agent parsed. No `unsafe` and no Win32 calls. The output is untrusted
  XML: each `<Event>` is parsed on its own with `roxmltree` (no DTDs, so
  no entity expansion; at most 1,000 nodes). One cut off by the output
  cap has no end tag yet and is read again next time; a complete one that
  won't parse is skipped and logged as a warning. Characters XML forbids (a
  control character in a typed user name, raw or as `&#..;`) become
  U+FFFD first, so they can't make a failed sign-in unparseable. Only
  events from the `Microsoft-Windows-Security-Auditing` provider count
  (only the system can write to the Security log anyway). Fields are
  `display_safe` and capped like process fields. A name mangled by the
  output's code page is resolved from the SID, for local and domain
  account SIDs (`S-1-5-21-*`) only; a failed sign-in's typed name (NULL
  SID) is kept as typed. System, virtual and machine accounts are skipped,
  and the elevated twin of a linked logon is dropped, so one sign-in is
  reported once. OpenSSH logs on twice per connection, tens of
  milliseconds apart, from the connection's own `sshd` process: a second
  OpenSSH logon by the same process ID and account, logged (by the log's
  own `TimeCreated`, not when the agent reads it) within 2 s of the first,
  is the same sign-in. Every sign-in's time is its `TimeCreated` too,
  never later than when it was read (the server also clamps it to when it
  arrived), so one read after sleep isn't dated to the wake
  (`a_sign_in_read_late_keeps_the_time_it_happened`). Only logons are merged, never failures, and only
  when the process ID, account SID and time are all present. The Security
  log is written only by the system, so a second connection would need
  Windows to reuse the first's process ID within those 2 s
  (`event_times_are_read_exactly`,
  `an_ssh_connection_is_known_by_its_process_for_a_moment`,
  `one_ssh_connection_is_one_sign_in`). Failed batch and service logons (types 4 and 5) count,
  because any user can ask for one to guess another account's password;
  only those the system made (SYSTEM via `services.exe` or `svchost.exe`
  in System32, a misconfigured service or task retrying) are skipped. If
  the newest record can't be read, the agent waits rather than reading
  the log from its start, so a glitch never replays old sign-ins. Tests:
  `seclog::tests` (captured Windows 11 samples, hostile and broken
  input, the follow loop with a fake log, a cleared log).
- **Event floods** (`sensor::Emitter`, `service.rs`). Sensors never block.
  Identical starts (same parent, executable, arguments and user) after the
  first 10 in 10 s are counted, not sent; identities are hashed with a
  per-run random key. On Windows only a start whose full path was proven
  can count as a repeat: the command line and image name can be copied by
  a different binary, so a start without a proven path is always sent. A full queue drops and counts. Each sync uploads
  the whole queue (10,000 events, in batches of 1,000), and the agent syncs
  early once the queue is half full. If the native sensor can't run (not
  root/Administrator, no Full Disk Access, or three failures within a
  minute each) the agent polls instead, and tries the native sensor again
  every 10 minutes. `status` shows a "Process sensor" row: which sensor is
  running, why the native one isn't, and how many starts were dropped or
  not sent as repeats.

**Gaps**
- **Windows data directory residuals.** A user who creates
  `C:\ProgramData\Samara` (or a junction there) before the agent is
  installed stops the service from starting: it refuses the directory
  rather than trust it, so the device never syncs and shows as silent on
  the server until an administrator deletes it. A directory made before
  this control had `C:\ProgramData`'s ACL, which let every user read
  `identity.pem`: the key may have been copied. It is replaced at the next
  renewal (agents rotate their key at every renewal, B5); revoke and
  re-enroll a device you are worried about. A handle a user opened under
  the old ACL keeps what it was granted until it is closed, for the file
  it was opened on; every write makes a new file. A `ProgramData` moved
  elsewhere (which Windows doesn't support) isn't followed. Users can plant files in a directory made before this control, which
  makes the service refuse it at the upgrade, as above. Tested in Windows CI with
  real ACLs and junctions; not yet on a Windows endpoint.
- Status and enrollment files are not integrity-protected. The one
  decision they feed is the browser's "not while non-compliant" URL
  rules, through `samara-browser-host`. That is a guard against ordinary
  users, not conditional access. A local administrator can rewrite
  `status.toml`, stop the agent, remove the extension or use another
  browser. A user can use a browser the extension isn't in, or start one
  with an injected library or a debugger on the host, which runs as them.
  The verdict is the server's last one: after a user turns off something a
  check counts (the screen lock, say), the device stays "compliant" until
  the next posture report is judged, about one posture interval.
  Access to a sensitive app should also be gated where the app is: the
  identity provider asking the server (planned). Unless the
  organization manages the browser (above), a user can turn the extension
  off and use incognito or guest windows, where it doesn't run. Managed,
  a local administrator can still change the policy: the agent puts it
  back within a minute and reports it, but the browser may have been
  usable meanwhile. Browsers install an extension from their own store
  on any device, but from the organization's own update URL only on
  devices joined to a domain or enrolled in MDM. On a Mac enrolled in
  MDM, the profile service may rewrite `/Library/Managed Preferences`,
  and the agent's put-backs then show as repairs; such devices should
  get the policy from a configuration profile instead (planned). Other
  browsers aren't covered at all. A regex rule matches the
  URL only as written; the docs and console steer admins to domain and
  prefix rules, which allow for the other forms. A
  compliance change takes up to about 30 seconds to reach the browser,
  and pages already open stay open.
- The tray is not a tamper-evident indicator: any local process can draw a
  look-alike icon. It informs users; it does not prove compliance.
- macOS: the owner check and the read are separate steps. A non-root admin
  (who can write `/Library/Application Support`) could swap the directory
  in between; such users can usually become root anyway. Parse errors show
  part of the bad file's content, sanitised and capped.
- **Posture is self-reported and falsifiable** by anyone with local admin
  rights (stop or patch the agent, shim the OS tools, edit
  `posture.toml`). The server treats it as evidence only. It must not
  become the sole input to an access decision (e.g. conditional access)
  until there is hardware-backed attestation (TPM / Secure Enclave). The
  server-side compliance verdict inherits this: "compliant" means the
  device *says* it is configured correctly. The verdict sent back to the
  agent is used for display, and by the browser host for URL rules that
  apply while the device isn't compliant (above), which fail closed. Docs:
  [posture.md](../posture.md).
- Third-party firewall/antivirus status comes from SecurityCenter2, which
  products register themselves. Any local admin can register a fake
  product, and entries can outlive an uninstall. So it never turns
  `firewall` into PASS; it is a separate `firewall_third_party` check that
  only counts if the org requires it.
- Platform-specific rules follow the platform the agent declared at
  enrollment, which is self-reported. A required check that a device
  doesn't report is `unknown`, not compliant.
- Windows: PowerShell is located through `%SystemRoot%` (validated as an
  absolute path). Only administrators can change a service's environment,
  and administrators are already outside this boundary.
- No tamper resistance yet. Planned: Windows protected process (PPL via
  ELAM) and service hardening; macOS System Extension + Endpoint Security
  self-protection; a heartbeat-gap alert on the server so a silenced agent
  becomes visible.
- **Process telemetry is self-reported and best-effort.** Administrators can
  stop the sensor (`logman stop Samara-Process -ets`, kill `eslogger`). An
  externally stopped session is noticed and restarted. After three quick
  failures the agent polls, which misses short-lived processes, until its
  next retry. The server doesn't hear about fallbacks, drops or repeat
  suppression yet: they show only in local `status` and logs. Planned:
  sensor health in the heartbeat, and a server alert.
- Any user can make process starts faster than the agent uploads them, for
  example many distinct commands in a tight loop over a slow or down link.
  Once the queue is full, further starts, including ones that matter, are
  dropped (and counted). Repeats of one command are suppressed instead, but
  the first 10 per 10 s always go through. Events in memory are lost if the
  agent restarts; there is no on-disk queue yet. On the server, one agent
  can hold at most a fifth of its organization's stored events (20,000);
  past that its own oldest go, so a flooding endpoint can't evict the
  others' history. Detection still evaluates every event.
- A process can pad its command line so the part after the caps isn't
  sent. The `[samara: truncated]` marker shows this happened; detection
  rules see only the kept part.
- **Sign-ins are self-reported too.** A local administrator can stop
  `eslogger` or forge events, so failed-sign-in alerts are evidence, not
  proof. On Windows an administrator can also turn off logon auditing
  or clear the Security log (the built-in `audit_policy_cleared` and
  `powershell_event_log_cleared` rules catch the common commands). Locks
  need "Other Logon/Logoff Events" auditing, off by default. Sign-ins
  while the agent wasn't running are not read, and network logons to
  file shares are not reported. On macOS a failed SSH key offer isn't reported (only
  password, keyboard-interactive and other failures are), so a key
  scanner raises no alert. `sudo` reports one failure after up to three
  wrong passwords, so the repeated-failure rule needs up to 15 guesses
  there. Distinct failed sign-ins faster than 1,000 per sync fill the
  sign-in lane and further ones are dropped (counted in `status`).
- An agent with a clock running fast has its timestamps clamped to when
  they arrived, so failures queued during an outage and sent together can
  look like a burst and raise an alert. That errs toward alerting.
- No file hash (`sha256`) yet. No Windows signer. Windows users resolve to
  a name for local accounts only; domain accounts show as a SID. A Windows
  process that exits before it's looked up is reported with its image file
  name (up to 15 characters, no directory) instead of the full path. On
  macOS, `eslogger` needs Full Disk Access for the agent under launchd;
  without it the agent polls.

## B7: Tenant isolation

**Threat:** organization A reads or affects organization B.

**Controls**
- Agents belong to exactly one organization, fixed by the enrollment token
  server-side. The agent cannot choose or change it.
- Agent RPCs scope policy and events to the authenticated agent's stored
  organization.
- Admin routes are org-scoped, and revoke operations check that the target
  belongs to the org in the path.
- Event storage is capped **per organization**, so one tenant's volume cannot
  evict another tenant's evidence. So are alerts (10,000 per org).
- Posture lookups, compliance policies, evaluations and alerts are keyed by
  organization. Acknowledging or resolving an alert only searches the
  path's org, so an alert id from another org returns 404.
- Detection rules are per organization: one org's rules (or disabled
  built-ins) never apply to another's agents. The engine is built from the
  authenticated agent's stored organization at the start of each stream.
- Sign-ins are stored with the reporting agent's org and listed only by
  it. They are capped per device (5,000) and per org (100,000), oldest
  first, so one device or tenant can't evict another's. Repeated-failure
  rules count one device's sign-ins only.
- Alert notifications carry the alert's org id, and a destination with
  `orgs` gets only those organizations' alerts (B11).

**Code:** `store.rs`, `grpc.rs`, `admin.rs`.

**Tests:** `agents_only_see_their_own_organization`,
`posture_is_org_scoped_and_unauthenticated_reports_fail`,
`compliance_and_alerts_are_org_scoped`,
`detections.rs` (`detection_rules_are_per_org_and_validated`,
`resolving_is_org_scoped_and_not_for_posture_alerts`,
`notifications_respect_org_and_severity_filters`),
`sign_ins.rs` (`sign_ins_are_org_scoped`),
`store::tests::sign_ins_are_per_device_bounded_and_org_scoped`,
`store::tests::one_org_cannot_evict_another_orgs_events`,
`store::tests::revoked_agents_are_inactive_and_org_scoped`.

**Gaps**
- Admin tokens are global (see B4 RBAC). Tenant isolation for
  administrators does not exist yet.
- A noisy agent can still evict older events *within its own org*. Per-agent
  rate limits are needed.
- When an org is full of open alerts (10,000), further alerts are refused
  and only logged. An "alerts suppressed" marker visible in the API is
  planned.

## B8: Sensitive data handling

**Threat:** Samara itself becomes a data-exfiltration channel or a
surveillance store.

**Controls**
- The DLP engine reports a **count and redacted samples** per classifier,
  never a raw value (`Engine::scan`, docs/dlp.md). A sample is the match
  with up to 40 bytes of context on its own line, and at most 3 samples per
  classifier, each at most 160 characters. Every value any classifier found
  in view is masked, widened so that none is shown in part. Identifiers keep
  only their last 4 letters and digits when they have more than 8, and
  shorter ones are fully masked. Secrets show only their length. Values
  that overlap (one value matched by two classifiers) are masked as one, as
  a secret if either is a secret, so a password that looks like an email
  address shows no tail. A private key is masked to its `-----END` line
  and a password to the end of its line. Identifier masking keeps only
  ASCII punctuation and spaces, so no script or combining mark leaks.
  Every built-in runs for masking even when a policy doesn't report it.
  Matches are capped at 100,000 per classifier (`capped`) and values at
  100,000 per file, past which no sample is kept, so span memory is
  bounded. Samples are made printable (`display_safe`). Residual: context
  words around a match are shown as they are, including a sensitive value
  no classifier recognises (organizations can add a classifier for it).
- **Organization classifiers are bounded** (`CustomDetector::new`), and can
  be marked secret so their values show only a length: an id
  of 1-64 `[a-z0-9_]` that isn't a built-in's, a pattern of 1-512 bytes
  compiled by the `regex` crate (linear-time matching, no backreferences)
  with a 1 MiB program limit, a 1 MiB lazy-DFA cache and nesting depth 32,
  and no pattern that matches empty text. At most 20 are used.
- **Files are untrusted input to extraction** (`extract::text`). Office files
  and zips (found by their end record, so a prefixed zip is too) are read
  only as stored or deflated entries; encrypted or otherwise compressed
  ones are skipped and counted. Each entry is read at most 16 MiB, and all
  entries at every depth inflate at most 128 MiB together. An archive is
  not opened if its end record lists more than 10,000 entries (zip64
  counts included), so its central directory is never loaded whole.
  Entries whose data overlaps one already read are skipped, so overlapping
  entries can't multiply work. Total text is capped at 32 MiB (UTF-16 is
  decoded only within it), and archives inside archives are opened 2 deep.
  Every entry is read, so nothing in an Office file goes unscanned; XML is
  read as a stream: no DTD, and no entity beyond the five predefined ones
  and character references is expanded (no XXE). Attributes and comments
  are read too, and malformed XML is scanned raw from where parsing failed.
  Anything a limit stops, including an archive nested too deep, is flagged
  `truncated`. Blind spots are listed in docs/dlp.md.
  **PDFs** (`extract/pdf.rs`) are parsed without the cross-reference table:
  objects are found by scanning, everywhere but inside stream data, so an
  unclosed string can't hide the rest of the file, and the parsing work is
  capped at four times the file's size plus 1 MiB (an object stream's at
  twice its own), counting whitespace, comments and stream data scanned
  past an object, so no layout makes it quadratic. At most 200,000 objects
  and 1,000,000 values are kept, nested at most 32 deep (a content
  stream's operands at most 65,536 values each); streams decode
  (`pdf/filter.rs`: Flate, LZW, ASCII85, ASCIIHex, at most 8 chained,
  PNG and TIFF predictors) within the archive limits above, every stage
  stopping one byte past what is left of `max_part` and `max_inflated`
  and every stage's output charged, so an LZW code bomb, an ASCII85 `z`
  run or Flate inside Flate stops at the cap; each stage is one pass, and
  predictors keep no row buffer, so a declared row size costs nothing;
  every read is also charged what it reads (a stream that decodes to
  nothing is no cheaper to list a million times), and a page's joined content is at most `max_part`; a ToUnicode map holds at most 65,536 codes and a
  range that would exceed it is dropped. A file can name one object any
  number of times, so whatever is done again per use (a stream read, a
  dictionary looked through, a CMap range, a run of glyph widths) comes
  out of one budget of 2^22 steps per file, and page resources, their font
  and XObject names, and the resources a page tree node passes down are
  resolved once and kept (font and form lookups are hash lookups, and a
  form is tried once whatever it turns out to be);
  page trees are walked with an explicit stack and a visited set,
  `/Parent` chains at most 64 links, form XObjects once each and 8 deep;
  embedded files count as an archive level. Inline image data is skipped.
  Encrypted files (`pdf/crypt.rs`, the standard security handler,
  revisions 2 to 6) are decrypted only with the empty user password: the
  key it gives is checked against `/U` before use, and a file that needs a
  password, or uses another handler or revision, is counted as skipped
  with nothing of it read; no other password is tried. Deriving the key
  is fixed work (revision 6's hash ends by round 288 over at most 4 KiB).
  Strings are decrypted once, the encryption dictionary's and
  cross-reference streams' left alone; a stream is decrypted only if its
  filters are ones that are read, and only as far as the limits allow,
  charged like a copy. Its outputs are text to scan, never trusted: a
  wrong key gives noise, not a crash. No PDF code runs
  and nothing is fetched: actions, JavaScript and external references are
  never followed. A fixed-seed mutation test checks mangled files never
  panic.
  **EMF** (`extract/emf.rs`): each metafile is found by its header record
  wherever it is (a spool file's own records aren't parsed), and its
  records are walked with every length checked against what is left: a
  record shorter than 8 bytes, misaligned or past the end ends the page,
  and the search resumes after it, so each byte is looked at a bounded
  number of times. Text is copied only from inside its record (characters
  and advances alike). So that nothing hides by looking like a metafile,
  everything outside the text records read (other records, bytes between
  or after pages) is scanned as its runs of printable ASCII, single-byte
  and UTF-16, and a file that is also a zip has its entries read: the
  output is at most about twice the input, and stops at the text limit.
  Nothing in a metafile is drawn or run. Text drawn as glyph indices is
  mapped through fonts the file embeds (`extract/emf/font.rs`: TrueType
  and OpenType in `EMR_COMMENT_EMFSPOOL` records, whole or as a subset
  merged with its deltas by font id), of which only the table directory,
  `cmap` (formats 4, 6 and 12), `name` and `head` are read, through
  bounds-checked slices: at most 64 fonts and 16 faces of a collection,
  262,144 mapped glyphs between them, and one budget of 2^22 steps for
  all of a file's fonts (every table, subtable, segment, group, code and
  name is charged, every code of a segment whether it maps or not);
  cmap segments and groups must ascend without overlapping and each
  subtable is read once however many of its cmap's encoding records name
  it, so no code is visited twice in a font (a font sent again, or a
  face sharing a cmap, is read again out of the same budget); a font
  past a limit sets `truncated`.
  Which font a page draws in comes from its own font objects (at most
  65,536 kept; past that, an unknown object selects no font) and the
  spooler's font id or the face name and style; when that leaves more
  than one embedded font, none is used. Glyphs drawn through a font give
  at most two bytes of text per byte of glyphs (past that, and for
  glyphs its cmap doesn't map, the page counts as skipped); glyphs drawn
  in no embedded font count as one skipped part per page and their
  records are scanned as their bytes like other records, so an
  unreadable page is never silently clean. EMF+ `DrawString` and `DrawDriverString` records
  are read the same way, inside their comment's bounds. XPS pages
  (`.fpage`) are read as XML, as above.
  **Email** (`extract/mime.rs`): a file with an encoded part (a
  `Content-Transfer-Encoding` header of base64 or quoted-printable, or an
  encoded word) is scanned as it is and then has its parts decoded, so
  decoding only adds text, whatever else the file was read as. The
  message is read in one pass, following its structure as clients do:
  only a `multipart/*` part's `boundary` delimits, with a stack of open
  multiparts (an outer boundary closes inner ones; an exact delimiter of
  any open multipart comes before a prefix match of an inner one; at most
  32 deep); a container's own encoding is ignored, as clients ignore it;
  a `message/*` part's body is read as a message (and decoded too, if it
  says it is encoded); any encoding header naming base64 or
  quoted-printable has the body decoded, read as Thunderbird reads it
  (its first word, ending at `;`, `,`, `(` or a space; space before the
  colon; folded any number of times). Parameters are read in their RFC
  2231 form too (`boundary*=`, continued `boundary*0=`), preferred as
  Thunderbird prefers them; attachments' names in that form are decoded
  into the text, and encoded words are decoded in place in their header
  line. Where clients may read a part differently (a line that only
  starts with the boundary, or the plain `boundary=` where an RFC 2231
  one is preferred), both readings are decoded: a part ended by such a
  line is also decoded on to the next exact delimiter, and those
  stretches never overlap. An encoding header the parse didn't read
  as a header has the body after it decoded too (to the next line
  starting `--` or the next such header), so a misread structure hides
  nothing. Every byte is looked at a bounded number of times. Decoders are
  lenient as mail clients are (base64 skips what isn't in its alphabet),
  so stray characters can't end a part early. Each part decodes within
  `max_part`, all of them within `max_inflated` together with archive
  entries; a decoded part is read as a file at the next archive level, so
  messages nest at most as deep as archives (marked truncated past that).
  Boundaries are at most 200 characters. Regular expressions are the
  `regex` crate's (linear time).
- The DLP engine has no I/O and is platform-independent, which makes it easy
  to test and fuzz.
- **The agent reads users' files with its privileges only where it must**
  (`samara-agent/src/dlp`). It watches removable drives only while a policy
  rule covers `usb`, and cloud-sync folders in people's homes only while one
  covers `cloud_sync` (a home or folder that is a link is skipped), and
  the print spool (CUPS's `/var/spool/cups` on macOS, the spooler's
  `PRINTERS` folder on Windows) only while one covers `print`, and mail
  clients' sent folders in people's homes only while one covers `email`. It
  reads a file only if it is a regular file inside the watched folder,
  reached without following a link: the path is never resolved as a whole.
  It is walked one name at a time from an anchor no user can replace (the
  drive's root; for sync folders `/Users` or `C:\Users`, so a home or
  folder swapped for a link is refused too), and any name that is a link
  is refused.
  - On Unix, each name is opened with `openat(O_NOFOLLOW)` relative to the
    directory before it, so a directory swapped for a link mid-walk is
    refused. The file is opened with `O_NONBLOCK`, so a pipe can't hang
    the read, and must be on the anchor's device. A file with more than
    one name that isn't owned by the watched folder's owner is refused:
    macOS has no protected hardlinks, so any user can link a file they
    can't read (another user's, or root's) into their own folder, and the
    agent would read it as root. On macOS a dataless (cloud-only) file is
    skipped, and the I/O policy of each thread that opens or reads a file
    makes reads of one fail rather than download it.
  - On Windows, each directory is opened as itself
    (`FILE_FLAG_OPEN_REPARSE_POINT`) and refused if it is a name-surrogate
    reparse point (a junction, mount point or symbolic link). Other
    reparse points, like OneDrive's files, are read. It is held open
    without sharing delete until the file is open, so it can't be renamed
    or replaced mid-walk. A link to a network share therefore can't make
    SYSTEM sign in to it. The file's final path (`GetFinalPathNameByHandleW`)
    must still be under the watched folder. A cloud placeholder (offline,
    recall on open or on access) is skipped, never read, so the agent
    never downloads one. The file shares read, write and delete, so the
    user's program isn't blocked.
  - At most 64 MiB of a file is read (`truncated` beyond that), then
    extraction's limits apply.
  - Work is bounded: 10,000 files wait at most, each is scanned once per
    size and modification time (100,000 remembered), and one at a time
    by a worker of its own. Files dropped past the limit, or lost by the
    system's file watcher, are reported as a gap (`unscanned`, per
    channel). The worker opens a file off its own task with a 2 second
    limit, and reads and scans it with a 2 minute one; past that it goes
    on and the file is counted in the gap, so a file whose open a user
    holds up (a Windows oplock, kept as long as they like) holds up no
    other, on any channel. The blocked thread can't be cancelled, so at
    most 8 opens or scans past their limit may still be running; while
    they are, files aren't opened but counted in the gap, so a user making
    many such files costs threads only up to that bound and shows up as
    gaps (`watch.rs`, `bounded`; test
    `a_file_whose_open_is_held_up_holds_up_no_other`). A file given up on
    isn't remembered as scanned, so it is scanned when next written.
    Residual: a user who lets each open go just short of the limit delays
    scanning by up to 2 seconds a file, unreported, and a file removed
    before its turn isn't scanned. The server
    alerts on a gap at medium whatever the policy, so a flood can't hide
    a copy unnoticed.
  - Only masked samples leave the device; file paths are sent as they
    are. They go in a queue lane of their own (1,000), so a process flood
    can't crowd out findings, and a flood of findings can't crowd out
    sign-ins.
  - Drive detection on macOS runs `/usr/sbin/diskutil` through the
    hardened exec path (B6) and parses its plist without a DTD; on
    Windows it queries the drive's bus with no access rights asked for.
  - The print spool is root's (`root:_lp`, mode 0710) and only `cupsd`
    writes in it, so it is its own anchor; the same walk and checks
    apply. Only spooled documents (`d<job>-<doc>`, directly in it) are
    scanned. A job's attributes (`c<job>`), an IPP message the printing
    program filled in, are read the same way, at most 64 KiB, parsed with
    every length checked against what is left (a damaged file gives up
    what precedes the damage), and only the job's title, file name, user,
    host and queue name are kept, each cut to 200 characters with control
    and direction-changing characters replaced, before they name the
    finding. They are the program's word (and on a queue that doesn't
    authenticate, so is the user name): evidence, not proof. Documents
    are scanned after 40 quiet seconds, since CUPS writes attributes
    lazily; it keeps documents for a day by default.
  - The Windows spool folder is SYSTEM's and administrators', but users
    may create files in it (they need to, to print), so nothing there is
    taken to be the spooler's: only `[FP]<n>.SPL` files directly in it are
    scanned, opened with the same walk and checks, and refused if they
    have a second name (a hard link to a file the user can't read). A
    spool file is opened as soon as it is written and held (at most 256
    at once) until it is scanned, so the spooler's delete after printing
    doesn't lose it; holding it doesn't stop the spooler writing or
    deleting it. Only a file waiting to be scanned is held (one that
    overflows the files waiting isn't, nor kept once it is handed on), so
    a flood can't fill what's held for good. The opens run off the
    watching loop, at most 8 at once: an open a user's file holds up (an
    oplock, kept as long as its owner likes) holds up no other job, and no
    other channel. Its shadow file (`<n>.SHD`) is opened the same way, with
    the job or once it is written (also when that is while the job is
    being opened), held with it, and read when the job is
    scanned (as it is then, even if deleted), at most
    64 KiB: a signature, then 64-bit offsets each checked against the file
    to UTF-16 strings read up to their end or 400 units, and only the
    user, title and printer kept, each cut to 200 characters and made
    safe to show. A user can write either file: evidence, not proof.
    While a spool file is held, the spooler is asked for its jobs too
    (`dlp/spooler.rs`: `EnumPrintersW` for the local printers, then
    `GetJobW` or `EnumJobsW` at `JOB_INFO_2`), which names the job when
    the shadow file can't be read (the spooler keeps it locked for a fast
    job's life). Bounded: at most 64 printers and 64 jobs each, answers of
    at most 1 MiB, strings read only inside the buffer the spooler filled
    and cut to 200 characters made safe to show; asked from a thread of
    its own, waited on for a second at most, and at most 4 questions at
    once (a thread stuck in the spooler can't be stopped; past that the
    job isn't named, not asked), only of the real spool folder. A job
    not named (the spooler may list it only a moment after creating its
    file) and whose shadow file isn't held is asked about again while
    held, when written again and every half second until due, at most 5 times in
    all and 4 such questions at once, each matched by the same rules
    (the time the file was first seen written, its size when asked); the
    first answer naming it is kept, and a job due to be scanned waits
    for a question out on it (a second at most). `<n>.SPL`
    is job `n`; a pooled `FP<n>.SPL` names nothing of its job, so it is
    matched only if exactly one job fits it (submitted in the 30 seconds
    before, so a job a user leaves spooling as a decoy doesn't, and
    spooling with no more bytes than the file, or spooled with exactly
    its bytes) in a complete listing; otherwise it isn't named.
    The title is the printing program's, and a user can write a file in
    the folder while another's job prints so it is named after that job:
    evidence, not proof (`print.rs`, `match_job`; tests
    `a_spool_file_is_matched_to_one_job_or_none`,
    `a_windows_job_with_no_shadow_is_named_by_the_spooler`,
    `a_job_the_spooler_lists_late_is_still_named_by_it`,
    `a_spooler_slow_to_answer_does_not_lose_the_job`,
    `a_spooler_that_does_not_answer_holds_up_little`, and on CI's Windows
    runners the real spooler's
    `a_job_printed_through_the_windows_spooler_is_reported`).
  - Residual: the agent can't tell who wrote the file, files missed in a
    gap aren't scanned later, and a determined local admin can stop the
    agent (B6). With `PreserveJobFiles No`, a job that prints within 40
    seconds is gone before it is scanned.
  - Sent folders (`dlp/mail.rs`) are found in each home by name (Apple
    Mail's `<Sent>.mbox` under `~/Library/Mail/V<n>`, Thunderbird's sent
    folder in a profile's accounts), without following links, and read
    with the same walk from the homes' directory. In an Apple Mail
    mailbox only `.emlx` files and files under `Attachments` are read,
    each once whatever is written to it later (a user can't make the agent
    rescan one by touching it). In a Thunderbird folder only the sent
    mailbox (a file, reached through `.sbd` folders only) and a maildir's
    `cur`/`new` files are: from a mailbox, only the bytes appended since
    its last scan (when first seen, its last message), at most 64 MiB, so
    rewriting a large mailbox in place costs nothing and growing one costs
    what was added. At most 100,000 mailboxes' offsets are remembered.
    Findings name the home's owner as the user. The user owns these
    files: a copy is evidence of a message sent, not proof, and a user can
    put text in their own sent folder to raise a finding in their name.
    Residual: Outlook and webmail aren't seen; on macOS, without Full Disk
    Access, Mail's folders are unreadable.
- **Agent reports are untrusted input.** Posture reports
  (`samara-server/src/posture.rs`) are rejected if they are empty, have
  more than 64 checks, or contain invalid (`[a-z0-9_]{1,64}`) or duplicate
  ids. An invalid report is dropped on its own (logged as an event); it
  neither replaces the last good posture nor discards the other events in
  the stream. Unknown enum values are stored as `unknown`, never `pass`.
  Title, detail and value are stripped of control characters *and*
  invisible formatting characters (bidi overrides, zero-width, line
  separators, BOM, tag characters: `display_safe`) and capped
  (100 / 300 / 64 chars). Posture is stored only under the authenticated
  agent's id, and only while that agent is active: a revoked agent's
  report on an already-open stream is refused. Only the newest valid
  posture report in a stream is applied, so one stream can't trigger
  thousands of evaluations.
- **Alerts are bounded.** At most one open alert per (agent, check), at most
  20 new alerts per agent per hour (excess counted, logged and dropped), and
  10,000 per org. Resolved alerts are evicted oldest first; open alerts are
  never evicted (new ones are refused instead), so many agents together
  can't push real open alerts out. Open alerts are indexed by agent and
  check, so reconciling a report doesn't scan the org's alerts under the
  store lock. Revocation (by an admin or by clone detection) resolves the
  agent's alerts, and is re-checked under the lock, so a report racing a
  revoke can't leave alerts open.
- **Detections are bounded too.** Process and file events are matched
  against the org's rules on ingest (`detect::Engine`); fields are cleaned
  with `display_safe` and capped before matching, and alert details are
  capped at 1,000 characters. At most 1,000 hits per stream are kept
  (excess counted and logged). A rule that fires again on a device adds to
  that device's open alert (`hits`, `last_ms`) instead of opening another,
  and new detection alerts share the per-agent hourly budget and the org
  cap with posture alerts.
- **DLP findings keep masked samples, and only findings do** (`dlp.rs`,
  `store.rs` `add_dlp_findings`). A finding is stored with the agent's
  masked samples and the file's full path, for admins of its org to
  investigate (the server is self-hosted). Alerts, notifications and the
  event log never carry samples: the alert names the rule, detectors,
  counts, channel and resource, and the event summary is built from the
  cleaned finding, not the raw report. Every field is cleaned
  (`display_safe`) and capped: path 2,048 characters, 16 classifiers, 3
  samples of 200 characters, process and user 512. Categories are the
  server's own, channels a fixed vocabulary (else `other`), timestamps no
  later than arrival, and a malformed rule id becomes `unknown`. Findings
  are capped at 1,000 per stream, 5,000 per device and 50,000 per org,
  oldest first, and are stored only while the agent is active in its org.
  Residual: the server can't tell whether an agent masked its samples; a
  compromised agent could send raw values, which it could equally
  exfiltrate itself.
- **What a DLP finding does is the org's, not the agent's.** An alert's
  severity and whether it alerts at all come from the org's policy for the
  rule the agent names (`audit` rules only record). A rule the policy
  doesn't have alerts at `high`, so a stale or lying agent can't hide a
  finding; it can pick only among the org's severities, or `high`. An
  agent naming an `audit` rule only suppresses the alert: the finding is
  still stored. The finding's `action` is the policy's (`audit` or
  `alert`), never the agent's claim, and its channel, in the alert too,
  is from the fixed list or `other`.
- **DLP policy is validated before agents get it** (`dlp::validate`):
  custom classifiers go through `CustomDetector::new` (the bounds above),
  ids are `[a-z0-9_]{1,64}` and unique, names have no control or invisible
  characters, at most 64 rules each naming known classifiers, each once, known
  channels, and `min_matches` 1-100,000. `block` is refused until agents
  can enforce it, so a policy never promises a control that isn't there.
- **Sign-ins are cleaned and bounded** (`signin.rs`). An unknown kind is
  dropped (logged as an invalid event). User, source and session id are
  trimmed, `display_safe` and capped at 256 characters, the detail at 512.
  The method is a fixed vocabulary; anything else is stored as `other`.
  The timestamp is clamped to between 0 and when the event arrived, so a
  forged future time can't keep a failure inside a threshold window for
  ever. Sign-ins are stored only for an active agent (a revoked one's are
  refused), capped per device (5,000) and per org (100,000). Threshold
  rules count failures in a sliding window over the device's stored
  sign-ins across streams, and fire only when the run includes one that
  just arrived, so old failures don't alert again; a repeat adds to the
  open alert. The alert detail names at most five users, methods and
  sources. No passwords or typed names other than the account are
  collected.
- Every stored event's id is capped at 64 characters and its summary at
  4 KiB, which bounds per-event memory across the per-org event cap.
  Posture events are stored as a count summary rather than the raw report.

**Code:** `crates/samara-dlp/src/{lib,detectors,extract}.rs`, `crates/samara-server/src/posture.rs`,
`crates/samara-server/src/detect.rs`, `crates/samara-server/src/dlp.rs`, `crates/samara-server/src/signin.rs`,
`crates/samara-server/src/grpc.rs` (`report_events`), `store.rs` (`record_hits`,
`add_sign_ins`).

**Tests:** `samara-dlp` unit tests (every built-in finds its data and not
a near miss; samples mask every value in view, whole, and a value that is
also a secret as one; long, spaced and multi-line values masked whole;
custom classifiers bounded, secret and masking any script; unreported
built-ins still mask; match and value caps; Office text, attributes,
comments and XML entities; zip bombs, shared-data entries, the inflate
budget across entries and depth, entry and depth limits flagged, prefixed
zips, malformed XML; unreadable entries skipped; in `extract::pdf::tests`,
encrypted PDFs of every revision read with the empty password and
skipped when they need one (`files_that_need_a_password_are_skipped_and_counted`:
a real password, a wrong `/U`, a key length or permissions that don't give
the file's key, unknown handlers and revisions; `absurd_key_lengths_are_skipped`), files pypdf encrypted
(`files_encrypted_by_another_library_are_read`, generator in
`pdf/fixtures/`), Identity crypt filters, `/EncryptMetadata`, the
encryption dictionary left as it is, decryption bounded by the limits, each
filter, chains and predictors, filter bombs (`filter_bombs_decode_no_further_than_the_limits`,
`an_lzw_code_bomb_stops_at_the_cap`, `a_stream_decoding_to_nothing_is_not_read_for_free`, and `filter::tests::every_stage_stops_at_its_limit`)
and hostile filter input in linear time; EMF glyph indices read
only through the embedded font meant, unreadable pages counted, hostile
fonts bounded, panic-free and linear in `extract::emf::tests::glyphs`),
`dlp::tests` (`policies_are_validated`, `reports_are_cleaned_and_bounded`),
`store::tests::dlp_findings_are_bounded_per_device_and_org_and_respect_revocation`,
`samara-e2e/tests/dlp.rs` (`findings_keep_masked_samples_and_full_paths_for_admins_only`:
org scoping, no samples in the event log; `alert_rules_alert_at_their_severity_without_samples`;
`hostile_findings_are_cleaned_and_bounded`; `revoked_agents_findings_are_not_stored`;
`dlp_policy_is_validated`), the console browser test (DLP paths, users,
samples, rule and classifier names as text), `posture::tests`, and
`samara-e2e/tests/posture.rs` (`malformed_reports_are_dropped_alone_and_do_not_replace_good_posture`,
`hostile_text_and_enums_are_neutralised`), `samara-e2e/tests/compliance.rs`
(`a_flapping_agent_cannot_flood_alerts`,
`only_the_newest_posture_report_in_a_stream_is_applied`),
`store::tests` (`full_org_refuses_new_alerts_rather_than_evicting_open_ones`,
`revocation_closes_alerts_even_when_racing_a_report`,
`repeated_hits_add_to_the_open_alert`, `hits_respect_revocation_and_budgets`,
`posture_sync_leaves_detections_open`), `detect::tests` (hostile fields
bounded, DLP samples dropped, built-ins neither missing nor over-matching),
`samara-e2e/tests/detections.rs` (`a_flood_of_hits_is_bounded`),
`signin::tests` (`reports_are_cleaned_and_bounded`,
`timestamps_are_never_in_the_future`), `store::tests::sign_ins_are_bounded_per_org`,
`detect::tests::repeated_failures_need_enough_close_together`,
`samara-e2e/tests/sign_ins.rs` (`hostile_sign_ins_are_cleaned_and_cannot_be_future_dated`,
`repeated_failures_raise_one_alert_across_streams`), the agent's
`eslogger::tests` (`hostile_sign_in_fields_are_cleaned_and_bounded`,
`only_offered_sign_in_events_are_subscribed`) and
`sensor::tests::repeated_sign_ins_are_capped_but_enough_get_through`, and
`samara_common::tests` (invisible-character stripping).

**Gaps**
- Telemetry (command lines, paths) is stored unencrypted in memory. A data
  retention policy and per-org encryption at rest are needed with the DB.
- No fuzzing harness yet (`cargo-fuzz` on `scan`).
- Endpoint-supplied text (hostname, titles, details) is sanitised for
  terminals and logs, not for HTML. Each output escapes it for its own
  format: the console renders text nodes only (B4), notifications are
  JSON-encoded and Slack-escaped (B11). Any new export must do the same.
- Detections see only what agents report, and agents are self-reporting
  (B6): a local administrator can suppress or forge process events.
  Detections are evidence, not proof.
- The posture of a revoked agent is kept for the record (it is no longer
  updated, and its alerts are resolved). Retention rules come with the DB.

## B9: Supply chain and release integrity

**Controls**
- `Cargo.lock` is committed. `cargo-deny` checks advisories, licenses, and
  sources in CI.
- Protobuf is compiled with a vendored `protoc`, with no system tools.
- Workflows run with least-privilege `permissions`. Untrusted PR fields are
  passed through environment variables, never interpolated into scripts.
- Dependabot covers Cargo, GitHub Actions and the documentation site's
  Python tools.
- **Every GitHub Action is pinned by commit SHA**, with its version in a
  comment, so an action's owner (or whoever takes over its repository)
  can't change what runs by moving a tag. `dtolnay/rust-toolchain` is
  pinned too, with the toolchain (`stable`) named as an input. The `fmt`
  job fails on any `uses:` not pinned by a full SHA, and Dependabot
  proposes new pins as actions release.
- **The documentation site** (`.github/workflows/docs.yml`) is built on
  every PR with read-only `contents` and no secrets. Only its `deploy`
  job, which runs on pushes to `main` and never for a PR, gets
  `pages: write` and `id-token: write`, to publish the artifact the build
  job made. The workflow uses `pull_request`, never `pull_request_target`,
  so a PR's code never runs with write access. MkDocs and every one of its
  dependencies are pinned by version and hash
  (`scripts/docs/requirements.txt`, installed with `--require-hashes`).
  The site's pages are the tracked `docs/` files, so the private-data
  check covers what it publishes.
- **Nothing read off a real machine is published** in the repository.
  Fixtures captured from test hosts keep their shape, with placeholder
  values. `scripts/check-private-data.py` (CI, in the `fmt` job) refuses
  IPv4 addresses outside loopback and the documentation ranges,
  real-looking Windows SIDs, e-mail addresses outside example domains,
  home directories with real-looking names, and Windows build and update
  numbers. Known placeholders are listed in
  `scripts/private-data-allow.txt`, each with a reason. The hooks in
  `scripts/hooks` run it before each commit and push, along with a
  maintainer's private denylist kept outside the repository (the list
  itself would be the private data).

**Gaps**
- The check catches common identifiers, not everything: a host name, a
  file name or a DLP finding has no shape to refuse. Review keeps those
  out. GitHub keeps every pull request's commits, so data that reached a
  merged PR stays on GitHub after the history is rewritten, until GitHub
  Support purges it.
- A pinned commit is only as good as the review of each Dependabot
  update to it; the Rust toolchain itself (`stable`) is still whatever
  the Rust project ships that day.
- The site's build hook (`scripts/docs/hooks.py`) runs as code at build
  time, like the rest of the repository's code in CI; it reads only the
  repository and runs with the build job's read-only token.
- No signed releases or SBOM yet. Planned: Sigstore/cosign signatures and SLSA
  provenance. Windows Authenticode and an EV-signed driver; Apple Developer
  ID notarization.
- Agent self-update does not exist yet. When it lands, it must verify
  signatures against keys pinned in the agent, never via the OS trust store.

## B10: Server state at rest

The server's database (`database` in `samara-server.toml`, default
`samara.db`) holds the state that B2, B3 and B7 depend on: agent records and
revocations, the current and previous certificate serial per agent,
enrollment token hashes and use counts, policies, posture and alerts. Anyone
who can write it can enroll a rogue agent (insert a token hash they know),
un-revoke a device, or move a device to another organization.

**Controls**
- **Durable security decisions.** Every multi-step check (consuming a token
  use, the certificate serial check and its clone revocation, alert
  reconciliation) is one `IMMEDIATE` SQLite transaction with
  `synchronous = FULL`. A revocation or a consumed token use is on disk
  before the caller acts on it, and survives power loss. Enrollment
  validates the token, consumes a use, issues the certificate and records
  the agent with its serial in one transaction, so a failed issue or write
  burns no token use and leaves no half-enrolled agent. Admin revocation
  resolves the agent's open alerts in the same transaction. Every alert
  that opens or resolves is written to the alert journal in the same
  transaction as the change, so notifications (B11) can't miss a change
  that happened or announce one that didn't. If the database
  fails, requests fail closed: agents get `UNAVAILABLE`, admins a bare 500,
  and enrollment issues no certificate. A superseded certificate is logged
  before the clone revocation is written, so a failed write doesn't lose
  the signal.
- **File permissions (Unix).** At startup the server refuses the database
  unless:
  - it is a regular file (not a symlink) with no other hard links, owned by
    the server's user, and not readable or writable by group or others;
    its `-wal`, `-shm` and `-journal` files must pass the same check if
    present;
  - its directory is owned by the server's user or root, and not writable
    by group or others (so nobody can swap the file);
  - every ancestor directory, both as written and with symlinks resolved,
    is owned by the server's user or root and not writable by group or
    others unless sticky (like `/tmp`), so nobody can rename the database
    directory away and substitute their own.

  A missing database is created with mode 0600. It is opened with
  `SQLITE_OPEN_NOFOLLOW`, and a database the server can only read is
  refused at startup (SQLite would otherwise silently open it read-only).
- **File permissions (Windows).** The same rules in terms of owners and
  DACLs. "Trusted" means the server's account, SYSTEM, Administrators or
  TrustedInstaller. At startup the server refuses the database unless:
  - it and any `-wal`, `-shm` or `-journal` file is a regular file (not a
    symlink or junction) with a trusted owner, and its DACL grants nobody
    else any access (entries that are inherit-only, so don't apply to the
    file, are ignored);
  - its directory has a trusted owner and grants nobody else a right that
    changes it (create, delete or rename entries, write attributes, change
    the DACL or owner, generic write or all), and passes no access at all
    to anyone else on to new files. New files inherit the directory's ACL,
    so the database the server creates, and the `-wal` and `-shm` files
    SQLite creates, are then owner-only too. This refuses a fresh folder
    under `C:\ProgramData`, which passes on read access for Users and lets
    them create files; the error gives the `icacls` command that fixes it;
  - every ancestor directory, both as written and with links resolved, has
    a trusted owner and grants nobody else the right to delete or rename
    its entries, delete it, or change its DACL or owner. Creating entries is
    allowed (every user can, in `C:\` and `C:\ProgramData`), like a sticky
    `/tmp`.

  The directory is resolved once (following symlinks and junctions) and
  the resolved path is what's checked and opened, so a link in the path as
  written, which its owner could retarget, can't redirect the open after
  the check.

  A NULL DACL (everyone has full access), an unreadable owner or DACL, and
  any grant Samara can't evaluate (object, compound or conditional entries,
  unknown types) are refused. Denials are ignored, which can only make the
  check stricter. Hard links aren't counted as on Unix: making one needs
  write access to the file, which the checks above deny to others.
- **Only a Samara database, never a newer one.** The file must carry
  Samara's `application_id` and a schema version from 1 up to the current
  one (4; older databases are upgraded on open: version 1 gets the audit
  table, version 2 the alert hit counts, detection rules, alert journal and
  notification cursors, version 3 the per-agent event counts), or be completely empty (no application id, no version, no tables). A schema version newer than the
  server knows is refused rather than downgraded. `PRAGMA quick_check` runs
  at startup.
- **Hardened SQLite settings.** The file is opened without URI parsing or
  implicit creation. `trusted_schema = OFF`, so schema contents can't call
  functions with side effects. `secure_delete = ON` overwrites deleted
  rows. `foreign_keys = ON`. Tables are `STRICT`.
- **No secrets in it.** Enrollment tokens are stored only as SHA-256 hashes,
  and admin tokens are not stored at all (their hashes live in the config).
  Certificate serials are not secret.
- **Stored labels are re-validated.** Severity, state and alert-kind
  strings read back from the database are mapped to the fixed sets the API
  documents, so a tampered row can't inject arbitrary strings there.
- **Bounded growth and cost.** The per-org caps on events (100 000) and
  alerts (10 000) apply on disk as they did in memory. Within an org, each
  agent keeps at most 20 000 events (its own oldest are trimmed first), so
  one flooding endpoint can't evict the rest of the org's history.
  Per-org and per-agent event counts are kept in the same transaction, so trimming to the cap deletes
  only the excess rather than scanning the org's events on every report.
  Heartbeats rewrite `last_seen` at most every 15 s unless host details
  changed, so they don't cost a durable write each. The alert journal is
  trimmed to its newest 50,000 entries.

**Code:** `crates/samara-server/src/store.rs` (`Store::open`, `check_db_path`,
`Store::init`, `Store::enroll`), `crates/samara-common/src/winacl.rs` (owner
and DACL policy and parsing, portable, shared with the agent (B6); its Win32 calls are
`unsafe`, each with a `SAFETY` note), `crates/samara-server/src/winacl.rs` (the database's messages), `crates/samara-server/src/grpc.rs` (`enroll`),
`crates/samara-server/src/lib.rs` (`Config::database`).

**Tests:** `store.rs` (`state_survives_restart`,
`refuses_database_others_could_modify` (modes, symlink, hard link, `-wal`,
`-journal`, directory, ancestors including through a symlink, read-only),
`refuses_database_others_could_modify_windows` (the same with real ACLs in
Windows CI: read or write grants on the file, writable `-wal`/`-journal`,
foreign owner, symlink, writable or inheriting directory, replaceable
ancestor), `samara_common::winacl` (`database_files_are_owner_only`,
`database_directory_passes_nothing_on`,
`ancestors_may_not_let_others_replace_entries`, `acls_parse_strictly`,
`sids_round_trip_strictly`),
`refuses_foreign_and_newer_databases`, `failed_certificate_issue_consumes_nothing`,
`admin_revocation_resolves_open_alerts`, `one_org_cannot_evict_another_orgs_events`,
`heartbeats_coalesce_last_seen_writes`, `tokens_are_stored_only_as_hashes`,
`stored_labels_are_mapped_to_known_values`, `version_1_databases_are_upgraded`,
`version_2_alerts_gain_hit_counts`, `every_alert_change_is_journaled`,
`detection_policies_are_per_org_and_versioned`);
`lib.rs` (`config_database_is_where_state_lives`);
`samara-e2e/tests/persistence.rs`
(`enrolled_agents_and_revocations_survive_restart`: a real agent keeps its
identity across a restart, a revoked one stays revoked, and token use counts
persist; `clone_detection_survives_restart`: a certificate superseded before
the restart is still detected after it, and the clone revocation persists).

**Gaps**
- **No encryption at rest.** The database contains hostnames, posture
  details and alerts. Use full-disk encryption on the server. Planned with
  the PostgreSQL backend.
- **Windows: checked at startup, not while running.** Only the server's
  account and administrators can change the ACLs once the checks pass, so
  a change while running needs one of them. Group membership isn't
  expanded: a grant to a group the server's account belongs to counts as
  someone else's, which can only refuse more. On a network share the
  owner and DACL are the remote server's (its SYSTEM and Administrators),
  and it enforces them; keep the database on a local disk.
- **Database work runs on the async worker threads, behind one lock.**
  Each request does short synchronous SQLite work; a durable commit
  includes an fsync. A disk that stalls, or an external process holding
  the write lock (up to the 1 s busy timeout), stalls all tenants for that
  time. Heartbeats are coalesced and event trimming is incremental to keep
  the common path cheap, but there is no per-agent request rate limit yet.
  Planned: move store calls to a dedicated thread.
- **Deleted data can linger.** `secure_delete` overwrites deleted rows in
  the main file, but old pages can remain in the `-wal` file until the next
  checkpoint, and in backups and filesystem snapshots.
- **Relative paths.** The default `samara.db` resolves against the
  server's working directory; use an absolute path in production.
- **Root can write it.** The checks keep other unprivileged users out; they
  don't protect against root or the server's own user. There's no integrity
  protection (MAC or signature) over rows yet.
- **One server process per database.** SQLite transactions keep concurrent
  processes consistent, but the alert rate limiter is in memory per
  process. Running two servers on one database doubles an agent's alert
  budget. Horizontal scaling waits for the PostgreSQL backend.
- **Backups** are the operator's job (`sqlite3 samara.db ".backup ..."`
  while running). A backup is as sensitive as the database.

## B11: Alert notifications (outbound)

Alerts leave the server for destinations its operator configured
(`[[notify]]` in `samara-server.toml`): a webhook, Slack, or a Splunk HTTP
Event Collector. What crosses: endpoint-reported text (hostnames, check
titles, process command lines, file paths) and alert metadata, from the
server to a third-party system.

**Threats:** the notification path is used to reach internal services
(SSRF); webhook credentials leak; a destination is spoofed or a
notification forged or replayed; endpoint text injects markup, mentions
or links into a chat channel; one tenant's alerts reach another tenant's
destination; a slow or dead destination loses or stalls alerts.

**Controls**
- **Destinations come only from the config file.** The admin API has no
  way to add, change or list destinations, so an API caller (even an
  owner) can't point the server at an internal address. URLs must be
  `https://`, or `http://` to loopback only, with no credentials or
  fragment in them. Redirects are never followed, responses are capped at
  256 KiB and every request has a 10 s timeout (`http.rs`, shared with
  SSO). An invalid destination stops the server at startup instead of
  silently dropping alerts.
- **Secrets stay in files.** The HMAC key (`secret_file`), the
  `Authorization` value (`authorization_file`) and, for URLs that are
  credentials like Slack's, the URL itself (`url_file`) are read from files that
  must be mode 0600 on Unix, never from the config itself or the
  database. The header value must be one line of printable ASCII, so it
  can't add headers. Neither appears in logs or `Debug` output; only the
  destination's origin is logged (URLs can carry tokens in their path).
- **Destinations are verified; notifications are signed.** TLS is checked
  against Mozilla's roots, or only against `ca_file` for a private CA.
  With `secret_file`, each JSON notification carries
  `x-samara-signature: t=<ms>,v1=<hex>`, an HMAC-SHA256 over
  `"<t>.<body>"`, so a receiver can check origin and integrity and refuse
  old timestamps (replays). Each carries a `delivery` id for de-duplication.
- **Endpoint text can't become markup.** Bodies are built with a JSON
  serializer, never by string pasting. In Slack messages, `&`, `<` and `>`
  are escaped, so no mention (`<!channel>`), link or user reference can
  come from an endpoint, and link unfurling is off.
- **Tenant scoping.** Each notification names its organization; `orgs`
  restricts a destination to those organizations' alerts. A destination
  without `orgs` gets every organization's alerts: it belongs to the
  server operator.
- **No sensitive samples.** DLP alerts carry no samples (B8).
- **Reliable, isolated delivery.** Alerts are journaled in the same
  transaction as the alert change (B10). Each destination has its own
  worker and a persisted cursor, so it receives every change in order, at
  least once, across restarts; a dead destination delays only itself.
  Failures are retried with backoff (2 s doubling to 5 min) for up to a
  day, then dropped with an error log; a 4xx other than 408/429 skips that
  notification at once (logged). A new destination starts from the
  present, so adding one doesn't replay history to it.

**Code:** `crates/samara-server/src/notify.rs`, `crates/samara-server/src/http.rs`,
`store.rs` (`journal`, `journal_after`, `notify_cursor`), `lib.rs`
(`Config::notify`, `serve_on`).

**Tests:** `notify::tests` (`config_is_validated`: non-https and remote
http, credentials in the URL, short secrets, secrets on non-JSON formats,
header injection in the authorization file, a bad CA file, group-readable
secret files, duplicates, too many destinations, and that `Debug` leaks
neither secrets nor the URL path; `json_is_signed_over_timestamp_and_body`;
`slack_text_cannot_inject_markup`; `filters`; `splunk_wraps_the_event`);
`samara-e2e/tests/detections.rs` (`detection_opens_alert_and_notifies_signed`:
the signature verifies and a tampered body doesn't, repeat hits don't
re-notify, resolution is notified and audited;
`notifications_respect_org_and_severity_filters`;
`failed_deliveries_are_retried_and_rejected_ones_skipped`;
`notifications_made_while_the_destination_was_down_arrive_after_restart`;
`slack_messages_cannot_carry_markup_from_endpoints`: hostile command
lines and DLP channels, and no DLP sample in the message or the alert).

**Gaps**
- **What is sent is self-reported endpoint data** (B6) and goes to a third
  party: an operator choosing a SaaS destination is choosing to share
  hostnames, user names and command lines with it.
- **At least once, not exactly once.** A crash between delivery and saving
  the cursor re-sends one notification; receivers should de-duplicate on
  `delivery`.
- **The journal is bounded** (50,000 entries). A destination that is down
  long enough for that many alert changes to pass misses the oldest
  (logged as a warning when it catches up). Slack and Splunk aren't
  signed; they rely on the secret URL or token.
- **DNS is resolved at send time.** A config URL whose host name later
  resolves to an internal address will be fetched; destinations are the
  operator's choice, so this is no worse than the operator's own DNS.
- **No email** destination yet.
