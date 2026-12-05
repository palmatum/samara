# Instructions for AI coding agents

These rules apply to any automated or AI-assisted contribution (Claude Code,
Copilot, Codex, etc.). They are in addition to
[CONTRIBUTING.md](CONTRIBUTING.md), and they are not optional.

## Before changing anything

1. Read [docs/security/README.md](docs/security/README.md) and the entries in
   [docs/security/boundaries.md](docs/security/boundaries.md) for every
   boundary your change might touch.
2. Identify which boundaries (B1–B9) the change touches, and say so in your
   plan.

## Hard rules

- **Never** add a code path where the agent trusts the OS trust store,
  disables certificate verification, accepts TLS < 1.3, or skips the CA pin.
- **Never** derive agent or admin identity from request fields. Use only
  verified certificates or credentials.
- **Never** add an unauthenticated endpoint or RPC. New entry points are
  deny-by-default.
- **Never** log, return, or store secrets in plaintext (tokens, keys, raw
  DLP matches).
- **Never** weaken, skip, `#[ignore]`, or delete a test in `crates/samara-e2e`
  or a security-related unit test to make a build pass. Stop and report
  instead.
- **Never** add `unsafe` without a `// SAFETY:` justification, and flag it
  for review.
- Don't add dependencies without saying why. Prefer minimal features.
- **Never** commit, or put in a PR, issue or commit message, anything
  read off a real machine: IP addresses, host names, user names, SIDs,
  e-mail addresses, serial numbers, a posture snapshot (build, update and
  configuration values), file names, process lists or DLP findings. This
  repository is public. A fixture captured from a real host keeps only
  its shape: replace every value with a placeholder (`alice`, `HOST`,
  `S-1-5-21-1-2-3-1001`, `192.0.2.x`, `example.com`, a made-up build) and
  say so. `scripts/check-private-data.py` runs in CI and refuses the
  common cases; install the hooks (`git config core.hooksPath
  scripts/hooks`) to have it, and a private denylist of your own
  identifiers, run before every commit and push. Run
  `check-private-data.py --stdin` on a PR body before posting it.

## Every change must

1. Include tests. Boundary changes need adversarial tests that **fail when
   the control is removed**. Verify this by temporarily disabling the check
   and running the suite.
2. **Update all the documentation the change affects, in the same PR.**
   Search for every page, comment and example that describes the
   behaviour you changed, and make it true again. That means:
   - the user-facing docs in `docs/` (`agent.md`, `posture.md`, `dlp.md`,
     `browser.md`, `sign-ins.md`, `baselines.md`, `architecture.md`);
   - the admin guides on the documentation site (`docs/index.md`,
     `ciso.md`, `install.md`, `operations.md`, `alerts.md`,
     `troubleshooting.md`), and `nav` in `mkdocs.yml` for a new page;
   - the security docs: `docs/security/boundaries.md` (controls / code /
     tests / gaps) whenever a boundary's behaviour changes,
     `threat-model.md` when assets or adversaries change, and `pki.md`
     for certificates and keys;
   - `docs/roadmap.md` (item 5);
   - `README.md`, `samara-server.example.toml`, and the code comments and
     READMEs next to the code whose behaviour changed.

   A doc left wrong is a bug in the change. If a change affects no
   documentation, say why in the PR. When you touch `docs/` or
   `mkdocs.yml`, build the site with `mkdocs build --strict` (see
   `mkdocs.yml`), which fails on broken links.
3. Pass `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`,
   and `cargo test --workspace`.
4. **Get a security review before it is proposed.** Run a security review of
   your diff (for Claude Code: `/security-review`), address the findings,
   and summarize the review in the PR's Security review section, including
   anything you could not resolve.
5. Check off what it delivers in `docs/roadmap.md`, with the PR number, and
   add any follow-up work or gaps it leaves to the right section.

## Product constraints to respect

- Endpoints have **no local configuration UI**. All configuration happens on
  the backend. The agent offers only a read-only status readout
  (organization, sync state, last sync, policy version).
- Agents are deployed with an enrollment URL that pins the root CA.
- Certificate rotation must never require re-enrolling endpoints (see
  `docs/security/pki.md`).
