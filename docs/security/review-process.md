# Mandatory security review

**Every change to Samara is security-reviewed before merge.** No exceptions
for "small" or "docs-only" changes. The review may be short, but it happens and
it is recorded on the PR.

## Why every change?

Samara runs privileged on every endpoint in a fleet. Small changes can cross
boundaries in non-obvious ways: a log line that prints a token, a dependency
bump, a default flipped, an error message that becomes an oracle.

## The process

1. **Author self-review.** Fill in the *Security review* section of the PR
   template: which boundaries (B1–B11) the change touches, new inputs, crypto
   or auth changes, secrets handling, dependencies, the tests added, and
   that every document the change affects is updated (the list is in
   [AGENTS.md](../../AGENTS.md#every-change-must)). The
   `security-review` CI check fails until the section is completed. That
   check only proves the author *filled in* the checklist. The actual review
   is enforced by the code-owner approval in step 3. Dependabot PRs skip
   the check (the bot can't fill in a template); they still need green CI
   and code-owner approval.
2. **Boundary changes need adversarial tests.** If the change touches a
   boundary, it must add or update tests in `crates/samara-e2e` that try to
   cross the boundary illegitimately. It must also update that boundary's
   entry in [boundaries.md](boundaries.md).
3. **Code-owner security approval.** `CODEOWNERS` routes every path to the
   security reviewers. Branch protection requires their approval, and
   approvals are dismissed when new commits are pushed.
4. **CI must be green:** fmt, clippy (`-D warnings`), the test suite on
   Linux, Windows and macOS, `cargo-deny`, the browser test of the web
   console, the strict build of the documentation site (`docs`), and the
   security-review check.

### Reviewer checklist

- [ ] Does any new entry point start deny-by-default and authenticate first?
- [ ] Is identity derived from verified cryptographic material only?
- [ ] Could any error message, timing, or status code act as an oracle?
- [ ] Are secrets kept out of logs, error strings, API responses, and
      plaintext storage?
- [ ] Are all inputs size-bounded and validated (CSR, policy, event streams)?
- [ ] Does anything weaken TLS (versions, verifiers, trust anchors)? The OS
      trust store must never be used by the agent.
- [ ] Is tenant scoping preserved on every query?
- [ ] New dependencies: necessary, maintained, license-compatible, minimal
      features?
- [ ] Do the tests fail if the control is removed? (Try it: comment out the
      check and run the suite.)
- [ ] Are boundaries.md and threat-model.md still true? Is every other
      document the change affects updated too: the docs and admin guides
      in `docs/`, the roadmap, the README, the example config and code
      comments?

## Changes that need two security approvals

- Anything in `crates/samara-agent/src/transport.rs`, `enroll.rs`,
  `identity.rs`
- Anything in `crates/samara-server/src/pki.rs`, `grpc.rs` (`authenticate`),
  `admin.rs` (`require_admin`)
- `proto/` (wire-protocol changes)
- CI workflows, `deny.toml`, `CODEOWNERS`
- Removing or weakening any test in `crates/samara-e2e`

## AI coding agents

Contributions produced with AI assistance follow the same process. See
[AGENTS.md](../../AGENTS.md) for the rules automated agents must follow,
including running a security review before proposing a change.

## Repository settings (configured on GitHub)

Branch protection on `main`:
- Require a pull request; require approval from Code Owners; dismiss stale
  approvals on new commits; require approval of the most recent push.
- Required status checks: `fmt`, `clippy (*)` and `test (*)` on
  ubuntu/windows/macos, `deny`, `console`, and `checklist`.
- Admins are not subject to these rules, so a sole maintainer can merge
  (that bypass is visible in the PR timeline). Turn on "include
  administrators" once there is a second code owner.
- Require conversation resolution; block force pushes and deletion.
- Enable private vulnerability reporting, secret scanning with push
  protection, and Dependabot alerts.
