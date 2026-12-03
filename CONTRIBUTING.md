# Contributing to Samara

Thanks for helping! Samara is security software, so the bar for changes is
high. That high bar is also predictable, and this file spells out all of it.

## Ground rules

1. **Every change is security-reviewed.** See
   [docs/security/review-process.md](docs/security/review-process.md). Fill in
   the Security review section of the PR template. CI checks it.
2. **Tests come with the code.** Bug fixes get a regression test. Features get
   unit tests. Anything touching a trust boundary gets adversarial tests in
   `crates/samara-e2e` *and* an update to
   [docs/security/boundaries.md](docs/security/boundaries.md).
3. **Never weaken a security test to make it pass.** If a test is wrong, say
   why in the PR. That change needs two security approvals.
4. **Security bugs go to [SECURITY.md](SECURITY.md)**, not the issue tracker.

## Developer Certificate of Origin

All commits must be signed off (`git commit -s`), certifying the
[DCO](https://developercertificate.org/): you wrote the change or have the
right to submit it under the project license (AGPL-3.0-or-later).

## Local checks (what CI runs)

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace
cargo deny check          # cargo install cargo-deny
```

## Layout

See [docs/architecture.md](docs/architecture.md).

## Style

- `unsafe` is denied workspace-wide. OS integration that needs it lives in
  small, documented, reviewed modules with a local `#[allow(unsafe_code)]`
  and a `// SAFETY:` comment on every block.
- Every source file starts with `// SPDX-License-Identifier: AGPL-3.0-or-later`.
- Prefer returning one indistinguishable error over detailed auth failures.
- No secrets in logs, ever. Log identifiers (agent id, token id), not values.
