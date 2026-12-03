# Samara security documentation

Samara is security software: an EDR/DLP agent runs with high privilege on
every endpoint, and the server can change what thousands of those agents do.
A flaw in Samara is a flaw in every fleet that runs it. Security documentation
is therefore a first-class, reviewed artifact, kept in lock-step with the code.

| Document | Purpose |
|---|---|
| [threat-model.md](threat-model.md) | Assets, adversaries, assumptions, what is in and out of scope |
| [boundaries.md](boundaries.md) | **Every trust boundary**, its controls, the code that enforces it, the tests that attack it, and known gaps |
| [pki.md](pki.md) | Certificate hierarchy, enrollment pinning, and rotation runbooks |
| [review-process.md](review-process.md) | The mandatory security review every change goes through |

Reporting a vulnerability: see [SECURITY.md](../../SECURITY.md). Please do not
open public issues for security bugs.

## Rules that hold everywhere

1. **Deny by default.** Every entry point authenticates before doing work.
   New entry points start closed.
2. **Identity comes from cryptography, never from request fields.**
3. **No trust-on-first-use.** Agents never trust the OS trust store; first
   contact is pinned.
4. **Secrets are never stored or logged in plaintext** when a hash will do
   (enrollment and admin tokens), and private keys never leave the host that
   generated them.
5. **Every boundary has adversarial tests** in `crates/samara-e2e` that try to
   cross it illegitimately. A boundary change without such a test is
   incomplete.
6. **Known gaps are written down**, in `boundaries.md`, not left implicit.
