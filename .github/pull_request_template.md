## Summary

<!-- What does this change do and why? -->

## Tests

<!-- What tests were added or updated? For boundary changes: which adversarial
tests in crates/samara-e2e cover it, and did you confirm they fail when the
control is removed? -->

## Security review

<!-- REQUIRED. The security-review check fails until this section is complete.
See docs/security/review-process.md. -->

**Boundaries touched:** <!-- e.g. "B1, B5" or "none: docs typo only" -->

- [ ] I identified every trust boundary this change touches and updated `docs/security/boundaries.md` where behaviour changed
- [ ] New or changed entry points are deny-by-default and authenticate before doing work
- [ ] No secrets are logged, returned, or stored in plaintext
- [ ] Inputs are validated and size-bounded
- [ ] No weakening of TLS, pinning, or certificate validation
- [ ] Tenant (organization) scoping is preserved
- [ ] New dependencies (if any) are justified below and pass `cargo deny`
- [ ] Boundary changes include adversarial tests that fail when the control is removed
- [ ] I updated all the documentation this change affects: user-facing docs and the site's admin guides in `docs/`, `docs/security/`, `docs/roadmap.md`, `README.md`, the example config, and code comments or READMEs for the changed behaviour (if none, I said why below)

Security notes / residual risk:

<!-- Anything a reviewer should look at closely; anything unresolved. -->

---

- [ ] My commits are signed off (DCO): `git commit -s`
