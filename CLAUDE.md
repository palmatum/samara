# Samara

Follow @AGENTS.md. It is mandatory for all changes in this repository.

Quick reference:
- Build/test: `cargo test --workspace`; lint: `cargo clippy --all-targets -- -D warnings`
- Security docs: `docs/security/`. Adversarial tests: `crates/samara-e2e/tests/`
- Run `/security-review` on your changes before proposing them.
- Every change updates all the docs it affects: `docs/` (and the site's admin guides), `docs/security/`, `docs/roadmap.md`, README, example config, code comments. Site: `mkdocs build --strict`.
