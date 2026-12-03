# Security policy

Samara is security software, and we treat vulnerabilities in it as top
priority.

## Reporting a vulnerability

**Please do not open a public issue, discussion, or pull request.**

Report privately via GitHub's
[private vulnerability reporting](https://github.com/palmatum/samara/security/advisories/new).
Include affected version/commit, impact, and reproduction steps if you can.

We aim to:

- acknowledge within **3 business days**,
- provide an initial assessment within **10 business days**,
- coordinate a fix and disclosure date with you (default embargo: 90 days,
  shorter if actively exploited).

We credit reporters in the advisory unless you prefer otherwise.

## Scope

Everything in this repository: the agent, the server, the wire protocol, the
PKI design, build and release tooling. Of particular interest are the trust
boundaries in [docs/security/boundaries.md](docs/security/boundaries.md),
especially anything enabling MITM of agents, agent impersonation, admin API
authentication bypass, or cross-organization access.

## Supported versions

Samara is pre-1.0. Only the latest `main` receives security fixes.
