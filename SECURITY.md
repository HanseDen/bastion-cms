# Security Policy

BastionCMS is in phase 0 (testing the core idea) and is **not meant for production use**.
Security reports are explicitly welcome all the same: the project explores whether whole
classes of vulnerabilities can be ruled out by architecture, and every finding that shows
where this fails is valuable.

## Supported versions

| Version | Security updates |
| --- | --- |
| `main` (phase 0) | yes, best effort |
| older commits | no |

Once there are releases, the patch targets from `docs/architecture.md` apply (section
"Schwachstellen in Abhängigkeiten und Patch-Geschwindigkeit").

## Reporting a vulnerability

**Please do not use public issues, pull requests or discussions for vulnerabilities.**

Report vulnerabilities privately via GitHub
[Private Vulnerability Reporting](../../security/advisories/new)
(tab "Security" → "Report a vulnerability").

Helpful information:

- affected commit or version and component (e.g. Warden, Portcullis, Casemate),
- which security invariant (I1–I14 in `CLAUDE.md`) is violated, if known,
- steps to reproduce, ideally as a failing test,
- expected and actual impact.

## Process

1. Acknowledgement within 72 hours.
2. Assessment and agreement on the severity together with you.
3. Fix with a regression test (negative test), and an ADR if needed.
4. Coordinated disclosure as a GitHub Security Advisory, at the latest 90 days after the
   report or as soon as a fix is available. Reporters are credited if they wish.

There is currently no bug bounty program.

## Scope

In scope is the code in this repository, including the guardrails (`scripts/`, `deny.toml`,
`.claude/`). The threat model is described in `docs/architecture.md`. Please also report
vulnerabilities in dependencies to the respective project or to RustSec.
