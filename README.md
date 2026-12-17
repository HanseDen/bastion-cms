# BastionCMS

BastionCMS is a thought experiment and feasibility study: can a content management system in
the style of TYPO3, Drupal or WordPress be built so that its attack surface stays small by
architecture, not by convention? It is written in Rust; extensions run only as sandboxed
WebAssembly components with explicit capabilities.

This is a personal side project, worked on alongside a regular job. It is **not** a product,
makes no claim to be more secure than other systems, and is not meant for production use.

**Status:** Phase 0 (testing the core idea). Interfaces, data model and documentation change
without notice.

## How this project is built

- **Planning** is done by a human with the help of AI: architecture, plans and decisions
  (ADRs) are discussed with an AI assistant and decided by the maintainer.
- **Implementation** is done entirely by AI (Claude Code). The maintainer sets the tasks,
  makes the security decisions and reviews the results.
- To keep this honest, the rules the AI must follow are part of the repository
  ([`CLAUDE.md`](CLAUDE.md)) and are enforced by guardrails: compiler lints, tests, scripts
  and hooks (see below). Security reviews during implementation are done by an AI subagent;
  an independent human review has not happened yet.

Treat the code accordingly: it is an experiment in how far such guardrails carry, not audited
software.

## Core ideas

- Security guarantees live in the type system: an `Authorized<P>` token can only be issued by
  the policy crate, `Validated<T>` only by the content firewall, `Html` only by the renderer.
- Extensions are signed WebAssembly components without file system, network or database
  access; they only see host functions that check capabilities.
- The delivery binary contains no write code and runs as a single static binary in an image
  `FROM scratch`.
- PostgreSQL roles and row-level security act as a second line of defence between sites.

Details: [`docs/architecture.md`](docs/architecture.md), decisions in [`docs/adr/`](docs/adr/).

## Related systems

Planning compares BastionCMS with existing systems that have solved similar problems, to adopt
what works and avoid known pitfalls. So far: the separation of authoring and delivery in Adobe
Experience Manager, and WebAssembly extensions with fixed limits in Shopify Functions
([`docs/recherche/`](docs/recherche/)). These are notes from public documentation, not
endorsements or claims about those products.
Project documentation is written in German; code, identifiers and API docs are in English.

## Getting started

Requirements: Rust (version pinned in `rust-toolchain.toml`), Docker (test database) and
`wasm-tools` (test extensions).

```bash
cargo install --locked cargo-deny     # once, required by verify.sh
rustup component add llvm-tools && cargo install --locked cargo-llvm-cov   # once, for coverage
scripts/verify.sh                     # must be green
scripts/check-coverage.sh             # test coverage must not drop
eval "$(scripts/test-db.sh start)"    # throwaway database, needed by the sqlx macros when building
scripts/dev-env.sh up                 # local environment (PostgreSQL, Valkey, demo site)
```

## Repository layout

| Path | Content |
|---|---|
| `CLAUDE.md` | Rules and invariants for the AI doing the implementation |
| `docs/architecture.md` | Architecture |
| `docs/plan/` | Tasks per phase with acceptance criteria |
| `docs/adr/` | Architecture decision records |
| `docs/testing.md` | Test strategy, coverage, CI |
| `docs/recherche/` | Comparisons with other systems |
| `crates/` | Rust crates: domain, warden (policy), portcullis (content firewall), keep and keep-read (storage), casemate (WebAssembly host), render (templates), gatehouse (delivery), mason (CLI) |
| `fuzz/` | Fuzz targets with oracles (separate workspace) |
| `test-extensions/` | Extensions used in tests (separate workspace) |
| `deploy/` | Container image, Compose file, Helm chart |
| `scripts/` | Checks; `verify.sh` runs all of them |
| `.claude/` | Permissions, hooks and subagents for Claude Code |
| `deps-allowlist.txt`, `c-deps-allowlist.txt` | Approved dependencies |
| `coverage-baseline.txt` | Coverage the CI must not fall below |

## What the guardrails enforce

- **At compile time:** no `unsafe`; no `unwrap`/`expect`/`panic` in production code; the
  security types cannot be forged (`compile_fail` doctests).
- **Before every file change by the AI** (pre-tool hook): no weakened lints, no `unsafe`, no
  ignored tests.
- **Before the AI finishes a task** (stop hook): `scripts/verify.sh` must be green.
- **Permissions:** new dependencies and changes to the guardrails always need the maintainer.

Hooks and permissions protect against mistakes; they are not a hard security boundary. The
actual safeguards are the compiler, the tests and human review.

## Acknowledgements

Thanks to [ndrstmr](https://github.com/ndrstmr) for two detailed external reviews of the
concept in December 2026; their findings shaped the remaining tasks of phase 0.

## Contributing and reporting vulnerabilities

Contributions are welcome, see [`CONTRIBUTING.md`](CONTRIBUTING.md) (DCO sign-off required).
Please report vulnerabilities privately via GitHub Private Vulnerability Reporting, see
[`SECURITY.md`](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
