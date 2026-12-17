# Contributing to BastionCMS

Thank you for your interest! BastionCMS is a feasibility study: it explores whether the attack
surface of a CMS can be kept small by architecture. That is why the rules for contributions
are stricter than usual.

> **Never report vulnerabilities as an issue or pull request.** Report them privately, see
> [`SECURITY.md`](SECURITY.md).

## Before you start

- Read [`docs/architecture.md`](docs/architecture.md), the current plan in
  [`docs/plan/`](docs/plan/) and the decisions in [`docs/adr/`](docs/adr/). Project
  documentation is written in German.
- The security invariants and hard rules in [`CLAUDE.md`](CLAUDE.md) apply to **all**
  contributions, not only to AI-generated code.
- For larger changes, open an issue first and agree on the approach. Changes to the
  architecture need an ADR (template: [`docs/adr/TEMPLATE.md`](docs/adr/TEMPLATE.md)).

## Rules for code

- No `unsafe`, no weakened lints, no ignored or loosened tests.
- No `unwrap`, `expect`, `panic!` or `todo!` in production code.
- At trust boundaries (Warden, Portcullis, Keep, Casemate, Render, Cache, authentication,
  HTTP handlers) write **tests first**, above all negative tests; impossibility guarantees as
  `compile_fail` doctests.
- New dependencies only after agreement in an issue (purpose, maintainer, C code,
  alternative).
- Changes to the guardrails (`CLAUDE.md`, `.claude/`, `scripts/`, `deny.toml`, allowlists,
  workspace lints) need their own justification in the pull request.
- `scripts/verify.sh` must be green (requires `cargo install --locked cargo-deny`).

## Tests

Tests are required for **every** contribution. The test strategy is described in
[`docs/testing.md`](docs/testing.md); the essentials:

- Every change has positive and negative tests; every fix has a regression test that fails
  without the fix.
- Test coverage must not drop. The CI checks it against `coverage-baseline.txt`; if it rises,
  raise the baseline in the same pull request.

```bash
cargo test --workspace                 # all tests including compile_fail doctests
scripts/verify.sh                      # everything the CI checks
rustup component add llvm-tools        # once
cargo install --locked cargo-llvm-cov  # once
scripts/check-coverage.sh              # check coverage (--update raises the baseline)
```

## Style

- Code and doc comments in English, project documentation in German.
- Commit messages: `<crate>: <what> (<task P0-xx>)`.

## Developer Certificate of Origin (DCO)

Every commit must end with a `Signed-off-by` line. With it you confirm the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you have the right to
submit the contribution under the project's license.

```bash
git commit -s -m "warden: subtree grants (P0-03)"
# forgot it? sign the last commit afterwards:
git commit --amend -s --no-edit
```

Use the name you are known by in the community and an email address that reaches you. Pull
requests without a sign-off in every commit are not merged.

## AI-assisted contributions

AI tools (e.g. Claude Code) are allowed; the project itself is implemented this way. The
following applies:

- **You** are responsible for the contribution and have read every line at trust boundaries
  yourself. The `Signed-off-by` is always set by a human, never by the tool.
- State in the pull request which code at trust boundaries was changed.
- A `Co-Authored-By` for the tool is welcome but does not replace the sign-off.

## License of contributions

BastionCMS is licensed under **Apache-2.0 OR MIT** (see [`LICENSE-APACHE`](LICENSE-APACHE),
[`LICENSE-MIT`](LICENSE-MIT)).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.

## Conduct

The [Code of Conduct](CODE_OF_CONDUCT.md) applies.
