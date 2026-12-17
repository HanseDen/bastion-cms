## What changes?

<!-- Describe briefly; link the task from docs/plan/ or the issue. -->

## Changed code at trust boundaries

<!-- Warden, Portcullis, Keep, Casemate, Render, Cache, authentication, HTTP handlers.
     List files and functions so reviewers can read them specifically. "none" is allowed. -->

## Checklist

- [ ] `scripts/verify.sh` is green
- [ ] Tests for every change (positive and negative); regression test for every fixed bug
- [ ] Negative tests for every new capability, `compile_fail` doctests for type guarantees
- [ ] Test coverage has not dropped (`scripts/check-coverage.sh`), baseline raised if needed
- [ ] No new dependencies without agreement in an issue
- [ ] No weakened lints, no `unsafe`, no ignored tests
- [ ] Public items documented, including a `# Security` section
- [ ] Architecture change? Then an ADR in `docs/adr/`
- [ ] Every commit has a `Signed-off-by` (DCO, see `CONTRIBUTING.md`)

<!-- Please do NOT report vulnerabilities here; see SECURITY.md. -->
