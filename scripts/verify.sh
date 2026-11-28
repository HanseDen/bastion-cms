#!/usr/bin/env bash
# Vollstaendige Pruefung. Eine Aufgabe ist erst fertig, wenn dieses Skript gruen ist.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$1"; }

step "Formatierung"
cargo fmt --all -- --check

step "Clippy (Warnungen sind Fehler)"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "Tests inkl. compile_fail-Doctests"
cargo test --workspace --locked

step "Keine C-Bibliotheken ausser Allowlist"
scripts/check-no-c-deps.sh

step "Nur freigegebene direkte Abhaengigkeiten"
scripts/check-deps-allowlist.sh

step "Waechter selbst testen"
scripts/test-guards.sh

step "Keine verbotenen Muster im Code"
scripts/check-forbidden-patterns.sh

if command -v cargo-deny >/dev/null 2>&1; then
  step "cargo-deny (Advisories, Lizenzen, Quellen)"
  cargo deny check
else
  printf '\nHinweis: cargo-deny ist nicht installiert, Pruefung uebersprungen (cargo install --locked cargo-deny).\n' >&2
fi

printf '\nAlles gruen.\n'
