#!/usr/bin/env bash
# Vollstaendige Pruefung. Eine Aufgabe ist erst fertig, wenn dieses Skript gruen ist.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v cargo-deny >/dev/null 2>&1; then
  printf 'FEHLER: cargo-deny ist nicht installiert (cargo install --locked cargo-deny).\n' >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1; then
  printf 'FEHLER: docker fehlt (Test-Datenbank fuer die Integrationstests).\n' >&2
  exit 1
fi

source scripts/test-env.sh
step() { printf '\n==> %s\n' "$1"; }

step "Formatierung"
cargo fmt --all -- --check

# Vor Clippy: die sqlx-Makros pruefen Abfragen gegen die Test-Datenbank.
step "Testumgebung (Test-Extensions, Test-Datenbank)"
prepare_test_env

step "Clippy (Warnungen sind Fehler)"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "Tests inkl. compile_fail-Doctests"
cargo test --workspace --locked

step "Keine C-Bibliotheken ausser Allowlist"
scripts/check-no-c-deps.sh

step "Nur freigegebene direkte Abhaengigkeiten"
scripts/check-deps-allowlist.sh

step "Delivery ohne Schreib-Crates (ADR 0006)"
scripts/check-delivery-deps.sh

step "Waechter selbst testen"
scripts/test-guards.sh

step "Keine verbotenen Muster im Code"
scripts/check-forbidden-patterns.sh

step "cargo-deny (Advisories, Lizenzen, Quellen)"
cargo deny check

printf '\nAlles gruen.\n'
