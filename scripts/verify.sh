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

# rustdoc prueft die Fehlercodes in `compile_fail,E....` nur auf nightly. Ohne diesen Lauf
# besteht ein compile_fail-Doctest auch dann, wenn er aus dem falschen Grund nicht kompiliert
# (Befund P0-15: vier Doctests prueften nichts). RUSTC_BOOTSTRAP nur fuer diesen Lauf.
step "compile_fail-Doctests mit Pruefung der Fehlercodes"
RUSTC_BOOTSTRAP=1 cargo test --workspace --locked --doc

step "Keine C-Bibliotheken ausser Allowlist"
scripts/check-no-c-deps.sh

step "Nur freigegebene direkte Abhaengigkeiten"
scripts/check-deps-allowlist.sh

step "Delivery nur mit freigegebenen Workspace-Crates (ADR 0006)"
scripts/check-delivery-deps.sh

# Helm-Chart: Standardwerte, abgelehnte lockernde Werte (I9), Startbefehl von Valkey
# (P0-16, P0-28). Nur helm, python3 und sh, kein Cluster.
scripts/check-helm.sh
deploy/test/helm-negative.sh
deploy/test/valkey-password-test.sh

step "Waechter selbst testen"
scripts/test-guards.sh

step "Keine verbotenen Muster im Code"
scripts/check-forbidden-patterns.sh

step "SQL nur ueber die sqlx-Makros (I7)"
scripts/check-raw-sql.sh

step "cargo-deny (Advisories, Lizenzen, Quellen)"
cargo deny check

step "cargo-deny fuer fuzz/: nur Advisories und Quellen (P0-14)"
# fuzz/ wird nie ausgeliefert: Lizenzen (libFuzzer steht unter NCSA) und C-Dateien werden dort
# bewusst nicht geprueft, bekannte Luecken und fremde Quellen schon (Entscheidung 2026-12-29).
cargo deny --locked --manifest-path fuzz/Cargo.toml check advisories sources

printf '\nAlles gruen.\n'
