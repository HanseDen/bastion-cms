#!/usr/bin/env bash
# Prueft, dass alle direkten Abhaengigkeiten der Workspace-Crates freigegeben sind.
# Transitive Abhaengigkeiten prueft cargo-deny (Quellen, Advisories, Lizenzen).
set -euo pipefail
cd "$(dirname "$0")/.."

allowlist=$(grep -vE '^\s*(#|$)' deps-allowlist.txt | awk '{print $1}' | sort -u || true)

direct=$(cargo metadata --format-version 1 --no-deps --locked | jq -r '
  .packages[]
  | .dependencies[]
  | select(.path == null)
  | .name' | sort -u)

violations=$(comm -23 <(printf '%s\n' "$direct" | sed '/^$/d') <(printf '%s\n' "$allowlist" | sed '/^$/d') || true)

if [[ -n "$violations" ]]; then
  echo "FEHLER: direkte Abhaengigkeiten ohne Freigabe:" >&2
  printf '  - %s\n' $violations >&2
  echo "Neue Abhaengigkeiten nur nach Freigabe durch den Menschen (siehe CLAUDE.md)." >&2
  exit 1
fi
echo "OK: alle direkten Abhaengigkeiten sind freigegeben."
