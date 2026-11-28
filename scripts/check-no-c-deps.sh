#!/usr/bin/env bash
# Findet Pakete mit C-Code im Abhaengigkeitsgraphen: *-sys-Crates und Crates, die
# cc, cmake oder bindgen als Build-Abhaengigkeit nutzen. Erlaubt ist nur, was in
# c-deps-allowlist.txt steht (Begruendung dort als Kommentar).
set -euo pipefail
cd "$(dirname "$0")/.."

allowlist=$(grep -vE '^\s*(#|$)' c-deps-allowlist.txt | awk '{print $1}' | sort -u || true)

found=$(cargo metadata --format-version 1 --locked | jq -r '
  .packages[]
  | select(.source != null)
  | select(
      (.name | endswith("-sys"))
      or any(.dependencies[]; .kind == "build" and (.name == "cc" or .name == "cmake" or .name == "bindgen"))
    )
  | .name' | sort -u)

violations=$(comm -23 <(printf '%s\n' "$found" | sed '/^$/d') <(printf '%s\n' "$allowlist" | sed '/^$/d') || true)

if [[ -n "$violations" ]]; then
  echo "FEHLER: Abhaengigkeiten mit C-Code, die nicht freigegeben sind:" >&2
  printf '  - %s\n' $violations >&2
  echo "Ersetze sie durch reine Rust-Crates oder lass sie freigeben (c-deps-allowlist.txt)." >&2
  exit 1
fi
echo "OK: keine nicht freigegebenen C-Abhaengigkeiten."
