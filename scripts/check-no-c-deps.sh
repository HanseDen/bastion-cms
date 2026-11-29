#!/usr/bin/env bash
# Findet Pakete mit C-Code im tatsaechlich gebauten Abhaengigkeitsgraphen (Host-Ziel,
# normale, Build- und Dev-Kanten): *-sys-Crates und Crates, die cc, cmake oder bindgen
# wirklich als Build-Abhaengigkeit nutzen. Optionale, nicht aktivierte Abhaengigkeiten und
# fremde Plattformen zaehlen nicht.
#
# Erlaubt ist nur, was in c-deps-allowlist.txt steht; fuer Crates mit C-Code sind dort Version
# und Hash jeder C-Datei festgehalten, damit ein Update nicht unbemerkt neuen C-Code bringt.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/c-deps-lib.sh

host=$(rustc -vV | sed -n 's/^host: //p')
tree() { cargo tree --workspace --locked --target "$host" -e normal,build,dev --prefix none --format '{p}' "$@"; }

# Externe Pakete (ohne Pfad-Crates des Workspaces), als "name version".
active=$(tree | grep -v '(/' | awk '{print $1, $2}' | sed 's/ v/ /' | LC_ALL=C sort -u)

flagged=$(printf '%s\n' "$active" | awk '$1 ~ /-sys$/')
for tool in cc cmake bindgen; do
  if printf '%s\n' "$active" | awk -v t="$tool" '$1 == t { f = 1 } END { exit !f }'; then
    users=$(tree -i "$tool" --depth 1 | tail -n +2 | grep -v '(/' | awk '{print $1, $2}' | sed 's/ v/ /' || true)
    flagged=$(printf '%s\n%s\n' "$flagged" "$users")
  fi
done
flagged=$(printf '%s\n' "$flagged" | sed '/^$/d' | LC_ALL=C sort -u)

metadata=$(cargo metadata --format-version 1 --locked)
status=0
while read -r name version; do
  [[ -n "$name" ]] || continue
  dir=$(jq -r --arg n "$name" --arg v "$version" \
    '.packages[] | select(.name == $n and .version == $v) | .manifest_path' <<<"$metadata" | head -n 1)
  if [[ -z "$dir" ]]; then
    echo "  - $name $version: Paketverzeichnis nicht gefunden" >&2
    status=1
    continue
  fi
  c_dep_check "$name" "$version" "$(dirname "$dir")" c-deps-allowlist.txt || status=1
done <<<"$flagged"

if [[ $status -ne 0 ]]; then
  echo "FEHLER: Abhaengigkeiten mit C-Code, die nicht (so) freigegeben sind." >&2
  echo "Ersetze sie durch reine Rust-Crates oder lass sie freigeben (c-deps-allowlist.txt)." >&2
  exit 1
fi
echo "OK: keine nicht freigegebenen C-Abhaengigkeiten."
