#!/usr/bin/env bash
# Sucht im gesamten Rust-Code nach Mustern, die Sicherheits-Invarianten aushebeln.
# Wird von verify.sh und (fuer einzelne Aenderungen) vom PreToolUse-Hook genutzt.
set -euo pipefail
cd "$(dirname "$0")/.."

source scripts/forbidden-patterns.sh

status=0
while IFS= read -r -d '' file; do
  if ! check_rust_text "$file" < "$file"; then
    status=1
  fi
done < <(find crates -name '*.rs' -not -path '*/target/*' -print0)

if [[ $status -ne 0 ]]; then
  exit 1
fi
echo "OK: keine verbotenen Muster gefunden."
