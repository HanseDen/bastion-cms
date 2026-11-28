#!/usr/bin/env bash
# Stop-Hook: Claude darf erst aufhoeren, wenn scripts/verify.sh gruen ist.
# Schutz gegen Endlosschleifen: nach 3 erfolglosen Versuchen wird an den Menschen uebergeben.
set -uo pipefail
cd "${CLAUDE_PROJECT_DIR:-.}"

# Nur pruefen, wenn sich Rust-Code oder Manifeste geaendert haben (falls Git vorhanden).
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [[ -z "$(git status --porcelain -- crates Cargo.toml Cargo.lock 2>/dev/null)" ]]; then
    exit 0
  fi
fi

mkdir -p target
counter_file="target/.stop-hook-attempts"
attempts=$(cat "$counter_file" 2>/dev/null || echo 0)

log=$(mktemp)
if scripts/verify.sh >"$log" 2>&1; then
  rm -f "$counter_file" "$log"
  exit 0
fi

attempts=$((attempts + 1))
echo "$attempts" > "$counter_file"

if [[ $attempts -gt 3 ]]; then
  rm -f "$counter_file"
  echo "scripts/verify.sh schlaegt nach 3 Versuchen weiter fehl. Bitte selbst pruefen." >&2
  tail -n 40 "$log" >&2
  rm -f "$log"
  exit 1   # nicht blockierend: der Mensch sieht den Hinweis
fi

echo "scripts/verify.sh ist nicht gruen (Versuch $attempts von 3). Behebe die Ursache, ohne Tests oder Lints abzuschwaechen:" >&2
tail -n 40 "$log" >&2
rm -f "$log"
exit 2
