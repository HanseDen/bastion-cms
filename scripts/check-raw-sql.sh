#!/usr/bin/env bash
# Prueft, dass SQL nur ueber die sqlx-Makros laeuft (Invariante I7); einzige Ausnahme ist die
# konstante Rueckgabepruefung des Pools in keep-read (P0-15). Wird von verify.sh aufgerufen.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/raw-sql-lib.sh

if ! raw_sql_check crates; then
  echo "SQL nur ueber sqlx::query!/query_as!/query_scalar! (CLAUDE.md, I7)." >&2
  exit 1
fi
echo "OK: SQL nur ueber die sqlx-Makros (eine freigegebene Ausnahme)."
