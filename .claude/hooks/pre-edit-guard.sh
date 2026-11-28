#!/usr/bin/env bash
# PreToolUse-Hook fuer Edit/Write: blockiert Rust-Aenderungen, die Sicherheits-Invarianten
# aushebeln, BEVOR sie geschrieben werden. Exit 2 = blockieren, Begruendung auf stderr.
set -uo pipefail

input=$(cat)
file=$(printf '%s' "$input" | jq -r '.tool_input.file_path // empty')

[[ "$file" == *.rs ]] || exit 0

new_text=$(printf '%s' "$input" | jq -r '
  [ .tool_input.content, .tool_input.new_string, (.tool_input.edits[]?.new_string) ]
  | map(select(. != null)) | join("\n")')

source "${CLAUDE_PROJECT_DIR:-.}/scripts/forbidden-patterns.sh"

if ! printf '%s' "$new_text" | check_rust_text "$file"; then
  echo "Diese Aenderung verletzt die Projektregeln in CLAUDE.md und wurde blockiert." >&2
  echo "Loese das Problem ohne unsafe, ohne abgeschwaechte Lints und ohne ignorierte Tests." >&2
  echo "Wenn du glaubst, dass eine Ausnahme noetig ist: anhalten und den Menschen fragen." >&2
  exit 2
fi
exit 0
