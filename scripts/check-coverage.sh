#!/usr/bin/env bash
# Misst die Zeilenabdeckung der Tests und prueft, dass sie nicht sinkt.
#
#   scripts/check-coverage.sh           pruefen (lokal und in der CI)
#   scripts/check-coverage.sh --update  Baseline auf den aktuellen Wert anheben (nur nach oben)
#
# Die Baseline steht in coverage-baseline.txt. Senken nur per bewusster, begruendeter
# Aenderung dieser Datei im Pull Request (siehe docs/testing.md).
set -euo pipefail
cd "$(dirname "$0")/.."

BASELINE_FILE=coverage-baseline.txt
# Absolute Untergrenze, unabhaengig von der Baseline.
MINIMUM=50.00
# Toleranz in Prozentpunkten gegen Rundungsunterschiede zwischen Umgebungen.
TOLERANCE=0.05

update=false
case "${1:-}" in
  "") ;;
  --update) update=true ;;
  *) echo "Unbekannte Option: $1" >&2; exit 2 ;;
esac

if ! command -v cargo-llvm-cov >/dev/null 2>&1; then
  echo "FEHLER: cargo-llvm-cov ist nicht installiert." >&2
  echo "  rustup component add llvm-tools && cargo install --locked cargo-llvm-cov" >&2
  exit 1
fi

baseline=$(grep -Ev '^[[:space:]]*(#|$)' "$BASELINE_FILE" | head -n 1 | tr -d '[:space:]')
if ! [[ "$baseline" =~ ^[0-9]{1,3}\.[0-9]{2}$ ]]; then
  echo "FEHLER: ungueltige Baseline in $BASELINE_FILE: '$baseline'" >&2
  exit 1
fi

# Dieselbe Testumgebung wie verify.sh (Test-Extensions, Wegwerf-PostgreSQL).
source scripts/test-env.sh
prepare_test_env

raw=$(cargo llvm-cov --workspace --locked --json --summary-only | jq -r '.data[0].totals.lines.percent')
if ! [[ "$raw" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
  echo "FEHLER: Abdeckung konnte nicht ermittelt werden ('$raw')." >&2
  exit 1
fi
# Auf zwei Nachkommastellen abrunden, damit die Baseline nie zu hoch geschrieben wird.
current=$(awk -v c="$raw" 'BEGIN { printf "%.2f", int(c * 100) / 100 }')

cargo llvm-cov report --summary-only

summary="Zeilenabdeckung: ${current} % (Baseline ${baseline} %, Minimum ${MINIMUM} %)"
printf '\n%s\n' "$summary"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  printf '### Testabdeckung\n\n%s\n' "$summary" >> "$GITHUB_STEP_SUMMARY"
fi

if awk -v c="$current" -v m="$MINIMUM" 'BEGIN { exit !(c < m) }'; then
  echo "FEHLER: Abdeckung liegt unter dem Minimum von ${MINIMUM} %." >&2
  exit 1
fi

if awk -v c="$current" -v b="$baseline" -v t="$TOLERANCE" 'BEGIN { exit !(c < b - t) }'; then
  echo "FEHLER: Abdeckung ist gesunken (${current} % < Baseline ${baseline} %)." >&2
  echo "Fehlende Tests ergaenzen. Ist das Sinken begruendet (z. B. gut getesteter Code entfernt)," >&2
  echo "die Baseline im Pull Request bewusst senken und begruenden (docs/testing.md)." >&2
  exit 1
fi

if awk -v c="$current" -v b="$baseline" 'BEGIN { exit !(c > b) }'; then
  if $update; then
    sed -i "s/^${baseline}\$/${current}/" "$BASELINE_FILE"
    echo "Baseline auf ${current} % angehoben."
  else
    echo "Abdeckung ist gestiegen. Baseline anheben mit: scripts/check-coverage.sh --update"
  fi
fi

echo "OK: Abdeckung nicht gesunken."
