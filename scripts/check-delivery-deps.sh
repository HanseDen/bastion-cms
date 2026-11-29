#!/usr/bin/env bash
# Delivery (Gatehouse) darf nur vom lesenden Teil von Keep abhaengen (ADR 0006): Im normalen
# Abhaengigkeitsgraphen von bastioncms-gatehouse darf kein Crate mit Schreibpfaden vorkommen.
#
#   scripts/check-delivery-deps.sh             prueft den echten Graphen
#   scripts/check-delivery-deps.sh --stdin     prueft eine Paketliste von stdin (fuer test-guards.sh)
set -euo pipefail
cd "$(dirname "$0")/.."

# Crates mit Schreibpfaden oder Setup-Funktionen.
FORBIDDEN=(bastioncms-keep bastioncms-mason)

if [[ "${1:-}" == --stdin ]]; then
  packages=$(awk '{print $1}' | sort -u)
else
  packages=$(cargo tree -p bastioncms-gatehouse --locked -e normal,build --prefix none --format '{p}' \
    | awk '{print $1}' | sort -u)
  [[ -n "$packages" ]] || { echo "FEHLER: Graph von bastioncms-gatehouse ist leer." >&2; exit 1; }
fi

status=0
for crate in "${FORBIDDEN[@]}"; do
  if printf '%s\n' "$packages" | grep -qxF "$crate"; then
    echo "FEHLER: bastioncms-gatehouse haengt von $crate ab (Schreibcode in Delivery)." >&2
    status=1
  fi
done
[[ $status -eq 0 ]] && echo "OK: Delivery enthaelt keine Schreib-Crates."
exit $status
