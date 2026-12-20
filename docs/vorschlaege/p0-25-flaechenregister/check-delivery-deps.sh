#!/usr/bin/env bash
# ENTWURF (P0-25) als Ersatz fuer scripts/check-delivery-deps.sh: Freigabeliste statt Sperrliste.
# Delivery (Gatehouse) darf nur von genau diesen Workspace-Crates abhaengen (ADR 0006). Ein neues
# Workspace-Crate im Graphen bricht ab, auch wenn es niemand auf eine Sperrliste gesetzt hat
# (fail closed). Die Liste ist bewusst hart im Skript (Guardrail), nicht im Register, damit sie
# nur mit einer Aenderung an scripts/ waechst.
#
#   check-delivery-deps.sh             prueft den echten Graphen
#   check-delivery-deps.sh --stdin     prueft eine Paketliste von stdin (fuer test-guards.sh)
set -euo pipefail
cd "$(dirname "$0")/../../.."   # im Entwurf; als scripts/check-delivery-deps.sh: "$(dirname "$0")/.."

ALLOWED=(
  bastioncms-gatehouse
  bastioncms-domain
  bastioncms-warden
  bastioncms-portcullis
  bastioncms-keep-read
  bastioncms-render
)

if [[ "${1:-}" == --stdin ]]; then
  packages=$(cat)
else
  packages=$(cargo tree -p bastioncms-gatehouse --locked -e normal,build --prefix none --format '{p}')
  [[ -n "$packages" ]] || { echo "FEHLER: Graph von bastioncms-gatehouse ist leer." >&2; exit 1; }
fi

# Workspace-Crates erkennt cargo tree an der Pfadangabe "(/...)"; zusaetzlich zaehlt jeder Name
# mit dem Praefix bastioncms-, damit ein umbenanntes oder verlegtes Crate nicht durchrutscht.
workspace=$(printf '%s\n' "$packages" | awk '/\(\// || $1 ~ /^bastioncms-/ {print $1}' | sort -u)

status=0
while read -r crate; do
  [[ -n "$crate" ]] || continue
  if ! printf '%s\n' "${ALLOWED[@]}" | grep -qxF "$crate"; then
    echo "FEHLER: bastioncms-gatehouse haengt von $crate ab (nicht freigegeben fuer Delivery)." >&2
    status=1
  fi
done <<<"$workspace"
printf '%s\n' "$workspace" | grep -qxF bastioncms-gatehouse \
  || { echo "FEHLER: bastioncms-gatehouse fehlt in der Paketliste." >&2; status=1; }
[[ $status -eq 0 ]] && echo "OK: Delivery haengt nur von freigegebenen Workspace-Crates ab."
exit $status
