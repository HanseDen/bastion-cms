#!/usr/bin/env bash
# Werte, die Policies des Charts lockern wuerden, muessen das Rendern abbrechen (I9; Review
# P0-16 Cluster, L3). Ergaenzt scripts/check-helm.sh, das die Standardwerte prueft.
set -euo pipefail
cd "$(dirname "$0")/../.."

chart=deploy/helm/bastioncms
failures=0
refused() {
  local label=$1
  shift
  if helm template bastioncms "$chart" -n bastioncms "$@" >/dev/null 2>&1; then
    echo "FEHLER: nicht abgelehnt: $label" >&2
    failures=$((failures + 1))
  else
    echo "OK: abgelehnt: $label"
  fi
}
helm template bastioncms "$chart" -n bastioncms \
  --set database.cluster.apiServer.cidr=172.19.0.2/32 >/dev/null \
  || { echo "FEHLER: gueltige Werte abgelehnt" >&2; exit 1; }
echo "OK: gueltige Werte"
refused "API-Server als Netz /0" --set database.cluster.apiServer.cidr=0.0.0.0/0
refused "API-Server als Netz /16" --set database.cluster.apiServer.cidr=172.19.0.0/16
refused "API-Server ohne Praefix" --set database.cluster.apiServer.cidr=172.19.0.2
refused "leere Datenbank-Labels" --set database.podLabels=null
refused "Operator im eigenen Namespace" --set database.cluster.operatorNamespace=bastioncms
refused "Operator in kube-system" --set database.cluster.operatorNamespace=kube-system
refused "Operator ohne Namespace" --set database.cluster.operatorNamespace=
((failures == 0)) || exit 1
echo "Negativfaelle des Charts geprueft."
