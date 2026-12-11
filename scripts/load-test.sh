#!/usr/bin/env bash
# Erste Performance-Messung (P0-17): Gatehouse gegen die lokale Umgebung (scripts/dev-env.sh up),
# je einmal mit glibc- und mit musl-Binary (Allocator-Frage), mit oha bei mehreren
# Parallelitaeten. Ziel aus ADR 0002: Delivery ohne Cache, Seite mittlerer Groesse, p99 < 50 ms.
#
#   scripts/load-test.sh [sekunden]   Standard 15 s je Stufe; Ergebnisse unter target/load/
#
# Hinweis: Last und Server laufen auf demselben Rechner; die Zahlen sind ein Vergleich, keine
# Aussage ueber den Pod (dafuer im Cluster messen).
set -euo pipefail
cd "$(dirname "$0")/.."

seconds=${1:-15}
[[ "$seconds" =~ ^[0-9]+$ ]] || { echo "FEHLER: Sekunden erwartet." >&2; exit 2; }
config=target/dev-env/gatehouse.json
out=target/load
[[ -f "$config" ]] || { echo "FEHLER: zuerst scripts/dev-env.sh up" >&2; exit 1; }
for tool in oha jq curl; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FEHLER: $tool fehlt." >&2; exit 1; }
done

if [[ -z "${DATABASE_URL:-}" ]]; then
  eval "$(scripts/test-db.sh start)"
  # shellcheck disable=SC2064 # Container-Name bewusst jetzt einsetzen
  trap "scripts/test-db.sh stop '$BASTION_TEST_DB_CONTAINER' >/dev/null 2>&1 || true" EXIT
fi
cargo build -q --release --locked -p bastioncms-gatehouse
cargo build -q --release --locked --target x86_64-unknown-linux-musl -p bastioncms-gatehouse
mkdir -p "$out"

measure() {
  local variant=$1 binary=$2 pid
  "$binary" "$config" >"$out/$variant.log" 2>&1 &
  pid=$!
  for _ in $(seq 1 50); do
    curl -fsS -o /dev/null http://127.0.0.1:8080/_health/ready 2>/dev/null && break
    sleep 0.2
  done
  for concurrency in 1 16 64 256; do
    oha -z "${seconds}s" -c "$concurrency" --no-tui --output-format json \
      -H 'Host: demo.localhost' http://127.0.0.1:8080/ >"$out/$variant-c$concurrency.json"
    jq -r --arg v "$variant" --arg c "$concurrency" \
      '"\($v) c=\($c): \(.summary.requestsPerSec | floor) req/s, p50 \(.latencyPercentiles.p50 * 1000 | . * 100 | floor / 100) ms, p99 \(.latencyPercentiles.p99 * 1000 | . * 100 | floor / 100) ms, Status \(.statusCodeDistribution | tojson)"' \
      "$out/$variant-c$concurrency.json"
  done
  kill "$pid"
  wait "$pid" 2>/dev/null || true
}

measure glibc target/release/bastioncms-gatehouse
measure musl target/x86_64-unknown-linux-musl/release/bastioncms-gatehouse
