#!/usr/bin/env bash
# Baut das Gatehouse-Image (P0-16) und prueft es:
#   1. statisches Binary (x86_64-unknown-linux-musl, --locked) mit eingebetteter Crate-Liste
#      (cargo auditable); Abbruch, wenn es nicht statisch ist,
#   2. Image FROM scratch: genau das Binary und die Theme-Dateien, Benutzer 65532:65532,
#   3. trivy: Abbruch bei jeder bekannten Schwachstelle,
#   4. SBOM mit syft (SPDX-JSON) unter target/image/.
#
#   scripts/build-gatehouse-image.sh [tag]     Standard: bastioncms/gatehouse:dev
#
# Benoetigt docker, cargo-auditable, trivy, syft, readelf. Die Test-Datenbank wird nur zum
# Bauen gebraucht (sqlx-Makros).
set -euo pipefail
cd "$(dirname "$0")/.."

tag=${1:-bastioncms/gatehouse:dev}
target=x86_64-unknown-linux-musl
context=target/image/gatehouse
binary=target/$target/release/bastioncms-gatehouse

for tool in docker cargo-auditable trivy syft readelf; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FEHLER: $tool fehlt." >&2; exit 1; }
done

if [[ -z "${DATABASE_URL:-}" ]]; then
  eval "$(scripts/test-db.sh start)"
  # shellcheck disable=SC2064 # Container-Name bewusst jetzt einsetzen
  trap "scripts/test-db.sh stop '$BASTION_TEST_DB_CONTAINER' >/dev/null 2>&1 || true" EXIT
fi

echo "== Binary"
cargo auditable build --release --locked --target "$target" -p bastioncms-gatehouse
# Statisch: kein Programm-Interpreter, keine benoetigten Bibliotheken.
# readelf auf eine fehlende Datei findet weder INTERP noch NEEDED; vorher pruefen.
[[ -f "$binary" ]] || { echo "FEHLER: $binary fehlt." >&2; exit 1; }
if readelf -l "$binary" | grep -q 'INTERP' || readelf -d "$binary" | grep -q '(NEEDED)'; then
  echo "FEHLER: $binary ist nicht statisch gelinkt." >&2
  exit 1
fi
readelf -S "$binary" | grep -q '\.dep-v0' \
  || { echo "FEHLER: keine Crate-Liste (cargo auditable) im Binary." >&2; exit 1; }

echo "== Image $tag"
[[ -d "$context" ]] && chmod -R u+w "$context"
rm -rf "$context"
mkdir -p "$context/theme"
install -m 0555 "$binary" "$context/gatehouse"
find deploy/theme -type l -print -quit | grep -q . \
  && { echo "FEHLER: Links im Theme." >&2; exit 1; }
cp -R deploy/theme/. "$context/theme/"
find "$context/theme" -type d -exec chmod 0555 {} +
find "$context/theme" -type f -exec chmod 0444 {} +
docker build --quiet --file deploy/gatehouse.Dockerfile --tag "$tag" "$context" >/dev/null

user=$(docker image inspect --format '{{.Config.User}}' "$tag")
[[ "$user" == "65532:65532" ]] || { echo "FEHLER: Image laeuft als '$user'." >&2; exit 1; }

# Genau diese Dateien, nichts sonst (auch keine Verzeichnisse ausser /theme).
expected=$( { echo gatehouse; (cd "$context" && find theme -type f | sort); } | sort)
container=$(docker create "$tag")
actual=$(docker export "$container" | tar -t | grep -v '/$' | sort)
docker rm "$container" >/dev/null
# Docker legt in jedem Container .dockerenv und Mountpunkte an; sie sind nicht im Image.
actual=$(grep -vE '^(\.dockerenv|dev/|proc/|sys/|etc/(hosts|hostname|resolv\.conf|mtab))' <<<"$actual" || true)
if [[ "$actual" != "$expected" ]]; then
  echo "FEHLER: unerwarteter Inhalt im Image:" >&2
  diff <(echo "$expected") <(echo "$actual") >&2 || true
  exit 1
fi

echo "== Schwachstellen (trivy)"
trivy image --quiet --exit-code 1 --scanners vuln "$tag"

echo "== SBOM (syft)"
syft scan --quiet --output "spdx-json=target/image/gatehouse.spdx.json" "docker:$tag"

echo "Image $tag gebaut und geprueft."
