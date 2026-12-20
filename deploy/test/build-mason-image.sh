#!/usr/bin/env bash
# Baut das Mason-Image (P0-16) wie scripts/build-gatehouse-image.sh das Gatehouse-Image:
# statisches musl-Binary mit eingebetteter Crate-Liste, FROM scratch mit genau dieser Datei,
# Benutzer 65532:65532, trivy ohne Befund, SBOM unter target/image/.
#
#   deploy/test/build-mason-image.sh [tag]     Standard: bastioncms/mason:dev
#
# Liegt vorerst unter deploy/test/, weil scripts/ eine Guardrail ist (Umzug durch den Menschen).
set -euo pipefail
cd "$(dirname "$0")/../.."

tag=${1:-bastioncms/mason:dev}
target=x86_64-unknown-linux-musl
context=target/image/mason
binary=target/$target/release/bastioncms-mason

for tool in docker cargo-auditable trivy syft readelf; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FEHLER: $tool fehlt." >&2; exit 1; }
done

if [[ -z "${DATABASE_URL:-}" ]]; then
  eval "$(scripts/test-db.sh start)"
  # shellcheck disable=SC2064 # Container-Name bewusst jetzt einsetzen
  trap "scripts/test-db.sh stop '$BASTION_TEST_DB_CONTAINER' >/dev/null 2>&1 || true" EXIT
fi

echo "== Binary"
cargo auditable build --release --locked --target "$target" -p bastioncms-mason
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
mkdir -p "$context"
install -m 0555 "$binary" "$context/mason"
docker build --quiet --file deploy/mason.Dockerfile --tag "$tag" "$context" >/dev/null

user=$(docker image inspect --format '{{.Config.User}}' "$tag")
[[ "$user" == "65532:65532" ]] || { echo "FEHLER: Image laeuft als '$user'." >&2; exit 1; }
container=$(docker create "$tag")
actual=$(docker export "$container" | tar -t | grep -v '/$' | sort)
docker rm "$container" >/dev/null
actual=$(grep -vE '^(\.dockerenv|dev/|proc/|sys/|etc/(hosts|hostname|resolv\.conf|mtab))' <<<"$actual" || true)
[[ "$actual" == "mason" ]] || { echo "FEHLER: unerwarteter Inhalt im Image: $actual" >&2; exit 1; }

echo "== Schwachstellen (trivy)"
trivy image --quiet --exit-code 1 --scanners vuln "$tag"

echo "== SBOM (syft)"
syft scan --quiet --output "spdx-json=target/image/mason.spdx.json" "docker:$tag"

echo "Image $tag gebaut und geprueft."
