#!/usr/bin/env bash
# Laufzeittest des Gatehouse-Images (P0-16): nur lesbares Root-Dateisystem, keine
# Capabilities, keine neuen Rechte, nur /tmp beschreibbar (tmpfs mit Limit); liefert die
# Demo-Seite und den Gesundheitsstatus. Braucht die lokale Umgebung (scripts/dev-env.sh up)
# und das Image (scripts/build-gatehouse-image.sh).
#
#   deploy/test/image-runtime-test.sh [image]     Standard: bastioncms/gatehouse:dev
#
# Der Container laeuft mit der UID des Aufrufers statt 65532: die URL-Datei unter
# target/dev-env/ ist 0600 und soll nicht fuer andere lesbar kopiert werden. Dass das Image
# selbst als 65532 laeuft, prueft das Bauskript.
set -euo pipefail
cd "$(dirname "$0")/../.."

image=${1:-bastioncms/gatehouse:dev}
env_dir=$PWD/target/dev-env
name=bastion-gatehouse-runtime-$$
port=18080
health=18081
die() { echo "FEHLER: $*" >&2; exit 1; }

[[ -f "$env_dir/bastion_delivery-url" ]] || die "keine lokale Umgebung (scripts/dev-env.sh up)."
work=$(mktemp -d)
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
chmod 0700 "$work"
( umask 077 && cat >"$work/gatehouse.json" <<JSON
{"listen": "127.0.0.1:$port", "health_listen": "127.0.0.1:$health",
 "database_url_file": "/secrets/db/url", "theme_dir": "/theme",
 "hosts": {"demo.localhost": 1}}
JSON
)

docker run -d --name "$name" --network host --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:rw,noexec,nosuid,size=16m \
  -v "$work/gatehouse.json:/config/gatehouse.json:ro" \
  -v "$env_dir/bastion_delivery-url:/secrets/db/url:ro" \
  "$image" /config/gatehouse.json >/dev/null

# HTTP ohne curl: python3 im isolierten Modus, nur 127.0.0.1.
http() {
  python3 -I - "$@" <<'PY'
import http.client, sys
port, path, host = int(sys.argv[1]), sys.argv[2], sys.argv[3]
c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
c.request("GET", path, headers={"Host": host})
r = c.getresponse()
print(r.status)
print(r.read().decode("utf-8", "replace"))
PY
}

for _ in $(seq 1 50); do
  http "$health" /_health/ready x 2>/dev/null | head -1 | grep -q 204 && break
  sleep 0.2
done
echo "== Sicherheit des Containers"
inspect=$(docker inspect "$name" --format '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.State.Running}}')
[[ "$inspect" == "true [ALL] [no-new-privileges] true" ]] || die "Container: $inspect"
echo "OK: $inspect"

echo "== Seite"
page=$(http "$port" / demo.localhost)
[[ $(head -1 <<<"$page") == 200 ]] || die "Seite: $(head -1 <<<"$page")"
grep -q "Willkommen bei BastionCMS" <<<"$page" || die "Seite ohne Demo-Inhalt"
echo "OK: 200 mit Demo-Inhalt"
unknown=$(http "$port" / other.host | head -1)
[[ "$unknown" == 404 ]] || die "unbekannter Host: $unknown"
echo "OK: unbekannter Host 404"

echo "== Gesundheitsstatus"
sleep 1
status=$(http "$health" /_health/status x)
[[ $(head -1 <<<"$status") == 200 ]] || die "Status: $status"
grep -q '"status":"pass"' <<<"$status" || die "Status nicht pass: $status"
echo "OK: $(tail -n +2 <<<"$status" | head -c 300)"

echo "== Keine Aenderung am Dateisystem ausser /tmp"
# Docker legt die Mountpunkte selbst an; sie sind keine Schreibzugriffe von Gatehouse.
changes=$(docker diff "$name" \
  | grep -vE '^[AC] (/tmp|/config|/config/gatehouse\.json|/secrets|/secrets/db|/secrets/db/url)$' \
  || true)
[[ -z "$changes" ]] || die "Aenderungen: $changes"
echo "OK: keine"

# Das Image hat keine Shell, also kein Schreibversuch von innen: Garantie ist das nur lesbare
# Root-Dateisystem (oben geprueft); /tmp ist das einzige beschreibbare Mount.
mounts=$(docker inspect "$name" --format '{{range .Mounts}}{{.Destination}}:{{.RW}} {{end}}{{range $k, $v := .HostConfig.Tmpfs}}{{$k}}:tmpfs {{end}}')
for mount in $mounts; do
  case "$mount" in
    /tmp:tmpfs | *:false) ;;
    *) die "beschreibbares Mount $mount" ;;
  esac
done
echo "OK: beschreibbar nur /tmp ($mounts)"

echo "Laufzeittest bestanden."
