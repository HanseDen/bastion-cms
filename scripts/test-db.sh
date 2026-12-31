#!/usr/bin/env bash
# Wegwerf-PostgreSQL fuer Integrationstests (P0-11), per Docker, nur auf 127.0.0.1.
#
#   eval "$(scripts/test-db.sh start)"   startet, setzt DATABASE_URL und BASTION_TEST_DB_CONTAINER
#   scripts/test-db.sh stop [container]  beendet (Standard: $BASTION_TEST_DB_CONTAINER)
#
# Kein Zustand bleibt zurueck: Daten liegen in tmpfs, der Container hat --rm. Das Passwort wird
# bei jedem Start zufaellig erzeugt und steht nirgends im Repository.
set -euo pipefail
cd "$(dirname "$0")/.."

# Fest gepinnt (Digest), damit lokal und in der CI dasselbe Image laeuft.
IMAGE="postgres:17-alpine@sha256:6f30057d31f5861b66f3545d4821f987aacf1dd920765f0acadea0c58ff975b1"
PG_UID=70 # Benutzer postgres im Alpine-Image
READY_TIMEOUT=60

die() { echo "FEHLER: $*" >&2; exit 1; }

start() {
  command -v docker >/dev/null 2>&1 || die "docker ist nicht installiert oder nicht im PATH."
  local password name container port
  password=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
  # Passwort als Datei, nicht als Umgebungsvariable: die stuende sonst in "docker inspect"
  # (Review N4). Das Image liest die Datei nur bei der Initialisierung; sie wird beim Ende
  # dieses Skripts geloescht. :Z setzt das SELinux-Label (ohne SELinux wirkungslos).
  local secret_dir
  secret_dir=$(mktemp -d)
  # shellcheck disable=SC2064 # Pfad bewusst jetzt einsetzen
  trap "rm -rf '$secret_dir'" EXIT
  install -m 0644 /dev/null "$secret_dir/pw"
  printf '%s' "$password" >"$secret_dir/pw"
  name="bastion-test-db-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

  container=$(docker run -d --rm --name "$name" \
    --read-only \
    --tmpfs "/var/lib/postgresql/data:uid=$PG_UID,gid=$PG_UID,mode=0700" \
    --tmpfs "/var/run/postgresql:uid=$PG_UID,gid=$PG_UID" \
    --tmpfs /tmp \
    --user "$PG_UID:$PG_UID" \
    --security-opt no-new-privileges \
    --cap-drop ALL \
    --memory 512m --pids-limit 256 \
    -p 127.0.0.1::5432 \
    -v "$secret_dir/pw:/run/secrets/pw:ro,Z" \
    -e POSTGRES_PASSWORD_FILE=/run/secrets/pw \
    -e POSTGRES_DB=bastion_test \
    "$IMAGE" \
    -c fsync=off -c synchronous_commit=off -c full_page_writes=off) \
    || die "Container konnte nicht gestartet werden."

  local waited=0
  until docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres -d bastion_test 2>/dev/null; do
    if ((waited >= READY_TIMEOUT)); then
      docker logs "$container" >&2 2>&1 | tail -n 20 || true
      docker stop "$container" >/dev/null 2>&1 || true
      die "PostgreSQL wurde nicht rechtzeitig bereit."
    fi
    sleep 1
    waited=$((waited + 1))
  done

  # Migrationen einspielen: Die sqlx-Makros pruefen ihre Abfragen beim Kompilieren gegen dieses
  # Schema (P0-11). Die Integrationstests legen sich zusaetzlich eine eigene Datenbank an und
  # fuehren dort den echten Migrator aus.
  local file
  for file in crates/bastioncms-keep/migrations/*.sql; do
    [[ -f "$file" ]] || continue
    if ! { echo "BEGIN;"; cat "$file"; echo "COMMIT;"; } \
      | docker exec -i "$container" psql -q -v ON_ERROR_STOP=1 -U postgres -d bastion_test >/dev/null; then
      docker stop "$container" >/dev/null 2>&1 || true
      die "Migration $file schlug fehl."
    fi
  done

  port=$(docker port "$container" 5432/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -n 1)
  [[ -n "$port" ]] || { docker stop "$container" >/dev/null 2>&1 || true; die "Port nicht ermittelbar."; }

  printf 'export DATABASE_URL=%q\n' "postgres://postgres:$password@127.0.0.1:$port/bastion_test"
  printf 'export BASTION_TEST_DB_CONTAINER=%q\n' "$container"
}

stop() {
  local container=${1:-${BASTION_TEST_DB_CONTAINER:-}}
  [[ -n "$container" ]] || die "Kein Container angegeben."
  docker stop "$container" >/dev/null
}

case "${1:-}" in
  start) start ;;
  stop) stop "${2:-}" ;;
  *) echo "Aufruf: $0 start | stop [container]" >&2; exit 2 ;;
esac
