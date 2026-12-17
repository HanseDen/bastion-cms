#!/usr/bin/env bash
# Lokale Entwicklungsumgebung (P0-16) aus deploy/compose.yaml:
#
#   scripts/dev-env.sh up     PostgreSQL und Valkey starten, migrieren, Rollen-Logins setzen,
#                             Demo-Site anlegen, Gatehouse-Konfiguration schreiben
#   scripts/dev-env.sh down   Container beenden (Daten bleiben im Volume)
#
# Alles liegt unter target/dev-env/ (Verzeichnis 0700, nicht im Repository): zufaellige
# Passwoerter, URL-Dateien je Rolle, gatehouse.json. Danach:
#   cargo run -p bastioncms-gatehouse -- target/dev-env/gatehouse.json
#   curl -H 'Host: demo.localhost' http://127.0.0.1:8080/
set -euo pipefail
cd "$(dirname "$0")/.."

compose=(docker compose -f deploy/compose.yaml)
dir=target/dev-env
port=55432

die() { echo "FEHLER: $*" >&2; exit 1; }

random_hex() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# Datei mit Inhalt, nie fuer einen Moment fuer andere lesbar (Verzeichnis 0700).
write_file() {
  local path=$1 content=$2
  ( umask 077 && printf '%s' "$content" >"$path" )
}

# Secret-Dateien fuer die Container: Die Benutzer im Container (postgres, 65532) muessen sie
# lesen; geschuetzt sind sie auf dem Host durch das Verzeichnis (0700).
write_container_secret() {
  write_file "$1" "$2"
  chmod 0644 "$1"
}

psql_admin() { "${compose[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -q -U postgres -d bastion; }

up() {
  command -v docker >/dev/null 2>&1 || die "docker fehlt."
  mkdir -p "$dir"
  chmod 0700 "$dir"
  [[ -f "$dir/postgres-admin" ]] || write_container_secret "$dir/postgres-admin" "$(random_hex)"
  [[ -f "$dir/valkey" ]] || write_container_secret "$dir/valkey" "$(random_hex)"

  "${compose[@]}" up -d --wait

  local admin_password
  admin_password=$(cat "$dir/postgres-admin")
  write_file "$dir/admin-url" "postgres://postgres:$admin_password@127.0.0.1:$port/bastion"

  echo "== Migration"
  # Die Migration verweigert Rollen, die sich schon anmelden koennen; bei einem erneuten
  # Aufruf sind alle Migrationen bereits angewandt und die Pruefung laeuft nicht mehr.
  cargo run -q -p bastioncms-mason -- migrate "$dir/admin-url"

  echo "== Rollen-Logins"
  local role password
  for role in bastion_setup bastion_backend bastion_delivery; do
    if [[ ! -f "$dir/$role-url" ]]; then
      password=$(random_hex)
      # Hex-Passwort, per Variable an psql (nicht in der Kommandozeile)
      printf "\\\\set pw '%s'\nALTER ROLE %s LOGIN PASSWORD :'pw';\n" "$password" "$role" | psql_admin
      write_file "$dir/$role-url" "postgres://$role:$password@127.0.0.1:$port/bastion"
    fi
  done

  echo "== Demo-Site"
  local operator=4611686018427387904 # erster Service-Principal (PrincipalId::FIRST_SERVICE)
  if cargo run -q -p bastioncms-mason -- create-site "$dir/bastion_setup-url" "$operator" 1 1; then
    write_file "$dir/start.json" \
      '{"title":"Willkommen bei BastionCMS","slug":"start","teaser":"Demo-Site der lokalen Umgebung.","link":null,"layout":"standard"}'
    cargo run -q -p bastioncms-mason -- save-page "$dir/bastion_backend-url" "$operator" 1 1 new "$dir/start.json"
  else
    echo "(Site 1 besteht schon)"
  fi

  write_file "$dir/gatehouse.json" "$(cat <<JSON
{
  "listen": "127.0.0.1:8080",
  "health_listen": "127.0.0.1:8081",
  "database_url_file": "$PWD/$dir/bastion_delivery-url",
  "theme_dir": "$PWD/deploy/theme",
  "hosts": { "demo.localhost": 1 }
}
JSON
)"
  echo "Bereit. Gatehouse: cargo run -p bastioncms-gatehouse -- $dir/gatehouse.json"
}

down() {
  "${compose[@]}" down
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) die "Aufruf: scripts/dev-env.sh up|down" ;;
esac
