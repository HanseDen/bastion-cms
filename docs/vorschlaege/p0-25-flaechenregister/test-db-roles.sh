#!/usr/bin/env bash
# ENTWURF (P0-25), zieht mit db-roles.sql nach scripts/ um (dann test-surface-db-roles.sh).
# Gegenproben fuer db-roles.sql: Jede Lockerung muss im Register als eigene Zeile erscheinen.
# Jede Probe laeuft in einer Transaktion mit ROLLBACK in einer eigenen Wegwerf-Datenbank
# (scripts/test-db.sh, alle Migrationen eingespielt). Kein Netz ausser dem lokalen Container.
#
# Befund vor diesem Test: Rechte an PUBLIC (Grantee-OID 0) fielen durch den JOIN auf die
# bastion_*-Rollen heraus, und eine ACL von NULL (Standardrechte, z. B. EXECUTE fuer PUBLIC auf
# jede neue Funktion) lieferte keine Zeile. Den Entzug von TEMP (Migration 0008) sah das
# Register daher nicht, und eine spaeter vergebene Lockerung an PUBLIC haette es nicht gesehen.
set -euo pipefail
cd "$(dirname "$0")/../../.."   # im Entwurf; unter scripts/: "$(dirname "$0")/.."

sql=${SURFACE_SQL:-docs/vorschlaege/p0-25-flaechenregister/db-roles.sql}
eval "$(scripts/test-db.sh start)"
trap 'scripts/test-db.sh stop "$BASTION_TEST_DB_CONTAINER" >/dev/null 2>&1 || true' EXIT

# roles_after <sql>: Register-Zeilen nach <sql>, alles in einer Transaktion mit ROLLBACK.
roles_after() {
  { printf 'BEGIN;\n%s\n' "$1"; cat "$sql"; printf 'ROLLBACK;\n'; } \
    | docker exec -i "$BASTION_TEST_DB_CONTAINER" psql -q -At -v ON_ERROR_STOP=1 -U postgres \
        -d bastion_test
}

fail=0
baseline=$(roles_after '')
[[ -n "$baseline" ]] || { echo "FEHLER: leeres Register ohne Lockerung." >&2; exit 1; }

# probe <name> <lockerung> <erwartete zeile>
probe() {
  local name=$1 loosen=$2 expected=$3 after
  if grep -qxF "$expected" <<<"$baseline"; then
    echo "FEHLER [$name]: '$expected' steht schon ohne Lockerung im Register." >&2
    fail=1
    return
  fi
  after=$(roles_after "$loosen")
  if grep -qxF "$expected" <<<"$after"; then
    echo "ok   [$name]"
  else
    echo "FEHLER [$name]: '$expected' fehlt nach: $loosen" >&2
    fail=1
  fi
}

probe temp-to-public    'GRANT TEMP ON DATABASE bastion_test TO PUBLIC;' \
                        'database PUBLIC TEMPORARY'
probe database-null-acl 'UPDATE pg_database SET datacl = NULL WHERE datname = current_database();' \
                        'database PUBLIC TEMPORARY'
probe schema-to-public  'GRANT USAGE ON SCHEMA bastion TO PUBLIC;' \
                        'schema PUBLIC bastion USAGE'
probe public-create     'GRANT CREATE ON SCHEMA public TO PUBLIC;' \
                        'schema PUBLIC public CREATE'
probe execute-to-public 'GRANT EXECUTE ON FUNCTION bastion.current_site() TO PUBLIC;' \
                        'routine PUBLIC bastion.current_site EXECUTE'
probe function-null-acl "CREATE FUNCTION bastion.probe() RETURNS int LANGUAGE sql AS 'SELECT 1';" \
                        'routine PUBLIC bastion.probe EXECUTE'
probe table-to-public   'GRANT SELECT ON bastion.audit TO PUBLIC;' \
                        'table PUBLIC bastion.audit SELECT'
probe column-to-public  'GRANT UPDATE (action) ON bastion.audit TO PUBLIC;' \
                        'column PUBLIC bastion.audit.action UPDATE'
probe view-to-public    'CREATE VIEW bastion.probe_view AS SELECT 1 AS one; GRANT SELECT ON bastion.probe_view TO PUBLIC;' \
                        'table PUBLIC bastion.probe_view SELECT'

# Systemkataloge (pg_catalog, information_schema) sind bewusst nicht im Register: PUBLIC darf
# dort von Haus aus lesen, das ist keine Flaeche der Anwendung.
if grep -qE '^(schema|routine|table|column) PUBLIC (pg_catalog|information_schema)\.?' <<<"$baseline"; then
  echo "FEHLER [system-catalogs]: Systemkataloge im Register." >&2
  fail=1
else
  echo "ok   [system-catalogs]"
fi

[[ $fail -eq 0 ]] && echo "OK: db-roles.sql zeigt jede Lockerung an PUBLIC."
exit "$fail"
