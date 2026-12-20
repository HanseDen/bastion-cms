#!/usr/bin/env bash
# ENTWURF (P0-25) fuer scripts/check-surface.sh: vergleicht die Angriffsflaeche jedes Binarys mit
# dem Register unter surface/. Jede Abweichung bricht ab: ein Zuwachs muss bewusst im Register
# eingetragen werden (Review im Pull Request), ein Wegfall ebenfalls, damit das Register stimmt.
#
#   check-surface.sh                 prueft alles (Datenbank: eigene Wegwerf-Datenbank)
#   check-surface.sh --update        schreibt den Ist-Stand ins Register (nur durch den Menschen)
#   check-surface.sh --self-test     prueft die Waechterfunktionen selbst (fuer test-guards.sh)
#
# Umgebung: SURFACE_DIR (Standard surface), SURFACE_SQL (Standard: db-roles.sql daneben).
set -euo pipefail
cd "$(dirname "$0")/../../.."   # im Entwurf; als scripts/check-surface.sh: "$(dirname "$0")/.."

SURFACE_DIR=${SURFACE_DIR:-surface}
SURFACE_SQL=${SURFACE_SQL:-docs/vorschlaege/p0-25-flaechenregister/db-roles.sql}
BINARIES=(bastioncms-gatehouse bastioncms-mason)
WIT=crates/bastioncms-casemate/wit/hook-extension.wit

# --- Extraktion (jede Funktion schreibt sortierte Zeilen nach stdout) ---------------------------

host() { rustc -vV | sed -n 's/^host: //p'; }

# Fremde Crates des Binarys (normale und Build-Kanten, Host-Ziel), nur Namen.
crates_of() {
  cargo tree -p "$1" --locked --target "$(host)" -e normal,build --prefix none --format '{p}' \
    | grep -v '(/' | awk '{print $1}' | LC_ALL=C sort -u
}

# Workspace-Crates, von denen das Binary abhaengt (Freigabeliste statt Sperrliste).
workspace_crates_of() {
  cargo tree -p "$1" --locked --target "$(host)" -e normal,build --prefix none --format '{p}' \
    | grep '(/' | awk '{print $1}' | LC_ALL=C sort -u
}

# Crates mit Build-Skript bzw. Proc-Makros im Graphen des Binarys.
kind_of() { # <binary> <custom-build|proc-macro>
  LC_ALL=C comm -12 \
    <(cargo metadata --format-version 1 --locked \
        | jq -r --arg k "$2" '.packages[] | select(any(.targets[]; any(.kind[]; . == $k))) | .name' \
        | LC_ALL=C sort -u) \
    <(cargo tree -p "$1" --locked --target "$(host)" -e normal,build --prefix none --format '{p}' \
        | awk '{print $1}' | LC_ALL=C sort -u)
}

# Routen aus Rust-Quelltext (stdin): "route <fn> <pfad> <methode>", "fallback <fn> <handler>".
# Alles, was der Waechter nicht sicher lesen kann (nest, merge, route_service, Pfad aus
# einer Variablen), wird als "unbekannt" ausgegeben und laesst die Pruefung scheitern.
routes_from_text() {
  awk '
    /fn [a-zA-Z_][a-zA-Z0-9_]*/ { match($0, /fn [a-zA-Z_][a-zA-Z0-9_]*/); fn = substr($0, RSTART + 3, RLENGTH - 3) }
    /\.route\("/ {
      line = $0; sub(/.*\.route\("/, "", line); path = line; sub(/".*/, "", path)
      method = line; sub(/^[^"]*", */, "", method); sub(/\(.*/, "", method)
      print "route " fn " " path " " method; next
    }
    /\.route\(/                       { print "unbekannt " fn " route ohne Literal"; next }
    /\.fallback\(/ { h = $0; sub(/.*\.fallback\(/, "", h); sub(/::<.*/, "", h); sub(/[^a-zA-Z0-9_:].*/, "", h); print "fallback " fn " " h; next }
    /\.(nest|nest_service|merge|route_service|fallback_service)\(/ { print "unbekannt " fn " " $0 }
  ' | LC_ALL=C sort -u
}

# Rust-Quellen eines Crates ohne Tests (tests.rs, *_tests.rs, tests/).
sources_of() {
  local dir
  dir=$(cargo metadata --format-version 1 --locked --no-deps \
    | jq -r --arg n "$1" '.packages[] | select(.name == $n) | .manifest_path' | xargs dirname)
  find "$dir/src" -name '*.rs' ! -name 'tests.rs' ! -name '*_tests.rs' -print0 | LC_ALL=C sort -z \
    | xargs -0 cat
}

# Ein Binary ohne Routen (CLI) steht als "keine" im Register, damit ein leerer Ist-Stand
# weiterhin als kaputte Extraktion gilt.
routes_of() {
  local found
  found=$(sources_of "$1" | routes_from_text)
  if [[ -n "$found" ]]; then printf '%s\n' "$found"; else echo keine; fi
}

# Host-Funktionen aus WIT (stdin): "import <interface> <funktion>" und "export <funktion>".
wit_from_text() {
  awk '
    { sub(/\/\/.*/, "") }
    /^[ \t]*interface [a-zA-Z0-9-]+[ \t]*\{/ { iface = $2; inside = 1; next }
    inside && /^[ \t]*\}/ { inside = 0; next }
    inside && /: *func\(/ { name = $1; sub(/:$/, "", name); funcs[iface] = funcs[iface] " " name; next }
    /^[ \t]*import [a-zA-Z0-9-]+;/ { i = $2; sub(/;$/, "", i); imports[i] = 1; next }
    /^[ \t]*import [a-zA-Z0-9-]+: *func/ { n = $2; sub(/:$/, "", n); print "import world " n; next }
    /^[ \t]*export [a-zA-Z0-9-]+: *func/ { n = $2; sub(/:$/, "", n); print "export " n; next }
    /^[ \t]*(import|export) / && !/;$/ && !/func/ { print "unbekannt " $0 }
    END {
      for (i in imports) {
        if (!(i in funcs)) { print "unbekannt import " i " ohne Interface"; continue }
        n = split(funcs[i], f, " "); for (k = 1; k <= n; k++) print "import " i " " f[k]
      }
    }
  ' | LC_ALL=C sort -u
}

# Rechte nach den Migrationen in einer frischen Datenbank: eigener Container
# (scripts/test-db.sh spielt alle Migrationen ein), damit Login-Rechte und Reste frueherer
# Testlaeufe oder ein Container von vor der letzten Migration das Ergebnis nicht veraendern.
db_roles() (
  set -euo pipefail
  eval "$(scripts/test-db.sh start)"
  trap 'scripts/test-db.sh stop "$BASTION_TEST_DB_CONTAINER" >/dev/null 2>&1 || true' EXIT
  docker exec -i "$BASTION_TEST_DB_CONTAINER" psql -q -At -v ON_ERROR_STOP=1 -U postgres \
    -d bastion_test <"$SURFACE_SQL"
)

# --- Vergleich -----------------------------------------------------------------------------------

# surface_compare <name> <registerdatei>; Ist-Stand auf stdin. Leerer Ist-Stand = Fehler
# (fail closed: eine kaputte Extraktion darf nicht als "nichts da" durchgehen).
surface_compare() {
  local name=$1 register=$2 actual expected
  actual=$(LC_ALL=C sort -u)
  if [[ -z "$actual" ]]; then echo "  - $name: Ist-Stand leer (Extraktion fehlgeschlagen?)" >&2; return 1; fi
  if grep -q '^unbekannt ' <<<"$actual"; then
    echo "  - $name: nicht pruefbare Eintraege:" >&2; grep '^unbekannt ' <<<"$actual" | sed 's/^/      /' >&2
    return 1
  fi
  if [[ ! -f "$register" ]]; then echo "  - $name: Register $register fehlt" >&2; return 1; fi
  expected=$(sed 's/#.*//; s/[[:space:]]*$//; /^$/d' "$register" | LC_ALL=C sort -u)
  local added removed
  added=$(LC_ALL=C comm -13 <(printf '%s\n' "$expected") <(printf '%s\n' "$actual"))
  removed=$(LC_ALL=C comm -23 <(printf '%s\n' "$expected") <(printf '%s\n' "$actual"))
  [[ -z "$added$removed" ]] && return 0
  [[ -n "$added" ]] && { echo "  - $name: neu, nicht im Register:" >&2; sed 's/^/      + /' <<<"$added" >&2; }
  [[ -n "$removed" ]] && { echo "  - $name: im Register, aber weggefallen:" >&2; sed 's/^/      - /' <<<"$removed" >&2; }
  return 1
}

checks() { # gibt "<registerdatei> <befehl...>" je Pruefung aus
  local b short
  for b in "${BINARIES[@]}"; do
    short=${b#bastioncms-}
    echo "$SURFACE_DIR/$short/crates.txt crates_of $b"
    echo "$SURFACE_DIR/$short/workspace-crates.txt workspace_crates_of $b"
    echo "$SURFACE_DIR/$short/build-scripts.txt kind_of $b custom-build"
    echo "$SURFACE_DIR/$short/proc-macros.txt kind_of $b proc-macro"
    echo "$SURFACE_DIR/$short/routes.txt routes_of $b"
  done
  echo "$SURFACE_DIR/extension-host.txt wit_of"
  echo "$SURFACE_DIR/db-roles.txt db_roles"
  return 0
}
wit_of() { wit_from_text <"$WIT"; }

# --- Selbsttest (Faelle fuer test-guards.sh) -----------------------------------------------------

self_test() {
  local fail=0 tmp
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' RETURN
  printf 'a\nb # Begruendung\n\n' >"$tmp/reg"
  case_() { # <pass|block> <name> <register> <ist>
    local rc=0
    printf '%s' "$4" | surface_compare "$2" "$3" 2>/dev/null || rc=$?
    if [[ $1 == pass && $rc -ne 0 ]] || [[ $1 == block && $rc -eq 0 ]]; then
      echo "WAECHTER-FEHLER: surface $2 (erwartet $1)" >&2; fail=1
    fi
  }
  case_ pass  gleich            "$tmp/reg" $'a\nb'
  case_ pass  andere-reihenfolge "$tmp/reg" $'b\na\na'
  case_ block zuwachs           "$tmp/reg" $'a\nb\nc'
  case_ block wegfall           "$tmp/reg" $'a'
  case_ block leer              "$tmp/reg" ''
  case_ block unbekannt         "$tmp/reg" $'a\nb\nunbekannt x'
  case_ block register-fehlt    "$tmp/nicht-da" $'a'

  local got
  got=$(printf '%s\n' 'fn router() {' '  Router::new()' '    .route("/x", get(h))' '    .fallback(deliver::<S>)' \
    'fn admin() {' '    .nest("/a", other)' | routes_from_text)
  grep -qx 'route router /x get' <<<"$got" || { echo "WAECHTER-FEHLER: route nicht erkannt" >&2; fail=1; }
  grep -qx 'fallback router deliver' <<<"$got" || { echo "WAECHTER-FEHLER: fallback nicht erkannt" >&2; fail=1; }
  grep -q '^unbekannt admin' <<<"$got" || { echo "WAECHTER-FEHLER: nest nicht als unbekannt gemeldet" >&2; fail=1; }
  got=$(printf '%s\n' '  .route(PATH, get(h))' | routes_from_text)
  grep -q '^unbekannt' <<<"$got" || { echo "WAECHTER-FEHLER: Pfad aus Variable nicht gemeldet" >&2; fail=1; }

  got=$(printf '%s\n' 'interface outcome {' '  add-patch: func(field: string);' '  // drop: func();' '}' \
    'world w {' '  import outcome;' '  import log: func(m: string);' '  export run: func() -> u32;' '}' | wit_from_text)
  [[ "$got" == $'export run\nimport outcome add-patch\nimport world log' ]] \
    || { echo "WAECHTER-FEHLER: WIT falsch gelesen: $got" >&2; fail=1; }
  got=$(printf '%s\n' 'world w {' '  import missing;' '}' | wit_from_text)
  grep -q '^unbekannt' <<<"$got" || { echo "WAECHTER-FEHLER: Import ohne Interface nicht gemeldet" >&2; fail=1; }

  [[ $fail -eq 0 ]] && echo "OK: Waechter des Flaechenregisters arbeiten."
  return $fail
}

# --- Ablauf --------------------------------------------------------------------------------------

case "${1:-}" in
  --self-test) self_test; exit $? ;;
  --update)
    while read -r register cmd; do
      mkdir -p "$(dirname "$register")"
      { echo "# Flaechenregister (P0-25): Ist-Stand, jeder Zuwachs braucht Review. Erzeugt mit --update."
        # shellcheck disable=SC2086
        $cmd </dev/null; } >"$register"
      echo "geschrieben: $register"
    done < <(checks)
    exit 0 ;;
  '') ;;
  *) echo "Aufruf: $0 [--update|--self-test]" >&2; exit 2 ;;
esac

status=0
while read -r register cmd; do
  # shellcheck disable=SC2086
  # Scheitert die Extraktion (cargo, psql), scheitert die Pruefung (pipefail), auch bei Ausgabe.
  $cmd </dev/null | surface_compare "${register#"$SURFACE_DIR"/}" "$register" || status=1
done < <(checks)
[[ $status -eq 0 ]] && echo "OK: Angriffsflaeche entspricht dem Register."
exit $status
