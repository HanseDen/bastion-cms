# Gemeinsame Pruefung "SQL nur ueber die sqlx-Makros" (Invariante I7), per "source" eingebunden.
# raw_sql_check <crates-verzeichnis> meldet Verstoesse auf stderr; Rueckgabe 0 = sauber, 1 = Verstoss.
#
# Geprueft wird Nicht-Test-Code: alle *.rs unter <dir> ausser tests.rs, *_tests.rs und den
# Verzeichnissen tests/, examples/, benches/. Zeilen, die mit // beginnen (Kommentare, Doku),
# zaehlen nicht. Inline-Testmodule (#[cfg(test)]) in normalen Dateien zaehlen mit (fail closed).
#
# Einzige erlaubte Ausnahme: sqlx::raw_sql(RELEASE_CHECK) in bastioncms-keep-read/src/lib.rs, und
# RELEASE_CHECK muss dort als String-Literal definiert sein (Entscheidung P0-15, 2026-12-17).

RAW_SQL_EXCEPTION_FILE="bastioncms-keep-read/src/lib.rs"

raw_sql_check() {
  local dir="$1"
  local status=0 file rel code hits

  report() { # <datei> <grund> <treffer>
    printf 'FEHLER in %s: %s\n%s\n' "$1" "$2" "$(printf '%s\n' "$3" | head -3 | cut -c1-160)" >&2
    status=1
  }

  while IFS= read -r -d '' file; do
    rel="${file#"$dir"/}"
    # Code ohne Kommentarzeilen, mit Zeilennummern
    code=$(grep -nvE '^[[:space:]]*//' "$file" || true)

    hits=$(printf '%s\n' "$code" | grep -E 'raw_sql[[:space:]]*\(' || true)
    if [[ -n "$hits" ]]; then
      if [[ "$rel" != "$RAW_SQL_EXCEPTION_FILE" ]]; then
        report "$rel" "sqlx::raw_sql ausserhalb der freigegebenen Stelle (I7)" "$hits"
      else
        local others
        others=$(printf '%s\n' "$hits" | grep -vE 'sqlx::raw_sql\(RELEASE_CHECK\)' || true)
        if [[ -n "$others" || $(printf '%s\n' "$hits" | wc -l) -ne 1 ]]; then
          report "$rel" "nur genau ein sqlx::raw_sql(RELEASE_CHECK) ist freigegeben (I7)" "$hits"
        fi
      fi
    fi

    hits=$(printf '%s\n' "$code" | grep -E 'AssertSqlSafe' || true)
    [[ -n "$hits" ]] && report "$rel" "AssertSqlSafe im Nicht-Test-Code (I7)" "$hits"

    hits=$(printf '%s\n' "$code" | grep -E '(\.|::)leak[[:space:]]*\(' || true)
    [[ -n "$hits" ]] && report "$rel" "leak() erzeugt &'static str zur Laufzeit (I7)" "$hits"

    hits=$(printf '%s\n' "$code" | grep -E '(^|[^a-z_!.])(query|query_as|query_scalar|query_with|query_as_with|query_scalar_with)[[:space:]]*\(' || true)
    [[ -n "$hits" ]] && report "$rel" "sqlx-Abfrage als Funktion statt Makro (I7)" "$hits"

    hits=$(printf '%s\n' "$code" | grep -E '\.(execute|execute_many|fetch|fetch_all|fetch_one|fetch_optional|fetch_many)[[:space:]]*\([[:space:]]*(r#*)?"' || true)
    [[ -n "$hits" ]] && report "$rel" "SQL-Text direkt an einen Executor (I7)" "$hits"
  done < <(find "$dir" -name '*.rs' -not -path '*/target/*' -not -path '*/tests/*' \
             -not -path '*/examples/*' -not -path '*/benches/*' \
             -not -name 'tests.rs' -not -name '*_tests.rs' -print0)

  # Die Ausnahme setzt ein Literal voraus; fehlt die Datei, ist nichts freigegeben.
  local exception="$dir/$RAW_SQL_EXCEPTION_FILE"
  if [[ -f "$exception" ]] && grep -qE 'raw_sql\(RELEASE_CHECK\)' "$exception"; then
    if [[ $(grep -cE '^const RELEASE_CHECK: &str = "' "$exception") -ne 1 ]]; then
      report "$RAW_SQL_EXCEPTION_FILE" "RELEASE_CHECK muss genau einmal als String-Literal definiert sein (I7)" \
        "$(grep -n 'RELEASE_CHECK' "$exception")"
    fi
  fi
  return $status
}
