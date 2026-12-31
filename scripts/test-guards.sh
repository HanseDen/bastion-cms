#!/usr/bin/env bash
# Testet die Waechter selbst: verbotene Muster muessen erkannt, harmlose Muster durchgelassen werden.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/forbidden-patterns.sh

fail=0
must_block() {
  printf '%s' "$2" | check_rust_text "$1" 2>/dev/null
  if [[ $? -ne 1 ]]; then echo "WAECHTER-FEHLER: nicht erkannt: $1" >&2; fail=1; fi
}
must_pass() {
  printf '%s' "$2" | check_rust_text "$1" 2>/dev/null
  if [[ $? -ne 0 ]]; then echo "WAECHTER-FEHLER: faelschlich blockiert: $1" >&2; fail=1; fi
}

must_block allow-unwrap        '#[allow(clippy::unwrap_used)] fn f() {}'
must_block allow-unsafe        '#[allow(unsafe_code)]'
must_block allow-multi         '#[allow(dead_code, clippy::expect_used)]'
must_block expect-attr         '#[expect(clippy::indexing_slicing)]'
must_block cfg-attr            '#[cfg_attr(test, allow(clippy::panic))]'
must_block crate-allow         '#![allow(dead_code)]'
must_block crate-expect        '#![expect(missing_docs)]'
must_block unsafe-block        'fn f() { unsafe { g() } }'
must_block unsafe-fn           'pub unsafe fn f() {}'
must_block unsafe-impl         'unsafe impl Send for X {}'
must_block unsafe-extern       'unsafe extern "C" { fn g(); }'
must_block ignored-test        '#[test] #[ignore] fn t() {}'

must_pass  doc-mention         '//! unsafe_code is forbidden in this workspace'
must_pass  string-literal      'let s = "unsafe { }";'
must_pass  identifier          'let not_unsafe_fn = 1;'
must_pass  harmless-allow      '#[allow(clippy::too_many_lines)] fn f() {}'
must_pass  method-expect       'let x = y.expect("msg");'

# --- C-Abhaengigkeiten (scripts/c-deps-lib.sh) ---------------------------------------------
source scripts/c-deps-lib.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/pure/src" "$tmp/withc/src"
echo 'fn f() {}' > "$tmp/pure/src/lib.rs"
echo 'int helper(void) { return 0; }' > "$tmp/withc/src/helper.c"
hash=$(sha256sum "$tmp/withc/src/helper.c" | cut -d' ' -f1)

c_case() { # <erwartet: pass|block> <name> <allowlist-inhalt> <crate> <version> <verzeichnis>
  printf '%s\n' "$3" > "$tmp/allow.txt"
  c_dep_check "$4" "$5" "$6" "$tmp/allow.txt" 2>/dev/null
  local rc=$?
  if [[ $1 == pass && $rc -ne 0 ]]; then echo "WAECHTER-FEHLER: faelschlich blockiert: $2" >&2; fail=1; fi
  if [[ $1 == block && $rc -eq 0 ]]; then echo "WAECHTER-FEHLER: nicht erkannt: $2" >&2; fail=1; fi
}

c_case block not-allowlisted    'other-sys'                                   foo-sys 1.0.0 "$tmp/pure"
c_case pass  pure-allowlisted   'foo-sys   # reines Rust'                     foo-sys 1.0.0 "$tmp/pure"
c_case block unpinned-c-file    'foo   # reines Rust'                         foo     1.0.0 "$tmp/withc"
c_case pass  pinned-c-file      "foo version=1.0.0 src/helper.c=sha256:$hash" foo     1.0.0 "$tmp/withc"
c_case block other-version      "foo version=1.0.0 src/helper.c=sha256:$hash" foo     1.0.1 "$tmp/withc"
c_case block wrong-hash         "foo version=1.0.0 src/helper.c=sha256:00"    foo     1.0.0 "$tmp/withc"
c_case block comment-only-match '# foo version=1.0.0'                         foo     1.0.0 "$tmp/pure"
echo 'int more(void);' > "$tmp/withc/src/extra.h"
c_case block extra-c-file       "foo version=1.0.0 src/helper.c=sha256:$hash" foo     1.0.0 "$tmp/withc"

# --- Delivery nur mit freigegebenen Workspace-Crates (scripts/check-delivery-deps.sh) ------
delivery_case() { # <erwartet: pass|block> <name> <paketliste>
  printf '%s\n' "$3" | scripts/check-delivery-deps.sh --stdin >/dev/null 2>&1
  local rc=$?
  if [[ $1 == pass && $rc -ne 0 ]]; then echo "WAECHTER-FEHLER: faelschlich blockiert: $2" >&2; fail=1; fi
  if [[ $1 == block && $rc -eq 0 ]]; then echo "WAECHTER-FEHLER: nicht erkannt: $2" >&2; fail=1; fi
}
delivery_case pass  read-side-only  $'bastioncms-gatehouse v0.0.1\nbastioncms-keep-read v0.0.1'
delivery_case block write-side      $'bastioncms-gatehouse v0.0.1\nbastioncms-keep v0.0.1 (/x)'
delivery_case block cli             $'bastioncms-mason v0.0.1'
delivery_case block new-workspace   $'bastioncms-gatehouse v0.0.1 (/g)\nbastioncms-neu v0.0.1 (/n)'
delivery_case block keep-no-path    $'bastioncms-gatehouse v0.0.1\nbastioncms-keep v0.0.1'
delivery_case block foreign-path    $'bastioncms-gatehouse v0.0.1\nlokal v0.1.0 (/y)'
delivery_case block no-gatehouse    $'bastioncms-keep-read v0.0.1'
delivery_case pass  registry-crate  $'bastioncms-gatehouse v0.0.1\nserde v1.0.0'
delivery_case block empty           ''

# --- SQL nur ueber Makros (scripts/raw-sql-lib.sh) --------------------------------------------
source scripts/raw-sql-lib.sh
sql_case() { # <erwartet: pass|block> <name> <relativer-pfad> <inhalt>
  local root="$tmp/sql-$2"
  mkdir -p "$root/$(dirname "$3")"
  printf '%s\n' "$4" > "$root/$3"
  raw_sql_check "$root" 2>/dev/null
  local rc=$?
  if [[ $1 == pass && $rc -ne 0 ]]; then echo "WAECHTER-FEHLER: faelschlich blockiert: $2" >&2; fail=1; fi
  if [[ $1 == block && $rc -eq 0 ]]; then echo "WAECHTER-FEHLER: nicht erkannt: $2" >&2; fail=1; fi
}
release='const RELEASE_CHECK: &str = "SELECT true";
fn f() { sqlx::raw_sql(RELEASE_CHECK); }'

sql_case pass  macro-only          a/src/lib.rs 'fn f() { sqlx::query!("SELECT 1"); }'
sql_case pass  the-exception       bastioncms-keep-read/src/lib.rs "$release"
sql_case pass  raw-sql-in-tests    a/src/pg_tests.rs 'fn t() { sqlx::raw_sql(AssertSqlSafe(format!("x"))); }'
sql_case pass  raw-sql-in-examples a/examples/m.rs 'fn m() { sqlx::query("x"); }'
sql_case pass  url-method          a/src/lib.rs 'fn f() { url.query().is_none(); }'
sql_case pass  doc-mention         a/src/lib.rs '/// never use `sqlx::raw_sql(` or AssertSqlSafe here'
sql_case block raw-sql-elsewhere   a/src/lib.rs 'fn f() { sqlx::raw_sql("DELETE FROM x"); }'
sql_case block second-raw-sql      bastioncms-keep-read/src/lib.rs "$release
fn g() { sqlx::raw_sql(OTHER); }"
sql_case block other-constant      bastioncms-keep-read/src/lib.rs 'fn f() { sqlx::raw_sql(OTHER); }'
sql_case block computed-constant   bastioncms-keep-read/src/lib.rs 'const RELEASE_CHECK: &str = concat!("a", "b");
fn f() { sqlx::raw_sql(RELEASE_CHECK); }'
sql_case block assert-sql-safe     a/src/lib.rs 'fn f() { let q = sqlx::AssertSqlSafe(s); }'
sql_case block leaked-string       a/src/lib.rs 'fn f() { let q: &str = s.leak(); }'
sql_case block box-leak            a/src/lib.rs 'fn f() { let q = Box::leak(b); }'
sql_case block query-function      a/src/lib.rs 'fn f() { sqlx::query_as(&text); }'
sql_case block imported-query      a/src/lib.rs 'fn f() { query(&text); }'
sql_case block literal-to-executor a/src/lib.rs 'fn f() { conn.execute("DROP TABLE x"); }'
sql_case block raw-literal-fetch   a/src/lib.rs 'fn f() { conn.fetch_one(r#"SELECT 1"#); }'
sql_case block inline-test-module  a/src/lib.rs '#[cfg(test)] mod t { fn f() { sqlx::raw_sql("x"); } }'

if [[ $fail -ne 0 ]]; then exit 1; fi
echo "OK: Waechter erkennen alle Testfaelle korrekt."
