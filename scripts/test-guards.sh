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

if [[ $fail -ne 0 ]]; then exit 1; fi
echo "OK: Waechter erkennen alle Testfaelle korrekt."
