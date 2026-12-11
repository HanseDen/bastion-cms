#!/usr/bin/env bash
# Fuzzing der Parser und Kodierer (P0-14). Laeuft getrennt von verify.sh, weil cargo-fuzz eine
# Nightly-Toolchain braucht; der Haupt-Workspace bleibt auf der gepinnten Toolchain.
#
#   scripts/fuzz.sh                 alle Ziele je 60 s
#   scripts/fuzz.sh 300 rich_text   ein Ziel 300 s
#
# Die Ziele liegen in fuzz/ (eigener Workspace) und pruefen Orakel, nicht nur "kein Absturz".
# Start-Korpus (fuzz/seeds/<ziel>/) und Woerterbuch (fuzz/dict/<ziel>.dict) sind optional.
# Korpus und Funde liegen unter target/fuzz/ (nicht im Repository). Ein Fund laesst das Skript
# fehlschlagen; nachstellen mit:
#   cargo +nightly fuzz run --fuzz-dir fuzz <ziel> target/fuzz/artifacts/<ziel>/<datei>
# Die Test-Datenbank wird nur zum Bauen gebraucht (sqlx-Makros in keep-read, ueber Gatehouse).
set -euo pipefail
cd "$(dirname "$0")/.."

TARGETS=(plain_text link rich_text template path)
seconds=${1:-60}
[[ "$seconds" =~ ^[0-9]+$ ]] || { echo "FEHLER: Laufzeit in Sekunden erwartet." >&2; exit 2; }
shift || true
if [[ $# -gt 0 ]]; then
  for target in "$@"; do
    [[ " ${TARGETS[*]} " == *" $target "* ]] || { echo "FEHLER: unbekanntes Ziel $target." >&2; exit 2; }
  done
  TARGETS=("$@")
fi

rustup toolchain list | grep -q '^nightly' \
  || { echo "FEHLER: Nightly-Toolchain fehlt (rustup toolchain install nightly)." >&2; exit 1; }
cargo +nightly fuzz --version >/dev/null 2>&1 \
  || { echo "FEHLER: cargo-fuzz fehlt (cargo install --locked cargo-fuzz)." >&2; exit 1; }

eval "$(scripts/test-db.sh start)"
# shellcheck disable=SC2064 # Container-Name bewusst jetzt einsetzen
trap "scripts/test-db.sh stop '$BASTION_TEST_DB_CONTAINER' >/dev/null 2>&1 || true" EXIT

echo "== Orakel-Tests"
(cd fuzz && cargo test --locked -q)

failed=()
for target in "${TARGETS[@]}"; do
  corpus="target/fuzz/corpus/$target"
  artifacts="target/fuzz/artifacts/$target"
  mkdir -p "$corpus" "$artifacts"
  echo "== $target (${seconds} s)"
  # Start-Korpus (nur gelesen) und Woerterbuch aus fuzz/, falls vorhanden
  inputs=("$corpus")
  [[ -d "fuzz/seeds/$target" ]] && inputs+=("fuzz/seeds/$target")
  options=(-max_total_time="$seconds" -artifact_prefix="$artifacts/" -print_final_stats=1)
  [[ -f "fuzz/dict/$target.dict" ]] && options+=(-dict="fuzz/dict/$target.dict")
  if ! cargo +nightly fuzz run --fuzz-dir fuzz "$target" "${inputs[@]}" -- "${options[@]}" \
      >"target/fuzz/$target.log" 2>&1; then
    failed+=("$target")
    grep -E 'panicked|SUMMARY' "target/fuzz/$target.log" | head -n 5 >&2 || true
  fi
  grep -E '^Done' "target/fuzz/$target.log" || true
done

if [[ ${#failed[@]} -gt 0 ]]; then
  echo "FEHLER: Funde in: ${failed[*]} (siehe target/fuzz/)." >&2
  exit 1
fi
echo "Fuzzing ohne Befund."
