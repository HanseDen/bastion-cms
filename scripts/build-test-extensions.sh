#!/usr/bin/env bash
# Baut die Test-Extensions (P0-09) als WebAssembly-Komponenten nach target/test-extensions/.
#
# Jede Extension liegt in test-extensions/<name>/ (eigener Cargo-Workspace test-extensions/,
# nicht Teil des Haupt-Workspaces) und nennt ihr Ziel in der Datei build-target:
#   wasm32-unknown-unknown  no_std-Gast ohne WASI-Importe; wasm-tools macht daraus die Komponente
#   wasm32-wasip2           Gast mit std; rustc erzeugt die Komponente direkt (importiert WASI)
#
# Die .wasm-Dateien werden nicht committet; die Tests von Casemate lesen sie aus
# $BASTION_TEST_EXTENSIONS und schlagen fehl, wenn sie fehlen.
set -euo pipefail
cd "$(dirname "$0")/.."

out=target/test-extensions
manifest=test-extensions/Cargo.toml

if [[ ! -f "$manifest" ]]; then
  echo "Hinweis: keine Test-Extensions vorhanden ($manifest fehlt)."
  exit 0
fi
command -v wasm-tools >/dev/null 2>&1 \
  || { echo "FEHLER: wasm-tools fehlt (cargo install --locked wasm-tools)." >&2; exit 1; }

locked=()
if [[ -f test-extensions/Cargo.lock ]]; then
  locked=(--locked)
else
  echo "Hinweis: test-extensions/Cargo.lock fehlt und wird erzeugt (bitte committen)."
fi

mkdir -p "$out"
count=0
for dir in test-extensions/*/; do
  [[ -f "$dir/Cargo.toml" && -f "$dir/build-target" ]] || continue
  name=$(basename "$dir")
  target=$(tr -d '[:space:]' < "$dir/build-target")
  crate_file=${name//-/_}.wasm
  case "$target" in
    wasm32-unknown-unknown | wasm32-wasip2) ;;
    *) echo "FEHLER: $name: unbekanntes Ziel '$target' in build-target." >&2; exit 1 ;;
  esac
  cargo build --manifest-path "$manifest" ${locked[@]+"${locked[@]}"} -p "$name" --release --target "$target"
  built=test-extensions/target/$target/release/$crate_file
  if [[ "$target" == wasm32-unknown-unknown ]]; then
    wasm-tools component new "$built" -o "$out/$name.wasm"
    # Das Core-Modul selbst (keine Komponente) fuer den Negativtest "Modul statt Komponente".
    cp "$built" "$out/$name.core.wasm"
  else
    cp "$built" "$out/$name.wasm"
  fi
  wasm-tools validate --features component-model "$out/$name.wasm"
  count=$((count + 1))
done
echo "OK: $count Test-Extension(s) gebaut nach $out/."
