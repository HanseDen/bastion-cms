#!/usr/bin/env bash
# Gemeinsame Pruefung fuer check-no-c-deps.sh und test-guards.sh.
#
# Format von c-deps-allowlist.txt (eine Zeile pro Crate):
#   <crate>                                      # reines Rust, darf KEINE C-Quelldatei enthalten
#   <crate> version=<v> <pfad>=sha256:<hash> ... # genau diese C-Dateien in genau dieser Version
# Alles ab '#' ist Begruendung.
#
# c_dep_check <name> <version> <paketverzeichnis> <allowlist-datei>
#   Exit 0: erlaubt. Exit 1: nicht erlaubt (Grund auf stderr).

c_source_files() {
  # Alle Dateien, aus denen ein Build-Skript C/C++/Assembler bauen koennte.
  (cd "$1" && find . -type f \( -name '*.c' -o -name '*.h' -o -name '*.cc' -o -name '*.cpp' \
      -o -name '*.cxx' -o -name '*.hpp' -o -name '*.S' -o -name '*.s' -o -name '*.asm' \) \
      -print | sed 's|^\./||' | LC_ALL=C sort)
}

c_dep_check() {
  local name=$1 version=$2 dir=$3 allowlist=$4
  local line
  line=$(sed 's/#.*//' "$allowlist" | awk -v n="$name" '$1 == n { $1 = ""; print; found = 1 } END { exit !found }') || {
    echo "  - $name $version: nicht in c-deps-allowlist.txt" >&2
    return 1
  }

  local pinned_version="" pins=() token
  for token in $line; do
    case "$token" in
      version=*) pinned_version=${token#version=} ;;
      *=sha256:*) pins+=("$token") ;;
      *) echo "  - $name: unbekannter Eintrag in der Allowlist: $token" >&2; return 1 ;;
    esac
  done

  if [[ -n "$pinned_version" && "$pinned_version" != "$version" ]]; then
    echo "  - $name: Version $version, freigegeben ist $pinned_version (C-Dateien neu pruefen)" >&2
    return 1
  fi

  local actual expected file
  actual=$(c_source_files "$dir" | while IFS= read -r file; do
    printf '%s=sha256:%s\n' "$file" "$(sha256sum "$dir/$file" | cut -d' ' -f1)"
  done)
  expected=$(if ((${#pins[@]})); then printf '%s\n' "${pins[@]}" | LC_ALL=C sort; fi)

  if [[ "$actual" != "$expected" ]]; then
    echo "  - $name $version: C-Quelldateien weichen von der Freigabe ab" >&2
    echo "    erwartet: ${expected:-keine}" >&2
    echo "    gefunden: ${actual:-keine}" >&2
    return 1
  fi
  return 0
}
