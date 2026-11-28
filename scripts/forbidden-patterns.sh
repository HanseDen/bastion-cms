# Gemeinsame Definition der verbotenen Muster (wird per "source" eingebunden).
# check_rust_text <label> liest Rust-Quelltext von stdin und meldet Verstoesse auf stderr.
# Rueckgabe: 0 = sauber, 1 = Verstoss, 2 = ungueltiges Muster (fail closed).

FORBIDDEN_PATTERNS=(
  '(allow|expect)\([^)]*(unsafe_code|clippy::(unwrap_used|expect_used|panic|todo|unimplemented|indexing_slicing|string_slice|dbg_macro|print_stdout|print_stderr|mem_forget|exit))'
  '#!\[(allow|expect)\('
  '(^|[^a-z_"])unsafe[[:space:]]*(\{|fn|impl|trait|extern)'
  '#\[ignore'
)

FORBIDDEN_REASONS=(
  "Sicherheitsrelevanter Lint per #[allow]/#[expect] abgeschwaecht (CLAUDE.md: Lints nicht abschwaechen)"
  "Crate-weites #![allow(...)] bzw. #![expect(...)] ist nicht erlaubt"
  "unsafe-Code ist verboten (Invariante I10)"
  "Tests duerfen nicht mit #[ignore] abgeschaltet werden"
)

check_rust_text() {
  local label="$1"
  local text
  text=$(cat)
  local result=0
  local i rc lines
  for i in "${!FORBIDDEN_PATTERNS[@]}"; do
    rc=0
    lines=$(printf '%s\n' "$text" | grep -nE -- "${FORBIDDEN_PATTERNS[$i]}" 2>&1) || rc=$?
    if [[ $rc -eq 0 ]]; then
      printf 'FEHLER in %s: %s\n%s\n' "$label" "${FORBIDDEN_REASONS[$i]}" \
        "$(printf '%s\n' "$lines" | head -3 | cut -c1-160)" >&2
      result=1
    elif [[ $rc -ge 2 ]]; then
      printf 'FEHLER: ungueltiges Muster Nr. %s in scripts/forbidden-patterns.sh: %s\n' "$i" "$lines" >&2
      return 2
    fi
  done
  return $result
}
