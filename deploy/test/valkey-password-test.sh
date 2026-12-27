#!/usr/bin/env bash
# Startbefehl von Valkey (Chart und Compose): Das Passwort geht nur ueber stdin an valkey-server,
# und nur ein Passwort aus Buchstaben und Ziffern wird angenommen; ein Zeilenumbruch darf keine
# weitere Direktive erzeugen (Review P0-28, L2). Ohne Container: valkey-server ist ein Stub, der
# seine Argumente und die Konfiguration von stdin aufschreibt.
set -euo pipefail
cd "$(dirname "$0")/../.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/valkey-server" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >"$STUB_OUT.args"
cat >"$STUB_OUT.config"
STUB
chmod +x "$work/bin/valkey-server"

python3 -I - "$work" <<'PY'
import json, subprocess, sys
work = sys.argv[1]
chart = subprocess.run(["helm", "template", "x", "deploy/helm/bastioncms", "--set", "valkey.enabled=true"],
                       check=True, capture_output=True, text=True).stdout
line = next(l for l in chart.splitlines() if "valkey-server" in l and "command:" in l)
command = json.loads(line.split("command:", 1)[1])[2]
open(f"{work}/chart.sh", "w").write(command.replace("/secrets/valkey/password", f"{work}/secret"))
compose = open("deploy/compose.yaml").read()
line = next(l for l in compose.splitlines() if "valkey-server" in l and "entrypoint:" in l)
command = json.loads(line.split("entrypoint:", 1)[1])[2].replace("$$", "$")
open(f"{work}/compose.sh", "w").write(command.replace("/run/secrets/valkey", f"{work}/secret"))
PY

failures=0
for variant in chart compose; do
  # gueltig: Konfiguration genau eine Zeile, Passwort nicht in den Argumenten
  printf 'abc123DEF' >"$work/secret"
  if PATH="$work/bin:$PATH" STUB_OUT="$work/out" sh "$work/$variant.sh" \
    && [[ "$(cat "$work/out.config")" == "requirepass abc123DEF" ]] \
    && ! grep -q abc123DEF "$work/out.args"; then
    echo "OK: $variant: gueltiges Passwort nur ueber stdin"
  else
    echo "FEHLER: $variant: gueltiges Passwort" >&2; failures=$((failures + 1))
  fi
  for bad in $'abc\nenable-debug-command yes' $'abc\nuser default on nopass ~* +@all' 'a b' "a'b" '' 'abc;x'; do
    printf '%s' "$bad" >"$work/secret"
    rm -f "$work/out.config" "$work/out.args"
    if PATH="$work/bin:$PATH" STUB_OUT="$work/out" sh "$work/$variant.sh" 2>/dev/null \
      || [[ -e "$work/out.config" ]]; then
      echo "FEHLER: $variant: angenommen: $(printf '%q' "$bad")" >&2; failures=$((failures + 1))
    else
      echo "OK: $variant: abgelehnt: $(printf '%q' "$bad")"
    fi
  done
done
((failures == 0)) || exit 1
echo "Startbefehl von Valkey geprueft."
