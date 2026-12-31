# Ausstehende Änderungen an Guardrails (Stand 2026-12-27)

Diese Datei sammelt Änderungen, die nur der Mensch vornimmt (`scripts/`, `.github/workflows/`,
`CLAUDE.md`, `deny.toml`, Allowlists). Nach jedem Schritt: speichern, Claude Bescheid sagen;
Claude prüft (`verify.sh`, Gegenproben) und committet ohne `Signed-off-by`.

## Übergabe (Stand 2026-12-31, Wechsel auf den anderen Rechner)

Noch offen, in dieser Reihenfolge:
1. **Schritt 5 (Claude zuerst):** Lücken aus dem Security-Review in `db-roles.sql` schließen
   (Liste unter Schritt 5, „Vor dem Umzug noch offen“), je mit Gegenprobe in `test-db-roles.sh`,
   danach `security-reviewer`. Erst dann zieht der Mensch das Register um (5.2 ff.).
2. **Schritt 9 (Claude zuerst):** UTF-16-Test-Extension unter `test-extensions/` anlegen und den
   Bauschritt für `build-test-extensions.sh` nennen; dann trägt der Mensch ihn ein.
3. **Abschluss:** `scripts/verify.sh` und `scripts/check-coverage.sh` einmal komplett. Seit dem
   letzten vollen Lauf (nach Schritt 7, `test-db.sh`) gab es nur gezielte Proben je Schritt.
4. Entscheidungen des Menschen: `REVOKE CONNECT ON DATABASE … FROM PUBLIC` als Migration (Muster
   0008)? Robusterer Zeittest in Casemate (Zähler nur in Tests statt Wanduhr)?
5. Wenn alles erledigt ist: `temp/` aus dem Repository entfernen.

Bekannt: Auf schwacher Hardware (2 Kerne) kippen unter Last zwei Casemate-Tests mit
PostgreSQL (`a_conflict_before_the_hooks_runs_no_hook_and_writes_nothing`: Zeitgrenze 100 ms;
`of_two_first_saves_exactly_one_wins`: einmal `Database` statt `Conflict`, bei zwei parallelen
verify-Läufen). Mit `RUST_TEST_THREADS=1` grün, in der CI grün.

Erledigt:
- [x] Schritt 1: Fehlercodes der `compile_fail`-Doctests in der CI (`8bf2a47`)
- [x] Schritt 2: `check-helm.sh`, `helm-negative.sh`, `valkey-password-test.sh` in `verify.sh` (`d2b9c78`)
- [x] Schritt 3: Datenbank-Prüfungen in `check-helm.sh` (f243e8c)
- [x] Schritt 11: Kommentar in `c-deps-allowlist.txt` (wasmtime und aws-lc-sys als Ausnahmen)
- [x] Schritt 6: `build-gatehouse-image.sh`: fehlendes Binary bricht ab, zweiter Lauf klappt
- [x] Schritt 7: `test-db.sh`: Passwort als Datei (`:Z` wegen SELinux, Löschen per `trap`)
- [x] Schritt 12: `build-mason-image.sh` liegt unter `scripts/`
- [x] Schritt 4: `check-delivery-deps.sh` mit Freigabeliste, sechs neue Fälle in `test-guards.sh`
- [x] Schritt 8: `CLAUDE.md`: ADR 0015 verbindlich, Befehle ergänzt
- [x] Schritt 10: Fuzz-Workspace, Variante A+ (advisories/sources in `verify.sh`), nächtlicher Job; dabei `fuzz/Cargo.lock` erneuert (war seit P0-16 veraltet)

Abzeichnen nach eigenem Review: `git rebase --signoff <erster unsignierter Commit>~1`.

---

## Schritt 3: `check-helm.sh` prüft auch die Datenbank — ERLEDIGT

**Stand:** Der Block ist eingefügt und stimmt. Beim Kopieren ist aber eine Zeile aus der
Anleitung mit hineingeraten; `check-helm.sh` bricht deshalb mit `IndentationError` ab.

**Zu tun:**
1. `scripts/check-helm.sh` öffnen.
2. Diese Zeile löschen; sie steht direkt nach
   `errors.append(f"Datenbank darf ins Netz {cidr}")`, etwa Zeile 127:
   ```
      Derselbe Block liegt zum Kopieren in /tmp/claude-1000/s/481469815051/scratchpad/helm-block.py.
   ```
3. Speichern, Bescheid sagen. Claude führt `check-helm.sh` und `verify.sh` aus, wiederholt die
   sieben Gegenproben (Superuser an, Ingress ohne `from`, leerer `podSelector`, leerer
   `namespaceSelector`, Port 9999, Ingress aus `ipBlock`, Egress in ein `/16`) und committet.

**Warum:** Ohne den Block gehen diese sieben Lockerungen der Datenbank heute unbemerkt durch.

---

## Schritt 4: `check-delivery-deps.sh` mit Freigabeliste statt Sperrliste — ERLEDIGT

**Worum es geht:** Das heutige Skript schlägt nur an, wenn eine *bekannte* Schreib-Crate
(`bastioncms-keep`, `bastioncms-mason`) im Graphen von Gatehouse auftaucht. Eine neue
Schreib-Crate (etwa später `bastioncms-cache` mit Schreibzugriff) fiele nicht auf. Der Entwurf
erlaubt genau diese Workspace-Crates und lehnt alles andere ab (I5):
`gatehouse`, `domain`, `warden`, `portcullis`, `keep-read`, `render`.

**Zu tun:**
1. `docs/vorschlaege/p0-25-flaechenregister/check-delivery-deps.sh` lesen (der Entwurf ist
   gegen den heutigen Graphen geprüft).
2. Die Datei nach `scripts/check-delivery-deps.sh` kopieren (ersetzt die alte):
   ```sh
   cp docs/vorschlaege/p0-25-flaechenregister/check-delivery-deps.sh scripts/check-delivery-deps.sh
   chmod +x scripts/check-delivery-deps.sh
   ```
3. Die `cd`-Zeile prüfen: Im Entwurf steht ein Kommentar, wie sie unter `scripts/` lauten muss
   (`cd "$(dirname "$0")/.."`).
4. Die Testfälle aus der README des Vorschlags (Abschnitt „Delivery: Freigabeliste statt
   Sperrliste“) in `scripts/test-guards.sh` übernehmen.
5. Bescheid sagen. Claude prüft: grün gegen den echten Graphen; Gegenprobe mit einer
   zusätzlichen Workspace-Abhängigkeit in Gatehouse muss rot werden.

---

## Schritt 5: Flächenregister installieren (P0-25)

**Worum es geht:** Die Angriffsfläche jedes Binarys (fremde Crates, Build-Skripte, Proc-Makros,
HTTP-Routen, Host-Funktionen der Extensions, Rechte der Datenbankrollen) steht als Text im
Repository. Jeder Zuwachs wird in der CI rot, bis er im Register steht, und fällt damit im Diff
auf. Details: `docs/vorschlaege/p0-25-flaechenregister/README.md`.

**Neu seit P0-28:** `db-roles.sql` erfasst die Rechte von `PUBLIC` auf die *Datenbank* nicht
(`datacl`). Den Entzug von `TEMP` (Migration 0008) hat das Register daher nicht bemerkt. Vor dem
Einbau soll Claude `db-roles.sql` um `datacl` ergänzen und `surface/db-roles.txt` neu erzeugen
(das liegt noch unter `docs/vorschlaege/`, ist also keine Guardrail; Claude darf es ändern).

**Zu tun:**
1. ~~Claude zuerst bitten: „Ergänze db-roles.sql um die Datenbankrechte und erneuere das Register.“~~
   Erledigt 2026-12-28: `db-roles.sql` erfasst jetzt `PUBLIC` und `NULL`-ACLs (Standardrechte);
   `test-db-roles.sh` prüft das mit neun Gegenproben. Neu im Register: `database PUBLIC CONNECT`,
   `schema PUBLIC public USAGE`.

   **Vor dem Umzug noch offen** (Security-Review 2026-12-28, Claude arbeitet sie ab, jeweils mit
   Gegenprobe in `test-db-roles.sh`):
   - HOCH: Parameterrechte (`pg_parameter_acl`, z. B. `GRANT SET ON PARAMETER
     session_replication_role`, schaltet Trigger ab) fehlen ganz.
   - HOCH: Rechte an PUBLIC in `pg_catalog`/`information_schema` (z. B. `pg_read_file`,
     `pg_authid`) sind ausgenommen; statt Ausnahme eine Prüfsumme der System-ACLs und
     `pg_extension`.
   - HOCH: Für die bastion_*-Rollen fehlen SELECT/UPDATE auf Sequenzen und Materialized Views
     (information_schema zeigt sie nicht); einheitlich aus `pg_class`/`pg_attribute`.
   - MITTEL: Grant Option und Optionen der Mitgliedschaften; Funktionen ohne Signatur,
     `SECURITY DEFINER`, `proconfig`, Eigentümer; `rolreplication` und `pg_db_role_setting`.
   - NIEDRIG: `pg_default_acl`, FDW/Foreign Server/User Mappings, Ausdrücke der Policies,
     Rollen außerhalb des Präfixes `bastion_`, andere Datenbanken im Cluster.
   - Härtung (Migration, eigene Entscheidung): `REVOKE CONNECT ON DATABASE … FROM PUBLIC` nach
     dem Muster von 0008.
2. Dann umziehen:

   | von | nach |
   |---|---|
   | `docs/vorschlaege/p0-25-flaechenregister/check-surface.sh` | `scripts/check-surface.sh` (`cd`-Zeile laut Kommentar anpassen) |
   | `docs/vorschlaege/p0-25-flaechenregister/db-roles.sql` | `scripts/surface-db-roles.sql` (`SURFACE_SQL` im Skript anpassen) |
   | `docs/vorschlaege/p0-25-flaechenregister/test-db-roles.sh` | `scripts/test-surface-db-roles.sh` (`cd`- und `sql`-Zeile anpassen) |
   | `docs/vorschlaege/p0-25-flaechenregister/surface/` | `surface/` (Wurzel) |

3. `scripts/verify.sh`: nach `check-delivery-deps.sh` einfügen:
   ```sh
   step "Flaechenregister (P0-25)"
   scripts/check-surface.sh
   ```
4. `scripts/test-guards.sh`: `scripts/check-surface.sh --self-test || fail=1` und
   `scripts/test-surface-db-roles.sh || fail=1`
5. `CODEOWNERS` (neu oder ergänzen): `surface/ @<dein-github-name>`, dazu Branch-Schutz mit
   Pflicht-Review. Ohne Review ist `--update` nur ein Knopf, der das Register grün macht.
6. `CLAUDE.md`, Liste unter „Die Guardrails ändern“: `surface/` ergänzen.
7. Bescheid sagen. Claude prüft: grün; Gegenprobe mit einer zusätzlichen Route `/_debug` muss rot
   werden.

---

## Schritt 6: `build-gatehouse-image.sh`: zwei kleine Fehler — ERLEDIGT

**Worum es geht:**
- Fehlt das Binary (z. B. falsches Ziel), findet `readelf` weder `INTERP` noch `NEEDED`; die
  Prüfung „statisch gelinkt“ geht dann durch, statt abzubrechen (fail open).
- Der Build-Kontext enthält schreibgeschützte Verzeichnisse (Theme 0555); ein zweiter Lauf
  scheitert an `rm -rf`.

Beides ist in `deploy/test/build-mason-image.sh` schon behoben und dort erprobt.

**Zu tun** in `scripts/build-gatehouse-image.sh`:
1. Vor der Zeile `if readelf -l "$binary" | grep -q 'INTERP' …` (etwa Zeile 33) einfügen:
   ```sh
   # readelf auf eine fehlende Datei findet weder INTERP noch NEEDED; vorher pruefen.
   [[ -f "$binary" ]] || { echo "FEHLER: $binary fehlt." >&2; exit 1; }
   ```
2. Vor der Zeile `rm -rf "$context"` (etwa Zeile 42) einfügen:
   ```sh
   [[ -d "$context" ]] && chmod -R u+w "$context"
   ```
3. Bescheid sagen. Claude baut das Image zweimal hintereinander (zweiter Lauf muss klappen) und
   prüft die Gegenprobe mit fehlendem Binary.

---

## Schritt 7: `test-db.sh`: Passwort nicht als Umgebungsvariable — ERLEDIGT

**Worum es geht:** `-e POSTGRES_PASSWORD="$password"` steht in der Container-Konfiguration und
ist für jeden mit Docker-Zugriff über `docker inspect` lesbar (Review-Hinweis N4). Es ist nur die
Wegwerf-Test-Datenbank, aber es widerspricht der Regel „Secrets nur aus Dateien“.

**Zu tun** in `scripts/test-db.sh`, Funktion zum Starten (etwa Zeile 20–40):
1. Nach der Zeile `password=$(od …)` eine Datei anlegen:
   ```sh
   local secret_dir
   secret_dir=$(mktemp -d)
   install -m 0644 /dev/null "$secret_dir/pw"
   printf '%s' "$password" > "$secret_dir/pw"
   ```
   (0644, weil der Container als `$PG_UID` liest; das Verzeichnis selbst ist 0700 und gehört dir.
   Alternativ `chown` auf `$PG_UID`, das braucht aber root.)
2. In `docker run` ersetzen:
   ```sh
   -e POSTGRES_PASSWORD="$password" \
   ```
   durch:
   ```sh
   -v "$secret_dir/pw:/run/secrets/pw:ro" \
   -e POSTGRES_PASSWORD_FILE=/run/secrets/pw \
   ```
3. Nach dem Start (nach der Schleife mit `pg_isready`) aufräumen: `rm -rf "$secret_dir"`.
   PostgreSQL liest die Datei nur bei der Initialisierung.
4. Bescheid sagen. Claude prüft `verify.sh` und dass `docker inspect` kein Passwort mehr zeigt.

**Offen:** Ob ein Bind-Mount aus `mktemp` mit `--read-only` und `--user` zusammenspielt, prüft
Claude beim Test; ggf. kommt eine angepasste Anleitung.

---

## Schritt 8: `CLAUDE.md`: ADR 0015 und `deploy/test/` ergänzen — ERLEDIGT

**Worum es geht:** ADR 0015 (Delivery aus signierten Snapshots) ist angenommen, steht aber nicht
unter „Verbindliche Architekturentscheidungen“. Claude würde ihn sonst in künftigen Sitzungen
nicht als bindend kennen.

**Zu tun** in `CLAUDE.md`:
1. Unter „Verbindliche Architekturentscheidungen“ einen Punkt ergänzen:
   ```markdown
   - **Delivery liefert aus signierten Snapshots** (ADR 0015); Gatehouse greift ab Phase 1 nicht
     mehr auf die Datenbank zu.
   ```
   (Wortlaut vorher gegen `docs/adr/0015-*.md` abgleichen.)
2. Unter „Befehle“ optional ergänzen:
   ```bash
   deploy/test/helm-negative.sh        # lockernde Helm-Werte werden abgelehnt (I9)
   deploy/test/valkey-password-test.sh # Valkey-Passwort nur ueber stdin, keine Direktiven
   deploy/test/k8s-env.sh up|down      # lokaler k3d-Cluster mit CNPG
   deploy/test/k8s-test.sh             # Tests gegen den Cluster
   deploy/test/image-runtime-test.sh   # Laufzeittest der Images
   ```
3. Kein Test nötig; Claude liest gegen.

---

## Schritt 9: `build-test-extensions.sh`: echte Test-Extension mit UTF-16

**Worum es geht:** Die Abnahme von P0-27 verlangt eine echte Extension, die mit
`string-encoding=utf16` gebaut ist. Heute testen nur handgebaute Komponenten diesen Fall; ob die
Werkzeugkette (`wasm-tools component new`) sie so erzeugt wie erwartet, ist nicht geprüft.

**Zu tun:**
1. Claude bitten, die Test-Extension unter `test-extensions/` anzulegen (das ist keine Guardrail)
   und den genauen Befehl für das Skript zu nennen.
2. In `scripts/build-test-extensions.sh` den von Claude genannten Bauschritt ergänzen
   (voraussichtlich ein `wasm-tools component new … --encoding utf16` für die neue Extension).
3. Bescheid sagen. Claude ergänzt den Test in Casemate und prüft ihn mit Gegenprobe.

---

## Schritt 10: Fuzz-Workspace (offen seit P0-14) — ERLEDIGT (A+)

**Worum es geht:** `fuzz/` ist ein eigener Workspace mit `libfuzzer-sys`. Das Crate steht in
keiner Allowlist (`deps-allowlist.txt`, `c-deps-allowlist.txt`, es enthält C++-Code von libFuzzer),
und `cargo deny` scheitert dort an der Lizenz `NCSA`. Heute läuft `scripts/fuzz.sh` nur von Hand.

**Entscheidung nötig, eine von zwei:**
- **A: Bewusst ausnehmen.** `fuzz/` wird nie ausgeliefert, nur lokal und in der CI gebaut.
  In `deny.toml` und den Allowlist-Skripten festhalten, dass `fuzz/` nicht geprüft wird, mit
  Begründung. Vorteil: keine Ausnahme für C-Code im Produkt. Nachteil: Lieferkette des
  Fuzz-Werkzeugs ungeprüft.
- **B: Eintragen.** `libfuzzer-sys` in `deps-allowlist.txt` und `c-deps-allowlist.txt` (mit
  Hashes), `NCSA` in `deny.toml` nur für `fuzz/` erlauben. Vorteil: alles geprüft. Nachteil:
  mehr Pflege bei jedem Update.

**Zusätzlich (unabhängig von A/B):** nächtliches Fuzzing in der CI, z. B. ein Job in
`.github/workflows/ci.yml`:
```yaml
on:
  schedule:
    - cron: "17 3 * * *"
jobs:
  fuzz:
    if: github.event_name == 'schedule'
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - run: rustup toolchain install nightly
      - run: cargo install --locked cargo-fuzz --version <gepinnt>
      - run: scripts/fuzz.sh 300
```
(Der `schedule`-Trigger muss zu den bestehenden `on:`-Einträgen hinzukommen; die anderen Jobs
dann mit `if: github.event_name != 'schedule'` versehen, sonst laufen sie nachts mit.)

**Zu tun:** Claude die Entscheidung A oder B sagen; Claude schreibt dann die genaue Anleitung.

---

## Schritt 11: `c-deps-allowlist.txt`: veralteter Kommentar — ERLEDIGT

**Worum es geht:** Zeilen 6–7 sagen noch „Erst dann eintragen: aws-lc-sys“, obwohl der Eintrag in
Zeile 19 seit P0-16 steht. Rein kosmetisch, aber in einer Sicherheits-Allowlist verwirrend.

**Zu tun:** Zeilen 5–7
```
# Grundsatz: keine C-Bibliotheken im Prozess. Vorgesehene Ausnahme ist die Kryptografie
# (aws-lc), sobald TLS gebraucht wird (P0-16). Erst dann eintragen:
# aws-lc-sys   # Krypto-Provider fuer rustls, FIPS-validiert, aktiv gepflegt
```
ersetzen durch:
```
# Grundsatz: keine C-Bibliotheken im Prozess. Einzige Ausnahme ist die Kryptografie: aws-lc-sys
# als Krypto-Provider fuer rustls (TLS zur Datenbank, P0-16), siehe Eintrag unten.
```
Bescheid sagen; Claude lässt `check-no-c-deps.sh` laufen.

---

## Schritt 12: `build-mason-image.sh` nach `scripts/` verschieben — ERLEDIGT

**Worum es geht:** Das Skript liegt nur unter `deploy/test/`, weil Claude in `scripts/` nicht
schreiben darf. Es ist das Gegenstück zu `build-gatehouse-image.sh`.

**Zu tun:**
1. ```sh
   git mv deploy/test/build-mason-image.sh scripts/build-mason-image.sh
   ```
2. In der Datei:
   - `cd "$(dirname "$0")/../.."` → `cd "$(dirname "$0")/.."`
   - die Kommentarzeile „Liegt vorerst unter deploy/test/, weil scripts/ eine Guardrail ist …“
     löschen
   - in der Usage-Zeile `deploy/test/build-mason-image.sh` → `scripts/build-mason-image.sh`
3. Aufrufer anpassen; Claude sucht sie dir heraus (`grep -rn build-mason-image`), voraussichtlich
   `deploy/test/k8s-env.sh`, `deploy/test/image-runtime-test.sh` und die Doku.
4. Bescheid sagen. Claude baut das Image und lässt den Laufzeittest laufen.

---

## Ohne Guardrail-Änderung (macht Claude auf Zuruf)

- Wächter-Test in Casemate: genau eine `wasmparser`-Version im Lockfile (die von wasmtime), nach
  dem Muster des Lockfile-Tests in `crates/bastioncms-keep-read/src/tls.rs`.
