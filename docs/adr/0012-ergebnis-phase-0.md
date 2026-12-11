# ADR 0012: Ergebnis Phase 0

- **Status:** vorgeschlagen
- **Datum:** 2026-12-11

## Kontext

Phase 0 sollte zeigen, dass sich die Angriffsfläche eines CMS architektonisch klein halten
lässt: Sicherheitsgarantien im Typsystem statt in Konventionen, Extensions nur als
WebAssembly-Komponenten, Datenbankrollen und Row-Level-Security als zweite Linie, Delivery ohne
Schreibcode. Grundlage für dieses Ergebnis sind das Abschluss-Review (P0-15) über alle Crates,
die Abnahmeliste A1–A18 in `docs/plan/phase-0.md` und die Reviews der einzelnen Aufgaben.

Stand: 9 Crates, rund 21.600 Zeilen Rust, 425 Tests, 37 `compile_fail`-Doctests,
5 Fuzz-Ziele mit Orakeln, 17 direkte Abhängigkeiten, 2 Einträge in der C-Allowlist (C-Code nur
in wasmtime, `helpers.c` mit 67 Zeilen), kein `unsafe`.

## Entscheidung

Phase 0 gilt als abgeschlossen, mit den unten genannten offenen Punkten als Eingang für
Phase 1. Die These ist für die Anwendungsschicht bestätigt; für Betrieb und Datenbank war die
Angriffsfläche größer als erwartet.

### Was die These bestätigt hat

- **Typ-Garantien tragen.** `Authorized<P>` (nur Warden), `Validated<T>` (nur Portcullis) und
  `Html` (nur Render) sind außerhalb ihres Crates nicht herstellbar; das Abschluss-Review fand
  keinen Weg daran vorbei. Jeder Angriff A1–A18 hat mindestens einen Test, der ihn abwehrt;
  A13 ist nur teilweise abgewehrt, A12 hat Lücken (Rechte von `PUBLIC`, z. B. `TEMP`).
- **Erneute Prüfung in der Transaktion** (ADR 0007, 0010): Token sind an Brand, Baum- und
  Policy-Version gebunden; Verschieben, Anlegen und Policy-Wechsel zwischen Prüfung und
  Schreiben werden erkannt (A16). Anlegen in beiden Stores; Verschieben und Policy-Wechsel gibt
  es bisher nur im Speicher-Store, im PostgreSQL-Store ist die Policy je Prozess fest.
- **Extension-Sandbox:** Signaturprüfung (Ed25519 über Name, Hash und Capabilities),
  Zeit- (Epoch-Interruption) und Speichergrenzen, Capabilities je Feld, Confused-Deputy-Schutz über die Rechte des
  Benutzers (A7–A10, A17). Speichern mit einem Hook dauert p99 0,24 ms (Ziel < 1 ms).
- **Delivery ohne Schreib-Crates** (A18); dass Delivery nicht schreiben kann, sichert die
  Datenbankrolle `bastion_delivery`, nicht der Code (über `LocalPool::pool()` ist beliebiges
  SQL möglich). Statisches Binary in einem Image `FROM scratch` mit 3,4 MB, mit SBOM; trivy
  meldete am 2026-12-11 keine bekannten Schwachstellen.
- **Fuzzing mit Orakeln** fand in Kurzläufen keine Fehler; jedes Orakel findet einen
  eingebauten Fehler (Mutationsprobe).

### Wo die Angriffsfläche größer war als erwartet

- **Datenbank:** Die meisten Befunde der Nacht lagen in Rechten und Rollen, nicht im Rust-Code:
  Die Setup-Rolle konnte fremden Sites Seiten anhängen und alle Token entwerten (P0-19, M1),
  das Backend konnte Audit-Einträge rückdatieren (P0-15, L1), eine Verbindung mit
  sitzungsweitem Site-Kontext konnte in den Pool zurückkehren (P0-15, M2). Jede Rolle kann
  ihren RLS-Kontext selbst setzen; RLS schützt damit nur vor fehlerhaften Abfragen, nicht vor
  kompromittiertem Code mit Datenbankzugang (A13 nur teilweise).
- **Standards von Abhängigkeiten:** axum hat keine Frist für Anfrageköpfe (eigene Lösung,
  P0-16); sqlx vertraut mit `rustls` immer auch den öffentlichen Wurzelzertifikaten, so dass
  „nur der CA aus dem Secret“ nicht einstellbar ist (offen).
- **Prüfwerkzeuge:** Auf der stabilen Toolchain prüft rustdoc die Fehlercodes von
  `compile_fail` nicht. Vier Doctests (Kern von I3, I4 und ADR 0007) schlugen aus einem anderen
  Grund fehl als behauptet und hätten eine gebrochene Garantie nicht bemerkt; mit
  `RUSTC_BOOTSTRAP=1` geprüft und behoben (P0-15, M1).
- **Betrieb:** Zugangsdaten in Kommandozeilen (Test-Datenbank, Valkey), ein gemeinsamer Port für
  Health-Probes und Seiten (Sättigung führt zum Neustart), Sperrliste statt Freigabeliste im
  Delivery-Abhängigkeitscheck.

## Sicherheitsfolgen

Für Phase 1 (Reihenfolge nach ADR 0002):

1. **TLS zur Datenbank** entscheiden (Optionen in `docs/plan/phase-0.md`, P0-16) und die
   Datenbank im Cluster (CloudNativePG, Migrations-Job, Mason-Image) fertigstellen.
2. **CI:** `RUSTC_BOOTSTRAP=1 cargo test --doc` (Fehlercodes von `compile_fail`), nächtliches
   Fuzzing, Freigabeliste in `check-delivery-deps.sh` (Guardrails, nur mit Freigabe).
3. **Gespeicherte, autoritative Policy** statt der von Mason gebauten; Setup-Funktionen des
   Speicher-Stores mit Token; `AuditSource::cli()` nur für Mason erreichbar.
4. **Datenbank als Grenze stärken:** Audit-Eintrag je Änderung in der Datenbank erzwingen
   (verzögerter Constraint-Trigger), Site-Isolation, die nicht vom Client gesetzt werden kann
   (eigene Rolle je Site oder signierter Kontext), `REVOKE … FROM PUBLIC` (z. B. `TEMP`), den Pool
   nicht mehr herausgeben, nur Site-Transaktionen.
   Der Pool erkennt nicht, wenn roher Code eine Transaktion offen zurückgibt, und verwirft
   keinen sonstigen Sitzungszustand (Advisory Locks, temporäre Tabellen, Einstellungen).
5. **Veröffentlichungsstatus:** Delivery liefert heute jeden gespeicherten Stand.
6. **Extensions:** Signatur ohne Versionsbindung (eine ältere signierte Komponente lässt sich
   wieder laden), kein Widerruf und kein Ablauf von Schlüsseln.
7. **Audit-Vokabular** der beiden Stores beim Anlegen von Sites vereinheitlichen und per
   Vertragstest prüfen.
8. **Gatehouse:** eigener Health-Port, getrennte Leerlauf- und Kopffrist, Höchstdauer je
   Verbindung, Ablehnung von Request-Bodies vor dem Handler.
9. **Backend mit MFA** (I14) ist noch nicht anwendbar, es gibt kein Backend.

## Konsequenzen

Die Anwendungsschicht kann in Phase 1 auf den bestehenden Typen aufbauen. Mehr Aufwand als
geplant gehört in Datenbank, Betrieb und Prüfwerkzeuge; Reviews sollten dort genauso streng
sein wie bei Rust-Code. Lasttest (P0-17) und Allocator-Frage sind noch offen: Das Skript liegt
bereit, die Werkzeuge waren in der Nacht nicht freigegeben.

## Verworfene Alternativen

- **Phase 0 erst nach P0-16 und P0-17 abschließen:** Beide hängen an Entscheidungen des
  Menschen (TLS, Berechtigungen für Laufzeittests); die übrigen Ergebnisse sollen nicht so lange
  warten.
