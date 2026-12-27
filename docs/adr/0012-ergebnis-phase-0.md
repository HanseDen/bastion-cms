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
   *Korrigiert (2026-12-27):* Die Rückgabeprüfung des Pools erkennt seit 2026-12-17 offene und
   abgebrochene Transaktionen, eine geänderte Rolle, abgeschaltete Trigger, einen geänderten
   `search_path` und `client_encoding` und seit 2026-12-27 ein temporäres Schema. Nicht
   erkannt werden weiter Advisory Locks und sonstige Einstellungen.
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

## Nachtrag (2026-12-20): Stand nach P0-16 bis P0-27

Nach dem Abschluss-Review kamen die Aufgaben aus den externen Einschätzungen (P0-20 bis P0-27)
und der Rest von P0-16 und P0-17 hinzu. Stand jetzt: 9 Crates, rund 29.600 Zeilen Rust, 542
Tests und 7 Property-Test-Blöcke, 40 `compile_fail`-Doctests, 19 freigegebene direkte
Abhängigkeiten, kein `unsafe`.

Erledigt aus den Sicherheitsfolgen oben:
- **1. TLS zur Datenbank:** nur gegen die CA aus dem Secret (aws-lc-rs, native-roots;
  Gatehouse und Mason verweigern TLS, solange irgendein System-Zertifikatsspeicher sichtbar
  ist). Datenbank im Cluster über CloudNativePG, Migrations-Job, Mason-Image (6,5 MB).
  Damit ist auch „nur der CA aus dem Secret nicht einstellbar“ (Abschnitt „Standards von
  Abhängigkeiten“) gelöst.
- **8. Gatehouse:** eigener Health-Port, getrennte Fristen (P0-22), maschinenlesbarer Status
  (P0-26).
- **Lasttest (Konsequenzen):** im Cluster gemessen (P0-17): 32.000 Anfragen/s, p99 16,9 ms bei
  256 Verbindungen ohne Cache, Ziel aus ADR 0002 erfüllt. Der Engpass war die Rückgabeprüfung
  des Pools (`pg_settings`), nicht Gatehouse.

Neu dazugekommen:
- **ADR 0015 (signierte Snapshots) angenommen:** Gatehouse soll in Phase 1 ohne Datenbank
  ausliefern. Mehrere Punkte aus 4 (Pool nicht herausgeben, Delivery liest jeden Stand) werden
  damit für Delivery gegenstandslos, für das Backend bleiben sie.
- **Nur UTF-8** an Datenbank und Extensions (P0-27).
- **Template-Linter mit Differenztest** gegen einen echten HTML-Parser (P0-24); daraus die Regel,
  dass in Attributwerten nur sechs Zeichenreferenzen erlaubt sind (Anwenderdoku
  `docs/anwender/themes.md`).
- **Kubernetes:** Default-Deny für Ein- und Ausgang je Pod, Pod Security `restricted`,
  Superuser der Datenbank nur während der Einrichtung; jede Policy hat einen Negativtest im
  Cluster, mit Gegenprobe (eine bewusst geöffnete Policy wird erkannt).

Wieder bestätigt: Die meisten Befunde lagen außerhalb des Rust-Codes (Datenbankrechte,
NetworkPolicies, Image-Bau, Standards von sqlx und CloudNativePG, z. B. `CONNECT` von `PUBLIC`
entzogen, Superuser dauerhaft an).

Weiter offen für Phase 1, zusätzlich zur Liste oben:
- `LocalPool::pool()` ist öffentlich; darüber lassen sich auch die Verbindungsoptionen ändern
  (TLS-Review H3).
- Eine neue CA wirkt erst nach dem Neustart der Pods (TLS-Review H1); dokumentiert in
  `docs/betrieb/kubernetes.md`, ein Neuladen zur Laufzeit gibt es nicht.
- Pod-Security-Labels setzt das Chart nicht; dokumentiert und in `NOTES.txt` angezeigt.
- Vorschläge für Guardrails (nur durch den Menschen): Helm-Prüfungen und Negativfälle in
  `verify.sh`, Flächenregister (P0-25), echte UTF-16-Test-Extension, Wächter für eine einzige
  `wasmparser`-Version und gegen `webpki-roots`.

## Nachtrag (2026-12-27): kleine Punkte noch in Phase 0

Nach Rückfrage beim Maintainer (P0-28 in `docs/plan/phase-0.md`):
- **`TEMP` entzogen** (A12): Migration 0008 entzieht `PUBLIC` und den Anwendungsrollen das Recht
  auf temporäre Tabellen; die Rückgabeprüfung verwirft zusätzlich jede Verbindung mit
  temporärem Schema (zweite Linie, +0,001 ms je Rückgabe).
- **Feste Liste der URL-Parameter** (TLS-Review H4): Gatehouse und Mason nehmen nur `host`,
  `port`, `dbname`, `user`, `password` an, sonst Abbruch vor dem Parsen durch sqlx. Dabei
  gefunden: sqlx prüft das Schema nicht (`mysql://…` wurde als PostgreSQL-URL angenommen).
  Das Review fand einen älteren Weg daran vorbei: sqlx liest `PG*`-Umgebungsvariablen
  (`PGHOSTADDR` lenkte eine lokale URL auf einen anderen Rechner um, ohne TLS) und
  `~/.pgpass`. Jetzt bricht der Start ab, wenn eine davon gesetzt ist, und die URL muss ein
  Passwort enthalten.
- **Ein Audit-Vokabular** (Review P0-15, L2): feste Namen je `AuditAction`, die auch PostgreSQL
  schreibt; ein Vertragstest prüft Aktion, Permission und Seite in beiden Stores. Dabei
  gefunden: Der Speicher-Store nannte beim Anlegen einer Seite die Elternseite statt der neuen
  Seite (die neue Seite fehlte im Audit, I13); behoben.
- **Betriebsdoku** `docs/betrieb/kubernetes.md` (Pod Security, Einrichtung, CA, Health-Port,
  abgelehnte Werte) und Hinweise in `NOTES.txt`.
- **Valkey** (N4): Passwort als Konfiguration über stdin statt als Argument, in Compose und
  Chart; der Healthcheck nutzt `REDISCLI_AUTH` statt `-a`.

Damit bleiben aus „Sicherheitsfolgen“ für Phase 1: 2 (CI, Guardrails), 3, 4 ohne `TEMP`, 5,
6, der Rest von 8 (Höchstdauer je Verbindung), 9 und die Punkte unter „Weiter offen“.
