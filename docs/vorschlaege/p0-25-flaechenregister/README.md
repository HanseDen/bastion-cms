# Vorschlag P0-25: Flächenregister

**Status:** Vorschlag (2026-12-20). Die Umsetzung berührt Guardrails (`scripts/`,
`.github/workflows/`, ggf. `CODEOWNERS`) und erfolgt deshalb durch den Menschen. Alles in diesem
Verzeichnis ist lauffähig und gegen den heutigen Stand geprüft. Für die Umsetzung werden die
Dateien nur verschoben.

## Ziel

Die Angriffsfläche jedes Binarys steht als Text im Repository. Jeder Zuwachs fällt im Pull Request
als Diff auf, denn die CI bricht ab, solange er nicht im Register steht. Das Register hält fest:
- fremde Crates;
- Crates mit Build-Skript und Proc-Makros, die beim Bauen Code ausführen;
- HTTP-Routen;
- Host-Funktionen der Extensions;
- Rechte der Datenbankrollen.

Heute fallen solche Zuwächse nur auf, wenn jemand gezielt danach sucht.

## Aufbau

```
surface/
  gatehouse/
    crates.txt            fremde Crates (normale und Build-Kanten, Host-Ziel), nur Namen
    workspace-crates.txt  Workspace-Crates im Graphen
    build-scripts.txt     Crates mit build.rs im Graphen
    proc-macros.txt       Proc-Makro-Crates im Graphen
    routes.txt            "route <fn> <pfad> <methode>", "fallback <fn> <handler>"
  mason/                  wie oben; routes.txt enthält "keine"
  extension-host.txt      "import <interface> <funktion>", "export <funktion>" aus der WIT-Datei
  db-roles.txt            Rollenattribute, Mitgliedschaften, Tabellen-, Spalten-, Funktions-,
                          Sequenz-, Schema- und Datenbankrechte, Eigentümer, RLS-Policies der
                          bastion_*-Rollen und von PUBLIC
```

Für das Format gelten diese Regeln:
- **Eine Zeile je Eintrag.** Alles ab `#` ist Begründung, Leerzeilen zählen nicht, die Reihenfolge ist egal.
- **Crates ohne Version.** Versionssprünge prüfen schon `Cargo.lock`, `cargo deny` und `c-deps-allowlist.txt` mit Hashes. Das Register soll nur neue *Namen* sichtbar machen und nicht bei jedem Patch-Update rot werden.
- **Der Ist-Stand liegt unter [`surface/`](surface/)** (12 Dateien, 473 Zeilen), erzeugt mit `check-surface.sh --update`.

## Wächter: [`check-surface.sh`](check-surface.sh) (Entwurf für `scripts/check-surface.sh`)

Der Wächter vergleicht den Ist-Stand mit dem Register. Er bricht in vier Fällen ab:
- **Zuwachs:** Eine Zeile fehlt im Register.
- **Wegfall:** Eine Zeile steht noch im Register. Auch das ist ein Fehler, damit das Register nicht veraltet.
- **Leerer Ist-Stand:** Eine kaputte Extraktion darf nicht als „nichts da“ durchgehen.
- **Nicht prüfbare Konstrukte:** `nest`, `merge`, `route_service`, ein Pfad aus einer Variablen, eine WIT-Schnittstelle ohne Definition. Der Wächter liest nur, was er sicher erkennt, alles andere lehnt er ab (fail closed).

Die Datenbankrechte liest er nach der Migration aus dem Katalog der Test-Datenbank ([`db-roles.sql`](db-roles.sql)), nicht aus den Migrationsdateien. So zählt auch, was ein `ALTER DEFAULT PRIVILEGES` oder ein Trigger nebenbei vergibt. Ohne Test-Datenbank schlägt die Prüfung fehl.

Rechte an `PUBLIC` zählen mit, denn sie gelten für jede Rolle, auch für eine, die es erst später gibt. Eine ACL von `NULL` bedeutet in PostgreSQL „Standardrechte“ und nicht „keine Rechte“: Eine Datenbank gibt `PUBLIC` dann `CONNECT` und `TEMP`, eine neue Funktion `EXECUTE`. Deshalb rechnet die Abfrage mit `acldefault` (Nachbesserung 2026-12-28: vorher fielen `PUBLIC` und `NULL`-ACLs heraus, den Entzug von `TEMP` aus Migration 0008 hat das Register nicht bemerkt). [`test-db-roles.sh`](test-db-roles.sh) prüft das mit neun Gegenproben: Jede Lockerung an `PUBLIC` muss als eigene Zeile erscheinen.

Geprüft habe ich drei Dinge:
- Der Selbsttest ist grün (`--self-test`, 11 Fälle).
- Gegen das Register ist der Wächter grün.
- Gegenprobe: Eine zusätzliche Route `/_debug` in `delivery.rs` wird als Zuwachs gemeldet.

Die Laufzeit beträgt einige Sekunden, vor allem für `cargo tree` und `cargo metadata`.

### Einbau

1. Diese Dateien umziehen:

   | von | nach |
   |---|---|
   | `check-surface.sh` | `scripts/` (Zeile `cd` anpassen, siehe Kommentar) |
   | `db-roles.sql` | `scripts/surface-db-roles.sql` (`SURFACE_SQL` anpassen) |
   | `test-db-roles.sh` | `scripts/test-surface-db-roles.sh` (Zeilen `cd` und `sql` anpassen) |
   | `surface/` | Wurzel des Repositorys |

2. `scripts/verify.sh`: `scripts/check-surface.sh` aufrufen. Für die Datenbankrechte startet der Wächter eine eigene Wegwerf-Datenbank, in die `test-db.sh` alle Migrationen einspielt (Nachbesserung 2026-12-20: vorher hing das Ergebnis vom Zustand der gemeinsamen Test-Datenbank ab, etwa von Login-Rechten aus Testläufen).
3. `scripts/test-guards.sh`: `scripts/check-surface.sh --self-test || fail=1`, dazu `scripts/test-surface-db-roles.sh || fail=1`.
4. Empfohlen: `CODEOWNERS` mit `surface/ @<maintainer>` und Branch-Schutz. Ohne Review ist `--update` nur ein Knopf, der das Register grün macht. Der Wert entsteht erst durch das Pflicht-Review des Diffs.
5. `CLAUDE.md`, Liste der Guardrails: `surface/` ergänzen (nur der Mensch ändert das Register).

## Delivery: Freigabeliste statt Sperrliste

Umgesetzt 2026-12-29: Der Entwurf liegt jetzt als [`scripts/check-delivery-deps.sh`](../../../scripts/check-delivery-deps.sh). Vorher standen dort nur die verbotenen Crates (`bastioncms-keep`, `bastioncms-mason`), ein neues Schreib-Crate würde also nicht auffallen. Der Entwurf erlaubt genau diese Workspace-Crates:

`gatehouse`, `domain`, `warden`, `portcullis`, `keep-read`, `render`

Als Workspace-Crate zählt alles mit Pfadangabe oder Präfix `bastioncms-`. Geprüft gegen den echten Graphen (grün) und mit diesen Fällen für `test-guards.sh`:

| Paketliste (stdin) | erwartet |
|---|---|
| gatehouse + keep-read | pass |
| gatehouse + keep (Pfad) | block |
| gatehouse + neues Workspace-Crate `bastioncms-neu` | block |
| gatehouse + keep ohne Pfadangabe | block |
| gatehouse + fremdes Pfad-Crate `lokal (/y)` | block |
| keep-read ohne gatehouse (Graph kaputt) | block |
| gatehouse + `serde` (fremd, aus der Registry) | pass |

Die drei früheren `delivery_case`-Zeilen in `test-guards.sh` bleiben gültig, die Fälle oben sind hinzugekommen (dazu „leere Liste“: block).

Doppelt zu `surface/gatehouse/workspace-crates.txt` ist das mit Absicht. Das Register macht den Zuwachs im Review sichtbar. Die harte Liste in `scripts/` verhindert, dass ein Schreib-Crate mit einem einfachen `--update` durchgeht (ADR 0006).

## Was das Register bewusst nicht erfasst

- **Features je Crate:** Sie verändern die Fläche, zum Beispiel `tokio/net`. Für den Anfang wäre das zu viel Rauschen; Kandidat für später: `cargo metadata` liefert die aufgelösten Features.
- **Umgebungsvariablen und Konfigurationsschlüssel:** Die Konfiguration ist eine feste DTO mit `deny_unknown_fields`, ein Zuwachs fällt dort im Code auf.
- **Ausgehende Verbindungen:** Das regeln die NetworkPolicies im Chart (`check-helm.sh`).

## Heutiger Stand in Zahlen (2026-12-20)

| | Gatehouse | Mason |
|---|---|---|
| fremde Crates | 158 | 141 |
| Build-Skripte | 18 (darunter `aws-lc-sys`, `aws-lc-rs`) | 17 |
| Proc-Makros | 9 | 9 |
| Routen | 3 + 2 Fallbacks (öffentlich: nur Fallback) | keine |

Die Extension-Host-Schnittstelle besteht aus einer Host-Funktion (`outcome.add-patch`) und einem Export (`before-save`). Die Datenbank umfasst 4 Rollen ohne Login und ohne Sonderrechte und 89 Rechtezeilen.
