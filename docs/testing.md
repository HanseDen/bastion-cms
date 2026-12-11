# Teststrategie

Tests sind in BastionCMS kein Beiwerk, sondern Teil der Sicherheitsarchitektur: Jede
Garantie, die das Konzept verspricht, muss durch einen Test belegt sein, der fehlschlägt,
wenn die Garantie bricht.

## Grundsätze

1. **Jede Änderung hat Tests.** Neue Funktionen bekommen Positiv- und Negativtests, auch
   außerhalb der Vertrauensgrenzen.
2. **Jeder Fehler bekommt einen Regressionstest**, der ohne den Fix fehlschlägt.
3. **An Vertrauensgrenzen zuerst die Tests** (Warden, Portcullis, Keep, Casemate, Render,
   Cache, Authentifizierung, HTTP-Handler), vor allem „was darf NICHT gehen“.
4. **Garantien auf Typebene** („kann außerhalb von Warden nicht konstruiert werden“) als
   `compile_fail`-Doctest.
5. **Grenzen werden getestet:** Länge, Tiefe, Anzahl, Zeit – jeweils knapp unter, genau auf
   und knapp über der Grenze.
6. **Tests werden nie gelockert, gelöscht oder mit `#[ignore]` versehen**, um grün zu werden.
   Ein roter Sicherheitstest ist ein Befund.
7. **Kein Netzwerk nach außen in Tests.** Integrationstests laufen gegen lokal gestartete
   Container.

## Testarten

| Art | Zweck | Ablage | Ausführung |
| --- | --- | --- | --- |
| Unit-Tests | Logik einer Funktion, Positiv- und Negativfälle | `#[cfg(test)] mod tests` im Modul | `cargo test` |
| `compile_fail`-Doctests | Unmöglichkeits-Garantien auf Typebene | Doc-Kommentar des Crates bzw. Typs | `cargo test` |
| Property-Tests | Invarianten über viele Eingaben (z. B. „Ausgabe ist immer NFC“, „Validieren ist idempotent“) | `tests/` bzw. Testmodul, `proptest` (ab P0-04) | `cargo test` |
| Integrationstests | Zusammenspiel mit PostgreSQL und Valkey (Rollen, RLS, Audit) | `crates/<crate>/tests/`, Container per Skript | ab P0-11, eigenes Skript |
| Malicious-Extension-Tests | Sandbox-Grenzen (Endlosschleife, Speicherbombe, unerlaubte Imports) | `test-extensions/` | ab P0-09 |
| Fuzzing | Parser, Kodierer, Linter (mit Orakeln) | `fuzz/`, `cargo-fuzz` (Nightly) | `scripts/fuzz.sh`, getrennt von `verify.sh` |
| Benchmarks | Ziele aus ADR 0002 | `benches/`, `criterion` | ab P0-06 |
| Cluster-Tests | Helm-Chart, NetworkPolicies, Probes | lokal auf k3d/kind | ab P0-16 |
| DAST, Pentest | Gesamtsystem von außen | Testumgebung | vor Releases (Architektur) |

## Fuzzing

`fuzz/` ist ein eigener Workspace (libFuzzer ist C++ und braucht Nightly; im Prozess der
Binaries landet davon nichts). Jedes Ziel prüft ein **Orakel**, nicht nur „kein Absturz“:

| Ziel | Funktion | Orakel |
| --- | --- | --- |
| `plain_text` | `validate_plain_text` | angenommene Werte sind idempotent, getrimmt, in den Grenzen, ohne Steuer- und Bidi-Zeichen |
| `link` | `validate_link` | nur `https`, `mailto`, `tel` oder Seiten des eigenen Baums; ohne Leer- und Steuerzeichen; idempotent |
| `rich_text` | `render_rich_text` | Ausgabe nur mit erlaubten Tags und Attributen, ausgeglichen, keine verschachtelten Links, jedes `&` eine Entität, jedes `href` sicher; interne Links nur der gerenderten Site |
| `template` | `check_source`, `Theme` | eine angenommene Vorlage gibt einen Wert nie unkodiert aus |
| `path` | `path_segments` | angenommene Pfade sind kanonisch und setzen sich aus den Slugs wieder zusammen |

- `scripts/fuzz.sh [sekunden] [ziel …]` führt erst die Unit-Tests der Orakel aus (auch, dass
  sie nicht leer laufen: die Startvorlagen werden wirklich gerendert), dann jedes Ziel (Standard
  60 s). Korpus und Funde liegen unter `target/fuzz/`; ein Fund lässt das Skript fehlschlagen.
- Start-Korpus `fuzz/seeds/<ziel>/` und Wörterbuch `fuzz/dict/<ziel>.dict` sind optional.
- Zum Bauen startet das Skript die Test-Datenbank (sqlx-Makros in `keep-read` über Gatehouse).
- Ein neues Orakel wird mit einer Mutation geprüft: Fehler in den geprüften Code einbauen,
  das Ziel muss ihn finden (für alle fünf Ziele bei P0-14 gemacht).

## Testabdeckung

- Gemessen wird die **Zeilenabdeckung** mit `cargo llvm-cov` über den ganzen Workspace.
- **Die Abdeckung darf nicht sinken.** Die Baseline steht in `coverage-baseline.txt`; die CI
  schlägt fehl, wenn der aktuelle Wert mehr als 0,05 Prozentpunkte darunter liegt.
- **Absolute Untergrenze: 50 %**, unabhängig von der Baseline.
- **Steigt die Abdeckung**, wird die Baseline im selben Pull Request angehoben:
  `scripts/check-coverage.sh --update`.
- **Senken** ist nur bewusst möglich: Änderung von `coverage-baseline.txt` im Pull Request
  mit Begründung (z. B. gut getesteter Code wurde entfernt). Claude Code senkt die Baseline nie.
- Abdeckung ist ein Hinweis, kein Beweis: Ein Negativtest für eine Vertrauensgrenze zählt mehr
  als viele Zeilen. Testmodule im selben Quelltext zählen derzeit mit (auf Stable lassen sie
  sich nicht ausnehmen), deshalb liegt der Wert etwas zu hoch.

Lokal einrichten:

```bash
rustup component add llvm-tools
cargo install --locked cargo-llvm-cov
scripts/check-coverage.sh
```

## CI

`.github/workflows/ci.yml` läuft bei jedem Push auf `main` und bei jedem Pull Request:

| Job | Inhalt |
| --- | --- |
| `verify.sh` | Formatierung, Clippy, Tests inkl. Doctests, Abhängigkeitsprüfungen, Wächter, `cargo-deny` |
| Testabdeckung | `scripts/check-coverage.sh`: Abdeckung messen, darf nicht sinken |

Sicherheitsregeln für die CI: nur Leserechte (`permissions: contents: read`), kein
`pull_request_target`, keine Secrets für Forks, einzige Action von Dritten ist
`actions/checkout`, auf einen Commit-Hash gepinnt; Werkzeugversionen fest gepinnt.
Kein Build-Cache über Actions von Dritten (langsamer, dafür kleinere Lieferkette).
