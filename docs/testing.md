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
| Fuzzing | Parser und Normalisierer | `fuzz/`, `cargo-fuzz` (Nightly) | ab P0-14, getrennt von `verify.sh` |
| Benchmarks | Ziele aus ADR 0002 | `benches/`, `criterion` | ab P0-06 |
| Cluster-Tests | Helm-Chart, NetworkPolicies, Probes | lokal auf k3d/kind | ab P0-16 |
| DAST, Pentest | Gesamtsystem von außen | Testumgebung | vor Releases (Architektur) |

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
