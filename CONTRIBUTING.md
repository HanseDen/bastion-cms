# Beitragen zu BastionCMS

Danke für dein Interesse! BastionCMS ist ein Open-Source-Projekt mit einem klaren Ziel:
zeigen, dass sich die Angriffsfläche eines CMS architektonisch klein halten lässt.
Deshalb sind die Regeln für Beiträge strenger als üblich.

> **Sicherheitslücken bitte nie als Issue oder Pull Request**, sondern vertraulich
> melden, siehe [`SECURITY.md`](SECURITY.md).

## Bevor du anfängst

- Lies [`docs/architecture.md`](docs/architecture.md), den aktuellen Plan in
  [`docs/plan/`](docs/plan/) und die Entscheidungen in [`docs/adr/`](docs/adr/).
- Die Sicherheits-Invarianten und harten Regeln in [`CLAUDE.md`](CLAUDE.md) gelten für
  **alle** Beiträge, nicht nur für KI-generierten Code.
- Für größere Änderungen erst ein Issue öffnen und den Ansatz abstimmen. Änderungen an der
  Architektur brauchen ein ADR (Vorlage: [`docs/adr/TEMPLATE.md`](docs/adr/TEMPLATE.md)).

## Regeln für Code

- Kein `unsafe`, keine abgeschwächten Lints, keine ignorierten oder gelockerten Tests.
- Kein `unwrap`, `expect`, `panic!`, `todo!` im Produktivcode.
- An Vertrauensgrenzen (Warden, Portcullis, Keep, Casemate, Render, Cache, Authentifizierung,
  HTTP-Handler) **zuerst Tests**, vor allem Negativtests; Unmöglichkeits-Garantien als
  `compile_fail`-Doctest.
- Neue Abhängigkeiten nur nach Abstimmung im Issue (Zweck, Maintainer, C-Anteil, Alternative).
- Änderungen an den Guardrails (`CLAUDE.md`, `.claude/`, `scripts/`, `deny.toml`,
  Allowlists, Workspace-Lints) brauchen eine eigene Begründung im Pull Request.
- `scripts/verify.sh` muss grün sein (benötigt `cargo install --locked cargo-deny`).

## Tests

Tests sind Pflicht für **jeden** Beitrag. Die Teststrategie steht in
[`docs/testing.md`](docs/testing.md); das Wichtigste:

- Jede Änderung hat Positiv- und Negativtests, jeder Fix einen Regressionstest, der ohne
  den Fix fehlschlägt.
- Die Testabdeckung darf nicht sinken. Die CI prüft das gegen `coverage-baseline.txt`;
  steigt sie, hebe die Baseline im selben Pull Request an.

```bash
cargo test --workspace                 # alle Tests inkl. compile_fail-Doctests
scripts/verify.sh                      # alles, was die CI prüft
rustup component add llvm-tools        # einmalig
cargo install --locked cargo-llvm-cov  # einmalig
scripts/check-coverage.sh              # Abdeckung prüfen (--update hebt die Baseline an)
```
- Code und Doc-Kommentare auf Englisch, Projektdokumentation auf Deutsch.
- Commit-Nachrichten: `<crate>: <was> (<Aufgabe P0-xx>)`.

## Developer Certificate of Origin (DCO)

Jeder Commit muss mit einem `Signed-off-by` abgeschlossen sein. Damit bestätigst du das
[Developer Certificate of Origin 1.1](https://developercertificate.org/): Du hast das Recht,
den Beitrag unter der Lizenz des Projekts einzureichen.

```bash
git commit -s -m "warden: Teilbaum-Grants (P0-03)"
# vergessen? letzten Commit nachträglich signieren:
git commit --amend -s --no-edit
```

Verwende den Namen, unter dem du in der Community bekannt bist, und eine erreichbare
E-Mail-Adresse. Pull Requests ohne Sign-off in allen Commits werden nicht gemergt.

## KI-gestützte Beiträge

KI-Werkzeuge (z. B. Claude Code) sind erlaubt; das Projekt selbst wird so entwickelt.
Dabei gilt:

- **Du** bist für den Beitrag verantwortlich und hast jede Zeile an Vertrauensgrenzen selbst
  gelesen. Das `Signed-off-by` setzt immer ein Mensch, nie das Werkzeug.
- Nenne im Pull Request, welcher Code an Vertrauensgrenzen geändert wurde.
- Ein `Co-Authored-By` für das Werkzeug ist erwünscht, ersetzt aber nicht den Sign-off.

## Lizenz der Beiträge

BastionCMS steht unter **Apache-2.0 OR MIT** (siehe [`LICENSE-APACHE`](LICENSE-APACHE),
[`LICENSE-MIT`](LICENSE-MIT)).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.

## Verhalten

Es gilt der [Verhaltenskodex](CODE_OF_CONDUCT.md).
