# BastionCMS

Ein CMS in Rust mit dem Ziel, die Angriffsfläche so klein wie möglich zu halten.
Extensions laufen ausschließlich als WebAssembly-Komponenten in einer Sandbox.
Status: Phase 0 (Beweis der These), nicht für den Produktivbetrieb.

BastionCMS ist Open Source unter **Apache-2.0 OR MIT**. Beiträge sind willkommen,
siehe [`CONTRIBUTING.md`](CONTRIBUTING.md).

> *English:* BastionCMS is an open-source CMS written in Rust that aims to rule out whole
> classes of vulnerabilities by design. Extensions run only as sandboxed WebAssembly
> components with explicit capabilities. Project documentation is in German; code and
> API docs are in English. Licensed under Apache-2.0 OR MIT.

## Einstieg

```bash
cargo install --locked cargo-deny     # einmalig, Pflicht für verify.sh
rustup component add llvm-tools && cargo install --locked cargo-llvm-cov   # einmalig, für die Abdeckung
scripts/verify.sh                     # muss gruen sein
scripts/check-coverage.sh             # Testabdeckung darf nicht sinken
```

Dann in Claude Code mit der ersten offenen Aufgabe aus `docs/plan/phase-0.md` beginnen.

## Aufbau

| Pfad | Inhalt |
|---|---|
| `CLAUDE.md` | Regeln und Invarianten für Claude Code |
| `docs/architecture.md` | Architekturkonzept |
| `docs/plan/phase-0.md` | Aufgaben der ersten Phase mit Abnahmekriterien |
| `docs/adr/` | Architekturentscheidungen |
| `docs/testing.md` | Teststrategie, Testabdeckung, CI |
| `.github/workflows/ci.yml` | CI: `verify.sh` und Prüfung der Testabdeckung |
| `coverage-baseline.txt` | Testabdeckung, unter die die CI nicht fallen darf |
| `crates/` | Rust-Crates (Warden, Portcullis, Keep, Casemate, Render, Domain) |
| `scripts/` | Prüfskripte; `verify.sh` fasst alles zusammen |
| `.claude/settings.json` | Berechtigungen und Hooks für Claude Code |
| `.claude/agents/` | Subagents `security-reviewer` und `threat-test-author` |
| `deps-allowlist.txt`, `c-deps-allowlist.txt` | freigegebene Abhängigkeiten |
| `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | Regeln für Beiträge (DCO), Verhaltenskodex |
| `LICENSE-APACHE`, `LICENSE-MIT` | Lizenztexte |

## Was die Guardrails erzwingen

- **Beim Kompilieren:** kein `unsafe`; kein `unwrap`/`expect`/`panic` im Produktivcode;
  `Authorized<P>` und `Validated<T>` lassen sich nicht fälschen (`compile_fail`-Doctests).
- **Vor jeder Dateiänderung durch Claude Code** (PreToolUse-Hook): keine abgeschwächten Lints,
  kein `unsafe`, keine `#[ignore]`-Tests.
- **Bevor Claude Code eine Aufgabe beendet** (Stop-Hook): `scripts/verify.sh` muss grün sein;
  nach drei erfolglosen Versuchen geht die Kontrolle an dich zurück.
- **Berechtigungen:** Neue Abhängigkeiten und Änderungen an Guardrails fragen immer nach.

Hinweis: Hooks und Berechtigungen sind eine Schutzschicht gegen Versehen, keine harte
Sicherheitsgrenze. Die eigentliche Absicherung bleiben Compiler, Tests und dein Review.

## Sicherheitslücken melden

Bitte vertraulich über GitHub Private Vulnerability Reporting, siehe [`SECURITY.md`](SECURITY.md).

## Lizenz

Lizenziert unter einer der folgenden Lizenzen, nach deiner Wahl:

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
- MIT License ([`LICENSE-MIT`](LICENSE-MIT))

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion
in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above,
without any additional terms or conditions.
