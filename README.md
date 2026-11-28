# BastionCMS

Ein CMS in Rust mit dem Ziel, die Angriffsfläche so klein wie möglich zu halten.
Extensions laufen ausschließlich als WebAssembly-Komponenten in einer Sandbox.
Status: Phase 0 (Beweis der These), nicht für den Produktivbetrieb.

## Einstieg

```bash
git init && git add -A && git commit -m "Starter: Workspace und Guardrails"
cargo install --locked cargo-deny     # einmalig
scripts/verify.sh                     # muss gruen sein
```

Dann in Claude Code mit der ersten offenen Aufgabe aus `docs/plan/phase-0.md` beginnen.

## Aufbau

| Pfad | Inhalt |
|---|---|
| `CLAUDE.md` | Regeln und Invarianten für Claude Code |
| `docs/architecture.md` | Architekturkonzept |
| `docs/plan/phase-0.md` | Aufgaben der ersten Phase mit Abnahmekriterien |
| `docs/adr/` | Architekturentscheidungen |
| `crates/` | Rust-Crates (Warden, Portcullis, Keep, Casemate, Render, Domain) |
| `scripts/` | Prüfskripte; `verify.sh` fasst alles zusammen |
| `.claude/settings.json` | Berechtigungen und Hooks für Claude Code |
| `.claude/agents/` | Subagents `security-reviewer` und `threat-test-author` |
| `deps-allowlist.txt`, `c-deps-allowlist.txt` | freigegebene Abhängigkeiten |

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

Siehe `SECURITY.md`.
