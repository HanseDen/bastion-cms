# Sicherheitsrichtlinie

BastionCMS befindet sich in Phase 0 (Beweis der These) und ist **nicht für den
Produktivbetrieb** gedacht. Sicherheitsmeldungen sind trotzdem ausdrücklich willkommen:
Das Ziel des Projekts ist, ganze Klassen von Lücken architektonisch auszuschließen.
Jeder Befund, der das widerlegt, ist wertvoll.

## Unterstützte Versionen

| Version | Sicherheitsupdates |
| --- | --- |
| `main` (Phase 0) | ja, nach bestem Bemühen |
| ältere Commits | nein |

Sobald es Releases gibt, gelten die Patch-Ziele aus `docs/architecture.md`
(Abschnitt „Schwachstellen in Abhängigkeiten und Patch-Geschwindigkeit“).

## Schwachstellen melden

**Bitte keine öffentlichen Issues, Pull Requests oder Diskussionen für Sicherheitslücken.**

Melde Schwachstellen vertraulich über GitHub
[Private Vulnerability Reporting](../../security/advisories/new)
(Reiter „Security“ → „Report a vulnerability“).

Hilfreich sind:

- betroffener Commit bzw. Version und betroffene Komponente (z. B. Warden, Portcullis, Casemate),
- welche Sicherheits-Invariante (I1–I14 in `CLAUDE.md`) verletzt wird, falls bekannt,
- Schritte zur Reproduktion, idealerweise als fehlschlagender Test,
- erwartete und tatsächliche Auswirkung.

## Ablauf

1. Eingangsbestätigung innerhalb von 72 Stunden.
2. Bewertung und gemeinsame Abstimmung des Schweregrads.
3. Fix mit Regressionstest (Negativtest), bei Bedarf ein ADR.
4. Koordinierte Veröffentlichung als GitHub Security Advisory, Ziel spätestens 90 Tage nach
   der Meldung oder sobald ein Fix verfügbar ist. Meldende werden auf Wunsch genannt.

Ein Bug-Bounty-Programm gibt es derzeit nicht.

## Geltungsbereich

Im Geltungsbereich ist der Code in diesem Repository einschließlich der Guardrails
(`scripts/`, `deny.toml`, `.claude/`). Das Bedrohungsmodell steht in `docs/architecture.md`.
Lücken in Abhängigkeiten melde bitte zusätzlich beim jeweiligen Projekt bzw. bei RustSec.
