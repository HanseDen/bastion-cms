# ADR 0001: Grundentscheidungen

- **Status:** angenommen
- **Datum:** 2026-11-22

## Kontext

BastionCMS soll prüfen, ob sich die Angriffsfläche eines CMS im Stil von TYPO3, Drupal oder
WordPress architektonisch klein halten lässt. Anlass sind wiederkehrende kritische Lücken in
PHP-basierten CMS (u. a. TYPO3-Advisories vom 17.11.2026, aktiv ausgenutzte WordPress-Core-Lücke
CVE-2026-119977). Das Projekt ist privat und wird überwiegend mit Claude Code umgesetzt.

## Entscheidung

1. Kern in Rust, ohne `unsafe`, ohne C-Bibliotheken im Prozess (Ausnahme: Krypto über aws-lc).
2. Extensions ausschließlich als WebAssembly-Komponenten (wasmtime, Component Model) mit Capabilities.
3. Sicherheitsgarantien über Typen: `Authorized<P>` (Warden), `Validated<T>` (Portcullis), `Html` (Render).
4. Serverseitiges Rendering; Headless-API optional und standardmäßig aus; keine npm-Kette zur Laufzeit.
5. Nur PostgreSQL. Multi-Site. Sandbox-Templates ohne Codeausführung.
6. Drei Betriebsprofile (Einzelserver, Verbund, Kubernetes); Valkey und der Operator Castellan sind optional.
7. MFA im Backend ist Pflicht und nicht abschaltbar.
8. Phase 0 beschränkt sich auf den Beweis der These (siehe `docs/plan/phase-0.md`).

## Konsequenzen

- Höherer Aufwand am Anfang (Typen, Negativtests, Guardrails), dafür werden ganze Fehlerklassen
  beim Kompilieren ausgeschlossen.
- Abhängigkeiten werden einzeln freigegeben; das bremst, ist aber Teil der Lieferketten-Strategie.
- KI-gestützte Umsetzung braucht menschliches Review an den Vertrauensgrenzen; das ist im
  Arbeitsablauf (`CLAUDE.md`, Subagent `security-reviewer`) fest eingeplant.

## Offene Entscheidungen

Rich-Text-Editor (JS-Bibliothek oder Rust/WASM), Policy-Engine (Cedar oder eigene DSL),
Lizenz und Governance (inkl. Rolle nach Cyber Resilience Act), Edge-Implementierung,
Extension-Registry.
