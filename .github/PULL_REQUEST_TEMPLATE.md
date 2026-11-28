## Was ändert sich?

<!-- Kurz beschreiben; Aufgabe aus docs/plan/ bzw. Issue verlinken. -->

## Geänderter Code an Vertrauensgrenzen

<!-- Warden, Portcullis, Keep, Casemate, Render, Cache, Authentifizierung, HTTP-Handler.
     Dateien und Funktionen auflisten, damit Reviewer gezielt lesen können. "keine" ist erlaubt. -->

## Checkliste

- [ ] `scripts/verify.sh` ist grün
- [ ] Tests für jede Änderung (positiv und negativ); Regressionstest für jeden behobenen Fehler
- [ ] Negativtests für jede neue Fähigkeit, `compile_fail`-Doctests für Typ-Garantien
- [ ] Testabdeckung nicht gesunken (`scripts/check-coverage.sh`), Baseline ggf. angehoben
- [ ] Keine neuen Abhängigkeiten ohne Abstimmung im Issue
- [ ] Keine abgeschwächten Lints, kein `unsafe`, keine ignorierten Tests
- [ ] Öffentliche Items dokumentiert, inkl. `# Security`-Abschnitt
- [ ] Architekturänderung? Dann ADR in `docs/adr/`
- [ ] Alle Commits haben ein `Signed-off-by` (DCO, siehe `CONTRIBUTING.md`)

<!-- Sicherheitslücken bitte NICHT hier melden, sondern über SECURITY.md. -->
