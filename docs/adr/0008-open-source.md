# ADR 0008: Open Source unter Apache-2.0 OR MIT, Beiträge per DCO

- **Status:** angenommen
- **Datum:** 2026-11-28

## Kontext

BastionCMS war als privates Forschungsprojekt angelegt; die Lizenz stand als offene
Entscheidung im Konzept (Platzhalter AGPL-3.0-only). Das Projekt soll Open Source werden.
Ein Sicherheitskonzept, das andere prüfen, angreifen und übernehmen können, ist
glaubwürdiger als ein verschlossenes.

## Entscheidung

1. **Lizenz:** `Apache-2.0 OR MIT` (Dual-Lizenz, Standard im Rust-Ökosystem). Dateien
   `LICENSE-APACHE` und `LICENSE-MIT`; `license` in `Cargo.toml` entsprechend.
2. **Copyright:** „The BastionCMS Contributors“; jeder behält das Urheberrecht an seinen
   Beiträgen.
3. **Beiträge:** Developer Certificate of Origin 1.1, `Signed-off-by` in jedem Commit.
   Kein CLA. Inbound = Outbound (Beiträge stehen unter derselben Dual-Lizenz).
   Das Sign-off setzt immer ein Mensch, nie ein KI-Werkzeug.
4. **Hosting:** GitHub. Sicherheitsmeldungen ausschließlich über GitHub Private
   Vulnerability Reporting (`SECURITY.md`), Veröffentlichung als GitHub Security Advisory.
5. **Verhaltenskodex:** Contributor Covenant 2.1.
6. **Extensions und Themes** Dritter dürfen beliebig lizenziert werden; die WIT-Schnittstellen
   und das Extension-SDK stehen unter derselben Dual-Lizenz.

## Sicherheitsfolgen

- Der Quellcode ist öffentlich: Angreifer können den Kern genauso lesen wie Verteidiger.
  Das Konzept setzt bewusst nicht auf Geheimhaltung (Kerckhoffs-Prinzip).
- Öffentliches Repository: keine personenbezogenen Daten, internen Hostnamen oder Zugangsdaten
  in Code, Doku, Tests und Commit-Historie (Regel in `CLAUDE.md`).
- Die Lieferkette für Beiträge wird größer: Pull Requests von außen laufen durch
  `scripts/verify.sh`, Review an Vertrauensgrenzen und DCO. CI für Pull Requests aus Forks
  bekommt keine Secrets.
- `deny.toml` erlaubt die Lizenzen der Abhängigkeiten weiterhin nur per Allowlist; die
  Projektlizenz selbst muss dort nicht stehen.

## Konsequenzen

- Freizügige Lizenz: maximale Verbreitung, auch kommerzielle und proprietäre Nutzung
  einschließlich SaaS ohne Rückfluss von Änderungen.
- Ohne CLA ist eine spätere Lizenzänderung nur mit Zustimmung aller Beitragenden möglich.
- Cyber Resilience Act: Solange das Projekt nicht monetarisiert wird, ist es freie Software
  ohne Herstellerpflichten. Wer BastionCMS kommerziell anbietet (Support, Hosting), wird
  selbst Hersteller. Stewardship-Pflichten entstehen erst, wenn eine juristische Person das
  Projekt dauerhaft unterstützt. Träger (Stiftung, Verein, Firma) bleibt offen.

## Verworfene Alternativen

- **AGPL-3.0-only:** schützt vor geschlossenen SaaS-Forks, schreckt aber viele Anwender ab
  und bräuchte eine Ausnahme für Extensions an der WIT-Schnittstelle.
- **MPL-2.0:** guter Kompromiss, im Rust-Ökosystem aber unüblich.
- **CLA:** würde spätere Lizenzwechsel erleichtern, ist aber eine Hürde für Beitragende und
  braucht Verwaltung.
