# Phase 0 – Beweis der These

**Ziel:** Zeigen, dass ein CMS-Kern so gebaut werden kann, dass eine bösartige Extension und
ein Redakteur mit wenig Rechten nichts außerhalb ihrer Rechte erreichen, und dass ungeprüfte
Daten weder gespeichert noch ausgegeben werden können.

**Umfang:** Profil S (Einzelserver), eine Site, eine Sprache. Kein Valkey, kein Castellan,
keine Headless-API, noch kein Backend-UI und kein Login (kommt in Phase 1 mit MFA).

**Abnahme der Phase:**

1. Die Negativtest-Suite (Abschnitt „Abnahme“ unten) ist grün.
2. `scripts/verify.sh` ist grün, inklusive `cargo deny check`.
3. Der Subagent `security-reviewer` hat den gesamten Kern geprüft; alle Befunde ab „mittel“
   sind behoben oder als ADR begründet.
4. Du hast den Code an den Vertrauensgrenzen selbst gelesen.

---

## So arbeitest du mit Claude Code an einer Aufgabe

Eine Aufgabe pro Sitzung. Ein guter Start-Prompt:

```text
Bearbeite Aufgabe P0-04 aus docs/plan/phase-0.md.
Nutze zuerst den Subagent threat-test-author für die Negativtests,
implementiere dann, führe scripts/verify.sh aus und lass am Ende
den security-reviewer drüberschauen. Frag mich, bevor du Abhängigkeiten hinzufügst.
```

Danach: Abschlussbericht lesen, die genannten Stellen an Vertrauensgrenzen selbst prüfen,
committen.

---

## Abhängigkeiten, die in Phase 0 zur Freigabe anstehen

Jede wird erst eingetragen (`deps-allowlist.txt`), wenn die Aufgabe sie braucht und du
sie geprüft hast. Alle Kandidaten sind reines Rust, außer wo vermerkt.

| Crate | Aufgabe | Zweck | Hinweis |
|---|---|---|---|
| `unicode-normalization` | P0-04 | NFC-Normalisierung | Teil des unicode-rs-Projekts |
| `url` | P0-05 | URL-Parsing nach WHATWG | servo-Projekt |
| `proptest` (dev) | P0-04 | Property-Tests | nur für Tests |
| `serde` | P0-05 | feste DTOs | nur mit `deny_unknown_fields` |
| `wasmtime` | P0-09 | Extension-Host | enthält eigenen Code mit `unsafe`, groß; Updates mit hoher Priorität |
| `wit-bindgen` (Extension-Seite) | P0-09 | Bindings für Test-Extensions | nur im Extension-SDK |
| `minijinja` | P0-12 | Template-Engine | Sandbox-Konfiguration prüfen |
| `sqlx` | P0-11 | PostgreSQL | Features minimal: `postgres`, `runtime-tokio`, `macros`, `migrate`, TLS über rustls |
| `tokio` | P0-11 | Async-Laufzeit | Features minimal halten |
| `axum` | P0-13 | HTTP | baut auf `hyper` |

Vor jeder Freigabe kurz prüfen: Existiert das Crate wirklich unter genau diesem Namen,
wer pflegt es, wie viele Downloads, gibt es RustSec-Einträge, enthält es C-Code?

---

## Aufgaben

Status: ☐ offen · ◐ in Arbeit · ☑ erledigt

### ☑ P0-01 Workspace und Guardrails

Im Starter-Paket enthalten: Workspace, Lints, `clippy.toml`, `deny.toml`, Prüfskripte,
Hooks, Subagents, `CLAUDE.md`.

**Noch zu tun (manuell):** `git init`, ersten Commit anlegen, `cargo install --locked cargo-deny`,
einmal `cargo deny check` ausführen und `deny.toml` ggf. an die installierte Version anpassen.

### ☑ P0-02 Warden: `Authorized<P>` und Policy-Grundgerüst

Im Starter-Paket als Referenzmuster enthalten: versiegelter `Permission`-Trait,
`Authorized<P>` ohne Konstruktor, `PolicyEngine` mit Grants auf Site- und Seitenebene,
standardmäßig verweigert. `compile_fail`-Doctests belegen: kein Fälschen, kein Klonen,
keine eigenen Permissions.

**Bitte selbst lesen:** `crates/bastioncms-warden/src/lib.rs`.

### ☐ P0-03 Warden: Seitenbaum-Teilbäume und Rollen

**Ziel:** Grants auf einen Teilbaum („alles unter /presse“) und Rollen als Bündel von Grants.

- Der Teilbaum wird über eine vom Domain-Crate gelieferte Abstammungsfunktion geprüft,
  nicht über Pfad-Strings.
- Rollen sind Daten, keine Codepfade; eine Rolle ohne Grants erlaubt nichts.

**Abnahme (Negativtests):** Grant auf /presse erlaubt /presse/2026, aber nicht /pressearchiv,
nicht /karriere und nicht die Site; verschobene Seiten verlieren bzw. gewinnen Rechte
entsprechend ihrer neuen Position; zyklische Bäume werden abgelehnt statt endlos durchlaufen.

### ☐ P0-04 Portcullis: Unicode-Normalisierung und Property-Tests

**Ziel:** NFC-Normalisierung in `validate_plain_text`, Property-Tests für die Validierung.

- Reihenfolge: Bytegrenze → Normalisierung → Zeichenprüfung → Trim → Längenprüfung.
- Zero-Width-Zeichen (U+200B bis U+200D, U+FEFF) und Variation Selectors per Konfiguration
  ablehnen (Standard: ablehnen).

**Abnahme:** Property-Test „jede akzeptierte Ausgabe enthält keine Steuer- und Bidi-Zeichen
und ist NFC“; Property-Test „validieren ist idempotent“; Tests für Homoglyphen-Kombinationen.
**Neue Abhängigkeiten:** `unicode-normalization`, `proptest` (dev).

### ☐ P0-05 Portcullis: Schema-Validierung für Inhaltstypen

**Ziel:** Ein Inhaltstyp (zunächst „Seite“ mit Titel, Slug, Teaser, Link) wird gegen ein
Schema validiert. Felder: `text`, `slug`, `link`, `select`.

- Links: nur `https`, `mailto`, `tel` und interne Referenzen (`page:<id>`); Parsing über `url`.
- Slugs: nur `[a-z0-9-]`, keine führenden oder doppelten Bindestriche, Längenlimit.
- DTOs mit `#[serde(deny_unknown_fields)]`; unbekannte Felder führen zur Ablehnung.

**Abnahme:** `javascript:`, `data:`, `JaVaScRiPt:`, `java\tscript:`, `//evil.example`,
`https://user:pass@…` werden abgelehnt; interne Referenzen auf eine fremde Site werden abgelehnt;
ein Payload mit zusätzlichem Feld wird abgelehnt.
**Neue Abhängigkeiten:** `url`, `serde`.

### ☐ P0-06 Render: `Html`-Typ und Rich-Text-AST

**Ziel:** Ein Rich-Text-AST (Absatz, Überschrift 2–4, Liste, Link, fett, kursiv) und ein
Renderer, der daraus `Html` erzeugt. Text wird immer kodiert.

- `Html` ist nur in `bastioncms-render` konstruierbar (`compile_fail`-Test).
- Links im AST sind bereits validierte Links aus P0-05.
- Verschachtelungstiefe und Knotenanzahl sind begrenzt.

**Abnahme:** Ein Test-Korpus mit typischen XSS-Payloads (Tags, Attribute, Entities,
Unicode-Escapes) erscheint ausschließlich kodiert in der Ausgabe; zu tiefe Bäume werden
abgelehnt; Fuzz-Target für den Renderer angelegt (siehe P0-14).

### ☐ P0-07 Keep: Repository-Trait und Inhaltsmodell

**Ziel:** Aus dem In-Memory-Beispiel wird ein Trait `ContentRepository`, das ganze Inhaltsdatensätze
speichert. Jede Schreibmethode verlangt `&Authorized<…>` und `Validated<…>` und erzeugt einen
Audit-Eintrag; das Ziel wird immer aus dem Token genommen.

**Abnahme:** Kein Schreibweg ohne Token oder ohne `Validated` (`compile_fail`); eine abgelehnte
Aktion erzeugt keinen Audit-Eintrag; ein Token für Seite A schreibt nie Seite B.

### ☐ P0-08 Domain: Seitenbaum und Workflow als Typestate

**Ziel:** Seiten anlegen, verschieben, löschen; Workflow `Draft → InReview → Approved → Published`
als Typen. Veröffentlichen ist nur auf `Approved` definiert.

**Abnahme:** `compile_fail`-Tests für „Draft direkt veröffentlichen“; Verschieben unter einen
eigenen Nachkommen wird abgelehnt; Löschen einer Seite mit Kindern verlangt eine
ausdrückliche Entscheidung (rekursiv oder Ablehnung).

### ☐ P0-09 Casemate: wasmtime einbetten, WIT-Welt v0

**Ziel:** Eine Komponente mit der Welt `hook-extension` (Hook `before-save`, Rückgabe
`accept | reject(string) | enrich(patches)`) laden und ausführen.

- Nur vorkompilierte, signierte Module laden; ein Modul mit unbekannten Imports wird beim
  Laden abgelehnt.
- Limits: Speicher pro Instanz, Rechenzeit über Epoch-Unterbrechung, frische Instanz pro Aufruf.
- Kein WASI-Dateisystem, keine Sockets, keine Uhr mit hoher Auflösung.

**Abnahme:** Test-Extensions (im Repo unter `test-extensions/`): eine harmlose, eine mit
Endlosschleife, eine mit Speicherbombe, eine mit unerlaubtem Import. Nur die harmlose läuft
durch; die anderen werden abgebrochen bzw. abgelehnt, der Host bleibt stabil.
**Neue Abhängigkeiten:** `wasmtime`, für die Test-Extensions `wit-bindgen`.

### ☐ P0-10 Casemate: Capabilities und Schnittmenge mit Benutzerrechten

**Ziel:** Host-Funktion `content.get` und das `enrich`-Ergebnis werden gegen das Manifest der
Extension und die Rechte des auslösenden Benutzers geprüft. Patches laufen erneut durch die
Firewall (P0-04/05).

**Abnahme:** Eine Extension ohne `content.read:event` liest keine Events; eine Extension mit
`content.write` auf Feld `slug` kann `title` nicht ändern; eine Extension kann über den Hook keine
Seite ändern, die der Benutzer nicht bearbeiten darf (Confused Deputy); ein Patch mit
`javascript:`-Link wird von der Firewall abgelehnt.

### ☐ P0-11 Keep: PostgreSQL für Profil S

**Ziel:** `ContentRepository` auf PostgreSQL mit `sqlx`, Migrationen, getrennten Rollen
(`bastion_delivery` nur lesend, `bastion_backend`, `bastion_migrate`), Row-Level-Security nach Site,
Audit-Tabelle nur anfügbar.

**Abnahme:** Integrationstests gegen eine lokale Test-Datenbank (per Skript gestartet, kein
Netzwerk nach außen): Delivery-Rolle kann nicht schreiben; RLS verhindert Zugriff auf fremde Site
auch bei absichtlich falscher Abfrage; `UPDATE`/`DELETE` auf Audit schlägt fehl.
**Neue Abhängigkeiten:** `sqlx`, `tokio`.

### ☐ P0-12 Render: Template-Sandbox

**Ziel:** Templates für Seite und Inhaltselemente mit automatischem Escaping; kein `raw`-Filter,
kein Dateizugriff außerhalb des Theme-Verzeichnisses; Limits für Laufzeit, Rekursion, Ausgabegröße.
Ein Linter lehnt Inline-Skripte und `on*`-Attribute ab.

**Abnahme:** Ein Template mit `{{ value|safe }}` o. Ä. lässt sich nicht laden; `include "../../etc/passwd"`
wird abgelehnt; eine endlose Template-Rekursion wird abgebrochen; der Linter findet `<script>`
und `onclick=`.
**Neue Abhängigkeiten:** `minijinja`.

### ☐ P0-13 Minimale Auslieferung (Gatehouse) und CLI (Mason)

**Ziel:** Ein Binary liefert eine Seite aus PostgreSQL über die Template-Sandbox aus;
eine CLI legt Site, Seiten und Inhalte mit einem Service-Principal an (alle Schreibvorgänge über
Warden, Portcullis und Keep). Sicherheits-Header inklusive CSP mit Nonce.

**Abnahme:** Unbekannte Hosts → 404 ohne Details; Pfade mit `..`, `%2e%2e`, doppelten
Schrägstrichen oder Steuerzeichen werden abgelehnt; unbekannte Query-Parameter landen nicht in
der Antwort; alle Sicherheits-Header sind gesetzt (Test prüft jeden einzeln).
**Neue Abhängigkeiten:** `axum` (und damit `hyper`).

### ☐ P0-14 Fuzzing

**Ziel:** `cargo-fuzz`-Targets für `validate_plain_text`, Link-Parsing, Rich-Text-Renderer,
Template-Linter und Pfad-Normalisierung. Kurzlauf (z. B. 60 s pro Target) als eigenes Skript.

**Hinweis:** `cargo-fuzz` braucht eine Nightly-Toolchain; das Fuzzing läuft daher getrennt von
`verify.sh` und nutzt die Nightly-Toolchain nur dafür.

### ☐ P0-15 Abschluss-Review der Phase

**Ziel:** `security-reviewer` über alle Crates; Befunde abarbeiten; ADR „Ergebnis Phase 0“
schreiben: Was hat die These bestätigt, wo war die Angriffsfläche größer als erwartet,
was ändert sich für Phase 1?

---

## Abnahme: die Negativtest-Suite der Phase

Am Ende von Phase 0 muss es für jeden dieser Angriffe mindestens einen Test geben, der ihn abwehrt:

| # | Angriff | Wo abgewehrt |
|---|---|---|
| A1 | Redakteur bearbeitet Seite außerhalb seines Teilbaums | Warden (P0-03) |
| A2 | Token für Seite A wird für Seite B verwendet | Keep (P0-07) |
| A3 | Ungeprüfter Text wird gespeichert | Typsystem (`compile_fail`, P0-07) |
| A4 | XSS über Titel, Rich Text oder Link | Portcullis + Render (P0-05, P0-06) |
| A5 | Trojan Source / Bidi-Zeichen in Titeln | Portcullis (P0-04) |
| A6 | `javascript:`-Link in allen Schreibweisen | Portcullis (P0-05) |
| A7 | Extension liest Inhalte ohne Capability | Casemate (P0-10) |
| A8 | Extension ändert Felder außerhalb ihrer Capability | Casemate + Portcullis (P0-10) |
| A9 | Extension verschafft Benutzer mehr Rechte (Confused Deputy) | Casemate + Warden (P0-10) |
| A10 | Extension legt Host lahm (Endlosschleife, Speicher) | Casemate (P0-09) |
| A11 | Template gibt Daten unkodiert aus oder liest Dateien | Render (P0-12) |
| A12 | Delivery-Rolle schreibt in die Datenbank | PostgreSQL-Rollen (P0-11) |
| A13 | Zugriff auf fremde Site per SQL | Row-Level-Security (P0-11) |
| A14 | Audit-Eintrag wird geändert oder gelöscht | PostgreSQL-Rechte (P0-11) |
| A15 | Pfad-Traversal oder Host-Header-Tricks bei der Auslieferung | Gatehouse (P0-13) |
