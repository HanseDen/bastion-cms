# Phase 0 – Beweis der These

**Ziel:** Zeigen, dass ein CMS-Kern so gebaut werden kann, dass eine bösartige Extension und
ein Redakteur mit wenig Rechten nichts außerhalb ihrer Rechte erreichen, und dass ungeprüfte
Daten weder gespeichert noch ausgegeben werden können.

**Umfang:** eine Site, eine Sprache, lokal lauffähig (Compose und k3d/kind, ADR 0006).
Kein Castellan, keine Headless-API, noch kein Backend-UI und kein Login (kommt in Phase 1 mit MFA).
Valkey ist in der lokalen Umgebung dabei, der Cache selbst wird in Phase 1 umgesetzt (ADR 0003).

**Prioritäten:** Sicherheit > Datenintegrität > Performance > Funktionsumfang > Komfort (ADR 0002).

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

### ☑ P0-03 Warden: Seitenbaum-Teilbäume und Rollen

**Ziel:** Grants auf einen Teilbaum („alles unter /presse“) und Rollen als Bündel von Grants.

- Der Teilbaum wird über eine vom Domain-Crate gelieferte Abstammungsfunktion geprüft,
  nicht über Pfad-Strings.
- **Vorgezogen aus P0-08:** minimaler Seitenbaum in `bastioncms-domain` (Eltern-Beziehung,
  Abstammungsprüfung mit Tiefenlimit und Zyklenerkennung, keine I/O). P0-08 baut darauf auf.
- Rollen sind Daten, keine Codepfade; eine Rolle ohne Grants erlaubt nichts.
- Token nach ADR 0007 an die Schreibtransaktion binden (sonst TOCTOU beim Verschieben von Seiten).

**Ergebnis:** `Authorized<'b, P>` ist über eine invariante Lebensdauer (`Brand`) an eine
Arbeitseinheit gebunden und speichert Baumversion, Policy-Version und Entscheidungsgrundlage
(bei Teilbäumen die Kette der Vorfahren). Rollennamen sind auf `[a-z0-9_.-]{1,64}` beschränkt;
der Baum hat Grenzen für Tiefe (64) und Seitenzahl (100 000).

**Abnahme (Negativtests):** Grant auf /presse erlaubt /presse/2026, aber nicht /pressearchiv,
nicht /karriere und nicht die Site; verschobene Seiten verlieren bzw. gewinnen Rechte
entsprechend ihrer neuen Position; zyklische Bäume werden abgelehnt statt endlos durchlaufen.

### ☑ P0-04 Portcullis: Unicode-Normalisierung und Property-Tests

**Ziel:** NFC-Normalisierung in `validate_plain_text`, Property-Tests für die Validierung.

- Reihenfolge: Bytegrenze → Normalisierung → Zeichenprüfung → Trim → Längenprüfung.
- Zero-Width-Zeichen (U+200B bis U+200D, U+FEFF) und Variation Selectors per Konfiguration
  ablehnen (Standard: ablehnen).

**Abnahme:** Property-Test „jede akzeptierte Ausgabe enthält keine Steuer- und Bidi-Zeichen
und ist NFC“; Property-Test „validieren ist idempotent“; Tests für Homoglyphen-Kombinationen.
**Neue Abhängigkeiten:** `unicode-normalization`, `proptest` (dev).

**Ergebnis:** Zusätzlich zur Aufgabe werden alle `Default_Ignorable_Code_Point`-Zeichen,
Braille-Leerzeichen, nicht zugewiesene und private Codepunkte abgelehnt; Joiner und
Variation Selectors sind nur an Positionen mit legitimer Verwendung erlaubt; Marks und
Joiner pro Basiszeichen sind begrenzt; Tabs sind konfigurierbar (Standard: abgelehnt).

### ☑ P0-05 Portcullis: Schema-Validierung für Inhaltstypen

**Ziel:** Ein Inhaltstyp (zunächst „Seite“ mit Titel, Slug, Teaser, Link) wird gegen ein
Schema validiert. Felder: `text`, `slug`, `link`, `select`.

- Links: nur `https`, `mailto`, `tel` und interne Referenzen (`page:<id>`); Parsing über `url`.
- Slugs: nur `[a-z0-9-]`, keine führenden oder doppelten Bindestriche, Längenlimit.
- DTOs mit `#[serde(deny_unknown_fields)]`; unbekannte Felder führen zur Ablehnung.
- `Validated` ist an den Kontext gebunden (Site, Schema-Version, ADR 0007); Grenzwerte entstehen
  nur aus der Deployment-Basis und lassen sich nur verschärfen (I9).

**Ergebnis:** `validate_link` (nur druckbares ASCII vor dem Parser, Hostnamen mit mindestens
zwei LDH-Labels, kein Punkt am Ende, keine Zeichen `"<>'` in der Serialisierung, Länge auch
nach der Serialisierung), `SafeLink` undurchsichtig und an die Site gebunden; `validate_page`
mit DTO nur in Map-Form (abgeleitetes `Deserialize` nimmt sonst auch Arrays an);
`TextLimits::tighten` als größte untere Schranke; `PageRecord` trägt Site, Schema-Version und
Schema-Fingerabdruck, die Keep gegen den eigenen Stand prüft. Layout-Optionen folgen den
Slug-Regeln.

**Abnahme:** `javascript:`, `data:`, `JaVaScRiPt:`, `java\tscript:`, `//evil.example`,
`https://user:pass@…` werden abgelehnt; interne Referenzen auf eine fremde Site werden abgelehnt;
ein Payload mit zusätzlichem Feld wird abgelehnt.
**Neue Abhängigkeiten:** `url`, `serde`.

### ☑ P0-06 Render: `Html`-Typ und Rich-Text-AST

**Ziel:** Ein Rich-Text-AST (Absatz, Überschrift 2–4, Liste, Link, fett, kursiv) und ein
Renderer, der daraus `Html` erzeugt. Text wird immer kodiert.

- `Html` ist nur in `bastioncms-render` konstruierbar (`compile_fail`-Test).
- Klären, wo der Sanitizer für externe Fragmente liegt: Er erzeugt `Html`, gehört also nach
  `bastioncms-render` (nicht nach Portcullis, das unterhalb von Render liegt).
- Benchmark (`criterion`) für das Rendern eines typischen Rich-Text-Dokuments.
- Links im AST sind bereits validierte Links aus P0-05.
- Verschachtelungstiefe und Knotenanzahl sind begrenzt.
- Eingebettete Textwerte werden bidi-isoliert ausgegeben (`<bdi>` bzw. `dir="auto"`), damit
  rechts-nach-links-Text eines Werts nicht in den umgebenden Text überläuft (Review P0-04).

**Ergebnis:** `Html` nur in Render konstruierbar; Grenzen für Tiefe (16), Knoten (10 000) und
Ausgabegröße (1 MiB); interne Links nur für die gerenderte Site und nur mit sicherem Pfad,
verschachtelte Links nur als Label. **Offen:** Text-Knoten im Rich Text dürfen nicht getrimmt
werden (heute gehen Leerzeichen zwischen Inline-Elementen verloren); das gehört zur
Validierung von `Validated<RichText>`, die beim Parsen auch die Tiefe begrenzen muss, damit
abgeleitete `Drop`/`Clone`/`Debug` nicht tief rekursieren.

**Abnahme:** Ein Test-Korpus mit typischen XSS-Payloads (Tags, Attribute, Entities,
Unicode-Escapes) erscheint ausschließlich kodiert in der Ausgabe; zu tiefe Bäume werden
abgelehnt; Fuzz-Target für den Renderer angelegt (siehe P0-14).

### ☑ P0-07 Keep: Repository-Trait und Inhaltsmodell

**Ziel:** Aus dem In-Memory-Beispiel wird ein Trait `ContentRepository`, das ganze Inhaltsdatensätze
speichert. Jede Schreibmethode verlangt `&Authorized<…>` und `Validated<…>` und erzeugt einen
Audit-Eintrag; das Ziel wird immer aus dem Token genommen.

- Lesender und schreibender Teil in getrennten Crates bzw. Modulen mit getrennten Traits,
  damit Delivery später nur den lesenden Teil einbindet (ADR 0006).
- Schreibmethoden arbeiten in einem Transaktionsobjekt, an das das Token gebunden ist (ADR 0007).
  Keep erzeugt die Brand selbst und nimmt keine Brand von außen an.
- **Review P0-03 (H1, M1):** Der Baum, den `authorize` erhält, stammt vom Aufrufer. Keep prüft
  deshalb beim Schreiben in der Transaktion gegen den eigenen Stand: Baumversion,
  Policy-Version und bei `DecisionBasis::Subtree` jede Eltern-Beziehung der Kette.
  Negativtest: Token aus einem erfundenen Baum mit korrekter Versionsnummer wird abgelehnt,
  ohne Audit-Eintrag.

**Ergebnis:** `InMemoryContentStore::transaction` erzeugt die Brand selbst und rollt bei einem
Fehler alles zurück. `save_page` nimmt nur `Validated<PageRecord>` und ein Token derselben
Transaktion; geprüft werden Site, Schema-, Policy- und Baumversion sowie die Kette der
Vorfahren. Nach der Abschluss-Review hält Keep Policy und Bäume selbst, Tokens entstehen nur über
`Transaction::authorize`, die Brand der Transaktion wird nicht herausgegeben. Verschieben
folgt ADR 0009 (angenommen): standardmäßig mit Vier-Augen-Prinzip als Antrag und Freigabe
(`request_move`/`approve_move`/`reject_move`), installationsweit abschaltbar, pro Site nur
wieder einschaltbar. P0-11 braucht dafür eine Tabelle offener Anträge. Rollback auch bei Panic, keine wiederverwendeten
Revisionsnummern, eindeutige Slugs unter Geschwistern, Schema-Vergleich auf Gleichheit.
Ein eigener Repository-Trait folgt mit der PostgreSQL-Implementierung (P0-11),
wenn die asynchrone Form der Transaktion feststeht.

**Abnahme:** Kein Schreibweg ohne Token oder ohne `Validated` (`compile_fail`); eine abgelehnte
Aktion erzeugt keinen Audit-Eintrag; ein Token für Seite A schreibt nie Seite B; ein Token
überlebt seine Transaktion nicht (`compile_fail`).

### ☑ P0-08 Domain: Seitenbaum und Workflow als Typestate

**Ziel:** Aufbauend auf dem minimalen Seitenbaum aus P0-03: Seiten anlegen, verschieben, löschen; Workflow `Draft → InReview → Approved → Published`
als Typen. Veröffentlichen ist nur auf `Approved` definiert.

- Löschen erhöht die Baumversion; eine wiederverwendete `PageId` erbt keine alten Tokens
  (Review P0-03, N5).

**Ergebnis:** `PageTree::delete` mit `DeleteMode::{RefuseIfChildren, Recursive}` (kein Standard),
Workflow `Content<S>` mit `ReviewRule::{FourEyes, SelfApprovalAllowed}`. Die Übergänge muss
P0-11 zusätzlich in der Datenbank erzwingen, weil gespeicherte Zustände als Laufzeitwerte
geladen werden.

**Abnahme:** `compile_fail`-Tests für „Draft direkt veröffentlichen“; Verschieben unter einen
eigenen Nachkommen wird abgelehnt; Löschen einer Seite mit Kindern verlangt eine
ausdrückliche Entscheidung (rekursiv oder Ablehnung).

### ☑ P0-09 Casemate: wasmtime einbetten, WIT-Welt v0

**Ziel:** Eine Komponente mit der Welt `hook-extension` (Hook `before-save`, Rückgabe
`accept | reject(string) | enrich(patches)`) laden und ausführen.

- Signierte `.wasm`-Komponenten beim Start prüfen (Signatur, Hash) und kompilieren; keine
  vorkompilierten Artefakte, kein `unsafe`, kein Dateicache (ADR 0005). Ein Modul mit unbekannten
  Imports wird beim Laden abgelehnt.
- Messen: Kompilierzeit pro Komponente und Kosten für Instanziierung plus Aufruf
  (Ziel < 1 ms ohne eigene Rechenzeit, ADR 0002).
- Limits: Speicher pro Instanz, Rechenzeit über Epoch-Unterbrechung, frische Instanz pro Aufruf.
- Kein WASI-Dateisystem, keine Sockets, keine Uhr mit hoher Auflösung.

**Abnahme:** Test-Extensions (im Repo unter `test-extensions/`): eine harmlose, eine mit
Endlosschleife, eine mit Speicherbombe, eine mit unerlaubtem Import. Nur die harmlose läuft
durch; die anderen werden abgebrochen bzw. abgelehnt, der Host bleibt stabil.
**Neue Abhängigkeiten:** `wasmtime`, für die Test-Extensions `wit-bindgen`.

**Vorbereitet (2026-11-29):** freigegeben sind `wasmtime` 51 (Features `runtime`, `cranelift`,
`component-model`, `std`; ohne `cache`, WASI und `async`), `ed25519-dalek`, `sha2`, für die Gäste
`wit-bindgen` und `dlmalloc`. wasmtime baut auf Linux `helpers.c` (67 Zeilen, nur schwache
Symbole); Version und Hash stehen in `c-deps-allowlist.txt`, `check-no-c-deps.sh` prüft jetzt
den tatsächlich gebauten Graphen. Test-Extensions liegen in `test-extensions/` (eigener
Workspace, je Gast eine Datei `build-target`) und werden von `scripts/build-test-extensions.sh`
gebaut. Ergebnis der Probe: Ein Rust-Gast mit `std` auf `wasm32-wasip2` importiert 14
WASI-Schnittstellen (gut als Extension „unerlaubter Import“); die harmlose Extension ist daher
`no_std` auf `wasm32-unknown-unknown` mit `dlmalloc`, ohne eigenes `unsafe`, und wird mit
`wasm-tools component new` zur Komponente (keine Importe). Der Signierschlüssel der Tests wird
aus einem im Test stehenden, als „nur Test“ markierten Seed erzeugt.

**Ergebnis:** WIT-Welt `hook-extension` v0 in `crates/bastioncms-casemate/wit/`:
`before-save(title, slug, teaser) -> result<_, string>`; Änderungsvorschläge meldet die Extension
einzeln über die Host-Funktion `outcome.add-patch(field, value)`. `ExtensionHost` prüft beim
Laden in dieser Reihenfolge Größe, SHA-256, Ed25519-Signatur (`verify_strict`, mit
Domänen-Präfix und Extension-Name im signierten Text) und kompiliert erst danach; dann prüft es
die Welt strukturell: einziger erlaubter Import ist `outcome` mit genau `add-patch`, Exporte
müssen exakt passen. Pro Aufruf frischer Store und frische Instanz; Speicher und
Tabellenelemente werden über alle Speicher und Tabellen summiert begrenzt (eigener
`ResourceLimiter`), die Frist läuft über Epoch-Unterbrechung (Ticker-Thread, 5 ms). Ergebnisse
sind `ExtensionText` (nur über `into_untrusted` lesbar) und größenbegrenzt. Grenzwerte lassen
sich nur verschärfen. Test-Extensions: harmlos, Endlosschleife, Speicherbombe, Patch-Flut,
WASI-Import, falsche Welt, zusätzliche Funktion im erlaubten Interface, falsche Version,
zusätzlicher Export, falscher Ergebnistyp; nur die harmlose läuft,
der Host bleibt danach verfügbar.

Review (security-reviewer): **H1** behoben. Ein dynamisch (`Val`) gelesenes Ergebnis wurde
vollständig in Host-Speicher kopiert, bevor eine Größenprüfung griff, und Strings durften
denselben Gastspeicher mehrfach referenzieren (Verstärkung bis in den TiB-Bereich, OOM des
Backends). Listen in Rückgabewerten sind deshalb abgeschafft: Patches kommen einzeln über
`add-patch`, der Host liest beide Strings während dieses Aufrufs (`WasmStr`, Länge vor dem
Kopieren geprüft) und bricht nach `MAX_PATCHES` ab. Hinweis: wasmtime 51 führt `post_return`
automatisch am Ende von `call` aus, `WasmStr`/`WasmList` aus Rückgabewerten zeigen danach auf
freigegebenen Gastspeicher und dürfen nicht verwendet werden. **L1** behoben (Limits als Summe).

Nachprüfung: H1 und L1 bestätigt, kein Fehlerpfad führt zu `Accept`. Umgesetzt: Das Ergebnis
wird in `assemble` gebildet, das bei markiertem Fehlversuch immer ablehnt (N2, Unit-Test);
weitere Negativtests der Weltprüfung (`outcome@0.1.1`, zusätzlicher Export, `result<string,
string>`) (N3). Dokumentiert: Host-Speicher je Aufruf außerhalb des Limiters (Patches,
Ablehnungsgrund, UTF-8-Prüfung bzw. Umkodierung vor der Längenprüfung; einmal je Aufruf,
begrenzt durch das Speicherlimit des Gasts) und dass Patches aus der Instanziierung zum Aufruf
gehören (N1).

Messung (`cargo run --release -p bastioncms-casemate --example measure`, lokaler Rechner):
Laden inkl. Kompilieren 8–14 ms je Komponente (9–16 KB); Instanziierung plus Aufruf mit frischer
Instanz p50 10,3 µs, p99 20,7 µs (Ziel < 1 ms erreicht). Der Pooling-Allocator ist damit vorerst
nicht nötig (Feature nicht aktiviert).

Offen (niedrig, aus der Review):
- **L2:** Komponenten-interne Ressourcentypen (`resource.new` in einer Schleife) belegen
  Host-Speicher in der Handle-Tabelle außerhalb des `ResourceLimiter`, begrenzt nur durch die
  Frist. Klären, ob wasmtime eine Obergrenze hat; sonst Komponenten mit Ressourcentypen ablehnen.
- **L3:** Kompilierzeit und -speicher signierter Komponenten sind unbegrenzt (Start-DoS nur mit
  gültiger Signatur).
- **N1 → P0-10:** erledigt (Capabilities in der signierten Nachricht, Format v1). Version/Widerruf
  und Bindung von Schlüsseln an Namensräume für Phase 1.
- `cargo deny` prüft den Workspace `test-extensions/` nicht (nur Testcode in der Sandbox).
- Ein Flag „im Hook“, das `add-patch` außerhalb von `before-save` ablehnt, wäre eine
  Härtung (N1); ein Test braucht eine Komponente mit `start`-Funktion (WAT-Werkzeug).
- Weitere Varianten der Weltprüfung ohne eigenen Test: Typ-/Ressourcenexport in `outcome`,
  `add-patch` mit Ergebnis, vertauschten Parametern oder `async` (Code lehnt sie ab).
- Ein Timeout während der Instanziierung (Endlosschleife in einer `start`-Funktion) ist nicht
  eigens getestet; die Frist gilt ab Instanziierung.

### ☑ P0-10 Casemate: Capabilities und Schnittmenge mit Benutzerrechten

**Ziel:** Host-Funktion `content.get` und das `enrich`-Ergebnis werden gegen das Manifest der
Extension und die Rechte des auslösenden Benutzers geprüft. Patches laufen erneut durch die
Firewall (P0-04/05).

**Abnahme:** Eine Extension ohne `content.read:event` liest keine Events; eine Extension mit
`content.write` auf Feld `slug` kann `title` nicht ändern; eine Extension kann über den Hook keine
Seite ändern, die der Benutzer nicht bearbeiten darf (Confused Deputy); ein Patch mit
`javascript:`-Link wird von der Firewall abgelehnt.

**Ergebnis:** `Capabilities` (`content.read:<typ>`, `content.write` je Feld `title`, `slug`,
`teaser`, `link`; leer = nichts erlaubt) sind Teil der signierten Nachricht (Format v1, Befund N1
aus P0-09); ein Manifest kann nicht mehr beanspruchen, als signiert ist. Neue Host-Schnittstelle
`content.get(page)`: Der Host autorisiert `ReadDraft` für den auslösenden Benutzer mit Policy und
Seitenbaum des Kontexts, liest dann über `ContentReader` (nimmt nur ein `Authorized<ReadDraft>`)
und prüft danach den Inhaltstyp gegen die Capability. Jede Verweigerung ist `none`, wie eine
fehlende Seite; höchstens `MAX_READS` (16) Lesezugriffe je Aufruf. `add-patch` prüft den Feldnamen
gegen die Capability, bevor der Wert gelesen wird; ein Feld außerhalb lässt den ganzen Aufruf
scheitern (`CallError::NotPermitted`). `save_page_with_hooks` legt die Reihenfolge fest:
`EditContent` des Benutzers in der Transaktion (ohne Recht läuft kein Hook), Vergleich der
Policy-Version der Hook-Kette mit der des Tokens, Hooks der Reihe nach, Patches in die rohe
Eingabe, Firewall, Speichern mit demselben Token. Test-Extension `reader` und neue Sondertitel in
`harmless`.

Review (security-reviewer): **M1** behoben. Die Hook-Kette nahm eine Policy von außen an und
verglich nur die Versionsnummer; eine andere Policy mit gleicher Nummer hätte Leserechte
erweitert. Jetzt liest der Host immer mit Policy und Seitenbaum der Transaktion
(`Transaction::policy`). **L1** behoben: `ContentItem` nennt Site und Seite, der Host verwirft
Antworten für eine andere als die angefragte Seite. **L2** behoben: `HookContext::new` und
`before_save` sind crate-intern, nur `save_page_with_hooks` ruft Hooks auf. **N1** behoben:
Lesezugriffe prüfen die Frist per Wanduhr (Host-Code unterliegt keiner Epoch-Unterbrechung).

Messung (`--example measure`, Site mit 1000 Seiten, In-Memory-Store): Speichern ohne Hook p50
22,6 µs, mit einem Hook p50 80,5 µs, p99 181,7 µs. Der Hook kostet also rund 60 µs, davon
etwa 10 µs Instanz und Aufruf, der Rest sind die Kopien von Baum und Policy je Speichervorgang
(Ziel < 1 ms erreicht).

Offen:
- **L3:** Das Audit nennt nicht, welche Extension welches Feld geändert hat (I13). Wird mit der
  Audit-Tabelle in P0-11 umgesetzt.
- Baum und Policy werden je Speichervorgang kopiert (`'static` für den Store von wasmtime);
  bei sehr großen Sites durch geteilte, versionierte Snapshots ersetzen.
- `HookOutcome`/`FieldPatch` haben öffentliche Felder; außerhalb erzeugte Werte erreichen die
  Pipeline nicht, private Felder wären trotzdem sauberer (N3).
- Freigabe der Capabilities pro Site durch einen Administrator (Architektur, „Freigabe“) folgt
  mit dem Backend.
- Ein speichergestützter `ContentReader` folgt mit P0-11.

### ☑ P0-11 Keep: PostgreSQL

**Ziel:** `ContentRepository` auf PostgreSQL mit `sqlx`, Migrationen, getrennten Rollen
(`bastion_delivery` nur lesend, `bastion_backend`, `bastion_migrate`), Row-Level-Security nach Site,
Audit-Tabelle nur anfügbar.

- Nicht aus der In-Memory-Referenz übernehmen (Review P0-07): Kopie des ganzen Stores pro
  Transaktion, `subtree` über den ganzen Baum, `slug_taken` über alle Sites. Stattdessen
  echte Transaktionen, Kinder-Index bzw. rekursive Abfrage, `UNIQUE (site, parent, slug)`.
  Policy-Wechsel und neue Sites nur über die CLI, mit Audit-Eintrag.
- `with_brand` ist synchron; für `sqlx` braucht es eine asynchrone Variante nach dem Muster
  `for<'b> FnOnce(Brand<'b>) -> BoxFuture<'b, R>` (Review P0-03, N3).
- Site-Kontext für RLS nur per `SET LOCAL` in der Transaktion (funktioniert mit dem Pooler im
  Transaktionsmodus); Anwendungsrollen besitzen keine Tabellen, `FORCE ROW LEVEL SECURITY`.

**Abnahme:** Integrationstests gegen eine lokale Test-Datenbank (per Skript gestartet, kein
Netzwerk nach außen): Delivery-Rolle kann nicht schreiben; RLS verhindert Zugriff auf fremde Site
auch bei absichtlich falscher Abfrage; `UPDATE`/`DELETE` auf Audit schlägt fehl; ohne gesetzten
Site-Kontext liefert eine Abfrage nichts (fail closed); der Site-Kontext einer Transaktion ist
in der nächsten Transaktion derselben Verbindung nicht mehr gesetzt.
**Neue Abhängigkeiten:** `sqlx`, `tokio`.

**Vorbereitet (2026-11-29):** `sqlx` ohne TLS bis P0-16 (Krypto-Provider enthält C; dann
aws-lc-rs). Verbindungen zu anderen Hosts als `127.0.0.1` lehnt die Konfiguration bis dahin ab.
Lesender Teil als eigenes Crate `bastioncms-keep-read`. `scripts/test-db.sh` startet
`postgres:17-alpine` (per Digest gepinnt, tmpfs, `--read-only`, `--cap-drop ALL`, Port nur auf
127.0.0.1, Zufallspasswort); `verify.sh` und `check-coverage.sh` starten sie vor Clippy, weil
die sqlx-Makros gegen die Datenbank prüfen (kein `.sqlx`-Offline-Cache, kein `sqlx-cli`).

**Ergebnis:** Migration `crates/bastioncms-keep/migrations/0001_init.sql`: Rollen
`bastion_migrate` (besitzt Schema `bastion`), `bastion_backend`, `bastion_delivery`, alle ohne
Login, Superuser-, `BYPASSRLS`-, `CREATEDB`- und `CREATEROLE`-Recht. Tabellen `sites`, `pages`
(Baumknoten mit Inhalt, `UNIQUE (site_id, parent_id, slug)`, Fremdschlüssel auf den Elternknoten),
`audit` (mit Spalte `sources` für die Herkunft von Extension-Änderungen, Review P0-10 L3) und die
Sequenz `revisions`. RLS mit `FORCE` auf allen Tabellen; der Site-Kontext kommt nur aus
`bastion.site`, gesetzt per `set_config(…, true)` (transaktionslokal), ohne Kontext ist nichts
sichtbar. Spaltenrechte: Das Backend ändert nur Inhaltsspalten, nie Site, Seite oder Elternknoten.
Das Audit lehnt `UPDATE`, `DELETE` und `TRUNCATE` per Anweisungs-Trigger ab, auch für den
Besitzer und auch, wenn die Anweisung (etwa wegen RLS) keine Zeile trifft – ein Zeilen-Trigger
hätte das nicht erkannt (im Test aufgefallen).

Rust: `bastioncms-keep-read` mit `check_local` (nur Unix-Socket bzw. lokale Adresse bis P0-16),
`begin_for_site` und `PageReader`. `bastioncms-keep` mit `PgContentStore::transaction` (ein Site
je Transaktion, Baum unter `FOR SHARE` auf der Site-Zeile gelesen, Token nur über
`PgTransaction::authorize` mit dem Brand aus `warden::with_brand_async`) und
`save_page`/`save_page_attributed` (gleiche Nachprüfung von Token und Datensatz wie im
In-Memory-Store, gemeinsame Funktionen `verify_token` und `check_record`; Audit in derselben
Transaktion). `scripts/test-db.sh start` spielt die Migrationen für die sqlx-Makros ein; die
Integrationstests legen je Testlauf eine eigene Datenbank an, führen dort den Migrator aus und
verbinden sich mit den echten Rollen (Zufallspasswort nur zur Laufzeit).

Review (security-reviewer), umgesetzt:
- **M1** (Datenintegrität, I13): Ein Schreibfehler nach dem ersten Datenbankzugriff vergiftet die
  Transaktion; sie wird zurückgerollt, auch wenn der Aufrufer den Fehler verschluckt und `Ok`
  zurückgibt. Belegt: ohne den Fix meldet sqlx bei `COMMIT` auf einer abgebrochenen Transaktion
  Erfolg (`Ok(Revision(2))`), obwohl nichts gespeichert wurde. Alle Umrechnungen laufen vor dem
  ersten Schreibzugriff.
- **M2**: Optimistisches Sperren. `save_page` nennt die Revision, von der der Redakteur ausging;
  wurde die Seite inzwischen gespeichert, folgt `StoreError::Conflict` statt stillem Überschreiben.
- **M3**: Die Migration setzt die Attribute vorhandener Rollen zurück und bricht ab, wenn eine
  BastionCMS-Rolle Mitglied einer Rolle ist oder Mitglieder hat; `CREATE` auf `public` entzogen.
- **L1/L2**: Keep nimmt nur einen `LocalPool` an (lokaler Host, Verbindungen ohne voreingestellten
  Site-Kontext).
- **L3**: Kein `INSERT` auf `pages` für das Backend; die Baumversion kann nur steigen.
- **L4**: Tests für Spaltenrechte, Delivery-Schreibversuche, ungültige Kontextwerte, Kontextende
  nach Rollback, die Nachprüfung von Datensätzen (`UnknownLinkTarget`, `SiteMismatch`,
  `StaleSchema`) und `compile_fail`-Doctests für `PgContentStore::transaction`.
- **H5**: Längen- und Format-Constraints als zweite Verteidigungslinie.
- Nachprüfung **N1/N2**: Die Rollenprüfung lehnt gezielt ab: BastionCMS-Rollen als Mitglied
  anderer Rollen, fremde Mitglieder von `bastion_migrate` (der Migrierende selbst ist erlaubt,
  PostgreSQL ≥ 16 macht den Anleger zum Mitglied), Mitglieder der Anwendungsrollen mit
  Superuser- oder `BYPASSRLS`-Recht, und Rollen, die vor der Migration schon Login-Recht haben
  (eine fremde oder schon vergebene Rolle). Ein Login-Benutzer als Mitglied von
  `bastion_backend` bleibt erlaubt. Die Prüfung läuft vor jeder Rollenänderung; scheitert sie,
  rollt die Migration samt Rollenänderungen zurück.

Offen:
- RLS schützt vor fehlerhaften Abfragen, nicht vor einer kompromittierten Anwendung (jede Rolle
  kann `bastion.site` setzen); echte Mandantentrennung bräuchte Rollen bzw. Verbindungen je Site
  (H1). Das Audit ist gegen Versehen geschützt, nicht gegen seinen Besitzer (H3).
- Delivery liest alle gespeicherten Stände; ein Workflow-Zustand (Draft/Published) im Schema
  und die Erzwingung der Übergänge in der Datenbank (P0-08) fehlen noch (H4).
- Fehlerdetails der Datenbank werden verworfen statt geloggt (H6); Logging folgt mit `tracing`.
- Die Rollenprüfung läuft nur bei der Migration; beim Start (CLI bzw. `LocalPool::connect`)
  sollte sie wiederholt werden. `LocalPool::pool()` gibt den Pool heraus; Code, der darüber
  `SET bastion.site` auf Sitzungsebene setzt, würde den Kontext in den Pool zurückbringen (N3).
  Hat die Wurzelseite keine Zeile in `pages`, meldet Speichern `Conflict` statt `UnknownPage`
  (fail closed, aber irreführend).
- Rollennamen sind nicht je Installation getrennt; `REVOKE CONNECT … FROM PUBLIC` gehört in die
  Einrichtung per CLI.
- Policy und Schema liegen weiter im Speicher (`PgContentStore::new`); Policy-Wechsel,
  neue Sites und Seiten anlegen sowie Verschieben (ADR 0009, Vier-Augen-Anträge) folgen mit
  der CLI (P0-13) bzw. in Phase 1.
- `save_page_with_hooks` (P0-10) arbeitet noch mit dem In-Memory-Store; für PostgreSQL braucht
  es eine asynchrone Variante, die `save_page_attributed` mit den Quellen der Patches nutzt.
- Die Rollen werden in der Migration angelegt (braucht `CREATEROLE` bzw. Superuser bei der
  Einrichtung); Login-Rechte und Passwörter vergibt der Betrieb.

### ☑ P0-12 Render: Template-Sandbox

**Ziel:** Templates für Seite und Inhaltselemente mit automatischem Escaping; kein `raw`-Filter,
kein Dateizugriff außerhalb des Theme-Verzeichnisses; Limits für Laufzeit, Rekursion, Ausgabegröße.
Ein Linter lehnt Inline-Skripte und `on*`-Attribute ab.

**Abnahme:** Ein Template mit `{{ value|safe }}` o. Ä. lässt sich nicht laden; `include "../../etc/passwd"`
wird abgelehnt; eine endlose Template-Rekursion wird abgebrochen; der Linter findet `<script>`
und `onclick=`.
**Neue Abhängigkeiten:** `minijinja`.

**Vorbereitet (2026-11-29):** `minijinja` ohne `builtins` (Features `multi_template`, `fuel`,
`serde`). Achtung: `|safe` funktioniert auch ohne `builtins` (Probe: `{{ x|safe }}` gibt `<b>`
roh aus). Der Linter bzw. die Template-Prüfung beim Laden muss `safe` und `|escape(false)`-artige
Konstrukte daher selbst ablehnen; ein Test belegt das.

**Ergebnis:** `Theme` (`crates/bastioncms-render/src/template.rs`) auf `Environment::empty()`:
keine Filter, Tests oder Globals, Ausgabe immer HTML-escaped, undefinierte Werte sind Fehler,
nur Text, Zahlen und Flags werden ausgegeben (eigener Formatter; Listen und Maps sind ein
Fehler). Jede Vorlage wird vor dem Kompilieren geprüft (`check_source`):
- Ausdrücke dürfen nur Werte lesen (Namen, `.attr`, Index direkt nach einem Namen), Literale
  verwenden, vergleichen und Bedingungen verknüpfen. Damit sind `|safe` und jeder Filter schon
  syntaktisch ausgeschlossen, ebenso Aufrufe, Listenliterale und Operatoren, die Strings bauen.
  Fuel zählt Anweisungen, nicht Bytes; wenige verdoppelnde Anweisungen hätten den Speicher
  gesprengt.
- Erlaubte Tags: `if`/`elif`/`else`, `for`, `include`, `extends`, `block`. `include` und
  `extends` nur mit einem festen Namen einer Vorlage desselben Themes; es gibt keinen Loader.
  Whitespace-Kontrolle (`{%-`, `-}}` …) ist verboten.
- Template-Tags und -Kommentare stehen nur im Text, nie direkt nach `<` oder `<!`; jede Vorlage
  endet im Text. Damit beginnt und endet jeder Zweig von `if`/`for` im Text, und die Prüfung
  sieht dieselbe HTML-Struktur wie der Browser, egal welcher Zweig gerendert wird.
- Linter mit HTML-Zustandsautomat: abgelehnt werden `script`, `style`, eingebettete Dokumente,
  Rohtext-Elemente (`xmp`, `noembed`, `noframes`, `plaintext`), `svg`, `math`, HTML-Kommentare,
  `<!…>` außer Doctype, `<?…>`, `on*`, `srcdoc`, `http-equiv` und Script-URLs; Zeichenreferenzen
  in URL-Attributen. `title` und `textarea` sind als RCDATA modelliert. Ausdrücke stehen nur im
  Text, in RCDATA und in gequoteten Werten einer Allowlist von Attributen (`class`, `title`,
  `alt`, `lang`, `width`, `height`, `placeholder`, `aria-label`, `data-*`).
- Unescapte Werte gibt es nur über `TemplateContext::html` (Schlüssel `html_*`) mit einem `Html`
  aus diesem Crate, und nur im Text.
Limits: Fuel, Rekursionstiefe, Ausgabegröße, Größe und Anzahl der Vorlagen. `Theme::load_dir`
folgt keinen Links, liest jede Datei über ein Handle, das dieselbe geprüfte Datei sein muss,
und höchstens bis zum Größenlimit.

Review (security-reviewer): Der erste Entwurf prüfte die Quelle linear, als stünde jedes Zeichen
in der Ausgabe. Kommentare, Whitespace-Kontrolle und nicht genommene Zweige ließen daraus
ausführbares `<script>` entstehen (K1, K2), dazu Abweichungen vom Tokenizer des Browsers (K3:
`--!>`, RCDATA, CDATA), SVG-Animationen und Entities (H1), Speicherbomben über Listenliterale
(H2), `Html` in Attributen (M1) und ein TOCTOU in `load_dir` (M2). Alle als Regressionstests
aufgenommen und durch die Regeln oben behoben. Zusätzlich prüft ein Round-Trip-Test, dass die
gerenderte Ausgabe jeder akzeptierten Vorlage für alle Kombinationen von Flags selbst die
Prüfung besteht.

Nachprüfung: Vier weitere Umgehungen behoben. Ein Ausdruck konnte das RCDATA-Ende zusammensetzen
(`</ti{{ 'tle' }}`), ein Partial auf `<` enden (auch `x<\n`), `</` ohne Buchstaben wird im Browser
zum Bogus-Kommentar, und ein Doctype endet am ersten `>` auch in Anführungszeichen. Elemente
stehen jetzt in einer Allowlist statt in einer Denylist, Elementnamen sind `[a-z0-9-]`, als
Doctype gilt nur genau `<!doctype html>`.

Zweite Nachprüfung (2026-12-08): zwei weitere Umgehungen behoben. `title/="…"` liest der Browser
als neues Attribut `=`, der Wert stand dann ohne Anführungszeichen (H1): `/` im Tag ist nur noch
direkt vor `>` erlaubt. minijinja entfernt am Dateiende nach `\n` auch ein einzelnes `\r`, so
dass ein Partial doch auf `<` enden konnte (H2): ein einzelnes `\r` ist überall verboten. Dazu
kein Index (`it[k]`) in Ausdrücken in Attributen und RCDATA, weil der Schlüssel erst zur Laufzeit
feststeht und ein `Html`-Wert sein könnte (M1), und kein `<` in RCDATA außer dem eigenen End-Tag,
weil ältere Parser `<title>` in `<select>` ignorieren (M2). Alle als Regressionstests.

Offen:
- Einelementige Listenliterale nach Schlüsselwörtern (`in[x]`) sind syntaktisch möglich, aber
  harmlos (keine Kommas, Listen werden nicht ausgegeben).
- `data-*` nimmt Ausdrücke auf; ein späteres JavaScript-Framework, das `data-*` auswertet, würde
  das gefährlich machen.
- Ein Tausch einer Theme-Datei gegen einen FIFO zwischen Prüfung und Öffnen blockiert den Start
  (braucht Schreibzugriff auf das Theme). Ebenso kann ein Unterverzeichnis zwischen Prüfung und
  Lesen gegen einen Symlink getauscht werden; dann würden `*.html` außerhalb des Themes gelesen
  (und weiterhin geprüft). Beheben ließe sich das nur mit `openat`/Verzeichnis-Handles, die std
  nicht bietet; Voraussetzung ist ohnehin Schreibzugriff auf das Theme (zweite Nachprüfung, N1).
- Die Prüfung des Ausgabe-Kontexts von `Html` hängt am Präfix `html_` und am Verbot von Indizes
  außerhalb von Text; eine Typ-Lösung (eigenes Objekt statt safe-String) wäre robuster.
- Bedingte Attribute (`class="{% if %}…"`) sind nicht mehr möglich; Themes duplizieren das
  Element im Zweig. Ein kontextzusammenführender Linter (wie Go `html/template`) könnte das
  später wieder erlauben.
- Ein ConfigMap-Mount besteht aus Symlinks; `load_dir` lehnt ihn ab. Für Kubernetes das Theme
  ins Image legen oder bewusst entscheiden.
- Property-Tests mit erzeugten Vorlagen (statt fester Liste) folgen mit dem Fuzzing (P0-14).
- Der Kontext wird je Rendern geklont (Performance).
Offen: Links in Templates (`href` mit Werten) brauchen einen eigenen Werttyp aus `SafeLink`;
bis dahin rendert der Rich-Text-Renderer Links, Templates setzen nur feste URLs.

### ☑ P0-13 Minimale Auslieferung (Gatehouse) und CLI (Mason)

**Ziel:** Ein Binary liefert eine Seite aus PostgreSQL über die Template-Sandbox aus;
eine CLI legt Site, Seiten und Inhalte mit einem Service-Principal an (alle Schreibvorgänge über
Warden, Portcullis und Keep). Sicherheits-Header inklusive hash-basierter CSP (ADR 0004).
Delivery hängt nur vom lesenden Teil von Keep ab (CI-Check per `cargo tree`, ADR 0006).
Startup-, Readiness- und Liveness-Endpunkte; sauberes Beenden bei `SIGTERM`.

- Body-Größe wird vor dem Deserialisieren begrenzt (Pflicht, Review P0-05).

**Abnahme:** Unbekannte Hosts → 404 ohne Details; Pfade mit `..`, `%2e%2e`, doppelten
Schrägstrichen oder Steuerzeichen werden abgelehnt; unbekannte Query-Parameter landen nicht in
der Antwort; alle Sicherheits-Header sind gesetzt (Test prüft jeden einzeln); die CSP enthält
weder `unsafe-inline` noch eine Nonce, die in einem Cache-Eintrag landen könnte.
**Neue Abhängigkeiten:** `axum` (und damit `hyper`).

**Vorbereitet (2026-11-29):** `axum` (nur `http1`, `tokio`), `tracing`, `tracing-subscriber`
(JSON, ohne `env-filter`). Gerüste `bastioncms-gatehouse` und `bastioncms-mason` angelegt;
`scripts/check-delivery-deps.sh` (in `verify.sh`) lehnt `bastioncms-keep` und `bastioncms-mason`
im Graphen von Gatehouse ab.

**Ergebnis:**
- **Gatehouse** (`bastioncms-gatehouse`, Binary und Bibliothek):
  - nur `GET`/`HEAD`, Body-Limit 0;
  - Site aus dem `Host` gegen eine feste Tabelle, unbekannt → 404 ohne Inhalt, mehrdeutig
    (zwei `Host`, absolute URI mit anderem Host) → 400;
  - nur kanonische Slug-Pfade, sonst 400 vor jeder Abfrage; Query-Strings werden ignoriert;
  - Seite per rekursiver Abfrage in einer Transaktion (Rolle `bastion_delivery`), gerendert nur
    über die Template-Sandbox;
  - auf jeder Antwort, auch axums 405: CSP `default-src 'none'` … ohne `unsafe-inline` und
    ohne Nonce, `nosniff`, `DENY`, `no-referrer`, COOP/CORP, Permissions-Policy, HSTS,
    `no-store`;
  - je Seite Zeitlimit (5 s) und höchstens 256 gleichzeitig, sonst sofort 503;
  - Health-Endpunkte; Readiness erst nach Theme, Probe-Rendering von `page.html` und
    Datenbank, bei `SIGTERM` nicht mehr ready und sauberes Beenden (Test mit echtem Signal);
  - Konfiguration als JSON mit `deny_unknown_fields` (doppelte Hosts abgelehnt), Datenbank-URL
    aus einer eigenen Datei, Dateien nur bis zum Limit gelesen.
- **Mason** (`bastioncms-mason`): `migrate`, `create-site` (Rolle `bastion_migrate`),
  `create-page` und `save-page` (Rolle `bastion_backend`).
  - Akteure nur aus dem reservierten Bereich der Service-Principals
    (`PrincipalId::is_service`).
  - Seiteninhalte als strenges DTO durch die Firewall; Audit mit Quelle `mason-cli`.
  - URLs nur aus Dateien.
- **Keep:**
  - `PgTransaction::create_page` (Recht `page.create` auf der Elternseite) und
    `PgAdmin::create_site`; Migration `0002_create_pages.sql` (Spaltenrecht `INSERT` und
    Trigger, der die Baumversion erhöht).
  - Die Site-Zeile wird mit `FOR NO KEY UPDATE` gesperrt: Schreibtransaktionen einer Site laufen
    nacheinander. Mit `FOR SHARE` gerieten parallele Anlagen in einen Deadlock (Test belegt).

Review (security-reviewer), umgesetzt:
- M1: Service-Bereich und Audit-Quelle.
- M3: mehrdeutige Hosts.
- M4: eine Abfrage je Seite, Zeitlimit, Lastabwurf.
- L1: Deadlock.
- L2: Header auch auf 405.
- L3: doppelte Hosts, Site-Bereich.
- L4: Lesen mit Limit.
- H1: Probe-Rendering beim Start.
- H2: Auflösung und Lesen in einer Transaktion.
- H3: neue Migration statt Änderung an `0001`.
- H4: unnötige Abhängigkeiten von Gatehouse entfernt.
- H7: Testdateien mit Passwort `0600`.

Offen:
- `PgAdmin::create_site` verlangt kein `Authorized` (Ausnahme von I4 für die Einrichtung durch den
  Betreiber); sie braucht die Rolle `bastion_migrate`, die Tabellen besitzt. Eine System-Permission
  bzw. eigene Rolle zum Anlegen von Sites sollte das in Phase 1 ersetzen (ADR offen, M2).
- Mason baut seine Policy selbst; die eigentliche Grenze ist das Datenbank-Credential. Eine
  gespeicherte, autoritative Policy folgt in Phase 1.
- Kein Header-Read-Timeout im HTTP-Server (Slowloris); in Kubernetes vor einem Ingress betreiben
  oder mit `hyper`-Timern nachrüsten. Kein Drain-Fenster zwischen „not ready“ und Beenden.
- Delivery liefert jeden gespeicherten Stand; einen Veröffentlichungsstatus gibt es noch nicht.
- Das Audit von `create_page` nennt die Elternseite nicht.

Nachprüfung (2026-12-08), umgesetzt:
- Das Probe-Rendering prüft `page.html` auch für Seiten mit Teaser.
- Das Zeitlimit gilt nur für das Lesen; die Doku sagt das jetzt. Das Rendern begrenzen Fuel und
  Ausgabegröße.
- Alle Audit-Einträge der CLI tragen `mason-cli`, auch die von `create-site` und `create-page`
  (`create_page_attributed`).
- Testdateien mit Passwort werden mit 0600 angelegt statt nachträglich umgestellt.
- Migration `0003_single_root.sql`: Eine Seite ohne Elternseite muss die Wurzel ihrer Site sein.
- `create_site` meldet Datenbankfehler als solche, nicht als unbekannte Site.
- Mason lehnt Argumente ab, die kein UTF-8 sind, statt abzustürzen. Gatehouse fährt nicht
  sofort herunter, wenn Ctrl-C nicht beobachtet werden kann.

Offen nach der Nachprüfung:
- `LocalPool::pool()` und `begin_for_site` geben rohen Datenbankzugriff heraus; I7 hängt für
  Crates außer Keep an der Abhängigkeits-Allowlist (Gatehouse hat kein `sqlx`).
- `/_health/*` antwortet auf jeden Host (ohne Inhalt).

Kurzprüfung der Fixes (2026-12-08): alle halten. Umgesetzt: Die Audit-Quelle der CLI heißt
`mason-cli` (ohne `:`), so dass keine Extension sie über `AuditSource::new` nachbilden kann;
Migration 0003 bricht ab, wenn schon Seiten ohne Elternseite außer der Wurzel existieren;
weitere Regressionstests für `/` in Tags, `<title/>` und Werte aus Schleifen.

Vertragstest der Stores (2026-12-08, CLAUDE.md „Code-Struktur“, L): `contract_tests.rs` prüft
`InMemoryContentStore` und `PgContentStore` mit denselben Szenarien (Speichern mit Audit,
wachsende Revisionen, abgelehnte Speicherung ändert nichts, eindeutige Slugs unter Geschwistern).
Gefundene Abweichungen, offen:
- Nur `PgContentStore` kennt optimistisches Sperren (`expected`); der Speicher-Store überschreibt
  still. Er ist die Referenzimplementierung und sollte denselben Vertrag erfüllen.
- Die Hook-Pipeline von Casemate (`save_page_with_hooks`) ist an die Transaktion des
  Speicher-Stores gebunden; mit PostgreSQL laufen Hooks noch nicht. Lösung: ein gemeinsamer
  Transaktions-Trait in Keep, den beide Stores implementieren (Entscheidung, ggf. ADR).

## Entscheidungen und Freigaben vor Nacht 3 (2026-12-10)

Reihenfolge: P0-18 → P0-19 → P0-14 → P0-16 → P0-17 → P0-15.

| Punkt | Entscheidung |
|---|---|
| Gemeinsamer Store-Vertrag | ja, ADR 0010 (angenommen) → P0-18 |
| Sites anlegen | System-Permission `site.create`, Rolle `bastion_setup`, ADR 0011 (angenommen) → P0-19 |
| Mason-Policy | bleibt bis Phase 1 selbst gebaut; im Ergebnis-ADR (P0-15) festhalten |
| Theme in Kubernetes | Theme liegt im Image; `load_dir` lehnt Symlinks weiter ab (P0-16) |
| Bedingte Attribute | vorerst nicht; kontextzusammenführender Linter ist ein Phase-1-Thema |
| TLS zur Datenbank | rustls mit `ring` (`tls-rustls-ring-webpki`); vertraut wird nur der CA aus dem Secret (`sslrootcert`); C/ASM von `ring` vor dem Eintrag in `c-deps-allowlist.txt` prüfen |
| Externe Quellen (P0-16) | offizielle Charts und Images, auf Version und Digest gepinnt: CloudNativePG-Operator, `ghcr.io/cloudnative-pg/postgresql` (schlankste offizielle Variante), `valkey/valkey` (schlankste offizielle Variante) |
| Gatehouse-Image | `FROM scratch`, nur das statische Binary (`x86_64-unknown-linux-musl`, lokal gebaut, `--locked`), `USER 65532:65532`; Build bricht ab, wenn das Binary nicht statisch ist. Kein CA-Bundle, kein `tzdata`, kein `passwd` im Image (TLS vertraut nur dem CA aus dem Secret) |
| Lieferkette | `cargo auditable` bettet die Crate-Liste ins Binary ein; Scan mit `trivy` (Abbruch bei bekannten Schwachstellen), SBOM mit `syft`; Test, dass das Image genau eine Datei enthält, ohne Root läuft und außer `/tmp` nichts beschreibt. Signieren mit `cosign` und Prüfung per Admission-Policy erst in Phase 1 |
| CI | keine Änderung an `.github/workflows/` in Nacht 3; Vorschläge im Abschlussbericht |
| Ablauf | am Stück, ohne Pause nach P0-19 |
| Freigaben | `cargo-fuzz`/`libfuzzer-sys` in eigenem Fuzz-Workspace, `scripts/fuzz.sh` (P0-14); sqlx-Feature `tls-rustls` (P0-16, C-Code der TLS-Kette vor dem Eintrag prüfen); Compose, Helm-Chart, CloudNativePG, Valkey, NetworkPolicies, Skripte unter `scripts/` (P0-16); externes Lasttest-Werkzeug ohne Crate-Abhängigkeit (P0-17) |

### ☑ P0-18 Keep: gemeinsamer Vertrag der Stores (ADR 0010)

**Ziel:** Ein schmaler Trait in Keep (`authorize`, `tree`, `policy`, `save_page` mit
`expected`, `create_page`), den beide Stores erfüllen. Der Speicher-Store bekommt
optimistisches Sperren; die Hook-Pipeline von Casemate wird asynchron und läuft mit beiden
Stores (Hooks in `block_in_place`, Ablehnung auf Single-Thread-Laufzeit).

**Abnahme:** Vertragstest ohne `OPTIMISTIC_LOCKING`-Ausnahme grün für beide Stores; Pipeline-Tests
(Accept, Reject, Enrich, Hook-Fehler, Firewall) laufen gegen PostgreSQL; Regressionstest, dass
der Speicher-Store nicht mehr still überschreibt; Benchmark der Pipeline gegen ADR 0002.

**Ergebnis (2026-12-11):**

- Versiegelter Trait `PageTransaction<'b>` (`keep/src/page_transaction.rs`): `authorize`,
  `site_tree`, `policy`, `save` (mit `expected` und Audit-Quellen), `create`; implementiert für
  den Speicher-Store und `PgTransaction`. Fremde Implementierungen kompilieren nicht
  (`compile_fail`, geprüft: E0277 `Sealed`).
- Speicher-Store mit optimistischem Sperren (`Conflict`, auch bei `expected = None` für eine
  gespeicherte Seite), `create_page` (lässt offene Verschiebe-Anträge verfallen wie
  `move_page`), `transaction_async`, `revision()`; Audit-Einträge mit `sources`.
- `PgContentStore::transaction` ist generisch über den Fehlertyp (`E: From<StoreError>`), damit
  die Pipeline mit `SaveError` in der Transaktion läuft und bei jeder Ablehnung zurückrollt.
- Pipeline (`casemate/src/pipeline.rs`) asynchron und generisch; Hooks über `spawn_blocking`
  (statt `block_in_place`, siehe Nachtrag in ADR 0010); Ablehnung ohne Tokio-Laufzeit
  (`SaveError::Runtime`, vor Autorisierung und Hooks); höchstens `MAX_HOOKS` = 16 Hooks je
  Kette; Patches erscheinen als `<extension>:<feld>` im Audit (Review P0-10, L3).
- Tests: Vertragstest ohne Ausnahme für beide Stores; Pipeline gegen PostgreSQL (Accept,
  Enrich, Reject, Patch außerhalb der Capability, Timeout, Firewall, fehlende Rechte,
  Konflikt, Site nach Fehler nicht gesperrt, Anfrage für fremde Site); jede Tokio-Laufzeit ohne
  Panic, Ablehnung ohne Laufzeit; Rollback mit eigenem Fehlertyp; abgebrochener Schreib-Future
  wird nie committet; Speicher-Store: `create_page` (Verfall von Anträgen, veraltete Tokens,
  Überlauf, Rechte), `transaction_async`. Gegenprobe: Ohne die jeweilige Korrektur schlagen die
  Regressionstests fehl.
- SOLID S: `keep/src/lib.rs` aufgeteilt in `lib.rs` (gemeinsame Typen und Prüfungen),
  `memory.rs` (Speicher-Store), `memory/moves.rs` (Verschieben, ADR 0009),
  `memory/tests.rs`, `audit_source.rs`. `memory.rs` und `moves.rs` liegen mit Doku knapp über
  400 Zeilen; weitere Teilung brächte keine klarere Verantwortung.
- Benchmark (`--example measure`, 1000 Seiten, Speicher-Store, mit `spawn_blocking`): ohne Hook
  p50 39,2 µs, p99 106,0 µs; mit einem Hook p50 108,9 µs, p99 243,9 µs (vorher 80,5/181,7 µs;
  Aufschlag durch Laufzeit, Thread-Wechsel und Audit-Quellen). Ziel < 1 ms (ADR 0002) eingehalten.
- Abhängigkeiten: `tokio` jetzt auch normale Abhängigkeit von Casemate, `sqlx` und
  `bastioncms-keep-read` als dev-dependencies (alle bereits freigegeben, kein neues Crate im
  Lockfile).

- Security-Review: M1 (abgebrochener Schreib-Future in PostgreSQL ohne Audit) und M2
  (`block_in_place`-Panic) behoben, mit Regressionstests; L1 (Schreiben erst beim `await`,
  Fehlersemantik im Trait dokumentiert) behoben; H1 (zu große Revision = `Conflict`) behoben;
  H2 als `# Security` an `SaveError` dokumentiert. Re-Review: N1 (abgebrochene Speichervorgänge
  ließen Hooks unbegrenzt weiterlaufen) behoben: höchstens `max_running_chains` (64) Ketten je
  Host, Genehmigung bis zum Ende des Workers, sonst `SaveError::Busy`; ein abgebrochener
  Speichervorgang startet keinen weiteren Hook. T1 (Test traf das M2-Szenario nicht)
  korrigiert. `verify_token` hat wieder eigene Tests in `keep/src/lib.rs`.

Offen (Phase 1, Chancery):

- ~~`ContentReader` auf PostgreSQL (ADR 0010, Punkt 3).~~ Entfällt mit `content.get` (ADR 0014).
- Gleichzeitige Pipelines vor dem Öffnen der Transaktion begrenzen (Review P0-18, L2).
- Audit-Quellen über PostgreSQL in der Pipeline prüfen; der Weg ist in Keep getestet
  (`created_pages_carry_audit_sources…`), in Casemate fehlt ein Audit-Leser ohne SQL.
- `keep/src/pg.rs` liegt mit Doku bei rund 600 Zeilen (vorbestehend).

### ☑ P0-19 Keep, Warden, Mason: Sites anlegen mit Token (ADR 0011)

**Ziel:** `ResourceRef::Installation`, `Scope::Installation`, Permission `CreateSite`;
`create_site` verlangt `Authorized<CreateSite>`; Migration für die Rolle `bastion_setup`. Mason:
`create-site` über die neue Rolle; `execute` nach Verantwortung zerlegen (Argumente parsen,
Policy, Ablauf; CLAUDE.md, Code-Struktur, S).

**Abnahme:** `compile_fail` für `create_site` ohne Token; `Scope::Installation` deckt keine Site
und keine Seite (Property-Test); `bastion_setup` kann keine Tabellen ändern, kein Audit ändern,
keine fremde Site lesen; `bastion_backend` kann keine Site anlegen.

**Ergebnis (2026-12-11):**

- Domain/Warden: `ResourceRef::Installation` (`site()` liefert jetzt `Option<SiteId>`),
  `Scope::Installation`, `DecisionBasis::Installation`, Permission `CreateSite`
  (`site.create`), `PolicyEngine::authorize_installation` und
  `effective_installation_permissions`. Tokens für die Installation tragen keine Baumversion
  (`Authorized::tree_version()` ist jetzt `Option`). Property-Test: Installations-Grants decken
  für keine Permission eine Site oder Seite; Site-Grants erreichen die Installation nicht.
- Keep: `PgAdmin::new(pool, policy)`, `PgAdmin::setup` mit eigenem Brand, `PgSetup::authorize`
  und `PgSetup::create_site(&Authorized<CreateSite>, …)`; `verify_installation_token` prüft
  Ressource, Policy-Version und Basis erneut. Audit mit dem Principal des Tokens und
  `site.create`. Setup liegt im eigenen Modul `pg/setup.rs`. `compile_fail` für
  `create_site` ohne Token (E0061) und mit fremdem Token (E0308), Fehlergrund geprüft.
- Migration 0004: Rolle `bastion_setup` (NOLOGIN, Prüfungen wie 0001) mit `INSERT` auf
  `sites`, `pages (site_id, page_id, parent_id)` und `audit`, `SELECT` und
  `UPDATE (tree_version)` auf `sites` (für den Trigger `page_created`). Tests: kann keine
  Inhalte, kein Audit, keine Tabellen ändern, keine Inhalte oder Audit lesen, keine fremde Site
  sehen oder anlegen; `bastion_backend` und `bastion_delivery` legen keine Sites an.
- Mason: `create-site` über `bastion_setup` mit Token aus einer Installations-Policy; `execute`
  zerlegt in `command.rs` (Argumente, ohne I/O), `policy.rs` (Phase-0-Policies) und `run.rs`
  (Ablauf). Die Setup-Rolle kann keine Seiten anlegen oder speichern (Test).

Security-Review: keine kritischen oder hohen Befunde. Behoben mit Regressionstests (ohne Fix
rot): M1/M2 restriktive Policies für `bastion_setup` (nur Wurzelseiten, Baumversion nur 0 → 1,
im Audit nur `add_site`/`site.create`), vorher konnte die Rolle fremden Sites ohne Audit Seiten
anhängen und per Baumversion alle laufenden Token entwerten; L1 Mitgliedschaftsprüfung für alle
vier Rollen in 0004; L2 Spaltenrechte auf `audit`; N1 `verify_installation_token` prüft auch,
ob die Policy die Permission noch gewährt. Offen: N2 die Rolle wählt ihren RLS-Kontext selbst
(wie die Anwendungsrollen, siehe 0001); die Grenze sind Token und Policies, nicht RLS. N3 Mason
prüft nicht, als welche Rolle es verbunden ist (`create-site` funktioniert auch mit der
Besitzer-Rolle); Prüfung von `current_user` in Keep wäre ein Phase-1-Punkt. Re-Review: R1
(INSERT auf `sites` nur noch für `site_id`, `root_page`) behoben; R2 offen: Die Datenbank
erzwingt den Audit-Eintrag nicht, mit dem rohen Zugang lässt sich eine Site ohne `add_site`
anlegen oder ein zusätzlicher `add_site`-Eintrag schreiben. Grenze ist wie beim Backend der
Zugang; erzwingen ließe es sich mit einem verzögerten Constraint-Trigger (Phase 1).

Bewusst offen: Die Setup-Funktionen des Speicher-Stores (`add_site`, `replace_policy`,
`require_move_review`) verlangen weiterhin kein Token; sie dienen nur als Referenz und in Tests.
Ein Token für die Policy-Verwaltung gehört zur gespeicherten Policy in Phase 1. Betrieb (P0-16):
Das Helm-Chart braucht ein weiteres Secret für `bastion_setup`.

### ☑ P0-14 Fuzzing

**Ziel:** `cargo-fuzz`-Targets für `validate_plain_text`, Link-Parsing, Rich-Text-Renderer,
Template-Linter und Pfad-Normalisierung. Kurzlauf (z. B. 60 s pro Target) als eigenes Skript.

**Hinweis:** `cargo-fuzz` braucht eine Nightly-Toolchain; das Fuzzing läuft daher getrennt von
`verify.sh` und nutzt die Nightly-Toolchain nur dafür.

**Ergebnis (2026-12-11):** Eigener Workspace `fuzz/` mit fünf Zielen und Orakeln
(`plain_text`, `link`, `rich_text`, `template`, `path`; Übersicht in `docs/testing.md`),
`scripts/fuzz.sh`. Eingaben werden aus Rohbytes dekodiert (eigener Dekoder für Rich-Text-Bäume
bis über `MAX_DEPTH` hinaus), daher außer `libfuzzer-sys` keine weitere Abhängigkeit. Jedes
Ziel wurde per Mutation geprüft (Kodierung von `<` entfernt, Auto-Escape aus, `http` erlaubt,
Großbuchstaben in Pfaden): Alle fünf finden den Fehler in unter 60 s. Dabei zeigte sich, dass
das Template-Orakel zunächst leer lief (Vorlagenname ohne Endung, jede Eingabe vorher
abgelehnt); ein Unit-Test stellt jetzt sicher, dass die Startvorlagen wirklich gerendert
werden. Kurzlauf je 60 s ohne Befund.

Offen: `libfuzzer-sys` steht nicht in `deps-allowlist.txt` und `c-deps-allowlist.txt`, weil die
Prüfskripte nur den Haupt-Workspace sehen; ob der Fuzz-Workspace dort eingetragen oder von
`cargo deny` mitgeprüft werden soll, ist eine Entscheidung zu den Guardrails (Vorschlag im
Abschlussbericht). `cargo deny` auf `fuzz/`: Advisories und Quellen ok, Lizenz scheitert an
`NCSA` (libFuzzer aus LLVM, OSI- und FSF-frei), die `deny.toml` nicht erlaubt; der Fuzz-Workspace
wird nicht verteilt. Fuzzing in der CI (nächtlich) ebenfalls nur als Vorschlag.

### ☑ P0-16 Lokale Umgebung: Compose und Kubernetes (k3d/kind)

**Ziel:** Compose-Datei (PostgreSQL, Valkey) für den schnellen Zyklus; Helm-Chart, das auf
k3d bzw. kind mit CloudNativePG und Valkey läuft (ADR 0006).

- Pod Security `restricted`, `readOnlyRootFilesystem`, keine Linux-Capabilities, kein
  Service-Account-Token, NetworkPolicies standardmäßig auf Verweigern.
- Konfiguration nur aus ConfigMap und Secret-Dateien; fehlerhafte Konfiguration verhindert den Start.

**Abnahme:** Gatehouse liefert im lokalen Cluster eine Seite aus; ein Test belegt, dass Delivery
Valkey und PostgreSQL erreicht, aber nichts sonst (NetworkPolicy); mit ungültiger Konfiguration
wird der Pod nicht ready; das Binary läuft ohne einen einzigen beschreibbaren Pfad außer `/tmp`
(`emptyDir` mit Limit).

**Stand (2026-12-11, Teil 1, nicht abgeschlossen):**

Erledigt:
- Gatehouse: Frist je Verbindung gegen Slowloris ohne neue Abhängigkeit (`connection.rs`):
  vollständiger Anfragekopf binnen `CONNECTION_DEADLINE` (10 s, ab Annahme bzw. letzter
  Antwort), danach bis zur ersten Antwort `IN_FLIGHT_LIMIT` (10 s); höchstens
  `MAX_CONNECTIONS` (1024) offene Verbindungen; Herunterfahren nach `DRAIN_LIMIT` (15 s)
  begrenzt. Security-Review: H1 (Frist schnitt laufende Anfragen ab), L1, L2 behoben, mit
  Regressionstests (ohne Fix rot). Re-Review: R1 (leere Zeilen vor der Anfragezeile öffneten
  das In-Flight-Fenster) behoben mit Test; Grenze dokumentiert: höchstens
  `CONNECTION_DEADLINE + IN_FLIGHT_LIMIT` ohne Schreiben des Servers, Body-Bytes nach einer
  Antwort können ein weiteres Fenster je Antwort öffnen (Ablehnung von Bodies vor dem Handler
  wäre die Abhilfe). R2: Die Drain-Grenze beendet nur das Warten; die Verbindungstasks enden
  mit der Laufzeit (`shutdown_timeout` in `main`), Doku und Log korrigiert.
- `deploy/theme/` (Standard-Theme, Test: lädt und kodiert), `deploy/gatehouse.Dockerfile`
  (`FROM scratch`, `USER 65532:65532`), `scripts/build-gatehouse-image.sh`: statisches
  musl-Binary mit `cargo auditable` (Abbruch, wenn dynamisch oder ohne Crate-Liste), Image mit
  genau Binary und Theme-Dateien, `trivy` (0 Befunde), SBOM mit `syft` (140 Pakete),
  Image 3,4 MB. musl-Target in `rust-toolchain.toml`.
- `deploy/compose.yaml` (PostgreSQL, Valkey, gepinnt, nur 127.0.0.1, nur lesbar, ohne
  Capabilities) und `scripts/dev-env.sh up|down`: Migration, Rollen-Logins, Demo-Site;
  Zugangsdaten zufällig unter `target/dev-env/` (0700). Lauf erfolgreich.
- `deploy/helm/bastioncms`: Gatehouse, Valkey, NetworkPolicies (Namespace standardmäßig
  verweigernd; Gatehouse hinaus nur DNS, Datenbank, Valkey; hinein nur aus freigegebenen
  Namespaces), Pod Security `restricted` fest im Chart, kein Service-Account-Token,
  `emptyDir` mit Limit, Secrets nur als Dateien. `scripts/check-helm.sh` prüft das offline
  (Gegenprobe: erkennt fehlendes `readOnlyRootFilesystem` und fehlende Default-Deny-Policy).

Offen, mit Entscheidung durch den Menschen:
- **TLS zur Datenbank:** `tls-rustls-ring-webpki` vertraut in sqlx 0.9.1 immer zusätzlich
  allen öffentlichen Mozilla-Wurzeln (`import_root_certs`), `sslrootcert` wird nur
  hinzugefügt; „nur der CA aus dem Secret“ ist damit nicht erreichbar. Optionen: (a) webpki
  trotzdem (öffentliche CAs dürfen keine Zertifikate für `.svc`-Namen ausstellen; Restrisiko
  Fehlausstellung), (b) `tls-rustls-ring-native-roots` (im scratch-Image gibt es keinen
  System-Store, also nur der CA aus dem Secret; auf anderen Systemen zählt der System-Store),
  (c) Upstream-Änderung in sqlx (Option ohne eingebaute Wurzeln). Bis dahin verbindet sich
  Gatehouse nur lokal (`check_local`); im Cluster wird der Pod daher nicht ready (fail closed).
  Empfehlung: (b) mit Startprüfung, dass `SSL_CERT_FILE`/`SSL_CERT_DIR` nicht gesetzt sind,
  und Issue bei sqlx für (c).
- **Datenbank im Cluster:** CloudNativePG-Cluster, Migrations-Job und Mason-Image fehlen. Die
  Rollenprüfung der Migration (keine Logins vor der Migration) verträgt sich nicht mit
  CNPG-`managed roles`, die Rollen vor der Migration anlegen; Vorschlag: Migration als Job mit
  dem Superuser-Secret, danach Logins per Job aus eigenen Secrets.
- **Laufzeittest des Images** (nur lesbar außer `/tmp`, ohne Capabilities, liefert die
  Demo-Seite): Der Aufruf wurde vom Auto-Mode-Classifier abgelehnt (Kopie der
  Datenbank-URL in eine für den Container-Benutzer lesbare Datei); nicht umgangen, bitte selbst
  ausführen oder freigeben.
- **Theme im Image** widerspricht „Image enthält genau eine Datei“; umgesetzt ist Binary plus
  Theme-Dateien (geprüft gegen genau diese Liste). Alternative: Theme ins Binary einbetten.
- Security-Review P0-16, M1: Ein Angreifer kann alle Verbindungsplätze belegen; die Probes laufen
  über denselben Port, der Pod würde neu gestartet. Vorschlag: eigener Health-Port ohne Limit,
  kürzere Leerlauffrist als Kopffrist, Höchstdauer je Verbindung; Limits je Client-IP am
  Ingress. L3: Keep-alive-Frist des Ingress muss kürzer sein als die von Gatehouse (10 s).
  N1: `poll_write_vectored` fehlt (Benchmark).
- `dev-env.sh` legt die Passwörter für PostgreSQL und Valkey als 0644 ab (Container-Benutzer
  müssen lesen); geschützt nur durch das Verzeichnis (0700).
- Deployment auf k3d, Test der NetworkPolicies im Cluster und Pod-Security-Label des
  Namespace stehen aus.

**Ergebnis (2026-12-20, Teil 2, abgeschlossen):**
- **TLS zur Datenbank** (Entscheidung Maintainer: `tls-rustls-aws-lc-rs-native-roots`):
  `LocalPool::connect_tls` erzwingt `verify-full` gegen genau die CA aus dem Secret und lehnt
  ab, wenn ein System-Zertifikatsspeicher existiert, `SSL_CERT_DIR` gesetzt ist oder
  `SSL_CERT_FILE` etwas anderes als die CA nennt; das Chart setzt `SSL_CERT_FILE` auf die CA.
  Gatehouse: `database_ca_file`, Mason: `--database-ca`. Test: ein Server ohne TLS sieht nur
  die TLS-Anfrage, auch bei `sslmode=disable` in der URL. Review ohne hohe Befunde; M1, L1,
  L2, H2 umgesetzt.
- **Cluster:** k3d `bastion-test` neu mit k3s v1.37.2; CloudNativePG 1.31 (Chart 0.30.0) als
  Operator in `cnpg-system`. Das Chart enthält den CNPG-Cluster (PostgreSQL 18.6 per Digest,
  UTF8, Locale C) und NetworkPolicies für Datenbank (hinein Gatehouse, Mason, Operator; hinaus
  DNS, API-Server als /32, eigene Pods) und Mason (hinaus nur DNS und Datenbank). Valkey ist
  standardmäßig aus (ADR 0015, kein Nutzer); die Abnahme „erreicht Valkey“ entfällt damit.
- **Einrichtung** `deploy/test/k8s-env.sh up`: Namespace mit Pod Security `restricted`
  (enforce, audit, warn), Migration als Mason-Job mit TLS, Logins per `psql` im Datenbank-Pod
  (Passwörter über stdin), Demo-Site per Mason-Jobs, Gatehouse ready. Mason-Image
  (`deploy/mason.Dockerfile`, `scripts/build-mason-image.sh`, `FROM scratch`, 6,5 MB,
  trivy ohne Befund, SBOM).
- **Abnahmetests** `deploy/test/k8s-test.sh` (alle grün): Seite an einen Client aus einem
  freigegebenen Namespace; aus anderem Namespace, aus dem eigenen Namespace und an den
  Health-Port kommt niemand; Gatehouse erreicht DNS und PostgreSQL, aber nicht den
  API-Server (Service und Knoten), nicht Port 8000 der Datenbank, keinen externen DNS, nicht
  das Internet, keinen anderen Pod; ungültige Konfiguration: Pod nicht ready; privilegierter
  Pod abgelehnt; laufende Pods nur mit `/tmp` beschreibbar, ohne Token und Capabilities.
  Gegenprobe: eine zusätzliche offene Egress-Policy wird an vier Stellen erkannt.
- **Laufzeittest des Images** `deploy/test/image-runtime-test.sh` (`docker run --read-only
  --cap-drop ALL --security-opt no-new-privileges`, tmpfs `/tmp` 16 MB): Demo-Seite 200,
  unbekannter Host 404, Status `pass`, keine Änderung am Dateisystem, beschreibbar nur `/tmp`.
  Läuft mit der UID des Aufrufers statt 65532 (URL-Datei 0600, nicht kopiert).
- **Im Cluster gefundene Fehler, behoben mit Tests:** kube-router öffnet die Policy eines
  neuen Pods mit Verzögerung, der erste Verbindungsversuch wurde abgewiesen (der Start
  wiederholt jetzt innerhalb der 5-s-Frist); CNPG entzieht `PUBLIC` das Recht `CONNECT`
  (Migration 0007 vergibt es ausdrücklich); neue Migrationen lösten keinen Neubau aus (das
  Release-Binary hatte sie nicht, `build.rs` in Keep).
- **Entscheidung zu `dev-env.sh`** (Maintainer, 2026-12-20): Die Passwortdateien für
  PostgreSQL und Valkey bleiben 0644, weil die Container-Benutzer sie lesen müssen; geschützt
  sind sie durch das Verzeichnis `target/dev-env/` (0700). Nur für die lokale Entwicklung.
- Gatehouse-Image: 7,2 MB (vorher 3,4 MB; aws-lc-rs).
- Guardrails: Umzug von `build-mason-image.sh` nach `scripts/` und Fix in
  `build-gatehouse-image.sh` (schreibgeschützter Kontext beim zweiten Lauf, Datei fehlt vor
  `readelf`) erledigt 2026-12-29; Aufruf der Cluster-Tests in CI ist nicht vorgesehen (braucht k3d).

### ☑ P0-17 Erste Performance-Messung

**Ziel:** Lasttest gegen Gatehouse im lokalen Cluster, Vergleich mit den Zielen aus ADR 0002.
Ergebnis entscheidet die Allocator-Frage (musl-Standard oder Alternative) als eigenes ADR.

**Ergebnis (2026-12-17):** Vier Läufe von `scripts/load-test.sh` gegen die lokale
Compose-Umgebung (Lastgenerator auf demselben Rechner, ohne Cache, Demo-Seite). Ziel aus
ADR 0002 (Cache-Miss p99 < 50 ms) bei allen Stufen erfüllt: p99 bei 256 parallelen
Verbindungen 14,9 ms (glibc) bzw. 17,1 ms (musl); Durchsatz ab 16 Verbindungen konstant bei
rund 18.500 (glibc) bzw. 16.700 req/s (musl), keine Fehlerantworten. musl ist rund 10 %
langsamer. Allocator-Entscheidung: ADR 0013 (angenommen, musl-Standard bleibt).
Offen: Messung im lokalen Cluster (hängt an P0-16) und Ursache des Plateaus ab 16 Verbindungen.

**Ergebnis im Cluster (2026-12-20):** `deploy/test/load-test-cluster.sh`: oha als Pod im
freigegebenen Client-Namespace gegen den Gatehouse-Service (2 Replikate, je 1 CPU, musl,
TLS zur Datenbank, Datenbankabfrage je Seite), je 15 s, keine Fehlerantworten.

| Stand | c=1 | c=16 | c=64 | c=256 |
|---|---|---|---|---|
| vorher, Datenbank 1 CPU | 1.956 req/s, p99 2,2 ms | 1.477, p99 93 ms | 1.490, p99 97 ms | 1.462, p99 272 ms |
| vorher, Datenbank 4 CPU | 7.263, p99 0,3 ms | 6.145, p99 65 ms | 6.051, p99 71 ms | 6.052, p99 84 ms |
| Rückgabeprüfung neu, Datenbank 1 CPU | 9.314, p99 0,2 ms | 7.976, p99 76 ms | 7.819, p99 81 ms | 7.985, p99 87 ms |
| Rückgabeprüfung neu, Datenbank 4 CPU | 9.378, p99 0,2 ms | 32.395, p99 1,0 ms | 31.988, p99 10,6 ms | 32.019, p99 16,9 ms |

- **Ursache des Plateaus:** CPU der Datenbank, nicht Gatehouse. Gatehouse wurde nie
  gedrosselt (je Pod ~0,25 bis 0,55 CPU), PostgreSQL dauernd (CFS-Drosselung; daher p99 knapp
  unter 100 ms). Teuerster Teil je Anfrage war die Rückgabeprüfung des Pools: Die Unterabfrage
  auf `pg_settings` baut bei jedem Aufruf alle Einstellungen auf (pgbench: 0,47 ms gegen
  0,007 ms für `SELECT 1`). Ersetzt durch den Vergleich mit dem festgelegten `pg_catalog`
  (0,019 ms; erkennt dieselben Änderungen, Tests unverändert grün). Das erklärt auch das
  Plateau der lokalen Messung vom 2026-12-17 (gleiche Prüfung).
- **Ziel ADR 0002** (p99 < 50 ms ohne Cache): mit 4 CPUs für die Datenbank bei allen Stufen
  erfüllt; mit 1 CPU nur bis unterhalb der Sättigung. Das Chart setzt das Limit der Datenbank
  jetzt auf 4 CPUs. Mit den Snapshots (ADR 0015, Phase 1) fällt die Datenbank aus dem Pfad
  der Auslieferung.
- Gemessen auf einem Rechner (20 Threads) mit Lastgenerator, Gatehouse und Datenbank in k3d;
  ein Vergleich, keine Kapazitätsaussage. Rohdaten unter `target/load-k8s/` (nicht im
  Repository).

### ◐ P0-15 Abschluss-Review der Phase

**Ziel:** `security-reviewer` über alle Crates; Befunde abarbeiten; ADR „Ergebnis Phase 0“
schreiben: Was hat die These bestätigt, wo war die Angriffsfläche größer als erwartet,
was ändert sich für Phase 1?

**Ergebnis (2026-12-11):** Abschluss-Review über alle Crates; ADR 0012 „Ergebnis Phase 0“
(vorgeschlagen). Keine kritischen oder hohen Befunde. Behoben, jeweils mit Test, der ohne Fix
fehlschlägt:
- M1: Vier `compile_fail`-Doctests (Keep: ungeprüfte Daten, fremde Permission, fremder Brand;
  Warden: gefälschtes `Authorized`) scheiterten an Argumentzahl bzw. Feldtyp statt an der
  Garantie; auf Stable prüft rustdoc die Fehlercodes nicht. Korrigiert und mit
  `RUSTC_BOOTSTRAP=1 cargo test --doc` geprüft; dabei fünf Fehlercodes korrigiert (`E0423`
  statt `E0603`, Grund war schon richtig).
- M2: Verbindungen mit sitzungsweitem Site-Kontext werden bei der Rückgabe verworfen
  (`after_release`).
- L1: Migration 0005, Backend schreibt Audit nur über Spaltenrechte (keine Rückdatierung).
- N2: `PageInput` zeigt im `Debug` keine Rohdaten; N3: Test, dass `Debug` von Store und Pool
  kein Passwort zeigt.

Abnahme A1–A18: jeder Angriff hat mindestens einen Test (Zuordnung im Review). Schwach: A13
(RLS-Kontext kann jede Rolle selbst setzen), A12 (Rechte von `PUBLIC`, z. B. `TEMP`, nicht
entzogen). Offen (ADR 0012, Phase 1): L2 Audit-Vokabular der Stores beim Anlegen von Sites
uneinheitlich, L3 `AuditSource::cli()` öffentlich, L4 Sperrliste in `check-delivery-deps.sh`
(Guardrail), N4 Zugangsdaten in Kommandozeilen (`test-db.sh`, Valkey), N5 `check-helm.sh`
erkennt leere `matchLabels` nicht, A17 ohne Versionsbindung und Schlüsselwiderruf.
Re-Review der Fixes: ADR 0012 korrigiert (sieben überzogene oder falsche Aussagen);
Migration 0005 bricht ab, wenn `INSERT` auf `id`/`recorded_at` über einen anderen Grantor
bestehen bleibt (Test mit Gegenprobe); Positivtest, dass saubere Verbindungen wiederverwendet
werden. **Entschieden (2026-12-17): `raw_sql` mit konstanter Abfrage.** Eine Verbindung, die
roher Code mitten in einer Transaktion zurückgab, wurde wiederverwendet; das nächste
`begin_for_site` hätte die liegengebliebenen Schreibvorgänge mit committet (Test zeigte das).
Über `sqlx::query!` (erweitertes Protokoll) ist das nicht erkennbar (`statement_timestamp()` und
`transaction_timestamp()` unterscheiden sich schon zwischen Bind und Execute). Die
Rückgabeprüfung in `keep-read` läuft jetzt als konstante Abfrage ohne Parameter über
`sqlx::raw_sql` (einfaches Protokoll) und schließt die Verbindung bei offenem oder
abgebrochenem Transaktionsblock. Abweichung vom Wortlaut von I7, nicht vom Zweck: `raw_sql`
nimmt ohne `AssertSqlSafe` nur `&'static str`, die Abfrage ist ein Literal. Nach dem Review
prüft sie zusätzlich: keine Transaktions-ID vergeben, Sitzungsrolle unverändert (`SET ROLE`),
Trigger aktiv (`session_replication_role`); Datenbankfehler schließen die Verbindung, I/O- und
Protokollfehler verwerfen sie hart. Tests (jede Bedingung mit Gegenprobe): offene, offene nur
lesende und abgebrochene Transaktion, geänderte Rolle, abgeschaltete Trigger kommen nicht
zurück; untätige und saubere Verbindungen werden wiederverwendet. Nicht geprüft (dokumentiert):
übrige Sitzungseinstellungen, temporäre Tabellen, Advisory Locks (relevant ab P0-21). Zweites
Review (2026-12-17): Ein `search_path` mit einem Schema vor `pg_catalog` konnte die Prüfung
täuschen (eigene `current_setting`/`=`) und, als Rollen-Standardwert, über ein eigenes
`set_config` in `begin_for_site` Inhalte einer anderen Site liefern (Test zeigte beides;
Voraussetzung: CREATE auf ein Schema, das die Anwendungsrollen heute nicht haben). Behoben:
Funktionen und Operatoren der Prüfungen mit `pg_catalog` qualifiziert (Unit-Test über den
Abfragetext), `search_path` für die Sitzung auf `pg_catalog` festgelegt und beim Verbinden
geprüft, geänderter `search_path` bei der Rückgabe schließt die Verbindung. Drittes Review:
Migrationen über den Pool (Mason) wären daran gescheitert, weil sqlx seine Tabelle ohne Schema
anlegt; sie heißt jetzt ausdrücklich `public._sqlx_migrations` (bisheriger Ort, Regressionstest).
`set_config` in `begin_for_site` qualifiziert, auch vom Aufrufer übergebene Optionen können den
`search_path` nicht überschreiben (Test), Prüfung des Abfragetexts erkennt auch Casts, quotierte
Namen und andere Operatoren.
P0-15 bleibt offen, bis P0-16 und P0-17 abgeschlossen sind.

**Abschluss (2026-12-20):** P0-16 und P0-17 sind abgeschlossen; jede Aufgabe seit dem
Abschluss-Review (P0-20 bis P0-27, Rest von P0-16 und P0-17) hatte ihr eigenes
`security-reviewer`-Review, die Befunde sind im Laufprotokoll 2026-12-20 abgearbeitet. ADR 0012
hat einen Nachtrag mit dem Stand nach diesen Aufgaben und bleibt **vorgeschlagen**: Die Annahme
entscheidet der Mensch nach dem Lesen. Kein zweites Review über alle Crates (Begründung im
Laufprotokoll, E13).

## Nachträge aus den externen Einschätzungen (2026-12-17)

Zwei externe Einschätzungen des Konzepts von [ndrstmr](https://github.com/ndrstmr) (Stand des
Repositorys 2026-12-08; vielen Dank) und die Recherche
`docs/recherche/aem-und-shopify-functions.md` ergeben neue Aufgaben, die noch in Phase 0
gehören, weil sie P0-16, P0-17 und das Ergebnis von P0-18 verändern können.

| Punkt | Entscheidung |
|---|---|
| Signierte Snapshots statt Valkey-Cache | ADR-Entwurf und Messung in Phase 0 (P0-20); ADR 0015 am 2026-12-20 angenommen, Umsetzung in Phase 1. P0-16 und P0-17 laufen bis dahin mit dem heutigen Gatehouse (Datenbankzugriff) als Zwischenstand |
| ADR 0010 (Hooks in der Transaktion) | jetzt neu bewerten (P0-21), vor jedem Binary, das Extensions einbindet |
| Gatehouse härten | ja (P0-22) |
| Speichern bei großen Seitenbäumen messen | ja (P0-23) |
| Differenztest des Template-Linters | ja (P0-24); die Dev-Abhängigkeit wird vorher zur Freigabe vorgelegt |
| Flächenregister | ja als Vorschlag (P0-25); Guardrail, Umsetzung durch den Menschen |

Reihenfolge: P0-22 → P0-23 → P0-21 → P0-20 → P0-24 → P0-25 → P0-26 → P0-27, danach der Rest
von P0-16, P0-17 und P0-15. Die Nummern der ADR-Vorschläge aus den Einschätzungen (0010–0016) sind hier schon
anders belegt; neue ADRs bekommen die nächste freie Nummer.

### ☑ P0-20 Signierte Snapshots: ADR-Entwurf und Messung

**Ziel:** ADR-Entwurf „Auslieferung aus signierten Snapshots“ (würde ADR 0003 ersetzen): Ein
Worker rendert beim Veröffentlichen die ganze Site, signiert Kopf und Manifest (Ed25519,
eigenes Domänen-Präfix, Folgenummer), Gatehouse prüft und liefert nur daraus aus, ohne
Datenbank und ohne Geheimnis. Vorher messen, ob das trägt. Der Entwurf behandelt ausdrücklich:
Schutz vor alten Ständen (Folgenummer, Alter des Kopfs), Verfügbarkeit bei Ausfall des Workers,
Speicherbedarf in Gatehouse, dass die CSP von Gatehouse unabhängig vom Snapshot gesetzt wird
(wer den Snapshot-Schlüssel hat, kann sonst Skripte ausliefern), AEM als Beleg für Nutzen und
Kosten der Trennung.

**Abnahme:** Messung mit dem vorhandenen `Theme`: Rendern einer ganzen Site mit 1.000 und
100.000 Seiten (Zeit, Spitzenspeicher, Größe des Ergebnisses) gegen das Ziel von 5 s bis zur
Sichtbarkeit (ADR 0002); ADR-Entwurf mit Messwerten, Sicherheitsfolgen und verworfenen
Alternativen; keine Änderung am Verhalten von Gatehouse.

**Ergebnis (2026-12-17):** Entwurf `docs/adr/0015-signierte-snapshots.md` (vorgeschlagen).
Messung mit den Beispielen `render_site` (Render) und `snapshot_crypto` (Casemate, nutzt nur
vorhandene Abhängigkeiten):

- **100.000 realistische Seiten** (Navigation mit 40 Links, rund 4 KB Fließtext, 7 KB je
  Seite): Rendern 1,2 s mit einem Thread und 0,14 s mit 16 Threads; Hashen 0,3 s,
  Manifest 0,05 s, Signieren 0,03 ms.
- **Ergebnis:** 670 MiB unkomprimiert, Spitzenspeicher 681 MiB.
- **1.000 Seiten:** 14 ms und 6,7 MiB.

Die Rechenzeit liegt weit unter 5 s; der Engpass ist die Größe und ihre Verteilung an die
Pods. Nicht gemessen: Lesen aller Seiten aus PostgreSQL, Übertragung, Komprimierung.
Gatehouse ist unverändert. Security-Review des Entwurfs eingearbeitet (H1–H3, M1–M7, L1–L4):

- Folgenummer an den gelesenen Stand gebunden (Register in PostgreSQL);
- Signierer getrennt vom Renderer;
- fester binärer Kopf, strenge Grammatik des Manifests mit Grenzen;
- Verfügbarkeit je Site.

Rückmeldung (2026-12-17):

- **Frische:** 24 h Weiterliefern und 5 min „frisch beim Annehmen“ angenommen.
- **Speicher:** nur S3. Standard ist ein mitgeliefertes SeaweedFS, nur im Cluster
  erreichbar, mit eigener NetworkPolicy; externes S3 ist eine Option.
  - Das Register bleibt in PostgreSQL.
  - Security-Review zu Nr. 12 eingearbeitet:
    - Gatehouse liest immer über den Snapshot-Dienst, SeaweedFS hat keinen anonymen Zugriff;
    - die internen Ports von SeaweedFS lauschen nur lokal und verlangen JWT;
    - getrennte Buckets und Schlüssel für Signierer, Worker und Aufräumen;
    - Pods ohne erreichbaren Speicher bleiben not-ready;
    - der HTTP-Client ist eng begrenzt.

Offen (siehe ADR): Signierer, Komprimierung (Abhängigkeit), Laden bei Bedarf, Abfrageintervall,
Assets, Rückfall-Variante, Replikas des mitgelieferten Speichers.

### ☑ P0-21 Hooks außerhalb der Schreibtransaktion (Neubewertung ADR 0010)

**Randbedingung (Review der Rückgabeprüfung, 2026-12-17):** Falls Sperren über Advisory Locks
gebaut werden, nur auf Transaktionsebene (`pg_advisory_xact_lock`), oder die Rückgabeprüfung in
`keep-read` muss liegengebliebene Sitzungssperren erkennen (`pg_locks`).

**Ziel:** Zuerst messen, dann entscheiden. Test, wie lange ein Hook an seiner Frist andere
Schreibvorgänge derselben Site blockiert (heute hält die Sperre `FOR NO KEY UPDATE` über die
Hook-Laufzeit). ADR-Entwurf, der ADR 0010 Nr. 3 und 4 ersetzt: Eingaben der Extension im
signierten Manifest deklarieren (Vorbild Shopify Functions), in einer kurzen Prüftransaktion
lesen, Hooks ohne offene Transaktion ausführen, in einer neuen Transaktion erneut autorisieren,
durch die Firewall schicken und nur auf der erwarteten Revision speichern; die Host-Funktion
`content.get` entfällt. Umbau von P0-18 erst nach Annahme des ADR.

**Abnahme:** Test für die Blockade heute (Messwert im ADR); nach dem Umbau: ein Hook an seiner
Frist blockiert keinen anderen Schreibvorgang der Site; entzogene Rechte während des Hooks
führen zur Ablehnung; eine Änderung der Seite während des Hooks führt zu `Conflict`, nie zu
stillem Überschreiben; eine Extension, die Eingaben außerhalb ihrer Capabilities deklariert,
wird beim Laden abgelehnt; A7–A10 bleiben grün, in beiden Stores.

**Stand (2026-12-17):** Messung als Test in Casemate
(`a_hook_at_its_deadline_blocks_other_writes_of_the_site_today`, PostgreSQL; wartet, bis die
Sperre gehalten wird, und prüft die Reihenfolge): Ein Hook an seiner Frist (100 ms) hält die
Sperre der Site 98–102 ms, ein anderer Schreibvorgang der Site endet erst danach; ein Timeout
beendet die Kette; 16 schnelle Hooks halten sie 3–5 ms. Schlimmster Fall gerechnet, nicht
gemessen: 16 Hooks knapp unter der Frist, 1,6 s. ADR-Entwurf
`docs/adr/0014-hooks-ausserhalb-der-transaktion.md` (angenommen 2026-12-17), Security-Review
eingearbeitet (M1–M4, N1–N5, H1–H7). **Befund im heutigen Code (M1):** Hooks bekommen die rohe
Eingabe, die Firewall normalisiert erst danach; ein prüfender Hook lässt sich so umgehen (NFD
statt NFC), und Hooks sehen ungeprüfte Patches früherer Hooks. **Entschieden (2026-12-17):** Eingaben in Phase 0
nur Felder der Seite, Inhaltstyp konstant `page` (Erweiterung in Phase 1); bei `Conflict`
Fehler an den Redakteur; M1 sofort behoben: Firewall vor den Hooks, alle Hooks sehen denselben
geprüften Stand, Patches nach dem letzten Hook, zwei Patches auf dasselbe Feld lehnen ab
(Tests mit Gegenprobe). **Umbau, Teil 1 und 2 erledigt:** Prüftransaktion in Keep
(`PageCheck`, nur lesend, ein Snapshot, ohne Sperre der Site-Zeile; Basisrevision im Audit,
Migration 0006) und Pipeline als Typestate in Casemate (Platz je Seite und Anteil je Site,
erst nach dem Recht genommen; keine Verbindung und keine Sperre während der Hooks).
**Teil 3 erledigt:** WIT `@0.2.0` ohne `content.get`; deklarierte Eingaben im signierten
Manifest (Felder der Seite, neu und gespeichert, mit `link`), Signaturformat v2; gespeicherte
Felder nur mit `ReadDraft` aus dem Snapshot von Schritt 1, sonst `InputUnavailable`;
Test-Extensions neu gebaut (`old-world`, `content-import` werden abgelehnt); Tests
„Verschieben während der Hooks“ und Idempotenz der Firewall (Property-Test). Details im
Nachtrag zu ADR 0014.

### ☑ P0-22 Gatehouse härten

**Ziel:** Health-Endpunkte auf einen eigenen Listener (`health_listen`), am öffentlichen Port
nur Seiten; der Health-Listener hat eigene, kleine Grenzen und teilt das Verbindungslimit nicht
mit den Seiten (Befund M1 aus P0-16). CSP: `script-src` entfällt zugunsten von `default-src
'none'`, `form-action 'none'`.

**Abnahme:** `/_health/ready` am öffentlichen Port wird wie jeder unbekannte Pfad abgelehnt;
ausgeschöpftes Verbindungslimit am öffentlichen Port lässt die Health-Probes weiter antworten;
jede Antwort trägt die neue CSP, der Test prüft jede Direktive einzeln; Helm-Chart und
`check-helm.sh` nutzen den neuen Port.

**Ergebnis (2026-12-17):** Health-Endpunkte nur noch auf `health_listen` (Pflichtfeld; ein
Wert, der um den Port von `listen` konkurriert, wird abgelehnt, Port 0 gilt als verschieden),
eigener Listener mit höchstens 16 Verbindungen und 2 s Frist (`HEALTH_DEADLINE`); der
öffentliche Port liefert nur Seiten. CSP ohne `script-src`, `form-action 'none'`. Helm-Chart:
Port `health` (8081) nur für die Probes, Liveness mit `timeoutSeconds: 3`; `dev-env.sh` und
`load-test.sh` nutzen 8081. Security-Review: M1 (wenige langsame Verbindungen blockieren die
Probes bis zur vollen Frist und lösen Neustarts aus) behoben mit kurzer Frist und Test
(Gegenprobe rot ohne Fix); L1 Test, dass der Health-Port während des Drains 503 meldet und
danach schließt; L2 Kommentar; L3 offen: Probes kommen vom Knoten, das trägt nicht auf jeder
CNI (Cilium mit Host-Firewall) – im k3d-Cluster prüfen (P0-16). Hinweis: Readiness zeigt keine
Sättigung des Seiten-Ports und keine Datenbankstörung mehr; ohne offene Verbindungen endet der
Drain sofort, ein `preStop`-Aufschub fehlt noch (P0-16).

### ☑ P0-23 Speichern bei großen Seitenbäumen messen

**Ziel:** Jede Schreibtransaktion lädt den ganzen Seitenbaum der Site; erlaubt sind bis zu
100.000 Seiten. Messen, was Speichern und Anlegen einer Seite bei 1.000 und 100.000 Seiten
kosten (PostgreSQL-Store, p50/p99, Speicher), gegen das Ziel aus ADR 0002.

**Abnahme:** Messwerte im Plan; verfehlt ein Wert das Ziel, ein ADR-Entwurf für den Umbau
(z. B. Baum nur teilweise laden), sonst kein Umbau.

**Ergebnis (2026-12-17):** `cargo run --release -p bastioncms-keep --example measure_tree`
(Wegwerf-PostgreSQL, Baum mit 10 Kindern je Seite, Schreiben über den echten Store mit Rolle
`bastion_backend`, RLS, Token und Firewall; ein Schreiber, keine Konkurrenz; i7-12700K):

| Seiten | Speichern p50 / p99 | Anlegen p50 / p99 | Spitzenspeicher Prozess |
|---|---|---|---|
| 1.000 | 0,67 / 0,97 ms | 0,85 / 1,60 ms | 4,9 MB |
| 99.900 | 40,3 / 43,4 ms | 40,5 / 44,0 ms | 12,0 MB |

Gemessen bei 99.900 statt 100.000 Seiten: Ein voller Baum (`MAX_TREE_PAGES`) lehnt neue Seiten
mit `TreeRefused` ab, wie vorgesehen. Die Kosten wachsen linear (rund 0,4 µs je Seite), fast
ganz durch das Laden des Baums. ADR 0002 nennt für das Speichern kein Ziel; die Werte sind für
eine einzelne Redakteurin unkritisch. Folge ist aber der Durchsatz: Schreibvorgänge einer Site
laufen nacheinander (Sperre der Site-Zeile), bei 100.000 Seiten also höchstens rund 25 je
Sekunde, mit Hooks in der Transaktion (ADR 0010) weniger. **Entschieden (2026-12-17):** kein
Ziel für das Speichern in ADR 0002; die Messwerte hier sind die Referenz. Eine Obergrenze für
die Sperrdauer je Site gehört ins ADR aus P0-21, ein Latenzziel für das Backend nach Phase 1
(Chancery).
Möglicher Umbau, falls nötig: Baum je Prozess zwischenspeichern und unter der Sperre nur
`tree_version` lesen; neu laden nur, wenn sich die Version geändert hat. Kein Umbau in Phase 0.

### ☑ P0-24 Differenztest des Template-Linters

**Ziel:** Ein Fuzz- oder Property-Test vergleicht, was der Linter in einem Template als
Kontext erkennt (Text, Attribut, URL, Skript, Stil, RCDATA), mit dem Ergebnis eines echten
HTML5-Parsers. Abweichungen sind Befunde. Maßstab für die Kontexte ist auch Go
`html/template`.

**Abnahme:** Der Test findet eine eingebaute Abweichung (Mutationsprobe); bekannte Umgehungen
aus P0-12 sind als Seeds enthalten.

**Neue Abhängigkeiten:** ein HTML5-Parser als Dev-Abhängigkeit (Vorschlag mit Angaben nach
`CLAUDE.md` vor dem Start).

**Ergebnis (2026-12-17):** `crates/bastioncms-render/tests/linter_differential.rs` (Dev-Abhängigkeit
`html5ever` 0.40.1 ohne Features, freigegeben 2026-12-17). Was `check_source` annimmt, wird
gerendert und von html5ever als Dokument, in `<table>` und in `<select>` geparst. Jeder Ausdruck
gibt dabei zunächst eine Markierung aus, danach jeden feindlichen Wert (feste Liste, alle Endstücke
von `</title` und `</textarea` in beiden Schreibweisen, Steuerzeichen, NUL). Das Orakel verlangt:
- Markierungen nur in Text, der kein Rohtext ist, und nur in erlaubten Attributen;
- nur erlaubte Elemente im HTML-Namensraum, keine Kommentare;
- kein Skript-Schema, das das Template selbst schreibt;
- dieselbe Struktur für jeden Wert;
- dekodierte Texte gleich dem Wert.

Modelliert sind außerdem:
- Abschnitte zwischen `{% %}`: jeder weggelassen oder verdoppelt;
- Literale mit ihrem Text, Verzweigungen mit jedem ihrer Literale;
- die Ausgabe der Engine, verglichen mit dem Modell (der Vergleich läuft nachweislich bei mindestens
  25 % der angenommenen Templates).

Die Umgehungen aus P0-12 sind Seeds und werden vom Orakel direkt erkannt. Die Ausnahme ist
`<select><title>`: html5ever folgt der aktuellen Spezifikation und baut dort einen Kontext ohne
Wirkung.

Befunde im Linter, alle behoben, jeweils mit Regressionstest:
- `<a h=ref="&#x6A;avascript:…">`: Zeichenreferenzen in Attributen ohne URL. Neue Fehlervariante
  `CharacterReference`; erlaubt sind nur die Referenzen, die die Escaping-Funktion schreibt.
- String-Literale schreiben ein Skript-Schema in Ausdrucksattribute (`title="j{{ 'ava' }}script:x"`,
  `java{{ 'x' if a else 'script' }}:`). Jede Kombination der Literale wird geprüft, höchstens 64.
- Ein Ausdruck, `{%` oder `{#` vervollständigt eine offene Zeichenreferenz (`&#x{{ v }}` zeigt bei
  `v = "area"` einen Zeilenumbruch, `&{% include %}`). Auch ein Template, das mit einer offenen
  Referenz endet, wird abgelehnt.

Mutationsprobe: elf eingebaute Fehler im Linter. Zehn findet der Test, neun davon schon der
Zufallstest allein:
- `srcdoc` erlaubt;
- `/` im Attributnamen;
- RCDATA-Regeln entfernt;
- `style` erlaubt;
- Referenzprüfung aus;
- `joins_markup` aus;
- Tags außerhalb von sauberem Text;
- Literale ignoriert;
- Literale verkettet;
- Prüfung der offenen Referenz aus.

Die Referenzprüfung aus fand der Zufallstest in einem Lauf nicht, die Seeds in jedem. Nicht
gefunden wird die offene Referenz vor `{%`: Sie wirkt nur über Include und Block, also über
mehrere Dateien, und das Orakel sieht ein Template. Dafür gibt es einen Unit-Test. Langläufe:
über 500.000 Fälle ohne Befund.

Grenzen:
- ein einziger Parser;
- `select`-Altverhalten wie oben;
- Kontexte `head`, `tr`, `colgroup`, `pre` nicht eigens als Einbettung geprüft;
- Seeds des Zufallstests fest;
- Include und Vererbung nicht modelliert;
- `and`/`or` und Verzweigungen nur über ihre Literale modelliert.

Offen zur Entscheidung: typografische benannte Referenzen (`&copy;`, `&hellip;`, `&nbsp;`) in
Attributwerten. Sie werden jetzt abgelehnt; Autoren schreiben das Zeichen selbst.

### ☑ P0-25 Flächenregister (Vorschlag)

**Ziel:** Vorschlag für ein Register `surface/` mit Wächter, wie in der Einschätzung
beschrieben: fremde Crates je Binary, Build-Skripte und Proc-Makros, Routen je Binary,
Host-Funktionen aus der WIT-Datei, Rechte der Datenbankrollen. Die CI bricht bei jedem Zuwachs,
der nicht im Register steht. Dazu der Wechsel von der Sperrliste zur Freigabeliste in
`check-delivery-deps.sh`.

**Abnahme:** Vorschlag mit Dateiformaten, Skriptentwurf und Fällen für
`scripts/test-guards.sh` im Chat; der heutige Stand als Inhalt des Registers. Umsetzung durch
den Menschen (Guardrail).

**Ergebnis (2026-12-20):** Vorschlag in `docs/vorschlaege/p0-25-flaechenregister/` (der Lauf war
unbeaufsichtigt, daher als Datei statt im Chat). Enthalten sind:
- der Wächter `check-surface.sh`: Crates, Workspace-Crates, Build-Skripte, Proc-Makros und
  Routen je Binary, Host-Funktionen aus WIT, Datenbankrechte aus dem Katalog; Abbruch bei Zuwachs,
  Wegfall, leerem Ist-Stand und nicht prüfbaren Konstrukten; Selbsttest mit 11 Fällen;
- die Abfrage `db-roles.sql`;
- der heutige Stand unter `surface/` (473 Zeilen);
- `check-delivery-deps.sh` mit Freigabeliste statt Sperrliste und 7 Fällen für `test-guards.sh`.

Alles lauffähig und gegen den echten Stand geprüft, Gegenprobe mit zusätzlicher Route.
Einbauschritte im README. Umsetzung durch den Menschen.

### ☑ P0-26 Maschinenlesbarer Gesundheitsstatus

**Ziel:** `/_health/status` nur auf dem Health-Port: Zustand je Prüfung (Datenbank erreichbar
und Antwortzeit, Theme geladen, Auslastung der Verbindungen und Seiten-Permits, Drain) im Format
`application/health+json` nach dem Internet-Draft „Health Check Response Format for HTTP APIs“
(kein RFC; Alternative: Kubernetes-Stil `/livez`/`/readyz` mit `?verbose`). Jedes Binary meldet
nur sich selbst; Zusammenführen ist Aufgabe des Monitorings, nie eines Dienstes, der dafür in
andere Zonen verbinden müsste. Die Prüfungen laufen im Hintergrund in festem Takt, eine Anfrage
liest nur das letzte Ergebnis (keine Datenbankabfrage je Anfrage). Liveness hängt nie an der
Datenbank.

**Abnahme:** Antwort ohne Versionen von Abhängigkeiten, Hostnamen, Adressen, Fehlertexte oder
Konfigurationswerte (Test prüft die genaue Feldmenge); feste Größe; viele Anfragen erzeugen keine
zusätzliche Datenbanklast; am öffentlichen Port nicht erreichbar; Status `fail`, wenn eine
Prüfung ausbleibt (fail closed). Offen: welche Felder, ob eine Version (Commit) enthalten sein
soll.

**Ergebnis (2026-12-20):** `/_health/status` in Gatehouse (`status.rs`), Format
`application/health+json`, ohne Version (Entscheidung Maintainer). Feste Prüfungen:
`database:responseTime` (ms), `theme:loaded`, `connections:utilization` und
`pages:utilization` (Prozent, ab 90 % `warn`), `service:draining`. HTTP 200 bei `pass`/`warn`,
503 bei `fail`. Die Datenbank wird alle 5 s geprüft (`PageReader::ping`, `SELECT 1`, höchstens
2 s); `fail`, wenn noch keine Prüfung lief, die letzte älter als drei Takte ist, die Datenbank
nicht antwortet, die Verbindungsmessung fehlt oder der Dienst abbaut. Tests: genaue Feldmenge,
nur feste Wörter, höchstens 512 Bytes, 200 Anfragen ergeben genau eine Datenbankprüfung,
öffentlicher Port antwortet 400, veraltete und hängende Prüfung ergeben `fail`. Review ohne
hohe oder mittlere Befunde; N1 (fehlende Verbindungsmessung meldete `pass`) behoben, N2
(Antwortzeit enthält die Wartezeit im Pool) dokumentiert. Für ein Monitoring, das den Status
liest, braucht der Health-Port eine eigene NetworkPolicy-Regel.

### ☑ P0-27 Nur UTF-8 an allen Grenzen (Vorschlag)

**Ziel:** Zeichensatzumwandlung ist eine bekannte Fehlerquelle (falsch erkannte
Mehrbytefolgen, Überlänge nach der Umwandlung, Mehrdeutigkeiten beim Quoting). BastionCMS
nimmt deshalb überall nur UTF-8 an und wandelt nirgends um. Heute schon erfüllt: Eingaben sind
Rust-`String` (immer gültiges UTF-8) aus JSON; Gatehouse akzeptiert nur ASCII in Pfad und Host
und liefert `charset=utf-8`. Offen:
- **Datenbank:** beim Start und in der Migration prüfen, dass `server_encoding` und
  `client_encoding` `UTF8` sind, sonst Abbruch (fail closed); ohne neue Abhängigkeit.
- **Casemate:** Komponenten ablehnen, deren kanonische Optionen eine andere Kodierung als UTF-8
  verlangen (`utf16`, `latin1+utf16`); dann wandelt wasmtime zwischen Gast und Host nie um. Heute
  liest der Host Gast-Zeichenketten über `WasmStr::to_str`, das solche Kodierungen umwandelt.
  Braucht voraussichtlich `wasmparser` als direkte Abhängigkeit (schon transitiv über wasmtime im
  `Cargo.lock`); Freigabe nötig.

**Abnahme:** Datenbank mit anderer Kodierung: Start und Migration brechen ab (Test); Komponente
mit `string-encoding=utf16` bzw. `latin1+utf16` wird beim Laden abgelehnt, mit UTF-8 geladen
(Test-Extensions für beide Fälle).

**Neue Abhängigkeit (freigegeben 2026-12-17 durch den Maintainer; Eintrag in
`deps-allowlist.txt` durch den Menschen):** `wasmparser` 0.263.0, nur in `bastioncms-casemate`.
- Zweck: den Canonical-Abschnitt der Komponente lesen (`CanonicalOption::UTF8`, `UTF16`,
  `CompactUTF16`) und alles außer UTF-8 ablehnen. Geprüft wird nach Signatur und Kompilieren,
  also nur an signierten, von wasmtime schon validierten Komponenten. *Umgesetzt (2026-12-20):
  nach der Signatur, aber vor dem Kompilieren; Begründung im Laufprotokoll 2026-12-20, E6.*
- Maintainer: Bytecode Alliance (Repository `bytecodealliance/wasm-tools`, auf crates.io
  veröffentlicht über das Konto `wasmtime-publish`, wie wasmtime selbst).
- Downloads: 353.369.286 gesamt, 119.645.638 in 90 Tagen; Version 0.263.0 vom 2026-10-30
  (3.368.763 Downloads), neueste 0.264.0.
- C-Code: keiner, kein Build-Skript, kein `unsafe` in `src/` (Mustersuche).
- Lizenz: `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`.
- Lieferkette: kein neuer Code im Build; dieselbe Version steckt schon über wasmtime 51 im
  `Cargo.lock` (Version muss mit wasmtime mitziehen, sonst zwei Kopien).
- Alternative ohne Abhängigkeit: eigener Leser für das Binärformat (Abschnitt 8, LEB128); mehr
  eigener Parser-Code an einer Vertrauensgrenze, daher nicht empfohlen. Zweite Alternative: auf
  eine Prüfung verzichten und nur dokumentieren, dass wasmtime umwandelt.

**Ergebnis (2026-12-20):**
- **Datenbank:** `LocalPool::connect` (Gatehouse, Mason, Migration) bricht mit
  `ConfigError::Encoding` ab, wenn `server_encoding` oder `client_encoding` nicht `UTF8` ist;
  `after_connect` prüft das bei jeder neuen Verbindung, die Rückgabeprüfung verwirft eine
  Verbindung, deren `client_encoding` umgestellt wurde. Tests: Datenbank in `LATIN1` wird
  abgelehnt (Pool und `mason migrate`), umgestellte Verbindung kommt nicht zurück, eine
  schweigende Datenbank hält den Start nicht auf (Frist).
- **Casemate:** `LoadError::NotUtf8` für Komponenten, deren kanonische Optionen `utf16` oder
  `latin1+utf16` verlangen, auch in verschachtelten Komponenten, nach der Signatur und vor dem
  Kompilieren (E6). Jede Funktionsart mit Optionen wird betrachtet (erschöpfendes `match` ohne
  Platzhalter, Test).
- **Abweichung von der Abnahme:** statt zweier Test-Extensions mit anderer Kodierung prüfen
  Tests handgebaute Komponenten (Lift und Lower, je Kodierung, verschachtelt) und die echten
  Test-Extensions (UTF-8, werden geladen). Eine echte UTF-16-Test-Extension braucht eine
  Änderung an `scripts/build-test-extensions.sh` (Guardrail); als Vorschlag offen
  (Review P0-27, L1).

### ☑ P0-28 Kleine Sicherheitspunkte aus ADR 0012

**Ziel:** Die kleinen offenen Punkte aus ADR 0012 noch in Phase 0 erledigen; Optionen je Punkt
hat der Maintainer am 2026-12-27 entschieden.

| Punkt | Entscheidung |
|---|---|
| `TEMP` für `PUBLIC` (A12) | beides: Migration entzieht das Recht, Rückgabeprüfung verwirft Verbindungen mit temporärem Schema |
| URL-Parameter (TLS-Review H4) | feste Liste `host`, `port`, `dbname`, `user`, `password` |
| Audit-Vokabular (Review P0-15, L2) | ein Vokabular über `AuditAction`, Vertragstest über beide Stores |
| Pod Security | Doku und Hinweis in `NOTES.txt` |
| Neue CA | nur Doku (Neustart der Pods) |
| Valkey-Passwort in der Prozessliste | Konfiguration über stdin |
| Ort der Betriebsdoku | `docs/betrieb/kubernetes.md` |

**Ergebnis (2026-12-27):**
- Migration 0008 entzieht `TEMP` (PUBLIC und Anwendungsrollen) und bricht ab, wenn eine
  Anwendungsrolle es auf anderem Weg behält; `RELEASE_CHECK` verlangt
  `pg_my_temp_schema() = 0` (pgbench: 0,019 → 0,020 ms). Tests: keine Rolle legt eine temporäre
  Tabelle an (SQLSTATE 42501), keine Rolle hat das Recht; eine Verbindung einer Rolle, die es
  doch hat, kommt nach `CREATE TEMP TABLE` nicht in den Pool zurück. Beide rot ohne die
  jeweilige Linie.
- `bastioncms_keep_read::parse_url` (Gatehouse, Mason): feste Liste, jeder Name höchstens
  einmal, kein Fragment, Schema `postgres`/`postgresql` (sqlx nahm `mysql://` an);
  `ConfigError::Url`, im Log nur die Variante. Tests: erlaubte Formen, 16 abgelehnte Formen
  (auch prozentkodierte Namen), Gatehouse-Log ohne Wert, Mason migriert eine frische Datenbank
  mit `?application_name=x` nicht (beide rot ohne die Prüfung).
- `AuditAction::name()`; PostgreSQL schreibt nur diese Namen. Neuer Vertragstest
  `every_store_names_actions_alike` fand eine Abweichung: Der Speicher-Store nannte beim Anlegen
  einer Seite die Elternseite als Ressource, die neue Seite fehlte im Audit (I13); jetzt wie
  PostgreSQL die neue Seite, die Elternseite steht in der Aktion. `add_site` im Speicher-Store
  mit `site.create` und Wurzelseite wie PostgreSQL (Test vergleicht beide; rot mit dem alten
  Eintrag). Die Namen sind fest und stimmen mit den Policies der Migrationen überein (Test).
- `docs/betrieb/kubernetes.md`, `templates/NOTES.txt`. Korrektur gegenüber der Rückfrage:
  `helm upgrade` startet die Pods bei einer neuen CA **nicht** neu, die Prüfsumme enthält nur
  den Namen des Secrets.
- Valkey in Compose und Chart: Passwort über stdin, Healthcheck mit `REDISCLI_AUTH`; in der
  Dev-Umgebung geprüft (gesund, `NOAUTH` ohne Passwort, Passwort in keiner Prozessliste).

**Security-Review (2026-12-27):** keine kritischen oder hohen Befunde.
- **M1** (älter als P0-28): sqlx liest beim Parsen `PG*`-Variablen (`PGHOSTADDR` wird vor dem
  Host genutzt und umging `check_local`; `PGSSLMODE`, `PGOPTIONS`, ...) und bei einer URL ohne
  Passwort `~/.pgpass`. **Entschieden (Maintainer): Start abbrechen.** `parse_url` verweigert
  mit `ConfigError::Environment`, wenn eine der 13 Variablen gesetzt ist (auch leer), und
  verlangt ein Passwort in der URL. Tests: jede Variable einzeln, mit Wert und leer; URLs ohne
  Passwort; `hostaddr` als URL-Parameter.
- **L1** 0008 prüft die Mitgliedschaften der Anwendungsrollen erneut (die Rollen sind
  `NOINHERIT`, ein Recht hinter `SET ROLE` sähe `has_database_privilege` nicht); Test mit
  einer Mitgliedschaft in einer Rolle mit `TEMP`.
- **L2** Valkey nimmt nur Passwörter aus Buchstaben und Ziffern an (ein Zeilenumbruch wäre eine
  weitere Direktive); `deploy/test/valkey-password-test.sh` prüft Chart und Compose ohne
  Container.
- **L3** Doku: `/_health/status` zeigt eine neue CA erst, wenn neue Verbindungen nötig werden;
  Neustart sofort nach der Erneuerung.
- Nicht umgesetzt: eine Prüfung von `TEMP` bei jeder neuen Verbindung (Mason migriert als
  Superuser, der jedes Recht hat; Phase 1 mit eigener Migrationsrolle); der Speicher-Store
  schreibt bei `add_site` `site.create` ohne Token (bewusst wie entschieden, gehört zu den
  Setup-Funktionen mit Token, ADR 0012 Punkt 3); Valkey ist nicht PID 1 (nur Betrieb).
- Re-Review: N1 Tab, LF und CR verwirft der URL-Parser von sqlx, `u:\t@host` hätte als
  Passwort gegolten und wäre für sqlx keines gewesen (dann `~/.pgpass`); jetzt lehnt
  `parse_url` jedes Steuer- und Leerzeichen ab (Test). Hinweise: `valkey-password-test.sh`
  läuft nicht in `verify.sh` (Guardrail, Vorschlag); der Test zu L1 räumt bei einem Panic vor
  dem Aufräumen nicht auf (nur Testdatenbank).
- Lokale Umgebungen: Migration 0008 war in Dev-Datenbank und k3d-Cluster schon in der ersten
  Fassung eingespielt; Dev: Eintrag 8 aus `_sqlx_migrations` gelöscht und neu migriert,
  Cluster neu aufgebaut.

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
| A16 | Seite wird zwischen Autorisierung und Schreiben verschoben (TOCTOU) | Warden + Keep (P0-03, P0-07) |
| A17 | Manipulierte oder unsignierte WASM-Komponente wird geladen | Casemate (P0-09) |
| A18 | Delivery-Binary enthält Schreibcode | CI-Check (P0-13) |
