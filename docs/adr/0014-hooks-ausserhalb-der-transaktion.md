# ADR 0014: Hooks außerhalb der Schreibtransaktion, mit deklarierten Eingaben

- **Status:** angenommen (2026-12-17)
- **Datum:** 2026-12-17
- **Ersetzt:** ADR 0010 Nr. 3 und 4 (Hooks in der offenen Transaktion, Lesen über `content.get`).
  Nr. 1 und 2 (gemeinsamer Store-Vertrag, optimistisches Sperren in beiden Stores) bleiben.

## Kontext

Nach ADR 0010 laufen die `before-save`-Hooks in der offenen Schreibtransaktion. Die Transaktion
hält die Sperre der Site-Zeile (`FOR NO KEY UPDATE`) und eine Verbindung aus dem gemeinsamen
Pool. Liest ein Hook Inhalte, holt der Host sie über `content.get` mit `Handle::block_on` über
eine zweite, lesende Verbindung.

Messung (P0-21, Test `a_hook_at_its_deadline_blocks_other_writes_of_the_site_today` in
Casemate, PostgreSQL 17 lokal, Frist je Hook 100 ms). Der Test wartet, bis die Sperre gehalten
wird, und prüft dann die Reihenfolge: Der andere Schreibvorgang der Site endet erst nach dem
Speichern mit Hooks.

| Fall | Speichern mit Hooks (= Sperre gehalten) |
|---|---|
| 1 Hook an seiner Frist | 98–102 ms |
| 16 Hooks, der erste an seiner Frist | 98–101 ms (die Kette endet beim ersten Timeout) |
| 16 schnelle Hooks (`harmless`) | 3–5 ms |

Ein Timeout beendet die Kette; der schlimmste Fall sind deshalb Hooks, die knapp vor ihrer
Frist fertig werden: 16 × 100 ms = 1,6 s Sperre, dazu das Laden des Baums (P0-23: rund 40 ms
bei 100.000 Seiten). Gemessen ist dieser Fall nicht; eine Extension, die verlässlich knapp unter
der Frist endet, lässt sich ohne Uhr in der Sandbox nicht bauen.

Folgen heute:

- **Durchsatz je Site:** Jeder Schreibvorgang der Site wartet, solange ein Hook läuft. Eine
  langsame oder böswillige Extension bremst alle Redakteure einer Site, bis zu 1,6 s je
  Speichervorgang.
- **Installationsweit:** Jede laufende Kette hält eine Pool-Verbindung. Bis zu
  `max_running_chains` (64) Ketten können den Pool des Backends leeren (ADR 0010, Nachtrag).
- **Komplexität an der Grenze:** `content.get` braucht `block_on` aus einem Blocking-Thread,
  eine eigene Leseverbindung und eine Lesegrenze je Aufruf.
- **Befund im heutigen Code (Review P0-21, M1):** Die Hooks bekommen die **rohe** Eingabe; die
  Firewall normalisiert erst danach (Zeilenenden, NFC, Leerraum). Ein prüfender Hook lässt sich
  so umgehen (er lehnt „Café“ ab, die Eingabe `Cafe` + U+0301 besteht ihn und wird als „Café“
  gespeichert). Außerdem sieht ein Hook die ungeprüften Patches früherer Hooks, ein früher
  Hook nie die Patches späterer.

Beide externen Einschätzungen schlagen vor, Hooks aus der Transaktion zu nehmen. Shopify
Functions zeigt das Muster: Die Funktion deklariert ihre Eingaben vorab (Input-Query), bekommt
sie als festen Datensatz, rechnet ohne Ein- und Ausgabe und gibt nur Operationen zurück
(`docs/recherche/aem-und-shopify-functions.md`).

## Entscheidung

1. **Eingaben werden im signierten Manifest deklariert.** Eine Extension nennt aus einer
   geschlossenen Liste, welche Eingaben sie sieht. Phase 0: die Felder der zu speichernden
   Seite, getrennt nach „neu eingegeben“ und „gespeicherter Stand“. Der Inhaltstyp ist in
   Phase 0 die Konstante `page`. Jede deklarierte Eingabe muss in den Capabilities liegen
   (`content.read:page`); sonst wird die Extension beim Laden abgelehnt (I5, I9). Leere
   Deklaration: Die Extension sieht nichts außer ihrem Rückgabekanal. Jede Eingabeart weiß, ob
   sie vom Seitenbaum abhängt (in Phase 0 keine); davon hängt Nr. 3 ab.
2. **Ablauf in drei Schritten**, als Typestate in Casemate: `prepare` → `Prepared`,
   `run_hooks` → `Decided`, `commit(tx, Decided)`. `Decided` ist nur in Casemate
   konstruierbar, nicht `Clone`, nicht serialisierbar und wird beim Speichern verbraucht; Site,
   Seite, `expected`, Eingabe und Herkunftsangaben kommen nur aus `Decided`, nicht aus
   Argumenten (`compile_fail`-Tests).
   1. *Prüftransaktion, nur lesend, ohne Sperre der Site-Zeile.* Reihenfolge: Recht
      `EditContent` (ohne Recht läuft kein Hook, und `Conflict` verrät einem Unberechtigten
      nichts), Eingabe durch die Firewall, dann die Revision: Der gespeicherte Stand muss dem
      `expected` des Clients entsprechen (`None` = nie gespeichert), sonst `Conflict` ohne
      Hook. Dann die deklarierten Eingaben lesen. Kann eine deklarierte Eingabe nicht
      geliefert werden (Benutzer ohne `ReadDraft`, Inhaltstyp außerhalb der Capabilities),
      wird abgelehnt; kein Hook läuft mit weniger Daten (I12). Diese Transaktion schreibt
      nichts, auch kein Audit.
   2. *Hooks ohne Transaktion und ohne Verbindung.* Alle Hooks einer Kette sehen denselben
      Stand: die Felder des in Schritt 1 erzeugten `Validated<PageRecord>` (normalisiert, nie
      Rohdaten) und die übrigen deklarierten Eingaben. Patches werden erst nach dem letzten
      Hook zusammengeführt; zwei Patches auf dasselbe Feld lehnen den Speichervorgang ab. Die
      Annahme eines Hooks bezieht sich auf den Stand aus Schritt 1, nicht auf den gepatchten
      Datensatz. Ergebnisse von Hooks werden nie zwischengespeichert.
   3. *Schreibtransaktion.* Frisches `Authorized` gegen aktuellen Baum und aktuelle Policy
      (I4, I11); Eingabe plus Patches erneut durch die Firewall, nie das `Validated` aus
      Schritt 1 wiederverwenden (I3; dabei auch `StaleSchema`, `UnknownLinkTarget`,
      `SlugTaken`); speichern mit genau dem `expected` des Clients – ein in Schritt 1 gelesener
      Wert ersetzt es nie. Hängt eine deklarierte Eingabe vom Baum ab, muss zusätzlich
      `tree_version` unverändert sein. Sonst `Conflict`, nichts gespeichert, kein automatischer
      zweiter Lauf. Audit in derselben Transaktion mit den Herkunftsangaben und der
      Basisrevision, auf der die Hooks entschieden haben (I13).
3. **Die Host-Funktion `content.get` entfällt.** Die WIT-Welt wird `@0.2.0` ohne Import
   `content`; `before-save` bekommt die deklarierten Eingaben als Parameter. Komponenten der
   Welt `@0.1.0` werden abgelehnt. Die Summe aller Eingaben ist durch `max_input_bytes`
   begrenzt (neu und gespeichert zusammen).
4. **Signatur, Format 2:** Die signierte Nachricht bekommt eine neue Domäne (`…-v2`) und
   immer eine kanonische Zeile mit den deklarierten Eingaben (sortiert, nur bekannte Namen,
   auch wenn leer). Signaturen des alten Formats sind ungültig.
5. **Begrenzung der Ketten:** Höchstens eine laufende Kette je Seite; ein zweiter
   Speichervorgang derselben Seite wird sofort abgelehnt, ohne Hook. Dazu ein Anteil je Site
   (`max_running_chains_per_site`, nur absenkbar) neben `max_running_chains`. Die Genehmigung
   wird **vor** Schritt 1 genommen und gilt bis zum Ende der Hooks. So kann eine Site keine
   andere blockieren (wie `MAX_PENDING_MOVES`, ADR 0009).
6. **Sperrdauer je Site:** Ein Hook hält nie eine Sperre und nie eine Verbindung. Gesperrt wird
   die Site nur in Schritt 3, so lange wie eine Store-Transaktion ohne Hooks (P0-23: unter
   50 ms bei 100.000 Seiten). Ein anderer Schreibvorgang wartet höchstens eine
   Store-Transaktion.

## Sicherheitsfolgen

- **TOCTOU (ADR 0007):** Die Hooks entscheiden auf einem Stand, der sich ändern kann. Alles
  Sicherheitsrelevante wird in Schritt 3 neu geprüft (Nr. 2.3). Eine Entscheidung eines Hooks
  gilt nur für die Revision, auf der sie fiel; Revisionen kommen aus einer Sequenz und werden
  nie wiederverwendet. Hat sich die Seite geändert, wird nichts gespeichert (`Conflict`).
- **Verschieben während der Hooks:** Ein Verschieben ändert die Revision nicht. Weil Hooks in
  Phase 0 keine Position im Baum sehen und Schritt 3 gegen den neuen Baum autorisiert, ist das
  unschädlich: ohne Recht im neuen Teilbaum `NotPermitted`, mit Recht wird gespeichert. Anders
  als ADR 0009 verfällt der Vorgang deshalb nicht bei jeder Baumänderung; sobald eine
  Eingabeart vom Baum abhängt, prüft Schritt 3 `tree_version` (Nr. 1).
- **`expected = None`:** passt auf jede nie gespeicherte Seite mit dieser Kennung. Das ist nur
  sicher, solange Kennungen nie wiederverwendet werden; kommt Löschen dazu, bleibt die Kennung
  als Grabstein belegt.
- **Entzogene Rechte während des Hooks:** Schritt 3 autorisiert neu; der Entzug wirkt.
- **Prüfende Hooks** sehen nur normalisierte, geprüfte Werte (behebt den Befund M1). Folge:
  Hooks, die ungültige Eingaben reparieren (z. B. einen Slug aus dem Titel erzeugen), gibt es
  nicht; Schritt 1 darf dafür nicht gelockert werden.
- **Extensions sehen nie Zwischenstände** (wie bisher): Eingaben stammen aus einer
  abgeschlossenen Lesetransaktion.
- **Angriffsfläche kleiner:** keine Host-Funktion zum Lesen, kein `block_on` im Hook-Pfad,
  keine Datenbankverbindung und keine Sperre, während fremder Code läuft. Knapp ist nun die
  Genehmigung für Ketten; Nr. 5 verhindert, dass ein Benutzer oder eine Site sie für alle
  anderen belegt.
- **Wiederholte Konflikte:** Bei vielen gleichzeitigen Änderungen derselben Seite kann ein
  langsamer Hook immer wieder zu `Conflict` führen. Das betrifft nur diese Seite, ist sichtbar
  und nie ein stiller Verlust; Nr. 5 verhindert, dass parallele Versuche Hooks verschwenden.
- **Bedingung für künftige Host-Funktionen:** Weil Hook-Ergebnisse verworfen werden dürfen,
  darf keine Host-Funktion Seiteneffekte haben. Seiteneffekte gehören in die Outbox nach dem
  Commit.
- **Außerhalb dieses ADR:** `PgTransaction::save_page` speichert ohne Hooks. Dass Hook-Entscheidungen
  gelten, hängt daran, dass Chancery nur die Pipeline nutzt (Phase 1 festhalten).

Tests (beide Stores, wo möglich):

- Ein Hook an seiner Frist hält keine Verbindung: Pool mit einer Verbindung, Frist von
  mehreren Sekunden; ein anderer Schreibvorgang der Site ist fertig, während der Hook läuft
  (Reihenfolge, keine Millisekunden-Grenze).
- Veraltetes `expected` → `Conflict` in Schritt 1, kein Hook läuft; `expected = None` auf
  gespeicherter Seite → `Conflict`; zwei erste Speichervorgänge parallel → genau einer gewinnt;
  Unberechtigter mit falschem `expected` → `NotPermitted`, nicht `Conflict`.
- Änderung der Seite zwischen `run_hooks` und `commit` → `Conflict`; Rechteentzug dazwischen →
  Ablehnung (PostgreSQL erst mit einer Policy aus der Datenbank, Phase 1; Speicher-Store
  sofort).
- Seite dazwischen in einen Teilbaum ohne Rechte verschoben → `NotPermitted`; innerhalb des
  erlaubten Teilbaums → gespeichert; neue Geschwisterseite mit gleichem Slug → `SlugTaken`.
- Prüfender Hook lehnt NFC-„Café“ ab, Eingabe in NFD → abgelehnt; Hook B sieht den Patch von
  Hook A nicht; zwei Patches auf dasselbe Feld → abgelehnt; Property-Test: Firewall ist auf
  den Feldern von `PageRecord` idempotent.
- Deklarierte Eingabe nicht lieferbar (ohne `ReadDraft`, fremder Inhaltstyp) → Ablehnung;
  leere Deklaration → leere Parameter.
- 64 parallele Speichervorgänge derselben Seite → höchstens eine Kette läuft; Site A schöpft
  ihren Anteil aus → Site B nicht `Busy`.
- Schritt 1 schreibt nichts (Audit unverändert, auch bei `Conflict` und Ablehnung); Audit
  enthält die Basisrevision.
- Manifest: Signatur des alten Formats ungültig; geänderte Deklaration → `BadSignature`;
  unbekannter Eingabename und Deklaration außerhalb der Capabilities → Laden abgelehnt;
  Komponente mit Import `content` oder Welt `@0.1.0` → abgelehnt.
- `compile_fail`: `Decided` außerhalb von Casemate nicht konstruierbar, nicht `Clone`.
- A7–A10 bleiben grün; die Lesegrenze von `content.get` und ihre Tests entfallen mit der
  Funktion.

## Konsequenzen

- Umbau von P0-18 (Pipeline in Casemate), der WIT-Welt, des Manifests und seiner signierten
  Nachricht sowie der Test-Extensions (`reader` wird zu einer Extension mit deklarierten
  Eingaben). In Phase 0 gibt es nur die Test-Extensions; sie werden neu gebaut und signiert.
- Der Speicher-Store braucht denselben Ablauf; der Vertragstest prüft beide Stores.
- Eine Extension kann keine anderen Seiten mehr nach Belieben lesen. Brauchen spätere
  Extensions mehr (z. B. die Elternseite), wird die Liste der Eingabearten erweitert, nicht um
  eine freie Lesefunktion.
- `Conflict` kann nun auch durch einen parallelen Speichervorgang während der Hooks entstehen;
  Chancery muss den Fall anzeigen. Ein zweiter Speichervorgang derselben Seite, während deren
  Hooks laufen, wird abgelehnt.

## Verworfene Alternativen

- **ADR 0010 beibehalten:** einfacher, aber jede Extension hält Sperre und Verbindung bis zu
  ihrer Frist; die Messung zeigt, dass ein einziger Hook alle anderen Schreibvorgänge der Site
  um seine Frist aufhält.
- **Hooks vor der Transaktion ohne erneute Prüfung:** TOCTOU (ADR 0007, ADR 0010).
- **Prüftransaktion mit Sperre der Site-Zeile:** verdoppelt die Sperrdauer je Speichervorgang
  (zweimal rund 40 ms bei 100.000 Seiten), ohne Sicherheitsgewinn, weil Schritt 3 neu prüft.
- **Sperre nur auf der Seite (Advisory Lock je Seite):** hält weiter eine Verbindung über die
  Hook-Laufzeit; Sitzungssperren wären eine neue Fehlerklasse für den Pool (P0-15).
- **`NOWAIT`/`SKIP LOCKED`:** andere Schreibvorgänge scheitern sofort statt zu warten; die
  Sperre bliebe so lang wie heute.
- **Firewall vor jedem Hook, Patches nacheinander sichtbar:** möglich, aber die Reihenfolge der
  Hooks würde Teil der Sicherheitslogik; ein gemeinsamer Stand ist einfacher zu prüfen.
- **Automatischer zweiter Lauf bei `Conflict`:** verdeckt Konflikte und verdoppelt die Last
  durch fremden Code; der Redakteur entscheidet.
- **wasmtime mit `async`:** weiter ausgeschlossen (ADR 0010).

## Entschieden (2026-12-17)

- **Deklarierbare Eingaben in Phase 0:** wie Nr. 1, Felder der Seite (neu und gespeichert),
  Inhaltstyp konstant `page`. Der Typ kommt an genau einer Stelle aus Keep; Prüfung beim Laden
  und Ablehnung zur Laufzeit bleiben im Code, damit ein echtes Typfeld (Phase 1) nur die Quelle
  ändert.
- **`Conflict` nach den Hooks:** Fehler an den Redakteur, kein automatischer neuer Lauf.
- **Befund M1:** vor dem Umbau behoben. Die Firewall prüft die Eingabe, bevor ein Hook läuft;
  alle Hooks sehen die geprüften, normalisierten Felder, nie die Patches anderer Hooks; Patches
  werden nach dem letzten Hook angewendet, zwei Patches auf dasselbe Feld lehnen ab
  (`SaveError::ConflictingPatches`).
- **Vorgaben für den Umbau aus dem Review des Fixes:**
  - Eine Kette darf keine Extension doppelt enthalten (`HookChain` lehnt ab); bisher führt das
    zu `ConflictingPatches` bei jedem Speichern, also erst zur Laufzeit.
  - `link` gehört zu den deklarierbaren Eingaben; heute sieht kein Hook den Link, obwohl er
    gepatcht werden kann.
  - `draft` und Eingabe liegen gemeinsam in `Prepared`, statt als zwei Argumente.
  - Wer `content.write` für ein Feld hat, kommt an jedem prüfenden Hook für dieses Feld vorbei,
    weil Patches von keinem Hook mehr gesehen werden (nur von der Firewall). Das gehört in die
    Dokumentation der Capabilities und in die Prüfung von Extensions in Chancery.

## Nachtrag (2026-12-17, Umsetzung Teil 1 und 2)

- **Platz unter den laufenden Ketten erst nach dem Recht** (ändert Nr. 5 „vor Schritt 1“):
  Der Platz wird in der Prüftransaktion genommen, direkt nach `EditContent` und vor Firewall,
  Revision und Hooks. Sonst könnte ein Benutzer ohne Recht mit wiederholten Anfragen den Platz
  einer Seite, den Anteil einer Site oder die Gesamtzahl belegen (Review der Umsetzung, M1).
  Die Zulassung wartet nie, die Prüftransaktion wird dadurch nicht länger; ein Benutzer ohne
  Recht bekommt immer `NotPermitted`, nie `Busy` oder `PageBusy`.
- **Zählung je Prozess:** Die Grenzen gelten je Backend-Prozess. Bei mehreren Replikas zählt
  jede für sich; die Datenintegrität hängt nicht daran (`Conflict`).
- **Prüftransaktion mit einem Snapshot:** `REPEATABLE READ, READ ONLY`, damit Baum, Token und
  gelesener Inhalt zum selben Stand gehören (Review Keep, M1). Ein fehlgeschlagener Lesezugriff
  beendet die Prüfung mit Fehler, auch wenn der Aufrufer ihn verschluckt.
- **Typestate nur innerhalb von Casemate:** öffentlich sind nur `save_page_with_hooks`
  (PostgreSQL) und `save_page_with_hooks_in_memory`, die immer alle Schritte in dieser
  Reihenfolge ausführen. Dass `Decided` nicht `Clone` ist, prüft der Compiler.
- **Basisrevision im Audit:** Spalte `base_revision` (Migration 0006), nur bei `save_page`
  und nur kleiner als die neue Revision (Prüfregel in der Datenbank).

## Nachtrag (2026-12-17, Umsetzung Teil 3)

- **WIT `@0.2.0`:** `before-save(new: page-fields, stored: option<page-fields>)`, dabei ist
  `page-fields` ein Tupel aus vier `option<string>` (Titel, Slug, Teaser, Link; Link als URL
  oder `page:<id>`). Tupel statt Record, damit der Host keine abgeleiteten Komponententypen
  braucht; die Form prüft `world.rs` beim Laden. Ein nicht deklariertes Feld ist `none`, ebenso
  ein leerer Teaser oder Link; `stored` ist `none`, wenn die Kette kein gespeichertes Feld
  deklariert hat oder die Seite nie gespeichert wurde. Die Welt importiert nur noch `outcome`.
- **Manifest:** Feld `inputs` aus der geschlossenen Liste `new.title`, `new.slug`,
  `new.teaser`, `new.link`, `stored.title`, `stored.slug`, `stored.teaser`, `stored.link`.
  Signaturformat 2: Domäne `bastioncms-extension-component-v2`, danach wie Format 1 und immer
  die Zeile `inputs=<Namen in der Reihenfolge von InputField::ALL, durch Komma getrennt>`
  (nicht alphabetisch). Ein unbekannter Name ist im
  Manifest-Typ nicht darstellbar (Enum); `InputField::parse` lehnt ihn ab und ist der Weg,
  sobald Manifeste aus Dateien gelesen werden (Phase 1).
- **Laden:** Deklarierte Eingaben ohne `content.read:page` → `LoadError::InputsNotPermitted`;
  der Aufruf prüft es erneut (`CallError::NotPermitted`). Komponenten der Welt `@0.1.0` und
  Komponenten mit Import `content` werden als `UnknownImport` abgelehnt.
- **Schritt 1** liest den gespeicherten Stand nur, wenn ein Hook der Kette `stored.*`
  deklariert, im selben Snapshot und mit einem `ReadDraft`-Token für den Benutzer. Ohne das
  Recht `SaveError::InputUnavailable`, es läuft kein Hook und es wird nichts geschrieben. Hat
  ein Hook gespeicherte Felder deklariert, die nicht gelesen wurden, scheitert sein Aufruf
  (`CallError::InputUnavailable`, fail closed).
- **`max_input_bytes`** begrenzt die Summe der übergebenen Felder, neu und gespeichert
  zusammen; nicht deklarierte Felder zählen nicht.
- **Entfallen:** `content.get`, `MAX_READS`, `ContentReader`, `ContentItem`, `HookContext`
  und `policy()` an `PageCheck` und `PageTransaction`. Baum und Policy werden je
  Speichervorgang nicht mehr kopiert.
- **Test-Extensions:** alle auf `@0.2.0`; `reader` meldet genau, was er bekommt. Neu sind
  `old-world` (Welt `@0.1.0` mit `content.get`) und `content-import` (`@0.2.0` plus
  `content`); beide werden abgelehnt.
- **Property-Test** in Portcullis: Die Firewall ist auf den Feldern eines `PageRecord`
  idempotent (Link in der Form, in der Keep ihn speichert).
- **Messung** (Release, ein Kern, 1000 Seiten): Speichern ohne Hook p50 0,03 ms, mit einem Hook
  (`harmless`, drei deklarierte Felder) p50 0,10 ms, p99 0,23 ms; Ziel unter 1 ms je Hook.
