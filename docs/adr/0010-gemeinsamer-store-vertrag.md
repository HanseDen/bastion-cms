# ADR 0010: Gemeinsamer Vertrag der Content-Stores

- **Status:** angenommen; Nr. 3 und 4 ersetzt durch ADR 0014
- **Datum:** 2026-12-10

## Kontext

Keep hat zwei Implementierungen: `InMemoryContentStore` (Referenz, synchron, P0-07) und
`PgContentStore` (PostgreSQL, asynchron, P0-11). Der Vertragstest aus `contract_tests.rs`
(CLAUDE.md, Code-Struktur, L) hat zwei Abweichungen gezeigt:

1. **Kein optimistisches Sperren im Speicher-Store.** `PgContentStore::save_page` verlangt die
   Revision, von der der Bearbeiter ausging (`expected`), und meldet `Conflict`, wenn die Seite
   inzwischen gespeichert wurde. Der Speicher-Store überschreibt still. Das verletzt die
   Datenintegrität aus ADR 0002 („keine still überschriebenen Änderungen“) in der Referenz.
2. **Hooks nur mit dem Speicher-Store.** `casemate::save_page_with_hooks` nimmt die konkrete
   `keep::Transaction` des Speicher-Stores. Mit PostgreSQL laufen `before-save`-Hooks nicht;
   ein Backend auf PostgreSQL müsste die Pipeline nachbauen und könnte dabei Prüfungen
   verlieren.

Die Pipeline braucht von der Transaktion nur: `authorize`, den Baum der Site, die Policy und
`save_page`. Inhalte für Hooks liest sie über einen eigenen `ContentReader`.

Randbedingung: wasmtime läuft ohne `async` (kein `wasmtime-fiber`, Cargo.toml). Hooks sind also
synchrone Aufrufe; PostgreSQL ist asynchron.

## Entscheidung

1. **Ein schmaler Trait in Keep** für das, was Schreibabläufe brauchen (Arbeitsname
   `PageTransaction<'b>`): `authorize::<P>`, `tree`, `policy`, `save_page(auth, record,
   expected, sources)` und `create_page(auth, page, sources)`. Die Schreibmethoden sind
   asynchron (`-> impl Future + Send`); der Speicher-Store erfüllt sie ohne zu warten.
   Verschiebe-Operationen bleiben vorerst nur im Speicher-Store (eigener Trait, wenn
   PostgreSQL sie bekommt).
2. **Beide Stores implementieren denselben Vertrag**, auch das optimistische Sperren: Der
   Speicher-Store speichert die Revision je Seite und meldet `Conflict` wie PostgreSQL. Der
   Vertragstest prüft das für beide; `Contract::OPTIMISTIC_LOCKING` entfällt.
3. **Die Hook-Pipeline wird asynchron und generisch** über den Trait. Hooks laufen weiter
   synchron: Die Pipeline ruft sie in `tokio::task::block_in_place` auf, damit ein Hook den
   Executor nicht blockiert; ein `ContentReader` auf PostgreSQL liest dort mit
   `Handle::block_on` über eine eigene, lesende Verbindung. `block_in_place` braucht die
   Multi-Thread-Laufzeit; auf einer Single-Thread-Laufzeit lehnt die Pipeline ab (fail
   closed, I12), statt zu blockieren oder abzustürzen.
4. Die Transaktion bleibt während der Hooks offen; die Sperre der Site-Zeile (`FOR NO KEY
   UPDATE`) hält also auch über die Hook-Laufzeit. Deren Obergrenze ist die Summe der
   Zeitlimits der Hooks (Epoch-Deadline, P0-09); sie wird dokumentiert und getestet.

## Sicherheitsfolgen

- I3, I4, I12 und I13 gelten für beide Stores gleich, weil es nur noch einen Ablauf gibt;
  ein PostgreSQL-Backend kann keine Prüfung der Pipeline auslassen.
- Datenintegrität: Kein Store überschreibt mehr still (Regressionstest im Vertrag).
- Hooks lesen über eine eigene Verbindung den **gespeicherten** Stand, nicht ungespeicherte
  Änderungen der laufenden Transaktion. Das ist gewollt: Eine Extension sieht nie Zwischenstände.
  Die Leserechte bleiben die Schnittmenge aus P0-10.
- Die Sperre über die Hook-Laufzeit begrenzt den Durchsatz je Site, nicht die Sicherheit.
  Ein langsamer Hook kann Schreibvorgänge derselben Site bis zu seinem Zeitlimit aufhalten.
- Neue Tests: Vertragstest mit `Conflict` für beide Stores; Pipeline mit PostgreSQL (Accept,
  Reject, Enrich, Hook-Fehler = Ablehnung); Ablehnung auf der Single-Thread-Laufzeit;
  `compile_fail`, dass der Trait kein `Authorized` erzeugen kann.

## Konsequenzen

- Chancery (Phase 1) kann die Pipeline mit PostgreSQL direkt nutzen.
- `save_page_with_hooks` und ihre Aufrufer werden asynchron; Tests und `examples/measure.rs`
  ändern sich.
- Mason (`current_thread`) bleibt ohne Hooks; braucht es sie später, wechselt es auf die
  Multi-Thread-Laufzeit.

## Nachtrag (2026-12-11, Umsetzung P0-18)

Der Security-Review der Umsetzung hat zwei Punkte dieser Entscheidung korrigiert:

- **`spawn_blocking` statt `block_in_place` (Punkt 3).** `block_in_place` panikt, wenn eine
  Single-Thread-Laufzeit einen Handle der Multi-Thread-Laufzeit betritt. Das lässt sich über die
  öffentliche Tokio-API vorher nicht erkennen, und mit `panic = "abort"` beendet es den ganzen
  Prozess. Die Hooks laufen deshalb über `spawn_blocking` auf dem Blocking-Pool. Das panikt
  nicht und funktioniert auf jeder Tokio-Laufzeit, auch `current_thread`. Abgelehnt wird nur
  noch ohne Tokio-Laufzeit (fail closed). Dafür hält `HookChain` den Host als `Arc`. Wird die
  Pipeline abgebrochen, laufen die Hooks auf dem Worker zu Ende; ihr Ergebnis wird verworfen.
- **Wirkung der Sperre ist installationsweit (Punkt 4).** Eine laufende Pipeline hält neben der
  Zeilensperre der Site auch eine Verbindung aus dem gemeinsamen Pool. Eine Kette hat höchstens
  `MAX_HOOKS` = 16 Hooks; damit sind die Sperrdauer und die Zahl der Audit-Quellen (16 × 4 = 64)
  begrenzt. Wie viele Pipelines gleichzeitig laufen, muss der Aufrufer begrenzen, **bevor** er
  die Transaktion öffnet (offen für Chancery, Phase 1).
- Weil abgebrochene Hooks auf dem Worker zu Ende laufen, begrenzt der Host die gleichzeitig
  laufenden Ketten selbst (`HostLimits::max_running_chains`, Standard 64, nur absenkbar). Die
  Genehmigung gilt bis zum Ende des Workers; ist keine frei, lehnt die Pipeline sofort mit
  `SaveError::Busy` ab, statt mit offener Transaktion zu warten. Ein abgebrochener
  Speichervorgang startet keinen weiteren Hook der Kette.
- Schreibvorgänge in PostgreSQL vergiften die Transaktion, solange sie laufen. Ein abgebrochener
  Schreib-Future (Timeout, `select!`) kann also nicht zu einer Änderung ohne Audit-Eintrag
  führen.

## Verworfene Alternativen

- **wasmtime mit `async`:** bräuchte `wasmtime-fiber` (eigener Stack-Wechsel mit `unsafe` in
  der Abhängigkeit, weitere C/ASM-Teile); bewusst ausgeschlossen.
- **Hooks vor der Transaktion ausführen:** Die Hooks entschieden dann auf einem Baum und einer
  Policy, die sich bis zum Speichern ändern können (TOCTOU, ADR 0007).
- **Zwei Pipelines, je Store eine:** doppelte Sicherheitslogik, die auseinanderlaufen kann.
- **Ein Trait mit allen Operationen beider Stores:** verletzt I (Schnittstellentrennung) und
  zwänge PostgreSQL Verschiebe-Operationen auf, bevor sie dort gebaut sind.
