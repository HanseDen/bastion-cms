# BastionCMS – Projektregeln für Claude Code

BastionCMS ist ein CMS in Rust (Stil TYPO3/Drupal/WordPress), dessen oberstes Ziel
**die Sicherheit des Gesamtsystems** ist. Extensions laufen ausschließlich als
WebAssembly-Komponenten in einer Sandbox. Das Projekt ist ein Open-Source-Projekt
(Apache-2.0 OR MIT, ADR 0008) mit Forschungscharakter: Es soll zeigen, dass sich die Angriffsfläche eines CMS architektonisch klein halten lässt.

Die vollständige Architektur steht in `docs/architecture.md`. Der aktuelle Arbeitsplan
steht in `docs/plan/`. Entscheidungen werden in `docs/adr/` festgehalten.

**Priorität bei jedem Zielkonflikt: Sicherheit > Datenintegrität > Performance > Funktionsumfang > Komfort** (ADR 0002).
Datenintegrität: keine verlorenen oder still überschriebenen Änderungen, Revisionen/Outbox/Audit
transaktional konsistent, nie Inhalte einer falschen Site. Performance darf nie eine Invariante aufweichen.
Referenzplattform ist Kubernetes (ADR 0006); Entscheidungen zu Caching, WASM und CSP stehen in ADR 0003–0005.

---

## Sicherheits-Invarianten (niemals verletzen)

Diese Regeln gelten immer. Wenn eine Aufgabe nur lösbar scheint, indem eine davon
verletzt wird: **anhalten und nachfragen**, nicht umgehen.

| # | Invariante | Umsetzung im Code |
|---|---|---|
| I1 | Zur Laufzeit kommt kein Code ins System | Kein `eval`, kein dynamisches Laden nativer Bibliotheken, Extensions nur als signierte WASM-Komponenten |
| I2 | Jede Ausgabe wird kontextabhängig kodiert | `Html` ist nur in `bastioncms-render` konstruierbar (dort liegt auch der Sanitizer); kein `raw`-Filter in Templates |
| I3 | Jeder Liefergegenstand passiert die Content Firewall | Repositories nehmen nur `Validated<T>` an; `Validated<T>` entsteht nur in `bastioncms-portcullis` |
| I4 | Ohne Autorisierung keine Aktion | Domain- und Store-Funktionen verlangen `Authorized<P>`; nur `bastioncms-warden` erzeugt es |
| I5 | Standardmäßig verweigert | Leere Allowlist = nichts erlaubt; fehlende Konfiguration = verboten |
| I6 | Keine Deserialisierung in beliebige Typen | Nur feste DTOs, `#[serde(deny_unknown_fields)]`, Größen- und Tiefenlimits |
| I7 | SQL nur im Repository-Layer | Nur in `bastioncms-keep`, nur parametrisiert über `sqlx`-Makros |
| I8 | Extensions sehen nie Rohressourcen | Kein WASI-Dateisystem, keine Sockets, kein Datenbankzugriff; nur WIT-Host-Funktionen mit Capability-Prüfung |
| I9 | Sicherheitskonfiguration ist monoton | Laufzeit, Backend und Extensions können Regeln nur verschärfen, nie lockern |
| I10 | Kein `unsafe` | `unsafe_code = "forbid"` im Workspace; niemals per `#[allow]` aufheben; daher keine vorkompilierten WASM-Artefakte laden (ADR 0005) |
| I11 | Interne Dispatches werden neu autorisiert | Sub-Requests laufen erneut durch Routing und Policy |
| I12 | Fail closed | Fehler, Timeout oder Panic in Firewall, Policy oder prüfendem Hook = Ablehnung |
| I13 | Nachvollziehbarkeit | Jede Rechte- und Inhaltsänderung erzeugt einen Audit-Eintrag |
| I14 | Backend nur mit MFA | Kein Konfigurationsschalter, der MFA im Backend abschaltet |

## Verbindliche Architekturentscheidungen

- **Lese-/Schreibtrennung über Crates, nicht über Cargo-Features** (ADR 0006). Delivery
  hängt nur vom lesenden Teil von Keep ab.
- **Valkey/Redis ist nie Quelle der Wahrheit** (ADR 0003). Sessions, Sperren, Outbox,
  Audit und Invalidierungs-Log liegen in PostgreSQL. Cache-Einträge sind per HMAC geschützt.
- **Keine Nonce und kein CSRF-Token in cachebaren Antworten** (ADR 0004). Delivery nutzt
  eine hash-basierte CSP, Backend und Vorschau eine Nonce je Antwort.
- **WASM-Komponenten werden beim Start geprüft und kompiliert**, kein wasmtime-Dateicache,
  kein beschreibbares Verzeichnis (ADR 0005).
- **RLS-Kontext nur per `SET LOCAL` in der Transaktion**; Anwendungsrollen besitzen keine
  Tabellen (ADR 0006).
- **Kubernetes ist die Referenzplattform**: kein lokaler Zustand im Pod, nur lesbares
  Root-Dateisystem, Konfiguration nur aus ConfigMap/Secret-Dateien.
- **Delivery liefert ab Phase 1 nur aus signierten Snapshots** (ADR 0015): Gatehouse hat dann
  keine Datenbankverbindung, keine Template-Engine und kein Geheimnis; ADR 0015 ersetzt für die
  Auslieferung ADR 0003 und ändert ADR 0004 und 0006 teilweise. Bis zur Umsetzung bleibt
  Gatehouse mit Datenbankzugriff über `keep-read` der Zwischenstand.

---

## Harte Regeln

**Du DARFST NICHT:**

- Neue Abhängigkeiten hinzufügen (`Cargo.toml`, `cargo add`), ohne vorher zu fragen.
  Nenne dabei: Crate-Name, Zweck, Maintainer bzw. Organisation, Download-Zahlen,
  ob es C-Code enthält (`*-sys`, `cc`, `bindgen`), und eine Alternative ohne Abhängigkeit.
  Erfinde niemals Crate-Namen; wenn du unsicher bist, ob ein Crate existiert, frag nach.
- Lints abschwächen: kein `#[allow(...)]` für `unsafe_code`, `clippy::unwrap_used`,
  `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing` oder andere Workspace-Lints.
  Wenn ein Lint im Weg ist, ist meist der Ansatz falsch.
- Tests löschen, auskommentieren, mit `#[ignore]` versehen oder Erwartungen lockern,
  damit sie grün werden. Ein roter Sicherheitstest ist ein Befund, kein Hindernis.
- Die Abdeckungs-Baseline (`coverage-baseline.txt`) senken. Anheben ist erlaubt und erwünscht.
- Die Guardrails ändern: `CLAUDE.md`, `.claude/`, `scripts/`, `.github/workflows/`, `deny.toml`,
  `deps-allowlist.txt`, `coverage-baseline.txt` (außer Anheben), Workspace-Lints in `Cargo.toml`. Änderungsvorschläge dafür
  machst du im Chat, nicht im Code.
- Sichtbarkeit erweitern, um eine Invariante zu umgehen (z. B. `pub` auf private Felder
  von `Authorized`, `Validated`, `Html`, Konstruktoren öffentlich machen).
- Secrets, Tokens oder Passwörter in Code, Tests, Logs oder Fixtures schreiben.
- Netzwerkzugriffe in Tests einbauen.
- Rohes HTML aus Benutzerdaten oder Extensions zusammenbauen (`format!` mit HTML).
- `unwrap()`, `expect()`, `panic!`, `todo!`, `unimplemented!` in Nicht-Test-Code.

**Du MUSST:**

- Für **jede** Änderung Tests schreiben: Positiv- und Negativfälle, auch außerhalb der
  Vertrauensgrenzen. Jeder behobene Fehler bekommt einen Regressionstest, der ohne den Fix
  fehlschlägt. Teststrategie: `docs/testing.md`.
- Bei Code an Vertrauensgrenzen **zuerst die Tests schreiben**, insbesondere Negativtests
  („was darf NICHT gehen“). Vertrauensgrenzen sind: `bastioncms-warden`,
  `bastioncms-portcullis`, `bastioncms-casemate`, `bastioncms-keep`, `bastioncms-render`,
  `bastioncms-cache`, Authentifizierung und jeder HTTP-Handler.
- Für jede Unmöglichkeits-Garantie auf Typebene einen `compile_fail`-Doctest schreiben
  (Beispiel: `Authorized` kann außerhalb von `warden` nicht konstruiert werden).
- Fehler als eigene Enums modellieren (`thiserror` nur, wenn freigegeben); nach außen
  generische Meldungen, Details nur ins Log.
- Eingaben immer begrenzen (Länge, Tiefe, Anzahl, Zeit) und das testen.
- Nach jeder Aufgabe `scripts/verify.sh` ausführen; die Aufgabe ist erst fertig, wenn es grün ist.
- Nach jeder Aufgabe `scripts/check-coverage.sh` ausführen; die Abdeckung darf nicht sinken.
  Ist sie gestiegen, die Baseline mit `--update` anheben.
- Nach Änderungen an Vertrauensgrenzen den Subagent `security-reviewer` aufrufen und
  dessen Befunde abarbeiten oder begründet ablehnen.
- Am Ende jeder Aufgabe auflisten, welcher Code an Vertrauensgrenzen geändert wurde,
  damit der Mensch ihn gezielt selbst lesen kann.
- Bei Unklarheit über Sicherheitsfolgen nachfragen statt raten.

---

## Crate-Übersicht

| Crate | Name im Konzept | Aufgabe | Vertrauensgrenze |
|---|---|---|---|
| `bastioncms-domain` | – | Seiten, Inhalte, Sites, Workflow (reine Logik, keine I/O) | nein |
| `bastioncms-warden` | Warden | Policy, `Permission`-Traits, `Authorized<P>` | **ja** |
| `bastioncms-portcullis` | Portcullis | Content Firewall: `Untrusted<T>` → `Validated<T>` | **ja** |
| `bastioncms-keep` | Keep | Repositories, später `sqlx`/PostgreSQL | **ja** |
| `bastioncms-casemate` | Casemate | WASM-Extension-Host (wasmtime) | **ja** |
| `bastioncms-render` | Heraldry (Themes) | Template-Sandbox, `Html`, Ausgabekodierung | **ja** |
| `bastioncms-gatehouse` (später) | Gatehouse | Delivery-Binary | **ja** |
| `bastioncms-chancery` (später) | Chancery | Backend-Binary | **ja** |
| `bastioncms-cache` (später) | – | Cache-Ebenen, Tag-Erfassung, Invalidierung, Valkey/Redis-Backend | **ja** |
| `bastioncms-worker` (später) | – | Worker-Binary: Outbox, Veröffentlichung, Cache-Purge, CDN-Adapter | **ja** |
| `bastioncms-media` (später) | – | Media-Binary: Prüfung und Neukodierung von Uploads, isoliert | **ja** |
| `bastioncms-cli` (später) | Mason | CLI für Einrichtung und Migrationen | nein |

Keep wird in einen lesenden und einen schreibenden Teil getrennt (ADR 0006); Gatehouse hängt
nur vom lesenden Teil ab.

Abhängigkeitsrichtung: `domain` ← `warden` ← `portcullis` ← `keep` ← `render`/`casemate` ← Binaries.
`domain` hängt von nichts im Workspace ab.

---

## Befehle

```bash
scripts/verify.sh                 # alles: fmt, clippy, tests, Abhängigkeitsprüfungen
cargo test -p bastioncms-warden   # Tests eines Crates
cargo clippy --workspace --all-targets -- -D warnings
scripts/check-no-c-deps.sh        # keine C-Bibliotheken außer Allowlist
scripts/check-deps-allowlist.sh   # nur freigegebene direkte Abhängigkeiten
cargo deny check                  # Advisories, Lizenzen, Quellen (Pflicht, verify.sh schlägt ohne fehl)
scripts/check-coverage.sh         # Testabdeckung messen, darf nicht sinken (--update hebt die Baseline an)
scripts/check-delivery-deps.sh    # Gatehouse haengt nur von freigegebenen Workspace-Crates ab (ADR 0006)
scripts/build-test-extensions.sh  # Test-Extensions (test-extensions/) zu WASM-Komponenten bauen
eval "$(scripts/test-db.sh start)"  # Wegwerf-PostgreSQL, setzt DATABASE_URL (sqlx-Makros brauchen sie)
scripts/test-db.sh stop           # Test-Datenbank beenden
scripts/build-gatehouse-image.sh  # Gatehouse-Image bauen und pruefen (statisch, FROM scratch, trivy, SBOM)
scripts/build-mason-image.sh      # dasselbe fuer Mason
deploy/test/helm-negative.sh      # lockernde Helm-Werte werden abgelehnt (I9)
deploy/test/valkey-password-test.sh  # Valkey-Passwort nur ueber stdin, keine Direktiven
deploy/test/k8s-env.sh up|down    # lokaler k3d-Cluster mit CloudNativePG
deploy/test/k8s-test.sh           # Abnahmetests im Cluster (nach k8s-env.sh up)
deploy/test/load-test-cluster.sh  # Lasttest im Cluster (Ziele aus ADR 0002)
deploy/test/image-runtime-test.sh # Laufzeittest des Gatehouse-Images
```

`verify.sh` und `check-coverage.sh` bauen die Test-Extensions und starten die Test-Datenbank
selbst (benötigt Docker und `wasm-tools`). `test-extensions/` ist ein eigener Workspace: Gäste
laufen nur in der Sandbox; eigener `unsafe`-Code ist auch dort verboten (Edit-Hook).

---

## Arbeitsweise

1. Lies die Aufgabe im Plan (`docs/plan/`) und die relevanten Abschnitte in `docs/architecture.md`.
2. Schreibe zuerst Tests: Positiv- und Negativfälle, bei Parsern zusätzlich Property-Tests.
3. Implementiere in kleinen Schritten; halte öffentliche APIs minimal (`pub(crate)` bevorzugen).
4. `scripts/verify.sh` muss grün sein.
5. Bei Vertrauensgrenzen: `security-reviewer` aufrufen.
6. Kurzer Abschluss: was geändert wurde, welche Vertrauensgrenzen betroffen sind,
   welche Entscheidungen offen sind (ggf. als ADR-Entwurf), und wo bewusst von den
   SOLID-Regeln abgewichen wurde.

## Code-Struktur (SOLID)

Die SOLID-Prinzipien sind verbindlich, übersetzt auf Rust (Module, Traits, Crates). Bei einem
Konflikt mit einer Sicherheits-Invariante gewinnt die Invariante (ADR 0002).

- **S – eine Verantwortung je Modul und Funktion.** Kein Sammelmodul, das Konfiguration,
  Parsing, Routing und Server-Lebenszyklus mischt. Richtwert: Ein Modul über ~400 Zeilen
  Nicht-Test-Code oder eine Funktion, die mehrere Abstraktionsebenen mischt, wird aufgeteilt.
  Clippy-Lints wie `too_many_lines` werden durch Zerlegen nach Verantwortung behoben, nicht durch
  mechanisches Abschneiden.
- **O – erweitern durch neue Typen, nicht durch Ändern bestehender Prüflogik** (z. B. neue
  `Permission`-Typen). **Ausnahme:** Allowlists (HTML-Elemente, Attribute, Capabilities, Felder)
  bleiben bewusst geschlossen und nur im Code erweiterbar (I5, I9).
- **L – jede Implementierung erfüllt denselben Vertrag.** Gibt es mehrere Implementierungen
  eines Vertrags (Trait oder parallele Typen, z. B. `InMemoryContentStore` und
  `PgContentStore`), prüft ein gemeinsamer Vertragstest alle gleich.
- **I – kleine, zweckgebundene Schnittstellen.** Ein Aufrufer bekommt nur, was er braucht
  (z. B. `ContentReader` statt Store, `keep-read` statt `keep`). Das ist zugleich
  Angriffsflächen-Reduktion.
- **D – Fachlogik und Handler hängen von Abstraktionen ab, wo das Testbarkeit oder Austausch
  bringt** (z. B. Seitenquelle in Gatehouse). **Ausnahme:** Sicherheitstypen (`Authorized<P>`,
  `Validated<T>`, `Html`) bleiben konkret und versiegelt; keine Traits, über die man eigene
  Implementierungen unterschieben könnte.

Abweichungen werden im Code mit einem kurzen Kommentar begründet.

## Rust-Idiome

Ebenfalls verbindlich; Clippy erzwingt einen Teil davon, der Rest gilt im Review.

- **Ungültige Zustände nicht darstellbar machen:** Newtypes statt nackter Zahlen und Strings
  (`PageId`, `SiteId`), Enums statt Bool-Flags, Typestate für Abläufe.
- **Parse, don't validate:** Eingaben an der Grenze einmal in einen geprüften Typ umwandeln
  (`Untrusted<T>` → `Validated<T>`); danach beweist der Typ die Prüfung, kein erneutes Prüfen.
- **Ownership bewusst:** Parameter borgen (`&str`, `&[T]`, `impl AsRef<…>`), wo kein Besitz
  nötig ist; `clone()` nur gezielt, nie um den Borrow-Checker zu beruhigen; kein
  `Rc<RefCell<…>>`/`Arc<Mutex<…>>` als Ersatz für klare Besitzverhältnisse.
- **Komposition statt Vererbung:** Daten in Structs, Verhalten in kleinen Traits; Generics
  (`impl Trait`) vor `dyn Trait`, außer wo dynamische Auswahl gebraucht wird.
- **Iteratoren statt Indexschleifen:** `iter()`, `map`, `filter`, `zip` statt `for i in 0..len`
  (passt zum Lint `indexing_slicing`).
- **RAII:** Ressourcen räumen sich über `Drop` selbst auf (Transaktion ohne Commit = Rollback);
  kein manuelles „Aufräumen am Ende“, das ein früher Rücksprung überspringen kann.
- **Rust API Guidelines:** Namen nach Konvention (`as_` billig/borgend, `to_` kopierend,
  `into_` besitzübernehmend, `try_` fehlbar); passende Standard-Traits ableiten (`Debug`,
  `Clone`, `PartialEq` …, aber `Debug` ohne Geheimnisse); `#[must_use]` für Ergebnisse, die
  man nicht ignorieren darf; `#[non_exhaustive]` für öffentliche Enums, die wachsen können.
- Fehler als Werte, minimale Sichtbarkeit und Clippy-Strenge gelten wie unter „Harte Regeln“.

## Definition of Done

- [ ] `scripts/verify.sh` grün
- [ ] `scripts/check-coverage.sh` grün, Baseline ggf. angehoben
- [ ] Tests für jede Änderung (positiv und negativ), Regressionstest für jeden behobenen Fehler
- [ ] Negativtests für jede neue Fähigkeit vorhanden
- [ ] Keine neuen Abhängigkeiten ohne Freigabe
- [ ] Keine abgeschwächten Lints, keine ignorierten Tests
- [ ] SOLID-Regeln aus „Code-Struktur“ und „Rust-Idiome“ eingehalten oder Abweichung begründet
- [ ] Öffentliche Items dokumentiert, inkl. Sicherheitsannahmen (`# Security`-Abschnitt)
- [ ] Bei Vertrauensgrenzen: Review durch `security-reviewer` erledigt
- [ ] Bei Änderungen im heißen Pfad (Delivery, Render, Cache, Casemate): Benchmark gegen die Ziele aus ADR 0002
- [ ] Liste der geänderten sicherheitsrelevanten Stellen im Abschluss

## Stil

- Code, Bezeichner und Doc-Kommentare auf Englisch; Projektdokumentation auf Deutsch.
- Edition 2024, `rustfmt`-Standard.
- Commit-Nachrichten: `<crate>: <was> (<Aufgabe P0-xx>)`.
- Beiträge laufen unter DCO (`CONTRIBUTING.md`). Claude Code setzt **nie** ein `Signed-off-by`;
  das bestätigt der Mensch nach eigenem Review (`git commit -s` bzw. `git commit --amend -s`).
- Das Repository ist öffentlich: keine personenbezogenen Daten, internen Hostnamen oder
  Zugangsdaten in Code, Doku, Tests oder Commit-Nachrichten.
