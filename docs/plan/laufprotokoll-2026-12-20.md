# Laufprotokoll: Abschluss von Phase 0 (ab 2026-12-20)

Protokoll des unbeaufsichtigten Laufs, der die letzten Aufgaben von Phase 0 abarbeitet. Jede
Entscheidung, die während des Laufs ohne Rückfrage getroffen wird, steht hier mit den erwogenen
Möglichkeiten, ihren Vor- und Nachteilen und der Begründung, damit der Mensch sie nachher prüfen
kann. Ergebnisse der einzelnen Aufgaben stehen wie üblich in `phase-0.md`.

## Start

**2026-12-20, 21:27 CET: Die Arbeit beginnt jetzt.** Freigabe zur Abarbeitung durch den
Maintainer erteilt; Vorabprüfung der Umgebung war vollständig (Werkzeuge, musl, Cluster, Quellen).

## Vorgaben des Maintainers für diesen Lauf

| Punkt | Vorgabe |
|---|---|
| ADR 0015 (signierte Snapshots) | angenommen. Gebaut werden die Snapshots in Phase 1; P0-16/P0-17 nutzen bis dahin das heutige Gatehouse mit Datenbankzugriff als Zwischenstand |
| TLS zur Datenbank | rustls mit `aws-lc-rs` (von rustls empfohlen), Feature `tls-rustls-aws-lc-rs-native-roots`: vertraut wird nur der CA aus dem Secret; Startprüfung gegen System-Zertifikate. Einträge in `deps-allowlist.txt` und `c-deps-allowlist.txt` (`aws-lc-sys` 0.48.0, `cmake`, wasmtime 51.0.2) durch den Maintainer |
| Datenbank im Cluster | CloudNativePG mit Image im Helm-Chart; Migration als Job mit dem Superuser-Secret, danach Logins per Job |
| k3d | Cluster `bastion-test` löschen und mit aktuellem k3s neu anlegen |
| `docker run` | erlaubt für Image-Laufzeittest und Lasttests |
| Theme | bleibt als Dateien im Image |
| Passwortdateien von `dev-env.sh` | 0644 unter 0700 akzeptiert, dokumentieren |
| Neue Testskripte | unter `deploy/test/` (nicht `scripts/`, Guardrail) |
| P0-26 | `application/health+json` wie geplant, ohne Version |
| P0-17 | Lastgenerator läuft im Cluster |
| ADR 0012 | Status entscheidet der Maintainer nach dem Lesen |
| Zeichenreferenzen in Attributen | Variante A (nur die sechs Escape-Referenzen); muss in der Anwenderdoku stehen |
| Bei Problemen | sinnvoll entscheiden und hier dokumentieren; geht ein Schritt gar nicht weiter, die übrigen fertigstellen |

## Entscheidungen während des Laufs

Uhrzeiten: Zeit des zugehörigen Commits (zuerst geschätzte Zeiten wurden korrigiert).

### E1: wasmtime 51.0.2, sqlx mit aws-lc-rs, musl-gcc (21:31)

- `Cargo.toml`: wasmtime 51.0.1 → 51.0.2 (RUSTSEC-2026-0691, -0692, -0693; `helpers.c` und
  `build.rs` byte-identisch), sqlx-Feature `tls-rustls-aws-lc-rs-native-roots`.
- `.cargo/config.toml` (neu): `CC_x86_64_unknown_linux_musl = "musl-gcc"`, nur für das
  musl-Ziel. Erwogen:
  - (a) Umgebungsvariable im Build-Skript: sauberste Stelle, aber `scripts/` ist Guardrail.
  - (b) `[env]` in `.cargo/config.toml`: wirkt für jeden `cargo`-Aufruf im Repository, auch
    ohne das Skript; nur der musl-Name ist betroffen, Host-Builds bleiben unverändert. **Gewählt.**
  - (c) Bau in einem Container mit musl-Toolchain: unabhängig vom Rechner, aber ein weiteres
    Image in der Lieferkette und langsamer.
- `verify.sh` grün, Image-Build grün (statisch, trivy 0 Befunde).
- **Befund im Guardrail, nicht behoben:** `scripts/build-gatehouse-image.sh` scheitert beim
  zweiten Lauf, weil `rm -rf "$context"` das vom vorigen Lauf schreibgeschützte
  Theme-Verzeichnis (0555/0444) nicht löschen kann. **Vorschlag für den Maintainer:** vor
  Zeile 42 `[[ -d "$context" ]] && chmod -R u+w "$context"` einfügen. Im Lauf umgangen durch
  `chmod -R u+w target/image/gatehouse` vor dem Bau (nur `target/`).

### E2: ADR 0015 angenommen, Folgen für andere ADRs (21:31)

- ADR 0015 auf *angenommen*. ADR 0003, 0004 und 0006 bekommen einen Verweis im Status, ihr Text
  bleibt unverändert (ADRs werden nicht umgeschrieben, sondern überholt).
- **Vorschlag für den Maintainer (Guardrail):** `CLAUDE.md` nennt unter „Verbindliche
  Architekturentscheidungen“ noch ADR 0003 („Valkey/Redis ist nie Quelle der Wahrheit“) und die
  hash-basierte CSP nach ADR 0004. Beides bleibt richtig; ergänzt werden sollte eine Zeile
  „Delivery liefert nur aus signierten Snapshots (ADR 0015); Gatehouse hat keinen Datenbank-
  und keinen Valkey-Zugriff“, sobald Phase 1 das umsetzt.
- Valkey bleibt in Chart und Compose, solange das heutige Gatehouse es braucht (Zwischenstand).

### E3: P0-25 als Datei statt im Chat (21:35)

Die Aufgabe verlangt den Vorschlag „im Chat“. Im unbeaufsichtigten Lauf ginge er im Verlauf
unter. Erwogen:
- (a) Nur im Abschlussbericht im Chat: entspricht der Aufgabe, ist aber schwer prüfbar, und die
  Skriptentwürfe wären nicht getestet.
- (b) Als lauffähige Entwürfe unter `docs/vorschlaege/` (nicht unter `scripts/`, Guardrail):
  prüfbar, getestet, für die Umsetzung nur noch umzuziehen. **Gewählt.** Nachteil: ein
  Verzeichnis mit Skripten außerhalb von `scripts/`, das kein Wächter aufruft. Es ist als
  ENTWURF gekennzeichnet und sollte nach der Umsetzung gelöscht werden.

Weitere Entscheidungen im Entwurf (Begründung im README):
- **Crates ohne Version:** sonst bei jedem Patch-Update rot; Versionen prüfen schon Lockfile,
  `cargo deny` und die Hashes in `c-deps-allowlist.txt`.
- **Wegfall ist auch ein Fehler:** sonst veraltet das Register.
- **Datenbankrechte aus dem Katalog nach der Migration, nicht aus dem SQL-Text:** erfasst auch
  Nebenwirkungen; dafür braucht der Wächter die Test-Datenbank.
- **Delivery doppelt geprüft:** Register (sichtbar im Review) und harte Freigabeliste in
  `scripts/` (nicht per `--update` zu umgehen).

### E4: P0-26, Felder und Verhalten des Gesundheitsstatus (21:45)

Festgelegt nach Vorgabe (health+json, ohne Version). Offen gelassene Punkte so entschieden:
- **Felder:** `database:responseTime`, `theme:loaded`, `connections:utilization`,
  `pages:utilization`, `service:draining`. Erwogen: (a) nur Datenbank und Drain (weniger
  verraten, aber Überlast nicht sichtbar); (b) zusätzlich Auslastung in Prozent. **Gewählt (b)**:
  Prozent statt absoluter Zahlen verrät keine Konfigurationswerte (Limits), zeigt aber Überlast.
  Nachteil: Last ist für jeden sichtbar, der den Health-Port erreicht (nur Kubelet; ein
  Monitoring braucht eine eigene NetworkPolicy-Regel).
- **`theme:loaded` ist immer `pass`:** Gatehouse startet ohne lauffähiges Theme gar nicht. Ein
  echter Laufzeit-Check wäre erst nötig, wenn Themes nachgeladen werden (nicht geplant).
- **HTTP-Code:** 200 für `pass` und `warn`, 503 für `fail` (wie im Draft empfohlen). Alternative
  „immer 200, Zustand nur im Text“ verworfen: einfache Prüfer werten nur den Code aus.
- **Takt 5 s, Grenze 2 s, veraltet nach drei Takten (15 s), `warn` ab 500 ms bzw. 90 %:**
  Erfahrungswerte, als Konstanten im Code, nicht konfigurierbar (keine Lockerung per Konfig).
- **Sonde im selben Pool wie die Seiten** (Review N2): ein voller Pool zeigt sich als langsame
  oder fehlende Datenbank. Erwogen: eigene Verbindung nur für die Sonde (genauer, aber eine
  zusätzliche Datenbankverbindung je Pod und eigener Codepfad). Gewählt: gleicher Pool,
  Bedeutung dokumentiert; eine volle Datenbankanbindung ist für den Betrieb ohnehin ein Befund.
- **Review N1 behoben:** fehlende Verbindungsmessung meldete `pass`, jetzt `fail` (Regressionstest).

### E5: P0-27, Test-Extension mit UTF-16 (21:50)

Die Abnahme nennt Test-Extensions für UTF-16. Der Bau läuft über
`scripts/build-test-extensions.sh` (Guardrail), das jede Extension mit `wasm-tools component new`
im Standard UTF-8 baut; eine Kodierung je Extension kann es nicht. Erwogen:
- (a) Skript ändern: nicht erlaubt.
- (b) Den Test zur Laufzeit `wasm-tools` aufrufen lassen: Tests würden ein externes Programm
  starten; fragil und gegen den Stil der übrigen Tests.
- (c) Handgeschriebene, minimale Komponenten-Binärdateien im Test (Canonical-Abschnitt mit
  `lift`/`lower` und der Option utf16 bzw. latin1+utf16, auch verschachtelt), dazu einmalige
  Gegenprobe mit echten Komponenten. **Gewählt.** Die Prüfung läuft vor dem Kompilieren, daher
  genügen Bytes, die wasmparser lesen kann. Nachteil: die echte Toolchain-Variante ist nicht
  dauerhaft im Testlauf.
- Gegenprobe (manuell, ca. 21:50): `harmless.core.wasm` mit `wasm-tools strip`, dann
  `wasm-tools component embed --encoding utf16|compact-utf16` und `component new`: beide
  abgelehnt (`NotUtf8`), utf8 angenommen.

**Vorschlag für dich (Guardrail):** `build-test-extensions.sh` könnte eine optionale Datei
`string-encoding` je Extension lesen und an `component embed --encoding` geben; dann kann eine
Test-Extension `utf16-strings` dauerhaft mitlaufen.

Datenbank: die Prüfung sitzt in `LocalPool::connect`, durch den Gatehouse, Mason (also auch
`migrate`) und die Tests gehen; zusätzlich in der Prüfung jeder neuen Verbindung. CloudNativePG
legt Datenbanken standardmäßig mit UTF8 an; das Chart setzt es trotzdem ausdrücklich (P0-16).

### E6: P0-27, Kodierung vor statt nach dem Kompilieren geprüft (21:57)

Der Freigabetext für wasmparser sagt „nach Signatur und Kompilieren“. Erwogen:
- (a) Nach dem Kompilieren: wasmparser sieht nur von wasmtime validierte Bytes. Nachteil: eine
  Komponente, die ohnehin abgelehnt wird, läuft erst durch Cranelift (Zeit, Angriffsfläche des
  Compilers).
- (b) Nach der Signatur, vor dem Kompilieren. **Gewählt.** Gelesen werden nur signierte Bytes;
  wasmparser ist für feindliche Eingaben gebaut und ist derselbe Parser (gleiche Version im
  Lockfile), den wasmtime selbst als Erstes anwendet. Nicht Lesbares wird abgelehnt
  (`InvalidComponent`). Der Review bestätigt (b) als richtig.
Der Plantext ist nicht umgeschrieben (er dokumentiert die Freigabe), nur mit einer Anmerkung
versehen.

Review P0-27: M1 (Probe-Verbindung ohne Zeitgrenze, Start konnte hängen) behoben, L3
(`client_encoding` im Release-Check) behoben, L2 (Grund der Ablehnung im Log, Test „migrate
gegen LATIN1 ändert nichts“) behoben, je mit Test. L1 (echte UTF-16-Test-Extension) siehe E5,
braucht eine Änderung an `scripts/build-test-extensions.sh` durch dich. Hinweis „genau eine
wasmparser-Version im Lockfile“ als Wächter: Vorschlag an dich (Skript).

### E7: P0-16, erster Verbindungsversuch eines neuen Pods wird abgewiesen (22:53)

Im Cluster scheiterte jeder Mason-Job sofort mit `ConnectionRefused`; eine busybox-Probe mit
demselben Label kam durch. Ursache (Probe mit zehn Versuchen im Abstand von 0,5 s: erster
abgewiesen, alle weiteren erreicht): kube-router setzt die NetworkPolicy eines neuen Pods mit
kurzer Verzögerung, bis dahin greift das Default-Deny. Erwogen:
- (a) `backoffLimit` am Job: hilft nicht, jeder neue Pod hat dieselbe Verzögerung (probiert).
- (b) initContainer, der wartet: zusätzliches Image mit Shell im Pod, nur für eine CNI.
- (c) Wiederholung des ersten Verbindungsversuchs in `LocalPool::connect` innerhalb der
  bestehenden Frist (5 s, alle 250 ms). **Gewählt.** Hilft auch bei einer Datenbank, die kurz
  nach dem Pod startet; die Frist bleibt, danach Ablehnung (fail closed). Nachteil: ein falsches
  Passwort meldet sich erst nach 5 s. Regressionstest: Port, der erst nach 1 s annimmt (ohne die
  Wiederholung rot, geprüft).
`backoffLimit: 3` bleibt zusätzlich an den Jobs der Testumgebung.

### E8: P0-16, CONNECT-Recht ausdrücklich in der Migration (22:53)

CloudNativePG entzieht `PUBLIC` das Recht `CONNECT` auf die Datenbank; die Anwendungsrollen
konnten sich nicht anmelden. Erwogen:
- (a) Recht in der Einrichtung des Clusters vergeben (Skript): hängt an jeder Umgebung.
- (b) Neue Migration 0007 vergibt `CONNECT` an die vier Rollen. **Gewählt.** Unabhängig davon,
  wie die Datenbank angelegt wurde; ein Betreiber kann `PUBLIC` das Recht entziehen. Nur
  `CONNECT`, kein `CREATE`/`TEMP`; `PUBLIC` bleibt unverändert.
- (c) In der Migration zusätzlich `PUBLIC` alles entziehen: Härtung, aber Eingriff in die
  Datenbank über BastionCMS hinaus; als Vorschlag für Phase 1 notiert.
Das Flächenregister (Entwurf P0-25) erfasst jetzt auch Rechte auf Datenbankebene.

### E9: P0-16, `build.rs` in Keep (22:53)

`sqlx::migrate!` bettet die Migrationen beim Kompilieren ein; ohne `rerun-if-changed` baute
cargo nach der neuen Datei 0007 nicht neu, das Mason-Image migrierte ohne sie („migrations
applied“, aber 0007 fehlte). Erwogen: (a) `build.rs` mit `cargo:rerun-if-changed=migrations`
(Empfehlung von sqlx; neues Build-Skript, ohne Abhängigkeit) **gewählt**; (b) nur
dokumentieren, `cargo clean` vor Release-Builds: fehleranfällig, betrifft die Datenintegrität.
Der Wächter-Entwurf P0-25 meldet das neue Build-Skript (Register angepasst). Nebenbei
gefunden: Der Wächter-Entwurf las die Datenbankrechte aus der gemeinsamen Test-Datenbank und
hing damit von Login-Rechten aus Testläufen und vom Alter des Containers ab; jetzt eigene
Wegwerf-Datenbank, ohne Login-Spalte.

### E10: P0-16, Valkey standardmäßig aus, Datenbank-Superuser für die Migration (22:53)

- Valkey: Nach ADR 0015 hat es in der Auslieferung keine Aufgabe; Gatehouse nutzt es nicht.
  Erwogen: Template entfernen (sauber, aber ob das Backend Valkey braucht, ist offen) oder
  `enabled: false` **gewählt** (Template bleibt, Policy nur mit Valkey).
- Migration mit dem CNPG-Superuser (`enableSuperuserAccess: true`): Die Migration legt Rollen
  an und braucht dafür administrative Rechte; die CNPG-Initialrolle `bastion_owner` bekommt
  `NOLOGIN`, die Datenbank gehört `postgres`. Für den Betrieb sollte der Superuser-Zugang nach
  der Einrichtung wieder aus (Phase 1, Betriebsdoku).
- Gatehouse wartet beim ersten Start ohne Delivery-Secret in `ContainerCreating`; nach dem
  Anlegen startet die Einrichtung Gatehouse neu.

### E11: P0-16, Review des Cluster-Teils (23:17)

Keine hohen Befunde. Umgesetzt:
- **M1** Superuser blieb dauerhaft an: jetzt Wert `database.cluster.superuserAccess`
  (Standard `false`); die Einrichtung schaltet ihn nur für die Migration an, löscht danach
  Migrations-Secret und -Datei. Test: kein Superuser-Secret, keine Migrations-URL, `postgres`
  ohne Passwort. Erwogen: `pg_hba`-Regel gegen `postgres` (bleibt mit Passwort, nur gesperrt)
  oder Migration über `kubectl exec` im Datenbank-Pod (Mason bräuchte dort ein Binary);
  gewählt das An- und Abschalten, weil danach gar kein Superuser-Passwort mehr existiert.
- **M2** Ingress der Datenbank und Egress von Mason waren ungetestet: Proben aus Namespaces
  ohne Egress-Sperre an Port 5432 und 8000, Mason-Probe mit positiven Kontrollen. Gegenprobe
  mit einer offenen Ingress-Policy für die Datenbank: sechs Fehler erkannt.
- **L1** Die Wiederholung beim Start traf auch falsche Passwörter (bis zu 20 Anmeldeversuche):
  jetzt nur bei abgewiesener oder abgebrochener Verbindung. Test: genau ein Versuch bei falschem
  Passwort.
- **L2** Operator-Freigabe nur für den Operator-Pod und nur Port 8000 (5432 braucht er nicht;
  Cluster blieb gesund). Test: Pod im Operator-Namespace ohne dessen Label kommt nicht hin.
- **L3** Werte, die Policies lockern, brechen das Rendern ab (CIDR nicht /32 bzw. /128, leere
  Datenbank-Labels, Operator im eigenen Namespace oder `kube-system`);
  `deploy/test/helm-negative.sh`.
- **L4** `ALTER ROLE … PASSWORD` mit `log_statement = 'none'` und
  `log_min_error_statement = 'panic'` in derselben Sitzung.
Nicht umgesetzt (Hinweise): Login-Test nach `REVOKE CONNECT FROM PUBLIC` auf frischer
Datenbank (die Migration verweigert Rollen mit Login, die im gemeinsamen Test-Cluster schon
bestehen; im Cluster belegt); Pod-Security-Label setzt nur die Einrichtung, nicht das Chart
(gehört in die Betriebsdoku).

### E12: P0-17, Plateau und Rückgabeprüfung (23:17)

Ursache und Zahlen im Plan unter P0-17. Erwogen für die teure Prüfung des `search_path`:
- (a) `pg_settings` behalten und den Pool größer machen: verschiebt nur die Last.
- (b) Vergleich mit dem festgelegten Wert `pg_catalog` **gewählt**: `after_connect` prüft
  genau diesen Wert beim Aufbau; jede Änderung (auch `SET … = shadow, pg_catalog`) weicht ab.
  `SET search_path TO DEFAULT` ergibt wieder `pg_catalog` und darf zurück (Test vorhanden).
- (c) Prüfung nur gelegentlich: verletzt die Garantie je Rückgabe.
Datenbank-Limit im Chart von 1 auf 4 CPUs (Anfrage 1 CPU): CFS-Drosselung erzeugt sonst die
p99-Spitzen. Alternative ganz ohne Limit (übliche Empfehlung für Datenbanken) verworfen, weil
das Chart auch auf geteilten Knoten laufen soll.

### E13: Re-Review, Anwenderdoku, Abschluss P0-27 und P0-15 (23:21)

**Re-Review von E11/E12:** keine hohen oder mittleren Befunde; die neue Prüfung des
`search_path` ist mindestens so streng wie die alte. Umgesetzt: L1 Superuser-Zugang wird auch
bei abgebrochener Einrichtung wieder abgeschaltet (Trap); L3 Unit-Test der Fehlerklassen für
die Wiederholung; N2 Regressionstest mit Schreibvarianten des `search_path` (geschlossen) und
gleichwertigen Werten (behalten); N3 `log_min_duration_statement = -1` beim Setzen der
Passwörter. Nicht umgesetzt: L2 Helm-Prüfungen in `verify.sh` (Guardrail, Vorschlag); N1
`TEMP` von `PUBLIC` entziehen (seit P0-15 als Phase 1 geführt, ADR 0012). Die Trap habe ich
nicht mit einer absichtlich scheiternden Migration geprüft, nur den normalen Weg im Cluster.

**Anwenderdoku `docs/anwender/themes.md`:** Template-Sprache, HTML-Regeln, die Regel für
Zeichenreferenzen (Variante A) mit Abhilfe und Begründung, JavaScript, Fehlersuche. Dabei
gefunden: Gatehouse verwarf den Grund der Ablehnung eines Themes, Autoren hätten nicht sehen
können, welche Regel greift. Erwogen:
- (a) nur die Variante ins Log schreiben (wie bei der Datenbank) **gewählt**: kein Text des
  Templates, keine neue Schnittstelle;
- (b) Zeile und Spalte mit ausgeben: hilfreicher, aber `check_source` müsste die Position
  liefern (Änderung an der Vertrauensgrenze Render), eher Phase 1 mit einem `mason theme check`;
- (c) nichts ändern: die Doku wäre ohne Rückmeldung kaum nutzbar.
Test: Log nennt `CharacterReference` bzw. `Failed`, aber keinen Inhalt des Templates (rot ohne
die Änderung). Ein zweiter Test prüft jede Aussage der Doku zu Beispielen und Regeln; dabei
fiel auf, dass auch `data-*`-Attribute Werte enthalten dürfen (Doku korrigiert, Code war so
gewollt).

**P0-15:** Erwogen:
- (a) noch ein Review über alle Crates: teuer, und jede Änderung seit 2026-12-11 hatte schon
  ein eigenes Review;
- (b) Nachtrag in ADR 0012 mit dem Stand, Status bleibt „vorgeschlagen“ **gewählt**, weil der
  Mensch über die Annahme entscheidet;
- (c) ADR 0012 annehmen: ausdrücklich nicht meine Entscheidung.

### E14: Review der Theme-Meldung und der Anwenderdoku (23:35)

Keine hohen oder mittleren Befunde; die Fehlertypen sind feldlose Enums, das Log kann keinen
Template-Text, Pfad oder Wert enthalten. Umgesetzt: L1 Test um einen Syntaxfehler (dessen
Meldung der Engine Template-Text enthielte), den Pfad und eine Zusicherung `Copy` für beide
Fehlertypen ergänzt; L2 Doku und Doc-Kommentare: Endung `.html` ist Pflicht, jede andere Datei
im Theme-Verzeichnis lässt das Theme scheitern (Test bestand schon); Hinweis 1 Warnung zu
Werten in `data-*` für künftige Skripte; Hinweis 2 Ungenauigkeiten korrigiert (alle Tags nur im
Text, kein `&` in URL-Attributen, Fehler beim Probe-Rendern). Offen für Phase 1 (mit den
Theme-Assets): `data-*` auf eine Freigabeliste einengen, statt jedes `data-*` zu erlauben.

Ende des Laufs. Die Test-Datenbank ist gestoppt; der k3d-Cluster `bastion-test` läuft mit
der eingerichteten Umgebung weiter (`deploy/test/k8s-env.sh down` räumt ihn ab).
