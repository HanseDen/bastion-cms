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

### E1: wasmtime 51.0.2, sqlx mit aws-lc-rs, musl-gcc (21:30)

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

### E2: ADR 0015 angenommen, Folgen für andere ADRs (21:40)

- ADR 0015 auf *angenommen*. ADR 0003, 0004 und 0006 bekommen einen Verweis im Status, ihr Text
  bleibt unverändert (ADRs werden nicht umgeschrieben, sondern überholt).
- **Vorschlag für den Maintainer (Guardrail):** `CLAUDE.md` nennt unter „Verbindliche
  Architekturentscheidungen“ noch ADR 0003 („Valkey/Redis ist nie Quelle der Wahrheit“) und die
  hash-basierte CSP nach ADR 0004. Beides bleibt richtig; ergänzt werden sollte eine Zeile
  „Delivery liefert nur aus signierten Snapshots (ADR 0015); Gatehouse hat keinen Datenbank-
  und keinen Valkey-Zugriff“, sobald Phase 1 das umsetzt.
- Valkey bleibt in Chart und Compose, solange das heutige Gatehouse es braucht (Zwischenstand).

### E3: P0-25 als Datei statt im Chat (21:55)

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

### E4: P0-26, Felder und Verhalten des Gesundheitsstatus (22:40)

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

### E5: P0-27, Test-Extension mit UTF-16 (23:05)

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
- Gegenprobe (manuell, 23:00): `harmless.core.wasm` mit `wasm-tools strip`, dann
  `wasm-tools component embed --encoding utf16|compact-utf16` und `component new`: beide
  abgelehnt (`NotUtf8`), utf8 angenommen.

**Vorschlag für dich (Guardrail):** `build-test-extensions.sh` könnte eine optionale Datei
`string-encoding` je Extension lesen und an `component embed --encoding` geben; dann kann eine
Test-Extension `utf16-strings` dauerhaft mitlaufen.

Datenbank: die Prüfung sitzt in `LocalPool::connect`, durch den Gatehouse, Mason (also auch
`migrate`) und die Tests gehen; zusätzlich in der Prüfung jeder neuen Verbindung. CloudNativePG
legt Datenbanken standardmäßig mit UTF8 an; das Chart setzt es trotzdem ausdrücklich (P0-16).

### E6: P0-27, Kodierung vor statt nach dem Kompilieren geprüft (23:20)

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

(wird fortgeschrieben)
