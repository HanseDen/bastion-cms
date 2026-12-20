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

(wird fortgeschrieben)
