# ADR 0003: Gemeinsamer Cache mit Valkey bzw. Redis

- **Status:** angenommen; für die Auslieferung ersetzt durch ADR 0015 (2026-12-20)
- **Datum:** 2026-11-28

## Kontext

BastionCMS soll beliebige Sites tragen und in Kubernetes mit mehreren Replicas laufen.
Lokale Caches je Pod laufen auseinander, sobald eine Invalidierung verpasst wird. Bisher war
Valkey optional (offene Entscheidung „Valkey oder nur PostgreSQL plus lokale Caches“).

## Entscheidung

1. **Valkey ist Teil der Referenzumgebung** (Helm-Chart und lokale Entwicklung). Der Kern
   spricht das RESP-Protokoll; **Redis** ist damit gleichwertig nutzbar (z. B. eine vorhandene
   Instanz), jedoch mit eigenem ACL-Benutzer und Schlüsselpräfix, in Produktion möglichst
   als eigene Instanz.
2. **Cache-Ebenen:**
   - **L2 (Valkey):** gerenderte Seiten und Fragmente. Alle Pods sehen denselben Stand; eine
     Invalidierung wirkt sofort überall.
   - **L1 (im Prozess, `moka`):** zunächst nur Laufzeitdaten (Templates, Routing, Schemas,
     kompilierte WASM-Komponenten). Seiten werden erst dann lokal gecacht, wenn Messungen das
     gegen die Ziele aus ADR 0002 verlangen; dann mit Invalidierung über Sequenznummern
     (wie in `architecture.md` beschrieben) und kurzer TTL.
   - **L0 (CDN, optional):** siehe ADR 0004.
3. **Valkey ist nie Quelle der Wahrheit.** Sessions, Sperren, Login-Fehlversuche, Outbox und
   das Invalidierungs-Log bleiben in PostgreSQL. Valkey braucht keine Persistenz und kein Backup.
   Fällt Valkey aus, rendert Delivery direkt (langsamer, nie falsch).
4. **Austauschbares Backend:** ein Trait mit den Implementierungen `InProcess` (Tests,
   Einzelhost) und `Resp` (Valkey/Redis), gewählt per Konfiguration.
5. **Replikas und Invalidierung:** Jedes Invalidierungs-Event trägt die Commit-LSN der
   Veröffentlichung. Delivery rendert nach einer Invalidierung erst neu, wenn die gelesene
   Replika diese LSN erreicht hat (`pg_last_wal_replay_lsn()`); bis dahin wird die bisherige
   Version ausgeliefert oder vom Primary gelesen. So kann kein veralteter Stand neu in den
   Cache gelangen.
6. **Extension-Middleware im Slot `pre-handler`** läuft nur dann vor dem Cache-Lookup, wenn
   die Extension deklariert, wovon ihre Wirkung abhängt (Cache-Varianz aus einer Allowlist,
   z. B. Land, Sprache). Ohne Deklaration läuft sie nur bei einem Cache-Miss.

## Sicherheitsfolgen

- Neue Vertrauensgrenze Kern ↔ Valkey: TLS, ACL je Binary (Delivery nur `GET`, Worker
  `DEL`/`PUBLISH`), NetworkPolicy nur aus den CMS-Namespaces.
- Cache Poisoning: Ein Angreifer mit Schreibzugriff auf Valkey kann ausgelieferte Seiten
  verändern. Gegenmaßnahme: Cache-Einträge werden mit einem HMAC (Schlüssel aus dem Secret
  der Binaries) versehen und beim Lesen geprüft; ungültige Einträge gelten als Miss
  und erzeugen ein Sicherheitsereignis (I12, fail closed).
- Schlüssel nur aus normalisierten Bestandteilen, Namensräume je Site und Workspace
  (unverändert).
- Tests: Delivery-ACL kann nicht löschen; manipulierter Eintrag wird verworfen; Ausfall
  von Valkey liefert korrekte Inhalte; Invalidierung vor Replikations-Nachlauf liefert
  keinen alten Stand in den Cache.

## Konsequenzen

- Eine Komponente mehr im Betrieb, dafür einfache Konsistenz zwischen Replicas.
- Jeder Cache-Treffer kostet einen Roundtrip im Cluster (typisch < 1 ms), was in das Ziel
  aus ADR 0002 passt.
- Neue Abhängigkeit für einen RESP-Client (Freigabe nötig, kommt in einer späteren Aufgabe).

## Verworfene Alternativen

- **Nur lokale Caches + PostgreSQL:** weniger Komponenten, aber auseinanderlaufende Caches
  und höhere DB-Last bei vielen Replicas.
- **PostgreSQL als Cache (UNLOGGED-Tabellen):** belastet genau die Datenbank, die der Cache
  schützen soll.
- **Valkey als Quelle der Wahrheit für Sessions:** bräuchte Persistenz und Backups und
  macht einen Valkey-Ausfall zu einem Logout aller Benutzer.
