# ADR 0015: Auslieferung aus signierten Snapshots

- **Status:** angenommen (2026-12-20, Maintainer). Ersetzt für die Auslieferung ADR 0003,
  ändert ADR 0004 teilweise (Nr. 3 und 4, siehe Nr. 11) und ADR 0006 für Gatehouse.
  Valkey hat danach keine Aufgabe mehr; ob es für das Backend bleibt, wird erst entschieden,
  wenn es dort einen Bedarf gibt. Umgesetzt wird in Phase 1; bis dahin bleibt das heutige
  Gatehouse mit Datenbankzugriff der Zwischenstand (P0-16, P0-17).
- **Datum:** 2026-12-17 (Security-Review des Entwurfs eingearbeitet: H1–H3, M1–M7, L1–L4; zweiter Review zu Nr. 12 eingearbeitet: H1–H3, M1–M8, L1–L6)

## Kontext

Heute rendert Gatehouse jede Seite selbst. Es liest den veröffentlichten Stand über
`keep-read` aus PostgreSQL (eigene Rolle, RLS je Site), rendert ihn mit der Template-Sandbox
und antwortet mit `no-store`. Eine Depublikation wirkt damit sofort.

ADR 0003 sieht davor einen Valkey-Cache mit HMAC-geschützten Einträgen vor. Gatehouse braucht
damit eine Datenbankverbindung, ein Datenbankpasswort, den HMAC-Schlüssel des Caches und die
ganze Render-Engine. Wer Gatehouse übernimmt, kann lesen, was die Rolle lesen darf, und
Cache-Einträge für alle Pods fälschen.

Die Alternative: Ein Worker rendert beim Veröffentlichen die ganze Site, legt sie als
Snapshot ab und lässt ihn signieren. Gatehouse prüft den Snapshot und liefert nur daraus aus,
ohne Datenbank, ohne Template-Engine und ohne Geheimnis. Vor einer Entscheidung war zu
messen, ob das bei 1.000 und 100.000 Seiten trägt (ADR 0002: Veröffentlichung in höchstens
5 s auf allen Pods sichtbar).

### Messung (2026-12-17)

Messplatz: Intel Core i7-12700K (20 Threads), Release-Build, alles im Speicher. Jede
Konfiguration lief in einem eigenen Prozess, damit der Spitzenspeicher (`VmHWM`) gilt.

- `cargo run --release -p bastioncms-render --example render_site -- <minimal|realistic> <seiten> <threads>`
- `cargo run --release -p bastioncms-casemate --example snapshot_crypto -- <seiten> <bytes je seite>`

**Rendern der ganzen Site mit dem vorhandenen `Theme`.**

- `minimal` ist `deploy/theme/page.html` mit Titel und Teaser.
- `realistic` hat eine Navigation mit 40 internen Links und rund 4 KB Fließtext (Absätze,
  Hervorhebungen, interne und externe Links). Beide gehen je Seite durch den
  Rich-Text-Renderer und dann durch die Template-Sandbox.
- „Je Seite“ ist Wandzeit geteilt durch die Seitenzahl; bei mehreren Threads ist das nicht
  der Aufwand einer einzelnen Seite.

| Theme | Seiten | Threads | Zeit | je Seite | Ergebnis | Spitzenspeicher |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| minimal | 1.000 | 1 | 0,001 s | 1,0 µs | 0,3 MiB (321 B/Seite) | 3,8 MiB |
| minimal | 100.000 | 1 | 0,067 s | 0,7 µs | 31,0 MiB (325 B/Seite) | 41,1 MiB |
| minimal | 100.000 | 4 | 0,021 s | 0,2 µs | 31,0 MiB | 41,1 MiB |
| realistic | 1.000 | 1 | 0,014 s | 14,2 µs | 6,7 MiB (7.024 B/Seite) | 9,8 MiB |
| realistic | 1.000 | 16 | 0,002 s | 2,1 µs | 6,7 MiB | 10,8 MiB |
| realistic | 100.000 | 1 | 1,214 s | 12,1 µs | 670,3 MiB (7.028 B/Seite) | 680,6 MiB |
| realistic | 100.000 | 4 | 0,318 s | 3,2 µs | 670,3 MiB | 681,0 MiB |
| realistic | 100.000 | 16 | 0,138 s | 1,4 µs | 670,3 MiB | 681,2 MiB |

**Hashen, Manifest, Signatur, Übernahme** (alles einthreadig):

- SHA-256 je Seite und ein Manifest in der Grammatik von Nr. 2.
- Ein fester binärer Kopf, signiert mit Ed25519.
- Die Übernahme in Gatehouse umfasst `verify_strict` für den Kopf, Hash, strenges Parsen und
  Index für das Manifest sowie den Hash jeder Seite.

| Seiten × Größe | Seiten hashen | Manifest bauen | Signieren | Kopf prüfen | Manifest prüfen und parsen | Seiten prüfen |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.000 × 7.028 B | 3,1 ms | 0,5 ms (0,1 MiB) | 0,03 ms | 0,04 ms | 0,3 ms | 3,1 ms |
| 100.000 × 7.028 B | 296–303 ms | 52 ms (8,9 MiB) | 0,03 ms | 0,03 ms | 26 ms | 297 ms |

Der Index des Manifests (B-Baum, Pfade aus dem Text geborgt) braucht bei 100.000 Einträgen
mindestens 5,3 MiB zusätzlich zum Text. Das ist eine berechnete Untergrenze, gemessen ließ sie
sich nicht vom übrigen Speicher trennen. Beim Umschalten liegen zwei Stände gleichzeitig im
Speicher.

**Lesart:**

- **Worker:** Bei 100.000 realistischen Seiten kosten Rendern, Hashen und Signieren rund
  0,5 s mit 16 Threads. Maßgeblich für einen Worker-Pod mit CPU-Grenze ist die einthreadige
  Zeile: rund 1,6 s.
- **Gatehouse:** Jeder Pod prüft bei einem vollen Wechsel rund 0,3 s lang (Hashes, Manifest),
  hinzu kommt die Übertragung. Beides gehört in das Budget von 5 s.
- **Engpass:** nicht die Rechenzeit, sondern die Größe (670 MiB unkomprimiert bei 100.000
  Seiten) und ihre Verteilung.
- **Grenzen der Messung:**
  - Jede Seite hat dieselbe Navigation und denselben Fließtext.
  - Interne Links werden ohne Nachschlagen im Baum aufgelöst.
  - Nicht gemessen sind das Lesen aller Seiten aus PostgreSQL (P0-23 maß nur den Baum: unter
    50 ms bei 100.000 Seiten), die Übertragung und Komprimierung.

  Das gehört in die Umsetzung, bevor sie freigegeben wird.

## Entscheidung (Vorschlag)

1. **Gatehouse liefert nur aus Snapshots.** Es hat keine Datenbankverbindung, keine
   Template-Engine und kein Geheimnis, nur öffentliche Schlüssel. `keep-read`, `sqlx` und
   `minijinja` fallen aus dem Delivery-Binary. Die Vorschau bleibt in Chancery (Nonce-CSP,
   ADR 0004 Nr. 2).

2. **Format, eng und geschlossen (I6).**

   **Kopf:**
   - Fester binärer Aufbau ohne Freitext, alle Zahlen big endian:
     - Domäne `bastioncms-snapshot-header-v1\n`;
     - Kennung der Installation (16 Byte, gegen die Konfiguration geprüft);
     - Site-Kennung (`u64`), Epoche (`u64`), Folgenummer (`u64`);
     - Erstell- und Ablaufzeit (Unix-Sekunden, `u64`);
     - Länge des Manifests (`u64`), Zahl der Einträge (`u64`);
     - SHA-256 des Manifests;
     - Schlüsselkennung (8 Byte).
   - Danach folgt nichts.
   - Der Kopf wird vor der Prüfung auf seine feste Länge begrenzt und mit `verify_strict`
     geprüft. Gelesen werden nur die geprüften Bytes, nichts wird neu serialisiert.

   **Manifest:**
   - Eine Zeile je Eintrag: `pfad SP 64×hex-klein SP länge LF`.
   - Byteweise streng aufsteigend, damit sind Dubletten ausgeschlossen. Sonst nichts, auch
     keine Kopfzeilen.
   - Jeder Pfad muss die Pfadfunktion von Gatehouse unverändert bestehen (`path_segments`
     mit `MAX_PATH_BYTES` und `MAX_TREE_DEPTH`, in ein gemeinsames Crate gezogen).
   - Der Worker nutzt dieselbe Funktion, damit ein einzelner Slug die Site nicht einfriert.

   **Grenzen** aus der Konfiguration von Gatehouse:
   - höchstens Einträge je Manifest, Bytes je Manifest und Bytes je Blob;
   - gelesen wird nur bis zur deklarierten Länge, darüber wird abgebrochen, ohne den ganzen
     Inhalt anzulegen.

   **Blobs:**
   - Der Antwortkörper je Pfad, adressiert über seinen SHA-256 und je Site abgelegt.
   - Die Abrufadresse entsteht nur aus geprüftem Hex und `u64`, nie aus dem Pfad.

   **Ablage im Speicher**, getrennt nach Akteuren (Nr. 12):
   - Bucket `heads`: `<site>/<epoch>/<seq>`, unveränderlich, dazu der Zeiger `<site>/latest`;
     schreibt nur der Signierer.
   - Bucket `blobs`: `manifests/<site>/<hash>` und `pages/<site>/<hash>`; schreibt nur der
     Worker.

3. **Folgenummer an den gelesenen Stand gebunden** (Review H1, M6):
   - **Register in PostgreSQL:** je Site eine Zeile
     `(site, epoch, seq, manifest_hash, base_position, key_id)`. `base_position` ist die
     Commit-LSN bzw. Revision, deren Stand gerendert wurde.
   - **Vergabe nach dem Rendern:** Die Folgenummer wird erst nach dem Rendern vergeben, per
     Compare-and-Set unter Zeilensperre. Ein Render mit einem älteren `base_position` als dem
     gespeicherten wird verworfen.
   - **Lesen:** gelesen wird vom Primary oder ab der Commit-LSN des auslösenden Ereignisses
     (wie ADR 0003 Nr. 5).
   - **Veröffentlichungen werden zusammengefasst:** gerendert wird immer der neueste Stand.
     Zwei Worker auf derselben Site erzeugen so nie zwei Stände mit derselben oder vertauschten
     Nummer.
   - **Herzschlag:** signiert nur das Manifest, das im Register steht, unter derselben Sperre,
     mit neuer Folgenummer. Er kann eine Depublikation also nicht überholen.
   - **Ordnung `(epoch, seq)`:** Nach einem Restore der Datenbank, bei einer Schlüsselrotation
     oder einer neu angelegten Site mit wiederverwendeter Kennung wird die Epoche erhöht. Die
     Untergrenze `min_epoch` steht in der Konfiguration von Gatehouse.

4. **Signierer getrennt vom Renderer** (Review H3):
   - Der Schlüssel liegt in einem eigenen Dienst, oder in einem KMS. Ausgehend erreicht der
     Dienst nur PostgreSQL (Register) und den S3-Port (nur Bucket `heads`), kein Internet.
     Bei KMS schreibt trotzdem ein eigener Dienst die Köpfe, nie der Worker. Der Signierer liest `(site, epoch, seq, manifest_hash)` selbst aus dem Register,
     vergibt die Folgenummer selbst und signiert nur das.
   - Ein Renderer kann nur ein Manifest für die Site einreichen, deren Auftrag er bearbeitet.
     Ein Ausbruch aus der Template-Sandbox im Renderer bringt damit keinen Schlüssel.
   - Gatehouse kennt je Schlüsselkennung die Sites, für die der Schlüssel gilt
     (`key_id → Sites`).
   - Eine Folgenummer darf höchstens um eine konfigurierte Spanne über der aktiven liegen.
     Ein Kopf mit `seq = u64::MAX` würde sonst jeden laufenden Pod bis zum Neustart
     festsetzen.

5. **Prüfung in Gatehouse, fail closed (I12):**
   - **Reihenfolge:** Kopf (Länge, Installation, Site gegen die Abbildung Host → Site aus der
     eigenen Konfiguration, Schlüssel für diese Site, Signatur, Zeit, `(epoch, seq)`), dann
     Manifest (Länge, Hash, Grammatik, Grenzen), dann Blobs.
   - **Kein Verbrauch:** Ein abgelehnter Snapshot verbraucht keine Folgenummer, und Versuche
     sind je Site ratenbegrenzt.
   - **Zeit:** Gatehouse prüft Frische beim Annehmen und die Grenze fürs Weiterliefern selbst
     (Nr. 7).
   - **Umschalten:** Erst wenn alles geprüft ist, wird der Snapshot atomar aktiv; bis dahin
     bleibt der vorige aktiv. Jede Anfrage hält ihren Snapshot fest (`Arc`).
   - **Sicherheitsereignis:** Ein ungültiger Snapshot erzeugt eines. Gatehouse hat keine
     Datenbank, das Ereignis geht daher nur ins Log bzw. ans SIEM.

6. **Kopfzeilen setzt Gatehouse selbst:** CSP, `Content-Type` und alle Sicherheitskopfzeilen
   kommen aus Gatehouse und seiner Konfiguration, nie aus dem Snapshot.
   - Die erlaubten Skript-Hashes der CSP stehen **je Site** in der Konfiguration. Eine
     Vereinigung über alle Sites gäbe die Skripte einer Site auf einer anderen frei.
   - Die CSP bindet nur Skripte, Formulare und eingebettete Inhalte. Gegen gefälschte Texte,
     Phishing-Links oder eine Weiterleitung per `<meta http-equiv="refresh">` hilft sie
     nicht. Wer signieren kann, bestimmt den Inhalt.

7. **Frische, Einfrieren und Notfall-Takedown** (Review H2; Rückmeldung 2026-12-17: 24 h
   Weiterliefern sind annehmbar). Zwei Grenzen statt einer:
   - **Frisch beim Annehmen:** Ein Pod nimmt einen Snapshot nur an, wenn sein Kopf frisch
     signiert ist. `created` darf höchstens `max_age` alt sein; Vorschlag 5 Minuten, bei einem
     Herzschlag alle 60 s.
     - **Normalfall:** Der Speicher ist erreichbar, dort liegt immer ein Kopf, der höchstens
       eine Minute alt ist. Ein neu gestarteter Pod lädt ihn und ist danach sofort aktuell.
     - **Angriff:** Ein Angreifer, der nur den Speicher kontrolliert, hat keinen Signierer. Er
       kann deshalb nur alte Köpfe vorlegen. Ein neuer Pod nimmt nur Köpfe an, die höchstens
       `max_age` alt sind. Das Rückrollen ist damit auf höchstens 5 Minuten begrenzt, nicht
       ausgeschlossen (Review zu Nr. 12, M5): Ein Kopf von vor einer Depublikation kann noch
       frisch genug sein.
     - **Erkennen:** Ein laufender Pod fragt gezielt nach `seq + 1`. Sieht er drei
       Herzschlag-Intervalle lang keinen neueren Kopf, meldet er das als Metrik, und der Monitor
       alarmiert.
   - **Weiterliefern:** Ein laufender Pod liefert seinen bereits geprüften Snapshot weiter,
     auch wenn keine neuen Köpfe kommen (Speicher oder Worker ausgefallen), höchstens 24
     Stunden nach dessen `created`; danach 503 je Site.
     - Das ist das Fenster, in dem ein Angreifer am Speicher laufende Pods auf einem Stand
       einfrieren kann.
     - Ein neuer Pod kann in dieser Zeit nicht starten, wenn der Speicher nicht erreichbar ist
       oder nur alte Köpfe hat. Das ist fail closed: lieber kein Pod als ein alter Stand.
   - **Prüfung der Zeit:** Gatehouse rechnet beide Grenzen selbst aus `created` und seiner
     Konfiguration; `expires` aus dem Kopf kann sie nur verkürzen. Ein `created` in der
     Zukunft (über die erlaubte Uhrabweichung hinaus) wird abgelehnt.
   - **Zeitgesteuerte Inhalte:** `expires` ist höchstens der nächste Zeitpunkt, zu dem sich ein
     zeitgesteuerter Inhalt der Site ändert. Fällt der Worker zur Endzeit aus, kommt 503 statt
     des alten Inhalts.
   - **Notfall-Takedown ohne Worker:** Die Untergrenze `min_seq` bzw. `min_epoch` je Site wird
     in der Konfiguration von Gatehouse angehoben. Das verschärft nur und passt zu I9, und es
     hilft auch gegen das Einfrieren. Der Takedown wirkt beim nächsten Neuladen der
     Konfiguration; eine Fassung, die aus rechtlichen Gründen entfernt wurde, wird zusätzlich
     sofort aus dem Speicher gelöscht (Nr. 9).

8. **Verfügbarkeit je Site** (Review M7):
   - Eine Site ohne gültigen, frischen Snapshot bekommt für ihre Hosts 503. Die übrigen Sites
     sind davon nicht betroffen.
   - Ein neuer Pod wird `ready`, wenn der Speicher erreichbar war und jeder Kopf entweder
     angenommen oder inhaltlich abgelehnt wurde. Eine einzelne kaputte Site hält damit kein
     Rolling Update auf.
   - Ist der Speicher nicht erreichbar (Verbindung, Zeitlimit, 5xx), bleibt der Pod not-ready.
     Sonst würde ein Rollout bei ausgefallenem Speicher die alten Pods mit gültigen Snapshots
     durch Pods ersetzen, die überall 503 liefern (Review zu Nr. 12, H2).
   - Im Chart: PodDisruptionBudget für Gatehouse, Rollout mit `maxUnavailable: 0`. SeaweedFS
     wird nicht im selben Schritt wie Gatehouse aktualisiert (Reihenfolge per Hook bzw.
     Betriebsdoku).
   - Der Worker bricht den Snapshot einer Site ab, wenn eine Seite nicht gerendert werden
     kann, und alarmiert. Es entsteht nie ein Teil-Snapshot ohne diese Seite.

9. **Speicher der Snapshots und Laden** (Review M2, M3, M4):
   - **Nur Pull:** Gatehouse holt neue Köpfe selbst. Es gibt keinen Steuerendpunkt, über den
     jemand Gatehouse etwas schicken könnte; der signierte Kopf ist der Zeiger.
   - **Zugriff auf den Speicher:** kein Auflisten, kein anonymer Zugriff; lesen nur über den
     Snapshot-Dienst, schreiben nur aus Worker und Signierer, löschen nur durch Aufräumen und
     Takedown (Nr. 12).
   - **Aufräumen:** Blobs werden frühestens 24 h, nachdem kein Stand mehr auf sie verweist,
     gelöscht (Referenzmenge aus der Historie des Registers, Nr. 12).
   - **Takedown:**
     - Der Blob wird sofort gelöscht, auch aus alten Ständen.
     - Das gilt für Löschungen aus rechtlichen Gründen und ebenso für versehentlich
       Veröffentlichtes; die Redaktion wählt den Takedown bei der Depublikation.
     - Er erzeugt einen Audit-Eintrag `(site, hash, grund)`.
     - Das CDN wird über die Surrogate-Keys geleert (Nr. 11).
     - Versionierung im Speicher ist aus (beim Start geprüft), damit nichts als ältere
       Objektversion übrig bleibt.
     - SeaweedFS markiert gelöschte Objekte nur; die Bytes verschwinden erst bei der
       Compaction (`volume.vacuum`, automatisch erst ab 30 % Müll im Volume). Der Takedown
       stößt die Compaction deshalb selbst an und gilt erst danach als erledigt. Die Compaction
       braucht freien Platz für eine Kopie der lebenden Daten (Platz, Nr. 12).
   - **Zeitgesteuerte Inhalte:** Blobs für Inhalte mit Startzeit in der Zukunft werden erst ab
     der Startzeit hochgeladen.
   - **Nur Öffentliches:** In einen Snapshot kommt nur, was anonym sichtbar ist. Seiten mit
     Login-Pflicht oder Frontend-Gruppen lehnt der Worker ab (fail closed). Snapshots sind
     nichts für Intranet-Inhalte.
   - **Laden bei Bedarf (offene Frage 5):**
     - Ein fehlender oder ungültiger Blob ergibt 503. Es gibt nie den Blob eines älteren
       Stands und nie 404.
     - Gleichzeitige Abrufe desselben Hashs werden zusammengefasst, die Zahl paralleler
       Abrufe ist begrenzt.
     - Kleine Sites liegen ganz im Speicher (1.000 Seiten: 6,7 MiB).

10. **Verteilung inkrementell:** Ein neuer Snapshot überträgt nur Kopf, Manifest und die
    neuen Blobs. Eine Änderung an Navigation oder Theme ändert alle Seiten; das Rendern ist
    billig, die Übertragung nicht. Das Ziel von 5 s gilt erst mit Komprimierung oder Laden bei
    Bedarf als erreichbar, und das ist noch zu messen. Wie AEM verteilt BastionCMS
    inkrementell; ob auch inkrementell gerendert wird, entscheidet die Messung beim Lesen aus
    PostgreSQL.

11. **Was ein Snapshot nicht kann** (Review M5):
    - **Inhaltstyp:** nur `text/html; charset=utf-8`. Theme-Dateien (CSS, Bilder) kommen in
      einen eigenen, ebenso signierten Asset-Snapshot je Theme, mit Inhaltstyp aus einer
      geschlossenen Liste. Bis dahin liefert Gatehouse keine Assets.
    - **Weiterleitungen und eigene Fehlerseiten:** später nur als geschlossene Felder, z. B.
      eine Weiterleitung nur auf einen kanonischen Pfad derselben Site. Ein Manifest mit
      unbekanntem Feld wird abgelehnt.
    - **Surrogate-Keys bzw. Cache-Tags für ein CDN** (ADR 0004 Nr. 4): Gatehouse leitet sie
      aus Site und Pfad ab, nicht aus dem Snapshot.
    - **Formular-Token über eine Fragment-Lücke** (ADR 0004 Nr. 3): Das entfällt; Formulare
      laufen über eigene, kleine Dienste.

12. **Speicher: nur S3, mitgeliefertes SeaweedFS als Standard, Lesen immer über den
    Snapshot-Dienst** (Rückmeldung 2026-12-17; Security-Review zu Nr. 12 eingearbeitet)

    **Was wo liegt:**
    - Köpfe, Manifeste und Blobs liegen nur in S3, getrennt in die Buckets `heads` und `blobs`
      (Nr. 2).
    - Das Register (Nr. 3) bleibt in PostgreSQL, mit Historie `(site, epoch, seq,
      manifest_hash, created)`. Die Vergabe der Folgenummer gehört transaktional zur
      Veröffentlichung, und das Aufräumen berechnet daraus, worauf noch verwiesen wird.
    - Eine Speicher-Variante in PostgreSQL gibt es nicht (Verworfene Alternativen).
    - Das mitgelieferte SeaweedFS dient nur Snapshots. Medien, Quarantäne und Backups nutzen
      einen anderen Speicher.

    **Lesen: Gatehouse spricht nur mit dem Snapshot-Dienst** (Review zu Nr. 12, M7):
    - **Snapshot-Dienst:** klein, in Rust, nur lesend, mindestens zwei Replikas, gleich für
      mitgeliefertes und externes S3. Er hält als Einziger einen Schlüssel, der nur lesen darf:
      nur `GetObject`, kein `ListBucket`, keine Objektversionen.
    - **SeaweedFS ohne anonymen Zugriff:** Gatehouse erreicht SeaweedFS nicht. Ein übernommener
      Gatehouse-Pod, also der Pod mit Ingress aus dem Internet, kann damit keine Fehler im
      großen S3-Gateway von SeaweedFS ausnutzen. Das kostet eine Komponente mehr und erspart
      einen zweiten Lesepfad.
    - **Eng begrenzte Anfragen** (M6):
      - Der Dienst nimmt nur `GET` auf genau diese Muster an:
        - `heads/<site>/latest` und `heads/<site>/<epoch>/<seq>`;
        - `manifests/<site>/<hash>` und `pages/<site>/<hash>`.
      - Zahlen sind kanonisch dezimal als `u64`, Hashes 64 Zeichen Hex in Kleinbuchstaben.
      - Keine Query und keine Prozentkodierung; alles andere ergibt 404 ohne Abruf.
      - Er baut den S3-Schlüssel selbst, folgt keinen Weiterleitungen und nimmt den Endpoint nur
        aus der Konfiguration.
      - Ist die Versionierung des Buckets an, startet er nicht.
      - Er cacht keine Köpfe.
    - **HTTP-Client in Gatehouse und im Snapshot-Dienst** (M4):
      - Keine Weiterleitungen; nur 200 gilt, jeder andere Status ist ein Fehler.
      - Zeitlimits für Verbindung, Kopfzeilen und Gesamtdauer, dazu eine Mindestrate; Kopfzeilen
        sind in der Größe begrenzt.
      - Kein Dekodieren von `Content-Encoding`, kein `Content-Type` aus der Antwort, keine
        Range-Anfragen.
      - Gelesen wird nur bis zur Länge aus dem Manifest bzw. bis zur festen Länge des Kopfes.
      - Parallele Abrufe sind je Site begrenzt, damit langsame Abrufe einer Site andere nicht
        blockieren.
      - Bei Komprimierung (offene Frage 4) gilt der Hash über die gespeicherten Bytes, und die
        entpackte Länge steht begrenzt im Manifest.
    - **Klartext im Cluster:**
      - Lesen im Klartext ist zugelassen, weil die Signatur die Echtheit sichert und die Inhalte
        öffentlich sind.
      - Schreiben nur über TLS, damit ein Mitleser keine Schreibvorgänge wiedereinspielen oder
        Inhalte austauschen kann (L1).
      - Unsere Clients senden immer einen signierten Payload. Ob SeaweedFS
        `UNSIGNED-PAYLOAD` ablehnt, ist nicht belegt; darauf verlassen wir uns nicht.

    **Schreiben und Löschen, getrennt nach Akteuren** (H3):
    - **Signierer:** schreibt nur in den Bucket `heads`. Ein Kopf ist unveränderlich unter
      `<site>/<epoch>/<seq>`; überschrieben wird nur der Zeiger `latest`.
    - **Worker:** schreibt nur in den Bucket `blobs` (`Write:blobs`).
    - **Aufräumen und Takedown:** ein eigener Akteur mit eigenem Schlüssel, ebenfalls nur
      `Write:blobs`.
    - **Trennung über Buckets:** Die Rechte werden je Bucket getrennt, nicht über Präfixe. In
      SeaweedFS gibt es die Rechte `Read`, `Write`, `List`, `Tagging` und `Admin`, jeweils je
      Bucket. Das reicht, um Köpfe vor Worker und Aufräumen zu schützen.
    - **Was sich nicht trennen lässt** (Recherche Dezember 2026):
      - In SeaweedFS schließt `Write` das Löschen ein. Worker und Aufräumen können also in
        `blobs` beide schreiben, überschreiben und löschen.
      - Ein `Deny` auf `s3:DeleteObject` per Bucket-Policy für den Worker ist nicht
        dokumentiert. Es wird bei der Umsetzung getestet und nur genutzt, wenn der Test es
        belegt.
      - `If-None-Match: *` gegen Überschreiben gibt es. Es hat aber offene Fehler, bei denen
        zwei gleichzeitige Schreibvorgänge beide gelingen; darauf bauen wir nicht.
      - Integrität hängt nicht daran: Ein überschriebener Blob passt nicht mehr zu seinem Hash
        und ergibt 503, nie einen falschen Inhalt.
    - **Restrisiko, offen benannt:** Ein übernommener Worker kann Blobs und Manifeste aller
      Sites überschreiben oder löschen und das Volume füllen. Er kann damit Sites unverfügbar
      machen, aber keine fälschen und keine Köpfe ändern. Laufende Pods mit Snapshots im
      Speicher liefern weiter.

    **Reihenfolge und Vollständigkeit ohne Transaktion** (M1, M2):
    - **Hochladen:** Der Worker lädt Blobs und Manifest hoch. Er lädt jeden Blob hoch, den der
      aktuell im Register stehende Stand nicht enthält, und verlässt sich nicht auf ältere
      Stände.
    - **Vollständigkeit:** Erst nach erfolgreicher Prüfung aller Uploads (Prüfsumme bzw.
      erneutes Abrufen) meldet der Worker das Manifest als vollständig. Der Signierer signiert
      nur vollständige Manifeste, und erst danach schreibt er den Kopf.
    - **Absturz:** Stürzt der Worker vorher ab, entsteht kein Kopf.
    - **Aufräumen:** Aufräumen und Veröffentlichung derselben Site laufen unter der Zeilensperre
      des Registers nacheinander. Ein Kopf verweist damit nie auf einen gelöschten Blob.
    - **Wiederaufbau nach Datenverlust:**
      - Snapshots lassen sich aus der Datenbank neu rendern; der Speicher braucht kein Backup.
      - Der Herzschlag signiert nur, wenn das Manifest im Speicher liegt. Fehlt es, legt er
        einen Auftrag „Site neu rendern“ an und alarmiert.
      - Ein Rendern mit gleichem `base_position` ist zulässig und bekommt eine neue Folgenummer.
    - **Read-after-Write:** Ein externes S3 muss Read-after-Write auch beim Überschreiben
      garantieren (Vertragstest). Mehrere Replikas des mitgelieferten SeaweedFS gibt es nur mit
      synchroner Replikation (M5).

    **Platz** (M3):
    - Köpfe liegen in einem eigenen Bucket mit reserviertem Platz, oder `blobs` bekommt ein
      Kontingent. Ein volles Volume hält damit den Signierer nicht auf.
    - Die Compaction braucht freien Platz für eine Kopie der lebenden Daten eines Volumes. Ohne
      diesen Platz wird gelöschter Speicher nie frei. Der Alarm greift deshalb früh, Vorschlag
      bei 60 %.
    - Volume-Größe und ein Alarm bei Füllstand sind Pflichtwerte im Chart.
    - Die Größe berechnet sich aus Sites × Seiten × Bytes je Seite × volle Änderungen je 24 h.
      Beispiel: eine Site mit 100.000 Seiten und 20 Navigationsänderungen am Tag braucht rund
      13 GiB unkomprimiert.

    **Mitgeliefertes SeaweedFS im Helm-Chart** (Standard, `snapshots.store: bundled`):
    - **Erreichbarkeit:** StatefulSet mit Volume, nur ein `ClusterIP`-Service, kein Ingress,
      kein `LoadBalancer`.
    - **Netz:** eigene NetworkPolicy zusätzlich zu `default-deny`:
      - eingehend nur der S3-Port, und nur vom Snapshot-Dienst (lesen) sowie von Worker,
        Signierer und Aufräumen (schreiben bzw. löschen);
      - ausgehend nur DNS. Ob `weed server` intern über die Pod-IP spricht, ist zu prüfen.
    - **Interne Ports nicht nur per Policy geschützt** (H1): Die internen HTTP-APIs von
      SeaweedFS (Master, Volume, Filer) verlangen ohne eigene Konfiguration keine Anmeldung.
      Deshalb:
      - **Bind:** `weed server -ip.bind=127.0.0.1` bindet Master, Volume und Filer nur an
        Loopback. `-s3.ip.bind` legt den S3-Port getrennt auf die Pod-IP. Das Verhalten der
        Bind-Optionen hat sich 2026 geändert (zusätzlicher Loopback-Listener entfallen); die
        Version wird festgeschrieben und der Bind im Cluster-Test geprüft.
      - **JWT aus `security.toml`:**
        - `jwt.signing.key` und `jwt.signing.read.key` für Master und Volume (Schreiben und
          Lesen);
        - `jwt.filer_signing.key` und `jwt.filer_signing.read.key` für den Filer.

        Die Schlüssel kommen aus Secret-Dateien bzw. den Umgebungsvariablen `WEED_JWT_*`. Ob
        das Lesen per JWT am Filer mit dem S3-Gateway zusammenspielt, war in älteren Versionen
        ein Fehler; das wird mit der festgeschriebenen Version getestet.
      - Ohne beides wird das mitgelieferte SeaweedFS nicht ausgeliefert.
    - **Image und Pod Security:**
      - Das Image wird wie Valkey mit festem Digest eingebunden. Die Manifeste schreiben wir
        selbst, nicht über das offizielle SeaweedFS-Chart: Dort sind die Security Contexts
        standardmäßig leer.
      - Der Pod läuft unter Pod Security `restricted`: `runAsNonRoot` mit festem Nutzer,
        `fsGroup` für das Volume, keine Rechteausweitung, keine Capabilities.
      - Das Root-Dateisystem ist nur lesbar. SeaweedFS braucht `/tmp` (Sockets, temporäre
        Uploads), das bekommt ein `emptyDir`; beschreibbar sind nur das Datenverzeichnis und
        `/tmp`.
    - **Verfügbarkeit:** Ein einzelner Knoten reicht als Standard. Fällt er aus, liefern
      laufende Pods weiter (24 h), neue Pods bleiben not-ready (Nr. 8).
    - **Einordnung zu ADR 0006:** SeaweedFS ist die erste zustandsbehaftete Komponente im
      Chart. Das widerspricht „kein lokaler Zustand im Pod“ nicht, weil der Zustand auf einem
      Volume liegt und abgeleitet ist. ADR 0006 nennt das ausdrücklich, sobald der Entwurf
      angenommen ist.
    - **Gatehouse-Egress:** Die Policy von Gatehouse erlaubt nur noch DNS und den
      Snapshot-Dienst; Datenbank und Valkey entfallen.

    **Option: externes S3** (`snapshots.store: s3` mit Endpoint, Bucket und Secret):
    - Der Snapshot-Dienst liest mit dem Lese-Schlüssel; Gatehouse ändert sich nicht.
    - Ein öffentlicher Bucket ist ausgeschlossen, weil ältere und per Takedown entfernte
      Fassungen aus dem Internet abrufbar wären.
    - Die Schlüssel von Worker, Signierer und Aufräumen werden beim Anbieter genauso getrennt.

    **Annahme zum Netzwerk-Plugin:** Die NetworkPolicies wirken nur, wenn das Netzwerk-Plugin
    sie durchsetzt (bei k3s/k3d kube-router; Flannel allein tut es nicht). Ohne Durchsetzung
    gilt:
    - Lesen geht nur mit dem Schlüssel des Snapshot-Dienstes, denn es gibt keinen anonymen
      Zugriff.
    - Die internen Ports sind an Loopback gebunden und verlangen JWT.
    - Der Snapshot-Dienst selbst wäre aus dem ganzen Cluster erreichbar. Er liefert nur
      veröffentlichte Inhalte, bis zu ihrer Löschung auch ältere Fassungen; fälschen lässt sich
      nichts.

    Die Betriebsdoku nennt die Annahme als Voraussetzung.

    **Auswahl des mitgelieferten Speichers** (Recherche Dezember 2026):
    - **SeaweedFS:**
      - Apache-2.0, lange im Einsatz.
      - Rechte je Bucket und Schlüssel, Bucket-Policies, als ein Prozess startbar.
      - Nachteil: mehr Funktionen und damit mehr Angriffsfläche als nötig. Daher erreicht ihn
        nur der Snapshot-Dienst, und die internen Ports lauschen nur lokal.
    - **Garage:** Rust, schlank, aber AGPL-3.0; Rechte nur je Schlüssel und Bucket. Zweite
      Wahl, falls sich die Punkte unter „zu prüfen“ bei SeaweedFS nicht erfüllen lassen.
    - **RustFS:** erst seit September 2026 stabil, daher noch zu jung.
    - **MinIO:** ausgeschlossen. Die Community-Ausgabe wird nicht mehr gepflegt, das Archiv ist
      schreibgeschützt, Images werden nicht mehr veröffentlicht.

    **Tests, wenn umgesetzt:**
    - **Vertragstest**, gleich für mitgeliefertes und externes S3:
      - ein Kopf ist nie sichtbar, bevor Manifest und Blobs liegen;
      - Aufräumen zwischen Blob-Prüfung und Kopf lässt alle Blobs des Kopfes abrufbar;
      - ein Absturz des Workers nach dem Registereintrag erzeugt keinen Kopf;
      - Read-after-Write beim Überschreiben des Zeigers `latest`;
      - nach dem Leeren des Speichers sind innerhalb weniger Herzschläge alle Sites wieder
        gültig.
    - **Snapshot-Dienst:**
      - Property- und Negativtests für den Pfadparser: `..`, `%2F`, Großbuchstaben im Hex,
        führende Nullen, Query, andere Methoden als GET;
      - `versionId` wird nie weitergegeben;
      - mit aktiver Versionierung startet der Dienst nicht.
    - **HTTP-Client** gegen einen Fake-Speicher, der 302, 206, eine überlange oder endlose
      Antwort, 1 B/s und `Content-Encoding: gzip` liefert: Jeder Fall ergibt Ablehnung bzw.
      503, und eine andere Site liefert weiter.
    - **Readiness:**
      - Speicher nicht erreichbar → not-ready;
      - inhaltlich ungültiger Kopf einer Site → ready.
    - **Chart-Test:**
      - kein Ingress und kein `LoadBalancer` für SeaweedFS;
      - die SeaweedFS-Policy lässt nur Snapshot-Dienst, Worker, Signierer und Aufräumen auf den
        S3-Port;
      - die Gatehouse-Policy enthält nur DNS und den Snapshot-Dienst;
      - PDB und `maxUnavailable: 0` sind vorhanden;
      - SeaweedFS erfüllt `restricted`;
      - in SeaweedFS ist keine anonyme Identität konfiguriert.
    - **Cluster-Test** (k3d):
      - ein fremder Pod erreicht SeaweedFS nicht;
      - mit abgeschalteter Policy verweigern die internen Ports die Verbindung, und der Filer
        lehnt Schreiben, Löschen und Auflisten ohne JWT ab.
    - **SeaweedFS-Rechte:**
      - Worker und Aufräumen können in `heads` weder schreiben noch löschen;
      - der Snapshot-Dienst kann nirgends schreiben und nicht auflisten;
      - anonym geht nichts;
      - Schreiben ohne TLS wird abgelehnt;
      - falls genutzt: das `Deny` auf `s3:DeleteObject` für den Worker greift.
    - **Platz:** Mit vollem Kontingent für `blobs` schreibt der Signierer weiter Köpfe; der
      Worker bekommt einen Fehler und alarmiert.
    - **Inhalte:**
      - Takedown: danach liefert GET 404, es gibt keine Objektversion, die Compaction ist
        gelaufen, und der Audit-Eintrag ist vorhanden;
      - vor der Startzeit eines zeitgesteuerten Inhalts liegt kein Blob im Speicher.

## Sicherheitsfolgen

- **Angriffsfläche von Delivery kleiner:** Gatehouse kann keine SQL-Anfrage stellen, keine
  Templates ausführen und kein Geheimnis verlieren.
  - I7 und I8 sind in Delivery trivial erfüllt.
  - Die Template-Sandbox (I2) läuft nur noch im Worker.
  - Es gibt keinen geteilten Cache mehr, den man vergiften könnte.
  - Ein übernommener Gatehouse-Pod erreicht nur den Snapshot-Dienst. Er kann alles abrufen,
    dessen Hash er kennt: veröffentlichte Inhalte, bis zu ihrer Löschung (Nr. 9) auch ältere
    Fassungen, aber nie Entwürfe. Auflisten kann er nicht.
- **Neue Vertrauensgrenze, der Signierer:** Wer signieren kann, bestimmt den Inhalt der Sites
  seines Schlüssels vollständig (Nr. 6); die Integrität der Inhalte hängt an ihm. Er ist
  deshalb getrennt vom Renderer. Er erreicht nur Register und Bucket `heads`, signiert nur,
  was im Register steht, und hat Schlüssel nur für bestimmte Sites (Nr. 4).
- **Ein übernommener Worker** (Ausbruch aus der Template-Sandbox) kann über seinen
  Schreibschlüssel alle Sites unverfügbar machen (Blobs überschreiben, Volume füllen). Fälschen
  kann er keine, und Köpfe kann er nicht schreiben (Nr. 12).
  - **Sperren:** Schlüssel aus der Konfiguration entfernen und Gatehouse neu laden. Ein aktiver
    Snapshot mit diesem Schlüssel wird dabei verworfen.
  - **Erkennen:** Gatehouse meldet `(site, epoch, seq, manifest_hash, key_id)` des aktiven
    Snapshots als Metrik. Ein Monitor vergleicht das mit dem Register und alarmiert bei jedem
    Kopf, der dort nicht steht.
- **Nie Inhalte einer falschen Site:** Installation und Site stehen im signierten Kopf, die
  Abbildung Host → Site und Schlüssel → Sites in der Konfiguration von Gatehouse. Blobs werden
  nur über das Manifest der eigenen Site und je Site abgelegt gefunden.
- **Alte Stände:**
  - Ein neuer Pod nimmt nur frisch signierte Köpfe an. Das Rückrollen ist damit auf höchstens
    `max_age` (5 min) begrenzt (Nr. 7).
  - Laufende Pods kann ein Angreifer am Speicher höchstens 24 h einfrieren; dagegen hilft der
    Notfall-Takedown.
  - Ein Herzschlag kann eine Depublikation nicht überholen (Nr. 3).
- **Rückschritt beim Takedown, offen benannt:** Heute wirkt eine Depublikation sofort
  (`no-store`, direkter Lesezugriff); unter ADR 0003 wäre die Invalidierung ebenfalls sofort
  gewesen. Mit Snapshots wirkt sie im Normalfall in höchstens 5 s. Sind Worker oder Speicher
  ausgefallen, wirkt sie bis zu 24 h nicht, es sei denn, der Notfall-Takedown greift. Der Notfall-Takedown (Nr. 7) wirkt ohne Worker.
- **Audit (I13):**
  - Ein Eintrag entsteht, wenn die Folgenummer im Register vergeben wird:
    `(site, epoch, seq, manifest_hash, key_id, base_position)`.
  - „Auf allen Pods aktiv“ meldet der Monitor als Betriebsereignis, auch als Nachweis eines
    Takedowns.
  - Der Herzschlag erzeugt keinen Inhalts-Audit.
- **Tests, wenn umgesetzt:**
  - **Ablehnung, der vorige Snapshot bleibt aktiv, bei:**
    - falscher Signatur, unbekanntem Schlüssel oder einem Schlüssel einer anderen Site;
    - fremder Installation oder einem Kopf für eine andere Site;
    - kleinerem oder gleichem `(epoch, seq)`, oder einer Folgenummer jenseits der erlaubten
      Spanne;
    - einem Kopf, der beim Annehmen älter als `max_age` ist, einem `created` in der Zukunft
      oder einem aktiven Snapshot, dessen 24 h abgelaufen sind (503 je Site);
    - einem Manifest, das nicht zum Hash, zur Länge oder zur Grammatik passt (CRLF,
      Großbuchstaben im Hex, Dublette, falsche Reihenfolge, Bytes nach dem Kopf);
    - einem Manifest über der Grenze (Abbruch ohne Anlegen des ganzen Inhalts);
    - einem Blob, der nicht zum Hash passt.
  - **Laden bei Bedarf:** Ein fehlender oder manipulierter Blob ergibt 503 und nie einen
    älteren Stand.
  - **Ordnung:** Herzschlag und Depublikation nebenläufig: Am Ende ist die Seite überall weg.
    Zwei Worker auf derselben Site ergeben streng monotone Nummern in der Reihenfolge von
    `base_position`. Ein Render von einer nachlaufenden Replika wird nicht signiert.
  - **Verfügbarkeit:** Eine kaputte Site macht andere Sites nicht unverfügbar. Ein Renderfehler
    einer Seite ergibt keinen Snapshot.
  - **Inhalt:** Eine Seite mit Login-Pflicht erscheint nie im Manifest.
  - **CSP:** Antworten tragen die CSP der Site aus der Konfiguration; die CSP von Site B
    enthält keinen Hash von Site A.
  - **Endpunkte:** Gatehouse hat außer Seiten und Health keinen Endpunkt auf dem öffentlichen
    Port (Router-Test wie in P0-22). Die Metrik für den Monitor liegt auf einem eigenen Port
    mit eigener NetworkPolicy (nur der Monitor).
  - **Abhängigkeiten:** Das Delivery-Binary hängt nicht von `sqlx`, `keep-read` und
    `minijinja` ab (`check-delivery-deps.sh`).
  - **Formate:** Fuzz-Ziele für Kopf und Manifest, Property-Test für den Round-Trip.

## Konsequenzen

- **Neue Teile:**
  - Worker-Aufgabe „Site rendern“ (Outbox, P0-15/P1);
  - Signierer, Register in PostgreSQL;
  - Speicher der Snapshots (mitgeliefertes SeaweedFS), Snapshot-Dienst, Aufräumen und
    Takedown;
  - Laden und Umschalten in Gatehouse;
  - Herzschlag, Monitor.
- **ADR 0006** ändert sich für Delivery: Gatehouse hängt von keinem Teil von Keep mehr ab.
- **ADR 0003** entfällt für Delivery; ADR 0004 Nr. 3 und 4 ändern sich (Nr. 11).
- **Der statische Export** (`docs/architecture.md`, Option für den höchsten Schutzbedarf)
  würde der Regelfall, mit Prüfung beim Ausliefern.
- **Nur statische, öffentliche Seiten:** Seiten mit Varianz (Sprache, Land, Middleware nach
  ADR 0003 Nr. 6) brauchen je Variante einen Eintrag. Login-Seiten, Suche und Formulare laufen
  über andere, kleine Dienste.
- **Das Theme wandert vom Gatehouse-Image zum Worker.** Die CSP-Hashes je Site müssen in die
  Konfiguration von Gatehouse und werden gemeinsam ausgerollt.
- **Die Gatehouse-Anteile von P0-16** (TLS und Datenbank aus Delivery) würden gegenstandslos.
- **Neue Abhängigkeiten, Freigabe nötig:**
  - ein HTTP-Client für Gatehouse und den Snapshot-Dienst, ohne Weiterleitungen (z. B. der
    Client von `hyper`);
  - S3-Signaturen (SigV4) für Worker, Signierer, Aufräumen und Snapshot-Dienst, als eigene
    schmale Implementierung über `sha2` und HMAC;
  - ein TLS-Backend für die Schreibvorgänge.

  `aws-sdk-s3` scheidet aus (Recherche Dezember 2026):
  - Seit 2025 nutzt sein Standard-Client `aws-lc-rs`, also C-Code (`check-no-c-deps.sh`).
  - Der Client ohne C, mit `ring`, ist für den Standard-HTTP-Client des SDK nicht verfügbar;
    das ist ein offenes Ticket.
  - Das SDK wäre ohnehin weit mehr, als wir brauchen (vier Operationen).

### AEM als Beleg (Recherche `docs/recherche/aem-und-shopify-functions.md`)

AEM trennt Redaktion (Author) und Auslieferung (Publish) und verteilt Inhalte inkrementell
über eine Pipeline außerhalb der Laufzeit; das trägt im großen Maßstab.

- **Nutzen:** Die Auslieferung braucht keinen Zugriff auf die Redaktion.
- **Kosten:** Konsistenz nur „mit der Zeit“ und Grenzen je API-Aufruf (unter 100 Pfade
  empfohlen, höchstens 10 MB).
- **Lehre:** Bei AEM ist Publish ein vollständiges System, vor dem der Dispatcher als Filter
  alles verbieten muss, was es kann; die bekannten Umgehungen sind Lücken in dieser
  Sperrliste. Dieser Entwurf trennt deshalb nicht nur die Zonen, sondern auch die Fähigkeiten:
  Gatehouse kann nichts außer prüfen und ausliefern.

## Verworfene Alternativen

- **ADR 0003 beibehalten (Gatehouse rendert, Valkey-Cache mit HMAC):** Gatehouse behält
  Datenbankzugriff, Template-Engine und zwei Geheimnisse; ein übernommener Pod kann
  Cache-Einträge für alle Pods fälschen.
- **Gatehouse rendert aus der Datenbank, nur mit Cache im Prozess (ohne Valkey):** entfernt
  den HMAC-Schlüssel und das Vergiften über alle Pods und behält den sofortigen Takedown.
  Gatehouse behält aber Datenbankverbindung, Passwort und Template-Engine; eine Übernahme
  liest, was die Rolle lesen darf (je Site per RLS begrenzt, Entwürfe ausgeschlossen). Das ist
  die ernsthafte Alternative: einfacher und schneller beim Takedown, aber mit größerer
  Angriffsfläche. Sie bleibt der Rückfall, falls die offenen Fragen 1 und 2 nicht befriedigend
  lösbar sind.
- **Statischer Export auf einen beliebigen Webserver oder ein CDN ohne Prüfung:** einfacher,
  aber ohne Echtheitsprüfung beim Ausliefern; wer den Speicher kontrolliert, kontrolliert die
  Site, und die Abbildung Host → Site läge außerhalb von BastionCMS.
- **Signatur je Seite statt Manifest:** 100.000 Signaturen je Veröffentlichung und eine
  Prüfung je Antwort, ohne Schutz vor dem Mischen von Seiten verschiedener Stände; das
  Manifest bindet den ganzen Stand an eine Signatur.
- **HMAC statt Signatur:** Gatehouse bräuchte den geheimen Schlüssel und könnte damit selbst
  Snapshots erzeugen.
- **Schlüssel im Worker neben dem Renderer:** Ein Ausbruch aus der Template-Sandbox einer Site
  hätte den Schlüssel für alle Sites (Review H3).
- **Ein einziges langes Gültigkeitsfenster für Annehmen und Weiterliefern:** Ein neuer Pod
  würde dann jeden Stand aus 24 h annehmen (Rückrollen, Review H2). Getrennte Grenzen (Nr. 7)
  geben dieselbe Verfügbarkeit ohne dieses Risiko.
- **Snapshots in PostgreSQL (über einen Snapshot-Dienst):** kein zusätzliches System und
  Schreiben in einer Transaktion. Dafür gehen alle Seiteninhalte durch WAL, Replikas und
  Backup, und der Lesepfad hält Datenbank-Zugangsdaten. Eine zweite Speicher-Variante neben S3
  wäre zudem mehr Code (Rückmeldung 2026-12-17).
- **Snapshots in Valkey:** ohne Persistenz (ADR 0003) nach jedem Neustart verloren, kostet RAM,
  Gatehouse bräuchte ein Passwort; Valkey entfiele sonst ganz.
- **Externes S3 direkt aus Gatehouse über einen öffentlichen Bucket:** ältere und per Takedown
  entfernte Fassungen wären aus dem Internet abrufbar.
- **Gatehouse liest direkt aus dem mitgelieferten SeaweedFS (anonymes Lesen ohne
  Auflisten):** eine Komponente weniger. Dafür wäre das große S3-Gateway von SeaweedFS die
  Angriffsfläche des Pods mit Internet-Ingress. Die Vertraulichkeit alter Fassungen hinge
  allein an der NetworkPolicy, und es gäbe zwei Lesepfade (Review zu Nr. 12, M7).
- **Push an Gatehouse:** braucht einen Steuerendpunkt, also neue Angriffsfläche in Delivery.
- **Snapshot im Image oder in einer ConfigMap:** Eine ConfigMap ist auf 1 MiB begrenzt, und
  ein Image je Veröffentlichung verfehlt das Ziel von 5 s.

## Offene Fragen (Entscheidung durch den Menschen)

1. **Speicher der Snapshots:** entschieden (Nr. 12): nur S3, mitgeliefertes SeaweedFS als
   Standard, externes S3 als Option, Lesen immer über den Snapshot-Dienst.
   - **Offen:** Bekommt das mitgelieferte SeaweedFS mehrere Replikas (nur mit synchroner
     Replikation), damit neue Pods auch bei seinem Ausfall starten?
   - **Recherche (Dezember 2026):**
     - **Belegt:**
       - Bind der internen Ports an Loopback, S3-Port getrennt;
       - JWT für Volume und Filer;
       - Rechte je Bucket;
       - Pod Security `restricted`, mit eigenen Manifesten.
     - **Belegt, aber nur mit Folgen:**
       - Löschen wird erst mit der Compaction physisch, der Takedown stößt sie an.
       - `Write` schließt Löschen ein; das bleibt ein benanntes Restrisiko (Nr. 12).
     - **Nicht belegt, bei der Umsetzung zu testen:**
       - Deny auf `s3:DeleteObject` per Bucket-Policy;
       - Ablehnen von `UNSIGNED-PAYLOAD`;
       - Lesen per JWT am Filer zusammen mit dem S3-Gateway.

     Keiner dieser Punkte ist ein Ausschlussgrund. Garage bleibt Ersatz, falls die Tests mit
     der festgeschriebenen Version scheitern.
2. **Frische und Takedown:** angenommen sind 24 h Weiterliefern und 5 min „frisch beim
   Annehmen“ (Nr. 7). Offen ist nur, ob der Takedown über die Konfiguration reicht oder einen
   schnelleren Weg ohne Steuerendpunkt braucht.
3. **Signierer:** eigener Dienst im Cluster oder KMS? Schlüssel je Site oder je Gruppe von
   Sites?
4. **Komprimierung:** vorab komprimierte Blobs (brotli/gzip) senken Speicher und Übertragung
   um ein Vielfaches, brauchen aber eine neue Abhängigkeit (Freigabe nötig).
5. **Ganz im Speicher oder bei Bedarf laden (Nr. 9)?** Laden bei Bedarf verschiebt Last auf
   den ersten Abruf (Ziel Cache-Miss unter 50 ms). Ein Crawler über viele Pfade auf kalten
   Pods ist dann ein Lastfall.
6. **Abfrageintervall:** Intervall und Last auf dem Speicher (Pods × Sites ÷ Intervall) sind
   zu messen. Das Intervall plus Laden und Prüfen muss in 5 s passen.
7. **Assets und Varianten:** Asset-Snapshot je Theme (Nr. 11) und Seiten mit Varianz: Wann
   werden sie gebraucht, und reicht dafür der Snapshot?
8. **Rückfall:** Soll „Gatehouse rendert aus der Datenbank, nur mit Cache im Prozess“ statt der
   Snapshots gewählt werden, wenn sich die Fragen 1 und 2 nicht befriedigend lösen lassen?
