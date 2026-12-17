# ADR 0015: Auslieferung aus signierten Snapshots

- **Status:** vorgeschlagen (Entwurf, P0-20). Würde für die Auslieferung ADR 0003 ersetzen,
  ADR 0004 teilweise ändern (Nr. 3 und 4, siehe Nr. 11) und ADR 0006 für Gatehouse ändern.
  Valkey hätte danach keine Aufgabe mehr; ob es für das Backend bleibt, wird erst entschieden,
  wenn es dort einen Bedarf gibt.
- **Datum:** 2026-12-17 (Security-Review des Entwurfs eingearbeitet: H1–H3, M1–M7, L1–L4)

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
   - Der Antwortkörper je Pfad, adressiert über seinen SHA-256 und je Site abgelegt
     (`<site>/<hash>`).
   - Die Abrufadresse entsteht nur aus geprüftem Hex, nie aus dem Pfad.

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
   - Der Schlüssel liegt in einem eigenen Dienst ohne ausgehende Verbindungen, oder in einem
     KMS. Der Signierer liest `(site, epoch, seq, manifest_hash)` selbst aus dem Register,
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
       kann deshalb nur alte Köpfe vorlegen, und die sind nicht frisch. Ein neuer Pod nimmt sie
       nicht an, das Rückrollen auf einen alten Stand fällt also weg.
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
   - Ein neuer Pod wird `ready`, wenn er alle Snapshots versucht hat, nicht erst, wenn jede
     Site gültig ist. Eine einzelne kaputte Site hält damit kein Rolling Update auf.
   - Der Worker bricht den Snapshot einer Site ab, wenn eine Seite nicht gerendert werden
     kann, und alarmiert. Es entsteht nie ein Teil-Snapshot ohne diese Seite.

9. **Speicher der Snapshots und Laden** (Review M2, M3, M4):
   - **Nur Pull:** Gatehouse holt neue Köpfe selbst. Es gibt keinen Steuerendpunkt, über den
     jemand Gatehouse etwas schicken könnte; der signierte Kopf ist der Zeiger.
   - **Zugriff auf den Speicher:** kein Auflisten; lesen nur aus Gatehouse (NetworkPolicy),
     schreiben nur aus Worker und Signierer (Nr. 12).
   - **Aufräumen:** Blobs werden frühestens 24 h, nachdem kein Stand mehr auf sie verweist,
     gelöscht. Bei einem Takedown wird der Blob sofort gelöscht, auch aus alten Ständen.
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

12. **Speicher: nur S3, mitgeliefertes SeaweedFS als Standard** (Rückmeldung 2026-12-17):
    - **Was wo liegt:**
      - Kopf, Manifest und Blobs liegen nur in S3.
      - Das Register (Nr. 3) bleibt in PostgreSQL, weil die Vergabe der Folgenummer
        transaktional zur Veröffentlichung gehört.
      - Eine Speicher-Variante in PostgreSQL gibt es nicht: weniger Code und keine
        Datenbank-Zugangsdaten im Lesepfad. Außerdem gehen keine Seiteninhalte durch WAL,
        Replikas und Backup (bei einer Navigationsänderung einer Site mit 100.000 Seiten rund
        670 MiB).
    - **Abgeleitete Daten:** Snapshots lassen sich jederzeit aus der Datenbank neu rendern.
      - Der Speicher braucht kein Backup und darf ein einzelner Knoten sein.
      - Fällt er aus, liefern laufende Pods weiter (24 h, Nr. 7), neue Pods starten nicht.
      - Wer das nicht hinnehmen will, betreibt mehrere Replikas oder ein externes S3.
    - **Schreiben ohne Transaktion:**
      - Feste Reihenfolge: Blobs, dann Manifest, dann Kopf. Ein Kopf verweist damit nie auf
        etwas, das noch fehlt.
      - Aufräumen frühestens 24 h, nachdem kein Stand mehr auf einen Blob verweist (Nr. 9).
    - **Standard: mitgeliefertes SeaweedFS** (`snapshots.store: bundled`):
      - **Erreichbar nur im Cluster:** nur ein Service vom Typ `ClusterIP`, kein Ingress, kein
        `LoadBalancer`.
      - **Eigene NetworkPolicy** zusätzlich zu `default-deny`:
        - eingehend nur der S3-Port, und nur von Gatehouse (lesen) sowie von Worker und
          Signierer (schreiben);
        - die internen Ports von SeaweedFS (Master, Volume, Filer, Admin) sind von außerhalb des
          Pods nicht erreichbar;
        - ausgehend nur DNS.
      - **Rechte in SeaweedFS als zweite Schicht:**
        - Schreiben nur mit Schlüssel; Worker (Blobs, Manifeste) und Signierer (Köpfe) haben
          getrennte Schlüssel, soweit SeaweedFS das je Präfix erlaubt (bei der Umsetzung zu
          prüfen).
        - Anonym nur Lesen, nur im Snapshot-Bucket, ohne Auflisten. Alles andere ist anonym
          gesperrt.
      - **Gatehouse liest direkt:** einfaches HTTP-GET auf feste Pfade, Blob-Adressen nur aus
        geprüftem Hex, ohne Schlüssel und ohne Geheimnis.
        - Die Echtheit sichert die Signatur, nicht der Speicher.
        - Ein eigener Snapshot-Dienst entfällt in diesem Fall.
      - **Image** wie Valkey mit festem Digest; Ressourcen und ein Volume im Chart.
    - **Option: externes S3** (`snapshots.store: s3` mit Endpoint, Bucket und Secret):
      - Ein externer Speicher steht nicht unter unserer Kontrolle und ist meist aus dem Internet
        erreichbar. Ein öffentlicher Bucket ist ausgeschlossen, weil dort auch ältere und per
        Takedown entfernte Fassungen abrufbar wären.
      - Gatehouse liest deshalb über einen kleinen, nur lesenden Snapshot-Dienst im Cluster
        (mindestens zwei Replikas, gleiche feste Pfade, NetworkPolicy). Nur dieser Dienst hält
        einen Schlüssel, der nur lesen darf.
      - Gatehouse ist in beiden Fällen gleich; es kennt nur eine Basis-URL.
    - **Annahme zum Netzwerk-Plugin:**
      - Die Abschottung setzt voraus, dass das Netzwerk-Plugin des Clusters NetworkPolicies
        durchsetzt (bei k3s/k3d kube-router; Flannel allein tut es nicht).
      - Ohne Durchsetzung könnte jeder Pod im Cluster lesen, aber nicht schreiben. Sichtbar wären
        nur veröffentlichte Inhalte, bis zu ihrer Löschung auch ältere Fassungen. Fälschen ginge
        nicht, weil Gatehouse jede Signatur prüft.
      - Die Betriebsdoku nennt die Annahme als Voraussetzung.
    - **Auswahl des mitgelieferten Speichers (Recherche Dezember 2026):**
      - **SeaweedFS:**
        - Apache-2.0, lange im Einsatz.
        - Anonymes Lesen je Bucket ohne Auflisten, Bucket-Policies.
        - Als ein Prozess startbar.
        - Nachteil: mehr Funktionen und damit mehr Angriffsfläche als nötig; daher die
          NetworkPolicy auf den S3-Port.
      - **Garage:** Rust, schlank, aber AGPL-3.0; Rechte nur je Schlüssel und Bucket, anonymes
        Lesen erst in der Beta von v3. Zweite Wahl, falls SeaweedFS ausfällt.
      - **RustFS:** erst seit September 2026 stabil, daher noch zu jung.
      - **MinIO:** ausgeschlossen. Die Community-Ausgabe wird nicht mehr gepflegt, das Archiv
        ist schreibgeschützt, Images werden nicht mehr veröffentlicht.
    - **Tests, wenn umgesetzt:**
      - **Vertragstest**, gleich für mitgeliefertes und externes S3 (Gatehouse verhält sich
        gleich):
        - ein Kopf ist nie sichtbar, bevor Manifest und Blobs liegen;
        - Aufräumen löscht nichts, worauf ein Stand der letzten 24 h verweist.
      - **Chart-Test:**
        - kein Ingress und kein `LoadBalancer` für SeaweedFS;
        - die NetworkPolicy lässt nur Gatehouse, Worker und Signierer auf den S3-Port.
      - **Cluster-Test** (k3d):
        - ein fremder Pod erreicht SeaweedFS nicht;
        - Gatehouse erreicht die internen Ports nicht.
      - **SeaweedFS** lehnt ab:
        - anonymes Schreiben;
        - anonymes Auflisten;
        - anonymes Lesen außerhalb des Snapshot-Buckets;
        - Schreiben des Workers auf Köpfe.

## Sicherheitsfolgen

- **Angriffsfläche von Delivery kleiner:** Gatehouse kann keine SQL-Anfrage stellen, keine
  Templates ausführen und kein Geheimnis verlieren.
  - I7 und I8 sind in Delivery trivial erfüllt.
  - Die Template-Sandbox (I2) läuft nur noch im Worker.
  - Es gibt keinen geteilten Cache mehr, den man vergiften könnte.
  - Ein übernommener Gatehouse-Pod sieht, was im Speicher der Snapshots liegt (anonym lesbar,
    nicht auflistbar). Das sind
    veröffentlichte Inhalte, bis zu ihrer Löschung (Nr. 9) auch ältere Fassungen, aber nie
    Entwürfe.
- **Neue Vertrauensgrenze, der Signierer:** Wer signieren kann, bestimmt den Inhalt der Sites
  seines Schlüssels vollständig (Nr. 6); die Integrität der Inhalte hängt an ihm. Er ist
  deshalb getrennt vom Renderer, ohne ausgehende Verbindungen, signiert nur, was im Register
  steht, und hat Schlüssel nur für bestimmte Sites (Nr. 4).
  - **Sperren:** Schlüssel aus der Konfiguration entfernen und Gatehouse neu laden. Ein aktiver
    Snapshot mit diesem Schlüssel wird dabei verworfen.
  - **Erkennen:** Gatehouse meldet `(site, epoch, seq, manifest_hash, key_id)` des aktiven
    Snapshots als Metrik. Ein Monitor vergleicht das mit dem Register und alarmiert bei jedem
    Kopf, der dort nicht steht.
- **Nie Inhalte einer falschen Site:** Installation und Site stehen im signierten Kopf, die
  Abbildung Host → Site und Schlüssel → Sites in der Konfiguration von Gatehouse. Blobs werden
  nur über das Manifest der eigenen Site und je Site abgelegt gefunden.
- **Alte Stände:**
  - Ein neuer Pod nimmt nur frisch signierte Köpfe an, damit ist das Rückrollen
    ausgeschlossen (Nr. 7).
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
  - **Endpunkte:** Gatehouse hat außer Seiten und Health keinen Endpunkt (Router-Test wie in
    P0-22).
  - **Abhängigkeiten:** Das Delivery-Binary hängt nicht von `sqlx`, `keep-read` und
    `minijinja` ab (`check-delivery-deps.sh`).
  - **Formate:** Fuzz-Ziele für Kopf und Manifest, Property-Test für den Round-Trip.

## Konsequenzen

- **Neue Teile:**
  - Worker-Aufgabe „Site rendern“ (Outbox, P0-15/P1);
  - Signierer, Register in PostgreSQL;
  - Speicher der Snapshots;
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
- **Push an Gatehouse:** braucht einen Steuerendpunkt, also neue Angriffsfläche in Delivery.
- **Snapshot im Image oder in einer ConfigMap:** Eine ConfigMap ist auf 1 MiB begrenzt, und
  ein Image je Veröffentlichung verfehlt das Ziel von 5 s.

## Offene Fragen (Entscheidung durch den Menschen)

1. **Speicher der Snapshots:** entschieden (Nr. 12): nur S3, mitgeliefertes SeaweedFS als
   Standard, externes S3 als Option. Offen ist nur, ob der mitgelieferte Speicher mehrere
   Replikas bekommt, damit neue Pods auch bei seinem Ausfall starten.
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
