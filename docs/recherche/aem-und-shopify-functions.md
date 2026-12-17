# Recherche: Adobe Experience Manager und Shopify Functions

- **Stand:** 2026-12-17
- **Zweck:** Vergleich zweier Systeme mit BastionCMS, die Probleme gelöst haben, die hier noch
  offen sind: Trennung von Redaktion und Auslieferung (AEM) und Erweiterungen als
  WebAssembly mit festen Grenzen (Shopify Functions).
- **Methode:** Öffentliche Dokumentation der Hersteller, gelesen am 2026-12-17. Einige Seiten
  waren nur teilweise lesbar; was nicht belegt werden konnte, ist als „nicht belegt“
  markiert. Keine Aussage beruht auf Insiderwissen oder eigenen Tests.

## 1. Adobe Experience Manager (AEM as a Cloud Service)

### Aufbau

- **Author-Stufe:** ein Cluster aus mindestens zwei Pods mit gemeinsamem Content-Repository;
  dort arbeitet die Redaktion. [3]
- **Publish-Stufe:** eine Farm von Publish-Instanzen, jede mit eigenem Repository, das nur
  veröffentlichte Inhalte enthält. Vor jeder Instanz läuft ein Apache mit dem Dispatcher-Modul,
  dahinter ein CDN. [3]
- **Preview-Stufe:** eine einzelne Instanz für die Abnahme vor der Veröffentlichung. [3]
- Ob die Author-Stufe aus dem Internet erreichbar ist, ließ sich aus den gelesenen Abschnitten
  nicht klären (nicht belegt).

### Veröffentlichung (Replikation)

- AEM schiebt Inhalte über Sling Content Distribution in einen Pipeline-Dienst **außerhalb der
  AEM-Laufzeit**; alle Publish-Knoten abonnieren dessen Warteschlangen. Die Author-Stufe muss
  die Zahl der Publish-Knoten nicht kennen. [1]
- Konsistenz ist nur „mit der Zeit“ gegeben: Eine Warteschlange meldet „dauerhaft gespeichert“,
  eine zweite „auf allen Pods sichtbar und Dispatcher-Cache für die Pfade geleert“. [1]
- Grenzen je Aufruf: weniger als 100 Pfade empfohlen, 500 als harte Grenze, höchstens 10 MB
  Nutzlast ohne Binärdaten; darüber wirft die API eine Ausnahme. [1]
- Wie die Publish-Stufe die Echtheit empfangener Inhalte prüft, steht in den gelesenen
  Abschnitten nicht (nicht belegt).

### Dispatcher: Cache und Filter

- Der Dispatcher ist Cache und Filter zugleich. Adobe empfiehlt Allowlists statt Blocklists,
  den Zugriff von außen „so weit wie möglich“ zu beschränken, Verwaltungs-URLs wie die
  Web-Konsole zu sperren und die Clients zu begrenzen, die den Cache leeren dürfen. [2]
- Bekannte Probleme aus Adobes eigenen Hinweisen:
  - Über kodierte Schrägstriche (`%2F`) erreichten Anfragen an `/bin/querybuilder.json` oder
    `/etc/truststore.json` die Publish-Instanz trotz Filter. [4]
  - Filter auf Selektoren und Endungen sind fehleranfällig (Schreibweise ohne führenden Punkt);
    in Community-Fällen blieb der Query-Builder nach einer Regel für `.css` über `.jpg`
    erreichbar, empfohlen wurde eine Sperre auf den ganzen Pfad. [5], [6]
  - Zwischengespeicherte URLs mit beliebigen Endungen ermöglichen Denial of Service; Gegenmittel
    sind URL-Prüfung und eine begrenzte Liste cachebarer Typen. [2]
  - Regeln ohne Angabe der Methode gelten für alle Methoden; POST bleibt so ungewollt offen. [7]

### Was BastionCMS daraus lernt

1. **Die Trennung von Redaktion und Auslieferung funktioniert im großen Maßstab.** Das stützt die
   Zonen-Idee aus der externen Einschätzung (signierte Snapshots).
2. **Aber AEM trennt die Zonen, nicht die Fähigkeiten.** Die Publish-Instanz ist ein
   vollständiges AEM mit Servlets wie dem Query-Builder; der Dispatcher muss davor als Filter
   alles verbieten, was sie kann, aber nicht soll. Die bekannten Umgehungen sind Lücken in
   dieser Sperrliste. Für BastionCMS heißt das: Gatehouse klein halten, statt einen Filter vor
   einen fähigen Dienst zu setzen. Die heutige Regel „nur kanonische Pfade, sonst 400“ (A15) ist
   der richtige Weg; Selektoren, Endungsvarianten oder Abfrage-Endpunkte darf Delivery nie
   bekommen.
3. **Der Cache-Schlüssel muss aus dem kanonischen Pfad entstehen,** nie aus der Roh-URL, sonst
   wird der Cache selbst zum DoS-Ziel. Das gilt für ADR 0003 ebenso wie für Snapshots.
4. **Wer den Cache leeren darf, ist eine Vertrauensgrenze.** Für Worker und Purge gilt
   Authentifizierung und Begrenzung wie für jeden Schreibpfad.
5. **Grenzen für die Veröffentlichung** (Zahl der Pfade, Größe) gehören in die Outbox und den
   Worker, damit eine einzelne Veröffentlichung die Pipeline nicht blockiert.
6. **Allowlists im Code, nicht in Konfiguration.** Selbst bei AEM werden Allowlists in der
   Praxis oft nur locker befolgt (nach [7]); I5 und die geschlossenen Allowlists im Code sind
   die Antwort darauf.

## 2. Shopify Functions

### Ausführungsmodell

- **Eingabe:** Die Funktion legt in einer GraphQL-Abfrage fest, welche Daten sie braucht.
  Shopify führt die Abfrage **vor** dem Aufruf aus und übergibt das Ergebnis als JSON. Die
  Abfrage ist begrenzt: höchstens 3.000 Byte, Kosten höchstens 30, Listen höchstens
  100 Elemente, Metafelder über 10.000 Byte werden nicht geliefert. [8]
- **Ausgabe:** ein JSON-Dokument mit einer Liste von Operationen, die Shopify selbst ausführt
  (deklarativ). [8]
- **Determinismus:** Zufall und Uhr sind verboten. [8]
- **Netzwerk:** nur für bestimmte Ziele und nur für Enterprise-Shops auf Antrag; Shopify führt
  den HTTP-Aufruf im Auftrag der Funktion aus. [8]
- **API-Versionen:** quartalsweise, in der Konfiguration festgelegt (z. B. `2026-10`). [8]

### Grenzen

| Grenze | Shopify Functions [8] | Casemate heute (`limits.rs`) |
|---|---|---|
| Größe des Moduls | 256 KiB | 4 MiB |
| Linearer Speicher | 10 MiB | 16 MiB |
| Stack | 512 kB | 512 KiB (`host.rs`, `max_wasm_stack`) |
| Tabellenelemente | 10.000 | 10.000 |
| Laufzeit | 11 Mio. Anweisungen (Warenkörbe bis 200 Positionen, darüber proportional) | 100 ms Uhrzeit (Epoch-Interruption) |
| Eingabe | 128 kB | 256 KiB, dazu höchstens 16 Lesezugriffe |
| Ausgabe | 40 kB | höchstens 64 Patches zu je 64 KiB |

- Die Zahl der Anweisungen ist **deterministisch**: Dasselbe Modul mit derselben Eingabe ergibt
  dieselbe Zahl, Entwickler können sie lokal messen. [9]
- Shopify warnt ausdrücklich: Eine Funktion knapp unter der Grenze bei einem typischen
  Warenkorb scheitert bei einem größeren. [9]
- Welche Laufzeit Shopify nutzt und ob die Zählung der Fuel-Mechanik von wasmtime entspricht,
  ist nicht belegt; wasmtime zählt Fuel nach Angaben seiner Entwickler etwa eine Einheit je
  Anweisung, mit messbarem Mehraufwand. [10]
- Was bei überschrittenen Grenzen geschieht (Abbruch, Rückfall auf den Zustand ohne
  Funktion), ist in den gelesenen Seiten nicht dokumentiert (nicht belegt).

### Was BastionCMS daraus lernt

1. **Deklarierte Eingaben statt Lesezugriffen zur Laufzeit.** Bei Shopify sagt die Funktion
   vorher, was sie lesen will; der Host holt es, prüft und begrenzt es. Casemate erlaubt heute
   Lesezugriffe während des Hooks (`content.get`, bis zu 16). Würde die Extension ihre Eingaben
   im signierten Manifest deklarieren, könnte der Host:
   - die Capability-Prüfung vor dem Start erledigen,
   - die Eingaben in der kurzen Prüftransaktion lesen und den Hook danach **ohne offene
     Transaktion** laufen lassen; das löst den Einwand gegen ADR 0010 (Sperre der Site während
     der Hooks) ohne Lesen aus einem veränderlichen Stand,
   - die Host-Funktion `content.get` ganz entfernen (eine Host-Funktion weniger).
2. **Deterministisches Budget statt Uhrzeit.** Die Epoch-Frist von 100 ms hängt von der Last
   des Rechners ab: Derselbe Hook kann im Leerlauf bestehen und unter Last scheitern. Eine
   Anweisungsgrenze (Fuel) ist reproduzierbar, im Test prüfbar und von der Last unabhängig. Die
   Uhrzeit-Frist bleibt als zweite Grenze sinnvoll. Der Mehraufwand von Fuel ist zu messen.
   Render nutzt bereits Fuel (für minijinja).
3. **Ausgabe deklarativ, Ausführung beim Host.** Das ist bei Casemate schon so (Patches, danach
   Portcullis); Shopify bestätigt das Muster.
4. **Kein Zufall, keine Uhr.** Casemate stellt kein WASI bereit und erfüllt das damit
   bereits; das sollte als Regel festgehalten werden, damit eine spätere Host-Funktion es nicht
   aufweicht.
5. **Kleinere Grenzen sind praxistauglich.** Shopify kommt mit 256 KiB Modulgröße und 10 MiB
   Speicher aus. Die Casemate-Standards (4 MiB, 16 MiB) sollten mit echten Test-Extensions
   überprüft und, wo möglich, gesenkt werden (I9: nur verschärfen).
6. **Versionierte Schnittstelle.** Die WIT-Schnittstelle trägt heute `@0.1.0`; eine Regel, wie
   Versionen wechseln und wie lange alte gelten, fehlt noch.
7. **Grenzen nahe am Typischen sind ein Verfügbarkeitsrisiko.** Für Casemate heißt das:
   Grenzen dokumentieren, für Extension-Autoren messbar machen und im Audit festhalten, wenn ein
   Hook an einer Grenze scheitert.

## 3. Vorschläge für die Planung

| Vorschlag | Bezug | Art |
|---|---|---|
| ADR 0010 neu bewerten: Eingaben deklarieren, Hooks außerhalb der Transaktion | Shopify 1, externe Einschätzung | ADR-Entwurf |
| Fuel als deterministisches Budget neben der Epoch-Frist, Mehraufwand messen | Shopify 2 | Messung, dann ADR |
| Standard-Grenzen von Casemate mit realen Extensions prüfen und senken | Shopify 5 | Aufgabe |
| Regel „keine Uhr, kein Zufall, kein WASI“ und Versionsregel für WIT festhalten | Shopify 4, 6 | ADR |
| Gatehouse bekommt nie Selektoren, Endungsvarianten oder Abfrage-Endpunkte | AEM 2 | Regel in der Architektur |
| Cache-Schlüssel nur aus kanonischem Pfad; Purge authentifiziert und begrenzt | AEM 3, 4 | Abnahme für den Cache |
| AEM als Beleg (Nutzen und Kosten) in den ADR-Entwurf zu signierten Snapshots | AEM 1 | ADR-Entwurf |

## Quellen

1. Adobe: Replication (AEM as a Cloud Service),
   https://experienceleague.adobe.com/en/docs/experience-manager-cloud-service/content/operations/replication
2. Adobe: Dispatcher Security Checklist,
   https://experienceleague.adobe.com/en/docs/experience-manager-dispatcher/using/getting-started/security-checklist
3. Adobe: Architecture (AEM as a Cloud Service),
   https://experienceleague.adobe.com/docs/experience-manager-cloud-service/overview/architecture.html
4. Adobe KB: Querybuilder API bypasses dispatcher filters,
   https://experienceleague.adobe.com/en/docs/experience-cloud-kcs/kbarticles/ka-27832
5. Adobe KB: How to specify selectors in AEM Dispatcher filter rules,
   https://experienceleague.adobe.com/en/docs/experience-cloud-kcs/kbarticles/ka-50477
6. Adobe Community: should NOT respond to GET /bin/querybuilder.feed.css with 200,
   https://experienceleaguecommunities.adobe.com/adobe-experience-manager-sites-8/should-not-respond-to-get-bin-querybuilder-feed-css-with-200-36093
7. Valtech: AEM dispatcher filter, https://github.com/valtech-ch/aem-dispatcher-filter
8. Shopify: Function APIs (Limitations, Versioning), https://shopify.dev/docs/api/functions;
   About Shopify Functions, https://shopify.dev/docs/apps/build/functions
9. Shopify: Optimize instruction counts,
   https://shopify.dev/docs/apps/build/functions/optimize-instruction-counts
10. Bytecode Alliance, Zulip-Archiv wasmtime: Metering options,
    https://bytecodealliance.github.io/zulip-archive/stream/217126-wasmtime/topic/Metering.20options.html
