# Sicheres Rust-CMS mit WASM-Extension-Sandbox – Architekturkonzept

Stand: 22.11.2026 · exportiert aus dem Architekturdokument in Claude Docs.

> Dieses Dokument ist die fachliche Grundlage für CLAUDE.md und docs/plan/. Änderungen an der Architektur werden als ADR in docs/adr/ festgehalten und hier nachgezogen.

## Zusammenfassung und Leitentscheidungen

Das CMS (Arbeitsname „Bastion“) trifft jede Sicherheitsentscheidung in einem kleinen Rust-Kern, der sich nicht umgehen lässt. Extensions laufen ausschließlich als WebAssembly-Komponenten mit ausdrücklich gewährten Rechten (Capabilities). Jeder Inhalt passiert eine fest verdrahtete Prüf- und Bereinigungsstufe, die Content Firewall. Die Laufzeit ist unveränderlich: Code kommt nur über ein neues, signiertes Container-Image ins System, nie über das Backend.

Die TYPO3-Stärken bleiben erhalten: Seitenbaum, flexible Inhaltstypen, Workspaces und ein Cache mit Cache-Tags. Die automatische Erfassung von Abhängigkeiten geht dabei über TYPO3 hinaus.

**Designziele, nach Priorität**

1. Sicherheit des Gesamtsystems: ganze Klassen von Lücken architektonisch ausschließen, statt sie einzeln zu patchen.
2. Flexibler Betrieb: vom Einzelserver mit systemd bis zum Kubernetes-Cluster, immer zustandslose Prozesse mit nur lesbarem Dateisystem, horizontal skalierbar.
3. TYPO3-Stärken übernehmen: Caching, Flexibilität, Seitenbaum, Workspaces, Mehrsprachigkeit.
4. Einfache Redaktion: Seiten anlegen, verschieben und bearbeiten ohne technisches Wissen.
5. Erweiterbarkeit für Entwickler: Designs, Inhaltselemente, Funktionen, Event-Hooks und Middleware.

**Priorität bei Zielkonflikten** (ADR 0002): Sicherheit > Datenintegrität > Performance > Funktionsumfang > Komfort. Die Aktualität ausgelieferter Inhalte ist ein Zielwert (Veröffentlichung nach ≤ 5 s auf allen Pods sichtbar), kein Rang. Referenzplattform ist Kubernetes, entwickelt und getestet zunächst lokal (ADR 0006).

**Leitentscheidungen**

| Thema | Festlegung | Begründung |
| --- | --- | --- |
| Rendering | Serverseitig durch den Kern (SSR-first); Headless-API als optionales Modul, standardmäßig aus | Kein TypeScript-Frontend nötig, kleinste Angriffsfläche |
| Backend-UI | Serverseitig gerendert, wenig eingebettetes und auditiertes JS, interaktive Editor-Teile in Rust/WASM | Keine npm-Abhängigkeitskette zur Laufzeit |
| Datenbank | Nur PostgreSQL | Row-Level-Security, JSONB, LISTEN/NOTIFY, ein Ziel zum Härten |
| Websites | Multi-Site, ein Betreiber pro Installation | Entspricht der TYPO3-Site-Konfiguration |
| Templates | Deklarative Sandbox-Template-Sprache ohne Codeausführung | Designer brauchen keinen Code, Logik nur über Extensions |
| Extensions | WASM Component Model (wasmtime), WIT-Schnittstellen, Capabilities | Isolation pro Aufruf, Rechte standardmäßig verweigert |
| Betrieb | Drei Profile (Einzelserver, Verbund, Kubernetes), ein signiertes Binary bzw. Image pro Release | Unveränderlich, reproduzierbar, prüfbar |

**Nicht-Ziele:** kein Web-Installer, keine Installation oder Aktualisierung von Code über das Backend, kein Extension-Code außerhalb der Sandbox, keine PHP-Kompatibilität.

## Bedrohungsmodell und Lehren aus aktuellen Lücken

Fast alle kritischen Lücken der letzten Monate gehören zu Klassen, die sich durch Architektur ganz ausschließen lassen. Neuer Code ist dagegen nicht nötig. Am 17.11.2026 hat TYPO3 zehn Advisories veröffentlicht (TYPO3-CORE-SA-2026-025 bis -034), eine davon wird bereits aktiv ausgenutzt. Seit dem 3.11.2026 steht eine WordPress-Core-Lücke im CISA-Katalog der ausgenutzten Schwachstellen ([Corgea](https://corgea.com/research/cve-2026-119623-119622-119621-125159-125160-typo3-installer-rce-chain-november-2026/), [SecurityOnline](https://securityonline.info/typo3-vulnerability-cve-2026-125160-exploited/), [BleepingComputer](https://www.bleepingcomputer.com/news/security/cisa-flags-wordpress-rce-flaw-as-actively-exploited-in-attacks/)).

| Vorfall | Klasse | Antwort dieser Architektur |
| --- | --- | --- |
| TYPO3 CVE-2026-119623 (CVSS 9.4): Installer über eine Marker-Datei im Web-Root wieder aktivierbar, RCE | Gefährliche Funktion über das Dateisystem schaltbar | Es gibt keinen Web-Installer. Einrichtung nur per CLI als Kubernetes-Job, Root-Dateisystem nur lesbar |
| TYPO3 CVE-2026-125163 und -125160 (aktiv ausgenutzt): leere `allowedMimeTypes` hieß „alles erlaubt“, die URL hochgeladener Dateien war auffindbar, Stored XSS über HTML/SVG | Fail-open-Standardwerte, Uploads aus derselben Origin | Leere Allowlist heißt „nichts erlaubt“. Dateityp per Magic Bytes, Neukodierung, Medien von eigener cookieloser Origin, nicht erratbare URLs |
| TYPO3 CVE-2026-119621: Path Traversal beim Import führt zu Dateischreiben | Pfade aus Eingaben | Kein Dateisystemzugriff über Pfade; Objektspeicher mit inhaltsadressierten Schlüsseln |
| TYPO3 CVE-2026-125162: Cache-Flooding über cHash-Arrays | Cache-Schlüssel aus beliebigen Parametern | Allowlist der Parameter pro Route; unbekannte Parameter landen nie im Cache-Schlüssel |
| TYPO3 SA-2026-004 und -018: unsichere Deserialisierung; zahlreiche Advisories zu Broken Access Control | Polymorphe Deserialisierung, nachträglich eingebaute Rechteprüfung | Nur schema-gebundene Datenobjekte; Autorisierung als Typ, ohne den der Code nicht kompiliert |
| WordPress CVE-2026-119977 (aktiv ausgenutzt): TOCTOU-Race beim Core-Update, RCE ohne Login, Versionen 4.7 bis 7.1.3 | Selbstaktualisierung zur Laufzeit | Keine Selbst-Updates; ein Update ist ein neues Image und ein Rollout |
| WordPress „wp2shell“ (Juli 2026): Verwechslung bei REST-Batch-Routen (CVE-2026-63030, 9.8) plus SQL-Injection (CVE-2026-60137) | Interne Sub-Dispatches ohne erneute Prüfung | Jeder interne Dispatch läuft erneut durch Routing und Policy; SQL nur parametrisiert und beim Kompilieren geprüft |
| WordPress CVE-2026-87902: Einbinden beliebiger PHP-Dateien | Dynamisches Nachladen von Code | Kompilierter Kern, kein `include`/`eval`; Extensions nur als signierte WASM-Komponenten aus dem Image |

**Angreifer**

- Anonym aus dem Internet: Delivery, Formulare, Uploads, Suche.
- Angemeldeter Redakteur mit wenig Rechten, der seine Rechte ausweiten will.
- Bösartige oder kompromittierte Extension (Lieferkette).
- Angreifer mit Code-Ausführung in einem Pod oder im Cluster-Netz.
- Administrator mit Fehlbedienung oder böser Absicht (Schutz über Vier-Augen-Prinzip und Audit).

**Schutzgüter:** Integrität der ausgelieferten Inhalte, Vertraulichkeit unveröffentlichter Inhalte und personenbezogener Daten (DSGVO), Zugangsdaten und Sessions, Verfügbarkeit.

**Vertrauensgrenzen:** Internet zu Edge, Edge zu Kern, Kern zu WASM-Extension, Kern zu Datenbank und Objektspeicher, Browser zu Backend-API. An jeder Grenze wird geprüft, nie nur an einer.

## Sicherheits-Invarianten

Vierzehn Invarianten gelten immer. Weder Konfiguration noch Extensions oder Admin-Rechte können sie abschalten. Jede wird durch Code-Struktur, Typen oder Betrieb erzwungen, nicht durch Disziplin.

| # | Invariante | Durchgesetzt durch |
| --- | --- | --- |
| I1 | Zur Laufzeit kommt kein Code ins System | Root-Dateisystem nur lesbar; Extensions und Themes nur als signierte Artefakte im Release-Image; das Backend hat keine Upload- oder Installationsfunktion für Code |
| I2 | Jede Ausgabe wird kontextabhängig kodiert | Der Typ `Html` ist nur im Kern konstruierbar (privater Konstruktor); Templates escapen automatisch, ein `raw`-Filter existiert nicht |
| I3 | Jeder Liefergegenstand passiert die Content Firewall | `Repository::save` akzeptiert nur `Validated<T>`, und dieser Typ entsteht ausschließlich in der Firewall. Extensions haben keinen anderen Schreibweg |
| I4 | Ohne Autorisierung keine Aktion | Schreibende und lesende Domain-Funktionen verlangen ein `Authorized<P>`-Token; der Router-Builder kompiliert keine Route ohne Policy |
| I5 | Standardmäßig verweigert | Eine leere Allowlist erlaubt nichts; fehlende Konfiguration heißt „verboten“, nicht „erlaubt“ |
| I6 | Keine Deserialisierung in beliebige Typen | Nur feste, schema-gebundene Datenobjekte (`deny_unknown_fields`, Grenzen für Größe und Tiefe), keine polymorphen Formate |
| I7 | SQL nur im Repository-Layer | `sqlx` mit Prüfung beim Kompilieren; Row-Level-Security als zweite Verteidigungslinie |
| I8 | Extensions sehen nie Rohressourcen | Kein Zugriff auf Dateisystem, Sockets, Datenbank oder Secrets; nur WIT-Schnittstellen mit Rechteprüfung |
| I9 | Sicherheitskonfiguration ist monoton | Die Basis (CSP, Upload-Obergrenzen, Sanitizer-Profile) liegt deklarativ im Deployment. Backend und Extensions können sie nur verschärfen, nie lockern |
| I10 | Kein `unsafe` im Kern | `#![forbid(unsafe_code)]` in allen Kern-Crates; `unsafe` nur in auditierten, gepinnten Abhängigkeiten |
| I11 | Interne Dispatches werden erneut geprüft | Batch- und Sub-Requests laufen wieder durch Routing und Policy, mit dem Principal des Aufrufers |
| I12 | Bei Fehlern wird abgelehnt (fail closed) | Ein Fehler oder Timeout in Firewall, Policy oder einem prüfenden Hook führt zur Ablehnung, nicht zum Durchlass |
| I13 | Jede Rechte- und Inhaltsänderung ist nachvollziehbar | Audit-Log nur anfügbar, mit Hash-Kette, Export an ein SIEM |
| I14 | Backend nur mit MFA | Es gibt keinen Konfigurationsschalter, der MFA im Backend abschaltet (siehe Authentifizierung) |

**Das Monotonieprinzip.** Sicherheitsregeln bilden einen Verband. Jede Ebene (Deployment, Site, Extension, Inhaltstyp, Feld) darf Regeln nur hinzufügen oder einschränken. Die wirksame Regel ist die Schnittmenge aller Ebenen. Deshalb kann keine Extension und kein Admin im Backend eine Prüfung aushebeln. Lockern geht nur über eine geänderte Deployment-Konfiguration, und die ist versioniert, im Review und signiert (GitOps).

## Systemüberblick und Komponenten

Das System besteht aus drei getrennt gebauten Rust-Binaries: Delivery, Backend und Worker. Sie teilen sich Kern-Crates, aber nicht ihre Angriffsfläche. Das Delivery-Binary enthält keinen Code, der Inhalte schreibt. Das wird über Crate-Grenzen erzwungen: Delivery hängt nur vom lesenden Teil des Repository-Layers ab, ein CI-Check prüft das per `cargo tree` (ADR 0006). Cargo-Features reichen dafür nicht, weil sie bei Workspace-Builds vereinigt werden. Selbst bei einer Code-Ausführung in Delivery gibt es dort also keinen Schreibpfad.

*(Diagramm im Online-Dokument: Systemarchitektur – 4 Workloads, 3 Datendienste)*

Besucher erreichen nur Delivery, die Redaktion nur das Backend über einen internen Zugang. Jeder Weg zu den Daten führt durch den Rust-Kern.

| Komponente | Aufgabe | Vertrauen und Isolation |
| --- | --- | --- |
| Edge (Gateway API / Ingress, optional CDN) | TLS, HTTP/2 und HTTP/3, Rate-Limits, Größenlimits, Surrogate-Cache | Nicht vertrauenswürdig; nur Transportschutz |
| `bastion-delivery` | Rendert öffentliche Seiten, Page- und Fragment-Cache, optional Headless-API (nur lesend) | DB-Rolle nur lesend und nur auf veröffentlichte Sichten; kein Egress ins Internet |
| `bastion-backend` | Redaktion, Verwaltung, Workspaces, Freigaben | Eigener Hostname und eigener Ingress, optional nur intern bzw. per ZTNA erreichbar; OIDC und WebAuthn |
| `bastion-worker` | Outbox-Events, Veröffentlichung, Cache-Purge, Suchindex, geplante Aufgaben | Kein öffentlicher Port; skaliert über die Länge der Warteschlange |
| `bastion-media` | Dekodiert, prüft und kodiert Uploads neu | Eigener Pod ohne Netzwerk außer zum Objektspeicher; strenges seccomp; kurzlebig pro Auftrag |
| Extension-Host (wasmtime) | Führt WASM-Komponenten aus | In jedes Binary eingebettet; optional ausgelagert als `bastion-ext-runner`-Pod für weniger vertrauenswürdige Extensions |
| PostgreSQL (CloudNativePG) | Inhalte, Revisionen, Outbox, Sessions, Audit | Getrennte Rollen pro Binary, Row-Level-Security, TLS |
| Objektspeicher (S3-kompatibel; im Profil S lokales Verzeichnis) | Medien in Quarantäne und freigegeben, statischer Export, Backups | Getrennte Buckets für Quarantäne und Freigabe; nur Delivery-Origin öffentlich |
| Valkey bzw. Redis (Teil der Referenzumgebung, ADR 0003) | Gemeinsamer Page- und Fragment-Cache, Pub/Sub für Invalidierung; nie Quelle der Wahrheit | Nur aus dem Cluster erreichbar, TLS, ACL pro Binary, Einträge per HMAC geschützt |
| Identity Provider (extern, z. B. Keycloak) | Backend-Login per OIDC, MFA | Vertrauen über signierte Tokens, keine Passwörter im CMS nötig |

**Crate-Struktur des Kerns**

- `bastion-domain`: Seiten, Inhalte, Sites, Sprachen, Workspaces (reine Logik, keine Ein- und Ausgabe).
- `bastion-policy`: Autorisierung, `Authorized<P>`-Tokens, Policy-Auswertung.
- `bastion-firewall`: Normalisierung, Validierung, Bereinigung, Erzeugung von `Validated<T>`.
- `bastion-render`: Template-Engine, Ausgabekodierung, Render-Baum.
- `bastion-cache`: Cache-Ebenen, Tag-Erfassung, Invalidierung.
- `bastion-store`: Repositories, `sqlx`, Outbox, Objektspeicher.
- `bastion-ext-host`: wasmtime, WIT-Bindings, Capability-Prüfung, Ressourcenlimits.
- `bastion-http`: Tower-Middleware-Stack, typisierter Router, Sicherheits-Header.
- `bastion-cli`: Einrichtung, Migrationen, Site- und Benutzerverwaltung (läuft als Kubernetes-Job).

## Rust-Kern: das Typsystem als Sicherheitsmechanismus

Der Kern nutzt Rusts Typsystem, damit unsicherer Code gar nicht erst kompiliert. Speichersicherheit ist dabei nur der Ausgangspunkt. Der eigentliche Gewinn: Ungeprüfte Daten, fehlende Rechteprüfungen und nicht kodierte Ausgaben werden zu Typfehlern.

**Taint-Typen.** Eingaben kommen als `Untrusted<T>` herein. Nur die Firewall macht daraus `Validated<T>`. Ausgaben unterscheiden `Text` (wird immer kodiert) und `Html` (nur aus dem Sanitizer oder der Template-Engine). Für URLs gibt es `SafeUrl` mit einer Allowlist der Schemata, für Ressourcen-IDs Newtypes wie `SiteId` und `PageId`. So kann eine Seiten-ID einer anderen Site nicht versehentlich durchrutschen.

**Rechte als Typ.** Ein `Authorized<P>` beweist, dass die Policy-Engine die Berechtigung `P` für genau diese Ressource geprüft hat. Das Feld ist privat, der Trait versiegelt. Außerhalb von `bastion-policy` kann niemand ein Token erzeugen.

```rust
// bastion-policy
pub struct Authorized<P: Permission> { principal: PrincipalId, resource: ResourceRef, _p: PhantomData<P> }

// bastion-domain: ohne Token kompiliert der Aufruf nicht
pub async fn move_page(
    auth: Authorized<MovePage>,
    page: PageId,
    target: PageId,
    repo: &PageRepo,
) -> Result<Revision, DomainError> { /* ... */ }

// bastion-store: Schreiben nur mit geprüftem Inhalt
pub async fn save(&self, auth: &Authorized<EditContent>, c: Validated<ContentRecord>) -> Result<Revision, StoreError>;
```

**Typestate für Workflows.** Ein Inhalt durchläuft `Draft`, `InReview`, `Approved` und `Published` als eigene Typen. Veröffentlichen ist nur auf `Approved` definiert. Das Vier-Augen-Prinzip lässt sich so nicht überspringen, auch nicht durch einen Fehler in der Oberfläche.

**Bausteine**

| Zweck | Baustein | Hinweis |
| --- | --- | --- |
| Async-Laufzeit, HTTP | `tokio`, `hyper`, `axum`, `tower` | Middleware als Tower-Layer |
| TLS | `rustls` mit `aws-lc-rs` | Kein OpenSSL |
| Datenbank | `sqlx` (PostgreSQL) | Abfragen werden beim Kompilieren geprüft |
| Templates | `minijinja` als Grundlage, eigener Sandbox-Dialekt | Escaping automatisch, kein Dateizugriff |
| HTML-Bereinigung | `ammonia` bzw. eigener Sanitizer auf `html5ever`-Basis | Nur für Fragmente; Rich Text wird als AST gespeichert |
| Passwörter, Krypto | `argon2`, `aws-lc-rs` | Argon2id |
| WASM | `wasmtime` (Component Model) | Pooling-Allocator, Epoch-Unterbrechung |
| Policy | Cedar oder eigene DSL (offene Entscheidung) | Cedar ist in Rust geschrieben und formal analysierbar |
| Lokale Caches | `moka` | Begrenzt nach Größe und Zeit |

**Regeln für den Code:** `#![forbid(unsafe_code)]` in allen Kern-Crates, strenge Clippy-Lints (`unwrap_used`, `indexing_slicing`, `arithmetic_side_effects` in Parsern) und Fuzzing aller Parser (Router, Firewall, Template-Engine, Medien-Sniffing) mit `cargo-fuzz`. Fehlermeldungen nach außen sind generisch, Details stehen nur im Log mit Korrelations-ID.

## Request-Pipeline und Middleware

Die Middleware besteht aus einem festen Rahmen von Kern-Schichten. In ihn können Extensions an drei definierten Slots eigene Middleware einhängen. Die Kern-Schichten können sie weder entfernen noch umordnen noch überspringen. Jede Antwort, auch eine, die eine Extension vorzeitig erzeugt, durchläuft die Ausgabe-Pipeline.

**Kern-Schichten (Tower-Layer, feste Reihenfolge)**

1. **Transport-Limits:** maximale Header- und Body-Größe, Timeouts, erlaubte Methoden je Route.
2. **Normalisierung:** Host gegen die Allowlist der Sites prüfen und die Site auflösen; Pfad kanonisieren (Unicode NFC, keine Steuerzeichen, kein `..`, keine doppelten Schrägstriche); Query-Parameter gegen die Allowlist der Route prüfen. `X-Forwarded-*` gilt nur von konfigurierten Proxys.
3. **Tracing:** Request-ID und OpenTelemetry-Span.
4. **Session und Authentifizierung:** nur im Backend und bei Frontend-Login. Delivery ist sonst zustandslos und setzt keine Cookies.
5. **CSRF-Schutz:** Prüfung von `Origin` und `Sec-Fetch-Site` plus Synchronizer-Token für jede verändernde Anfrage.
6. **Typisiertes Routing:** Jede Route ist mit einem Policy-Typ deklariert, Parameter werden typisiert extrahiert.
7. **Policy-Durchsetzung:** erzeugt das `Authorized<P>` für den Handler.
8. **Cache-Lookup** (Delivery): normalisierter Schlüssel, Request-Coalescing.
9. **Handler:** Domänenlogik, Hooks, Rendering.
10. **Ausgabe-Pipeline:** Kodierung, Prüfung extern gelieferter Fragmente, Sicherheits-Header (CSP hash-basiert in Delivery bzw. mit Nonce im Backend, ADR 0004; HSTS, `nosniff`, COOP/CORP, Referrer- und Permissions-Policy), Cache-Speicherung mit Tags.

**Slots für Extension-Middleware**

| Slot | Position | Darf | Darf nicht |
| --- | --- | --- | --- |
| `pre-handler` | nach Policy; vor dem Cache-Lookup nur mit deklarierter Cache-Varianz, sonst erst bei einem Cache-Miss (ADR 0003) | Anfrage-Metadaten lesen, eigene Kontextwerte setzen, mit einer strukturierten Antwort abbrechen (z. B. Geo-Hinweis, Wartungsseite) | Cookies oder `Authorization` lesen, ohne Capability `request.credentials`; Routing oder Policy ändern |
| `post-handler` | nach Handler, vor Ausgabe-Pipeline | Antwort-Header aus einer Allowlist setzen, strukturierte Inhalte ergänzen | Sicherheits-Header entfernen oder abschwächen; rohes HTML einfügen |
| `edge-rewrite` | in der Normalisierung | Weiterleitungen und Umschreibungen nach deklarativen Regeln | Ziele außerhalb der Allowlist der Sites |

Innerhalb eines Slots bestimmen deklarierte Priorität und dann der Extension-Name die Reihenfolge. Jede Middleware hat ein Zeit- und Speicherbudget. Wird es überschritten, gibt es eine Ablehnung mit 503 und ein Sicherheitsereignis. Interne Sub-Requests (z. B. Batch-API) steigen wieder bei Schicht 6 ein und werden mit dem Principal des ursprünglichen Aufrufers neu autorisiert (Invariante I11).

## Protokollebene: HTTP/2 und HTTP/3

Die HTTP/2- und HTTP/3-Parser sind der komplexeste Code an der öffentlichen Angriffsfläche. Die Architektur legt sie in eine eigene Edge-Zone mit einer speichersicheren Implementierung. Sie sind pro Listener in Minuten abschaltbar. Die CMS-Pods selbst sprechen HTTP/2 oder HTTP/3 nie direkt mit dem Internet.

**Aktuelle Lage (Stand 21.11.2026)**

- nginx „nginx2root“: CVE-2026-123007 ist ein Fehler in der HTTP/2-Flusssteuerung (Out-of-bounds-Kopie bis zur Code-Ausführung) in allen Versionen seit 1.9.5 (2015), behoben in 1.30.7 und 1.31.9. Dazu kommen Use-after-free-Fehler beim Proxying über HTTP/2 (CVE-2026-123633) und HTTP/3 (CVE-2026-121810). HTTP/2 abzuschalten blockiert nur zwei von fünf Lücken ([CSO Online](https://www.csoonline.com/article/4250460/ai-unearths-internet-breaker-flaws-in-nginx-web-server.html), [Corgea](https://corgea.com/research/cve-2026-123007-123633-123634-121810-113425-nginx2root-http2-rce-november-2026)).
- Bereits früher 2026 in nginx: Use-after-free im HTTP/3-Modul über QPACK (CVE-2026-42530) und Heap-Overflow im HTTP/2-Proxy- und gRPC-Modul (CVE-2026-42055) ([CSA Singapur](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-080/)).
- Der Community-Controller ingress-nginx ist seit März 2026 im Ruhestand und bekommt keine Sicherheitsupdates mehr ([Kubernetes](https://www.kubernetes.io/blog/2026/01/29/ingress-nginx-statement/%20)).
- Auch der Rust-Stack hat Fehler, aber in einer anderen Klasse: `h2` hatte im August 2026 eine Lücke mit unbegrenzt angenommenen leeren DATA-Frames (Speicherverbrauch, Panic, geringe Schwere), `quinn-proto` (HTTP/3/QUIC) im Oktober 2026 mehrere DoS-Advisories ([RustSec](https://rustsec.org/advisories/RUSTSEC-2026-0258), [RustSec DoS](https://rustsec.org/categories/denial-of-service.html)). Es geht um Verfügbarkeit, nicht um Code-Ausführung.

**Folgen für die Architektur**

| Maßnahme | Wirkung |
| --- | --- |
| Edge als eigene Vertrauenszone (eigener Namespace, keine Secrets außer kurzlebigen TLS-Zertifikaten, NetworkPolicy nur zu Delivery bzw. Backend) | Eine Code-Ausführung in der Edge bringt keinen Zugriff auf Daten, Datenbank oder Kern |
| Getrennte Edges für öffentliche Sites und Backend | Eine Lücke in der öffentlichen Edge führt nicht zum Redaktionszugang |
| Speichersichere Datenebene der Edge: Gateway-API-Implementierung in Go (z. B. Traefik) oder ein Rust-Proxy (z. B. auf Pingora-Basis); kein ingress-nginx | Schließt die Klasse Speicherkorruption in Protokoll-Parsern weitgehend aus |
| Mit CDN: Das CDN terminiert HTTP/2 und HTTP/3, der Origin nimmt nur HTTP/1.1 vom CDN an (authentifizierte Origin-Pulls bzw. mTLS) | Ein Origin, der nur HTTP/1.1 annimmt, ist über HTTP/2 nicht angreifbar |
| HTTP/3 standardmäßig aus, nur bei echtem Bedarf je Listener an; HTTP/2 als Schalter in der Gateway-Konfiguration | Kleinste Angriffsfläche; im Ernstfall per GitOps-Commit in Minuten abschaltbar, mit Runbook |
| Interne Strecke Edge zu Pod per HTTP/1.1 mit strikter Prüfung (hyper lehnt mehrdeutige `Content-Length`/`Transfer-Encoding` ab); Pods nehmen Verbindungen nur von der Edge an; Desync-Tests im CI | Kein HTTP/2-Parser im Kern erreichbar, Request Smuggling wird getestet |
| Feste Limits im Kern-Server, falls HTTP/2 doch aktiv ist: maximale gleichzeitige Streams, Header-Größe, Grenze für wartende Resets (Rapid Reset), Fenstergrößen, Lese- und Keep-alive-Timeouts | Resource-Exhaustion-Fehler wie bei `h2` und `quinn-proto` greifen ins Leere oder bleiben begrenzt |

## Event-System und Hooks

Extensions nehmen über zwei Mechanismen Einfluss auf den Kern: synchrone Hooks während einer Anfrage und asynchrone Domain-Events nach dem Commit. Beide liefern Extensions nur Kopien typisierter Daten. Extensions geben Entscheidungen oder Änderungsvorschläge (Patches) zurück. Ob ein Patch übernommen wird, entscheidet der Kern nach Schema, Firewall und Rechten. Eine Extension greift nie direkt in Kernzustände ein.

| Art | Zeitpunkt | Extension kann | Extension kann nicht | Beispiele |
| --- | --- | --- | --- | --- |
| Validierungs-Hook | vor dem Speichern, nach der Firewall | ablehnen (Veto mit Begründung), Warnungen für Redakteure | Inhalte ändern, Firewall-Ergebnis aufheben | Pflicht-Alt-Texte, Freigaberegeln, Terminologie-Prüfung |
| Anreicherungs-Hook | vor dem Speichern | Patch auf deklarierte Felder vorschlagen; der Patch läuft danach erneut durch die Firewall | Felder außerhalb der Capability, Metadaten des Kerns | Slug-Erzeugung, automatische Schlagworte, Lesezeit |
| Render-Hook | beim Rendern eines Elements oder Menüs | Daten für Templates liefern, Render-Baum-Knoten ergänzen | Rohes HTML ausgeben, Cache-Tags unterdrücken | Menü-Erweiterung, Teaser-Logik, externe Daten aus erlaubten Hosts |
| Routing-Hook | bei der Auflösung von Seiten | eigene Routen innerhalb eines deklarierten Präfixes | Kernrouten überschreiben, Policy auslassen | Detailseiten für News oder Events |
| Domain-Event | nach dem Commit, asynchron | reagieren, eigene Events aussenden, Jobs anstoßen | den ursprünglichen Vorgang rückgängig machen | Benachrichtigungen, Index-Aktualisierung, Webhooks |

**Zustellung der Domain-Events.** Events werden in derselben Transaktion in eine Outbox-Tabelle geschrieben. Der Worker stellt sie mindestens einmal zu, Handler müssen deshalb idempotent sein (die Event-ID wird mitgeliefert). Fehlgeschlagene Zustellungen gehen mit Backoff in eine Dead-Letter-Queue und sind im Backend sichtbar. Kettenreaktionen sind auf eine Tiefe von 3 begrenzt, Zyklen werden erkannt und abgebrochen.

**Katalog (Auszug):** `page.created`, `page.moved`, `page.deleted`, `content.saved`, `content.submitted`, `content.approved`, `content.published`, `content.unpublished`, `media.accepted`, `media.rejected`, `site.config_changed`, `user.login`, `user.login_failed`, `cache.purged`. Jedes Event ist eine versionierte WIT-Struktur. Neue Felder sind abwärtskompatibel, Breaking Changes bekommen einen neuen Event-Namen.

**Fehlerverhalten.** Prüfende Hooks scheitern geschlossen: Ein Fehler oder Timeout führt zur Ablehnung. Anreichernde und rendernde Hooks fallen auf das Ergebnis ohne Extension zurück und protokollieren das. Ein Betreiber kann dieses Verhalten nur verschärfen (Monotonie). Jede Hook-Ausführung hat ein Budget von standardmäßig 50 ms Rechenzeit und 32 MiB Speicher. Beides ist je Extension einstellbar, aber nur bis zur Obergrenze aus dem Deployment.

## Extension-Modell: WASM-Sandbox mit Capabilities

Jede Extension ist ein Paket aus einer oder mehreren WebAssembly-Komponenten, einem Manifest und optional Templates und Assets. Sie läuft in wasmtime ohne Zugriff auf Dateisystem, Netzwerk, Uhrzeit mit hoher Auflösung oder Threads. Was sie tun darf, geht nur über Host-Funktionen, die der Kern pro Capability freigibt und bei jedem Aufruf prüft.

**Welten (WIT-Worlds), die eine Extension implementieren kann**

- `bastion:ext/content-element`: neue Inhaltselemente mit Schema, Backend-Formular und Render-Daten.
- `bastion:ext/hook`: Validierungs-, Anreicherungs-, Render- und Routing-Hooks.
- `bastion:ext/middleware`: die Slots `pre-handler`, `post-handler`, `edge-rewrite`.
- `bastion:ext/event-handler`: Reaktion auf Domain-Events.
- `bastion:ext/task`: geplante Aufgaben im Worker.
- `bastion:ext/backend-module`: eigene Backend-Ansichten, deklarativ als Formular- und Listenbeschreibung, die der Kern rendert. Eigenes JavaScript gibt es nicht.

```wit
package bastion:ext@1.0.0;

interface content {
  record content-ref { site: u64, id: u64, kind: string }
  record patch-op { field: string, value: field-value }
  variant field-value { text(string), number(f64), flag(bool), reference(content-ref), rich(rich-text-ast) }

  /// nur verfügbar mit Capability content.read:<kind>
  get: func(ref: content-ref) -> result<content-record, error>;
}

interface hooks {
  use content.{content-record, patch-op};
  variant verdict { accept, reject(string), enrich(list<patch-op>) }
  before-save: func(record: content-record) -> verdict;
}

world hook-extension {
  import content;
  import log;
  export hooks;
}
```

**Manifest (Auszug)**

```toml
[extension]
id = "acme.events"
version = "1.4.0"
worlds = ["content-element", "hook", "event-handler"]

[capabilities]
"content.read" = ["event", "location"]
"content.write" = { types = ["event"], fields = ["slug", "reading_time"] }
"http.outbound" = ["https://api.example-tickets.de"]
"kv" = { namespace = "acme.events", quota = "16MiB" }
"secrets.get" = ["TICKET_API_KEY"]

[limits]
memory = "32MiB"
cpu_ms_per_call = 50
```

**Isolation und Limits**

- Pro Aufruf eine frische Instanz aus dem Pooling-Allocator. Zwischen Anfragen, Benutzern und Sites gibt es keinen gemeinsamen Speicher. Dauerhafter Zustand nur über die `kv`-Capability.
- Speicherlimit pro Instanz; Rechenzeit über Epoch-Unterbrechung bzw. Fuel. Bei Überschreitung wird abgebrochen und ein Sicherheitsereignis geloggt.
- Module liegen als signierte `.wasm`-Komponenten im Image. Beim Pod-Start prüft der Kern Signatur und Hash, wasmtime validiert und kompiliert sie parallel; das Ergebnis liegt nur im Speicher. Vorkompilierte Artefakte (AOT) werden nicht geladen, weil das in wasmtime `unsafe` erfordert (I10, ADR 0005). Der Pod wird erst ready, wenn alle aktivierten Extensions kompiliert sind.
- Ausgehende HTTP-Aufrufe laufen über den Kern: Host-Allowlist, kein Zugriff auf private Netze (SSRF-Schutz gegen 10.0.0.0/8, 169.254.169.254, Cluster-DNS), Timeouts, Größenlimits.
- Optional: Extensions mit wenig Vertrauen laufen im eigenen Pod `bastion-ext-runner` (gVisor oder Kata als RuntimeClass). Selbst ein Ausbruch aus wasmtime führt dann nicht in den Kernprozess.

**Wirksame Rechte (Schutz vor dem Confused-Deputy-Problem).** Im Request-Kontext darf eine Extension nur die Schnittmenge aus ihren Capabilities und den Rechten des aktuellen Benutzers nutzen. Im Hintergrund nutzt sie die Schnittmenge mit einem eigenen Service-Principal. Eine Extension kann einem Redakteur also nie mehr Rechte verschaffen, als er hat.

**Ausgaben.** Extensions liefern kein HTML, sondern einen strukturierten Render-Baum (Elemente, Attribute, Text als WIT-Varianten) oder Daten für ein Template. Der Kern rendert und kodiert. Wo ein HTML-Fragment unvermeidbar ist (z. B. aus einem Embed-Dienst), läuft es durch den Sanitizer mit dem Profil der Site.

**Freigabe.** Ein Administrator gibt die Capabilities pro Site frei, das Backend zeigt sie verständlich an. Fordert ein Update neue Capabilities an, bleibt es inaktiv, bis jemand den Unterschied freigibt.

**Entwicklererfahrung.** Es gibt ein SDK-Crate `bastion-ext-sdk` mit Makros für Hooks und Elemente und eine CLI (`bastion ext new | build | test | sign`). Ein lokales Test-Harness simuliert den Kern mit Fixtures, ein Linter meldet unnötig breite Capabilities. Durch das Component Model sind auch andere Sprachen möglich, u. a. Go und JavaScript. Rust ist aber die Referenzsprache.

## Content-Modell, Seitenbaum und Redaktion

Redakteure arbeiten wie in TYPO3 in einem Seitenbaum pro Site. Seiten enthalten typisierte Inhaltselemente in benannten Slots eines Layouts. Der Unterschied zu TYPO3 liegt unter der Oberfläche: Jeder Inhalt ist durch ein Schema beschrieben, und Rich Text wird als strukturierter Baum (AST) gespeichert, nicht als HTML. Stored XSS über den Editor ist damit konstruktiv ausgeschlossen.

**Bausteine des Modells**

- **Site:** Hostnamen, Sprachen mit Fallback-Kette, Theme, Sicherheitsprofil, Routing-Regeln. Die Konfiguration ist deklarativ (YAML/TOML im Deployment). Im Backend lassen sich nur redaktionelle Teile ändern.
- **Seite:** Knoten im Baum mit Typ (Standard, Ordner, Verweis, externer Link), Slug, SEO-Feldern, Sichtbarkeitszeitraum und Zugriffsbeschränkung.
- **Layout:** stammt aus dem Theme und definiert Slots (vergleichbar mit `colPos` in TYPO3) samt den erlaubten Elementtypen je Slot.
- **Inhaltstyp:** Schema aus Feldern wie `text`, `rich-text`, `link`, `media`, `relation`, `select`, `date` und `repeat` (wiederholbare Gruppen) mit Regeln zu Länge, Muster und Pflicht. Das Schema steuert Formular, Validierung und Templates zugleich.
- **Revision:** Jedes Speichern erzeugt eine unveränderliche Revision. Wiederherstellen und Vergleichen gehen jederzeit.
- **Workspace:** Änderungen entstehen in einem Arbeitsbereich und gehen über Review und Freigabe live, sofort oder zeitgesteuert. Die Vorschau läuft über signierte, kurzlebige Tokens auf einem eigenen Vorschau-Host.

**Rich Text.** Der Editor erzeugt ein Dokumentmodell mit erlaubten Knoten (Absatz, Überschrift, Liste, Zitat, Tabelle, Link, Medienverweis) und Auszeichnungen (fett, kursiv, Code). Links sind entweder interne Referenzen (`page:42`, robust gegen Verschieben) oder externe URLs nach der Schema-Allowlist. Welche Knoten erlaubt sind, ist je Feld konfigurierbar. HTML entsteht erst beim Rendern im Kern.

**Rechte (TYPO3-ähnlich, aber standardmäßig verweigert)**

| Dimension | Beispiel |
| --- | --- |
| Rolle | Redakteur, Chefredaktion, Site-Admin |
| Teilbaum (Mount) | darf nur unterhalb von „/presse“ arbeiten |
| Sprache | nur Englisch und Französisch |
| Inhaltstyp und Feld | darf News bearbeiten, aber nicht das Feld „Freigabe“ |
| Workflow-Stufe | darf einreichen, aber nicht veröffentlichen |
| Site | nur Site „Karriere“ |

**Bedienung für Redakteure**

- Seitenbaum mit Drag-and-drop, Kontextmenü und Suche.
- Seitenmodul mit visueller Vorschau der Slots; Elemente per Drag-and-drop hinzufügen, verschieben, ausblenden.
- Formulare werden aus dem Schema erzeugt, mit Inline-Validierung durch dieselben Regeln wie die Firewall (die Regeln werden zu WASM kompiliert und im Browser ausgeführt). Der Server prüft trotzdem erneut.
- Medienauswahl mit Fokuspunkt, Pflicht-Alt-Text je nach Konfiguration, Link-Browser für interne Ziele.
- Vergleich der Revisionen, Papierkorb mit Wiederherstellung, Hinweise auf Bearbeitungskonflikte.

**Formulare im Frontend** (Kontakt, Bewerbung) sind ein Kernmodul mit festem Schema pro Formular. Die Formular-Engine von TYPO3 war 2026 mehrfach betroffen (u. a. SA-2026-017, -019, -024, -029). Deshalb werden Formular-Uploads hier nie öffentlich abgelegt, sie laufen durch dieselbe Medien-Pipeline und unterliegen einer Aufbewahrungsfrist.

## Template- und Design-System

Ein Design ist ein Theme-Paket aus Templates, Layouts, Assets und Design-Tokens. Es wird wie eine Extension gebaut, geprüft, signiert und ins Image gelegt. Die Template-Sprache ist an Twig bzw. Jinja angelehnt und damit vertraut, kann aber keinen Code ausführen. Logik, die über Bedingungen, Schleifen und Filter hinausgeht, gehört in eine WASM-Extension, die Daten liefert.

**Aufbau eines Theme-Pakets**

```text
theme-corporate/
  theme.toml            # id, Version, Eltern-Theme, Slots, unterstützte Elemente
  layouts/              # Seitenlayouts mit benannten Slots
  elements/             # ein Template pro Inhaltstyp, überschreibbar
  partials/             # wiederverwendbare Bausteine (Header, Teaser, Menü)
  tokens.toml           # Farben, Typografie, Abstände -> CSS Custom Properties
  assets/               # CSS, Schriften, Bilder, optional JS (statisch, gehasht)
```

**Die Template-Sandbox**

- Escaping je Kontext automatisch: HTML-Text, Attribut, URL. JavaScript- und Style-Kontexte sind im Template gesperrt, Inline-Skripte und `on*`-Attribute ebenfalls.
- Einen `raw`-Filter gibt es nicht. Unkodiert ausgegeben wird nur, was als `Html` aus dem Kern kommt (gerenderter Rich Text, geprüfte Fragmente).
- Nur registrierte Filter und Funktionen (Datum, Zahl, Übersetzung, Bildvarianten, Links aus Referenzen), kein Dateizugriff außerhalb des Pakets, keine Netzwerkzugriffe.
- Grenzen für Laufzeit, Rekursion und Ausgabegröße gegen DoS.
- Jeder Datenzugriff im Template meldet automatisch Cache-Tags (siehe Caching).

**Vererbung und Überschreiben.** Themes können von einem Basis-Theme erben und einzelne Templates, Partials oder Tokens überschreiben, ähnlich wie die Fallback-Pfade in TYPO3. Jede Site wählt ihr Theme. Extensions bringen Standard-Templates für ihre Elemente mit, das Theme kann sie überschreiben.

**Assets und Build.** Entwickler dürfen lokal jede Toolchain nutzen, auch npm, Sass oder Tailwind. Ins Paket kommt aber nur das statische Ergebnis. Der Paket-Build prüft:

1. Templates parsen und lintern (keine verbotenen Konstrukte, nur bekannte Slots und Felder).
2. JS und CSS nur als Dateien mit Hash im Namen, Subresource-Integrity-Hashes werden erzeugt.
3. Externe Ressourcen nur aus der Allowlist des Themes; sie werden automatisch in die CSP übernommen.
4. SVGs werden bereinigt (keine Skripte, kein `foreignObject`, keine externen Referenzen).
5. Das Paket wird signiert, inklusive SBOM.

Im Container gibt es weder Node noch einen Paketmanager. Im Entwicklungsmodus lädt der Kern Theme-Dateien bei Änderungen neu, in Produktion nie.

## Validierungs- und Sanitizing-Pipeline (Content Firewall)

Jeder Liefergegenstand passiert eine feste Folge von Stufen im Kern, eingehend wie ausgehend. Nicht umgehbar ist sie, weil sie keine austauschbare Middleware ist. Sie sitzt im einzigen Schreibpfad: Das Repository nimmt nur `Validated<T>` an, und diesen Typ erzeugt nur die Firewall (Invariante I3).

*(Diagramm im Online-Dokument: Content Firewall – 8 Eingangsstufen)*

Patches von Extensions steigen bei Stufe 2 wieder ein. Ein Fehler in irgendeiner Stufe führt zur Ablehnung, nie zum Durchlass.

**Was als Liefergegenstand gilt**

| Richtung | Gegenstand |
| --- | --- |
| Eingang | Formulardaten im Backend und Frontend, API-Payloads, Rich-Text-AST, Uploads, Importe, Patches von Extensions, Antworten externer Dienste an Extensions |
| Paket | Extension- und Theme-Pakete beim Build bzw. Release |
| Ausgang | HTML-Seiten, Fragmente von Extensions, Header, Feeds, Sitemaps, API-Antworten, E-Mails |

**Eingangsstufen**

1. **Transport-Limits:** Größe, Verschachtelungstiefe, Anzahl der Felder und Listeneinträge.
2. **Striktes Parsen:** in feste Typen; unbekannte Felder führen zur Ablehnung, keine polymorphe Deserialisierung.
3. **Normalisierung:** Unicode NFC, Steuerzeichen entfernen, Bidi-Steuerzeichen markieren (Trojan-Source-Schutz), Zeilenenden vereinheitlichen, Leerraum trimmen.
4. **Schema-Validierung:** Länge, Muster, Wertebereich, Pflichtfelder; Referenzen müssen existieren und zur Site gehören.
5. **Semantische Bereinigung:** Rich-Text-AST nur mit erlaubten Knoten und Auszeichnungen; URLs werden geparst und nur mit erlaubten Schemata akzeptiert (`https`, `mailto`, `tel`, interne Referenzen; nie `javascript:` oder `data:`); Warnung bei Homoglyph-Domains (IDN).
6. **Zusatzprüfungen durch Extensions:** Validierungs-Hooks können nur zusätzlich ablehnen.
7. **Rechteprüfung auf Feldebene:** Darf dieser Principal genau diese Felder ändern?
8. **Persistenz:** Revision, Outbox-Event und Audit-Eintrag in einer Transaktion.

Patches aus Anreicherungs-Hooks durchlaufen die Stufen 2 bis 7 erneut. Eine Extension kann so keine ungeprüften Werte einschleusen.

**Ausgangsstufen**

1. **Rendern** mit kontextabhängiger Kodierung (Template-Sandbox).
2. **Prüfung extern gelieferter Fragmente:** HTML von Extensions oder Embeds wird geparst, nach dem Site-Profil bereinigt und neu serialisiert. Das geschieht immer, unabhängig vom Vertrauensgrad.
3. **Sicherheits-Header:** CSP in Delivery hash-basiert (SRI-Hashes aus dem Theme-Build, bleibt beim Caching wirksam), im Backend und in der Vorschau mit Nonce je Antwort und `strict-dynamic` (ADR 0004); immer `object-src 'none'`, `base-uri 'none'`, `frame-ancestors`; im Backend zusätzlich Trusted Types; HSTS, `X-Content-Type-Options: nosniff`, COOP/CORP, Referrer- und Permissions-Policy.
4. **Header-Prüfung:** keine Zeilenumbrüche in Header-Werten, `Location` nur zu erlaubten Zielen (gegen Open Redirect).

**Prüfung von Paketen**

- Signatur und Herkunft (Sigstore/cosign, SLSA-Provenance).
- Manifest gegen das Schema; angeforderte Capabilities werden protokolliert.
- WASM-Validierung: Nur erlaubte Imports (WIT-Welten), keine unbekannten Host-Funktionen, Größenlimit.
- Templates gelintert, Assets geprüft (siehe Template- und Design-System), SBOM gegen bekannte Schwachstellen.

**Profile.** Jede Site hat ein Sanitizer-Profil. Profile können von der Deployment-Basis nur abgeleitet und dabei verschärft werden (Monotonie). Die Firewall selbst ist mit Fuzzing und Property-Tests abgesichert. Ein Differenztest gegen einen etablierten Sanitizer läuft im CI.

## Medien und Dateiverarbeitung

Uploads sind der häufigste Weg von Daten zu Code-Ausführung oder XSS. Deshalb wird jede Datei als feindlich behandelt, in einem isolierten Pod neu kodiert und von einer eigenen, cookielosen Origin ausgeliefert. Eine Datei, die nicht neu kodiert oder streng geprüft werden kann, wird abgelehnt.

**Ablauf**

1. **Annahme:** Backend bzw. Formular streamt in den Quarantäne-Bucket, mit Größenlimit je Feld und zufälligem Objektschlüssel.
2. **Typbestimmung:** per Magic Bytes, nie über Dateiendung oder Client-MIME. Weicht der Typ ab oder ist er nicht in der Allowlist des Felds (leer heißt nichts erlaubt), wird abgelehnt.
3. **Neukodierung in `bastion-media`:** Bilder werden dekodiert und als WebP, AVIF oder JPEG neu kodiert. Metadaten (EXIF, GPS) werden entfernt, Polyglot-Dateien verlieren ihren Ballast. Grenzen für Pixelzahl und Dekodierzeit schützen vor Dekompressionsbomben.
4. **SVG:** wahlweise rastern oder streng bereinigen durch Neu-Serialisierung über einen SVG-Parser (keine Skripte, Event-Attribute, `foreignObject` oder externen Referenzen).
5. **Dokumente (PDF, Office):** nur, wenn das Feld es erlaubt, optional mit Virenscan; Auslieferung immer als Download.
6. **Freigabe:** Kopie in den freigegebenen Bucket unter einem inhaltsadressierten Schlüssel (SHA-256), Event `media.accepted`, Varianten nach Bedarf.

HTML, XHTML, JavaScript und ausführbare Dateien sind nie erlaubt, auch nicht per Konfiguration.

**Auslieferung**

- Eigene Origin für Medien (z. B. `media.example.de`): keine Cookies, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox; default-src 'none'`, CORP.
- Dokumente mit `Content-Disposition: attachment`.
- Geschützte Dateien (Intranet, Formular-Uploads) nur über signierte, kurzlebige URLs; die Pfade sind nicht erratbar.
- Die Bildvarianten (Größen, Ausschnitte nach Fokuspunkt) sind vorab definiert. Beliebige Größen über URL-Parameter gibt es nicht, das verhindert DoS und Cache-Flooding.

**Isolation des Media-Pods:** kein Netzwerk außer zum Objektspeicher, nur lesbares Dateisystem, `emptyDir` mit Größenlimit, strenges seccomp-Profil, ein Auftrag pro Prozess. Ein Fehler in einem Bild-Decoder trifft damit nur einen Wegwerf-Container ohne Zugriff auf Daten oder Secrets.

## Caching-Architektur

Das Caching übernimmt das Stärkste an TYPO3, die Invalidierung über Cache-Tags, und automatisiert sie: Der Kern erfasst beim Rendern selbst, welche Entitäten gelesen wurden. Entwickler müssen keine Tags von Hand pflegen. Vergessene Tags, eine typische Quelle veralteter Seiten, gibt es damit nicht.

| Ebene | Inhalt | Speicher | Invalidierung |
| --- | --- | --- | --- |
| L0 HTTP/CDN (optional) | ganze Antworten öffentlicher Seiten | Varnish oder CDN mit Surrogate-Keys | Purge per Tag beim Veröffentlichen über einen Adapter im Worker (ADR 0004) |
| L1 Page-Cache | gerenderte Seiten je Site, Sprache, Pfad und Variante | Valkey bzw. Redis (gemeinsam für alle Pods); lokal im Prozess erst, wenn Messungen es verlangen (ADR 0003) | Tags, zeitgesteuert |
| L2 Fragment-Cache | Inhaltselemente, Menüs, Teaser-Listen | wie L1 | Tags; personalisierte Lücken werden pro Anfrage gerendert |
| L3 Laufzeit | kompilierte Templates, Routing-Tabellen, Schemas, beim Start kompilierte WASM-Komponenten | lokal im Prozess (`moka`) | bei Deployment oder Konfigurationsänderung |

Die Ebenen L1 und L2 liegen in Valkey bzw. Redis. Ein Cache-Backend `InProcess` dient für Tests und Einzelhost-Betrieb.

**Automatische Abhängigkeiten.** Jeder Repository-Zugriff während des Renderns registriert Tags im Render-Kontext: `page:42`, `content:1337`, `menu:main@site3`, `media:ab12…`, `type:news@site3` (für Listen). Auch Extensions, die über Host-Funktionen lesen, erzeugen Tags, ohne es zu wissen. Jedes Fragment speichert seine Tags, die Seite die Vereinigung daraus.

**Ablauf der Invalidierung.** Beim Veröffentlichen schreibt der Kern ein Outbox-Event. Der Worker löst es zu Tags auf, löscht L1 und L2 in Valkey, benachrichtigt alle Pods per Pub/Sub (lokale Caches) und purgt L0 per Surrogate-Key. Das Event trägt die Commit-LSN: Delivery rendert eine invalidierte Seite erst neu, wenn die gelesene Replika diese LSN erreicht hat. So gelangt kein veralteter Stand von einer nachlaufenden Replika in den Cache (ADR 0003). Zeitgesteuerte Inhalte setzen die Lebensdauer einer Seite auf den nächsten Zeitpunkt, an dem sich auf ihr etwas ändert.

**Schutz und Sicherheit**

- **Cache-Schlüssel:** nur aus normalisierten Bestandteilen (Site, Sprache, kanonischer Pfad, Parameter aus der Allowlist der Route, Variantengruppe). Unbekannte Parameter führen zu einer Weiterleitung auf die kanonische URL, so bleibt kein Raum für Cache-Flooding wie bei CVE-2026-125162.
- **Cache Poisoning:** Header, die nicht im Schlüssel stehen (z. B. `X-Forwarded-Host`), werden an der Grenze entfernt bzw. nur von vertrauenswürdigen Proxys angenommen.
- **Nie gecacht:** Antworten mit `Set-Cookie`, mit Authentifizierung, Vorschau und Backend.
- **Stampede-Schutz:** Request-Coalescing (Single-Flight) und `stale-while-revalidate`.
- **Trennung:** Namensräume je Site und Workspace.

**Statischer Export (optional).** Für höchsten Schutzbedarf rendert der Worker ganze Sites als statische Dateien in einen Bucket. Öffentlich ist dann nur noch ein Webserver bzw. CDN, und das CMS selbst bleibt intern. Der Export nutzt dieselben Tags und aktualisiert nur betroffene Seiten.

## Hochverfügbarkeit: Replicas, Caches und Sessions

Jede Replica kann jede Anfrage bedienen, ohne Sticky Sessions und ohne lokalen Zustand, der nicht verloren gehen darf. Was überleben muss, liegt in PostgreSQL. Valkey übernimmt die Rolle, die Redis heute bei TYPO3 spielt, ist aber nie Quelle der Wahrheit: Fällt Valkey aus, wird das System langsamer, aber nicht falsch.

| Zustand | Quelle der Wahrheit | Beschleunigung | Konsistenz über Replicas |
| --- | --- | --- | --- |
| Backend-Sessions | PostgreSQL (Hash der Session-ID) | lokaler Cache je Pod, max. 5 s | Widerruf sofort per Broadcast; im schlechtesten Fall nach 5 s wirksam |
| CSRF-Tokens | an die Session gebunden | – | über die Session automatisch |
| Signierte Tokens (Vorschau, geschützte Medien-URLs) | Schlüsselring aus einem Kubernetes-Secret | – | Alle Pods haben dieselben Schlüssel; Rotation über Key-ID, alter Schlüssel bleibt eine Übergangszeit gültig |
| Page- und Fragment-Cache | keine (jederzeit neu berechenbar) | L1 im Prozess, L2 in Valkey | Tag-Invalidierung mit Sequenznummern (siehe unten) |
| Invalidierungs-Log | PostgreSQL-Tabelle mit fortlaufender Sequenz | Pub/Sub-Broadcast | Lücken werden erkannt und nachgeholt |
| Login-Sperren, Fehlversuche | PostgreSQL | – | Gilt sofort für alle Pods |
| Request-Rate-Limits | Edge (primär) | Zähler in Valkey (näherungsweise) | Fällt Valkey aus, greift die Edge allein |
| Hintergrundjobs, Outbox | PostgreSQL (`FOR UPDATE SKIP LOCKED`) | – | Mehrere Worker parallel, jedes Event genau einmal in Bearbeitung |
| Einzelaufgaben (z. B. Sitemap-Lauf) | Kubernetes-Lease bzw. Advisory Lock in PostgreSQL | – | Genau ein aktiver Ausführer |
| Uploads | Objektspeicher (Multipart) | – | Jeder Pod kann annehmen |
| Gleichzeitiges Bearbeiten | Revisionsnummer (optimistisches Locking) | Präsenzanzeige über Pub/Sub | Konflikte werden beim Speichern erkannt, nie still überschrieben |

**Cache-Invalidierung über Replicas, ohne verpasste Nachrichten.** Pub/Sub (Valkey wie PostgreSQL `LISTEN/NOTIFY`) ist „fire and forget“: Ein Pod, der kurz die Verbindung verliert, verpasst Invalidierungen und liefert dann veraltete Inhalte aus. Das ist ein häufiger Fehler in Redis-basierten Setups. Deshalb:

1. Jede Invalidierung bekommt in PostgreSQL eine fortlaufende Sequenznummer, in derselben Transaktion wie die Veröffentlichung.
2. Der Broadcast trägt diese Nummer. Jeder Pod merkt sich die zuletzt angewendete.
3. Erkennt ein Pod eine Lücke (nach Reconnect, oder bei einer Prüfung alle paar Sekunden), holt er die fehlenden Einträge aus der Tabelle. Ist die Lücke zu groß, leert er seinen L1-Cache.
4. Als Sicherheitsnetz haben L1-Einträge eine kurze Lebensdauer (z. B. 60 s).

**Cache-Stampede über Pods hinweg:** Für teure Seiten setzt der erste Pod eine kurze Sperre in Valkey (`SET … NX PX`). Die anderen liefern so lange die abgelaufene Version (`stale-while-revalidate`) oder warten kurz. Ohne Valkey gilt dasselbe nur je Pod.

**Betrieb der Datendienste**

- PostgreSQL mit CloudNativePG: ein Primary und zwei Replikas über Zonen verteilt, synchrone Replikation mit Quorum (kein Datenverlust beim Failover), automatischer Failover in Sekunden. Die Anwendung verbindet sich über den `rw`-Service und baut Verbindungen bei Fehlern neu auf. Delivery liest von Replikas; eine kleine Verzögerung ist bei veröffentlichten Inhalten unkritisch.
- Valkey mit Sentinel (3 Knoten) oder als Cluster über einen Operator, TLS und ACL je Binary. Eine Persistenz ist nicht nötig, weil dort nur Caches liegen. Das ist einfacher als bei TYPO3, wo Sessions in Redis eine Persistenz erfordern.
- Kubernetes: Delivery mindestens 3, Backend mindestens 2 Replicas; PodDisruptionBudgets, `topologySpreadConstraints` über Zonen, `preStop`-Pause, damit Endpunkte vor dem Beenden aus dem Load-Balancing verschwinden.

**Verhalten bei Ausfällen**

| Ausfall | Folge |
| --- | --- |
| Ein Pod | Andere Replicas übernehmen, Sessions bleiben gültig, keine Neuanmeldung |
| Valkey | Delivery rendert direkt (nur Laufzeit-Caches im Prozess), höhere Datenbanklast, Rate-Limits allein an der Edge; keine falschen Inhalte, kein Logout |
| PostgreSQL-Primary (Failover) | Schreiben pausiert wenige Sekunden; Delivery liefert weiter aus Cache und Replikas |
| Eine ganze Zone | Workloads und Datenbank-Replikas in den anderen Zonen übernehmen |

## Authentifizierung, Autorisierung und Sessions

Ins Backend kommt man nur mit starker Authentifizierung: OIDC über einen externen Identity Provider oder lokale Konten mit Passkey bzw. WebAuthn. Ein reines Passwort reicht für keine Backend-Rolle. Jede Aktion wird zur Laufzeit gegen eine Policy geprüft, die standardmäßig alles verweigert.

**Authentifizierung**

- **MFA ist im Backend Pflicht, ohne Ausnahme.** Es gibt keine Konfiguration, die sie abschaltet, auch nicht für Admins oder API-nahe Konten (Invariante: Backend-Zugang nur mit mindestens zwei Faktoren oder einem phishing-resistenten Faktor).
- **Lokale Konten:** Passkey bzw. WebAuthn ist der Standard und gilt allein schon als phishing-resistent. Alternativ Passwort (Argon2id, Prüfung gegen geleakte Passwörter offline über einen Bloom-Filter) plus TOTP oder Security-Key. SMS und E-Mail-Codes sind als zweiter Faktor nicht zugelassen. Beim Einrichten werden Wiederherstellungscodes erzeugt (nur als Hash gespeichert). Ein MFA-Reset durch einen Admin erfordert das Vier-Augen-Prinzip und wird im Audit vermerkt.
- **OIDC im Backend:** Der Kern prüft die Claims `amr`/`acr` im ID-Token. Belegt der Identity Provider keine MFA, verlangt BastionCMS zusätzlich einen eigenen zweiten Faktor (Passkey oder TOTP). Ein falsch konfigurierter IdP kann die MFA-Pflicht damit nicht aushebeln.
- **Erstes Admin-Konto:** wird per CLI angelegt und muss beim ersten Login einen Passkey oder TOTP einrichten, sonst gibt es keinen Zugriff.
- Step-up-Authentifizierung für sensible Vorgänge (Rollen ändern, Extension-Capabilities freigeben, Site-Einstellungen, Export personenbezogener Daten).
- Rate-Limits und schrittweise Verzögerung bei Fehlversuchen je Konto und IP; Ereignisse gehen an das SIEM. Benutzer werden per E-Mail über neue Geräte, geänderte Faktoren und gesperrte Konten informiert.

**Ein OIDC-Modul für Backend und Frontend.** OIDC ist ein Kernmodul und kein Extension-Thema, weil Fehler dort direkt zu Kontouübernahmen führen. Konfiguriert wird deklarativ pro Site und pro Realm (Backend oder Frontend):

```toml
[[auth.oidc]]
realm = "backend"
issuer = "https://login.example.de/realms/intern"
client_id = "bastioncms-backend"
client_secret_file = "/run/secrets/oidc-backend"
require_mfa_claim = true          # sonst eigener zweiter Faktor
role_mapping = { "cms-admins" = "site-admin", "redaktion" = "editor" }
```

- Nur Authorization Code Flow mit PKCE, `state` und `nonce`; Redirect-URIs exakt aus einer Allowlist, keine Platzhalter.
- Backend-for-Frontend-Muster: Tokens bleiben auf dem Server, der Browser erhält nur das Session-Cookie. Kein Access-Token im JavaScript oder im Local Storage.
- Signaturprüfung gegen JWKS mit Cache und Schlüsselrotation; feste Algorithmen-Liste (kein `none`, keine Algorithmus-Verwechslung).
- Back-Channel-Logout: Sperrt der IdP ein Konto, endet die Session in BastionCMS sofort.
- SAML wird nicht im Kern implementiert (XML-Signaturen sind eine bekannte Fehlerquelle). Wer SAML braucht, setzt einen IdP als Vermittler davor (z. B. Keycloak).

**Frontend-Login als fertiges, optionales Modul.** Für Mitgliederbereiche oder Intranets wird es pro Site aktiviert, ohne eigenen Code:

- eigener Realm, eigenes Cookie (`__Host-bastion_fe`), nie Backend-Rechte; Frontend-Gruppen steuern Sichtbarkeit von Seiten und Elementen;
- Anmeldeverfahren wählbar: Passkey, OIDC (z. B. Unternehmens-IdP oder Bürgerkonto), Passwort mit optionaler oder erzwungener MFA, Magic Link per E-Mail;
- Registrierung, Passwort-Reset, Einwilligungen und Konto-Löschung als fertige Abläufe mit Templates, die das Theme gestalten kann;
- Seiten mit Login-Pflicht werden nie im gemeinsamen Cache abgelegt; personalisierte Teile laufen über die Fragment-Lücken.

**Sessions**

- Opake Zufalls-IDs mit 256 Bit, nur der Hash wird in PostgreSQL gespeichert. Keine JWTs als Session, damit Sessions sofort widerrufbar sind.
- Cookie `__Host-bastion_be`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`.
- Inaktivitäts-Timeout (z. B. 30 Minuten) und absoluter Timeout (z. B. 10 Stunden), neue Session-ID nach Login und nach Rechteänderung.
- Backend unter eigenem Hostnamen; empfohlen ist ein interner Ingress oder Zero-Trust-Zugang, sodass das Backend aus dem Internet gar nicht erreichbar ist.

**Autorisierung**

- Policy-Modell aus RBAC und ABAC: Rolle, Teilbaum, Site, Sprache, Inhaltstyp, Feld, Workflow-Stufe (siehe Content-Modell).
- Die Policies sind deklarativ, versioniert und getestet. Jede Policy-Änderung läuft durch eine Testsuite mit Erwartungsfällen („Redakteur Presse darf Seite unter /karriere nicht verschieben“).
- Die Policy-Engine erzeugt `Authorized<P>`-Tokens (siehe Rust-Kern). Kandidat ist Cedar, weil die Sprache in Rust geschrieben und formal analysierbar ist.
- API-Tokens für Automatisierung: eng gefasst, mit Ablaufdatum, nur als Hash gespeichert, an eine Site gebunden.
- Extension-Principals: eigene Identität, wirksame Rechte immer als Schnittmenge (siehe Extension-Modell).
- Vier-Augen-Prinzip optional pro Site für das Veröffentlichen und für Rechteänderungen.

## Weitere Sicherheitsfunktionen und Priorisierung

Die Architektur deckt die großen Angriffsklassen bereits ab. Die folgenden Funktionen schließen Betriebs- und Datenschutzlücken. Sie sind nach Nutzen pro Aufwand sortiert: Version 1 bekommt nur, was viel bringt und wenig neue Angriffsfläche erzeugt. Jede Sicherheitsfunktion ist selbst Code, der Fehler haben kann.

| Funktion | Nutzen | Version |
| --- | --- | --- |
| Sicherheits-Cockpit im Backend: Version und bekannte Advisories, Header- und TLS-Prüfung, Extensions mit breiten Capabilities, verwaiste Konten, letzte Sicherheitsereignisse | Betreiber sehen Probleme, bevor Angreifer sie finden | 1.0 |
| Signierter Advisory-Feed: BastionCMS prüft einen signierten Feed und warnt Admins vor betroffenen Versionen (ohne Selbst-Update) | Schließt die Lücke „niemand hat es mitbekommen“ | 1.0 |
| CSP- und Trusted-Types-Reports (`report-to`) an Watchtower | Zeigt XSS-Versuche und kaputte Themes im Betrieb | 1.0 |
| Verschlüsselung sensibler Felder (Formulareingänge, Frontend-Profile) mit Envelope-Encryption, Schlüssel in Vault bzw. KMS oder als Secret | Ein Datenbank-Dump allein gibt keine Klardaten preis | 1.0 |
| Aufbewahrungsfristen und automatisches Löschen für Formulardaten und Logs; Crypto-Shredding für DSGVO-Löschungen | Weniger gespeicherte Daten heißt weniger Schaden bei einem Leck | 1.0 |
| Datensparsame Voreinstellungen: keine Tracking-Cookies, IP-Adressen in Logs gekürzt, keine externen Ressourcen ohne Freigabe | Datenschutz ab Werk, weniger Abhängigkeiten von Dritten | 1.0 |
| Spam- und Bot-Schutz für Formulare ohne Drittanbieter (Proof-of-Work, Honeypot-Feld, Rate-Limit) | Schutz ohne Datenabfluss an Captcha-Dienste | 1.0 |
| Signierte ausgehende Webhooks (HMAC mit Zeitstempel) | Empfänger können Herkunft prüfen, keine Replays | 1.0 |
| Zeitlich begrenzte Admin-Rechte (Just-in-time, z. B. für 2 Stunden nach Freigabe) und Break-glass-Konto mit Alarm | Weniger dauerhafte Hochrechte-Konten | nach 1.0 |
| An das Gerät gebundene Sessions (Device Bound Session Credentials), sobald die Browser-Unterstützung breit genug ist | Gestohlene Session-Cookies werden wertlos | nach 1.0 |
| Erkennung auffälliger Anmeldungen (neues Land, unmögliche Reise) mit Step-up | Frühe Erkennung übernommener Konten | nach 1.0 |
| Konfigurationsprofile für BSI-Grundschutz bzw. höheren Schutzbedarf (z. B. Backend nur intern, statischer Export erzwungen) | Schneller Nachweis für Behörden und KRITIS | nach 1.0 |
| VEX-Dokumente zu jeder SBOM (welche gemeldeten Schwachstellen tatsächlich ausnutzbar sind) | Weniger Fehlalarme bei Kunden-Scans | nach 1.0 |

**Regulatorik: Cyber Resilience Act.** Seit dem 11.09.2026 müssen Hersteller von Produkten mit digitalen Elementen aktiv ausgenutzte Schwachstellen und schwere Vorfälle melden, die volle Anwendung folgt am 11.12.2027. Nicht monetarisierte freie Software fällt nicht darunter, für Open-Source-Stewards gelten ab 11.12.2027 eingeschränkte Meldepflichten ([Travers Smith](https://www.traverssmith.com/knowledge/knowledge-container/the-eu-cyber-resilience-acts-vulnerability-and-incident-reporting-requirements-are-now-live/), [TechTarget](https://www.techtarget.com/cybersecurity/feature/EU-Cyber-Resilience-Act-reporting-What-CISOs-need-to-know?amp=1)). Wird BastionCMS kommerziell angeboten (Support, Hosting, Enterprise-Edition), gilt der Anbieter als Hersteller. Der Prozess für Sicherheitslücken, SBOM und die Patch-Ziele dieses Konzepts sind darauf bereits ausgelegt. BastionCMS ist Open Source unter Apache-2.0 OR MIT (ADR 0008); die Rollenfrage (Hersteller oder Steward) hängt an der noch offenen Entscheidung über den Träger.

## Datenhaltung in PostgreSQL

PostgreSQL ist die einzige Quelle der Wahrheit für Inhalte, Revisionen, Sessions, Outbox und Audit. Jedes Binary meldet sich mit einer eigenen Datenbankrolle an, die nur das darf, was es braucht. Row-Level-Security trennt Sites und Veröffentlichungsstand als zweite Verteidigungslinie unter der Policy-Engine.

| Rolle | Rechte | Genutzt von |
| --- | --- | --- |
| `bastion_delivery` | nur `SELECT` auf Sichten mit veröffentlichten Inhalten | Delivery |
| `bastion_backend` | Lesen und Schreiben auf Inhalte, Workspaces, Sessions; nur `INSERT` auf Audit | Backend |
| `bastion_worker` | Outbox lesen und quittieren, Veröffentlichungs-Tabellen schreiben, Suchindex | Worker |
| `bastion_setup` | Sites mit Wurzelseite anlegen und auditieren; besitzt keine Tabellen, umgeht RLS nicht (ADR 0011) | CLI (Mason, `create-site`) |
| `bastion_migrate` | DDL, sonst nichts | Migrations-Job |

**Schema-Prinzipien**

- Revisionen werden nur angefügt; die Live-Version ist ein Zeiger auf eine Revision.
- Bei der Audit-Tabelle sind `UPDATE` und `DELETE` für alle Anwendungsrollen entzogen. Jeder Eintrag enthält den Hash des vorherigen (Hash-Kette), regelmäßig wird nach außen exportiert.
- Die Outbox liegt in derselben Transaktion wie die fachliche Änderung (Transactional Outbox).
- Extension-Daten werden nicht per SQL angelegt, sondern über die `kv`-Capability: JSONB mit Namensraum, Quota und Schema-Prüfung.
- Rich-Text-AST und flexible Felder als JSONB mit Prüf-Constraints; Felder für Abfragen als echte Spalten bzw. generierte Spalten.

**Betrieb**

- CloudNativePG-Operator: Primary plus Replikas, WAL-Archiv und Basis-Backups verschlüsselt im Objektspeicher, Point-in-Time-Recovery.
- TLS mit Prüfung des Zertifikats, `scram-sha-256`, rotierte Zugangsdaten (Operator bzw. Vault).
- Delivery liest optional von Replikas.
- Migrationen mit `sqlx migrate` als Kubernetes-Job vor dem Rollout, im Expand-Contract-Muster: Alte und neue Version laufen während des Rollouts gegen dasselbe Schema.
- Suche zunächst über die PostgreSQL-Volltextsuche; bei Bedarf ein vom Worker gebauter Tantivy-Index.

## Betriebsprofile: vom Einzelserver bis zum Cluster

BastionCMS ist ein CMS, keine Plattform. Kubernetes ist ein unterstütztes Betriebsmodell, aber keine Voraussetzung. Die Sicherheitsmechanismen (WASM-Sandbox, Content Firewall, Policy, kein Web-Installer, signierte und unveränderliche Binaries) stecken im Code und gelten in jedem Profil gleich. Was sich zwischen den Profilen unterscheidet, sind Ausfallsicherheit, Skalierung und die zusätzliche Isolation durch die Laufzeitumgebung.

|  | Profil S: Einzelserver | Profil M: kleiner Verbund | Profil L: Kubernetes |
| --- | --- | --- | --- |
| Typischer Einsatz | kleine bis mittlere Sites, Vereine, Projekte | Unternehmenssites mit Anspruch auf Verfügbarkeit ohne Cluster | große Sites, viele Sites, Agenturen, höchste Verfügbarkeit |
| Mindestvoraussetzung | ein Linux-Server, PostgreSQL, Reverse Proxy | zwei oder mehr Server, PostgreSQL mit Replikation, Load Balancer | bestehender Kubernetes-Cluster |
| Edge | Caddy oder Traefik auf dem Host | Load Balancer plus Caddy bzw. Traefik je Knoten | Gateway-API-Implementierung (siehe Protokollebene) |
| Delivery, Backend, Worker | drei systemd-Dienste oder Container (Podman bzw. Compose) | wie S, auf jedem Knoten; Worker auf allen Knoten parallel | getrennte Deployments |
| Media-Verarbeitung | eigener systemd-Dienst mit `PrivateNetwork=yes` | wie S | isolierter Pod |
| Datenbank | lokales PostgreSQL | PostgreSQL mit Streaming-Replikation und automatischem Failover (z. B. Patroni) | CloudNativePG |
| Medienablage | lokales Verzeichnis außerhalb des Web-Roots | S3-kompatibel (z. B. Garage oder MinIO) bzw. extern | S3-kompatibel |
| Cache | im Prozess, optional Valkey bzw. Redis | Valkey bzw. Redis | Valkey bzw. Redis (Referenz) |
| Invalidierung und Sperren | PostgreSQL `LISTEN/NOTIFY` und Advisory Locks | wie S | wie S, optional Pub/Sub über Valkey |
| Netzwerk-Isolation | nftables und systemd | nftables, privates Netz zwischen den Knoten | NetworkPolicies |
| Updates | Binary bzw. Image tauschen, Neustart (Sekunden) | Knoten nacheinander, ohne Unterbrechung | Rolling Update bzw. Canary |
| Ausfallsicherheit | keine (Backups und Wiederherstellung) | Ausfall eines Knotens wird überbrückt | Ausfall von Pods, Knoten und Zonen |

**Härtung ohne Kubernetes.** systemd bringt einen großen Teil der Pod-Härtung mit, das Projekt liefert fertige Unit-Dateien: `ProtectSystem=strict`, `ReadOnlyPaths`, `NoNewPrivileges=yes`, `DynamicUser=yes`, `CapabilityBoundingSet=` (leer), `SystemCallFilter=@system-service`, `RestrictAddressFamilies`, und für den Media-Dienst zusätzlich `PrivateNetwork=yes`. Der Installer ist ein Paket (deb/rpm) oder ein signiertes Container-Image. Die Einrichtung läuft per CLI, nie über den Browser.

**Folgen für den Kern.** Damit dasselbe Binary in allen Profilen läuft, haben drei Bereiche austauschbare Backends, gewählt beim Start per Konfiguration:

- **Ablage:** S3-kompatibel oder lokales Dateisystem, beide inhaltsadressiert und mit getrennter Quarantäne.
- **Cache:** Valkey bzw. Redis in der Referenzumgebung (Kubernetes und lokale Entwicklung); `InProcess` für Tests und Einzelhost.
- **Koordination:** PostgreSQL für Invalidierungs-Log, Sperren und Einzelaufgaben. Valkey beschleunigt, ist aber nie Quelle der Wahrheit.

**Priorität der Profile** (ADR 0006): Profil L ist die Referenz und wird zuerst umgesetzt, lokal auf k3d bzw. kind mit demselben Helm-Chart und für den schnellen Zyklus mit Compose. Die Profile S und M bleiben möglich, werden aber nachrangig ausgearbeitet.

Die Konfiguration ist in allen Profilen dieselbe typisierte Datei. Ein Wechsel von S nach L ist ein Umzug der Daten (PostgreSQL-Dump bzw. Replikation, Medien kopieren), kein Umbau.

**Castellan: optionaler Operator für große Umgebungen.** Für Profil L genügt ein Helm-Chart. Wer sehr viele Sites oder Installationen betreibt (Agenturen, Hoster, Konzerne mit Dutzenden Auftritten), bekommt mit Castellan einen optionalen Kubernetes-Operator. Er ist ein eigenes Projekt neben dem CMS, kein Teil davon, und läuft in einem bestehenden Cluster. Er verwaltet Installationen, Sites und Extension-Freigaben als Kubernetes-Ressourcen (`BastionInstance`, `Site`, `ExtensionGrant`) und automatisiert Updates, Backups und das Rotieren von Zugangsdaten. Damit liegen auch Capability-Freigaben versioniert und im Review in Git. Der Castellan kommt erst, wenn der Kern stabil ist.

## Betrieb in Kubernetes (Profil L)

Alle Pods sind zustandslos und unveränderlich und kommen aus einem signierten Image pro Release. Kein Pod braucht ein beschreibbares gemeinsames Volume. Damit entfallen die typischen Probleme klassischer PHP-CMS im Cluster, die bei TYPO3 in der Praxis besonders sichtbar sind.

| Typisches Problem klassischer PHP-CMS im Cluster | Lösung in diesem Konzept |
| --- | --- |
| Beschreibbare Verzeichnisse (`var/`, `typo3temp/`, `fileadmin/`, `wp-content/uploads`) brauchen ReadWriteMany-Volumes | Medien im Objektspeicher, Caches in Valkey bzw. im Prozess, Root-Dateisystem nur lesbar, `/tmp` als `emptyDir` mit Limit |
| Caches im Dateisystem laufen zwischen Pods auseinander | Gemeinsamer Cache plus Invalidierung per Pub/Sub an alle Pods |
| Install Tool bzw. Web-Installer im laufenden System | Einrichtung und Migration nur per CLI als Kubernetes-Job |
| Scheduler per Cron im Webcontainer | Worker-Deployment und Kubernetes-CronJobs, Leader-Election für Einzelaufgaben |
| Konfiguration als ausführbarer Code (`settings.php`, `wp-config.php`) | Typisierte Konfiguration aus ConfigMap, Umgebungsvariablen und Secret-Dateien, beim Start validiert; bei Fehlern startet der Pod nicht |
| Sessions im Dateisystem | Sessions in PostgreSQL |
| Extensions und Updates per Backend oder Composer zur Laufzeit | Alles im Image-Build, Update per Rollout |

**Workloads**

| Workload | Art | Skalierung | Netzwerk (Egress) |
| --- | --- | --- | --- |
| `delivery` | Deployment, HPA, PodDisruptionBudget | nach CPU bzw. Anfragen | PostgreSQL (lesend), Valkey |
| `backend` | Deployment, mindestens 2 Replikas | gering | PostgreSQL, Valkey, Objektspeicher, Identity Provider |
| `worker` | Deployment, KEDA | nach Länge der Outbox | PostgreSQL, Valkey, Objektspeicher, CDN-Purge, Allowlist der Extensions |
| `media` | Job pro Auftrag bzw. kleiner Pool | nach Warteschlange | nur Objektspeicher |
| `ext-runner` (optional) | Deployment mit RuntimeClass gVisor oder Kata | nach Last | nur Kern-API |
| `migrate` | Job (Helm-Hook bzw. Argo-Sync-Wave) | einmalig | PostgreSQL |

**Härtung jedes Pods**

- Pod Security Admission auf `restricted`: `runAsNonRoot`, UID 65532, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, alle Linux-Capabilities entfernt, seccomp `RuntimeDefault` (Media: eigenes Profil).
- Image aus `scratch` bzw. distroless mit statisch gelinktem Binary: keine Shell, kein Paketmanager, sehr wenige Dateien.
- `automountServiceAccountToken: false`; nur der Worker hat, falls nötig, eng begrenzte RBAC-Rechte.
- NetworkPolicies standardmäßig auf Verweigern, Egress nur wie in der Tabelle oben, kein Zugriff auf den Metadatendienst der Cloud.
- Admission-Kontrolle (Kyverno oder Sigstore Policy Controller): nur signierte Images mit Provenance aus der eigenen Pipeline.
- Secrets über External Secrets bzw. Vault als Dateien gemountet, rotierbar ohne Neustart.

**Lebenszyklus:** Startup-, Readiness- und Liveness-Probes getrennt (Readiness prüft Datenbank und vorgeladene Templates). Bei `SIGTERM` werden laufende Anfragen sauber beendet. Updates laufen als Rolling Update oder Canary (z. B. mit Argo Rollouts), dank Expand-Contract-Migrationen ohne Ausfallzeit.

**Auslieferung:** Helm-Chart als Referenz, GitOps mit Argo CD oder Flux. Für sehr große Umgebungen gibt es optional den Operator Castellan (siehe Betriebsprofile).

## Lieferkette, Build und Release

Die Lieferkette ist eine eigene Angriffsfläche, wie die npm- und Composer-Vorfälle zeigen. Ziel ist SLSA Level 3: hermetische Builds, signierte Provenance, reproduzierbare Images. Zur Laufzeit gibt es keine Abhängigkeit, die nicht beim Build geprüft wurde.

**Rust-Abhängigkeiten**

- Wenige Abhängigkeiten als Ziel; jede neue Abhängigkeit braucht ein Review.
- `cargo-deny` prüft Lizenzen, RustSec-Advisories, doppelte Versionen und erlaubte Quellen. `cargo-vet` hält Audit-Nachweise fest, auch von vertrauenswürdigen Organisationen übernommene.
- Gepinnte `Cargo.lock`, Quellen per `cargo vendor` im Build; `cargo-auditable` bettet die Abhängigkeitsliste ins Binary ein.

**JavaScript im Backend:** keine npm-Kette im Produkt. Die wenigen Bibliotheken (z. B. für Drag-and-drop oder den Editor, falls nicht in Rust/WASM) liegen mit geprüftem Hash im Repository und werden bei Updates vollständig gesichtet. Ausgeliefert werden sie mit Subresource Integrity und unter Trusted Types.

**Build und Signatur**

1. Hermetischer CI-Build auf kurzlebigen Runnern, ohne Netzwerk nach dem Vendoring.
2. Reproduzierbares Image (z. B. `ko`, `apko` oder ein mehrstufiger Build mit fixierten Basis-Digests).
3. SBOM (CycloneDX) und SLSA-Provenance als Attestierung, Signatur mit cosign (keyless mit OIDC oder per Schlüssel im HSM).
4. Prüfung bei der Admission im Cluster (siehe Kubernetes).

**Extension- und Theme-Registry:** Herausgeber werden verifiziert, Pakete signiert, automatische Prüfungen (WASM-Imports, Capabilities, SBOM, Linter). Bei jedem Update wird der Unterschied der Capabilities geprüft. Organisationen können eine eigene Registry mit eigener Freigabe betreiben.

**Qualitätssicherung für die Sicherheit**

- Fuzzing aller Parser im CI (Kurzläufe) und kontinuierlich (z. B. OSS-Fuzz, sobald das Projekt Open Source ist).
- Property-Tests für Firewall und Policy, Testsuite für die Policies mit Erwartungsfällen.
- DAST (z. B. OWASP ZAP) gegen eine Testumgebung bei jedem Release-Kandidaten.
- Bedrohungsmodell-Review für jedes Feature, das eine Vertrauensgrenze berührt.
- Externer Pentest und Code-Audit vor 1.0 und danach jährlich.

**Prozess für Sicherheitslücken:** `security.txt`, koordinierte Offenlegung mit fester Frist, Advisories mit CVE (später als eigene CNA), Bug-Bounty. LTS-Versionen mit definierter Laufzeit für Sicherheitsupdates. Das Image-Modell erleichtert Updates: Renovate öffnet Pull Requests, Rollouts laufen automatisiert, auf Wunsch zuerst als Canary.

## Schwachstellen in Abhängigkeiten und Patch-Geschwindigkeit

Rust beseitigt die Fehlerklasse, die bei C-Bibliotheken dominiert (Speicherkorruption bis zur Code-Ausführung), aber keine Logik- oder DoS-Fehler. Die Strategie hat deshalb zwei Teile: C-Code aus dem Prozess fernhalten und Patchen zu einer Routine machen, die Stunden dauert, nicht Wochen.

**Lage**

- Google meldet für Android eine etwa 1000-fach geringere Dichte an Speichersicherheitslücken in Rust als im C/C++-Code von Android ([Google Security Blog](https://blog.google/security/rust-in-android-move-fast-fix-things/)).
- Die RustSec-Datenbank hat 2026 bis Mitte November rund 500 Einträge vergeben (Nummern bis RUSTSEC-2026-0494). Darin sind auch Hinweise auf Unsoundness und ungepflegte Crates enthalten, die meisten betreffen kleine Crates und DoS. Für diesen Stack relevant waren 2026 vor allem `h2` und `quinn-proto` (siehe Protokollebene) ([RustSec](https://rustsec.org/advisories/), [RustSec DoS](https://rustsec.org/categories/denial-of-service.html)).
- C-Bibliotheken: libxml2 ist offiziell ungepflegt und hat bekannte Sicherheitsprobleme ([Linuxiac](https://linuxiac.com/libxml2-becomes-officially-unmaintained/)). Bei libxslt lagen 2025 Patches von Apple- und Google-Ingenieuren vor, wurden aber mangels Maintainer nicht übernommen ([oss-security](https://openwall.com/lists/oss-security/2025/07/11/2)). libpng hatte mit CVE-2026-25646 einen Fehler, der seit der ursprünglichen Implementierung bestand ([eSecurity Planet](https://www.esecurityplanet.com/ja/threats/cve-2026-25646-legacy-libpng-flaw-poses-rce-risk/)).

**Richtlinie für Abhängigkeiten: Rust ohne C-Bibliotheken im Prozess**

| Bereich | Wahl | C-Anteil |
| --- | --- | --- |
| HTTP, TLS | `hyper`, `rustls` | Krypto-Provider `aws-lc-rs` enthält C und Assembler (FIPS-validiert, aktiv gepflegt): die einzige bewusste Ausnahme. Alternative: ein reiner Rust-Provider, dafür weniger Praxiserfahrung |
| XML (Importe, Feeds, Sitemaps, SVG) | `quick-xml`, `roxmltree` | keiner; kein libxml2 und kein libxslt, XSLT wird nicht unterstützt |
| Bilder | `image` mit Rust-Decodern (PNG, JPEG, GIF, WebP) | keiner; kein libpng, ImageMagick oder libvips. Formate, die nur C-Decoder haben, werden nicht angenommen oder nur im isolierten Media-Pod verarbeitet |
| Datenbank, Cache | `sqlx` (ohne libpq), Valkey-Client in Rust | keiner |
| PDF und Office | kein Parsen im Kern, nur Durchreichen | keiner |
| libc | statisch gelinktes musl im `scratch`-Image | gering; ein Update heißt Neubau, was ohnehin dem Modell entspricht |

Durchgesetzt wird das im CI: `cargo-deny` verbietet alle `*-sys`-Crates sowie `cc`/`bindgen` als Build-Abhängigkeit. Ausgenommen sind nur explizit freigegebene (aktuell `aws-lc-sys`). Neue `unsafe`-Blöcke in Abhängigkeiten erscheinen im Review-Bericht.

**Ziele für die Zeit bis zum Patch in Produktion**

| Schweregrad | Ziel |
| --- | --- |
| Kritisch oder aktiv ausgenutzt | unter 24 Stunden, angestrebt wenige Stunden |
| Hoch | unter 72 Stunden |
| Mittel | nächstes reguläres Release (wöchentlich) |
| Niedrig | monatliches Release |

**Ablauf eines Patches**

1. **Erkennen:** täglicher Scan (`cargo-audit`, `osv-scanner`) nicht nur auf `main`, sondern gegen die SBOMs aller ausgerollten Releases (z. B. mit Dependency-Track). Eine neue Meldung löst auch ohne Codeänderung einen Alarm aus.
2. **Bewerten:** Runbook mit Bereitschaft: Wird die betroffene Funktion genutzt, ist das Feature aktiv, ist es von außen erreichbar?
3. **Sofortmaßnahme ohne Build:** Konfigurationsschalter, die nur verschärfen (HTTP/3 aus, Upload-Typ sperren, Extension deaktivieren, Nur-Lese-Modus).
4. **Fix:** Renovate öffnet den Pull Request; Patch-Versionen werden bei grünem CI automatisch gemergt. Gibt es upstream keinen Fix, wird der eigene Fix über `[patch.crates-io]` auf einen Fork eingespielt. Da die Quellen vendored sind, geht das innerhalb von Stunden. Der Fix wird danach upstream eingereicht.
5. **Bauen und prüfen:** vollständige Pipeline mit Fuzz-Kurztest, Ziel unter 30 Minuten; reproduzierbar, signiert, mit SBOM.
6. **Ausrollen:** Canary mit automatischem Rollback, dann alle Sites zugleich, da ein Image für alles gilt. LTS-Zweige bekommen Backports.

Zwei Punkte vereinfachen das gegenüber PHP-Systemen: Extensions müssen bei einem Kern-Patch nicht neu gebaut werden, weil die WIT-Schnittstellen stabil sind. Und wasmtime als Sandbox-Grenze wird wie eine kritische Abhängigkeit behandelt: Dessen Sicherheitsupdates gelten immer mindestens als „hoch“.

## Observability, Audit und Incident Response

Sicherheit braucht Sichtbarkeit. Jede Ablehnung durch Firewall, Policy oder Sandbox ist ein strukturiertes Sicherheitsereignis mit Korrelations-ID. Im Ernstfall kann ein Betreiber einzelne Extensions oder ganze Sites sofort einfrieren, ohne neues Deployment.

**Telemetrie:** OpenTelemetry für Traces, Metriken und Logs; Logs strukturiert als JSON. Secrets, Session-IDs und personenbezogene Daten werden vor dem Schreiben automatisch entfernt (die Typen sind als geheim markiert und haben eine Debug-Ausgabe mit Platzhalter).

**Sicherheitsereignisse (Auszug):** fehlgeschlagene Logins und Sperren, Ablehnungen durch Policy, Ablehnungen durch die Firewall mit Stufe und Regel, Extension-Limits überschritten (Speicher, Rechenzeit), unerlaubter Egress-Versuch, Signaturfehler, Änderungen an Rechten und Capabilities. Export über OTLP bzw. Syslog an das SIEM.

**Audit:** wer, was, wann, von wo, mit welcher Revision; nur anfügbar mit Hash-Kette (siehe PostgreSQL). Im Backend für Admins durchsuchbar, nicht veränderbar.

**Not-Schalter.** Sie verschärfen nur und sind deshalb mit der Monotonie vereinbar:

- Extension pro Site oder global deaktivieren: Hooks und Middleware werden übersprungen, ihre Elemente zeigen einen neutralen Platzhalter.
- Site in den Nur-Lese-Modus setzen: Backend-Schreibzugriffe gesperrt, Delivery liefert weiter aus dem Cache.
- Formulare und Uploads global abschalten.
- Alle Sessions widerrufen.

**Integrität und Forensik:** Veröffentlichte Revisionen tragen einen Inhalts-Hash, und ein Worker-Job prüft regelmäßig auf Abweichungen (Manipulation direkt in der Datenbank). Da die Images unveränderlich und signiert sind, lässt sich ein kompromittierter Pod durch einen sauberen ersetzen und mit dem Original vergleichen. Runbooks für typische Vorfälle (kompromittiertes Konto, bösartige Extension, Datenleck) gehören zur Auslieferung.

## Roadmap und offene Entscheidungen

Die Umsetzung beginnt mit den Teilen, die am schwersten nachzurüsten sind: Extension-Host, Firewall und Policy. Komfortfunktionen kommen danach. Jede Phase endet mit einem Sicherheits-Review.

1. **Phase 0 – Fundament:** Bedrohungsmodell ausarbeiten, WIT-Schnittstellen v0 entwerfen, Prototyp aus Extension-Host, Firewall und `Authorized<P>`. Abnahme: Eine Beispiel-Extension kann nachweislich nichts außerhalb ihrer Capabilities tun (Negativtests).
2. **Phase 1 – MVP:** Seitenbaum, Inhaltstypen, Rich-Text-AST, Template-Sandbox mit Beispiel-Theme, Rollen, Medien-Pipeline, Page- und Fragment-Cache mit Tags, Helm-Chart. Abnahme: interner Pentest, Betrieb einer echten Site.
3. **Phase 2 – Redaktion und Ökosystem:** Workspaces und Freigaben, Mehrsprachigkeit, Formulare, Suche, Extension-SDK und CLI, private Registry. Abnahme: drei Extensions von Dritten, externer Code-Audit.
4. **Phase 3 – Version 1.0:** Headless-API (optional), statischer Export, isolierter Extension-Runner, LTS-Prozess; danach optional der Operator Castellan. Abnahme: externer Pentest, Sicherheitsprozess öffentlich.

**Offene Entscheidungen**

- [ ] Rich-Text-Editor im Backend: eingebettete, auditierte JS-Bibliothek mit festem Hash oder eigener Editor in Rust/WASM (mehr Aufwand, keine JS-Lieferkette).
- [ ] Policy-Engine: Cedar oder eigene, kleinere DSL.
- [x] Gemeinsamer Cache: Valkey bzw. Redis (ADR 0003).
- [x] Autorisierung an die Schreibtransaktion binden, `Validated<T>` an den Kontext (ADR 0007).
- [ ] Speicher-Allocator im Image (musl-Standard oder Alternative mit C-Code), Entscheidung nach dem ersten Lasttest.
- [x] Lizenz: Open Source unter Apache-2.0 OR MIT, Beiträge per DCO (ADR 0008).
- [ ] Governance: Stiftung, Verein oder Firma als Träger (relevant für die Rolle nach dem Cyber Resilience Act).
- [ ] Extension-Registry: zentral öffentlich, nur privat pro Organisation oder beides.
- [ ] Zielgruppe der ersten Version: Behörden und KRITIS (strengere Standards, z. B. BSI-Grundschutz) oder allgemeine Unternehmenswebsites.

* [ ] Edge-Implementierung: Traefik (Go), ein Rust-Proxy auf Pingora-Basis oder ein CDN vor einem Origin, der nur HTTP/1.1 annimmt.

## Quellen

- [Corgea: TYPO3-Installer-RCE-Kette, Security-Release vom 17.11.2026](https://corgea.com/research/cve-2026-119623-119622-119621-125159-125160-typo3-installer-rce-chain-november-2026/)
- [SecurityOnline: TYPO3 CVE-2026-125160 aktiv ausgenutzt](https://securityonline.info/typo3-vulnerability-cve-2026-125160-exploited/)
- [TYPO3 Security Advisories](https://news.typo3.com/de/security)
- [BleepingComputer: CISA meldet aktiv ausgenutzte WordPress-RCE CVE-2026-119977](https://www.bleepingcomputer.com/news/security/cisa-flags-wordpress-rce-flaw-as-actively-exploited-in-attacks/)
- [SecNews: Details zu CVE-2026-119977 (TOCTOU beim Update)](https://www.secnews.gr/en/747444/cisa-wordpress-core-eupatheia/)
- [TechRadar: WordPress CVE-2026-60137 und CVE-2026-63030](https://techradar.com/pro/security/experts-warn-millions-of-wordpress-websites-could-be-at-risk-following-reveal-of-worrying-bugs)
- [Kaspersky: WordPress CVE-2026-87902](https://www.kaspersky.com/blog/cve-2026-87902-wordpress-vulnerability/56459/)
- [Patchstack: State of WordPress Security 2026](https://patchstack.com/whitepaper/state-of-wordpress-security-in-2026/)

* [CSO Online: nginx2root, HTTP/2-Lücken in nginx](https://www.csoonline.com/article/4250460/ai-unearths-internet-breaker-flaws-in-nginx-web-server.html)
* [Corgea: nginx CVE-2026-123007 und verwandte Lücken](https://corgea.com/research/cve-2026-123007-123633-123634-121810-113425-nginx2root-http2-rce-november-2026)
* [CSA Singapur: nginx CVE-2026-42530 und CVE-2026-42055](https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2026-080/)
* [Kubernetes: Erklärung zum Ruhestand von ingress-nginx](https://www.kubernetes.io/blog/2026/01/29/ingress-nginx-statement/%20)
* [RustSec: Advisories](https://rustsec.org/advisories/) und [RUSTSEC-2026-0258 (h2)](https://rustsec.org/advisories/RUSTSEC-2026-0258)
* [Google: Rust in Android](https://blog.google/security/rust-in-android-move-fast-fix-things/)
* [Linuxiac: libxml2 offiziell ungepflegt](https://linuxiac.com/libxml2-becomes-officially-unmaintained/)
