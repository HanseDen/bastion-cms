# ADR 0013: Allocator für das Delivery-Binary

- **Status:** vorgeschlagen
- **Datum:** 2026-12-17

## Kontext

Gatehouse wird als statisches musl-Binary in einem Image `FROM scratch` ausgeliefert (P0-16).
Der Speicher-Allocator von musl gilt als langsamer als der von glibc. Ob das die Ziele aus
ADR 0002 gefährdet, entscheidet über drei Wege: beim musl-Standard bleiben, auf glibc wechseln
(dynamisches Binary, Basis-Image mit glibc) oder einen eigenen Allocator einbinden (neue
Abhängigkeit).

Messung (P0-17, `scripts/load-test.sh`, vier Läufe am 2026-12-17): Gatehouse gegen die lokale
Compose-Umgebung, ohne Cache, Demo-Seite, Lastgenerator `oha` auf demselben Rechner
(i7-12700K, 20 Threads), je Stufe 15 s. Mittelwerte der vier Läufe:

| Parallele Verbindungen | glibc req/s | glibc p99 | musl req/s | musl p99 | musl gegen glibc |
|---|---|---|---|---|---|
| 1 | 4.840 | 0,45 ms | 4.530 | 0,47 ms | −6 % |
| 16 | 18.610 | 1,13 ms | 16.800 | 1,24 ms | −10 % |
| 64 | 18.450 | 4,02 ms | 16.730 | 4,37 ms | −9 % |
| 256 | 18.500 | 14,94 ms | 16.450 | 17,09 ms | −11 % |

Alle Anfragen wurden mit 200 beantwortet. Ab 16 Verbindungen steigt der Durchsatz nicht mehr;
die Latenz wächst danach proportional zur Zahl der Verbindungen (Warteschlange, p50 ≈
Verbindungen / Durchsatz). Der Engpass ist nicht untersucht (Kandidaten: CPU geteilt mit dem
Lastgenerator, Datenbank-Rundreisen je Anfrage, darunter die Prüfung bei der Rückgabe einer
Verbindung aus P0-15).

## Entscheidung

Gatehouse bleibt beim **Standard-Allocator von musl**. Kein eigener Allocator, kein Wechsel
auf glibc.

Begründung: Das Ziel aus ADR 0002 (Delivery, Cache-Miss, p99 < 50 ms) ist auch bei 256
gleichzeitigen Verbindungen mit Faktor 3 unterschritten. Der Abstand zu glibc liegt bei rund
10 % Durchsatz. Performance steht in ADR 0002 hinter Sicherheit und Datenintegrität; die
Alternativen kosten an diesen Stellen mehr, als die 10 % bringen.

## Sicherheitsfolgen

- Keine neue Abhängigkeit und kein zusätzlicher C-Code (I1, Allowlist für C-Abhängigkeiten
  bleibt bei zwei Einträgen).
- Das Image bleibt bei einer statischen Datei ohne Laufzeitbibliotheken (`FROM scratch`); ein
  glibc-Image brächte Loader, libc und deren Schwachstellen-Meldungen mit.
- Abgesichert durch `scripts/build-gatehouse-image.sh` (statisches Binary per `readelf`,
  genaue Dateiliste) und eine Wiederholung der Messung bei jeder Änderung im heißen Pfad.

## Konsequenzen

- Rund 10 % weniger Durchsatz je Pod als mit glibc; ausgeglichen über die Zahl der Pods.
- Neu zu messen, wenn sich das Bild ändert: mit Cache (Phase 1), im Cluster statt mit Compose,
  mit größeren Seiten und auf getrennten Rechnern für Last und Server. Fällt der Abstand dann
  deutlich größer aus oder reißt ein Ziel aus ADR 0002, wird dieses ADR neu bewertet.

## Verworfene Alternativen

- **glibc, dynamisch gelinkt:** schnellster gemessener Weg, braucht aber ein Basis-Image mit
  glibc (z. B. distroless) statt `FROM scratch` und damit mehr Dateien und Pflegeaufwand im Image.
- **Eigener Allocator (z. B. mimalloc oder jemalloc):** jeweils neue Abhängigkeit mit C-Code
  und eigener Freigabe nach den Projektregeln; nicht gemessen, weil der Standard das Ziel schon
  deutlich erfüllt.
