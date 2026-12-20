# ADR 0004: CSP-Strategie für gecachte Seiten und optionales CDN

- **Status:** angenommen; Nr. 3 und 4 geändert durch ADR 0015 (2026-12-20)
- **Datum:** 2026-11-28

## Kontext

Die Architektur sah eine CSP mit Nonce je Antwort vor. Ganze Seiten werden aber gecacht
(L2, optional CDN). Eine gecachte Seite trägt für alle Besucher dieselbe Nonce, damit ist
die Nonce wertlos. Dasselbe gilt für CSRF-Tokens in gecachten Frontend-Formularen.
Ein CDN soll möglich, aber nicht Pflicht sein.

## Entscheidung

1. **Delivery (öffentliche, cachebare Seiten): hash-basierte CSP.** Erlaubt sind nur Skripte
   und Styles, deren SRI-Hash beim Theme- bzw. Extension-Build berechnet wurde
   (`script-src 'sha256-…'` bzw. Dateien mit Hash im Namen und `integrity`). Inline-Skripte
   und `on*`-Attribute bleiben verboten. Zusätzlich `object-src 'none'`, `base-uri 'none'`,
   `frame-ancestors` nach Site-Profil.
2. **Backend, Vorschau und nicht cachebare Antworten: Nonce je Antwort** plus Trusted Types,
   wie bisher.
3. **Frontend-Formulare auf gecachten Seiten:** kein Token im gecachten HTML. Schutz über
   `Origin`- und `Sec-Fetch-Site`-Prüfung plus ein Token, das per Fragment-Lücke bzw.
   separatem, nicht gecachtem Abruf geholt wird.
4. **CDN optional:**
   - Delivery setzt immer `Cache-Control` und Surrogate-Keys bzw. Cache-Tags, ob ein CDN
     davor steht oder nicht.
   - Der Purge läuft im Worker über eine Adapter-Schnittstelle; Standard ist „kein CDN“.
   - Ist ein CDN konfiguriert, kann der Origin auf authentifizierte Anfragen des CDN
     beschränkt werden (mTLS bzw. Token). `X-Forwarded-*` gilt nur von konfigurierten Proxys.

## Sicherheitsfolgen

- I2 bleibt unberührt; die CSP ist eine zweite Linie hinter der Ausgabekodierung.
- Hash-basierte CSP ist für statische Themes gleich stark wie eine Nonce und bleibt beim
  Caching wirksam.
- Tests: jede Delivery-Antwort enthält die erwarteten Hashes und keine `unsafe-inline`;
  Backend-Antworten haben je Antwort eine neue Nonce; ein gecachter Eintrag enthält kein
  CSRF-Token und keine Nonce; POST ohne passenden `Origin` wird abgelehnt.

## Konsequenzen

- Der Theme-Build muss die Hashes liefern (war mit SRI ohnehin vorgesehen).
- Themes können kein Inline-JS nutzen – das war bereits so geplant.

## Verworfene Alternativen

- **Nonce überall, Delivery nicht cachen:** verfehlt die Performance-Ziele.
- **Nonce beim Ausliefern aus dem Cache neu einsetzen:** erfordert HTML-Umschreiben bei
  jedem Treffer, kostet Zeit und ist hinter einem CDN nicht möglich.
