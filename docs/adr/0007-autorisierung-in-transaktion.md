# ADR 0007: Autorisierung im selben Transaktionskontext wie der Schreibvorgang

- **Status:** angenommen
- **Datum:** 2026-11-28

## Kontext

`Authorized<P>` belegt, dass die Policy zu einem Zeitpunkt zugestimmt hat. Bei Rechten auf
Teilbäume (P0-03) kann eine Seite zwischen `authorize` und `save` verschoben werden; das Token
gilt dann für eine Position, die nicht mehr stimmt (TOCTOU). Das Token hat außerdem keine
Lebensdauer und kann in langlebigen Strukturen den Entzug von Rechten überleben.

## Entscheidung

1. Schreibende Autorisierung erfolgt innerhalb der Schreibtransaktion. Das Token wird an die
   Transaktion gebunden, z. B. `Authorized<'tx, P>`, und kann sie nicht überleben.
2. Die für die Entscheidung gelesenen Fakten (Abstammung der Seite, Policy-Version) werden in
   der Transaktion gesperrt bzw. geprüft (`SELECT … FOR SHARE` auf die Vorfahren oder
   Versionsvergleich beim Schreiben).
3. Lesende Tokens werden an den Request gebunden (Lebensdauer), nicht gespeichert.
4. Analog wird `Validated<T>` an seinen Kontext gebunden (Site, Schema-Version), damit ein für
   Site A geprüfter Wert nicht für Site B gespeichert wird. Grenzwerte (`TextLimits`) entstehen
   nur aus der Deployment-Basis und lassen sich nur verschärfen (I9).

## Sicherheitsfolgen

Schließt TOCTOU zwischen Prüfung und Schreiben (I4, I11). Tests: paralleles Verschieben und
Bearbeiten; Token aus einer abgeschlossenen Transaktion ist nicht verwendbar (`compile_fail`);
`Validated` einer fremden Site wird abgelehnt.

## Konsequenzen

Prägt die APIs von Warden, Portcullis und Keep (P0-03, P0-05, P0-07). Die In-Memory-Implementierung
braucht ein Transaktionsobjekt als Gegenstück, damit dieselbe API später auf PostgreSQL passt (P0-11).

## Verworfene Alternativen

- **Token ohne Bindung, erneute Prüfung in Keep:** doppelte Logik, leicht zu vergessen.
- **Tokens mit Ablaufzeit:** löst das Race nicht, nur das Zeitfenster.
