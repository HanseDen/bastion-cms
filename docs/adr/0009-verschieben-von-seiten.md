# ADR 0009: Rechte beim Verschieben von Seiten

- **Status:** vorgeschlagen
- **Datum:** 2026-11-29

## Kontext

Rechte auf Teilbäume hängen an der Position einer Seite. Verschieben ist deshalb zugleich
eine Rechteänderung: Wer eine Seite unter einen Teilbaum hängt, auf den er schreiben darf,
gewinnt Rechte an ihr; Redakteure des alten Teilbaums verlieren sie. Die Review von P0-07
(H2) zeigte drei Wege zur Rechteausweitung, solange nur `MovePage` auf der Seite und
`EditContent` auf dem Ziel verlangt wurden.

## Entscheidung (Vorschlag)

Eine Seite darf nur verschoben werden, wenn der Prinzipal

1. `MovePage` auf der Seite hat,
2. `MovePage` auf dem neuen Elternknoten hat (Struktur-Recht auf das Ziel, nicht nur
   Bearbeitungsrecht),
3. `EditContent` auf **jeder** Seite des verschobenen Teilbaums hat (man verschiebt nur, was
   man selbst bearbeiten darf),
4. nach dem Verschieben weiterhin `MovePage` auf der Seite an ihrer neuen Position hat.

Beide Tokens müssen zum selben Prinzipal und zur selben Site gehören. Der Audit-Eintrag
enthält alten und neuen Elternknoten und die Zahl der verschobenen Seiten.

## Sicherheitsfolgen

- Schließt die Szenarien A (Struktur-Recht plus Teilbaum-Recht holt fremde Seiten in den
  eigenen Bereich), B (Teilbaum mit nicht bearbeitbaren Nachkommen) und C (nur
  Bearbeitungsrecht auf dem Ziel) aus der Review; Negativtests in `bastioncms-keep`.
- Rechte Dritter ändern sich weiterhin durch jedes erlaubte Verschieben (Teilbaum-Grants
  folgen der Position). Das ist gewollt und im Audit nachvollziehbar.

## Konsequenzen

- Strukturelle Arbeit braucht eine eigene Rolle mit `MovePage` auf den betroffenen Bereichen.
- Die Prüfung von Regel 3 kostet O(Größe des Teilbaums); bei sehr großen Teilbäumen kann ein
  Verschieben teuer sein.

## Verworfene Alternativen

- **Nur `MovePage` auf der Seite:** erlaubt Rechteausweitung (Szenario A).
- **Vier-Augen-Freigabe für Verschiebungen:** sinnvoll als spätere Option pro Site, ersetzt
  aber nicht die Rechteprüfung.
