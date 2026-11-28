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
4. nach dem Verschieben weiterhin `MovePage` auf der Seite an ihrer neuen Position hat,
5. durch das Verschieben auf keiner verschobenen Seite eine Permission gewinnt, die er vorher
   nicht hatte (Rechte danach ⊆ Rechte vorher, über alle Permissions; berechnet aus den
   Regeln, damit neue Permissions automatisch erfasst sind).

Das Verschieben wird auf einer Kopie des Baums berechnet und erst nach allen Prüfungen
übernommen; ein abgelehntes Verschieben ändert nichts, auch wenn der Aufrufer den Fehler
ignoriert.

Beide Tokens müssen zum selben Prinzipal und zur selben Site gehören. Der Audit-Eintrag
enthält alten und neuen Elternknoten und die Zahl der verschobenen Seiten.

## Sicherheitsfolgen

- Schließt die Szenarien A (Struktur-Recht plus Teilbaum-Recht holt fremde Seiten in den
  eigenen Bereich), B (Teilbaum mit nicht bearbeitbaren Nachkommen) und C (nur
  Bearbeitungsrecht auf dem Ziel) aus der Review; Negativtests in `bastioncms-keep`.
- Regel 5 verhindert, dass der Verschiebende sich z. B. `PublishContent`, `ReadDraft` oder
  `MovePage` auf Nachkommen verschafft (Nachprüfung der Review von P0-07).
- Rechte Dritter ändern sich weiterhin durch jedes erlaubte Verschieben (Teilbaum-Grants
  folgen der Position): Wer Rechte auf den Ziel-Teilbaum hat, gewinnt sie an den
  verschobenen Seiten. Das ist gewollt, aber eine Absprache zwischen zwei Prinzipalen
  (A verschiebt, B veröffentlicht) bleibt möglich; dagegen hilft nur ein Vier-Augen-Prinzip
  für Verschiebungen. Jede Verschiebung ist im Audit nachvollziehbar.

## Konsequenzen

- Strukturelle Arbeit braucht eine eigene Rolle mit `MovePage` auf den betroffenen Bereichen.
- In der Referenz-Implementierung kostet ein Verschieben O(n·d) für die Ermittlung des
  Teilbaums plus eine Rechteberechnung pro verschobener Seite. Die PostgreSQL-Implementierung
  braucht einen Index der Kinder bzw. eine rekursive Abfrage.

## Verworfene Alternativen

- **Nur `MovePage` auf der Seite:** erlaubt Rechteausweitung (Szenario A).
- **Vier-Augen-Freigabe für Verschiebungen:** sinnvoll als spätere Option pro Site, ersetzt
  aber nicht die Rechteprüfung.
