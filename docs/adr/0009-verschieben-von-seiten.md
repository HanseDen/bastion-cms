# ADR 0009: Rechte beim Verschieben von Seiten

- **Status:** angenommen
- **Datum:** 2026-11-29

## Kontext

Rechte auf Teilbäume hängen an der Position einer Seite. Verschieben ist deshalb zugleich
eine Rechteänderung: Wer eine Seite unter einen Teilbaum hängt, auf den er schreiben darf,
gewinnt Rechte an ihr; Redakteure des alten Teilbaums verlieren sie. Die Review von P0-07
(H2) zeigte drei Wege zur Rechteausweitung, solange nur `MovePage` auf der Seite und
`EditContent` auf dem Ziel verlangt wurden.

## Entscheidung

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

### Vier-Augen-Prinzip (konfigurierbar, Standard: an)

Ob ein Verschieben einen zweiten Prinzipal braucht, ist konfigurierbar (`MoveReview`):

- **Standard `FourEyes`:** Ein Verschieben ist zunächst nur ein Antrag. Beim Antrag werden die
  Regeln 1–5 für den Antragsteller geprüft; ein unzulässiger Antrag wird gar nicht angelegt.
  Ein anderer Prinzipal gibt ihn frei, nicht in derselben Transaktion wie der Antrag. Er
  braucht `MovePage` auf der Seite und auf dem neuen Elternknoten, und auch er darf durch die
  Verschiebung auf keiner verschobenen Seite eine Permission gewinnen (Regel 5 gilt für beide).
  Bei der Freigabe werden die Regeln für den Antragsteller erneut geprüft, erst dann wird
  verschoben. Direktes Verschieben wird abgelehnt.
- **`Direct`:** Der Betreiber kann für die ganze Installation direktes Verschieben erlauben.
- **Monotonie (I9):** Eine einzelne Site kann das Vier-Augen-Prinzip wieder einschalten, aber
  nie abschalten. Das Einschalten ist eine Setup-Aktion mit Audit-Eintrag.
- Ein Antrag verfällt, sobald sich der Baum der Site oder die Policy ändert (fail closed): Der
  Freigebende soll nie über einen anderen Zustand entscheiden, als beantragt wurde. Verfallene
  Anträge werden sofort entfernt, mit einem Audit-Eintrag, der dem Auslöser zugerechnet wird.
- Antragsteller dürfen ihren Antrag zurückziehen; jeder mit `MovePage` auf der Seite darf
  ihn ablehnen. Antrag, Freigabe und Ablehnung erzeugen je einen Audit-Eintrag; die Freigabe
  nennt Antragsteller und Freigebenden.
- Pro Seite gibt es höchstens einen offenen Antrag, pro Site höchstens `MAX_PENDING_MOVES`
  (256). Eine Site kann so keine andere blockieren.
- Ein fehlender Antrag und ein Antrag für eine andere Seite oder Site liefern denselben
  Fehler; ein Token verrät nicht, welche Anträge anderswo offen sind.

## Sicherheitsfolgen

- Schließt die Szenarien A (Struktur-Recht plus Teilbaum-Recht holt fremde Seiten in den
  eigenen Bereich), B (Teilbaum mit nicht bearbeitbaren Nachkommen) und C (nur
  Bearbeitungsrecht auf dem Ziel) aus der Review; Negativtests in `bastioncms-keep`.
- Regel 5 verhindert, dass der Verschiebende sich z. B. `PublishContent`, `ReadDraft` oder
  `MovePage` auf Nachkommen verschafft (Nachprüfung der Review von P0-07).
- Rechte Dritter ändern sich weiterhin durch jedes erlaubte Verschieben (Teilbaum-Grants
  folgen der Position): Wer Rechte auf den Ziel-Teilbaum hat, gewinnt sie an den
  verschobenen Seiten. Das ist gewollt. Gegen das Zusammenspiel zweier Prinzipale
  (A verschiebt, B veröffentlicht) hilft das Vier-Augen-Prinzip, das standardmäßig gilt; mit
  `Direct` nimmt der Betreiber dieses Risiko bewusst in Kauf. Jede Verschiebung ist im Audit
  nachvollziehbar.
- Das Vier-Augen-Prinzip schützt nicht vor zwei zusammenarbeitenden Prinzipalen, die beide
  ohne Rechtegewinn verschieben dürfen; es macht eine Verschiebung aber von zwei Personen
  abhängig und im Audit zwei Personen zurechenbar. Weil Regel 5 auch für den Freigebenden
  gilt, kann sich keiner der beiden durch die Verschiebung Rechte verschaffen.
- Die Schutzwirkung hängt daran, dass Handler Prinzipale korrekt authentifizieren; Chancery
  soll für Freigaben eine eigene Sitzung mit MFA verlangen (Review-Hinweis, Phase 1).

## Konsequenzen

- Strukturelle Arbeit braucht eine eigene Rolle mit `MovePage` auf den betroffenen Bereichen.
- In der Referenz-Implementierung kostet ein Verschieben O(n·d) für die Ermittlung des
  Teilbaums plus eine Rechteberechnung pro verschobener Seite. Die PostgreSQL-Implementierung
  braucht einen Index der Kinder bzw. eine rekursive Abfrage.

## Verworfene Alternativen

- **Nur `MovePage` auf der Seite:** erlaubt Rechteausweitung (Szenario A).
- **Vier-Augen-Freigabe statt Rechteprüfung:** Die Freigabe ergänzt die Regeln 1–5, ersetzt
  sie aber nicht; ein Freigebender soll keine Rechteausweitung absegnen können.
- **Antrag bleibt bei Baumänderungen gültig:** würde den Freigebenden über einen anderen
  Zustand entscheiden lassen als beantragt; verworfen zugunsten von fail closed.
