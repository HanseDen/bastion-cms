# ADR 0002: Prioritäten bei Zielkonflikten

- **Status:** angenommen
- **Datum:** 2026-11-28

## Kontext

`CLAUDE.md` legte bisher fest: Sicherheit > Korrektheit > Funktionsumfang > Komfort > Performance.
Performance ist für BastionCMS aber das zweitwichtigste Ziel nach der Sicherheit. Der Begriff
„Korrektheit“ war nicht definiert und mischte zwei Dinge: Datenintegrität (nie verhandelbar)
und Aktualität ausgelieferter Inhalte (bei jedem Cache bewusst gegen Geschwindigkeit getauscht).

## Entscheidung

Neue Reihenfolge bei jedem Zielkonflikt:

1. **Sicherheit** – steht über allem.
2. **Datenintegrität** – keine verlorenen oder still überschriebenen Änderungen, Revisionen,
   Outbox und Audit immer transaktional konsistent, nie Inhalte einer falschen Site, Sprache
   oder eines falschen Workspaces.
3. **Performance**
4. **Funktionsumfang**
5. **Komfort**

**Aktualität** wird nicht eingeordnet, sondern als Zielwert (SLO) festgelegt:

| Pfad | Ziel |
| --- | --- |
| Veröffentlichung sichtbar auf allen Pods (ohne CDN) | ≤ 5 s |
| Veröffentlichung sichtbar über CDN | ≤ 30 s (abhängig vom CDN-Purge) |
| Rechteentzug / Session-Widerruf wirksam | ≤ 5 s (siehe Architektur, Sessions) |

Performance-Ziele (vorläufig, werden ab P0-13 gemessen):

| Pfad | Ziel p99 |
| --- | --- |
| Delivery, Cache-Treffer | < 5 ms im Pod |
| Delivery, Cache-Miss, Seite mittlerer Größe | < 50 ms |
| Extension-Hook (Instanziierung + Aufruf, ohne eigene Rechenzeit) | < 1 ms |

## Sicherheitsfolgen

Keine Invariante ändert sich. Performance darf nie eine Invariante aufweichen; ein schnellerer
Weg, der eine Prüfung umgeht, ist ausgeschlossen. Sicherheitsmechanismen sollen aber so gebaut
werden, dass sie den schnellen Pfad nicht unnötig belasten (z. B. Prüfungen vor dem Cache-Eintrag
statt bei jedem Treffer, soweit das sicher ist).

## Konsequenzen

- `CLAUDE.md` muss angepasst werden (geschützte Datei, Änderung durch den Menschen).
- Benchmarks (`criterion`) und ein Lasttest werden Teil des Plans.
- Entscheidungen mit Performance-Bezug (Allocator, Cache-Ebenen, Middleware-Slots) werden
  gegen diese Zielwerte gemessen statt geschätzt.

## Verworfene Alternativen

- **Korrektheit als Ganzes vor Performance:** würde jeden Cache mit Verzögerung formal zu
  einem Verstoß machen.
- **Performance direkt hinter Sicherheit, vor Integrität:** Fehlende Performance lässt sich
  mit Hardware ausgleichen, verlorene oder falsch ausgelieferte Inhalte nicht.
