# ADR 0006: Kubernetes als Zielplattform, lokal entwickelt

- **Status:** angenommen; für Gatehouse geändert durch ADR 0015 (2026-12-20)
- **Datum:** 2026-11-28

## Kontext

BastionCMS muss problemlos in Kubernetes laufen. Für den Anfang genügt es, wenn das lokal
zum Entwickeln und Testen funktioniert. Phase 0 zielte bisher auf Profil S (Einzelserver).

## Entscheidung

1. **Kubernetes ist die Referenzplattform.** Jede Entscheidung wird daran gemessen: zustandslose
   Pods, nur lesbares Root-Dateisystem, Konfiguration aus ConfigMap/Secret-Dateien, getrennte
   Probes, sauberes Beenden bei `SIGTERM`.
2. **Lokal:**
   - schneller Zyklus: Compose-Datei mit PostgreSQL und Valkey;
   - Cluster-Test: Helm-Chart auf **k3d oder kind** mit CloudNativePG, Valkey, NetworkPolicies
     und Pod Security `restricted` – dieselben Manifeste wie später in einem echten Cluster.
3. **Profile S und M** (Einzelserver, Verbund) bleiben im Konzept, werden aber nachrangig
   umgesetzt. Die Austauschbarkeit von Ablage und Cache-Backend bleibt erhalten.
4. **Lese- und Schreibpfad über Crate-Grenzen:** Dass Delivery keinen Schreibcode enthält,
   wird nicht über Cargo-Features erzwungen (Features werden bei Workspace-Builds vereinigt),
   sondern über getrennte Crates. Delivery hängt nur vom lesenden Teil ab; ein CI-Check prüft
   das per `cargo tree`. Die DB-Rolle bleibt die eigentliche Garantie.
5. **Datenbankverbindungen:** Pooler von CloudNativePG im Transaktionsmodus. Site-Kontext für
   Row-Level-Security nur per `SET LOCAL` innerhalb der Transaktion. `LISTEN/NOTIFY` nutzt eine
   direkte Verbindung am Pooler vorbei. Anwendungsrollen besitzen keine Tabellen,
   `FORCE ROW LEVEL SECURITY` ist gesetzt.

## Sicherheitsfolgen

- Die Härtung aus `architecture.md` (Pod Security, NetworkPolicies, kein Service-Account-Token)
  wird ab dem ersten Chart getestet statt später nachgerüstet.
- Tests ohne Netzwerk nach außen bleiben Regel: Integrationstests laufen gegen lokal gestartete
  Container.

## Konsequenzen

- Helm-Chart und Compose-Datei entstehen früh (Ende Phase 0).
- Images: Allocator-Frage (musl ist bei vielen Threads langsam, schnellere Allocatoren
  enthalten C-Code) wird mit dem ersten Lasttest entschieden, eigenes ADR.

## Verworfene Alternativen

- **Zuerst Profil S, Kubernetes später:** Probleme mit Zustand und Dateisystem fallen dann
  erst spät auf.
- **Nur Kubernetes, Profile S/M streichen:** wäre einfacher, schließt aber kleine
  Installationen aus; vorerst nur zurückgestellt.
