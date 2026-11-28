# ADR 0005: WASM-Komponenten beim Start kompilieren

- **Status:** angenommen
- **Datum:** 2026-11-28

## Kontext

Die Architektur sah vor, Extensions beim Build vorab zu kompilieren (AOT, `.cwasm`) und zur
Laufzeit nur zu laden. In wasmtime ist das Laden vorkompilierter Module (`Component::deserialize`,
`deserialize_file`) eine `unsafe fn`: wasmtime kann fertigen Maschinencode nicht prüfen, die
Sandbox hängt dann allein an der Unverfälschtheit der Datei. I10 verbietet `unsafe` im
Workspace (`forbid`), solcher Code kompiliert nicht.

## Entscheidung

**Option A:** Extensions liegen als signierte `.wasm`-Komponenten im Image. Beim Pod-Start
prüft der Kern Signatur und Hash, dann validiert und kompiliert wasmtime sie (Cranelift).
Die kompilierten Komponenten liegen nur im Speicher (L1). Kein beschreibbares Verzeichnis,
kein wasmtime-Dateicache.

- Kompilierung parallel über alle Extensions.
- Readiness erst nach erfolgreicher Kompilierung aller aktivierten Extensions;
  `startupProbe` mit ausreichender Frist.
- Die Startzeit wird gemessen (Metrik und Benchmark in P0-09).

**Ausweg (nicht umgesetzt):** Überschreitet die Kompilierung dauerhaft etwa 2 s pro Pod, wird
Option B neu bewertet: AOT-Artefakte mit einer einzigen, eng begrenzten Lade-Crate als
`unsafe`-Ausnahme, Signatur- und Hash-Prüfung vor dem Laden, eigenes ADR, Änderung des
Workspace-Lints durch den Menschen.

## Sicherheitsfolgen

- I10 bleibt unverändert.
- Die Sandbox wird bei jedem Start durch den Validator von wasmtime garantiert, nicht nur
  durch die Signaturkette.
- Tests: Komponente mit ungültiger Signatur, verändertem Hash oder unbekanntem Import wird
  beim Start abgelehnt, der Pod wird nicht ready (I12).

## Konsequenzen

- Pod-Start langsamer (je nach Zahl und Größe der Extensions); Laufzeit-Performance
  unverändert, da derselbe Compiler verwendet wird.
- Etwas mehr Speicher- und CPU-Bedarf beim Start; Requests/Limits und HPA berücksichtigen das.
- Kein `.cwasm` im Build, damit keine Kopplung des Artefakts an die exakte wasmtime-Version.

## Verworfene Alternativen

- **B: AOT mit `unsafe`-Ausnahme** – vorerst nicht, siehe Ausweg.
- **C: wasmtime-Dateicache** – braucht ein beschreibbares Verzeichnis; ein kompromittierter
  Pod könnte dort manipulierten Maschinencode ablegen, der beim nächsten Start geladen wird.
