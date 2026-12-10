# ADR 0011: Sites anlegen nur mit Autorisierung

- **Status:** vorgeschlagen
- **Datum:** 2026-12-10

## Kontext

`PgAdmin::create_site` (P0-13) verlangt kein `Authorized` und ist damit eine Ausnahme von I4.
Es läuft mit der Rolle `bastion_migrate`, der die Tabellen gehören; wer diese Verbindung hat,
kann RLS und Trigger abschalten. Warden kennt bisher nur Ressourcen innerhalb einer Site
(`ResourceRef::Site`, `ResourceRef::Page`): Eine Site, die es noch nicht gibt, hat keinen
Baum, gegen den ein Token geprüft werden könnte.

## Entscheidung

1. **Neue Ressource und neuer Scope für die Installation:** `ResourceRef::Installation` und
   `Scope::Installation`. Ein Grant mit `Scope::Installation` deckt nur
   `ResourceRef::Installation`, nie Sites oder Seiten (keine Rechteausweitung über den neuen
   Scope). Tokens für die Installation binden an die Policy-Version, nicht an einen Baum.
2. **Neue Permission `CreateSite`** (`"site.create"`). `create_site` verlangt
   `&Authorized<CreateSite>`; Keep prüft das Token erneut gegen die eigene Policy, wie bei
   allen anderen Schreibvorgängen.
3. **Eigene Datenbankrolle `bastion_setup`** für das Anlegen von Sites: `INSERT` auf
   `bastion.sites`, `INSERT (site_id, page_id, parent_id)` auf `bastion.pages`, `INSERT` auf
   `bastion.audit`, `SELECT` wo nötig; sie besitzt keine Tabellen und umgeht RLS nicht.
   `bastion_migrate` wird danach nur noch für Migrationen gebraucht. Die Rollenprüfungen der
   Migration 0001 gelten auch für die neue Rolle.
4. Mason holt das Token wie bei `create-page` aus der Policy des Stores. Die Policy baut Mason
   in Phase 0 weiterhin selbst (siehe P0-13); eine gespeicherte Policy folgt in Phase 1.

## Sicherheitsfolgen

- I4 gilt ohne Ausnahme für Schreibvorgänge in Keep.
- Die Angriffsfläche sinkt: Für das Anlegen von Sites ist keine Rolle mit Tabellenbesitz mehr
  nötig. Eine kompromittierte Setup-Verbindung kann Sites anlegen, aber weder RLS abschalten
  noch Audit-Einträge ändern.
- Solange Mason seine Policy selbst baut, ist die Grenze für `create-site` weiterhin das
  Datenbank-Credential (`bastion_setup`); das Token stellt sicher, dass Keep auch dann nur
  autorisierte Aufrufe annimmt, wenn ein anderer Aufrufer dazukommt.
- Neue Tests: `compile_fail`, dass `create_site` ohne Token nicht kompiliert; ein Grant mit
  `Scope::Installation` deckt keine Site und keine Seite (Property-Test); Token einer alten
  Policy-Version wird abgelehnt; `bastion_setup` kann weder Tabellen ändern noch Audit
  ändern noch fremde Sites lesen; `bastion_backend` kann keine Sites anlegen.

## Konsequenzen

- Betrieb braucht ein weiteres Credential (Setup), getrennt von Migration und Anwendung.
- Mason: `create-site` nimmt die URL-Datei der Rolle `bastion_setup` statt `bastion_migrate`.

## Verworfene Alternativen

- **Ausnahme dokumentieren und so lassen:** einziger Schreibweg ohne Token; der Aufrufer
  hätte immer die Rolle mit Tabellenbesitz.
- **`Scope::Site` für die neue Site:** Die Site existiert vor dem Anlegen nicht; ein Grant
  auf eine künftige Site-Id wäre ein Vorab-Recht auf beliebige Ids.
- **Anlegen über `bastion_backend`:** gäbe der Anwendung das Recht, Sites zu erzeugen.
