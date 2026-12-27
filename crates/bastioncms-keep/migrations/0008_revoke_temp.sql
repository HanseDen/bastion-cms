-- BastionCMS: keine temporären Tabellen für PUBLIC und die Anwendungsrollen (ADR 0012, A12).
--
-- Sicherheit:
-- - PostgreSQL gibt PUBLIC standardmäßig TEMP auf jede Datenbank. Eine temporäre Tabelle legt
--   ihr Schema pg_temp vor alle anderen in den Suchpfad für Tabellen und Typen; Code mit
--   Datenbankzugang könnte damit unqualifizierte Typnamen überdecken. Die Anwendung braucht
--   keine temporären Tabellen.
-- - Entzogen wird PUBLIC und jeder Anwendungsrolle (auch ein direkt vergebenes Recht). Vorher
--   prüft die Migration erneut, dass die Anwendungsrollen in keiner anderen Rolle Mitglied sind
--   (die Rollen sind NOINHERIT: has_database_privilege sähe ein Recht hinter SET ROLE nicht);
--   danach, dass keine Anwendungsrolle TEMP noch hat. Sonst bricht sie ab und alles wird
--   zurückgerollt (fail closed; Review P0-28, L1).
-- - Zweite Linie: Die Rückgabeprüfung des Pools verwirft eine Verbindung, die ein temporäres
--   Schema hat (keep-read, RELEASE_CHECK).
-- - Ändert die Rechte von PUBLIC auf dieser einen Datenbank; abweichend von 0007, weil TEMP
--   eine Schwäche ist, die BastionCMS selbst betrifft. Läuft mit einer administrativen Rolle.

DO $revoke$
DECLARE
  role text;
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles u ON u.oid = m.member
    WHERE u.rolname IN ('bastion_migrate', 'bastion_backend', 'bastion_delivery', 'bastion_setup')
  ) THEN
    RAISE EXCEPTION 'BastionCMS roles must not be members of other roles';
  END IF;
  EXECUTE format(
    'REVOKE TEMP ON DATABASE %I FROM PUBLIC, bastion_delivery, bastion_backend, bastion_setup, bastion_migrate',
    current_database()
  );
  FOREACH role IN ARRAY ARRAY['bastion_delivery', 'bastion_backend', 'bastion_setup', 'bastion_migrate']
  LOOP
    IF pg_catalog.has_database_privilege(role, pg_catalog.current_database(), 'TEMP') THEN
      RAISE EXCEPTION 'role % still has TEMP on this database', role;
    END IF;
  END LOOP;
END
$revoke$;
