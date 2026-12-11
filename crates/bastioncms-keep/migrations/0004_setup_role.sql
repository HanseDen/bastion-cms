-- BastionCMS: Rolle bastion_setup zum Anlegen von Sites (ADR 0011, P0-19).
--
-- Sicherheit:
-- - bastion_setup legt Sites mit ihrer Wurzelseite an und schreibt den Audit-Eintrag dazu.
--   Die Rolle besitzt keine Tabellen, umgeht RLS nicht und kann weder Inhalte ändern noch
--   das Audit ändern. bastion_migrate (Tabellenbesitz, kann RLS und Trigger abschalten) wird
--   damit nur noch für Migrationen gebraucht.
-- - SELECT und UPDATE (tree_version) auf sites braucht der Trigger page_created (er läuft mit
--   den Rechten des Aufrufers); RLS begrenzt beides auf die Site des Kontexts.
-- - Die Rolle kann ihren RLS-Kontext selbst setzen. Restriktive Policies begrenzen sie daher
--   auf das Anlegen einer neuen Site (Review P0-19, M1): nur Wurzelseiten (zusammen mit
--   page_root_check und dem Primärschlüssel also nur die eine Wurzel einer neuen Site), die
--   Baumversion nur von 0 auf 1 (sonst könnte sie fremde Token per StaleTree entwerten), im
--   Audit nur 'add_site' mit 'site.create' und nur die Spalten, die Keep schreibt (L2).
-- - Rollenprüfungen wie in 0001: keine BastionCMS-Rolle ist Mitglied einer anderen Rolle
--   (erneut für alle vier, weil 0004 lange nach 0001 laufen kann, Review P0-19, L1), keine
--   Mitglieder, die RLS umgehen, kein Login-Recht vor der Migration.

DO $role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_setup') THEN
    CREATE ROLE bastion_setup NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
END
$role$;

DO $checks$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_auth_members m JOIN pg_roles u ON u.oid = m.member
    WHERE u.rolname IN ('bastion_migrate', 'bastion_backend', 'bastion_delivery', 'bastion_setup')
  ) THEN
    RAISE EXCEPTION 'BastionCMS roles must not be members of other roles';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_auth_members m
    JOIN pg_roles r ON r.oid = m.roleid
    JOIN pg_roles u ON u.oid = m.member
    WHERE r.rolname = 'bastion_setup' AND (u.rolsuper OR u.rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'members of BastionCMS application roles must not bypass row-level security';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_setup' AND rolcanlogin) THEN
    RAISE EXCEPTION 'BastionCMS roles must not have the login right before the migration';
  END IF;
END
$checks$;

ALTER ROLE bastion_setup NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;

SET LOCAL ROLE bastion_migrate;

GRANT USAGE ON SCHEMA bastion TO bastion_setup;
GRANT EXECUTE ON FUNCTION bastion.current_site() TO bastion_setup;
-- INSERT nur auf site_id und root_page: tree_version beginnt immer bei 0 (Re-Review P0-19, R1).
GRANT SELECT, INSERT (site_id, root_page), UPDATE (tree_version) ON bastion.sites TO bastion_setup;
GRANT INSERT (site_id, page_id, parent_id) ON bastion.pages TO bastion_setup;
GRANT INSERT (site_id, principal, action, permission, page_id, revision, sources)
  ON bastion.audit TO bastion_setup;
GRANT USAGE ON SEQUENCE bastion.revisions TO bastion_setup;

CREATE POLICY setup_roots_only ON bastion.pages AS RESTRICTIVE FOR INSERT TO bastion_setup
  WITH CHECK (parent_id IS NULL);
CREATE POLICY setup_new_sites_only ON bastion.sites AS RESTRICTIVE FOR UPDATE TO bastion_setup
  USING (tree_version = 0) WITH CHECK (tree_version = 1);
CREATE POLICY setup_audits_sites_only ON bastion.audit AS RESTRICTIVE FOR INSERT TO bastion_setup
  WITH CHECK (action = 'add_site' AND permission = 'site.create');

RESET ROLE;
