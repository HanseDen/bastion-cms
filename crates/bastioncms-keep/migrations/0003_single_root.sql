-- BastionCMS, Schema v3: keine zusätzlichen Wurzeln (Nachprüfung P0-13).
--
-- Sicherheit:
-- - Eine Seite ohne Elternseite ist nur als Wurzel ihrer Site erlaubt (sites.root_page). Das
--   Spaltenrecht INSERT (site_id, page_id, parent_id) des Backends ließe sonst Waisen und
--   weitere Wurzeln zu, die der Seitenbaum der Anwendung nie anlegt; die Datenbank verhindert
--   das auch bei einer fehlerhaften oder kompromittierten Anwendung.

SET LOCAL ROLE bastion_migrate;

-- Bestehende Seiten erfüllen die Regel schon (sonst bricht die Migration ab).
DO $check$
BEGIN
  IF EXISTS (
    SELECT 1 FROM bastion.pages p
    WHERE p.parent_id IS NULL AND NOT EXISTS (
      SELECT 1 FROM bastion.sites s WHERE s.site_id = p.site_id AND s.root_page = p.page_id
    )
  ) THEN
    RAISE EXCEPTION 'pages without parent that are not the root of their site exist';
  END IF;
END
$check$;

CREATE FUNCTION bastion.page_root_check() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
  AS $$
  BEGIN
    IF NEW.parent_id IS NULL AND NOT EXISTS (
      SELECT 1 FROM bastion.sites s
      WHERE s.site_id = NEW.site_id AND s.root_page = NEW.page_id
    ) THEN
      RAISE EXCEPTION 'a page without parent must be the root of its site';
    END IF;
    RETURN NEW;
  END $$;
REVOKE ALL ON FUNCTION bastion.page_root_check() FROM PUBLIC;
CREATE TRIGGER page_root_check BEFORE INSERT OR UPDATE OF parent_id ON bastion.pages
  FOR EACH ROW EXECUTE FUNCTION bastion.page_root_check();

-- Zurück zur ausführenden Rolle, damit sqlx die Migration verbuchen kann.
RESET ROLE;
