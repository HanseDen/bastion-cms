-- BastionCMS, Schema v2 (P0-13): Seiten anlegen.
--
-- Sicherheit:
-- - Das Backend legt Seiten nur als leere Baumknoten an (Spaltenrecht auf site_id, page_id,
--   parent_id); Inhalt kommt nur über UPDATE mit Revision und Audit (Review P0-11, L3).
-- - Jede neue Seite ändert den Baum: Die Baumversion steigt in derselben Transaktion, so dass
--   Token, die vor der Änderung ausgestellt wurden, nicht mehr passen (ADR 0007).

SET LOCAL ROLE bastion_migrate;

CREATE FUNCTION bastion.page_created() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
  AS $$
  BEGIN
    UPDATE bastion.sites SET tree_version = tree_version + 1 WHERE site_id = NEW.site_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'unknown site';
    END IF;
    RETURN NEW;
  END $$;
REVOKE ALL ON FUNCTION bastion.page_created() FROM PUBLIC;
CREATE TRIGGER page_created AFTER INSERT ON bastion.pages
  FOR EACH ROW EXECUTE FUNCTION bastion.page_created();

GRANT INSERT (site_id, page_id, parent_id) ON bastion.pages TO bastion_backend;

-- Zurück zur ausführenden Rolle, damit sqlx die Migration verbuchen kann.
RESET ROLE;
