-- BastionCMS, Schema v1 (P0-11).
--
-- Sicherheit:
-- - Drei Rollen ohne Login, Superuser-, BYPASSRLS-, CREATEDB- oder CREATEROLE-Recht:
--   bastion_migrate besitzt Schema und Tabellen, bastion_backend liest und schreibt Inhalte,
--   bastion_delivery liest nur. Anwendungsrollen besitzen keine Tabellen (ADR 0006); das
--   Login-Recht vergibt der Betrieb (bzw. der Test) getrennt.
-- - Row-Level-Security auf allen Tabellen, mit FORCE (gilt auch für den Besitzer). Der
--   Site-Kontext kommt nur aus bastion.site, gesetzt per SET LOCAL bzw. set_config(..., true)
--   in der Transaktion. Ohne Kontext ist bastion.current_site() NULL und keine Zeile sichtbar
--   (fail closed).
-- - Das Audit ist nur anfügbar: keine UPDATE-/DELETE-/TRUNCATE-Rechte, zusätzlich ein Trigger,
--   der Änderungen auch für den Besitzer ablehnt. Das schützt vor Versehen, nicht vor dem
--   Besitzer selbst (er kann den Trigger entfernen); Export bzw. Hash-Kette folgen später.
-- - RLS schützt vor fehlerhaften Abfragen (vergessene oder falsche Site), nicht vor einer
--   kompromittierten Anwendung: jede Rolle kann bastion.site selbst setzen. Echte Trennung
--   zwischen Mandanten bräuchte Rollen bzw. Verbindungen je Site.
-- - Revisionsnummern kommen aus einer Sequenz und werden nie wiederverwendet.

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_migrate') THEN
    CREATE ROLE bastion_migrate NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_backend') THEN
    CREATE ROLE bastion_backend NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bastion_delivery') THEN
    CREATE ROLE bastion_delivery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
END
$roles$;

-- Rollennamen gelten clusterweit; eine schon vorhandene Rolle wird nicht ungeprüft übernommen
-- (Review P0-11, M3 und Nachprüfung N1/N2). Die Prüfung läuft vor jeder Änderung an den
-- Rollen; schlägt sie fehl, rollt die ganze Migration zurück.
DO $checks$
BEGIN
  -- Über eine Mitgliedschaft könnte eine Anwendungsrolle per SET ROLE an fremde Rechte kommen,
  -- etwa an bastion_migrate (RLS und Trigger abschalten).
  IF EXISTS (
    SELECT 1 FROM pg_auth_members m JOIN pg_roles u ON u.oid = m.member
    WHERE u.rolname IN ('bastion_migrate', 'bastion_backend', 'bastion_delivery')
  ) THEN
    RAISE EXCEPTION 'BastionCMS roles must not be members of other roles';
  END IF;
  -- Mitglied von bastion_migrate ist höchstens, wer migriert (ab PostgreSQL 16 bekommt der
  -- Anleger einer Rolle automatisch eine Mitgliedschaft).
  IF EXISTS (
    SELECT 1 FROM pg_auth_members m
    JOIN pg_roles r ON r.oid = m.roleid
    JOIN pg_roles u ON u.oid = m.member
    WHERE r.rolname = 'bastion_migrate' AND u.rolname NOT IN (current_user, session_user)
  ) THEN
    RAISE EXCEPTION 'only the migrating role may be a member of bastion_migrate';
  END IF;
  -- Ein Login-Benutzer, der als Anwendungsrolle arbeitet, darf RLS nicht umgehen können.
  IF EXISTS (
    SELECT 1 FROM pg_auth_members m
    JOIN pg_roles r ON r.oid = m.roleid
    JOIN pg_roles u ON u.oid = m.member
    WHERE r.rolname IN ('bastion_backend', 'bastion_delivery')
      AND (u.rolsuper OR u.rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'members of BastionCMS application roles must not bypass row-level security';
  END IF;
  -- Eine Rolle mit Login-Recht stammt nicht aus dieser Migration (die legt alle ohne Login an);
  -- das Login-Recht vergibt der Betrieb erst danach.
  IF EXISTS (
    SELECT 1 FROM pg_roles
    WHERE rolname IN ('bastion_migrate', 'bastion_backend', 'bastion_delivery') AND rolcanlogin
  ) THEN
    RAISE EXCEPTION 'BastionCMS roles must not have the login right before the migration';
  END IF;
END
$checks$;

ALTER ROLE bastion_migrate NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
ALTER ROLE bastion_backend NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
ALTER ROLE bastion_delivery NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;

-- Kein Schema, in das jeder Objekte legen kann (Suchpfad-Angriffe, PostgreSQL < 15).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA bastion AUTHORIZATION bastion_migrate;
REVOKE ALL ON SCHEMA bastion FROM PUBLIC;
GRANT USAGE ON SCHEMA bastion TO bastion_backend, bastion_delivery;

-- Alles Folgende gehört bastion_migrate.
SET LOCAL ROLE bastion_migrate;

CREATE FUNCTION bastion.current_site() RETURNS bigint
  LANGUAGE sql STABLE
  SET search_path = pg_catalog
  AS $$ SELECT NULLIF(current_setting('bastion.site', true), '')::bigint $$;
REVOKE ALL ON FUNCTION bastion.current_site() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bastion.current_site() TO bastion_backend, bastion_delivery;

CREATE TABLE bastion.sites (
  site_id      bigint PRIMARY KEY CHECK (site_id >= 0),
  root_page    bigint NOT NULL CHECK (root_page >= 0),
  tree_version bigint NOT NULL DEFAULT 0 CHECK (tree_version >= 0)
);

-- Ein Knoten des Seitenbaums; die Inhaltsspalten sind leer, bis die Seite gespeichert wurde.
CREATE TABLE bastion.pages (
  site_id   bigint NOT NULL REFERENCES bastion.sites (site_id),
  page_id   bigint NOT NULL CHECK (page_id >= 0),
  parent_id bigint,
  -- Längen als zweite Verteidigungslinie hinter der Firewall (Review P0-11, H5).
  title     text CHECK (octet_length(title) <= 65536),
  slug      text CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(slug) <= 128),
  teaser    text CHECK (octet_length(teaser) <= 65536),
  link      text CHECK (octet_length(link) <= 2048),
  layout    text CHECK (layout ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND length(layout) <= 128),
  revision  bigint CHECK (revision > 0),
  PRIMARY KEY (site_id, page_id),
  FOREIGN KEY (site_id, parent_id) REFERENCES bastion.pages (site_id, page_id),
  UNIQUE (site_id, parent_id, slug),
  CHECK ((title IS NULL) = (slug IS NULL)
     AND (title IS NULL) = (layout IS NULL)
     AND (title IS NULL) = (revision IS NULL))
);

CREATE TABLE bastion.audit (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  site_id     bigint NOT NULL,
  principal   bigint NOT NULL,
  action      text NOT NULL CHECK (length(action) <= 64),
  permission  text NOT NULL CHECK (length(permission) <= 64),
  page_id     bigint,
  revision    bigint NOT NULL CHECK (revision > 0),
  -- Herkunft geänderter Felder, z. B. 'harmless:teaser' (Review P0-10, L3); leer = Editor.
  sources     text[] NOT NULL DEFAULT '{}',
  recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE SEQUENCE bastion.revisions AS bigint MINVALUE 1 NO CYCLE;

CREATE FUNCTION bastion.refuse_audit_change() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
  AS $$ BEGIN RAISE EXCEPTION 'audit is append-only'; END $$;
REVOKE ALL ON FUNCTION bastion.refuse_audit_change() FROM PUBLIC;

-- Die Baumversion steigt nur (das Backend braucht UPDATE darauf für die Zeilensperre).
CREATE FUNCTION bastion.tree_version_only_grows() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog
  AS $$
  BEGIN
    IF NEW.tree_version <= OLD.tree_version THEN
      RAISE EXCEPTION 'tree version must grow';
    END IF;
    RETURN NEW;
  END $$;
REVOKE ALL ON FUNCTION bastion.tree_version_only_grows() FROM PUBLIC;
CREATE TRIGGER tree_version_grows BEFORE UPDATE OF tree_version ON bastion.sites
  FOR EACH ROW EXECUTE FUNCTION bastion.tree_version_only_grows();

-- Pro Anweisung, nicht pro Zeile: Auch eine Anweisung, die (etwa wegen RLS) keine Zeile
-- trifft, wird abgelehnt.
CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON bastion.audit
  FOR EACH STATEMENT EXECUTE FUNCTION bastion.refuse_audit_change();

ALTER TABLE bastion.sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE bastion.sites FORCE ROW LEVEL SECURITY;
ALTER TABLE bastion.pages ENABLE ROW LEVEL SECURITY;
ALTER TABLE bastion.pages FORCE ROW LEVEL SECURITY;
ALTER TABLE bastion.audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE bastion.audit FORCE ROW LEVEL SECURITY;

CREATE POLICY site_isolation ON bastion.sites
  USING (site_id = bastion.current_site()) WITH CHECK (site_id = bastion.current_site());
CREATE POLICY site_isolation ON bastion.pages
  USING (site_id = bastion.current_site()) WITH CHECK (site_id = bastion.current_site());
CREATE POLICY site_isolation ON bastion.audit
  USING (site_id = bastion.current_site()) WITH CHECK (site_id = bastion.current_site());

-- Backend: Inhalte lesen und schreiben, Baumversion fortschreiben (Zeilensperre), Audit anfügen.
-- Kein INSERT auf pages: Seiten anlegen ist eine Baumänderung und kommt mit einem eigenen,
-- auditierten Pfad (Review P0-11, L3).
GRANT SELECT, UPDATE (tree_version) ON bastion.sites TO bastion_backend;
GRANT SELECT, UPDATE (title, slug, teaser, link, layout, revision)
  ON bastion.pages TO bastion_backend;
GRANT SELECT, INSERT ON bastion.audit TO bastion_backend;
GRANT USAGE ON SEQUENCE bastion.revisions TO bastion_backend;

-- Delivery: nur lesen, kein Audit.
GRANT SELECT ON bastion.sites, bastion.pages TO bastion_delivery;

-- Zurück zur ausführenden Rolle, damit sqlx die Migration verbuchen kann.
RESET ROLE;
