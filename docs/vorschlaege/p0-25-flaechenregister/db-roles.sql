-- Rechte aller bastion_*-Rollen und von PUBLIC, kanonisch sortiert (eine Zeile je Recht). Ohne
-- das Login-Recht: das setzt die Einrichtung nach der Migration, nicht die Migration selbst.
--
-- PUBLIC zaehlt mit: Ein Recht an PUBLIC hat jede Rolle, auch eine, die es erst spaeter gibt.
-- Eine ACL von NULL heisst "Standardrechte" (acldefault), nicht "keine Rechte": eine Datenbank
-- gibt PUBLIC dann CONNECT und TEMP, eine Funktion EXECUTE. Daher COALESCE mit acldefault.
-- Systemkataloge (pg_*, information_schema) sind ausgenommen: Dort darf PUBLIC von Haus aus
-- lesen, das ist keine Flaeche der Anwendung. Nicht erfasst: Rechte auf Typen und Domains (von
-- Haus aus USAGE fuer PUBLIC, ohne Daten), Sprachen, Fremddatenquellen, Large Objects.
WITH roles AS (SELECT oid, rolname FROM pg_roles WHERE rolname LIKE 'bastion\_%'),
grantees AS (SELECT oid, rolname FROM roles UNION ALL SELECT 0::oid, 'PUBLIC'),
app_ns AS (SELECT oid, nspname, nspowner, nspacl FROM pg_namespace
            WHERE nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema')
SELECT line FROM (
  SELECT format('role %s super=%s createdb=%s createrole=%s bypassrls=%s inherit=%s',
         rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolinherit) AS line
    FROM pg_roles WHERE rolname LIKE 'bastion\_%'
  UNION ALL
  SELECT format('member %s of %s', m.rolname, r.rolname)
    FROM pg_auth_members a JOIN pg_roles r ON r.oid = a.roleid JOIN pg_roles m ON m.oid = a.member
   WHERE r.rolname LIKE 'bastion\_%' OR m.rolname LIKE 'bastion\_%'
  UNION ALL
  SELECT format('table %s %s.%s %s', grantee, table_schema, table_name, privilege_type)
    FROM information_schema.role_table_grants
   WHERE grantee LIKE 'bastion\_%'
  UNION ALL
  SELECT format('column %s %s.%s.%s %s', grantee, table_schema, table_name, column_name, privilege_type)
    FROM information_schema.column_privileges c
   WHERE grantee LIKE 'bastion\_%'
     AND NOT EXISTS (SELECT 1 FROM information_schema.role_table_grants t
                      WHERE t.grantee = c.grantee AND t.table_schema = c.table_schema
                        AND t.table_name = c.table_name AND t.privilege_type = c.privilege_type)
  UNION ALL
  SELECT format('routine %s %s.%s %s', grantee, routine_schema, routine_name, privilege_type)
    FROM information_schema.role_routine_grants
   WHERE grantee LIKE 'bastion\_%'
  UNION ALL
  SELECT format('usage %s %s.%s %s', grantee, object_schema, object_name, object_type)
    FROM information_schema.role_usage_grants
   WHERE grantee LIKE 'bastion\_%'
  UNION ALL
  SELECT format('schema %s %s %s', g.rolname, n.nspname, p.privilege_type)
    FROM app_ns n, LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) p
    JOIN grantees g ON g.oid = p.grantee
  UNION ALL
  SELECT format('database %s %s', g.rolname, p.privilege_type)
    FROM pg_database d, LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) p
    JOIN grantees g ON g.oid = p.grantee
   WHERE d.datname = current_database()
  UNION ALL
  -- PUBLIC auf Tabellen, Sichten, Sequenzen (information_schema zeigt PUBLIC nicht verlaesslich)
  SELECT format('table PUBLIC %s.%s %s', n.nspname, c.relname, p.privilege_type)
    FROM pg_class c JOIN app_ns n ON n.oid = c.relnamespace,
         LATERAL aclexplode(COALESCE(c.relacl, acldefault(
           CASE c.relkind WHEN 'S' THEN 's' ELSE 'r' END::"char", c.relowner))) p
   WHERE p.grantee = 0 AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
  UNION ALL
  SELECT format('column PUBLIC %s.%s.%s %s', n.nspname, c.relname, a.attname, p.privilege_type)
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN app_ns n ON n.oid = c.relnamespace,
         LATERAL aclexplode(a.attacl) p
   WHERE p.grantee = 0 AND a.attnum > 0 AND NOT a.attisdropped
     AND NOT EXISTS (SELECT 1 FROM aclexplode(COALESCE(c.relacl, '{}'::aclitem[])) t
                      WHERE t.grantee = 0 AND t.privilege_type = p.privilege_type)
  UNION ALL
  SELECT format('routine PUBLIC %s.%s %s', n.nspname, f.proname, p.privilege_type)
    FROM pg_proc f JOIN app_ns n ON n.oid = f.pronamespace,
         LATERAL aclexplode(COALESCE(f.proacl, acldefault('f', f.proowner))) p
   WHERE p.grantee = 0
  UNION ALL
  SELECT format('owner %s %s.%s %s', r.rolname, n.nspname, c.relname, c.relkind)
    FROM pg_class c JOIN roles r ON r.oid = c.relowner JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
  UNION ALL
  SELECT format('policy %s.%s %s %s to=%s', schemaname, tablename, policyname, cmd, array_to_string(roles, ','))
    FROM pg_policies WHERE schemaname = 'bastion'
) x ORDER BY line COLLATE "C";
