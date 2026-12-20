-- Rechte aller bastion_*-Rollen, kanonisch sortiert (eine Zeile je Recht). Ohne das
-- Login-Recht: das setzt die Einrichtung nach der Migration, nicht die Migration selbst.
WITH roles AS (SELECT oid, rolname FROM pg_roles WHERE rolname LIKE 'bastion\_%')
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
  SELECT format('schema %s %s %s', r.rolname, n.nspname, p.privilege_type)
    FROM pg_namespace n, LATERAL aclexplode(n.nspacl) p JOIN roles r ON r.oid = p.grantee
  UNION ALL
  SELECT format('database %s %s', r.rolname, p.privilege_type)
    FROM pg_database d, LATERAL aclexplode(d.datacl) p JOIN roles r ON r.oid = p.grantee
   WHERE d.datname = current_database()
  UNION ALL
  SELECT format('owner %s %s.%s %s', r.rolname, n.nspname, c.relname, c.relkind)
    FROM pg_class c JOIN roles r ON r.oid = c.relowner JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
  UNION ALL
  SELECT format('policy %s.%s %s %s to=%s', schemaname, tablename, policyname, cmd, array_to_string(roles, ','))
    FROM pg_policies WHERE schemaname = 'bastion'
) x ORDER BY line COLLATE "C";
