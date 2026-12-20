-- BastionCMS: CONNECT auf die eigene Datenbank ausdrücklich für die Anwendungsrollen (P0-16).
--
-- Sicherheit:
-- - Bisher kam CONNECT über PUBLIC (Standard von PostgreSQL). CloudNativePG entzieht PUBLIC
--   dieses Recht bei der Einrichtung (Härtung); dann konnten sich die Rollen nicht anmelden.
--   Mit der ausdrücklichen Vergabe hängt die Anmeldung nicht mehr am Recht von PUBLIC; ein
--   Betreiber kann PUBLIC das Recht entziehen, ohne BastionCMS zu brechen.
-- - Nur CONNECT, kein CREATE und kein TEMP; nur auf die aktuelle Datenbank. PUBLIC bleibt
--   unverändert (das ist Sache der Einrichtung der Datenbank, nicht der Migration).
-- - Läuft wie 0001 mit einer administrativen Rolle (Eigentümer der Datenbank oder Superuser).

DO $grant$
BEGIN
  EXECUTE format(
    'GRANT CONNECT ON DATABASE %I TO bastion_delivery, bastion_backend, bastion_setup, bastion_migrate',
    current_database()
  );
END
$grant$;
