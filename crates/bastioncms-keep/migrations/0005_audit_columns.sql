-- BastionCMS: Audit-Spaltenrechte fuer das Backend (Abschluss-Review P0-15, L1).
--
-- Sicherheit: bastion_backend darf Audit-Eintraege nur mit den Spalten anlegen, die Keep
-- schreibt. id und recorded_at kommen immer aus der Datenbank, so dass ein kompromittiertes
-- Backend keine rueckdatierten oder selbst nummerierten Eintraege schreiben kann. Wie bei
-- bastion_setup (0004).

SET LOCAL ROLE bastion_migrate;

REVOKE INSERT ON bastion.audit FROM bastion_backend;
GRANT INSERT (site_id, principal, action, permission, page_id, revision, sources)
  ON bastion.audit TO bastion_backend;

RESET ROLE;

-- REVOKE wirkt nur auf Rechte, die bastion_migrate vergeben hat. Hat jemand INSERT auf anderem
-- Weg vergeben, bricht die Migration ab statt still weiterzulaufen (fail closed).
DO $$
BEGIN
  IF has_column_privilege('bastion_backend', 'bastion.audit', 'recorded_at', 'INSERT')
     OR has_column_privilege('bastion_backend', 'bastion.audit', 'id', 'INSERT') THEN
    RAISE EXCEPTION 'bastion_backend may still set id or recorded_at of audit entries';
  END IF;
END
$$;
