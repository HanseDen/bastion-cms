-- BastionCMS: Basisrevision im Audit (ADR 0014).
--
-- Sicherheit: Ein Speichern nennt die Revision, von der der Redakteur ausging und auf der die
-- Hooks entschieden haben (NULL beim ersten Speichern und bei anderen Aktionen). bastion_backend
-- darf die neue Spalte beim Anlegen setzen, wie die übrigen Spalten aus 0005; id und
-- recorded_at bleiben der Datenbank vorbehalten.

SET LOCAL ROLE bastion_migrate;

ALTER TABLE bastion.audit
  ADD COLUMN base_revision bigint
    CHECK (base_revision IS NULL
           OR (action = 'save_page' AND base_revision > 0 AND base_revision < revision));

GRANT INSERT (base_revision) ON bastion.audit TO bastion_backend;

RESET ROLE;
