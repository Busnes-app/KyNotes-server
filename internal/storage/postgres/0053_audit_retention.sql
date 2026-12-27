-- SweepAudit and the Backups page look for the newest backup run; without this they read every record
-- when there is none. PostgreSQL has no clean-up slots, so SQLite's trigger change has no part here.
CREATE INDEX idx_audit_backup_run ON audit_events(at) WHERE event='admin.backup_run';
