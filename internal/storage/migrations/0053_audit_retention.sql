-- A finished clean-up record leaves with the other audit records once a retention period is set
-- (SweepAudit). Until it is an hour old, the shortest period there is, it stays immutable.
DROP TRIGGER cleanup_slot_delete;
CREATE TRIGGER cleanup_slot_delete BEFORE DELETE ON cleanup_audit_slots
 WHEN json_type(CAST(OLD.payload AS TEXT))<>'null' AND coalesce(json_extract(CAST(OLD.payload AS TEXT),'$.at'),'~')>strftime('%Y-%m-%dT%H:%M:%SZ','now','-1 hour')
 BEGIN SELECT RAISE(ABORT,'immutable cleanup audit'); END;
-- SweepAudit and the Backups page look for the newest backup run; without this they read every record
-- when there is none.
CREATE INDEX idx_audit_backup_run ON audit_events(at) WHERE event='admin.backup_run';
