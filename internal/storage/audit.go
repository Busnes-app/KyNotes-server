package storage

import (
	"context"
	"database/sql"
	"errors"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"time"
)

// AuditOrgSQL is an audit row's org_id for the actor bound to its one placeholder. Single mode:
// the default org, always. Multi mode: the actor's org, or NULL (a platform row) for a staff
// account or an actor that is no account ("system"). The mode and staff org are the rows
// ensureOrgs recorded, so every writer and replica decides alike.
const AuditOrgSQL = `(CASE WHEN (SELECT value FROM server_settings WHERE key='tenancy_mode')='multi' THEN (SELECT NULLIF(u.org_id,(SELECT value FROM server_settings WHERE key='staff_org_id')) FROM users u WHERE u.id=?) ELSE '` + DefaultOrgID + `' END)`

// RecordAuditOutcome returns persistence errors so export and backup callers cannot
// claim an audited operation when its audit row was lost. reason must contain no secrets.
func RecordAuditOutcome(db *sql.DB, actor, event, container, object, outcome, reason, requestID string) error {
	return RecordAuditOutcomeContext(context.Background(), db, actor, event, container, object, outcome, reason, requestID)
}

func RecordAuditOutcomeContext(ctx context.Context, db *sql.DB, actor, event, container, object, outcome, reason, requestID string) error {
	return recordAuditOutcome(func(q string, args ...any) (sql.Result, error) {
		return db.ExecContext(ctx, q, args...)
	}, actor, event, container, object, outcome, reason, requestID)
}

// RecordAuditOutcomeTx commits the audit with its owning security mutation.
func RecordAuditOutcomeTx(tx *sql.Tx, actor, event, container, object, outcome, reason, requestID string) error {
	return recordAuditOutcome(tx.Exec, actor, event, container, object, outcome, reason, requestID)
}

func recordAuditOutcome(exec func(string, ...any) (sql.Result, error), actor, event, container, object, outcome, reason, requestID string) error {
	id, err := ids.Mint("aud")
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = exec(`INSERT INTO audit_events(id,user_id,event,container_id,object_id,created_at,at,outcome,actor_user_id,request_id,reason_code,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,`+AuditOrgSQL+`)`, id, actor, event, container, object, now, now, outcome, actor, requestID, reason, actor)
	return err
}

const (
	auditSweepBatch   = 1000
	auditSweepBatches = 20
	auditSweepBudget  = 2 * time.Second

	newestBackupRun = `SELECT at FROM audit_events WHERE event='admin.backup_run' ORDER BY at DESC LIMIT 1`
)

// SweepAudit deletes the audit records from before the given time. On SQLite the newest backup run
// stays, which the Backups page shows as the last result; replicas have no such page and record none.
// Each batch is a transaction of its own, and one call starts no further batch after
// auditSweepBatches or auditSweepBudget; a batch that has begun is not cut off, so a slow disk still
// gets somewhere. more says that records may be left.
// Rows from before migration 0008 have an empty at: created_at is their time.
// ponytail: finished clean-up slots (SQLite) have no index on their time, so each call reads them
// all; give the time a column of its own if an install ever collects millions.
func SweepAudit(ctx context.Context, db *sql.DB, before time.Time) (more bool, err error) {
	ctx = AtomicWrite(ctx)
	cutoff := before.UTC().Format(time.RFC3339)
	const old = `SELECT id FROM audit_events WHERE at<?1 AND (at<>'' OR created_at<?1)`
	type sweep struct {
		q    string
		args []any
	}
	var sweeps []sweep
	if IsPostgres(db) {
		sweeps = []sweep{{`WITH doomed AS (` + old + ` LIMIT ?2 FOR UPDATE SKIP LOCKED) DELETE FROM audit_events a USING doomed d WHERE a.id=d.id`, []any{cutoff, auditSweepBatch}}}
	} else {
		var lastRun string
		if err := db.QueryRowContext(ctx, newestBackupRun).Scan(&lastRun); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		sweeps = []sweep{{`DELETE FROM audit_events WHERE id IN (` + old + ` AND NOT (event='admin.backup_run' AND at=?3) LIMIT ?2)`, []any{cutoff, auditSweepBatch, lastRun}}, {`DELETE FROM cleanup_audit_slots WHERE source_id IN (SELECT source_id FROM cleanup_audit_slots
 WHERE json_type(CAST(payload AS TEXT))='object' AND json_extract(CAST(payload AS TEXT),'$.at')<?1 LIMIT ?2)`, []any{cutoff, auditSweepBatch}}}
	}
	start := time.Now()
	for range auditSweepBatches {
		if time.Since(start) > auditSweepBudget {
			return true, nil
		}
		res, err := db.ExecContext(ctx, sweeps[0].q, sweeps[0].args...)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, err
		}
		if n == auditSweepBatch {
			continue
		}
		if sweeps = sweeps[1:]; len(sweeps) == 0 {
			return false, nil
		}
	}
	return true, nil
}
