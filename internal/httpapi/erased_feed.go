package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const erasedCursor = "erased_poll_revision"

// PollErased reconciles the authenticated suite feed on the elected worker. Fetching stays
// outside the writer transaction; fences, access revocation, ownership transfer and the cursor
// commit together. Restores clear the cursor so notices since zero are applied again.
func PollErased(ctx context.Context, db *sql.DB, dir suitedir.Client) error {
	tenancy, err := storage.TenancyOfContext(ctx, db)
	if err != nil || !tenancy.Multi() {
		return err
	}
	since, err := readErasedCursor(ctx, db)
	if err != nil {
		return err
	}
	notices, _, err := dir.Erased(ctx, since)
	if err != nil {
		return err
	}
	// One member per transaction: a long replay never holds the global writer for the feed.
	for _, n := range notices {
		applied, err := applyErasedNotice(ctx, db, dir.Issuer, since, n)
		if err != nil || !applied {
			return err
		}
		since = n.Revision
	}
	return nil
}

func readErasedCursor(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (int64, error) {
	var n int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(CAST(value AS BIGINT)),0) FROM server_settings WHERE key=?`, erasedCursor).Scan(&n)
	return n, err
}

func applyErasedNotice(ctx context.Context, db *sql.DB, issuer string, since int64, notice suitedir.ErasedSubject) (bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	current, err := readErasedCursor(ctx, tx)
	if err != nil {
		return false, err
	}
	if current != since {
		return false, nil
	} // Another replica committed first; fetch its remainder next tick.
	if err := eraseSubjectTx(ctx, tx, issuer, notice.Sub, notice.OrgID, notice.Revision); err != nil {
		return false, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at`, erasedCursor, strconv.FormatInt(notice.Revision, 10), now); err != nil {
		return false, err
	}
	if err := storage.RecordAuditOutcomeTx(tx, "", "directory.erase_reconcile", "", "", "success", "notices=1", "erased-poll"); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// eraseSubjectTx is shared by the signed webhook and the authenticated replay feed. Unknown
// subjects still get a fence; an org mismatch refuses that notice without advancing past it.
func eraseSubjectTx(ctx context.Context, tx *sql.Tx, issuer, subject, org string, revision int64) error {
	var user, accountOrg string
	err := tx.QueryRowContext(ctx, `SELECT id,org_id FROM users WHERE sso_issuer=? AND sso_subject=?`, issuer, subject).Scan(&user, &accountOrg)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if user != "" && accountOrg != org {
		return errors.New("erased feed: account org differs")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO erased_subjects(subject,org_id,revision) VALUES(?,?,?) ON CONFLICT(subject) DO NOTHING`, subject, org, revision); err != nil {
		return err
	}
	var savedOrg string
	if err := tx.QueryRowContext(ctx, `SELECT org_id FROM erased_subjects WHERE subject=?`, subject).Scan(&savedOrg); err != nil {
		return err
	}
	if savedOrg != org {
		return errors.New("erased feed: subject org differs")
	}
	if user == "" {
		return nil
	}
	if err := storage.NoteEndedSessionsTx(tx, `user_id=?`, user); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, q := range []string{`UPDATE sessions SET revoked_at=? WHERE`, `UPDATE devices SET revoked_at=? WHERE platform<>'identity' AND`} {
		if _, err := tx.ExecContext(ctx, q+` user_id=? AND revoked_at=''`, now, user); err != nil {
			return err
		}
	}
	return eraseMemberTx(tx, user)
}

// ResumeErasures begins the erasure again of everybody in erased_subjects whose account isn't marked
// erased: earlier versions let a directory event that arrived later set the status back, and
// storage.EraseMembers, which finishes the erasure, then no longer found the account.
func ResumeErasures(ctx context.Context, db *sql.DB) error {
	tenancy, err := storage.TenancyOfContext(ctx, db)
	if err != nil || !tenancy.Multi() {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT u.sso_issuer,e.subject,e.org_id,e.revision FROM erased_subjects e JOIN users u ON u.sso_subject=e.subject AND u.org_id=e.org_id WHERE u.status<>'erased'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type erasure struct {
		issuer, subject, org string
		revision             int64
	}
	var again []erasure
	for rows.Next() {
		var e erasure
		if err := rows.Scan(&e.issuer, &e.subject, &e.org, &e.revision); err != nil {
			return err
		}
		again = append(again, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, e := range again {
		if err := dbTxContext(ctx, db, func(tx *sql.Tx) error {
			if err := eraseSubjectTx(ctx, tx, e.issuer, e.subject, e.org, e.revision); err != nil {
				return err
			}
			return storage.RecordAuditOutcomeTx(tx, "", "directory.erase_resume", "", "", "success", "", "erase-resume")
		}); err != nil {
			return err
		}
	}
	return nil
}

// FinishRestoreReplay lifts a restore's replay gate (storage.RestoreReplayKey) once the org
// and erased feeds, read from zero, list nothing past the stored cursors: every deleted org is
// marked again and every erased subject fenced before any customer org serves. The elected
// worker runs it after both polls; the gate stays while either feed fails or has more.
func FinishRestoreReplay(ctx context.Context, db *sql.DB, dir suitedir.Client) error {
	var gated bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM server_settings WHERE key=?)`, storage.RestoreReplayKey).Scan(&gated); err != nil || !gated {
		return err
	}
	cursors := func(q interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}) (orgs, erased int64, err error) {
		err = q.QueryRowContext(ctx, `SELECT COALESCE(MAX(CASE WHEN key='org_feed_revision' THEN CAST(value AS BIGINT) END),0),COALESCE(MAX(CASE WHEN key=? THEN CAST(value AS BIGINT) END),0) FROM server_settings WHERE key IN ('org_feed_revision',?)`, erasedCursor, erasedCursor).Scan(&orgs, &erased)
		return orgs, erased, err
	}
	orgCursor, erasedAt, err := cursors(db)
	if err != nil {
		return err
	}
	if orgs, _, err := dir.Orgs(ctx, orgCursor); err != nil || len(orgs) > 0 {
		return err
	}
	if notices, _, err := dir.Erased(ctx, erasedAt); err != nil || len(notices) > 0 {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	o, e, err := cursors(tx)
	if err != nil || o != orgCursor || e != erasedAt {
		return err
	} // A poll committed meanwhile; check again next tick.
	res, err := tx.ExecContext(ctx, `DELETE FROM server_settings WHERE key=?`, storage.RestoreReplayKey)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return err
	}
	if err := storage.RecordAuditOutcomeTx(tx, "", "platform.restore_replayed", "", "", "success", "orgs_and_erasures_replayed", "restore-replay"); err != nil {
		return err
	}
	return tx.Commit()
}
