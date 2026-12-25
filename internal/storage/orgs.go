package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"
)

// DefaultOrgID is KyIdentity's default org: the one org of a single-tenant install.
const DefaultOrgID = "00000000-0000-0000-0000-000000000001"

// ErrTenancyMode: the database was set up in another tenancy mode than this start.
var ErrTenancyMode = errors.New("database tenancy mode differs from the configured mode")

// ensureOrgs records the tenancy mode and the default org. It checks before it writes, so a
// refused start leaves the database as it was. The gated replica opener uses its separate
// immutable multi-mode binding; this single-mode path never converts an installation.
func (s *Store) ensureOrgs() error {
	const mode = "single"
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stored, err := storedTenancyMode(tx)
	if err != nil {
		return err
	}
	if stored != "" && stored != mode {
		return fmt.Errorf("%w: database is %s, this start is %s", ErrTenancyMode, stored, mode)
	}
	if _, err = tx.Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('tenancy_mode',?,?) ON CONFLICT(key) DO NOTHING`, mode, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if stored, err = storedTenancyMode(tx); err != nil || stored != mode {
		return errors.Join(err, fmt.Errorf("%w: database is %s, this start is %s", ErrTenancyMode, stored, mode))
	}
	if _, err = tx.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local') ON CONFLICT(id) DO NOTHING`, DefaultOrgID); err != nil {
		return err
	}
	if err = seedOrgFeedRead(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// storedTenancyMode is the recorded mode, or single for a database that predates the record
// (it has the default org), or "" for a fresh one.
func storedTenancyMode(tx *sql.Tx) (string, error) {
	var mode string
	err := tx.QueryRow(`SELECT value FROM server_settings WHERE key='tenancy_mode'`).Scan(&mode)
	if !errors.Is(err, sql.ErrNoRows) {
		return mode, err
	}
	var n int
	if err = tx.QueryRow(`SELECT count(*) FROM orgs WHERE id=?`, DefaultOrgID).Scan(&n); err != nil || n == 0 {
		return "", err
	}
	return "single", nil
}

// Tenancy is the install's recorded mode (ensureOrgs), read where a rule differs by mode.
// Region is multi mode's first cell, recorded at the first start as the staff org's cell.
type Tenancy struct{ Mode, StaffOrg, Region string }

func (t Tenancy) Multi() bool { return t.Mode == "multi" }

// Binds reports whether a start with want's mode and staff org serving cells (KY_CELLS) may use
// a database recorded as t: cells may be added or reordered, but must keep the staff org's cell.
func (t Tenancy) Binds(want Tenancy, cells []string) bool {
	return t.Mode == want.Mode && t.StaffOrg == want.StaffOrg && slices.Contains(cells, t.Region)
}

// servedCellKey prefixes one server_settings row per cell this deployment serves (KY_CELLS),
// replaced at every multi-mode start (SetServedCells).
const servedCellKey = "cell:"

// InServedCell is SQL that is true when the orgs row aliased alias is in a served cell (Cells, C5).
func InServedCell(alias string) string {
	return `EXISTS(SELECT 1 FROM server_settings sc WHERE sc.key='` + servedCellKey + `'||` + alias + `.home_region)`
}

// SetServedCells makes cells the cells this deployment serves. Rows are added before others are
// removed, so replicas starting together with one list never collide.
func SetServedCells(ctx context.Context, db *sql.DB, cells []string) error {
	if len(cells) == 0 {
		return errors.New("served cells: none")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	keep := make([]any, len(cells))
	marks := ""
	for i, cell := range cells {
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,'','') ON CONFLICT(key) DO NOTHING`, servedCellKey+cell); err != nil {
			return err
		}
		keep[i], marks = servedCellKey+cell, marks+",?"
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM server_settings WHERE key LIKE '`+servedCellKey+`%' AND key NOT IN (`+marks[1:]+`)`, keep...); err != nil {
		return err
	}
	return tx.Commit()
}

// boundTenancy caches the immutable startup tenancy for PostgreSQL handles opened through
// OpenPostgresReplica (where tenancy_mode, staff_org_id and region are verified and fixed for the
// lifetime of the process). Test handles opened through storage.Open stay uncached so tests that
// mutate server_settings observe their writes immediately.
var boundTenancy sync.Map // *sql.DB -> Tenancy

func registerBoundTenancy(db *sql.DB, t Tenancy) {
	if db != nil {
		boundTenancy.Store(db, t)
	}
}

func clearBoundTenancy(db *sql.DB) {
	if db != nil {
		boundTenancy.Delete(db)
	}
}

func cachedTenancy(db *sql.DB) (Tenancy, bool) {
	if db == nil {
		return Tenancy{}, false
	}
	v, ok := boundTenancy.Load(db)
	if !ok {
		return Tenancy{}, false
	}
	return v.(Tenancy), true
}

func tenancyOfWithDB(db *sql.DB, q rowQuerier) (Tenancy, error) {
	if t, ok := cachedTenancy(db); ok {
		return t, nil
	}
	return TenancyOf(q)
}

// TenancyOf reads the recorded mode, staff org and region; a database without the record is
// single-tenant.
func TenancyOf(q interface {
	QueryRow(string, ...any) *sql.Row
}) (Tenancy, error) {
	if db, ok := q.(*sql.DB); ok {
		if t, hit := cachedTenancy(db); hit {
			return t, nil
		}
	}
	var t Tenancy
	err := q.QueryRow(tenancyQuery).Scan(&t.Mode, &t.StaffOrg, &t.Region)
	return t, err
}

// OrgServes is SQL that is true when the org named by the column expression col may be served:
// always in single mode; in multi mode only an active, enabled org in a cell this deployment
// serves (tenancy N9, N13, Cells), and, but for the staff org, only while the org feed is current
// (orgFeedCurrent). Credential checks and the workers carry it, so a stopped org is refused on
// the next request and its reminders and blobs wait.
func OrgServes(col string) string { return orgServes(col, "1", orgFeedCurrent()) }

// OrgDeletes is SQL true when object GC may delete what no row of the org col names refers to any more:
// OrgServes on a feed read within OrgDeleteFeedMaxAge, and also with this app switched off for the org, by
// KyIdentity or by the move of its cell: that can last for ever while an erasure there has to finish.
// KyIdentity may have stopped a customer org since an older read, and a stopped org keeps its objects. The
// list and the delete itself both check it.
func OrgDeletes(col string) string {
	return orgServes(col, "0,1", orgFeedReadWithin(OrgDeleteFeedMaxAge))
}

func orgServes(col, enabled, feed string) string {
	return `(COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')<>'multi' OR EXISTS(SELECT 1 FROM orgs so WHERE so.id=` + col + ` AND so.status='active' AND so.enabled IN (` + enabled + `) AND ` + InServedCell("so") + ` AND (so.id=(SELECT value FROM server_settings WHERE key='staff_org_id') OR ` + feed + `)))`
}

// OrgExports is SQL true while the org col names is open for exports (exportStates), enabled and in a
// served cell: it admits an export_only session although it doesn't serve (spec N11). It too
// needs the org feed current, so a restored database exports nothing before its replay ends.
func OrgExports(col string) string {
	return `(EXISTS(SELECT 1 FROM orgs eo WHERE eo.id=` + col + ` AND ` + exportStates("eo") + ` AND eo.enabled=1 AND ` + InServedCell("eo") + `) AND ` + orgFeedCurrent() + `)`
}

// exportStates: a paused plan exports only while KyIdentity says so ("export"), which it never does for an
// org blocked for abuse. export_revision is the revision that said so: another one, written by a server that
// doesn't know the field, says nothing about it. A scheduled deletion exports without it, for a KyIdentity older than the field;
// a newer one that closes such an org lists it as not enabled.
func exportStates(o string) string {
	return `(` + o + `.status='deletion_scheduled' OR ` + o + `.status='suspended' AND ` + o + `.export_revision=` + o + `.revision AND ` + o + `.revision>0)`
}

// OrgPending is SQL true, in multi mode, for a customer org whose state is unknown: KyIdentity's
// last answer would serve it (OrgServes but for the feed) and the feed is not current, or a
// restore's replay is running and has not read the org yet (stale). A credential of such an org is
// kept and answered 503 until a feed read decides; workers wait. OrgExportPending is the same for
// an export_only credential (OrgExports). A stopping answer is never pending, however old, nor
// during a replay: if KyIdentity lifted the stop since the backup, the replay itself says so.
func OrgPending(col string) string {
	return orgPending(col, `(po.status='active' OR po.status='stale' AND EXISTS(SELECT 1 FROM server_settings WHERE key='`+RestoreReplayKey+`'))`)
}

func OrgExportPending(col string) string { return orgPending(col, exportStates("po")) }

func orgPending(col, admits string) string {
	return `(COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')='multi' AND NOT ` + orgFeedCurrent() +
		` AND EXISTS(SELECT 1 FROM orgs po WHERE po.id=` + col + ` AND po.id<>COALESCE((SELECT value FROM server_settings WHERE key='staff_org_id'),'') AND ` + admits + ` AND po.enabled=1 AND ` + InServedCell("po") + `))`
}

// What OrgState answers.
const (
	OrgStateStopped = 0
	OrgStateServes  = 1
	OrgStatePending = 2
	OrgStateDeleted = 3
)

// OrgState is SQL for what the org col names may do: OrgStateServes, OrgStatePending (OrgPending),
// OrgStateDeleted (gone for good: its purge has begun, and its credentials are revoked) or
// OrgStateStopped (they are kept). A deleted org is stopped until its purge begins.
func OrgState(col string) string {
	return `CASE WHEN ` + OrgServes(col) + ` THEN 1 WHEN ` + OrgPending(col) + ` THEN 2 WHEN ` + orgDeleted(col) + ` THEN 3 ELSE 0 END`
}

func orgDeleted(col string) string {
	return `EXISTS(SELECT 1 FROM orgs xo WHERE xo.id=` + col + ` AND xo.status='deleted' AND (xo.purged_at<>'' OR EXISTS(SELECT 1 FROM server_settings WHERE key='` + purgeFenceKey + `'||xo.id)))`
}

// AccountPaused is the users.status of an account whose organisation lost this app (KyIdentity's
// ky_reason org_not_active). Nothing but 'active' is ever served, so it is refused wherever a
// disabled account is, but as org_not_active, and its sessions and devices stay for its return.
const AccountPaused = "paused"

// OrgFeedReadKey is the server_settings row holding the database time, in unix seconds, of the
// last org feed read that reached the end of KyIdentity's listing (orgsync). Every replica reads
// the one row, and a failed or cut-short read leaves it, so it ages only by the database's clock.
const OrgFeedReadKey = "org_feed_read_at"

// OrgFeedMaxAge is how long customer orgs serve on the last complete feed read: 24 hours in every
// suite app (owner decision, 2026-12-22).
const OrgFeedMaxAge = 24 * time.Hour

// OrgDeleteFeedMaxAge is how old that read may be for a job that deletes an org's content for good.
// Serving outlasts an outage; what cannot be undone waits for KyIdentity to answer.
const OrgDeleteFeedMaxAge = time.Hour

// orgFeedMaxAhead is how far ahead of the database's clock the stamp may read, for a clock that
// stepped back a little. Further ahead it proves nothing: it would stretch OrgFeedMaxAge by as
// much. The next complete read overwrites it.
const orgFeedMaxAhead = 5 * time.Minute

// OrgFeedCurrent is SQL true while the last complete feed read is at most OrgFeedMaxAge old and at
// most orgFeedMaxAhead ahead by the database's clock, and no restore replay is running
// (RestoreReplayKey).
func OrgFeedCurrent() string { return orgFeedCurrent() }

func orgFeedCurrent() string { return orgFeedReadWithin(OrgFeedMaxAge) }

func orgFeedReadWithin(age time.Duration) string {
	return `(COALESCE((SELECT CAST(value AS BIGINT) FROM server_settings WHERE key='` + OrgFeedReadKey + `'),0) BETWEEN unixepoch()-` + strconv.Itoa(int(age.Seconds())) + ` AND unixepoch()+` + strconv.Itoa(int(orgFeedMaxAhead.Seconds())) +
		` AND NOT EXISTS(SELECT 1 FROM server_settings WHERE key='` + RestoreReplayKey + `'))`
}

// OrgFeedLateAfter is several missed polls (one a minute), long before OrgFeedMaxAge runs out.
const OrgFeedLateAfter = 5 * time.Minute

// OrgFeedLate reports whether no replica has finished an org feed read for OrgFeedLateAfter, by the
// rule OrgFeedCurrent serves by: a restore whose replay is still running counts as late too.
func OrgFeedLate(ctx context.Context, db *sql.DB) (late bool, err error) {
	var n int
	err = db.QueryRowContext(ctx, `SELECT CASE WHEN `+orgFeedReadWithin(OrgFeedLateAfter)+` THEN 0 ELSE 1 END`).Scan(&n)
	return n == 1, err
}

// seedOrgFeedRead stamps a feed that was never read: a database from before the stamp, or a new
// one, serves from its first start rather than refusing every org until the first poll. The stamp
// is just past OrgDeleteFeedMaxAge, so nothing is deleted for good before KyIdentity has answered.
func seedOrgFeedRead(tx *sql.Tx) error {
	_, err := tx.Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('`+OrgFeedReadKey+`',CAST(unixepoch()-`+strconv.Itoa(int(OrgDeleteFeedMaxAge.Seconds())+1)+` AS TEXT),?) ON CONFLICT(key) DO NOTHING`, time.Now().UTC().Format(time.RFC3339))
	return err
}

// RestoreReplayKey is the server_settings row a restore writes and the elected worker deletes
// once the org and erased feeds, read from zero, have nothing more (httpapi.FinishRestoreReplay).
const RestoreReplayKey = "restore_replay"

const tenancyQuery = `SELECT COALESCE(MAX(CASE WHEN key='tenancy_mode' THEN value END),'single'),COALESCE(MAX(CASE WHEN key='staff_org_id' THEN value END),''),COALESCE(MAX(CASE WHEN key='region' THEN value END),'') FROM server_settings WHERE key IN ('tenancy_mode','staff_org_id','region')`

// TenancyOfContext is the same recorded-mode read for cancellable request/worker paths.
func TenancyOfContext(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (Tenancy, error) {
	if db, ok := q.(*sql.DB); ok {
		if t, hit := cachedTenancy(db); hit {
			return t, nil
		}
	}
	var t Tenancy
	err := q.QueryRowContext(ctx, tenancyQuery).Scan(&t.Mode, &t.StaffOrg, &t.Region)
	return t, err
}
