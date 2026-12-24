package orgsync

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/jackc/pgx/v5/pgconn"
)

// rowCut ends the first query containing on with err after `after` rows, as a lock timeout or a
// deadline does while the rows are being read.
type rowCut struct {
	on    string
	after int
	err   error
	fired atomic.Bool
}

type cutConnector struct {
	countingConnector
	cut *rowCut
}

func (c cutConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.countingConnector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return cutConn{conn.(countingConn), c.cut}, nil
}

type cutConn struct {
	countingConn
	cut *rowCut
}

func (c cutConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.countingConn.QueryContext(ctx, q, args)
	if err != nil || !strings.Contains(q, c.cut.on) || c.cut.fired.Swap(true) {
		return rows, err
	}
	return &cutRows{rows, c.cut.after, c.cut.err}, nil
}

type cutRows struct {
	driver.Rows
	left int
	err  error
}

func (r *cutRows) Next(dest []driver.Value) error {
	if r.left == 0 {
		return r.err
	}
	r.left--
	return r.Rows.Next(dest)
}

// unhurried lifts the round's time limits, so a slow machine leaves no org out as busy.
func unhurried(t *testing.T) {
	wait, budget, limit := busyWait, busyBudget, batchTxLimit
	t.Cleanup(func() { busyWait, busyBudget, batchTxLimit = wait, budget, limit })
	busyWait, busyBudget, batchTxLimit = time.Minute, time.Minute, time.Minute
}

// unhurriedBatch lifts a batch's time limit only: a key that a save holds is still given up after busyWait.
func unhurriedBatch(t *testing.T) {
	limit := batchTxLimit
	t.Cleanup(func() { batchTxLimit = limit })
	batchTxLimit = time.Minute
}

// A lock timeout or a deadline that ends one of the round's reads partway is busy, never a short
// result: the batch rolls back and each org is tried alone in the same round, so all are reported
// and granted, numbered above what is stored, and scheduled. Any other error fails the round.
func TestAReadCutShortIsBusyNotAShortResult(t *testing.T) {
	unhurried(t)
	for _, q := range []struct {
		name, on string
		after    int
		pgOnly   bool
	}{
		{"states", "p.seq<>p.answered_seq", 1, false},
		{"numbers", "SELECT nextval('org_storage_report_seq')", 0, true},
		{"install", "RETURNING org_id", 1, false},
	} {
		for _, e := range []struct {
			name string
			err  error
			busy bool
		}{
			{"lock timeout", &pgconn.PgError{Code: "55P03"}, true},
			{"deadline", context.DeadlineExceeded, true},
			{"another error", errors.New("connection reset"), false},
		} {
			t.Run(q.name+"/"+e.name, func(t *testing.T) {
				r := poolStore(t)
				pg := storage.IsPostgres(r.DB)
				if q.pgOnly && !pg {
					t.Skip("report numbers come from a sequence on PostgreSQL only")
				}
				for _, s := range []string{`INSERT INTO orgs(id,status,home_region) VALUES('org_b','active','eu'),('org_c','active','eu')`, `INSERT INTO org_pool(org_id,seq,answered_seq) VALUES('org_a',100,100)`} {
					if _, err := r.DB.Exec(s); err != nil {
						t.Fatal(err)
					}
				}
				var logs bytes.Buffer
				r.Log = logging.New(&logs, "info", "json")
				pool := &fakePool{answer: okAnswer}
				r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
				now := time.Unix(1_800_000_000, 0)
				r.now = func() time.Time { return now }
				cut := &rowCut{on: q.on, after: q.after, err: e.err}
				db := sql.OpenDB(cutConnector{countingConnector{secondConnector(t, r), &atomic.Int64{}}, cut})
				t.Cleanup(func() { db.Close() })
				r.DB = db
				err := r.Report(context.Background())
				if !cut.fired.Load() {
					t.Fatal("the query to cut never ran")
				}
				if !e.busy {
					if !errors.Is(err, e.err) {
						t.Fatalf("the round answered %v, want the read's error", err)
					}
					return
				}
				if err != nil || len(skipped(t, &logs)) != 0 {
					t.Fatalf("round: %v, left out %v", err, skipped(t, &logs))
				}
				for _, org := range []string{"org_a", "org_b", "org_c"} {
					if !hasGrant(t, r, org) {
						t.Errorf("%s holds no grant", org)
					}
					if seq, _, _ := storedGrant(t, r, org); seq <= 100 {
						t.Errorf("%s reported as number %d, not above the stored 100", org, seq)
					}
				}
				if !pg {
					return // SQLite checks every org each round and stores no next report time
				}
				var unscheduled int
				if err := r.DB.QueryRow(`SELECT count(*) FROM org_usage WHERE org_id IN ('org_a','org_b','org_c') AND report_after<=?`, now.UnixMicro()).Scan(&unscheduled); err != nil || unscheduled != 0 {
					t.Errorf("%d orgs have no next report time: %v", unscheduled, err)
				}
			})
		}
	}
}
