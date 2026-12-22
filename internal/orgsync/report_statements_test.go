package orgsync

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
)

// countingConnector counts the statements a pool sends (BEGIN, COMMIT and the PostgreSQL writer
// locks taken inside BEGIN are not counted). Driver() is the wrapped one, so storage.IsPostgres
// still answers for the real backend.
type countingConnector struct {
	inner driver.Connector
	n     *atomic.Int64
}

func (c countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return countingConn{conn, c.n}, nil
}

func (c countingConnector) Driver() driver.Driver { return c.inner.Driver() }

type countingConn struct {
	driver.Conn
	n *atomic.Int64
}

func (c countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}

func (c countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	c.n.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c countingConn) CheckNamedValue(nv *driver.NamedValue) error {
	if v, ok := c.Conn.(driver.NamedValueChecker); ok {
		return v.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

func (c countingConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

type dsnConnector struct {
	d   driver.Driver
	dsn string
}

func (c dsnConnector) Connect(context.Context) (driver.Conn, error) { return c.d.Open(c.dsn) }
func (c dsnConnector) Driver() driver.Driver                        { return c.d }

// secondConnector opens r's database again.
func secondConnector(t *testing.T, r *Reporter) driver.Connector {
	t.Helper()
	var inner driver.Connector
	var err error
	if storage.IsPostgres(r.DB) {
		var schema string
		if err := r.DB.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
			t.Fatal(err)
		}
		u, perr := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
		if perr != nil {
			t.Fatal(perr)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		inner, err = pgdialect.NewConnector(u.String(), false)
	} else {
		var file string
		if err := r.DB.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&file); err != nil {
			t.Fatal(err)
		}
		inner = dsnConnector{r.DB.Driver(), "file:" + file + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"}
	}
	if err != nil {
		t.Fatal(err)
	}
	return inner
}

// countedDB is a second handle on r's database whose statements are counted.
func countedDB(t *testing.T, r *Reporter) (*sql.DB, *atomic.Int64) {
	t.Helper()
	n := &atomic.Int64{}
	db := sql.OpenDB(countingConnector{secondConnector(t, r), n})
	t.Cleanup(func() { db.Close() })
	return db, n
}

// One report pass costs a fixed number of statements per batch of orgs, not several per org:
// reporting two full batches costs at most twice what one org costs, and so does a pass that
// only reschedules them. Both backends.
func TestReportStatementsGrowWithBatchesNotOrgs(t *testing.T) {
	measure := func(t *testing.T, extra int) (report, reconcile int64) {
		r := poolStore(t)
		for i := range extra {
			if _, err := r.DB.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','eu')`, fmt.Sprintf("org_%04d", i)); err != nil {
				t.Fatal(err)
			}
		}
		pool := &fakePool{answer: okAnswer}
		r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
		now := time.Unix(1_800_000_000, 0)
		r.now = func() time.Time { return now }
		db, n := countedDB(t, r)
		r.DB = db
		if err := r.Report(context.Background()); err != nil {
			t.Fatal(err)
		}
		report = n.Swap(0)
		var granted int
		if err := r.DB.QueryRow(`SELECT count(*) FROM org_pool WHERE expires_at<>''`).Scan(&granted); err != nil {
			t.Fatal(err)
		}
		n.Store(0)
		if granted != extra+1 {
			t.Fatalf("%d orgs hold a grant, want %d", granted, extra+1)
		}
		// Every org is checked again, and none is due: PostgreSQL reconciles and reschedules.
		now = now.Add(time.Second)
		r.reconcileAt = time.Time{}
		if err := r.Report(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(pool.requests) != (extra+reportBatch)/reportBatch {
			t.Fatalf("%d requests to KyIdentity", len(pool.requests))
		}
		return report, n.Load()
	}
	oneReport, oneReconcile := measure(t, 0)
	manyReport, manyReconcile := measure(t, 2*reportBatch-1)
	t.Logf("statements: one org %d to report, %d to reconcile; %d orgs %d and %d", oneReport, oneReconcile, 2*reportBatch, manyReport, manyReconcile)
	if manyReport > 2*oneReport || manyReconcile > 2*oneReconcile {
		t.Fatalf("%d orgs cost %d statements to report and %d to reconcile; one org costs %d and %d",
			2*reportBatch, manyReport, manyReconcile, oneReport, oneReconcile)
	}
}
