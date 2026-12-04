package blobstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// TestObjectGCPassAtScale measures one GC pass in the shape of the fsn1 Run 15 cell: 52k stored
// blobs, every one still claimed by a row, across 324 orgs. It logs the pass time, the database
// statements it ran and the worst latency of an org-scoped write running beside it.
// Opt-in (KYNOTES_GC_SCALE=1, PostgreSQL): it is a measurement, not a gate.
func TestObjectGCPassAtScale(t *testing.T) {
	if os.Getenv("KYNOTES_GC_SCALE") == "" {
		t.Skip("set KYNOTES_GC_SCALE=1")
	}
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	fixture.page = 1000
	const orgs, perOrg = 324, 161
	now := time.Now()
	old, mark := now.Add(-2*time.Hour), now.Add(-time.Hour).UTC().Format(time.RFC3339)
	for o := range orgs {
		org := fmt.Sprintf("org_%04d", o)
		if _, err := db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','eu')`, org); err != nil {
			t.Fatal(err)
		}
		var values []string
		var args []any
		for i := range perOrg {
			d := objectDigest([]byte(fmt.Sprintf("%s/%d", org, i)))
			key, _ := blobstore.BlobKey("kynotes", "eu", org, d)
			fixture.objects[key], fixture.modified[key] = []byte{0}, old
			values = append(values, "(?,?,1,'t',?)")
			args = append(args, org, d, mark)
		}
		if _, err := db.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at,unreferenced_since) VALUES `+strings.Join(values, ","), args...); err != nil {
			t.Fatal(err)
		}
	}
	statements := func() (int64, string) {
		var n int64
		if db.QueryRow(`SELECT COALESCE(sum(calls),0)::bigint FROM public.pg_stat_statements`).Scan(&n) == nil {
			return n, "statements (pg_stat_statements)"
		}
		// Without the extension: transactions, after every pooled backend has flushed its stats.
		time.Sleep(11 * time.Second)
		if err := db.QueryRow(`SELECT xact_commit+xact_rollback FROM pg_stat_database WHERE datname=current_database()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n, "transactions (pg_stat_database)"
	}
	before, unit := statements()

	// A writer in another org: its worst wait is how long GC holds the install-wide lock.
	ctx, stop := context.WithCancel(t.Context())
	var worst atomic.Int64
	written := make(chan struct{})
	go func() {
		defer close(written)
		for ctx.Err() == nil {
			at := time.Now()
			if _, err := db.ExecContext(storage.OrgWrite(ctx, "org_a"), `UPDATE containers SET updated_at=? WHERE id='cnt_a'`, at.String()); err != nil && ctx.Err() == nil {
				t.Error(err)
				return
			}
			if d := int64(time.Since(at)); d > worst.Load() {
				worst.Store(d)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	st := stores(t, db, client)
	start := time.Now()
	slices, longest, deleted := runPass(t, db, st, now)
	elapsed := time.Since(start)
	stop()
	<-written
	after, _ := statements()
	t.Logf("blobs=%d orgs=%d deleted=%d pass=%s slices=%d longest_slice=%s %s=%d (%.0f/s) worst_org_write=%s",
		orgs*perOrg, orgs, deleted, elapsed.Round(time.Millisecond), slices, longest.Round(time.Millisecond), unit, after-before, float64(after-before)/elapsed.Seconds(), time.Duration(worst.Load()).Round(time.Millisecond))
}

// runPass runs one whole pass the way the elected worker does and returns its slice count and
// the longest slice, during which no pool report could run.
func runPass(t *testing.T, db *sql.DB, st storage.ObjectStores, now time.Time) (slices int, longest time.Duration, deleted int) {
	t.Helper()
	for more := true; more; slices++ {
		at := time.Now()
		n, m, err := storage.RunObjectGCSlice(t.Context(), db, st, now, 168*time.Hour, at.Add(2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		more, deleted, longest = m, deleted+n, max(longest, time.Since(at))
	}
	return slices, longest, deleted
}
