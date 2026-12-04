package blobstore_test

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// putOrphan stores body for org with no row, two hours old by provider time.
func putOrphan(t *testing.T, f *objectFixture, client *shareds3.Client, org, body string) string {
	t.Helper()
	d := objectDigest([]byte(body))
	if err := runtimeStore(t, client, org, t.TempDir()).Put(t.Context(), d, strings.NewReader(body), int64(len(body))); err != nil {
		t.Fatal(err)
	}
	key, _ := blobstore.BlobKey("kynotes", cellOf(org), org, d)
	f.mu.Lock()
	f.modified[key] = time.Now().Add(-2 * time.Hour)
	f.mu.Unlock()
	return d
}

func gcCursor(t *testing.T, db *sql.DB) (string, bool) {
	t.Helper()
	var v string
	err := db.QueryRow(`SELECT value FROM server_settings WHERE key='object_gc_cursor'`).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return v, true
}

// A slice past its deadline still finishes one org, then stops; the next slice, on any replica,
// resumes after the recorded org instead of restarting the pass.
func TestObjectGCSliceResumesAnInterruptedPass(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	if _, err := db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_c','active','eu')`); err != nil {
		t.Fatal(err)
	}
	st, now, past := stores(t, db, client), time.Now(), time.Now().Add(-time.Second)
	a1, b1, c1 := putOrphan(t, fixture, client, "org_a", "a1"), putOrphan(t, fixture, client, "org_b", "b1"), putOrphan(t, fixture, client, "org_c", "c1")
	more, err := true, error(nil)
	for slices := 0; objectExists(t, client, "org_a", a1); slices++ { // orgs in ID order
		if !more || slices == 5 {
			t.Fatal("the pass did not reach org_a")
		}
		if _, more, err = storage.RunObjectGCSlice(t.Context(), db, st, now, time.Hour, past); err != nil {
			t.Fatal(err)
		}
	}
	if cursor, ok := gcCursor(t, db); !ok || cursor != "org_a" {
		t.Fatalf("cursor=%q %v, want org_a", cursor, ok)
	}
	if !more || !objectExists(t, client, "org_b", b1) || !objectExists(t, client, "org_c", c1) {
		t.Fatal("the slice did not stop after one org")
	}
	// An orphan that appears in a finished org waits for the next pass: a restart would sweep it.
	a2 := putOrphan(t, fixture, client, "org_a", "a2")
	for slices := 0; more; slices++ {
		if slices == 10 {
			t.Fatal("the pass never ended")
		}
		if _, more, err = storage.RunObjectGCSlice(t.Context(), db, st, now, time.Hour, past); err != nil {
			t.Fatal(err)
		}
	}
	if objectExists(t, client, "org_b", b1) || objectExists(t, client, "org_c", c1) {
		t.Fatal("the resumed pass skipped an org")
	}
	if !objectExists(t, client, "org_a", a2) {
		t.Fatal("the pass restarted instead of resuming")
	}
	if _, ok := gcCursor(t, db); ok {
		t.Fatal("a finished pass left its cursor")
	}
	if n, err := storage.RunObjectGC(t.Context(), db, st, now, time.Hour); err != nil || n != 1 || objectExists(t, client, "org_a", a2) {
		t.Fatalf("the next pass: deleted=%d err=%v", n, err)
	}
}

// The sweep reads each org's claims once, so an object can be claimed after that read. Two
// sweepers (two replicas mid-handover) both list the object as unclaimed while an upload holds
// its lock; the upload claims it, and both sweepers re-check under the lock and keep it.
func TestOrphanSweepKeepsAnObjectClaimedDuringThePass(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	d := putOrphan(t, fixture, client, "org_a", "uploaded during the sweep")
	lease, _, err := storage.SessionLock(t.Context(), db, storage.BlobLockName("org_a", d), true)
	if err != nil {
		t.Fatal(err)
	}
	st := stores(t, db, client)
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 2)
	for range 2 {
		go func() {
			n, err := storage.RunObjectGC(t.Context(), db, st, time.Now(), time.Hour)
			done <- result{n, err}
		}()
	}
	select {
	case r := <-done:
		lease.Release()
		t.Fatalf("a sweeper finished without the object's lock: %+v", r)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := lease.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at) VALUES('org_a',?,1,'t')`, d); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	for range 2 {
		if r := <-done; r.err != nil || r.n != 0 {
			t.Fatalf("sweeper: deleted=%d err=%v", r.n, r.err)
		}
	}
	if !objectExists(t, client, "org_a", d) || !blobRow(t, db, "org_a", d) {
		t.Fatal("a referenced object was swept")
	}
}

// GC marks one org's blobs under that org's write lock. The install-wide lock it used to take
// waited for every open write in every org and stalled all new ones (Run 15's 503 burst).
func TestObjectGCMarksWithoutStallingOtherOrgsWrites(t *testing.T) {
	db := runtimeDatabase(t)
	_, client := newObjectFixture(t)
	if _, err := db.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at) VALUES('org_a','d1',1,'t')`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(storage.OrgWrite(t.Context(), "org_b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := storage.RunObjectGC(t.Context(), db, stores(t, db, client), time.Now(), time.Hour)
		done <- err
	}()
	marked := func() bool {
		var mark string
		if err := db.QueryRow(`SELECT unreferenced_since FROM blobs WHERE org_id='org_a' AND digest='d1'`).Scan(&mark); err != nil {
			t.Fatal(err)
		}
		return mark != ""
	}
	deadline := time.Now().Add(5 * time.Second)
	for !marked() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	ok := marked()
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("GC waited on another org's open write to mark org_a's blob")
	}
}
