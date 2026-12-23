package blobstore_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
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
	var progress struct{ Org string }
	if err := json.Unmarshal([]byte(v), &progress); err != nil {
		t.Fatal(err)
	}
	return progress.Org, true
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

// GC marks one org's blobs under that org's write lock and records its cursor outside any
// writer lock. The install-wide lock it used to take waited for every open write in every org
// and stalled all new ones (Run 15's 503 burst): a whole pass finishes while another org's write
// stays open.
func TestObjectGCPassDoesNotWaitForOtherOrgsWrites(t *testing.T) {
	db := runtimeDatabase(t)
	_, client := newObjectFixture(t)
	if _, err := db.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at) VALUES('org_a','d1',1,'t')`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(storage.OrgWrite(t.Context(), "org_elsewhere"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := storage.RunObjectGC(ctx, db, stores(t, db, client), time.Now(), time.Hour); err != nil {
		t.Fatal("the pass waited on another org's open write:", err)
	}
	var mark string
	if err := db.QueryRow(`SELECT unreferenced_since FROM blobs WHERE org_id='org_a' AND digest='d1'`).Scan(&mark); err != nil || mark == "" {
		t.Fatalf("org_a's blob not marked: %q %v", mark, err)
	}
}

// A listing or lock wait that outlasts the caller's hard limit ends the slice, and that org waits
// for the next pass: retrying it would stall every later org's sweep forever.
func TestObjectGCSliceSkipsAnOrgPastTheHardLimit(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	a, b := putOrphan(t, fixture, client, "org_a", "slow org"), putOrphan(t, fixture, client, "org_b", "next org")
	var slow sync.Once
	fixture.mu.Lock()
	fixture.onList = func() { slow.Do(func() { time.Sleep(time.Second) }) }
	fixture.mu.Unlock()
	st := stores(t, db, client)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	_, more, err := storage.RunObjectGCSlice(ctx, db, st, time.Now(), time.Hour, time.Time{})
	if !errors.Is(err, context.DeadlineExceeded) || !more {
		t.Fatalf("more=%v err=%v", more, err)
	}
	if cursor, _ := gcCursor(t, db); cursor != "org_a" {
		t.Fatalf("cursor=%q: the slow org will be retried", cursor)
	}
	if _, err := storage.RunObjectGC(t.Context(), db, st, time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if !objectExists(t, client, "org_a", a) || objectExists(t, client, "org_b", b) {
		t.Fatal("want the slow org left for the next pass and the next org swept")
	}
}

// Slices past their soft deadline still finish an org's candidates from one listing: stopping
// after each deletion would list a large org once per orphan.
func TestObjectGCSliceListsAnOrgOncePerBatch(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	var orphans []string
	for i := range 6 {
		orphans = append(orphans, putOrphan(t, fixture, client, "org_a", fmt.Sprint("orphan ", i)))
	}
	var lists atomic.Int32
	open := stores(t, db, client)
	st := func(ctx context.Context, org string) (*blobstore.Objects, error) {
		if org == "org_a" {
			lists.Add(1)
		}
		return open(ctx, org)
	}
	past := time.Now().Add(-time.Second)
	for more, slices := true, 0; more; slices++ {
		if slices == 10 {
			t.Fatal("the pass never ended")
		}
		var err error
		if _, more, err = storage.RunObjectGCSlice(t.Context(), db, st, time.Now(), time.Hour, past); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range orphans {
		if objectExists(t, client, "org_a", d) {
			t.Fatal("an orphan survived the pass")
		}
	}
	if n := lists.Load(); n != 1 {
		t.Fatalf("%d listings for %d orphans: the org was listed again per deletion", n, len(orphans))
	}
}

// The due-blob batch is a persisted queue: yielding after a slow delete must not abandon
// the rest of the 100-blob batch until the next hourly pass.
func TestObjectGCSliceResumesDueBlobs(t *testing.T) {
	db := runtimeDatabase(t)
	_, client := newObjectFixture(t)
	now, st := time.Now(), stores(t, db, client)
	for i := range 5 {
		putBlob(t, db, client, "org_a", []byte(fmt.Sprint("due ", i)), now)
	}
	for i := range 5 {
		n, more, err := storage.RunObjectGCSlice(t.Context(), db, st, now, time.Hour, time.Now().Add(-time.Second))
		if err != nil || n != 1 || !more {
			t.Fatalf("slice %d: deleted=%d more=%v err=%v", i, n, more, err)
		}
	}
	var left int
	if err := db.QueryRow(`SELECT count(*) FROM blobs WHERE org_id='org_a'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("due blobs left=%d err=%v", left, err)
	}
	if _, err := storage.RunObjectGC(t.Context(), db, st, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, ok := gcCursor(t, db); ok {
		t.Fatal("the pass did not finish")
	}
}

// A whole-pass caller must return a slice error rather than spin on an unchanged cursor.
func TestObjectGCReturnsASliceError(t *testing.T) {
	db := runtimeDatabase(t)
	_, client := newObjectFixture(t)
	if _, err := db.Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('object_gc_cursor','{"Org":"","Due":null}','')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE blobs RENAME TO missing_gc_blobs`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := storage.RunObjectGC(ctx, db, stores(t, db, client), time.Now(), time.Hour)
	if err == nil || ctx.Err() != nil {
		t.Fatalf("wrapper retried instead of returning the slice error: %v", err)
	}
}

// feedReadAge makes the last complete org feed read age old, by the database's clock.
func feedReadAge(t *testing.T, db *sql.DB, age time.Duration) {
	t.Helper()
	if _, err := db.Exec(`UPDATE server_settings SET value=CAST(unixepoch()-? AS TEXT) WHERE key=?`, int64(age.Seconds()), storage.OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
}

// Two hours into an outage an org still serves, but GC deletes nothing of it: KyIdentity may have
// stopped it since. The next complete read lets GC run, and an org it reports suspended keeps its
// objects. The staff org's do not wait.
func TestObjectGCWaitsForARecentDirectoryRead(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	now, st := time.Now(), stores(t, db, client)
	if _, err := db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_staff','active','eu')`); err != nil {
		t.Fatal(err)
	}
	type object struct{ org, digest string }
	objects := []object{
		{"org_a", putBlob(t, db, client, "org_a", []byte("due a"), now)}, {"org_a", putOrphan(t, fixture, client, "org_a", "orphan a")},
		{"org_b", putBlob(t, db, client, "org_b", []byte("due b"), now)}, {"org_b", putOrphan(t, fixture, client, "org_b", "orphan b")},
		{"org_staff", putBlob(t, db, client, "org_staff", []byte("due staff"), now)}, {"org_staff", putOrphan(t, fixture, client, "org_staff", "orphan staff")},
	}
	pass := func(when, want string) {
		t.Helper()
		if _, err := storage.RunObjectGC(t.Context(), db, st, now, time.Hour); err != nil {
			t.Fatal(err)
		}
		if _, err := storage.SweepOrphanObjects(t.Context(), db, st); err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, o := range objects {
			if objectExists(t, client, o.org, o.digest) {
				left = append(left, o.org)
			}
		}
		if got := strings.Join(left, " "); got != want {
			t.Errorf("%s: objects left %q, want %q", when, got, want)
		}
	}
	feedReadAge(t, db, 2*time.Hour)
	var serves int
	if err := db.QueryRow(`SELECT count(*) FROM orgs o WHERE o.id IN ('org_a','org_b') AND ` + storage.OrgServes("o.id")).Scan(&serves); err != nil || serves != 2 {
		t.Fatalf("two hours into an outage %d of 2 orgs serve (%v)", serves, err)
	}
	pass("two hours into an outage", "org_a org_a org_b org_b")
	if _, err := db.Exec(`UPDATE orgs SET status='suspended' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	feedReadAge(t, db, 0)
	pass("after the next complete read", "org_b org_b")
}

// The first start of a database without the stamp serves while KyIdentity can't be reached, but
// neither GC nor a purge deletes anything until a poll has read the whole listing.
func TestAFirstStartDeletesNothingBeforeKyIdentityAnswers(t *testing.T) {
	db := unpolledDatabase(t)
	fixture, client := newObjectFixture(t)
	now, st := time.Now(), stores(t, db, client)
	due, orphan := putBlob(t, db, client, "org_a", []byte("due"), now), putOrphan(t, fixture, client, "org_a", "orphan")
	if _, err := db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	jobs := func() (left []string) {
		t.Helper()
		if _, err := storage.RunObjectGC(t.Context(), db, st, now, time.Hour); err != nil {
			t.Fatal(err)
		}
		if _, err := storage.SweepOrphanObjects(t.Context(), db, st); err != nil {
			t.Fatal(err)
		}
		if err := storage.PurgeDeletedOrgs(t.Context(), db, purgeWith(st)); err != nil {
			t.Fatal(err)
		}
		for name, digest := range map[string]string{"due": due, "orphan": orphan} {
			if objectExists(t, client, "org_a", digest) {
				left = append(left, name)
			}
		}
		var people int
		if err := db.QueryRow(`SELECT count(*) FROM users WHERE org_id='org_b'`).Scan(&people); err != nil {
			t.Fatal(err)
		}
		if people > 0 {
			left = append(left, "org_b")
		}
		slices.Sort(left)
		return left
	}
	unreachable := orgsync.New(db, func(context.Context, int64) ([]suitedir.Org, int64, error) { return nil, 0, errors.New("unreachable") })
	if err := unreachable.Poll(t.Context()); err == nil {
		t.Fatal("the poll succeeded")
	}
	var serves int
	if err := db.QueryRow(`SELECT count(*) FROM orgs o WHERE o.id='org_a' AND ` + storage.OrgServes("o.id")).Scan(&serves); err != nil || serves != 1 {
		t.Fatalf("org_a does not serve before the first poll (%v)", err)
	}
	if left := jobs(); !slices.Equal(left, []string{"due", "org_b", "orphan"}) {
		t.Fatalf("before KyIdentity answered only %v are left", left)
	}
	answering := orgsync.New(db, func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		if since >= 2 {
			return nil, 2, nil
		}
		return []suitedir.Org{{ID: "org_a", Status: "active", Revision: 1, HomeRegion: "eu", Enabled: true}, {ID: "org_b", Status: "deleted", Revision: 2, HomeRegion: "us-east-2"}}, 2, nil
	})
	if err := answering.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left := jobs(); len(left) != 0 {
		t.Fatalf("after a complete poll %v are left", left)
	}
}

// The read can become too old between the list and a delete, so each delete checks it again.
func TestObjectGCChecksTheReadAgainAtTheDelete(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	now, st := time.Now(), stores(t, db, client)
	due, orphan := putBlob(t, db, client, "org_a", []byte("due"), now), putOrphan(t, fixture, client, "org_a", "orphan")
	// The store is opened after the list was made, before the delete is admitted.
	opened := 0
	ageing := func(ctx context.Context, org string) (*blobstore.Objects, error) {
		opened++
		feedReadAge(t, db, storage.OrgDeleteFeedMaxAge+time.Minute)
		return st(ctx, org)
	}
	for _, job := range []func() (int, error){
		func() (int, error) { return storage.RunObjectGC(t.Context(), db, ageing, now, time.Hour) },
		func() (int, error) { return storage.SweepOrphanObjects(t.Context(), db, ageing) },
	} {
		feedReadAge(t, db, 0)
		before := opened
		if n, err := job(); err != nil || n != 0 || opened == before {
			t.Errorf("deleted %d (%v) with %d stores opened, want none deleted after a list", n, err, opened-before)
		}
	}
	if !objectExists(t, client, "org_a", due) || !blobRow(t, db, "org_a", due) || !objectExists(t, client, "org_a", orphan) {
		t.Error("an object went although the read was too old by then")
	}
}

// A later listing can take an org's deletion back, so its purge waits for a read within the hour,
// checked before each org, and for the end of a restore replay.
func TestDeletedOrgsWaitForARecentDirectoryRead(t *testing.T) {
	db := runtimeDatabase(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE orgs SET status='deleted' WHERE id IN ('org_a','org_b')`)
	var purged []string
	during := func() {}
	purge := func(want string) {
		t.Helper()
		purged = nil
		if err := storage.PurgeDeletedOrgs(t.Context(), db, func(_ context.Context, org string, _ func(context.Context) error) error {
			purged = append(purged, org)
			during()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		var users []string
		for _, id := range []string{"usr_a", "usr_b"} {
			var n int
			if err := db.QueryRow(`SELECT count(*) FROM users WHERE id=?`, id).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 1 {
				users = append(users, id)
			}
		}
		if got := fmt.Sprint(purged, users); got != want {
			t.Errorf("purged and people left: %s, want %s", got, want)
		}
	}
	feedReadAge(t, db, storage.OrgDeleteFeedMaxAge+time.Minute)
	purge("[] [usr_a usr_b]")
	feedReadAge(t, db, 0)
	exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'pending','t')`, storage.RestoreReplayKey)
	purge("[] [usr_a usr_b]")
	exec(`DELETE FROM server_settings WHERE key=?`, storage.RestoreReplayKey)
	// The read becomes too old while the first org is purged: the second waits.
	during = func() { feedReadAge(t, db, storage.OrgDeleteFeedMaxAge+time.Minute) }
	purge("[org_a] [usr_b]")
	during = func() {}
	exec(`UPDATE orgs SET status='active' WHERE id='org_b'`) // the next listing takes its deletion back
	feedReadAge(t, db, 0)
	purge("[org_a] [usr_b]") // org_a again, for the late-PUT window
}

// The purge of a deleted org's stored files asks again before each one.
func TestPurgeStopsBetweenStoredFiles(t *testing.T) {
	db := runtimeDatabase(t)
	fixture, client := newObjectFixture(t)
	st := stores(t, db, client)
	for _, body := range []string{"one", "two", "three"} {
		putBlob(t, db, client, "org_b", []byte(body), time.Now())
	}
	if _, err := db.Exec(`UPDATE orgs SET status='deleted' WHERE id='org_b'`); err != nil {
		t.Fatal(err)
	}
	asked := 0
	purge := func(ctx context.Context, org string, may func(context.Context) error) error {
		s, err := st(ctx, org)
		if err != nil {
			return err
		}
		return s.Purge(ctx, func(ctx context.Context) error {
			if asked++; asked == 2 {
				feedReadAge(t, db, storage.OrgDeleteFeedMaxAge+time.Minute)
			}
			return may(ctx)
		})
	}
	if err := storage.PurgeDeletedOrgs(t.Context(), db, purge); err != nil {
		t.Fatal(err)
	}
	if left := orgKeys(fixture, "org_b"); asked != 2 || len(left) != 2 {
		t.Fatalf("asked %d times, %d files left, want 2 and 2", asked, len(left))
	}
	feedReadAge(t, db, 0)
	if err := storage.PurgeDeletedOrgs(t.Context(), db, purge); err != nil {
		t.Fatal(err)
	}
	if left := orgKeys(fixture, "org_b"); len(left) != 0 {
		t.Fatalf("%d files left after the next complete read", len(left))
	}
}
