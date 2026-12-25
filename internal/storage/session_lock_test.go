package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReplicaSessionLockUsesOneConnectionAndExcludesOtherPools(t *testing.T) {
	a, b := sharedReplicas(t)
	a.SetMaxOpenConns(1)
	b.SetMaxOpenConns(1)
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	lease, ok, err := SessionLock(ctx, a, "upload/test", true)
	if err != nil || !ok {
		t.Fatalf("lock: %v %v", ok, err)
	}
	defer lease.Release()
	if other, ok, err := SessionLock(ctx, b, "upload/test", false); err != nil || ok {
		if ok {
			other.Release()
		}
		t.Fatalf("two owners: %v %v", ok, err)
	}
	// Saturated pools still permit the short write on the lock's own connection.
	tx, err := lease.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('locked-write','1','t')`); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	other, ok, err := SessionLock(ctx, b, "upload/test", false)
	if err != nil || !ok {
		t.Fatalf("no takeover: %v %v", ok, err)
	}
	other.Release()
	// Release is idempotent and does not leave a lock re-enterable in its pool.
	lease.Release()
	again, ok, err := SessionLock(ctx, a, "upload/test", false)
	if err != nil || !ok {
		t.Fatalf("released pool stranded: %v %v", ok, err)
	}
	again.Release()
}

func TestReplicaBlobPublishLeaseFencesOrphanDropAndSweep(t *testing.T) {
	a, b := sharedReplicas(t)
	feedJustRead(t, a)
	ctx := context.Background()
	digest := strings.Repeat("a", 64)
	org := DefaultOrgID

	// 1) While SessionLock(BlobLockName) is held (e.g. dropOrphan mid-DeleteAllVersions),
	// ReserveBlobPublish sees lockFree=false and writes no lease row.
	lock, ok, err := SessionLock(ctx, a, BlobLockName(org, digest), true)
	if err != nil || !ok {
		t.Fatalf("SessionLock: ok=%v err=%v", ok, err)
	}
	leaseID, serves, existsInDB, lockFree, err := ReserveBlobPublish(ctx, b, org, digest, BlobPublishLeaseTTL)
	if err != nil || !serves || existsInDB || lockFree || leaseID != "" {
		lock.Release()
		t.Fatalf("ReserveBlobPublish under lock = (lease=%q serves=%v exists=%v lockFree=%v err=%v)", leaseID, serves, existsInDB, lockFree, err)
	}
	lock.Release()

	// 2) Once unlocked, ReserveBlobPublish writes a durable lease row; direct dropOrphan
	// (bypassing any list-stage filter) must skip deletion while the lease is live.
	leaseID, serves, existsInDB, lockFree, err = ReserveBlobPublish(ctx, b, org, digest, BlobPublishLeaseTTL)
	if err != nil || !serves || existsInDB || !lockFree || leaseID == "" {
		t.Fatalf("ReserveBlobPublish unlocked = (lease=%q serves=%v exists=%v lockFree=%v err=%v)", leaseID, serves, existsInDB, lockFree, err)
	}
	claimedSQL := `SELECT (SELECT count(*) FROM blobs WHERE org_id=?1 AND digest=?2)+(SELECT count(*) FROM replica_blob_publishes WHERE org_id=?1 AND digest=?2 AND expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint)`
	dropped := 0
	ok, err = dropOrphan(ctx, a, org, BlobLockName(org, digest), claimedSQL, digest, func(context.Context, string) error {
		dropped++
		return nil
	})
	if err != nil || ok || dropped != 0 {
		t.Fatalf("dropOrphan deleted leased digest: ok=%v dropped=%d err=%v", ok, dropped, err)
	}

	// 3) Safety margin: if expires_at falls within BlobPublishSafetyMargin, ConsumeBlobPublish
	// refuses to commit while dropOrphan STILL skips deletion during the deadband.
	if _, err := a.Exec(`UPDATE replica_blob_publishes SET expires_at=floor(extract(epoch FROM clock_timestamp()))::bigint+60 WHERE org_id=? AND digest=? AND lease_id=?`, org, digest, leaseID); err != nil {
		t.Fatal(err)
	}
	ok, err = dropOrphan(ctx, a, org, BlobLockName(org, digest), claimedSQL, digest, func(context.Context, string) error {
		dropped++
		return nil
	})
	if err != nil || ok || dropped != 0 {
		t.Fatalf("dropOrphan deleted digest inside safety deadband: ok=%v dropped=%d err=%v", ok, dropped, err)
	}
	tx, err := b.BeginTx(OrgWrite(ctx, org), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ConsumeBlobPublish(ctx, tx, org, digest, leaseID, true); !errors.Is(err, ErrBlobPublishLeaseExpired) {
		_ = tx.Rollback()
		t.Fatalf("ConsumeBlobPublish inside safety margin = %v, want ErrBlobPublishLeaseExpired", err)
	}
	_ = tx.Rollback()

	// 4) Expired lease is swept by SweepSharedState and no longer blocks dropOrphan.
	if _, err := a.Exec(`UPDATE replica_blob_publishes SET expires_at=1 WHERE org_id=? AND digest=? AND lease_id=?`, org, digest, leaseID); err != nil {
		t.Fatal(err)
	}
	// Keep a live sibling lease to verify SweepSharedState deletes only expired rows.
	liveDigest := strings.Repeat("b", 64)
	liveLease, _, _, _, err := ReserveBlobPublish(ctx, b, org, liveDigest, BlobPublishLeaseTTL)
	if err != nil || liveLease == "" {
		t.Fatalf("ReserveBlobPublish live sibling: lease=%q err=%v", liveLease, err)
	}
	if err := SweepSharedState(ctx, a); err != nil {
		t.Fatalf("SweepSharedState: %v", err)
	}
	var expiredLeft, liveLeft int
	if err := a.QueryRow(`SELECT count(*) FROM replica_blob_publishes WHERE lease_id=?`, leaseID).Scan(&expiredLeft); err != nil || expiredLeft != 0 {
		t.Fatalf("expired lease survived SweepSharedState: %d %v", expiredLeft, err)
	}
	if err := a.QueryRow(`SELECT count(*) FROM replica_blob_publishes WHERE lease_id=?`, liveLease).Scan(&liveLeft); err != nil || liveLeft != 1 {
		t.Fatalf("live lease removed by SweepSharedState: %d %v", liveLeft, err)
	}
	ok, err = dropOrphan(ctx, a, org, BlobLockName(org, digest), claimedSQL, digest, func(context.Context, string) error {
		dropped++
		return nil
	})
	if err != nil || !ok || dropped != 1 {
		t.Fatalf("dropOrphan after expiry = (ok=%v dropped=%d err=%v), want (true, 1, nil)", ok, dropped, err)
	}
	if err := ReleaseBlobPublish(ctx, b, org, liveDigest, liveLease); err != nil {
		t.Fatal(err)
	}
}

// One request at a time has an upload, on every replica: while it does no sweep ends the upload, and a turn
// that ran out commits nothing.
func TestReplicaUploadTurn(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	const id = "ups_turn"
	take := func(db *sql.DB) *UploadTurn {
		t.Helper()
		turn, err := TakeUploadTurn(ctx, db, DefaultOrgID, id)
		if err != nil {
			t.Fatal(err)
		}
		return turn
	}
	hold := func(db *sql.DB, turn *UploadTurn) (*sql.Tx, error) {
		t.Helper()
		tx, err := db.BeginTx(OrgWrite(ctx, DefaultOrgID), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback() })
		err = turn.Hold(ctx, tx)
		if err != nil {
			_ = tx.Rollback()
		}
		return tx, err
	}
	for range 20 { // many at once: one gets it
		var got atomic.Int32
		var turn atomic.Pointer[UploadTurn]
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				if won, err := TakeUploadTurn(ctx, []*sql.DB{a, b}[i%2], DefaultOrgID, id); err != nil {
					t.Error(err)
				} else if won != nil {
					got.Add(1)
					turn.Store(won)
				}
			})
		}
		wg.Wait()
		if got.Load() != 1 {
			t.Fatalf("%d requests had the upload at once", got.Load())
		}
		if err := turn.Load().Release(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	first := take(a)
	if first == nil || take(b) != nil {
		t.Fatal("a turn is taken twice, or not at all")
	}
	// Whoever asks meanwhile never costs the holder its commit.
	asking, stop := context.WithCancel(ctx)
	var asked sync.WaitGroup
	for range 4 {
		asked.Go(func() {
			for asking.Err() == nil {
				if won, err := TakeUploadTurn(asking, b, DefaultOrgID, id); won != nil || (err != nil && asking.Err() == nil) {
					t.Errorf("asked during a turn: %v %v", won, err)
					return
				}
			}
		})
	}
	for range 200 {
		tx, err := hold(a, first)
		if err != nil {
			t.Errorf("the holder lost its turn to one who only asked: %v", err)
			break
		}
		_ = tx.Rollback()
	}
	stop()
	asked.Wait()
	if _, err := a.ExecContext(AtomicWrite(ctx), `UPDATE replica_blob_publishes SET expires_at=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := hold(a, first); !errors.Is(err, ErrUploadTurnLost) {
		t.Fatalf("a turn that ran out holds: %v", err)
	}
	second := take(b)
	if second == nil {
		t.Fatal("a turn that ran out still blocks")
	}
	if _, err := hold(a, first); !errors.Is(err, ErrUploadTurnLost) {
		t.Fatalf("the earlier turn holds after the next began: %v", err)
	}
	// Running out during the commit lets nobody in before it ended.
	tx, err := hold(b, second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ExecContext(AtomicWrite(ctx), `UPDATE replica_blob_publishes SET expires_at=1`); err != nil {
		t.Fatal(err)
	}
	if take(a) != nil {
		t.Fatal("a turn began inside another one's commit")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// The sweep's session lock, which replicas of an earlier version take for each request too.
	lock, _, err := SessionLock(ctx, a, UploadLockName(DefaultOrgID, id), true)
	if err != nil {
		t.Fatal(err)
	}
	if take(b) != nil {
		t.Fatal("a turn began while the sweep works")
	}
	lock.Release()
	third := take(b)
	if third == nil {
		t.Fatal("no turn after the sweep")
	}
	lock, _, err = SessionLock(ctx, a, UploadLockName(DefaultOrgID, id), true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if _, err := hold(b, third); !errors.Is(err, ErrUploadTurnLost) {
		t.Fatalf("committed while the sweep works: %v", err)
	}
}
