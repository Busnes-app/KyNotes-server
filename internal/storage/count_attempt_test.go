package storage

import (
	"context"
	"database/sql"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Attempts of one key take their turn on every replica: a burst counts like the same attempts one by one,
// and the right secret is refused once limit wrong ones came before it.
func TestCountAttemptKeepsTheLimitAcrossReplicas(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	attempt := func(db *sql.DB, key string, right bool) bool {
		t.Helper()
		ok, err := CountAttempt(ctx, db, DeviceCount{"org_a", key, "ip", 100, 100}, 3, time.Minute, right)
		if err != nil {
			t.Error(err)
		}
		return ok
	}
	rows := func(key string) (failures int, locked bool) {
		t.Helper()
		if err := a.QueryRow(`SELECT COALESCE(max(failures),0),COALESCE(max(locked_until),0)>0 FROM replica_lockouts WHERE namespace='device/org_a' AND key_hash=?`, DeviceCount{Device: key, Address: "ip"}.key()).Scan(&failures, &locked); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !attempt(a, "x", true) {
		t.Fatal("the right secret was refused")
	}
	if attempt(a, "x", false) || attempt(b, "x", false) {
		t.Fatal("a wrong secret was accepted")
	}
	if n, locked := rows("x"); n != 2 || locked {
		t.Fatalf("two wrong ones: %d, locked %v", n, locked)
	}
	if !attempt(b, "x", true) {
		t.Fatal("refused below the limit")
	}
	if n, _ := rows("x"); n != 0 {
		t.Fatalf("%d left after the right one", n)
	}

	// The third wrong one has its turn first and is held there; the right one, begun later on the other
	// replica, may not overtake it.
	attempt(a, "x", false)
	attempt(b, "x", false)
	turn, err := a.BeginTx(KeyWrite(ctx, "lockout/device/org_a/"+DeviceCount{Device: "x", Address: "ip"}.key()), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer turn.Rollback()
	waiting := func(n int) {
		t.Helper()
		for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
			var got int
			if err := b.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND classid=(SELECT classid FROM pg_locks WHERE locktype='advisory' AND granted AND objsubid=2 AND pid=?) AND objsubid=2`, backendPID(t, turn)).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got == n {
				return
			}
			if time.Since(start) > 5*time.Second {
				t.Fatalf("%d attempts wait for their turn, want %d", got, n)
			}
		}
	}
	var wrong, right atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() { wrong.Store(attempt(a, "x", false)) })
	waiting(1)
	wg.Go(func() { right.Store(attempt(b, "x", true)) })
	waiting(2)
	if err := turn.Rollback(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if n, locked := rows("x"); wrong.Load() || right.Load() || n != 3 || !locked {
		t.Fatalf("the right one after three wrong ones: accepted %v, %d counted, locked %v", right.Load(), n, locked)
	}

	for i := range 40 {
		wg.Go(func() { attempt([]*sql.DB{a, b}[i%2], "y", false) })
	}
	wg.Wait()
	if n, locked := rows("y"); n != 3 || !locked || attempt(a, "y", true) {
		t.Fatalf("a burst of 40: %d counted, locked %v", n, locked)
	}
	// The lock ends by the database's clock, and the count begins anew.
	if _, err := a.Exec(`UPDATE replica_lockouts SET locked_until=1`); err != nil {
		t.Fatal(err)
	}
	attempt(b, "y", false)
	if n, locked := rows("y"); n != 1 || locked {
		t.Fatalf("after the lock: %d counted, locked %v", n, locked)
	}
	if !attempt(a, "x", true) {
		t.Fatal("refused after the lock ended")
	}
}

func backendPID(t *testing.T, tx *sql.Tx) (pid int) {
	t.Helper()
	if err := tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// Nobody waits for somebody else's save or attempt, and the right secret writes nothing.
func TestCountAttemptWaitsForNobodyElse(t *testing.T) {
	a, b := sharedReplicas(t)
	holder, err := a.BeginTx(t.Context(), nil) // no scope: the exclusive install writer
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	other, err := a.BeginTx(KeyWrite(t.Context(), "lockout/device/org_a/"+DeviceCount{Device: "other", Address: "ip"}.key()), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for _, right := range []bool{true, false, true} {
		if ok, err := CountAttempt(ctx, b, DeviceCount{"org_a", "x", "ip", 100, 100}, 3, time.Minute, right); err != nil || ok != right {
			t.Fatalf("right %v: accepted %v, %v", right, ok, err)
		}
	}
	// With the row locked against every write, only an attempt that writes would wait.
	table, err := a.BeginTx(KeyWrite(t.Context(), "table"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer table.Rollback()
	if _, err := table.Exec(`LOCK TABLE replica_lockouts IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	if ok, err := CountAttempt(ctx, b, DeviceCount{"org_a", "x", "ip", 100, 100}, 3, time.Minute, true); err != nil || !ok {
		t.Fatalf("the right secret wrote something: accepted %v, %v", ok, err)
	}
}

// An org's full share, or one device's, drops ended locks and counts, never a live lock, refuses nobody with
// the right secret, and leaves everybody else's guesses counted.
func TestCountAttemptWithFullShares(t *testing.T) {
	a, _ := sharedReplicas(t)
	attempt := func(org, device, address string, right bool) bool {
		t.Helper()
		ok, err := CountAttempt(t.Context(), a, DeviceCount{org, device, address, 4, 2}, 1, time.Minute, right)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	counted := func(org, device, address string) (n int) {
		t.Helper()
		of := DeviceCount{Org: org, Device: device, Address: address}
		if err := a.QueryRow(`SELECT count(*) FROM replica_lockouts WHERE namespace=? AND key_hash=?`, of.namespace(), of.key()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	end := func(org, device, address string) {
		t.Helper()
		of := DeviceCount{Org: org, Device: device, Address: address}
		if _, err := a.Exec(`UPDATE replica_lockouts SET locked_until=1 WHERE namespace=? AND key_hash=?`, of.namespace(), of.key()); err != nil {
			t.Fatal(err)
		}
	}
	for _, address := range []string{"1", "2", "3"} {
		attempt("org_a", "noisy", address, false)
	}
	if counted("org_a", "noisy", "2") != 1 || counted("org_a", "noisy", "3") != 0 {
		t.Fatal("a device's places aren't limited")
	}
	if !attempt("org_a", "noisy", "3", true) || attempt("org_a", "noisy", "1", true) {
		t.Fatal("a device's full share refuses only the locked addresses")
	}
	for _, device := range []string{"b", "c", "d"} {
		attempt("org_a", device, "1", false)
	}
	if counted("org_a", "c", "1") != 1 || counted("org_a", "d", "1") != 0 {
		t.Fatal("an org's places aren't limited, or one device took them all")
	}
	if attempt("org_b", "d", "1", false); counted("org_b", "d", "1") != 1 {
		t.Fatal("one org's guesses switched off another's count")
	}
	end("org_a", "b", "1")
	if attempt("org_a", "noisy", "3", false); counted("org_a", "noisy", "3") != 0 || counted("org_a", "b", "1") != 1 {
		t.Fatal("a full device took another one's place")
	}
	if attempt("org_a", "d", "1", false); counted("org_a", "d", "1") != 1 || counted("org_a", "b", "1") != 0 || attempt("org_a", "noisy", "1", true) {
		t.Fatal("an ended lock makes room, a live one stays")
	}
	end("org_a", "noisy", "1")
	if attempt("org_a", "noisy", "3", false); counted("org_a", "noisy", "3") != 1 || counted("org_a", "noisy", "1") != 0 {
		t.Fatal("a device's own ended lock makes room for its next address")
	}
}
