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
		if err := a.QueryRow(`SELECT COALESCE(max(failures),0),COALESCE(max(locked_until),0)>0 FROM replica_lockouts WHERE namespace='device/org_a' AND key_hash=?`, lockoutName(t, a, DeviceCount{Device: key, Address: "ip"})).Scan(&failures, &locked); err != nil {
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
	turn, err := a.BeginTx(KeyWrite(ctx, DeviceCount{Org: "org_a", Device: "x", Address: "ip"}.turn()), nil)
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
	other, err := a.BeginTx(KeyWrite(t.Context(), DeviceCount{Org: "org_a", Device: "other", Address: "ip"}.turn()), nil)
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

// An org's full share, or one device's, gives up ended locks, then one running count, never a live lock. It
// refuses nobody with the right secret, and every device has two places in any case.
func TestCountAttemptWithFullShares(t *testing.T) {
	a, _ := sharedReplicas(t)
	limit := 1
	attempt := func(org, device, address string, right bool) bool {
		t.Helper()
		ok, err := CountAttempt(t.Context(), a, DeviceCount{org, device, address, 4, 3}, limit, time.Minute, right)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	wrong := func(org, device string, addresses ...string) {
		t.Helper()
		for _, address := range addresses {
			attempt(org, device, address, false)
		}
	}
	// want compares the failures counted for each address of a device, 0 for one that has no place.
	want := func(why, org, device string, failures map[string]int) {
		t.Helper()
		for address, n := range failures {
			of := DeviceCount{Org: org, Device: device, Address: address}
			var got int
			if err := a.QueryRow(`SELECT COALESCE(max(failures),0) FROM replica_lockouts WHERE namespace=? AND key_hash=?`, of.namespace(), lockoutName(t, a, of)).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != n {
				t.Fatalf("%s: %s from %s has %d failures counted, want %d", why, device, address, got, n)
			}
		}
	}
	end := func(org, device, address string) {
		t.Helper()
		of := DeviceCount{Org: org, Device: device, Address: address}
		if _, err := a.Exec(`UPDATE replica_lockouts SET locked_until=1 WHERE namespace=? AND key_hash=?`, of.namespace(), lockoutName(t, a, of)); err != nil {
			t.Fatal(err)
		}
	}

	// Live locks.
	wrong("org_a", "noisy", "1", "2", "3", "4")
	want("a device's places", "org_a", "noisy", map[string]int{"1": 1, "2": 1, "3": 1, "4": 0})
	if !attempt("org_a", "noisy", "4", true) || attempt("org_a", "noisy", "1", true) {
		t.Fatal("a device's full share refuses only the locked addresses")
	}
	wrong("org_a", "b", "1")
	wrong("org_a", "c", "1", "2", "3")
	want("two places in any case, the third only while the org has room", "org_a", "c", map[string]int{"1": 1, "2": 1, "3": 0})
	wrong("org_b", "c", "3")
	want("another org", "org_b", "c", map[string]int{"3": 1})
	end("org_a", "noisy", "1")
	wrong("org_a", "c", "3")
	want("room made by an ended lock", "org_a", "c", map[string]int{"3": 1})
	want("only the ended lock went", "org_a", "noisy", map[string]int{"1": 0, "2": 1, "3": 1})
	end("org_a", "b", "1")
	wrong("org_a", "c", "4")
	want("a full device takes nobody else's place", "org_a", "c", map[string]int{"4": 0})
	want("a full device takes nobody else's place", "org_a", "b", map[string]int{"1": 1})
	end("org_a", "c", "1")
	wrong("org_a", "c", "4")
	want("a device's own ended lock", "org_a", "c", map[string]int{"1": 0, "2": 1, "3": 1, "4": 1})

	// Running counts.
	limit = 3
	wrong("org_c", "victim", "1", "1")
	wrong("org_c", "noisy", "1", "2", "2", "3", "3", "4")
	want("a full device gives up its smallest count", "org_c", "noisy", map[string]int{"1": 0, "2": 2, "3": 2, "4": 1})
	wrong("org_c", "d", "1", "1", "2", "2", "3")
	want("a full org gives up its smallest count", "org_c", "noisy", map[string]int{"2": 2, "3": 2, "4": 0})
	want("a full org gives up one count", "org_c", "d", map[string]int{"1": 2, "2": 2, "3": 1})
	end("org_c", "d", "1")
	wrong("org_c", "d", "4")
	want("an ended lock goes before a running count", "org_c", "d", map[string]int{"1": 0, "2": 2, "3": 1, "4": 1})
	want("the others go on counting", "org_c", "victim", map[string]int{"1": 2})
	if wrong("org_c", "victim", "1"); attempt("org_c", "victim", "1", true) {
		t.Fatal("the third wrong one didn't lock")
	}
}
