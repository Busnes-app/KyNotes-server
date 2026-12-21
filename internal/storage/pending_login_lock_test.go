package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Run 21u (20 Dec 2026): pending SSO sign-ins queued behind the install-wide writer gate and
// failed at the 5 s timeout. While another replica holds that gate exclusively, sign-in state
// must still be written and spent by row, with one-use, expiry and no-overwrite intact.
func TestPostgresPendingLoginIgnoresInstallWriter(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	if err := PutLogin(ctx, a, "expired", []byte("old"), -time.Second); err != nil {
		t.Fatal(err)
	}
	generation, ok, err := ReserveLockout(ctx, a, "device", "dev\x00192.0.2.1", 5, 100, time.Minute)
	if err != nil || !ok {
		t.Fatalf("reserve: ok=%v err=%v", ok, err)
	}
	holder, err := a.BeginTx(ctx, nil) // no scope: the exclusive install writer
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.Exec(`UPDATE server_settings SET value=value WHERE key='tenancy_mode'`); err != nil {
		t.Fatal(err)
	}
	// The gate really is held: an unscoped write from the other pool cannot pass it.
	probe, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := b.ExecContext(probe, `UPDATE server_settings SET value=value WHERE key='region'`); !WriteBusy(err) {
		t.Fatalf("global write crossed the held gate: %v", err)
	}

	// Many sign-in starts on both pools complete well inside the handler's budget.
	wait, cancelWait := context.WithTimeout(ctx, time.Second)
	defer cancelWait()
	start := time.Now()
	var wg sync.WaitGroup
	for i := range 40 {
		db := []*sql.DB{a, b}[i%2]
		wg.Go(func() {
			state := fmt.Sprintf("org-%d/state-%d", i%2, i)
			if err := PutLogin(wait, db, state, []byte(state), time.Minute); err != nil {
				t.Errorf("%s: %v", state, err)
			}
		})
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("pending sign-ins took %v behind the writer gate", elapsed)
	}

	// Exactly one of many concurrent callbacks spends a state, still under the held gate.
	var won atomic.Int32
	for i := range 16 {
		db := []*sql.DB{a, b}[i%2]
		wg.Go(func() {
			raw, ok, err := TakeLogin(wait, db, "org-0/state-0")
			if err != nil {
				t.Error(err)
			}
			if ok {
				won.Add(1)
				if string(raw) != "org-0/state-0" {
					t.Errorf("took another sign-in's payload %q", raw)
				}
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("state spent %d times", won.Load())
	}

	// Each state yields only its own payload; spending one leaves the others in place.
	for _, state := range []string{"org-1/state-1", "org-0/state-2"} {
		raw, ok, err := TakeLogin(wait, b, state)
		if err != nil || !ok || string(raw) != state {
			t.Fatalf("%s: payload=%q ok=%v err=%v", state, raw, ok, err)
		}
	}
	if _, ok, err := TakeLogin(wait, a, "org-1/state-unknown"); err != nil || ok {
		t.Fatalf("unknown state accepted: ok=%v err=%v", ok, err)
	}
	if _, ok, err := TakeLogin(wait, b, "expired"); err != nil || ok {
		t.Fatalf("expired state accepted: ok=%v err=%v", ok, err)
	}
	// A verified device secret clears its own strike under the held gate; a stale generation cannot.
	if err := ReleaseLockout(wait, b, "device", "dev\x00192.0.2.1", "stale", 5, true); err != nil {
		t.Fatal(err)
	}
	var strikes int
	if err := b.QueryRowContext(wait, `SELECT count(*) FROM replica_lockouts WHERE namespace='device'`).Scan(&strikes); err != nil || strikes != 1 {
		t.Fatalf("stale generation cleared a strike: %d %v", strikes, err)
	}
	if err := ReleaseLockout(wait, b, "device", "dev\x00192.0.2.1", generation, 5, true); err != nil {
		t.Fatalf("success release waited for the writer gate: %v", err)
	}
	if err := b.QueryRowContext(wait, `SELECT count(*) FROM replica_lockouts WHERE namespace='device'`).Scan(&strikes); err != nil || strikes != 0 {
		t.Fatalf("strike left after success: %d %v", strikes, err)
	}
	// A colliding state fails; it never replaces another pending sign-in.
	if err := PutLogin(wait, b, "org-1/state-3", []byte("attacker"), time.Hour); err == nil {
		t.Fatal("PutLogin overwrote a pending sign-in")
	}
	if raw, ok, err := TakeLogin(wait, a, "org-1/state-3"); err != nil || !ok || string(raw) != "org-1/state-3" {
		t.Fatalf("original sign-in lost: payload=%q ok=%v err=%v", raw, ok, err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
}

// WriteBusy classifies lock_timeout and deadlines as retryable, and nothing else.
func TestPostgresWriteBusyClassifiesLockTimeout(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	holder, err := a.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	conn, err := b.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(AtomicWrite(ctx), `SET lock_timeout='100ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = conn.BeginTx(ctx, nil)
	if err == nil || !WriteBusy(err) {
		t.Fatalf("lock_timeout not retryable: %v", err)
	}
	if _, err := conn.ExecContext(AtomicWrite(ctx), `RESET lock_timeout`); err != nil {
		t.Fatal(err)
	}
	if WriteBusy(errors.New("boom")) || WriteBusy(sql.ErrNoRows) || WriteBusy(nil) {
		t.Fatal("ordinary errors classified as busy")
	}
	if !WriteBusy(fmt.Errorf("wrapped: %w", context.DeadlineExceeded)) {
		t.Fatal("deadline not retryable")
	}
}

// The pending sign-in cap is install-wide: two replicas together admit no more than
// LoginStateMax live rows, expired rows do not count, and a spent row frees its place.
func TestPostgresPendingLoginInstallCap(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	fill := func(live int) {
		t.Helper()
		if _, err := a.ExecContext(ctx, `DELETE FROM replica_logins`); err != nil {
			t.Fatal(err)
		}
		// 500 expired rows the sweep has not reached yet, then live ones up to live.
		if _, err := a.ExecContext(ctx, `INSERT INTO replica_logins(state_hash,payload,expires_at) SELECT 'expired-'||n,X'00',floor(extract(epoch FROM clock_timestamp()))::bigint-1 FROM generate_series(1,500) n`); err != nil {
			t.Fatal(err)
		}
		if _, err := a.ExecContext(ctx, `INSERT INTO replica_logins(state_hash,payload,expires_at) SELECT 'live-'||n,X'00',floor(extract(epoch FROM clock_timestamp()))::bigint+300 FROM generate_series(1,?) n`, live); err != nil {
			t.Fatal(err)
		}
	}
	liveRows := func() int {
		t.Helper()
		var n int
		if err := a.QueryRowContext(ctx, `SELECT count(*) FROM replica_logins WHERE expires_at>extract(epoch FROM clock_timestamp())`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	fill(LoginStateMax - 10)
	admitted := 0
	for i := range 30 {
		err := PutLogin(ctx, []*sql.DB{a, b}[i%2], fmt.Sprintf("seq-%d", i), []byte("x"), time.Minute)
		switch {
		case err == nil:
			admitted++
		case !errors.Is(err, ErrLoginStateFull):
			t.Fatal(err)
		}
	}
	if admitted != 10 || liveRows() != LoginStateMax {
		t.Fatalf("two replicas admitted %d (live %d), want 10 up to %d", admitted, liveRows(), LoginStateMax)
	}
	if _, ok, err := TakeLogin(ctx, b, "seq-0"); err != nil || !ok {
		t.Fatalf("take at capacity: ok=%v err=%v", ok, err)
	}
	if err := PutLogin(ctx, a, "after-take", []byte("x"), time.Minute); err != nil {
		t.Fatalf("a spent sign-in did not free its place: %v", err)
	}
	if err := PutLogin(ctx, b, "over", []byte("x"), time.Minute); !errors.Is(err, ErrLoginStateFull) {
		t.Fatalf("over the install cap: %v", err)
	}

	// Concurrent starts on both replicas: no refusal while there is room, and any overshoot is
	// smaller than the number of inserts racing for the last places (the documented soft bound;
	// on a many-core host nearly all of them may land together).
	fill(LoginStateMax - 10)
	const workers = 40
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := range workers {
		db := []*sql.DB{a, b}[i%2]
		wg.Go(func() {
			err := PutLogin(ctx, db, fmt.Sprintf("race-%d", i), []byte("x"), time.Minute)
			if err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrLoginStateFull) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if live := liveRows(); ok.Load() < 10 || live-LoginStateMax >= workers {
		t.Fatalf("racing admissions: %d admitted, %d live (cap %d)", ok.Load(), live, LoginStateMax)
	} else {
		t.Logf("racing admissions: %d admitted, overshoot %d", ok.Load(), live-LoginStateMax)
	}
}
