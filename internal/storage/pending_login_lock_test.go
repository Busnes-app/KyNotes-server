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
