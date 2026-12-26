package storage

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

// lockoutName is the name of's row has today.
func lockoutName(t *testing.T, db *sql.DB, of DeviceCount) string {
	t.Helper()
	keys, err := readStateKeys(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return of.names(keys).today
}

// dayPasses makes everything stored a day older: today's key becomes yesterday's.
func dayPasses(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, q := range []string{`UPDATE replica_hash_keys SET day=-day`, `UPDATE replica_hash_keys SET day=-day-1`, `UPDATE replica_lockouts SET key_day=key_day-1`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func countRows(t *testing.T, db *sql.DB, q string, args ...any) (n int) {
	t.Helper()
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A change of key, or the update from a release with unkeyed names, lets nobody out and starts no count anew.
func TestStateKeyChangeKeepsLocksCountsAndLimits(t *testing.T) {
	const limit = 3
	for _, change := range []string{"a new day", "the update"} {
		t.Run(change, func(t *testing.T) {
			a, b := sharedReplicas(t)
			ctx := t.Context()
			reserve := func(db *sql.DB, key string) (string, bool) {
				t.Helper()
				generation, ok, err := ReserveLockout(ctx, db, "login", key, limit, 100, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				return generation, ok
			}
			device := func(name string) DeviceCount { return DeviceCount{"org_a", name, "192.0.2.1", 100, 100} }
			attempt := func(db *sql.DB, name string, right bool) bool {
				t.Helper()
				ok, err := CountAttempt(ctx, db, device(name), limit, time.Hour, right)
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			spend := func(db *sql.DB) bool {
				t.Helper()
				ok, err := AllowRate(ctx, db, "http", "192.0.2.1", 2, 1.0/3600)
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			for range limit {
				reserve(a, "locked")
				attempt(a, "locked", false)
			}
			reserve(a, "counting")
			reserve(a, "counting")
			attempt(a, "counting", false)
			attempt(a, "counting", false)
			released, _ := reserve(a, "released")
			refunded, _ := reserve(a, "refunded")
			spend(a)

			if change == "a new day" {
				dayPasses(t, a)
			} else {
				keys, err := readStateKeys(ctx, a)
				if err != nil {
					t.Fatal(err)
				}
				rename := func(table string, n stateNames) {
					if _, err := a.Exec(`UPDATE `+table+` SET key_hash=? WHERE key_hash=?`, n.unkeyed, n.today); err != nil {
						t.Fatal(err)
					}
				}
				for _, key := range []string{"locked", "counting", "released", "refunded"} {
					rename("replica_lockouts", keys.names(key))
					rename("replica_lockouts", device(key).names(keys))
				}
				rename("replica_rates", keys.names("http\x00192.0.2.1"))
			}
			if err := SweepSharedState(ctx, b); err != nil {
				t.Fatal(err)
			}

			if _, ok := reserve(b, "locked"); ok || attempt(b, "locked", true) {
				t.Fatal("somebody locked out was let in")
			}
			if locked, err := DeviceLocked(ctx, b, device("locked")); err != nil || !locked {
				t.Fatalf("the device's lock is gone: %v", err)
			}
			if _, ok := reserve(b, "counting"); !ok {
				t.Fatal("refused below the limit")
			}
			if _, ok := reserve(b, "counting"); ok {
				t.Fatal("the count of a password began anew")
			}
			if attempt(b, "counting", false); attempt(b, "counting", true) {
				t.Fatal("the count of a device began anew")
			}
			for generation, success := range map[string]bool{released: true, refunded: false} {
				if err := ReleaseLockout(ctx, b, "login", generation, limit, success); err != nil {
					t.Fatal(err)
				}
			}
			if n := countRows(t, a, `SELECT count(*) FROM replica_lockouts`); n != 4 {
				t.Fatalf("%d rows, want one for each lock", n)
			}
			if !spend(b) || spend(b) {
				t.Fatal("the rate limit began anew")
			}
			// What was written since has today's name only.
			keys, err := readStateKeys(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range []stateNames{keys.names("counting"), device("counting").names(keys)} {
				if today := countRows(t, a, `SELECT count(*) FROM replica_lockouts WHERE key_hash=?`, n.today); today != 1 {
					t.Fatal("a written row kept its old name")
				}
				if older := countRows(t, a, `SELECT count(*) FROM replica_lockouts WHERE key_hash IN (?,?)`, n.previous, n.unkeyed); older != 0 {
					t.Fatal("a row is left under the old name")
				}
			}
		})
	}
}

// A right password that is being recorded while the day's first wrong one renames the row still ends the count.
func TestReleaseFollowsALockoutToItsNewName(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	generation, _, err := ReserveLockout(ctx, a, "login", "user", 3, 100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dayPasses(t, a)
	keys, err := currentStateKeys(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := a.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := writeLockout(ctx, tx, keys, "login", keys.names("user"), 2, 0, generation); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() { released <- ReleaseLockout(ctx, b, "login", generation, 3, true) }()
	for deadline := time.Now().Add(10 * time.Second); countRows(t, a, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'DELETE FROM replica_lockouts%'`) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the release never waited for the row")
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, a, `SELECT count(*) FROM replica_lockouts`); n != 0 {
		t.Fatal("the count outlived a right password")
	}
}

// A right password that is being recorded while the next attempt is reserved ends the count it reads.
func TestReservationCountsNothingAReleaseEnded(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	generation, _, err := ReserveLockout(ctx, a, "login", "user", 3, 100, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := a.BeginTx(KeyWrite(ctx, "test"), nil) // ReleaseLockout, not yet committed; outside the gate like it
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM replica_lockouts WHERE namespace='login' AND generation=?`, generation); err != nil {
		t.Fatal(err)
	}
	reserved := make(chan error, 1)
	go func() {
		_, _, err := ReserveLockout(ctx, b, "login", "user", 3, 100, time.Hour)
		reserved <- err
	}()
	for deadline := time.Now().Add(10 * time.Second); countRows(t, a, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%replica_lockouts%'`) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the reservation never waited for the row")
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-reserved; err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, a, `SELECT failures FROM replica_lockouts`); n != 1 {
		t.Fatalf("counted %d, want only the new attempt", n)
	}
}

// lateDB answers the first read of the keys as it was a day ago, like a request that pauses over midnight.
type lateDB struct {
	*sql.DB
	reads int
}

func (l *lateDB) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	if l.reads++; l.reads == 1 {
		return l.DB.QueryRowContext(ctx, `SELECT day,key,NULL::bytea FROM replica_hash_keys WHERE day<? ORDER BY day DESC LIMIT 1`, time.Now().UTC().Unix()/86400)
	}
	return l.DB.QueryRowContext(ctx, q, args...)
}

func TestRateSpendOverMidnightUsesTheNewName(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	spend := func(db stateDB) bool {
		t.Helper()
		ok, err := AllowRate(ctx, db, "http", "192.0.2.1", 1, 1.0/3600)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if _, err := currentStateKeys(ctx, a); err != nil {
		t.Fatal(err)
	}
	dayPasses(t, a)
	if !spend(b) {
		t.Fatal("refused with the allowance unspent")
	}
	if late := (&lateDB{DB: a}); spend(late) || late.reads < 2 {
		t.Fatal("yesterday's name gave a second allowance")
	}
}

// A key goes after its second day, and with it the counts that never became a lock.
func TestSweepRemovesOldStateKeysAndUnlockedCounts(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	for range 2 {
		if _, _, err := ReserveLockout(ctx, a, "login", "user\x00192.0.2.1", 3, 100, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	first, err := readStateKeys(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	for day, want := range []int{1, 1, 0} {
		if err := SweepSharedState(ctx, b); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, a, `SELECT count(*) FROM replica_lockouts`); n != want {
			t.Errorf("day %d: %d counts, want %d", day, n, want)
		}
		if n := countRows(t, a, `SELECT count(*) FROM replica_hash_keys WHERE key=?`, first.today); n != want {
			t.Errorf("day %d: %d of the first key, want %d", day, n, want)
		}
		keys, err := readStateKeys(ctx, a)
		if err != nil || keys.today == nil {
			t.Fatalf("day %d: no key made ahead: %v", day, err)
		}
		// The sweep may have made tomorrow's key too, which a day later is today's.
		dayPasses(t, a)
	}
}

// A backup holds the hashes, so it must not hold their keys.
func TestBackupPostgresLeavesStateKeysOut(t *testing.T) {
	a, _ := sharedReplicas(t)
	if _, _, err := ReserveLockout(t.Context(), a, "login", "user\x00192.0.2.1", 3, 100, time.Hour); err != nil {
		t.Fatal(err)
	}
	var archive strings.Builder
	sum, err := BackupPostgres(t.Context(), a, &archive)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Rows["replica_lockouts"] != 1 || strings.Contains(archive.String(), "replica_hash_keys") {
		t.Fatalf("archive holds %d lockouts, and mentions the keys' table: %v", sum.Rows["replica_lockouts"], strings.Contains(archive.String(), "replica_hash_keys"))
	}
	if n := countRows(t, a, `SELECT count(*) FROM pg_class WHERE oid='replica_hash_keys'::regclass AND relpersistence='u'`); n != 1 {
		t.Fatal("replica_hash_keys is logged: base backups would hold it")
	}
}
