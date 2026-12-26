package storage

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Two pools, one schema: no in-process object is shared by the replica clients.
func sharedReplicas(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	s := requirePostgres(t)
	var schema string
	if err := s.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	other, err := openPostgres(os.Getenv("KYNOTES_TEST_DATABASE_URL"), schema, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	for _, q := range []string{`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`, `INSERT INTO server_settings(key,value,updated_at) VALUES('region','local','t'),('cell:local','','t'),('staff_org_id','org_staff','t')`} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return s.DB(), other.DB()
}

func TestReplicaSecurityStateIsSharedAndAtomic(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := context.Background()
	var spent atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(db *sql.DB) {
			defer wg.Done()
			ok, err := AllowRate(ctx, db, "login", "ip\x00secret", 3, 1.0/3600)
			if err != nil {
				t.Error(err)
			}
			if ok {
				spent.Add(1)
			}
		}([]*sql.DB{a, b}[i%2])
	}
	wg.Wait()
	if spent.Load() != 3 {
		t.Fatalf("shared burst spent %d times", spent.Load())
	}
	if ok, err := AllowRate(ctx, b, "challenge", "ip\x00secret", 1, 1); !ok || err != nil {
		t.Fatalf("namespaces interfere: %v %v", ok, err)
	}
	keys, err := readStateKeys(ctx, a)
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := a.QueryRow(`SELECT key_hash FROM replica_rates WHERE key_hash=?`, keys.names("login\x00ip\x00secret").today).Scan(&raw); err != nil || len(raw) != 64 {
		t.Fatalf("keys not hashed: %q %v", raw, err)
	}
	spent.Store(0)
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(db *sql.DB) {
			defer wg.Done()
			_, ok, err := ReserveLockout(ctx, db, "login", "user\x00ip", 3, 50000, time.Minute)
			if err != nil {
				t.Error(err)
			}
			if ok {
				spent.Add(1)
			}
		}([]*sql.DB{a, b}[i%2])
	}
	wg.Wait()
	if spent.Load() != 3 {
		t.Fatalf("concurrent guesses outran lockout: %d", spent.Load())
	}
	// A slow successful/refunded attempt cannot clear a newer lockout generation.
	var old string
	if err := a.QueryRow(`SELECT generation FROM replica_lockouts`).Scan(&old); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Exec(`UPDATE replica_lockouts SET locked_until=1`); err != nil {
		t.Fatal(err)
	}
	fresh, ok, err := ReserveLockout(ctx, b, "login", "user\x00ip", 3, 50000, time.Minute)
	if err != nil || !ok || fresh == old {
		t.Fatalf("new generation: %q %v %v", fresh, ok, err)
	}
	for _, success := range []bool{false, true} {
		if err := ReleaseLockout(ctx, a, "login", "user\x00ip", old, 3, success); err != nil {
			t.Fatal(err)
		}
	}
	var n int
	if err := a.QueryRow(`SELECT failures FROM replica_lockouts WHERE generation=?`, fresh).Scan(&n); err != nil || n != 1 {
		t.Fatalf("old release changed fresh window: %d %v", n, err)
	}
	if err := ReleaseLockout(ctx, a, "login", "user\x00ip", fresh, 3, false); err != nil {
		t.Fatal(err)
	}
	if err := a.QueryRow(`SELECT count(*) FROM replica_lockouts`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("refund: %d %v", n, err)
	}
}

func TestReplicaLoginOneUseExpiryAndFloodEviction(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := context.Background()
	if err := PutLogin(ctx, a, "state", []byte("nonce and verifier"), time.Minute); err != nil {
		t.Fatal(err)
	}
	var taken atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(db *sql.DB) {
			defer wg.Done()
			raw, ok, err := TakeLogin(ctx, db, "state")
			if err != nil {
				t.Error(err)
			}
			if ok {
				taken.Add(1)
				if string(raw) != "nonce and verifier" {
					t.Errorf("bad payload %q", raw)
				}
			}
		}([]*sql.DB{a, b}[i%2])
	}
	wg.Wait()
	if taken.Load() != 1 {
		t.Fatalf("PKCE state consumed %d times", taken.Load())
	}
	if err := PutLogin(ctx, a, "expired", []byte("no"), -time.Second); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := TakeLogin(ctx, b, "expired"); err != nil || ok {
		t.Fatalf("expired login accepted: %v %v", ok, err)
	}
	// Admission is bounded in memory by the caller: the table never evicts a pending sign-in.
	if err := PutLogin(ctx, a, "in-flight", []byte("office"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Exec(`INSERT INTO replica_logins(state_hash,payload,expires_at) SELECT lpad(n::text,64,'0'),X'00',floor(extract(epoch FROM clock_timestamp()))::bigint+120+n FROM generate_series(1,2048) n`); err != nil {
		t.Fatal(err)
	}
	if err := PutLogin(ctx, b, "fresh", []byte("new"), 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"in-flight", "fresh"} {
		if _, ok, err := TakeLogin(ctx, a, state); err != nil || !ok {
			t.Fatalf("%s evicted: %v %v", state, ok, err)
		}
	}
	// No client address, or hash of one, is persisted with a pending sign-in.
	rows, err := a.Query(`SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='replica_logins' ORDER BY column_name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, c)
	}
	if strings.Join(columns, ",") != "expires_at,payload,state_hash" {
		t.Fatalf("replica_logins columns %v: no address column may be added", columns)
	}
}

func TestReplicaCoordinationDoesNotWriteSQLite(t *testing.T) {
	s, err := openSQLite(filepath.Join(t.TempDir(), "sqlite.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if shared, err := SharedMode(s.DB()); err != nil || shared {
		t.Fatalf("SQLite selected shared state: %v %v", shared, err)
	}
	var n int
	if err := s.DB().QueryRow(`SELECT count(*) FROM sqlite_master WHERE name LIKE 'replica_%'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("replica tables in SQLite: %d %v", n, err)
	}
}

func TestSweepSharedStatePreservesRefreshedRowsPostgres(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := a.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_sweep','sweep','h','s',1,?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Exec(`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at) VALUES('cnt_sweep_keep','workbook','usr_sweep',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Exec(`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at) VALUES('cnt_sweep_drop','workbook','usr_sweep',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}

	rateKeep := StateHash("rate-keep")
	rateDrop := StateHash("rate-drop")
	lockKeep := StateHash("lock-keep")
	lockDrop := StateHash("lock-drop")
	lockOpen := StateHash("lock-open")
	loginKeep := StateHash("login-keep")
	loginDrop := StateHash("login-drop")

	// Seed expired target rows (to be locked & refreshed by connection a) alongside genuinely
	// expired sibling rows (which must be deleted by connection b's sweep) and a non-locked
	// failure counter (locked_until = 0, which must never be swept).
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO replica_rates(key_hash,tat_us) VALUES(?,1),(?,1)`, []any{rateKeep, rateDrop}},
		{`INSERT INTO replica_lockouts(namespace,key_hash,failures,locked_until,generation) VALUES('login',?,5,1,'g1'),('login',?,5,1,'g2'),('login',?,2,0,'g3')`, []any{lockKeep, lockDrop, lockOpen}},
		{`INSERT INTO replica_presence(user_id,container_id,state,expires_at) VALUES('usr_sweep','cnt_sweep_keep','editing',1),('usr_sweep','cnt_sweep_drop','editing',1)`, nil},
		{`INSERT INTO replica_logins(state_hash,payload,expires_at) VALUES(?,X'01',1),(?,X'02',1)`, []any{loginKeep, loginDrop}},
	} {
		if _, err := a.Exec(stmt.q, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.q, err)
		}
	}

	var nowUS int64
	if err := a.QueryRow(`SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint`).Scan(&nowUS); err != nil {
		t.Fatal(err)
	}
	futureUS := nowUS + int64(time.Hour/time.Microsecond)
	futureSec := nowUS/1_000_000 + 3600

	// Connection a locks and refreshes the expired rows into the future without committing yet.
	// Connection b's MVCC snapshot still sees those rows as expired while connection a holds their row locks.
	tx, err := a.BeginTx(AtomicWrite(ctx), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`UPDATE replica_rates SET tat_us=? WHERE key_hash=?`, []any{futureUS, rateKeep}},
		{`UPDATE replica_lockouts SET locked_until=? WHERE namespace='login' AND key_hash=?`, []any{futureSec, lockKeep}},
		{`UPDATE replica_presence SET expires_at=? WHERE user_id='usr_sweep' AND container_id='cnt_sweep_keep'`, []any{futureSec}},
		{`UPDATE replica_logins SET expires_at=? WHERE state_hash=?`, []any{futureSec, loginKeep}},
	} {
		if _, err := tx.ExecContext(ctx, stmt.q, stmt.args...); err != nil {
			t.Fatalf("%s: %v", stmt.q, err)
		}
	}

	// Sweep on connection b must not block on the locked rows (FOR UPDATE SKIP LOCKED),
	// must skip the rows being refreshed, and must delete all genuinely expired sibling rows.
	sweepCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := SweepSharedState(sweepCtx, b); err != nil {
		t.Fatalf("SweepSharedState while rows locked/refreshed: %v", err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Run a second sweep after commit to verify the committed future rows continue to survive.
	if err := SweepSharedState(ctx, b); err != nil {
		t.Fatalf("SweepSharedState after commit: %v", err)
	}

	checkCount := func(label, q string, want int, args ...any) {
		t.Helper()
		var got int
		if err := b.QueryRowContext(ctx, q, args...).Scan(&got); err != nil {
			t.Fatalf("%s query failed: %v", label, err)
		}
		if got != want {
			t.Fatalf("%s: count=%d, want %d", label, got, want)
		}
	}
	checkCount("refreshed rate survived", `SELECT count(*) FROM replica_rates WHERE key_hash=? AND tat_us=?`, 1, rateKeep, futureUS)
	checkCount("expired sibling rate deleted", `SELECT count(*) FROM replica_rates WHERE key_hash=?`, 0, rateDrop)
	checkCount("refreshed lockout survived", `SELECT count(*) FROM replica_lockouts WHERE namespace='login' AND key_hash=? AND locked_until=?`, 1, lockKeep, futureSec)
	checkCount("non-locked failure counter survived", `SELECT count(*) FROM replica_lockouts WHERE namespace='login' AND key_hash=? AND locked_until=0`, 1, lockOpen)
	checkCount("expired sibling lockout deleted", `SELECT count(*) FROM replica_lockouts WHERE namespace='login' AND key_hash=?`, 0, lockDrop)
	checkCount("refreshed presence survived", `SELECT count(*) FROM replica_presence WHERE user_id='usr_sweep' AND container_id='cnt_sweep_keep' AND expires_at=?`, 1, futureSec)
	checkCount("expired sibling presence deleted", `SELECT count(*) FROM replica_presence WHERE user_id='usr_sweep' AND container_id='cnt_sweep_drop'`, 0)
	checkCount("refreshed login survived", `SELECT count(*) FROM replica_logins WHERE state_hash=? AND expires_at=?`, 1, loginKeep, futureSec)
	checkCount("expired sibling login deleted", `SELECT count(*) FROM replica_logins WHERE state_hash=?`, 0, loginDrop)
}

func TestSweepSharedStateSQLiteOuterExpiryPredicate(t *testing.T) {
	SkipOnPostgres(t, "exercises SQLite batched SweepSharedState branch")
	s, err := openSQLite(filepath.Join(t.TempDir(), "sweep.sqlite"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	db := s.DB()
	for _, ddl := range []string{
		`CREATE TABLE replica_logins(state_hash TEXT PRIMARY KEY, payload BLOB NOT NULL, expires_at INTEGER NOT NULL)`,
		`CREATE TABLE replica_rates(key_hash TEXT PRIMARY KEY, tat_us INTEGER NOT NULL)`,
		`CREATE TABLE replica_lockouts(namespace TEXT NOT NULL, key_hash TEXT NOT NULL, failures INTEGER NOT NULL, locked_until INTEGER NOT NULL DEFAULT 0, generation TEXT NOT NULL, PRIMARY KEY(namespace,key_hash))`,
		`CREATE TABLE replica_presence(user_id TEXT NOT NULL, container_id TEXT NOT NULL, state TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(user_id,container_id))`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatalf("%s: %v", ddl, err)
		}
	}

	futureSec := time.Now().UTC().Add(time.Hour).Unix()
	futureUS := time.Now().UTC().Add(time.Hour).UnixMicro()

	// Insert > sharedStateSweepBatch expired rate rows to exercise multi-batch looping too.
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range sharedStateSweepBatch + 5 {
		if _, err := tx.Exec(`INSERT INTO replica_rates(key_hash,tat_us) VALUES(?,1)`, StateHash("expired-rate-"+strconv.Itoa(i))); err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO replica_rates(key_hash,tat_us) VALUES('rate_live',?)`, futureUS); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO replica_logins(state_hash,payload,expires_at) VALUES('login_exp',X'01',1),('login_live',X'02',?)`, futureSec); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO replica_lockouts(namespace,key_hash,failures,locked_until,generation) VALUES('login','lock_exp',5,1,'g1'),('login','lock_live',5,?,'g2'),('login','lock_open',2,0,'g3')`, futureSec); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if _, err := tx.Exec(`INSERT INTO replica_presence(user_id,container_id,state,expires_at) VALUES('u1','c_exp','editing',1),('u1','c_live','editing',?)`, futureSec); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := SweepSharedState(t.Context(), db); err != nil {
		t.Fatalf("SweepSharedState SQLite: %v", err)
	}

	for _, tc := range []struct {
		label string
		q     string
		want  int
	}{
		{"only live rate remains", `SELECT count(*) FROM replica_rates`, 1},
		{"live rate preserved", `SELECT count(*) FROM replica_rates WHERE key_hash='rate_live'`, 1},
		{"only live login remains", `SELECT count(*) FROM replica_logins`, 1},
		{"live login preserved", `SELECT count(*) FROM replica_logins WHERE state_hash='login_live'`, 1},
		{"expired lockout deleted", `SELECT count(*) FROM replica_lockouts WHERE key_hash='lock_exp'`, 0},
		{"live + open lockouts preserved", `SELECT count(*) FROM replica_lockouts`, 2},
		{"only live presence remains", `SELECT count(*) FROM replica_presence`, 1},
		{"live presence preserved", `SELECT count(*) FROM replica_presence WHERE container_id='c_live'`, 1},
	} {
		var got int
		if err := db.QueryRow(tc.q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", tc.label, err)
		}
		if got != tc.want {
			t.Fatalf("%s: got %d, want %d", tc.label, got, tc.want)
		}
	}
}

// A deleted device is remembered as long as the row of a revoked one is, then goes.
func TestSweepForgetsEndedDevicesAfterTheirTime(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("the sweep's other tables are PostgreSQL only")
	}
	db, _ := sharedReplicas(t)
	keep := time.Now().UTC().Add(-EndedDeviceKeep)
	if _, err := db.Exec(`INSERT INTO ended_devices(secret_hash,ended_on) VALUES('last-day',?),('over',?)`, keep.Format(day), keep.AddDate(0, 0, -2).Format(day)); err != nil {
		t.Fatal(err)
	}
	if err := SweepSharedState(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	var left string
	if err := db.QueryRow(`SELECT string_agg(secret_hash,',') FROM ended_devices`).Scan(&left); err != nil || left != "last-day" {
		t.Fatalf("left %q (%v)", left, err)
	}
}
