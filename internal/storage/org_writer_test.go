package storage

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPostgresOrgWriterGlobalGate(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	for _, orgFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("org-first=%v", orgFirst), func(t *testing.T) {
			first, second := ctx, OrgWrite(ctx, "org-b")
			if orgFirst {
				first, second = OrgWrite(ctx, "org-a"), ctx
			}
			tx, err := a.BeginTx(first, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			wait, cancel := context.WithTimeout(second, 300*time.Millisecond)
			defer cancel()
			var value string
			err = b.QueryRowContext(wait, `UPDATE server_settings SET value=value WHERE key='tenancy_mode' RETURNING value`).Scan(&value)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("writer crossed install fence: value=%q err=%v", value, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if _, err := b.ExecContext(second, `UPDATE server_settings SET value=value WHERE key='tenancy_mode'`); err != nil {
				t.Fatalf("lock not released after commit: %v", err)
			}
		})
	}
}

func TestPostgresAtomicWritesIgnoreWriterGate(t *testing.T) {
	a, b := sharedReplicas(t)
	if err := PutLogin(t.Context(), a, "one", []byte("state"), time.Minute); err != nil {
		t.Fatal(err)
	}
	tx, err := a.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	ok, err := AllowRate(ctx, b, "writer-gate", "test", 1, 1)
	if err != nil || !ok {
		t.Fatalf("independent rate write waited for a global writer: allowed=%v err=%v", ok, err)
	}
	payload, ok, err := TakeLogin(ctx, b, "one")
	if err != nil || !ok || string(payload) != "state" {
		t.Fatalf("one-use delete waited for a global writer: payload=%q ok=%v err=%v", payload, ok, err)
	}
	if _, ok, err := TakeLogin(ctx, b, "one"); err != nil || ok {
		t.Fatalf("claimed a second time: ok=%v err=%v", ok, err)
	}
}

func TestPostgresOrgWriterOrderedStress(t *testing.T) {
	a, b := sharedReplicas(t)
	if _, err := a.Exec(`CREATE TABLE lock_stress(id TEXT PRIMARY KEY, writes INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	orgs := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	for _, org := range orgs {
		if _, err := a.Exec(`INSERT INTO lock_stress(id) VALUES(?)`, org); err != nil {
			t.Fatal(err)
		}
	}
	const workers, rounds = 12, 36
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		db := []*sql.DB{a, b}[i%2]
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(19, uint64(i)))
			<-start
			for range rounds {
				set := rng.Perm(len(orgs))
				first, second := orgs[set[0]], orgs[set[1]]
				if err := writeStressPair(ctx, db, first, second); err != nil {
					t.Errorf("%s,%s: %v", first, second, err)
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
	var writes int
	if err := a.QueryRow(`SELECT sum(writes) FROM lock_stress`).Scan(&writes); err != nil || writes != workers*rounds*2 {
		t.Fatalf("multi-org writes=%d err=%v", writes, err)
	}
}

// A transaction scoped to many orgs holds every org's key (taken in one statement after the
// gate): its backend holds one two-int advisory lock per org, and a writer to any of them waits.
func TestPostgresOrgWriterHoldsEveryKeyOfABatch(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	orgs := make([]string, 300)
	for i := range orgs {
		orgs[i] = fmt.Sprintf("org-%03d", i)
	}
	tx, err := a.BeginTx(OrgWrite(ctx, orgs...), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var pid, held int
	if err := tx.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if err := b.QueryRow(`SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objsubid=2 AND granted AND pid=?`, pid).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if held != len(orgs) {
		t.Fatalf("the batch holds %d org keys, want %d", held, len(orgs))
	}
	for _, org := range []string{orgs[0], orgs[150], orgs[299]} {
		wait, cancel := context.WithTimeout(OrgWrite(ctx, org), 300*time.Millisecond)
		_, err := b.ExecContext(wait, `UPDATE server_settings SET value=value WHERE key='tenancy_mode'`)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a write to %s did not wait for the batch: %v", org, err)
		}
	}
}

func writeStressPair(ctx context.Context, db *sql.DB, first, second string) error {
	tx, err := db.BeginTx(OrgWrite(ctx, first, second), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, org := range []string{first, second} {
		if _, err := tx.Exec(`UPDATE lock_stress SET writes=writes+1 WHERE id=?`, org); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func BenchmarkPostgresOrgWriter(b *testing.B) {
	if !OnPostgresTest() {
		b.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	s, err := Open(filepath.Join(b.TempDir(), "db.sqlite"))
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	db := s.DB()
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	const count = 8
	for i := range count {
		id := fmt.Sprintf("bench-%d", i)
		for _, q := range []string{
			`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local')`,
			`INSERT INTO users(id,username,org_id,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?1,?1,?1,'','',0,'t','t')`,
			`INSERT INTO containers(id,owner_user_id,org_id,kind,created_at,updated_at) VALUES(?1,?1,?1,'workbook','t','t')`,
			`INSERT INTO objects(id,container_id,kind,change_seq,created_at,updated_at) VALUES(?1,?1,'note',0,'t','t')`,
			`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at) VALUES(?,1048576,'2099-01-01T00:00:00Z')`,
		} {
			if _, err := db.Exec(q, id); err != nil {
				b.Fatal(err)
			}
		}
	}
	if _, err := db.Exec(`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`); err != nil {
		b.Fatal(err)
	}
	for _, mode := range []struct {
		name          string
		scoped, quota bool
	}{
		{"sequence/global", false, false}, {"sequence/org", true, false},
		{"quota/global", false, true}, {"quota/org", true, true},
	} {
		b.Run(mode.name, func(b *testing.B) {
			var workers atomic.Uint64
			b.SetParallelism(2)
			b.RunParallel(func(pb *testing.PB) {
				org := fmt.Sprintf("bench-%d", (workers.Add(1)-1)%count)
				ctx := b.Context()
				if mode.scoped {
					ctx = OrgWrite(ctx, org)
				}
				for pb.Next() {
					if err := s.WithTx(ctx, func(tx *sql.Tx) error {
						if mode.quota {
							if refused, err := PoolRefuses(db, tx, org, "", 64); err != nil || refused {
								return fmt.Errorf("quota refused=%v: %v", refused, err)
							}
						}
						seq, err := s.NextChangeSeq(tx, org)
						if err != nil {
							return err
						}
						_, err = tx.Exec(`UPDATE objects SET change_seq=? WHERE id=?`, seq, org)
						return err
					}); err != nil {
						b.Error(err)
						return
					}
				}
			})
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "writes/s")
		})
	}
}

// Expired uploads and spent share links change an org's charge (migration 0037 marks it for a
// report), so maintenance deletes each org's under that org's writer key, like every other change
// to the charge. It never waits for a key: while a save holds org_b's, the pass takes org_a's and
// org_c's rows and ends, and the next pass takes org_b's.
func TestObjectMaintenanceDeletesSpentRowsUnderEachOrgsKey(t *testing.T) {
	a, b := sharedReplicas(t)
	ctx := t.Context()
	for _, org := range []string{"org_a", "org_b", "org_c"} {
		for _, q := range []string{
			`INSERT INTO orgs(id,status,home_region) VALUES(?1,'active','local')`,
			`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_'||?1,?1,'x','x',1,'t','t',?1)`,
			`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at,org_id) VALUES('cnt_'||?1,'workbook','usr_'||?1,'t','t',?1)`,
			`INSERT INTO upload_sessions(id,user_id,container_id,declared_bytes,chunk_bytes,status,created_at,updated_at,expires_at,org_id) VALUES('upl_'||?1,'usr_'||?1,'cnt_'||?1,4,4,'expired','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z','2000-01-01T00:00:00Z',?1)`,
			`INSERT INTO sealed_share_links(id,token_hash,ciphertext,expires_at,created_at,revoked_at,org_id) VALUES('shl_'||?1,'hash_'||?1,X'00','2099-01-01T00:00:00Z','2000-01-01T00:00:00Z','2000-01-02T00:00:00Z',?1)`,
		} {
			if _, err := a.Exec(q, org); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	spent := func(org string) int {
		t.Helper()
		var n int
		if err := a.QueryRow(`SELECT (SELECT count(*) FROM upload_sessions WHERE org_id=?1)+(SELECT count(*) FROM sealed_share_links WHERE org_id=?1)`, org).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	hold, err := a.BeginTx(OrgWrite(ctx, "org_b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	pass := func() time.Duration {
		t.Helper()
		started := time.Now()
		if err := RunObjectMaintenance(ctx, b, nil, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		return time.Since(started)
	}
	if took := pass(); took > 3*time.Second { // a waited-for key costs lock_timeout, 5 s
		t.Fatalf("the pass waited %v for a busy org", took)
	}
	if spent("org_a") != 0 || spent("org_b") != 2 || spent("org_c") != 0 {
		t.Fatalf("while org_b's key is held: org_a has %d spent rows, org_b %d, org_c %d", spent("org_a"), spent("org_b"), spent("org_c"))
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	pass()
	if spent("org_b") != 0 {
		t.Fatalf("org_b keeps %d spent rows", spent("org_b"))
	}
}

// While the whole install is locked, the pass gives up its per-org deletes after one lock wait
// (lock_timeout, 5 s) instead of one for each org, and leaves every org for the next pass.
func TestObjectMaintenanceWaitsOnceForALockedInstall(t *testing.T) {
	t.Parallel()
	a, b := sharedReplicas(t)
	ctx := t.Context()
	for _, org := range []string{"org_a", "org_b"} {
		for _, q := range []string{
			`INSERT INTO orgs(id,status,home_region) VALUES(?1,'active','local')`,
			`INSERT INTO sealed_share_links(id,token_hash,ciphertext,expires_at,created_at,revoked_at,org_id) VALUES('shl_'||?1,'hash_'||?1,X'00','2099-01-01T00:00:00Z','2000-01-01T00:00:00Z','2000-01-02T00:00:00Z',?1)`,
		} {
			if _, err := a.Exec(q, org); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	hold, err := a.BeginTx(ctx, nil) // no org scope: the exclusive install lock
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	started := time.Now()
	if err := deleteSpentPerOrg(ctx, b, "2001-01-01T00:00:00Z", time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 8*time.Second {
		t.Fatalf("the pass waited %v: once for each org", took)
	}
}

// A deferred trigger that sleeps 10 s in COMMIT and ignores every cancel stands for a client whose
// cancel never arrives: neither pgx's cancel nor statement_timeout ends it. transaction_timeout
// (PostgreSQL 17 and later) does, a little after the caller's deadline: the caller is told at its
// deadline, nothing is committed, and the org's key is free again long before the trigger is done.
func TestTheServerEndsACommitPastItsDeadline(t *testing.T) {
	a, b := sharedReplicas(t)
	var version int
	if err := a.QueryRow(`SELECT CAST(current_setting('server_version_num') AS INTEGER)`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version < 170000 {
		t.Skip("transaction_timeout needs PostgreSQL 17")
	}
	for _, q := range []string{
		`CREATE TABLE slow(org TEXT)`,
		`CREATE FUNCTION slow_commit() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE done timestamptz := clock_timestamp()+interval '10 s'; BEGIN
WHILE clock_timestamp()<done LOOP BEGIN PERFORM pg_sleep(0.1); EXCEPTION WHEN query_canceled THEN NULL; END; END LOOP; RETURN NULL; END $$`,
		`CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON slow DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow_commit()`,
	} {
		if _, err := a.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for name, begin := range map[string]func(context.Context, string) context.Context{
		"try":    func(ctx context.Context, org string) context.Context { c, _ := OrgTryWrite(ctx, org); return c },
		"within": func(ctx context.Context, org string) context.Context { return OrgWriteWithin(ctx, 5*time.Second, org) },
	} {
		t.Run(name, func(t *testing.T) {
			org := "org-" + name
			started := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			tx, err := a.BeginTx(begin(ctx, org), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.ExecContext(ctx, `INSERT INTO slow VALUES(?)`, org); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); !WriteBusy(err) {
				t.Fatalf("commit past the deadline: %v", err)
			}
			if took := time.Since(started); took > 3*time.Second {
				t.Fatalf("the caller waited %v", took)
			}
			for free := false; !free; time.Sleep(20 * time.Millisecond) {
				tryCtx, held := OrgTryWrite(t.Context(), org)
				probe, err := b.BeginTx(tryCtx, nil)
				if err != nil {
					t.Fatal(err)
				}
				free = len(held.Orgs()) == 1
				_ = probe.Rollback()
				if time.Since(started) > 5*time.Second {
					t.Fatal("the server still holds the org's key 5 s after a 1 s deadline")
				}
			}
			t.Logf("key free %v after the start of a 1 s transaction", time.Since(started).Round(10*time.Millisecond))
			var n int
			if err := b.QueryRow(`SELECT count(*) FROM slow WHERE org=?`, org).Scan(&n); err != nil || n != 0 {
				t.Fatalf("%d rows committed, %v", n, err)
			}
		})
	}
}

// A writer transaction whose context has a deadline bounds its lock waits and its statements on
// the server too, by what is left of that deadline: a backend whose client gave up and could not
// cancel it still ends its statement, and so lets go of its keys (statement_timeout counts from
// that statement's start). transaction_timeout, where the server has it, lies past the deadline.
func TestADeadlineBoundsAWritersStatementsOnTheServer(t *testing.T) {
	a, _ := sharedReplicas(t)
	ms := func(setting string) int {
		t.Helper()
		var v int
		if _, err := fmt.Sscanf(setting, "%dms", &v); err != nil {
			t.Fatalf("setting %q: %v", setting, err)
		}
		return v
	}
	for name, begin := range map[string]func(context.Context) context.Context{
		"try":    func(ctx context.Context) context.Context { c, _ := OrgTryWrite(ctx, "org-a"); return c },
		"within": func(ctx context.Context) context.Context { return OrgWriteWithin(ctx, 5*time.Second, "org-a") },
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			tx, err := a.BeginTx(begin(ctx), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var lock, stmt, whole string
			var version int
			if err := tx.QueryRowContext(ctx, `SELECT current_setting('lock_timeout'), current_setting('statement_timeout'), COALESCE(current_setting('transaction_timeout',true),''), CAST(current_setting('server_version_num') AS INTEGER)`).Scan(&lock, &stmt, &whole, &version); err != nil {
				t.Fatal(err)
			}
			if version >= 170000 {
				if w := ms(whole); w <= ms(stmt) || w > 3500 {
					t.Fatalf("transaction_timeout %q, want a little more than the %q left", whole, stmt)
				}
			}
			if s := ms(stmt); s <= 0 || s > 3000 {
				t.Fatalf("statement_timeout %q, want what is left of 3s", stmt)
			}
			if l := ms(lock); l <= 0 || l > 3000 {
				t.Fatalf("lock_timeout %q, want at most what is left of 3s", lock)
			}
		})
	}
}

// A statement sent without a context ends with the deadline its transaction was begun with, though
// database/sql waits for it before it rolls back. A transaction without a deadline is left alone.
func TestATransactionsDeadlineEndsAStatementWithoutAContext(t *testing.T) {
	a, _ := sharedReplicas(t)
	for _, send := range map[string]func(*sql.Tx) error{
		"exec":  func(tx *sql.Tx) error { _, err := tx.Exec(`SELECT pg_sleep(20)`); return err },
		"query": func(tx *sql.Tx) error { var s string; return tx.QueryRow(`SELECT pg_sleep(20)`).Scan(&s) },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancel()
		tx, err := a.BeginTx(OrgWrite(ctx, "org-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if err := send(tx); !WriteBusy(err) || time.Since(started) > 5*time.Second {
			t.Fatalf("%v after %v", err, time.Since(started))
		}
		_ = tx.Rollback()
	}
	a.SetMaxOpenConns(1) // the second transaction runs on the connection the first one's deadline was for
	short, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, ctx := range []context.Context{short, t.Context()} {
		tx, err := a.BeginTx(OrgWrite(ctx, "org-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`SELECT 1`); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		cancel()
	}
}

// Only an answer of the server that it refused the COMMIT is certain. A session it ended, or a
// deadline, leaves the result unknown.
func TestCommitRefusedOnlyWhenCertain(t *testing.T) {
	for err, want := range map[error]bool{
		sql.ErrTxDone:            true,
		pgx.ErrTxCommitRollback:  true,
		context.DeadlineExceeded: false,
		io.ErrUnexpectedEOF:      false,
		driver.ErrBadConn:        false,
	} {
		if CommitRefused(fmt.Errorf("commit: %w", err)) != want {
			t.Errorf("%v: want %t", err, want)
		}
	}
	for severity, want := range map[string]bool{"ERROR": true, "FATAL": false, "PANIC": false, "": false} {
		if CommitRefused(&pgconn.PgError{Code: "57P01", SeverityUnlocalized: severity}) != want {
			t.Errorf("severity %q: want %t", severity, want)
		}
	}
}
