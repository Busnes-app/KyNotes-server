package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
