package storage

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
)

// A start waits for another replica's migration however long that takes; the limits of a request's
// statements and lock waits are not for it, and hold again on every connection afterwards.
func TestStartWaitsForAnotherMigration(t *testing.T) {
	st := requirePostgres(t)
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	_, key := pgdialect.LockKeys(schema)
	other, err := st.DB().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.ExecContext(t.Context(), `SELECT pg_advisory_lock(?)`, key); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(1500*time.Millisecond, func() { _, _ = other.ExecContext(t.Context(), `SELECT pg_advisory_unlock(?)`, key) })
	dsn := withParam(withParam(os.Getenv("KYNOTES_TEST_DATABASE_URL"), "lock_timeout", "900ms", true), "statement_timeout", "950ms", true)
	start := time.Now()
	started, err := openPostgres(dsn, schema, true)
	if err != nil || time.Since(start) < time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
	defer started.Close()
	started.DB().SetMaxOpenConns(1)
	var limits string
	if err := started.DB().QueryRow(`SELECT current_setting('lock_timeout')||' '||current_setting('statement_timeout')`).Scan(&limits); err != nil || limits != "900ms 950ms" {
		t.Fatalf("%q %v", limits, err)
	}
	// Its own migration doesn't wait like that for a table somebody uses: everybody would wait behind it.
	holder, err := st.DB().BeginTx(pgdialect.KeyWrite(t.Context(), "holder"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err := holder.Exec(`LOCK TABLE web_push_subscriptions IN ROW EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`DELETE FROM schema_migrations WHERE version>=47`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	late, err := openPostgresContext(ctx, dsn, schema, true)
	if err == nil {
		late.Close()
	}
	if !pgdialect.Busy(err) || ctx.Err() != nil {
		t.Fatalf("a migration waits for a table in use: %v", err)
	}
}

func TestPostgresCurrentNeverMigratesRestoredSchema(t *testing.T) {
	st := requirePostgres(t)
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`); err != nil {
		t.Fatal(err)
	}
	dsn := withParam(os.Getenv("KYNOTES_TEST_DATABASE_URL"), "search_path", schema, true)
	current, err := OpenPostgresCurrent(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	current.Close()
	var mode string
	if err := st.DB().QueryRow(`SELECT value FROM server_settings WHERE key='tenancy_mode'`).Scan(&mode); err != nil || mode != "multi" {
		t.Fatal("maintenance changed tenancy")
	}
	latest, err := migrationCount()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE schema_migrations SET version=? WHERE version=?`, latest+1, latest); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenPostgresCurrent(t.Context(), dsn); !errors.Is(err, ErrSchemaNewer) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("newer schema: %v", err)
	}
	if _, err := st.DB().Exec(`DELETE FROM schema_migrations WHERE version=?`, latest+1); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenPostgresCurrent(t.Context(), dsn); !errors.Is(err, ErrSchemaOlder) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("older schema: %v", err)
	}
	var n int
	if err := st.DB().QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=?`, latest).Scan(&n); err != nil || n != 0 {
		t.Fatal("maintenance migrated older schema")
	}
}
