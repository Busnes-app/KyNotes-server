package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

//go:embed postgres/*.sql
var postgresFS embed.FS

// Postgres reports whether the store runs on PostgreSQL (multi-tenant mode only).
func (s *Store) Postgres() bool { return s.pg }

// OrgWrite scopes PostgreSQL writes to known orgs. SQLite keeps its immediate transaction.
func OrgWrite(ctx context.Context, orgs ...string) context.Context {
	return pgdialect.OrgWrite(ctx, orgs...)
}

// HeldOrgs names the orgs an OrgTryWrite transaction holds (every org asked for on SQLite).
type HeldOrgs = pgdialect.Held

// OrgTryWrite is OrgWrite that never waits for an org's key: the transaction holds only the orgs
// whose keys were free (held, filled in by BeginTx), and its later locks give up within 100 ms.
func OrgTryWrite(ctx context.Context, orgs ...string) (context.Context, *HeldOrgs) {
	return pgdialect.OrgTryWrite(ctx, orgs...)
}

// OrgWriteWithin is OrgWrite whose locks each wait at most wait; one not granted fails WriteBusy.
func OrgWriteWithin(ctx context.Context, wait time.Duration, orgs ...string) context.Context {
	return pgdialect.OrgWriteWithin(ctx, wait, orgs...)
}

// KeyWrite scopes a transaction to one key of its own, without the install gate (pgdialect.KeyWrite).
func KeyWrite(ctx context.Context, key string) context.Context { return pgdialect.KeyWrite(ctx, key) }

// AtomicWrite marks a standalone statement that needs no advisory fence.
func AtomicWrite(ctx context.Context) context.Context { return pgdialect.AtomicWrite(ctx) }

// WriteBusy reports a write that timed out waiting for a lock or its deadline: retryable.
func WriteBusy(err error) bool { return pgdialect.Busy(err) }

// CommitRefused reports a failed Commit that certainly stored nothing: the transaction was over
// already, or the database refused it. Any other error leaves the result unknown.
func CommitRefused(err error) bool {
	if errors.Is(err, sql.ErrTxDone) || pgdialect.CommitRefused(err) {
		return true
	}
	// The driver rolls a refused COMMIT back. Not I/O errors: the commit may be on disk.
	var lite *sqlite.Error
	if !errors.As(err, &lite) {
		return false
	}
	switch lite.Code() & 0xff {
	case sqlite3.SQLITE_BUSY, sqlite3.SQLITE_FULL, sqlite3.SQLITE_CONSTRAINT:
		return true
	}
	return false
}

// IsPostgres reports whether db is a PostgreSQL store's handle, for code that holds only the
// *sql.DB and must skip a SQLite-only mechanism.
func IsPostgres(db interface{ Driver() driver.Driver }) bool {
	_, ok := db.Driver().(pgdialect.Driver)
	return ok
}

// OpenPostgres opens the PostgreSQL database at dsn and brings its schema up to date. Errors
// name only the host and database: the DSN carries a password.
func OpenPostgres(dsn string) (*Store, error) { return openPostgres(dsn, "", true) }

// OpenPostgresCurrent never creates or migrates a schema. Maintenance commands require the
// exact release that owns the restored database and operate only on that existing target.
func OpenPostgresCurrent(ctx context.Context, dsn string) (*Store, error) {
	s, err := openPostgresContext(ctx, dsn, "", false)
	if err != nil {
		return nil, err
	}
	latest, err := migrationCount()
	var applied int
	if err == nil {
		err = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&applied)
	}
	if err == nil && applied < latest {
		err = ErrSchemaOlder
	}
	if err == nil && applied > latest {
		err = ErrSchemaNewer
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func openPostgres(dsn, searchPath string, migrate bool) (*Store, error) {
	return openPostgresContext(context.Background(), dsn, searchPath, migrate)
}

// replicaBinding is a multi-mode start: its mode and staff org, and the cells it serves.
type replicaBinding struct {
	Tenancy
	cells []string
}

// OpenPostgresReplica migrates and binds a new multi-tenant database, recording cells[0] as the
// staff org's cell, or verifies its immutable binding (Tenancy.Binds).
func OpenPostgresReplica(ctx context.Context, dsn string, tenancy Tenancy, cells []string) (*Store, error) {
	if !tenancy.Multi() || tenancy.StaffOrg == "" || tenancy.StaffOrg == DefaultOrgID || len(cells) == 0 {
		return nil, errors.New("replicas: invalid PostgreSQL tenancy binding")
	}
	tenancy.Region = cells[0]
	return openPostgresBound(ctx, dsn, "", true, &replicaBinding{tenancy, cells})
}

func openPostgresContext(ctx context.Context, dsn, searchPath string, migrate bool) (*Store, error) {
	return openPostgresBound(ctx, dsn, searchPath, migrate, nil)
}

func openPostgresBound(ctx context.Context, dsn, searchPath string, migrate bool, tenancy *replicaBinding) (*Store, error) {
	pool, err := postgresPoolFromEnv()
	if err != nil {
		return nil, err
	}
	where := pgdialect.Describe(dsn)
	if searchPath != "" {
		dsn = withParam(dsn, "search_path", searchPath, true)
	}
	if tenancy != nil { // a serving replica; commands, restores and single mode run as long as they need
		dsn = withParam(dsn, "statement_timeout", replicaStatementLimit, false)
	}
	c, err := pgdialect.NewConnector(dsn, false)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(c)
	db.SetMaxOpenConns(pool.maxOpen)
	db.SetMaxIdleConns(pool.maxIdle)
	db.SetConnMaxLifetime(pool.lifetime)
	db.SetConnMaxIdleTime(pool.idleTime)
	if err = pingUntilReachable(ctx, db.PingContext, postgresDialWait, 500*time.Millisecond); err != nil {
		db.Close()
		return nil, fmt.Errorf("connecting to PostgreSQL at %s: %w", where, err)
	}
	s := &Store{db: db, pg: true}
	if pool.configured {
		s.requestSlots = pool.maxOpen - postgresReservedConnections
	}
	_, s.migrationKey = pgdialect.LockKeys(searchPath)
	if migrate {
		err = s.migratePostgres(ctx, tenancy)
		if err == nil {
			if tenancy == nil {
				err = s.ensureOrgs()
			} else {
				var bound Tenancy
				bound, err = s.ensureReplicaTenancy(ctx, *tenancy)
				if err == nil {
					registerBoundTenancy(db, bound)
				}
			}
		}
	} else {
		var ok bool
		if err = db.QueryRowContext(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&ok); err == nil && !ok {
			err = errors.New("not initialized")
		}
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("PostgreSQL at %s: %w", where, err)
	}
	return s, nil
}

// migratePostgres applies the postgres/ files above the recorded version, under a session
// advisory lock on one pinned connection, so replicas starting together migrate once and a
// holder that dies releases the lock with its connection. Existing databases have their
// tenancy binding checked before any pending migrations run.
func (s *Store) migratePostgres(ctx context.Context, tenancy *replicaBinding) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Another replica's migration and this one may each take longer than a request's limits allow, so
	// this session has none while it waits, and the migration only that for a lock. It isn't used again.
	defer conn.Raw(func(any) error { return driver.ErrBadConn })
	var lockLimit string
	if err = conn.QueryRowContext(ctx, `SELECT current_setting('lock_timeout')`).Scan(&lockLimit); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `SELECT set_config('lock_timeout','0',false), set_config('statement_timeout','0',false)`); err != nil {
		return err
	}
	if _, err = conn.ExecContext(ctx, `SELECT pg_advisory_lock(?)`, s.migrationKey); err != nil {
		return err
	}
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(?)`, s.migrationKey)
	if _, err = conn.ExecContext(ctx, `SELECT set_config('lock_timeout',?,false)`, lockLimit); err != nil {
		return err
	}
	if tenancy != nil {
		if err = verifyExistingReplicaTarget(ctx, conn, *tenancy); err != nil {
			return err
		}
	} else {
		if err = verifyExistingSingleTarget(ctx, conn); err != nil {
			return err
		}
	}
	var applied int
	var exists bool
	if err = conn.QueryRowContext(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil {
		return err
	}
	if exists {
		if err = conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&applied); err != nil {
			return err
		}
	}
	files, err := postgresFS.ReadDir("postgres")
	if err != nil {
		return err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
	latest, err := migrationCount()
	if err != nil {
		return err
	}
	if applied > latest {
		return fmt.Errorf("%w: database schema %d, this release knows %d", ErrSchemaNewer, applied, latest)
	}
	if applied > 0 && applied < 52 {
		if err = readKeyResets(ctx, conn); err != nil {
			return err
		}
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, f := range files {
		var v int
		if _, err = fmt.Sscanf(f.Name(), "%04d_", &v); err != nil {
			return err
		}
		if v <= applied {
			continue
		}
		b, err := postgresFS.ReadFile("postgres/" + f.Name())
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, string(b)); err != nil {
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations(version,applied_at) VALUES(?,?)`, v, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		applied = v
	}
	if applied != latest {
		return fmt.Errorf("the PostgreSQL schema stops at %d; SQLite migrations reach %d", applied, latest)
	}
	return tx.Commit()
}

// readKeyResets runs the first statement of migration 0052, which reads all audit records into a
// table of this session, without the writer gate that the migration's transaction holds.
func readKeyResets(ctx context.Context, conn *sql.Conn) error {
	file, err := postgresFS.ReadFile("postgres/0052_key_resets.sql")
	if err != nil {
		return err
	}
	first, _, _ := strings.Cut(string(file), ";\n")
	if _, err = conn.ExecContext(AtomicWrite(ctx), first); err != nil {
		return fmt.Errorf("0052_key_resets.sql: %w", err)
	}
	return nil
}

func migrationCount() (int, error) {
	rows, err := migrationFS.ReadDir("migrations")
	return len(rows), err
}

// replicaStatementLimit ends a statement of a serving replica; the operator's own value in the URL wins.
const replicaStatementLimit = "60s"

func withParam(dsn, name, value string, replace bool) string {
	u, err := url.Parse(dsn)
	if err != nil {
		return dsn // NewConnector reports it
	}
	q := u.Query()
	if q.Has(name) && !replace {
		return dsn
	}
	q.Set(name, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// Tests run every store on PostgreSQL when KYNOTES_TEST_DATABASE_URL is set: Open(path) opens
// a schema named after path, so two Opens of one path share it as two handles share a file,
// and tests stay isolated. The database must be UTF8 with the C locale, as CI's is.
func testDatabaseURL() string {
	if !testing.Testing() {
		return ""
	}
	return os.Getenv("KYNOTES_TEST_DATABASE_URL")
}

// OnPostgresTest reports whether this test binary runs its stores on PostgreSQL.
func OnPostgresTest() bool { return testDatabaseURL() != "" }

// SkipOnPostgres skips a test about SQLite itself when the suite runs on PostgreSQL.
func SkipOnPostgres(t testing.TB, reason string) {
	t.Helper()
	if OnPostgresTest() {
		t.Skip("SQLite only: " + reason)
	}
}

// Drop the schemas of finished tests (their directory is gone), once per test binary.
var testSetup = sync.OnceValue(func() error {
	db, err := sql.Open("kynotespg", testDatabaseURL())
	if err != nil {
		return err
	}
	defer db.Close()
	rows, err := db.Query(`SELECT nspname, COALESCE(obj_description(oid,'pg_namespace'),'') FROM pg_namespace WHERE nspname LIKE 'kn\_%'`)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var name, note string
		if err := rows.Scan(&name, &note); err != nil {
			rows.Close()
			return err
		}
		if dir, ok := strings.CutPrefix(note, "path:"); ok {
			if _, err := os.Stat(filepath.Dir(dir)); os.IsNotExist(err) {
				stale = append(stale, name)
			}
		}
	}
	rows.Close()
	for _, name := range stale {
		if _, err := db.Exec(`DROP SCHEMA IF EXISTS "` + name + `" CASCADE`); err != nil {
			return err
		}
	}
	return nil
})

func testSchema(path string) (schema, note string, err error) {
	if path == "" || strings.HasPrefix(path, ":memory:") {
		var b [8]byte
		_, _ = rand.Read(b[:])
		return "kn_mem_" + hex.EncodeToString(b[:]), "memory:", nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return "kn_" + hex.EncodeToString(sum[:12]), "path:" + abs, nil
}

func openTestPostgres(path string, migrate bool) (*Store, error) {
	dsn := testDatabaseURL()
	if err := testSetup(); err != nil {
		return nil, fmt.Errorf("preparing the test database: %w", err)
	}
	schema, note, err := testSchema(path)
	if err != nil {
		return nil, err
	}
	if migrate {
		db, err := sql.Open("kynotespg", dsn)
		if err != nil {
			return nil, err
		}
		_, err = db.Exec(`CREATE SCHEMA IF NOT EXISTS "` + schema + `"; COMMENT ON SCHEMA "` + schema + `" IS '` + strings.ReplaceAll(note, "'", "''") + `'`)
		db.Close()
		if err != nil {
			return nil, err
		}
	}
	s, err := openPostgres(dsn, schema, migrate)
	if err == nil {
		s.path = path
	}
	return s, err
}
