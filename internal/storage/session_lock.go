package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
)

// dbSchemaCache caches PostgreSQL's current_schema() per *sql.DB handle. Each pool fixes its
// search_path at connect time and never executes SET search_path, so caching avoids an extra
// SELECT current_schema() round-trip on every advisory lock and blob write probe.
var dbSchemaCache sync.Map // *sql.DB -> string

func clearCachedSchema(db *sql.DB) {
	if db != nil {
		dbSchemaCache.Delete(db)
	}
}

func schemaForConn(ctx context.Context, db *sql.DB, conn *sql.Conn) (string, error) {
	if db != nil {
		if v, ok := dbSchemaCache.Load(db); ok {
			return v.(string), nil
		}
	}
	var schema string
	if err := conn.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return "", err
	}
	if db != nil && schema != "" {
		dbSchemaCache.Store(db, schema)
	}
	return schema, nil
}

func schemaForDB(ctx context.Context, db *sql.DB) (string, error) {
	if v, ok := dbSchemaCache.Load(db); ok {
		return v.(string), nil
	}
	var schema string
	if err := db.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return "", err
	}
	if schema != "" {
		dbSchemaCache.Store(db, schema)
	}
	return schema, nil
}

const (
	// BlobPublishClaimWindow is the maximum time an unlocked fast-path publish may take between
	// ReserveBlobPublish and claimBlob commit.
	BlobPublishClaimWindow = 30 * time.Minute
	// BlobPublishSafetyMargin is the non-overlapping deadband after BlobPublishClaimWindow during
	// which claimBlob refuses to commit while orphan GC still respects the lease row.
	BlobPublishSafetyMargin = 15 * time.Minute
	// BlobPublishLeaseTTL is the durable lifetime of a replica_blob_publishes row.
	BlobPublishLeaseTTL = BlobPublishClaimWindow + BlobPublishSafetyMargin
)

// Compile-time guard: a crashed publish lease must expire strictly before OrphanAge - MaxProviderSkew.
const _ uint = uint(OrphanAge - blobstore.MaxProviderSkew - BlobPublishLeaseTTL - time.Minute)

// ErrBlobPublishLeaseExpired is returned when an unlocked fast-path claim cannot consume its
// live durable publish lease inside the claim transaction.
var ErrBlobPublishLeaseExpired = errors.New("object publish lease expired")

// ReserveBlobPublish atomically checks in one non-pinned PostgreSQL statement whether org serves,
// whether (org, digest) already has a blobs row, and whether the digest session lock is free; if
// all three hold, it inserts a durable replica_blob_publishes lease before releasing the xact
// advisory lock so no concurrent orphan or GC deletion can run against (org, digest).
func ReserveBlobPublish(ctx context.Context, db *sql.DB, org, digest string, ttl time.Duration) (leaseID string, serves, existsInDB, lockFree bool, err error) {
	schema, err := schemaForDB(ctx, db)
	if err != nil {
		return "", false, false, false, err
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false, false, false, err
	}
	candidate := hex.EncodeToString(raw[:])
	ttlSec := int64(ttl / time.Second)
	if ttlSec < 1 {
		ttlSec = 1
	}
	key := sessionKey(schema, BlobLockName(org, digest))
	var inserted bool
	err = db.QueryRowContext(AtomicWrite(ctx),
		`WITH gate AS MATERIALIZED (
			SELECT
				(SELECT count(*) FROM orgs o WHERE o.id=?1 AND `+OrgServes("o.id")+`) AS serves,
				EXISTS(SELECT 1 FROM blobs WHERE org_id=?1 AND digest=?2) AS exists_in_db,
				pg_try_advisory_xact_lock(?3) AS locked
		),
		ins AS (
			INSERT INTO replica_blob_publishes(org_id,digest,lease_id,expires_at)
			SELECT ?1,?2,?4,floor(extract(epoch FROM clock_timestamp()))::bigint+?5
			FROM gate
			WHERE gate.serves=1 AND NOT gate.exists_in_db AND gate.locked
			RETURNING 1
		)
		SELECT gate.serves=1, gate.exists_in_db, gate.locked, EXISTS(SELECT 1 FROM ins)
		FROM gate`,
		org, digest, key, candidate, ttlSec,
	).Scan(&serves, &existsInDB, &lockFree, &inserted)
	if err != nil {
		return "", false, false, false, err
	}
	if inserted {
		leaseID = candidate
	}
	return leaseID, serves, existsInDB, lockFree, nil
}

// ConsumeBlobPublish removes a durable publish lease inside the claim transaction so the handoff
// from replica_blob_publishes to blobs is atomic under the per-org write lock. When requireValid
// is true (unlocked fast path), the lease must still have at least BlobPublishSafetyMargin left.
func ConsumeBlobPublish(ctx context.Context, tx *sql.Tx, org, digest, leaseID string, requireValid bool) error {
	if leaseID == "" {
		if requireValid {
			return ErrBlobPublishLeaseExpired
		}
		return nil
	}
	if !requireValid {
		_, err := tx.ExecContext(ctx, `DELETE FROM replica_blob_publishes WHERE org_id=? AND digest=? AND lease_id=?`, org, digest, leaseID)
		return err
	}
	marginSec := int64(BlobPublishSafetyMargin / time.Second)
	res, err := tx.ExecContext(ctx,
		`DELETE FROM replica_blob_publishes WHERE org_id=? AND digest=? AND lease_id=? AND expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint+?`,
		org, digest, leaseID, marginSec,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrBlobPublishLeaseExpired
	}
	return nil
}

// ReleaseBlobPublish removes an uncommitted publish lease on abort or rollback so any refused
// remote write can be swept once OrphanAge elapses.
func ReleaseBlobPublish(ctx context.Context, db *sql.DB, org, digest, leaseID string) error {
	if leaseID == "" {
		return nil
	}
	_, err := db.ExecContext(AtomicWrite(ctx), `DELETE FROM replica_blob_publishes WHERE org_id=? AND digest=? AND lease_id=?`, org, digest, leaseID)
	return err
}

// SessionLock pins a PostgreSQL connection for the lock's whole lifetime. It never holds N3's
// write transaction while a worker or storage operation waits on the network. The owner context
// follows the caller; the elected worker probes its otherwise idle connection.
// Session pooling is required.
func SessionLock(parent context.Context, db *sql.DB, name string, wait bool) (*SessionLease, bool, error) {
	conn, err := db.Conn(parent)
	if err != nil {
		return nil, false, err
	}
	schema, err := schemaForConn(parent, db, conn)
	if err != nil {
		conn.Close()
		return nil, false, err
	}
	key := sessionKey(schema, name)
	acquired := true
	if wait {
		_, err = conn.ExecContext(parent, `SELECT pg_advisory_lock(?)`, key)
	} else {
		err = conn.QueryRowContext(parent, `SELECT pg_try_advisory_lock(?)`, key).Scan(&acquired)
	}
	if err != nil || !acquired {
		if err != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		conn.Close()
		return nil, false, err
	}
	owned, cancel := context.WithCancel(parent)
	release := sync.OnceFunc(func() {
		cancel()
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		var unlocked bool
		err := conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock(?)`, key).Scan(&unlocked)
		if err != nil || !unlocked {
			// Never return a possibly locked session to the pool, where a new owner could re-enter it.
			_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		}
		_ = conn.Close()
	})
	if owned.Err() != nil {
		release()
		return nil, false, errors.New("session lock cancelled during admission")
	}
	return &SessionLease{Context: owned, conn: conn, schema: schema, Release: release}, true, nil
}

// SessionLease keeps the request's reads and short write transaction on the lock's connection.
// The writer lock is inside the lease. Never acquire a lease from a write transaction.
type SessionLease struct {
	Context context.Context
	conn    *sql.Conn
	schema  string
	Release func()
}

func (l *SessionLease) QueryRow(q string, args ...any) *sql.Row {
	return l.conn.QueryRowContext(l.Context, q, args...)
}
func (l *SessionLease) Query(q string, args ...any) (*sql.Rows, error) {
	return l.conn.QueryContext(l.Context, q, args...)
}
func (l *SessionLease) Exec(q string, args ...any) (sql.Result, error) {
	return l.conn.ExecContext(l.Context, q, args...)
}
func (l *SessionLease) ExecOrg(org, q string, args ...any) (sql.Result, error) {
	return l.conn.ExecContext(OrgWrite(l.Context, org), q, args...)
}
func (l *SessionLease) Begin(orgs ...string) (*sql.Tx, error) {
	return l.conn.BeginTx(OrgWrite(l.Context, orgs...), nil)
}

// Ping is used by the elected worker only; request leases use this connection for their SQL.
func (l *SessionLease) Ping(ctx context.Context) error { return l.conn.PingContext(ctx) }

func sessionKey(schema, name string) int64 {
	hash := sha256.Sum256([]byte("kynotes/session/" + schema + "/" + name))
	return int64(binary.BigEndian.Uint64(hash[:8]))
}

// Lock takes an additional session lock on the existing connection, so an upload can
// hold its part lock and digest claim lock even with a one-connection pool. Release the
// additional lock before releasing this lease. Network I/O remains outside N3.
func (l *SessionLease) Lock(name string) (func(), error) {
	schema := l.schema
	if schema == "" {
		if err := l.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
			return nil, err
		}
		l.schema = schema
	}
	key := sessionKey(schema, name)
	if _, err := l.Exec(`SELECT pg_advisory_lock(?)`, key); err != nil {
		_ = l.conn.Raw(func(any) error { return driver.ErrBadConn })
		return nil, err
	}
	return sync.OnceFunc(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var unlocked bool
		err := l.conn.QueryRowContext(ctx, `SELECT pg_advisory_unlock(?)`, key).Scan(&unlocked)
		if err != nil || !unlocked {
			_ = l.conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}), nil
}
