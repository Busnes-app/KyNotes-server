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

// ReserveBlobPublish atomically checks in one non-pinned PostgreSQL statement whether org serves
// and whether the digest session lock is free; if both hold, it inserts a durable
// replica_blob_publishes lease before releasing the xact advisory lock so no concurrent orphan or
// GC deletion can run against (org, digest). It also tells whether (org, digest) has a blobs row
// already: then the caller checks the stored object instead of assuming a new one.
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
			WHERE gate.serves=1 AND gate.locked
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

// An upload's requests take turns by a row in replica_blob_publishes too, under "upload/<id>" instead of a
// digest: no connection is pinned and no request slot held while one of them talks to storage. The
// holder stops its storage calls after UploadTurnWork; after a crash the row ends by itself.
const (
	UploadTurnWork = 5 * time.Minute
	uploadTurnTTL  = UploadTurnWork + time.Minute
)

// uploadTurnLive is whether a request has the turn of upload id (an SQL expression) of org.
func uploadTurnLive(org, id string) string {
	return `EXISTS(SELECT 1 FROM replica_blob_publishes p WHERE p.org_id=` + org + ` AND p.digest='upload/'||` + id + ` AND p.expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint)`
}

// ErrUploadTurnLost is a turn that ran out: another request may have the upload now.
var ErrUploadTurnLost = errors.New("upload turn lost")

type UploadTurn struct {
	org, id, lease string
	key            int64 // UploadLockName: the sweep, and a replica of an earlier version, hold it while they work
}

// TakeUploadTurn gives the caller upload id for itself, or answers nil while somebody else has it.
func TakeUploadTurn(ctx context.Context, db *sql.DB, org, id string) (*UploadTurn, error) {
	schema, err := schemaForDB(ctx, db)
	if err != nil {
		return nil, err
	}
	t := &UploadTurn{org: org, id: id, lease: rand.Text(), key: sessionKey(schema, UploadLockName(org, id))}
	tx, err := db.BeginTx(KeyWrite(ctx, UploadLockName(org, id)), nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	// Turns begin one at a time (KeyWrite), so what this reads stays true. Whoever finds the turn taken leaves
	// its lock alone: held for a moment only, it would still refuse the holder's commit (Hold).
	var taken, free bool
	if err := tx.QueryRowContext(ctx, `SELECT `+uploadTurnLive("?1", "?2::text"), org, id).Scan(&taken); err != nil || taken {
		return nil, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(?)`, t.key).Scan(&free); err != nil || !free {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO replica_blob_publishes(org_id,digest,lease_id,expires_at) VALUES(?,?,?,floor(extract(epoch FROM clock_timestamp()))::bigint+?)`, org, "upload/"+id, t.lease, int64(uploadTurnTTL/time.Second)); err != nil {
		return nil, err
	}
	return t, tx.Commit()
}

// Hold makes sure, until tx ends, that the turn is still the caller's. It never waits.
func (t *UploadTurn) Hold(ctx context.Context, tx *sql.Tx) error {
	var ok bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(?)`, t.key).Scan(&ok); err != nil {
		return err
	}
	if ok {
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM replica_blob_publishes WHERE org_id=? AND digest=? AND lease_id=? AND expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint)`, t.org, "upload/"+t.id, t.lease).Scan(&ok); err != nil {
			return err
		}
	}
	if !ok {
		return ErrUploadTurnLost
	}
	return nil
}

func (t *UploadTurn) Release(ctx context.Context, db *sql.DB) error {
	return ReleaseBlobPublish(ctx, db, t.org, "upload/"+t.id, t.lease)
}

// SessionLock pins a PostgreSQL connection for the lock's whole lifetime: for workers, never for a request. It never holds N3's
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
	return &SessionLease{Context: owned, conn: conn, Release: release}, true, nil
}

// SessionLease keeps its holder's reads and short write transaction on the lock's connection.
// The writer lock is inside the lease. Never acquire a lease from a write transaction.
type SessionLease struct {
	Context context.Context
	conn    *sql.Conn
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

// Ping is used by the elected worker only; other leases use this connection for their SQL.
func (l *SessionLease) Ping(ctx context.Context) error { return l.conn.PingContext(ctx) }

func sessionKey(schema, name string) int64 {
	hash := sha256.Sum256([]byte("kynotes/session/" + schema + "/" + name))
	return int64(binary.BigEndian.Uint64(hash[:8]))
}
