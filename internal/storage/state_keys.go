package storage

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
)

// stateKeys are the secret keys of the hashes that name a rate limit or a lockout, one per UTC day of the
// database's clock and shared by all replicas (replica_hash_keys). A row is written under today's key and
// found under yesterday's too, and each write moves it to today's: a limit or lock that lasts less than a
// day outlives the change of key. SweepSharedState deletes a key after its second day, and then nobody
// can tell what its hashes stood for.
//
// ponytail: the table is empty after a crash or failover of PostgreSQL, so locks from before it no longer
// count (the longest is an hour). To keep them, hold the keys in a store outside the database.
type stateKeys struct {
	day             int64
	today, previous []byte
}

type stateDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// readStateKeys reads the keys at the moment of the call. A transaction that waits for its turn calls it
// after the wait, so that it finds what the one before it wrote.
func readStateKeys(ctx context.Context, db stateDB) (k stateKeys, err error) {
	err = db.QueryRowContext(ctx, `SELECT n.day,t.key,p.key FROM (SELECT floor(extract(epoch FROM clock_timestamp())/86400)::bigint AS day) n
 LEFT JOIN replica_hash_keys t ON t.day=n.day LEFT JOIN replica_hash_keys p ON p.day=n.day-1`).Scan(&k.day, &k.today, &k.previous)
	return k, err
}

// currentStateKeys is readStateKeys for a caller that writes: it makes today's key when there is none.
func currentStateKeys(ctx context.Context, db stateDB) (stateKeys, error) {
	for range 3 { // twice is enough, unless the day ends in between
		k, err := readStateKeys(ctx, db)
		if err != nil || k.today != nil {
			return k, err
		}
		if err := makeStateKey(ctx, db, k.day); err != nil {
			return k, err
		}
	}
	return stateKeys{}, errors.New("no key for today's hashes")
}

func makeStateKey(ctx context.Context, db stateDB, day int64) error {
	key := make([]byte, sha256.Size)
	_, _ = rand.Read(key) // never fails
	_, err := db.ExecContext(AtomicWrite(ctx), `INSERT INTO replica_hash_keys(day,key) VALUES(?,?) ON CONFLICT(day) DO NOTHING`, day, key)
	return err
}

// stateNames are the names a row can have: the one it is written under, and the older ones it is found
// under. A missing key gives "", which names no row.
type stateNames struct{ today, previous, unkeyed string }

func (k stateKeys) names(s string) stateNames {
	name := func(key []byte) string {
		if key == nil {
			return ""
		}
		h := hmac.New(sha256.New, key)
		h.Write([]byte(s))
		return hex.EncodeToString(h.Sum(nil))
	}
	// ponytail: unkeyed is what releases before migration 0051 wrote. Remove it one release later.
	return stateNames{name(k.today), name(k.previous), StateHash(s)}
}
