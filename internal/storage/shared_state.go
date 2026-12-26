package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"math"
	"time"
)

// SharedMode selects the recorded multi-mode contract, never a request or a process-global flag.
// SQLite and single mode retain their existing memory-only security state.
func SharedMode(db *sql.DB) (bool, error) {
	if db == nil || !IsPostgres(db) {
		return false, nil
	}
	if t, ok := cachedTenancy(db); ok {
		return t.Multi(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var mode string
	err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(value),'single') FROM server_settings WHERE key='tenancy_mode'`).Scan(&mode)
	return mode == "multi", err
}

// StateHash names what is random or no secret: a pending login's state, a device, the settings. Anything
// with a client address in it is named by stateKeys.
func StateHash(key string) string { h := sha256.Sum256([]byte(key)); return hex.EncodeToString(h[:]) }

// AllowRate is KyIdentity's GCRA spend, with PostgreSQL time rather than a replica's clock.
// A refused conflict changes no row. Hashing keys also keeps NUL-separated identities out of TEXT.
// What was spent under an older name of the key counts on in the row made under today's.
func AllowRate(ctx context.Context, db stateDB, namespace, key string, burst int, rate float64) (bool, error) {
	if burst <= 0 || rate <= 0 {
		return true, nil
	}
	interval := int64(math.Max(1, math.Min(1e15, 1e6/rate)))
	tolerance := int64(math.Min(1e18, float64(burst-1)*float64(interval)))
	keys, err := currentStateKeys(ctx, db)
	if err != nil {
		return false, err
	}
	// The statement spends only on the day of its key: one that starts after midnight with yesterday's
	// name changes nothing and is done again with today's.
	// ponytail: a spend still running at midnight can be missed by one that starts then, which lets one
	// request more through. Take a lock per key to close that.
	for {
		name := keys.names(namespace + "\x00" + key)
		dayEnd := (keys.day + 1) * 86400 * 1_000_000
		res, err := db.ExecContext(AtomicWrite(ctx), `WITH tick AS (SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint AS n),
 older AS (SELECT COALESCE(MAX(tat_us),0) AS tat FROM replica_rates WHERE key_hash IN (?,?))
 INSERT INTO replica_rates(key_hash,tat_us) SELECT ?,GREATEST(n,tat)+? FROM tick,older WHERE tat-n<=? AND n<?
 ON CONFLICT(key_hash) DO UPDATE SET tat_us=GREATEST(replica_rates.tat_us,(SELECT n FROM tick))+?
 WHERE replica_rates.tat_us-(SELECT n FROM tick)<=?`, name.previous, name.unkeyed, name.today, interval, tolerance, dayEnd, interval, tolerance)
		if err != nil {
			return false, err
		}
		if n, err := res.RowsAffected(); n == 1 || err != nil {
			return n == 1, err
		}
		now, err := currentStateKeys(ctx, db)
		if err != nil || now.day == keys.day {
			return false, err
		}
		keys = now
	}
}

// ReserveLockout atomically reserves a password/device attempt before verification. N3 keeps
// pruning, cap admission and the increment in one transaction. Live locks are never evicted.
func ReserveLockout(ctx context.Context, db *sql.DB, namespace, key string, limit, cap int, cooldown time.Duration) (string, bool, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	var now int64
	if err := tx.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&now); err != nil {
		return "", false, err
	}
	keys, err := currentStateKeys(ctx, tx)
	if err != nil {
		return "", false, err
	}
	name := keys.names(key)
	var failures, until int64
	var generation string
	// FOR UPDATE: a right password takes no turn at the gate, and a count read beside its delete would come back.
	err = tx.QueryRowContext(ctx, `SELECT failures,locked_until,generation FROM replica_lockouts WHERE namespace=? AND key_hash IN (?,?,?) ORDER BY locked_until DESC,failures DESC LIMIT 1 FOR UPDATE`, namespace, name.today, name.previous, name.unkeyed).Scan(&failures, &until, &generation)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}
	exists := err == nil
	if until > now {
		return "", false, nil
	}
	if !exists || until != 0 {
		failures = 0
		generation = rand.Text()
	}
	if !exists {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM replica_lockouts WHERE namespace=?`, namespace).Scan(&count); err != nil {
			return "", false, err
		}
		if count >= cap {
			if _, err := tx.ExecContext(ctx, `DELETE FROM replica_lockouts WHERE namespace=? AND locked_until<=?`, namespace, now); err != nil {
				return "", false, err
			}
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM replica_lockouts WHERE namespace=?`, namespace).Scan(&count); err != nil {
				return "", false, err
			}
			if count >= cap {
				return "", false, nil
			}
		}
	}
	failures++
	until = 0
	if failures >= int64(limit) {
		until = now + int64(cooldown/time.Second)
	}
	if err := writeLockout(ctx, tx, keys, namespace, name, failures, until, generation); err != nil {
		return "", false, err
	}
	return generation, true, tx.Commit()
}

// writeLockout stores a count or lock under today's name and removes the row it had under an older one.
// The old row is renamed first: a ReleaseLockout that waits for it follows it to its new name.
func writeLockout(ctx context.Context, tx *sql.Tx, keys stateKeys, namespace string, name stateNames, failures, until int64, generation string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE replica_lockouts SET key_hash=? WHERE namespace=? AND key_hash=(SELECT key_hash FROM replica_lockouts WHERE namespace=? AND key_hash IN (?,?) ORDER BY locked_until DESC,failures DESC LIMIT 1) AND NOT EXISTS(SELECT 1 FROM replica_lockouts WHERE namespace=? AND key_hash=?)`, name.today, namespace, namespace, name.previous, name.unkeyed, namespace, name.today); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM replica_lockouts WHERE namespace=? AND key_hash IN (?,?)`, namespace, name.previous, name.unkeyed); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO replica_lockouts(namespace,key_hash,failures,locked_until,generation,key_day) VALUES(?,?,?,?,?,?) ON CONFLICT(namespace,key_hash) DO UPDATE SET failures=excluded.failures,locked_until=excluded.locked_until,generation=excluded.generation,key_day=excluded.key_day`, namespace, name.today, failures, until, generation, keys.day)
	return err
}

// DeviceCount is where the wrong secrets of one device from one address are counted. An org's devices share
// PerOrg places and one device has PerDevice of them, so neither an org nor a single device can use up
// the places by which another's guesses are counted: a device has devicePlacesInAnyCase even when the
// org's are taken.
type DeviceCount struct {
	Org, Device, Address string
	PerOrg, PerDevice    int
}

const devicePlacesInAnyCase = 2

func (c DeviceCount) namespace() string { return "device/" + c.Org }

// device is what the names of all the device's rows begin with, whatever the day: no address is in it.
func (c DeviceCount) device() string { return StateHash(c.Device)[:16] }
func (c DeviceCount) names(keys stateKeys) stateNames {
	n := keys.names(c.Device + "\x00" + c.Address)
	for _, s := range []*string{&n.today, &n.previous, &n.unkeyed} {
		if *s != "" {
			*s = c.device() + (*s)[:48]
		}
	}
	return n
}

// turn is the key of the lock at which the attempts of c take their turn. It is the same on both sides of
// a change of key, and stored nowhere.
func (c DeviceCount) turn() string {
	return "lockout/" + c.namespace() + "/" + c.Device + "\x00" + c.Address
}

// CountAttempt judges an attempt whose secret the caller has already compared, and says whether it is
// accepted: right, and fewer than limit wrong ones came before it. The attempts of one key take their turn
// at its lock on every replica, right and wrong alike and before the count is read, so a burst gets no
// more guesses than the same attempts one by one. A right one writes nothing unless failures are
// recorded; none waits for another key or for anybody's save.
func CountAttempt(ctx context.Context, db *sql.DB, of DeviceCount, limit int, cooldown time.Duration, right bool) (bool, error) {
	namespace := of.namespace()
	tx, err := db.BeginTx(KeyWrite(ctx, of.turn()), nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	keys, err := readStateKeys(ctx, tx)
	if err != nil {
		return false, err
	}
	name := of.names(keys)
	var now, failures, until int64
	var known, full, deviceFull bool
	if err := tx.QueryRowContext(ctx, `SELECT t.n,l.key_hash IS NOT NULL,COALESCE(l.failures,0),COALESCE(l.locked_until,0) FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS n) t LEFT JOIN replica_lockouts l ON l.namespace=? AND l.key_hash IN (?,?,?) ORDER BY l.locked_until DESC,l.failures DESC LIMIT 1`, namespace, name.today, name.previous, name.unkeyed).Scan(&now, &known, &failures, &until); err != nil {
		return false, err
	}
	switch {
	case until > now:
		return false, nil
	case right && !known:
		return true, nil
	case right:
		if _, err := tx.ExecContext(ctx, `DELETE FROM replica_lockouts WHERE namespace=? AND key_hash IN (?,?,?)`, namespace, name.today, name.previous, name.unkeyed); err != nil {
			return false, err
		}
		return true, tx.Commit()
	case until != 0:
		failures = 0
	}
	if !known {
		// Both limits are soft: keys that race for the last places may overshoot them by their number.
		if err := tx.QueryRowContext(ctx, `SELECT count(*)>=? AND count(*) FILTER (WHERE left(key_hash,16)=?)>=?,count(*) FILTER (WHERE left(key_hash,16)=?)>=? FROM replica_lockouts WHERE namespace=?`, of.PerOrg, of.device(), devicePlacesInAnyCase, of.device(), of.PerDevice, namespace).Scan(&full, &deviceFull); err != nil {
			return false, err
		}
		if full || deviceFull {
			// Ended locks go first; without any, the one running count with the fewest failures. Never a live
			// lock, and only the device's own when just its places are taken. SKIP LOCKED: this transaction
			// waits for no other key.
			free := func(which string, args ...any) (int64, error) {
				res, err := tx.ExecContext(ctx, `DELETE FROM replica_lockouts WHERE (namespace,key_hash) IN (SELECT namespace,key_hash FROM replica_lockouts WHERE namespace=? AND (?=0 OR left(key_hash,16)=?) AND `+which+` FOR UPDATE SKIP LOCKED)`, append([]any{namespace, deviceFull, of.device()}, args...)...)
				if err != nil {
					return 0, err
				}
				return res.RowsAffected()
			}
			n, err := free(`locked_until>0 AND locked_until<=?`, now)
			if err == nil && n == 0 {
				n, err = free(`locked_until=0 ORDER BY failures LIMIT 1`)
			}
			if err != nil || n == 0 {
				return false, err
			}
		}
	}
	if keys.today == nil {
		if keys, err = currentStateKeys(ctx, tx); err != nil {
			return false, err
		}
		name = of.names(keys)
	}
	failures, until = failures+1, 0
	if failures >= int64(limit) {
		until = now + int64(cooldown/time.Second)
	}
	if err := writeLockout(ctx, tx, keys, namespace, name, failures, until, rand.Text()); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// DeviceLocked reports whether attempts are locked out now, without counting one.
func DeviceLocked(ctx context.Context, db *sql.DB, of DeviceCount) (bool, error) {
	keys, err := readStateKeys(ctx, db)
	if err != nil {
		return false, err
	}
	name := of.names(keys)
	var locked bool
	err = db.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM replica_lockouts WHERE namespace=? AND key_hash IN (?,?,?) AND locked_until > floor(extract(epoch FROM clock_timestamp()))::bigint)`,
		of.namespace(), name.today, name.previous, name.unkeyed,
	).Scan(&locked)
	return locked, err
}

// ReleaseLockout finds the row by the generation ReserveLockout gave, a random value that no change of key alters.
func ReleaseLockout(ctx context.Context, db *sql.DB, namespace, generation string, limit int, success bool) error {
	if success {
		// Atomic scope: a verified secret drops only its own generation's row. It frees cap room,
		// never takes it, so it needs no writer gate.
		_, err := db.ExecContext(AtomicWrite(ctx), `DELETE FROM replica_lockouts WHERE namespace=? AND generation=?`, namespace, generation)
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE replica_lockouts SET failures=failures-1,locked_until=CASE WHEN failures-1<? THEN 0 ELSE locked_until END WHERE namespace=? AND generation=?`, limit, namespace, generation); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM replica_lockouts WHERE namespace=? AND generation=? AND failures<=0`, namespace, generation); err != nil {
		return err
	}
	return tx.Commit()
}

const sharedStateSweepBatch = 1000

// SweepSharedState removes what is over: expired rows, the hash keys from before yesterday, and the
// counts that never became a lock and were last written under such a key, which nothing finds any more.
func SweepSharedState(ctx context.Context, db *sql.DB) error {
	atomicCtx := AtomicWrite(ctx)
	var nowUS, nowSec int64
	if IsPostgres(db) {
		if err := db.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint`).Scan(&nowUS); err != nil {
			return err
		}
		nowSec = nowUS / 1_000_000
		// Ahead of time, so that no request has to make a day's key.
		for _, at := range []int64{nowSec, nowSec + 3600} {
			if err := makeStateKey(ctx, db, at/86400); err != nil {
				return err
			}
		}
	} else {
		now := time.Now().UTC()
		nowUS = now.UnixMicro()
		nowSec = now.Unix()
	}
	type sweepStmt struct {
		q      string
		cutoff any
	}
	var stmts []sweepStmt
	if IsPostgres(db) {
		stmts = []sweepStmt{
			{q: `DELETE FROM replica_hash_keys WHERE day IN (SELECT day FROM replica_hash_keys WHERE day<?1 LIMIT ?2)`, cutoff: nowSec/86400 - 1},
			{
				q: `WITH doomed AS (
	SELECT state_hash FROM replica_logins
	WHERE expires_at<=?1
	LIMIT ?2
	FOR UPDATE SKIP LOCKED
)
DELETE FROM replica_logins l
USING doomed d
WHERE l.state_hash=d.state_hash AND l.expires_at<=?1`,
				cutoff: nowSec,
			},
			{
				q: `WITH doomed AS (
	SELECT key_hash FROM replica_rates
	WHERE tat_us<=?1
	LIMIT ?2
	FOR UPDATE SKIP LOCKED
)
DELETE FROM replica_rates r
USING doomed d
WHERE r.key_hash=d.key_hash AND r.tat_us<=?1`,
				cutoff: nowUS,
			},
			{
				q: `WITH doomed AS (
	SELECT user_id,container_id FROM replica_presence
	WHERE expires_at<=?1
	LIMIT ?2
	FOR UPDATE SKIP LOCKED
)
DELETE FROM replica_presence p
USING doomed d
WHERE p.user_id=d.user_id AND p.container_id=d.container_id AND p.expires_at<=?1`,
				cutoff: nowSec,
			},
			{
				q: `WITH doomed AS (
	SELECT namespace,key_hash FROM replica_lockouts
	WHERE locked_until<=?1 AND (locked_until>0 OR key_day<?1/86400-1)
	LIMIT ?2
	FOR UPDATE SKIP LOCKED
)
DELETE FROM replica_lockouts l
USING doomed d
WHERE l.namespace=d.namespace AND l.key_hash=d.key_hash AND l.locked_until<=?1 AND (l.locked_until>0 OR l.key_day<?1/86400-1)`,
				cutoff: nowSec,
			},
			{
				q: `WITH doomed AS (
	SELECT org_id,digest,lease_id FROM replica_blob_publishes
	WHERE expires_at<=?1
	LIMIT ?2
	FOR UPDATE SKIP LOCKED
)
DELETE FROM replica_blob_publishes p
USING doomed d
WHERE p.org_id=d.org_id AND p.digest=d.digest AND p.lease_id=d.lease_id AND p.expires_at<=?1`,
				cutoff: nowSec,
			},
		}
	} else {
		stmts = []sweepStmt{
			{
				q:      `DELETE FROM replica_logins WHERE state_hash IN (SELECT state_hash FROM replica_logins WHERE expires_at<=?1 LIMIT ?2) AND expires_at<=?1`,
				cutoff: nowSec,
			},
			{
				q:      `DELETE FROM replica_rates WHERE key_hash IN (SELECT key_hash FROM replica_rates WHERE tat_us<=?1 LIMIT ?2) AND tat_us<=?1`,
				cutoff: nowUS,
			},
			{
				q:      `DELETE FROM replica_presence WHERE (user_id,container_id) IN (SELECT user_id,container_id FROM replica_presence WHERE expires_at<=?1 LIMIT ?2) AND expires_at<=?1`,
				cutoff: nowSec,
			},
			{
				q:      `DELETE FROM replica_lockouts WHERE (namespace,key_hash) IN (SELECT namespace,key_hash FROM replica_lockouts WHERE locked_until>0 AND locked_until<=?1 LIMIT ?2) AND locked_until>0 AND locked_until<=?1`,
				cutoff: nowSec,
			},
		}
	}
	stmts = append(stmts, sweepStmt{
		q:      `DELETE FROM ended_devices WHERE secret_hash IN (SELECT secret_hash FROM ended_devices WHERE ended_on<?1 LIMIT ?2)`,
		cutoff: time.Unix(nowSec, 0).UTC().Add(-EndedDeviceKeep).Format(day),
	})
	for _, s := range stmts {
		for {
			res, err := db.ExecContext(atomicCtx, s.q, s.cutoff, sharedStateSweepBatch)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil || n < sharedStateSweepBatch {
				break
			}
		}
	}
	return nil
}

// LoginStateMax bounds the live pending SSO sign-ins replica_logins holds across the install,
// whatever the replica count. A pending sign-in lives 5 minutes (10 with a keyring).
const LoginStateMax = 20000

// ErrLoginStateFull refuses a pending sign-in while LoginStateMax live rows exist.
var ErrLoginStateFull = errors.New("storage: pending sign-ins are full")

// PutLogin stores one pending SSO sign-in, or refuses it with ErrLoginStateFull when the install
// holds LoginStateMax live ones. It never evicts a sign-in in flight; expired rows go with the
// shared-state sweep and TakeLogin never returns one. No client address, or hash of one, is stored.
//
// Atomic scope: the row is keyed by a fresh random state, so it takes no writer gate and a long
// global holder cannot stall a sign-in start. A plain INSERT, never an upsert: a colliding state
// fails rather than replacing another pending sign-in. The cap is a conditional insert counting at
// most LoginStateMax live index entries. ponytail: under READ COMMITTED concurrent inserts can each
// see the same count, so the table can overshoot by at most the PutLogins in flight at that moment
// (bounded by the replicas' connection pools); the upgrade path is a counter row, which would
// reintroduce a hot row every start serializes on.
func PutLogin(ctx context.Context, db *sql.DB, state string, payload []byte, ttl time.Duration) error {
	res, err := db.ExecContext(AtomicWrite(ctx), `INSERT INTO replica_logins(state_hash,payload,expires_at)
 SELECT ?,?,floor(extract(epoch FROM clock_timestamp()))::bigint+?
 WHERE (SELECT count(*) FROM (SELECT 1 FROM replica_logins WHERE expires_at>extract(epoch FROM clock_timestamp()) LIMIT ?) live)<?`,
		StateHash(state), payload, int64(ttl/time.Second), LoginStateMax, LoginStateMax)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return ErrLoginStateFull
	}
	return nil
}

// TakeLogin spends one live pending sign-in: a single DELETE … RETURNING, so of any number of
// concurrent takes exactly one gets the payload; an expired row is never returned.
func TakeLogin(ctx context.Context, db *sql.DB, state string) ([]byte, bool, error) {
	var payload []byte
	err := db.QueryRowContext(AtomicWrite(ctx), `DELETE FROM replica_logins WHERE state_hash=? AND expires_at>extract(epoch FROM clock_timestamp()) RETURNING payload`, StateHash(state)).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return payload, err == nil, err
}
