package pgdialect

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type orgWriteKey struct{}
type atomicWriteKey struct{}
type orgTryKey struct{}
type orgWaitKey struct{}
type keyWriteKey struct{}

// Held names the orgs whose write keys a transaction begun under OrgTryWrite holds. It starts as
// every org asked for, which is what a store without org keys (SQLite) holds.
type Held struct{ orgs []string }

// Orgs returns the orgs whose keys the transaction holds.
func (h *Held) Orgs() []string { return slices.Clone(h.orgs) }

// OrgTryWrite is OrgWrite that never waits for an org: after the shared gate (taken before any org
// key, so that wait holds nothing), each org's key is tried once without waiting, and the
// transaction holds only those it got (Held). Every later lock it takes, rows included, gives up
// after tryRowWait instead of waiting. For a batch over many orgs (the storage reporter): one
// busy org then delays none of the others.
func OrgTryWrite(ctx context.Context, orgs ...string) (context.Context, *Held) {
	held := &Held{orgs: slices.Clone(orgs)}
	return context.WithValue(context.WithValue(ctx, orgWriteKey{}, slices.Clone(orgs)), orgTryKey{}, held), held
}

// OrgWriteWithin is OrgWrite whose locks, the gate and org keys first, each wait at most wait
// (lock_timeout for this transaction only); a lock not granted by then fails as Busy.
func OrgWriteWithin(ctx context.Context, wait time.Duration, orgs ...string) context.Context {
	return context.WithValue(OrgWrite(ctx, orgs...), orgWaitKey{}, wait)
}

// tryRowWait bounds any lock an OrgTryWrite transaction takes after its org keys. Every writer of
// the rows it locks holds the org key or the exclusive gate, so it is a backstop, not a wait.
const tryRowWait = 100 * time.Millisecond

// OrgWrite scopes a transaction or a standalone mutation to an already trusted set of orgs.
// An unknown scope takes the exclusive install lock. This is not an authorization check.
func OrgWrite(ctx context.Context, orgs ...string) context.Context {
	return context.WithValue(ctx, orgWriteKey{}, slices.Clone(orgs))
}

// AtomicWrite bypasses wrapping for one statement that needs no lifecycle or set invariant.
// It does not change the lock for an explicit transaction.
func AtomicWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, atomicWriteKey{}, true)
}

// KeyWrite scopes a transaction to one key of its own: it takes neither the install gate nor an org's
// key, so it waits only for the same key, in the order they came. Only for rows nothing else decides by
// and that a transaction under the gate never needs to stand still.
func KeyWrite(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, keyWriteKey{}, key)
}

func orgLockKeys(schemaKey int64, orgs []string) []int64 {
	keys := make([]int64, 0, len(orgs))
	for _, org := range orgs {
		if org == "" {
			return nil
		}
		hash := sha256.Sum256([]byte("kynotes/org-write/" + strconv.FormatInt(schemaKey, 10) + "/" + org))
		keys = append(keys, int64(binary.BigEndian.Uint64(hash[:8])))
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// txGrace is how far past a transaction's deadline the server ends it by itself
// (transaction_timeout): the client's own deadline, which its caller relies on, comes first.
const txGrace = 500 * time.Millisecond

// setLockTimeout sets lock_timeout to wait for the rest of the transaction. When ctx has a
// deadline, the server keeps it too, for when the client's cancel (asynchronous) never arrives: a
// backend notices a closed connection only between statements, and holds its keys until then.
//   - lock_timeout and statement_timeout are at most what is left. statement_timeout counts from
//     each statement's start, so several statements can outlast the deadline together.
//   - On PostgreSQL 17 and later, transaction_timeout ends the whole transaction, COMMIT and its
//     deferred triggers included, txGrace after the deadline: the session ends and every key goes.
//
// All are local to the transaction (set_config's is_local), so none reaches another client of a
// pooler. A commit whose record is written is not undone by any of them.
func (c *conn) setLockTimeout(ctx context.Context, wait time.Duration) error {
	ms := func(d time.Duration) string { return fmt.Sprintf("%dms", max(d.Milliseconds(), 1)) }
	query, args := "SELECT set_config('lock_timeout',$1,true)", []driver.NamedValue{{Ordinal: 1, Value: ms(wait)}}
	if at, ok := ctx.Deadline(); ok {
		left := time.Until(at)
		query += ",set_config('statement_timeout',$2,true)"
		args = []driver.NamedValue{{Ordinal: 1, Value: ms(min(wait, left))}, {Ordinal: 2, Value: ms(left)}}
		if c.txTimeout {
			query += ",set_config('transaction_timeout',$3,true)"
			args = append(args, driver.NamedValue{Ordinal: 3, Value: ms(max(left, 0) + txGrace)})
		}
	}
	_, err := c.inner.ExecContext(ctx, query, args)
	return err
}

func (c *conn) lock(ctx context.Context) error {
	if name, ok := ctx.Value(keyWriteKey{}).(string); ok {
		hash := sha256.Sum256([]byte("kynotes/key-write/" + strconv.FormatInt(c.lockKey, 10) + "/" + name))
		_, err := c.inner.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1,$2)", []driver.NamedValue{
			{Ordinal: 1, Value: int32(binary.BigEndian.Uint32(hash[:4]))}, {Ordinal: 2, Value: int32(binary.BigEndian.Uint32(hash[4:8]))}})
		return err
	}
	orgs, _ := ctx.Value(orgWriteKey{}).([]string)
	if held, ok := ctx.Value(orgTryKey{}).(*Held); ok {
		return c.tryLock(ctx, held, orgs)
	}
	if wait, ok := ctx.Value(orgWaitKey{}).(time.Duration); ok {
		if err := c.setLockTimeout(ctx, wait); err != nil {
			return err
		}
	}
	keys := orgLockKeys(c.lockKey, orgs)
	const sharedGate = "SELECT pg_advisory_xact_lock_shared($1)"
	gateArg := []driver.NamedValue{{Ordinal: 1, Value: c.lockKey}}
	switch len(keys) {
	case 0:
		_, err := c.inner.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", gateArg)
		return err
	case 1:
		// The materialized gate must execute before the org key, even on the fast path.
		key := keys[0]
		_, err := c.inner.ExecContext(ctx, "WITH gate AS MATERIALIZED ("+sharedGate+") SELECT pg_advisory_xact_lock($2,$3) FROM gate", append(gateArg,
			driver.NamedValue{Ordinal: 2, Value: int32(key >> 32)}, driver.NamedValue{Ordinal: 3, Value: int32(key)}))
		return err
	}
	if _, err := c.inner.ExecContext(ctx, sharedGate, gateArg); err != nil {
		return err
	}
	// The two-int key space is disjoint from the legacy gate, migrations and session leases. One
	// statement takes every key in sorted order, so a batch of orgs costs two statements, not one
	// per org.
	hi, lo := make([]int32, len(keys)), make([]int32, len(keys))
	for i, key := range keys {
		hi[i], lo[i] = int32(key>>32), int32(key)
	}
	_, err := c.inner.ExecContext(ctx, "SELECT pg_advisory_xact_lock(k.hi,k.lo) FROM unnest($1::int4[],$2::int4[]) WITH ORDINALITY AS k(hi,lo,n) ORDER BY k.n",
		[]driver.NamedValue{{Ordinal: 1, Value: hi}, {Ordinal: 2, Value: lo}})
	return err
}

// tryLock takes the shared gate, then tries each org's key once, without waiting, and records in
// held the orgs whose keys it got. The try-locks run only over the given keys (an unnest of them),
// so no other key is ever tried.
func (c *conn) tryLock(ctx context.Context, held *Held, orgs []string) error {
	held.orgs = nil
	if len(orgs) == 0 || slices.Contains(orgs, "") {
		return errors.New("pgdialect: a try-lock write needs known orgs")
	}
	byKey := map[int64][]string{} // a hash collision shares a key: both orgs are held or neither
	for _, org := range slices.Compact(slices.Sorted(slices.Values(orgs))) {
		key := orgLockKeys(c.lockKey, []string{org})[0]
		byKey[key] = append(byKey[key], org)
	}
	if at, ok := ctx.Deadline(); ok { // before the first lock: the server bounds the gate's wait too
		if err := c.setLockTimeout(ctx, time.Until(at)); err != nil {
			return err
		}
	}
	if _, err := c.inner.ExecContext(ctx, "SELECT pg_advisory_xact_lock_shared($1)", []driver.NamedValue{{Ordinal: 1, Value: c.lockKey}}); err != nil {
		return err
	}
	keys := slices.Sorted(func(yield func(int64) bool) {
		for k := range byKey {
			if !yield(k) {
				return
			}
		}
	})
	hi, lo := make([]int32, len(keys)), make([]int32, len(keys))
	for i, key := range keys {
		hi[i], lo[i] = int32(key>>32), int32(key)
	}
	rows, err := c.inner.QueryContext(ctx, "SELECT k.n, pg_try_advisory_xact_lock(k.hi,k.lo) FROM unnest($1::int4[],$2::int4[]) WITH ORDINALITY AS k(hi,lo,n) ORDER BY k.n",
		[]driver.NamedValue{{Ordinal: 1, Value: hi}, {Ordinal: 2, Value: lo}})
	if err != nil {
		return err
	}
	got := make([]driver.Value, 2)
	for {
		if err := rows.Next(got); err != nil {
			rows.Close()
			if err != io.EOF {
				return err
			}
			break
		}
		if ok, _ := got[1].(bool); ok {
			n, _ := got[0].(int64)
			held.orgs = append(held.orgs, byKey[keys[n-1]]...)
		}
	}
	slices.Sort(held.orgs)
	return c.setLockTimeout(ctx, tryRowWait)
}

// Busy reports a write that gave up waiting rather than failed: PostgreSQL's lock_timeout
// (55P03), a cancelled statement (57014), transaction_timeout (25P04) or the caller's deadline. Retrying shortly may succeed.
func Busy(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "55P03" || pgErr.Code == "57014" || pgErr.Code == "25P04")
}

// CommitRefused reports a failed COMMIT the server answered with an error: the transaction was rolled
// back. After anything else (a connection lost, a deadline) it may have been committed.
func CommitRefused(err error) bool {
	if errors.Is(err, pgx.ErrTxCommitRollback) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.SeverityUnlocalized == "ERROR"
}
