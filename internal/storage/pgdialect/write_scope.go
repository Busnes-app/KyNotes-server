package pgdialect

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5/pgconn"
)

type orgWriteKey struct{}
type atomicWriteKey struct{}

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

func (c *conn) lock(ctx context.Context) error {
	orgs, _ := ctx.Value(orgWriteKey{}).([]string)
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

// Busy reports a write that gave up waiting rather than failed: PostgreSQL's lock_timeout
// (55P03), a cancelled statement (57014) or the caller's deadline. Retrying shortly may succeed.
func Busy(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && (pgErr.Code == "55P03" || pgErr.Code == "57014")
}
