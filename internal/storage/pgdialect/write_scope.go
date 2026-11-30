package pgdialect

import (
	"context"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/binary"
	"slices"
	"strconv"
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
	gate := "SELECT pg_advisory_xact_lock($1)"
	if len(keys) != 0 {
		gate = "SELECT pg_advisory_xact_lock_shared($1)"
	}
	if _, err := c.inner.ExecContext(ctx, gate, []driver.NamedValue{{Ordinal: 1, Value: c.lockKey}}); err != nil {
		return err
	}
	for _, key := range keys {
		// The two-int key space is disjoint from the legacy gate, migrations and session leases.
		if _, err := c.inner.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1,$2)", []driver.NamedValue{
			{Ordinal: 1, Value: int32(key >> 32)}, {Ordinal: 2, Value: int32(key)},
		}); err != nil {
			return err
		}
	}
	return nil
}
