package storage

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// DefaultMaxNativeFlows caps unexpired rows in sso_native_flows before fair eviction.
	DefaultMaxNativeFlows = 10000
	// NativeFlowMinEvictAge protects a fresh pending flow from eviction under load.
	NativeFlowMinEvictAge = 60 * time.Second
	// NativeFlowTTL covers KyIdentity's 5 min login + 10 min handoff + 60 s code + 60 s binding + 60 s margin.
	NativeFlowTTL = 18 * time.Minute

	nativeLeafQuota  = 100
	nativeV6MidQuota = 400
	nativeV6AggQuota = 1000
	nativeV4AggQuota = 500
	nativeLeafFair   = 2
	nativeV6MidFair  = 8
	nativeV6AggFair  = 20
	nativeV4AggFair  = 10
)

// ErrNativeFlowQuota: the caller's prefix, or an enclosing block, holds its share of pending flows.
var ErrNativeFlowQuota = errors.New("too many pending native sign-in flows")

var nativeFlowMaxRows atomic.Int64

// SetNativeFlowMaxRowsForTest overrides DefaultMaxNativeFlows; n <= 0 resets it.
func SetNativeFlowMaxRowsForTest(n int) { nativeFlowMaxRows.Store(int64(n)) }

// nativeFlowHeadroom is the reserve above the cap that keeps unrelated fair-share callers admissible
// when every row is too young or too fair to evict: a tenth of the cap, at least one row.
func nativeFlowHeadroom() int { return max(1, maxNativeFlows()/10) }

func maxNativeFlows() int {
	if v := nativeFlowMaxRows.Load(); v > 0 {
		return int(v)
	}
	return DefaultMaxNativeFlows
}

// NativeFlow is one pending Android OIDC + keyring_pk authorization. Only SHA-256(keyring_pk) is kept.
type NativeFlow struct {
	State, Nonce, CodeChallenge, KeyringPKHash, RedirectURI string
	PrefixLeaf, PrefixMid, PrefixAgg                        string
	CreatedAt, ExpiresAt                                    int64
}

// NativePrefixHierarchy maps a client address to its leaf, mid and aggregate quota blocks:
// IPv4 /32, /24, /24 and IPv6 /64, /56, /48.
func NativePrefixHierarchy(rawIP string) (leaf, mid, agg string) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "unknown:/0", "unknown:/0", "unknown:/0"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		p32, _ := addr.Prefix(32)
		p24, _ := addr.Prefix(24)
		return "v4:" + p32.String(), "v4:" + p24.String(), "v4:" + p24.String()
	}
	p64, _ := addr.Prefix(64)
	p56, _ := addr.Prefix(56)
	p48, _ := addr.Prefix(48)
	return "v6:" + p64.String(), "v6:" + p56.String(), "v6:" + p48.String()
}

func nativeBlockQuotas(agg string) (midQuota, aggQuota, midFair, aggFair int) {
	if strings.HasPrefix(agg, "v6:") {
		return nativeV6MidQuota, nativeV6AggQuota, nativeV6MidFair, nativeV6AggFair
	}
	return nativeV4AggQuota, nativeV4AggQuota, nativeV4AggFair, nativeV4AggFair
}

// CreateNativeFlow stores flow under the hierarchical quotas. At the global cap it evicts the oldest
// row (older than 60 s) of the heaviest over-share block, and refuses only a caller already over
// its own fair share, never an unrelated one. Pre-org and unauthenticated: the global writer scope.
func CreateNativeFlow(ctx context.Context, db *sql.DB, f NativeFlow, now time.Time) error {
	nowUnix := now.UTC().Unix()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM sso_native_flows WHERE expires_at<=?`, nowUnix); err != nil {
		return err
	}
	var leaf, mid, agg, total int
	for col, v := range map[string]struct {
		prefix string
		dst    *int
	}{"prefix_leaf": {f.PrefixLeaf, &leaf}, "prefix_mid": {f.PrefixMid, &mid}, "prefix_agg": {f.PrefixAgg, &agg}} {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_native_flows WHERE `+col+`=?`, v.prefix).Scan(v.dst); err != nil {
			return err
		}
	}
	midQuota, aggQuota, midFair, aggFair := nativeBlockQuotas(f.PrefixAgg)
	if leaf >= nativeLeafQuota || mid >= midQuota || agg >= aggQuota {
		return ErrNativeFlowQuota
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_native_flows`).Scan(&total); err != nil {
		return err
	}
	if total >= maxNativeFlows() {
		var victim string
		err := tx.QueryRowContext(ctx, `
SELECT f.state
FROM sso_native_flows f
JOIN (SELECT prefix_agg, COUNT(*) AS agg_cnt FROM sso_native_flows GROUP BY prefix_agg) a ON a.prefix_agg = f.prefix_agg
JOIN (SELECT prefix_mid, COUNT(*) AS mid_cnt FROM sso_native_flows GROUP BY prefix_mid) m ON m.prefix_mid = f.prefix_mid
JOIN (SELECT prefix_leaf, COUNT(*) AS leaf_cnt FROM sso_native_flows GROUP BY prefix_leaf) l ON l.prefix_leaf = f.prefix_leaf
WHERE f.created_at <= ?
  AND (
    l.leaf_cnt > ?
    OR (f.prefix_agg LIKE 'v6:%' AND (m.mid_cnt > ? OR a.agg_cnt > ?))
    OR (f.prefix_agg NOT LIKE 'v6:%' AND a.agg_cnt > ?)
  )
ORDER BY a.agg_cnt DESC, m.mid_cnt DESC, l.leaf_cnt DESC, f.created_at ASC, f.state ASC
LIMIT 1`, now.UTC().Add(-NativeFlowMinEvictAge).Unix(), nativeLeafFair, nativeV6MidFair, nativeV6AggFair, nativeV4AggFair).Scan(&victim)
		switch {
		case err == nil:
			if _, err := tx.ExecContext(ctx, `DELETE FROM sso_native_flows WHERE state=?`, victim); err != nil {
				return err
			}
		case errors.Is(err, sql.ErrNoRows):
			// No row may be evicted. Only a caller under its fair share is admitted, and only into the
			// reserved headroom above the cap, so the table stays bounded however many fresh prefixes call.
			if leaf >= nativeLeafFair || mid >= midFair || agg >= aggFair || total >= maxNativeFlows()+nativeFlowHeadroom() {
				return ErrNativeFlowQuota
			}
		default:
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO sso_native_flows(state,nonce,code_challenge,keyring_pk_hash,redirect_uri,prefix_leaf,prefix_mid,prefix_agg,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		f.State, f.Nonce, f.CodeChallenge, f.KeyringPKHash, f.RedirectURI, f.PrefixLeaf, f.PrefixMid, f.PrefixAgg, f.CreatedAt, f.ExpiresAt); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeNativeFlow deletes and returns the live flow for state; sql.ErrNoRows when replayed or expired.
func ConsumeNativeFlow(ctx context.Context, db *sql.DB, state string, now time.Time) (NativeFlow, error) {
	var f NativeFlow
	err := db.QueryRowContext(AtomicWrite(ctx), `DELETE FROM sso_native_flows WHERE state=? AND expires_at>? RETURNING state,nonce,code_challenge,keyring_pk_hash,redirect_uri,prefix_leaf,prefix_mid,prefix_agg,created_at,expires_at`, state, now.UTC().Unix()).
		Scan(&f.State, &f.Nonce, &f.CodeChallenge, &f.KeyringPKHash, &f.RedirectURI, &f.PrefixLeaf, &f.PrefixMid, &f.PrefixAgg, &f.CreatedAt, &f.ExpiresAt)
	return f, err
}
