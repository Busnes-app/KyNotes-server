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
	// DefaultMaxNativeFlows caps unexpired rows in sso_native_flows. Full refuses new starts and
	// never evicts a flow in flight.
	DefaultMaxNativeFlows = 20000
	// NativeFlowTTL covers KyIdentity's 5 min login + 10 min handoff + 60 s code + 60 s binding + 60 s margin.
	NativeFlowTTL = 18 * time.Minute

	// nativeLeafQuota matches the web sign-in's in-flight cap per address (twice the default 300
	// starts a minute), so a 200-person office behind one NAT address fits; each enclosing block
	// keeps its earlier multiple of the leaf.
	// ponytail: fixed at the default start rate; a raised sso_start_per_minute does not raise it.
	nativeLeafQuota  = 600
	nativeV6MidQuota = 2400
	nativeV6AggQuota = 6000
	nativeV4AggQuota = 3000
)

var (
	// ErrNativeFlowQuota: the caller's prefix, or an enclosing block, holds its share of pending flows.
	ErrNativeFlowQuota = errors.New("too many pending native sign-in flows")
	// ErrNativeFlowsFull: the table holds DefaultMaxNativeFlows pending flows.
	ErrNativeFlowsFull = errors.New("native sign-in flows are full")
)

var nativeFlowMaxRows atomic.Int64

// SetNativeFlowMaxRowsForTest overrides DefaultMaxNativeFlows; n <= 0 resets it.
func SetNativeFlowMaxRowsForTest(n int) { nativeFlowMaxRows.Store(int64(n)) }

func maxNativeFlows() int {
	if v := nativeFlowMaxRows.Load(); v > 0 {
		return int(v)
	}
	return DefaultMaxNativeFlows
}

// NativeFlow is one pending Android OIDC + keyring_pk authorization. Only SHA-256(keyring_pk) is kept.
// The Prefix fields are opaque quota keys: the handler stores keyed tokens of the blocks, never an
// address or prefix.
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

func nativeBlockQuotas(agg string) (midQuota, aggQuota int) {
	if strings.HasPrefix(agg, "v6:") {
		return nativeV6MidQuota, nativeV6AggQuota
	}
	return nativeV4AggQuota, nativeV4AggQuota
}

// CreateNativeFlow stores flow under the hierarchical quotas, and refuses it (ErrNativeFlowsFull)
// when the table is full: it never evicts another flow in flight. Pre-org and unauthenticated: the
// global writer scope.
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
	midQuota, aggQuota := nativeBlockQuotas(f.PrefixAgg)
	if leaf >= nativeLeafQuota || mid >= midQuota || agg >= aggQuota {
		return ErrNativeFlowQuota
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sso_native_flows`).Scan(&total); err != nil {
		return err
	}
	if total >= maxNativeFlows() {
		return ErrNativeFlowsFull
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
