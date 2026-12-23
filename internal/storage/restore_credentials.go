package storage

import (
	"context"
	"database/sql"
	"time"
)

// RevokeRestoredCredentials runs inside the restored target's transaction. Keep encryption
// identities and content; old sessions, their browser push, paired devices, links and pending invitations
// lose access. A native sign-in ends as expired: an app erases its copy when it was revoked.
func RevokeRestoredCredentials(ctx context.Context, tx *sql.Tx) error {
	now := time.Now().UTC().Format(time.RFC3339)
	for _, table := range []string{"sessions", "share_links", "sealed_share_links"} {
		if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET revoked_at=? WHERE revoked_at=''`, now); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET revoked_at=? WHERE revoked_at='' AND platform<>'identity' AND sso_issuer=''`, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE devices SET expires_at=? WHERE revoked_at='' AND platform<>'identity' AND sso_issuer<>''`, expiredBefore(time.Now())); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM web_push_subscriptions`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM invitations WHERE status='pending'`)
	return err
}

// expiredBefore is an expiry past on every replica's clock at now, so none renews the sign-in.
func expiredBefore(now time.Time) string { return now.Add(-time.Hour).UTC().Format(time.RFC3339) }
