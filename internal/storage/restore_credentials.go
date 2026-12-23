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
	if err := EndDevicesTx(ctx, tx, `1=1`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM web_push_subscriptions`); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM invitations WHERE status='pending'`)
	return err
}

// EndDevicesTx ends every device sign-in where selects, for a reason that is not the device's own removal
// or its person's sign-out: a paired phone is unpaired, a native sign-in ends as expired. Its app then
// keeps its copy and asks for a new sign-in; a revoked one would be told to erase for
// EndedDeviceKeep, long after a disabled account is enabled again. The identity is not a
// credential and nothing un-revokes it; it is spared.
func EndDevicesTx(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	now := time.Now()
	for _, end := range []struct{ set, kind, at string }{
		{`revoked_at=?`, `sso_issuer=''`, now.UTC().Format(time.RFC3339)},
		{`expires_at=?`, `sso_issuer<>''`, expiredBefore(now)},
	} {
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET `+end.set+` WHERE revoked_at='' AND platform<>'identity' AND `+end.kind+` AND `+where, append([]any{end.at}, args...)...); err != nil {
			return err
		}
	}
	return nil
}

// expiredBefore is an expiry past on every replica's clock at now, so none renews the sign-in.
func expiredBefore(now time.Time) string { return now.Add(-time.Hour).UTC().Format(time.RFC3339) }
