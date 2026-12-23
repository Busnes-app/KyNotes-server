package storage

import (
	"database/sql"
	"time"
)

// RevokeSSOCredentialsTx revokes every SSO cookie session, ends every native Android sign-in as expired
// (its app keeps its copy and asks for a new one; a revoked one is erased), and deletes the
// push subscriptions of SSO sign-ins and the pending keyring bindings and first-key allowances of those devices. It runs when the accepted
// issuer or client changes: a native device carries its issuer, not a session, so nothing else ends it.
func RevokeSSOCredentialsTx(tx *sql.Tx, now string) error {
	const native = `device_id IN (SELECT id FROM devices WHERE sso_issuer<>'' AND platform<>'identity' AND revoked_at='')`
	for _, q := range []string{
		`DELETE FROM sso_device_keyring_bindings WHERE ` + native,
		`DELETE FROM sso_device_key_setup WHERE ` + native,
		`DELETE FROM web_push_subscriptions WHERE sso_issuer<>''`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE devices SET expires_at=? WHERE sso_issuer<>'' AND platform<>'identity' AND revoked_at=''`, expiredBefore(time.Now())); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE sso_issuer<>'' AND revoked_at=''`, now)
	return err
}
