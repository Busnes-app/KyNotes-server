package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Busnes-app/ky-primitives/oidcverify"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

var ErrSSOLogoutRejected = errors.New("invalid or repeated SSO logout")

// ApplySSOLogout records replay admission, a fence for callbacks already in flight,
// scoped session/device revocation and audit in one writer transaction. expire ends them as expired
// instead (KyIdentity's ky_reason sign_in_again): an app keeps its data and asks for a new sign-in. A browser
// removes its copy of the key either way (storage.NoteEndedSessionsTx), unless stopped: the organization was
// stopped, not the person signed out.
func ApplySSOLogout(ctx context.Context, db *sql.DB, c oidcverify.LogoutClaims, clientID, requestID string, fixedConfiguration, expire, stopped bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	fresh, err := admitSSOLogoutTx(tx, c, clientID, c.JWTID, fixedConfiguration, now)
	if err != nil {
		return err
	}
	if !fresh {
		return ErrSSOLogoutRejected
	}
	scope, named := ssoLogoutScope(c, clientID)
	at, end := now, `revoked_at=?`
	if expire {
		at, end = now.Add(-time.Hour), `expires_at=?` // past on every replica's clock, so none renews it
	}
	sessions, err := storage.LiveSessionsTx(tx, scope, named...)
	if err != nil {
		return err
	}
	if !stopped {
		if err = storage.NoteEndedSessionsTx(tx, scope, named...); err != nil {
			return err
		}
	}
	args := append([]any{at.Format(time.RFC3339)}, named...)
	if _, err = tx.Exec(`UPDATE sessions SET `+end+` WHERE revoked_at='' AND `+scope, args...); err != nil {
		return err
	}
	result, err := tx.Exec(`UPDATE devices SET revoked_at=? WHERE revoked_at='' AND sso_session_id<>'' AND EXISTS(SELECT 1 FROM sessions WHERE sessions.id=devices.sso_session_id AND sessions.user_id=devices.user_id AND sessions.revoked_at<>'' AND `+scope+`)`, args...)
	if err != nil {
		return err
	}
	devices, err := result.RowsAffected()
	if err != nil {
		return err
	}
	// A native device carries the same scope columns itself. Its pending binding and first-key
	// allowance go with it, so a revoked sign-in can never finish setting up a key.
	nativeScope := `sso_issuer<>'' AND ` + scope
	if _, err = tx.Exec(`DELETE FROM sso_device_keyring_bindings WHERE device_id IN (SELECT id FROM devices WHERE revoked_at='' AND `+nativeScope+`)`, args[1:]...); err != nil {
		return err
	}
	if _, err = tx.Exec(`DELETE FROM sso_device_key_setup WHERE device_id IN (SELECT id FROM devices WHERE revoked_at='' AND `+nativeScope+`)`, args[1:]...); err != nil {
		return err
	}
	// KyIdentity sends a logout for a disabled person too. Their native sign-in ends as expired like the
	// disabling itself (storage.EndDevicesTx), or its app would erase its copy after they are enabled again.
	const disabled = `user_id IN (SELECT id FROM users WHERE status='disabled')`
	past := append([]any{now.Add(-time.Hour).Format(time.RFC3339)}, args[1:]...)
	result, err = tx.Exec(`UPDATE devices SET expires_at=? WHERE revoked_at='' AND `+nativeScope+` AND `+disabled, past...)
	if err != nil {
		return err
	}
	native, err := result.RowsAffected()
	if err != nil {
		return err
	}
	result, err = tx.Exec(`UPDATE devices SET `+end+` WHERE revoked_at='' AND `+nativeScope+` AND NOT `+disabled, args...)
	if err != nil {
		return err
	}
	ended, err := result.RowsAffected()
	if err != nil {
		return err
	}
	native += ended
	// A push subscription carries the scope columns too, for a sign-in whose session has already expired.
	if _, err = tx.Exec(`DELETE FROM web_push_subscriptions WHERE sso_issuer<>'' AND `+scope, args[1:]...); err != nil {
		return err
	}
	counts := fmt.Sprintf("sessions=%d,devices=%d", sessions, devices+native)
	if expire {
		counts += ",expired"
	}
	if err = storage.RecordAuditOutcomeTx(tx, "", "auth.sso_logout", "", c.JWTID, "success", counts, requestID); err != nil {
		return err
	}
	return tx.Commit()
}

// exportFence marks, in a fence's jti, one that only holds back export_only sign-ins (checkSSOIdentityTx).
const exportFence = "export-only:"

// EndExportSignIns ends the export_only sign-ins a logout names, as expired, and fences the callbacks already in
// flight that would make one. It touches no other sign-in. KyIdentity sends the logout again when it gets no
// answer, so it can run any number of times for one token, and before ApplySSOLogout for the same one.
func EndExportSignIns(ctx context.Context, db *sql.DB, c oidcverify.LogoutClaims, clientID, requestID string, fixedConfiguration bool) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	if _, err = admitSSOLogoutTx(tx, c, clientID, exportFence+c.JWTID, fixedConfiguration, now); err != nil {
		return err
	}
	past := now.Add(-time.Hour).Format(time.RFC3339) // past on every replica's clock, so none renews it
	scope, named := ssoLogoutScope(c, clientID)
	result, err := tx.Exec(`UPDATE sessions SET expires_at=? WHERE export_only=1 AND revoked_at='' AND expires_at>? AND `+scope, append([]any{past, past}, named...)...)
	if err != nil {
		return err
	}
	ended, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if ended > 0 {
		if err = storage.RecordAuditOutcomeTx(tx, "", "auth.sso_logout", "", c.JWTID, "success", fmt.Sprintf("export_sessions=%d,expired", ended), requestID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// admitSSOLogoutTx checks that a logout token is still current and for this server's issuer and client, and
// records it under jti: its replay admission and its fence. fresh is false when that jti was recorded before.
func admitSSOLogoutTx(tx *sql.Tx, c oidcverify.LogoutClaims, clientID, jti string, fixedConfiguration bool, now time.Time) (fresh bool, err error) {
	if !now.Before(c.ReplayUntil) {
		return false, ErrSSOLogoutRejected
	}
	var configured int
	if err = tx.QueryRow(`SELECT CASE WHEN COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')='multi' AND ?=1 THEN 1 ELSE (SELECT count(*) FROM server_settings WHERE key='sso_issuer_url' AND value=? AND EXISTS(SELECT 1 FROM server_settings WHERE key='sso_client_id' AND value=?)) END`, fixedConfiguration, c.Issuer, clientID).Scan(&configured); err != nil {
		return false, err
	}
	if configured != 1 {
		return false, ErrSSOLogoutRejected
	}
	// A pending login cannot commit beyond SSOMaxPendingLoginLifetime (including clock-skew margin).
	// Retain fences for that entire window even when the logout token itself expires sooner.
	retain := now.Add(SSOMaxPendingLoginLifetime)
	if c.ReplayUntil.After(retain) {
		retain = c.ReplayUntil
	}
	if _, err = tx.Exec(`DELETE FROM sso_logout_events WHERE retain_until<?`, now.Unix()); err != nil {
		return false, err
	}
	result, err := tx.Exec(`INSERT INTO sso_logout_events(issuer,client_id,jti,subject,sid,issued_at,retain_until) VALUES(?,?,?,?,?,?,?) ON CONFLICT(issuer,client_id,jti) DO NOTHING`, c.Issuer, clientID, jti, c.Subject, c.SessionID, c.IssuedAt.Unix(), retain.Unix()+1)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

// ssoLogoutScope is SQL, with its arguments, true for the sign-ins a logout names. The same scope governs
// sessions and their derived devices. A subject-bearing token also covers older sid-less sessions, without
// widening a sid-only token.
func ssoLogoutScope(c oidcverify.LogoutClaims, clientID string) (string, []any) {
	return `sso_issuer=? AND sso_client_id=? AND (
 (?<>'' AND sso_sid=? AND (?='' OR sso_subject=?))
 OR (?<>'' AND sso_sid='' AND sso_subject=? AND sso_issued_at<=?)
 OR (?='' AND sso_subject=? AND sso_issued_at<=?))`, []any{c.Issuer, clientID, c.SessionID, c.SessionID, c.Subject, c.Subject, c.Subject, c.Subject, c.IssuedAt.Unix(), c.SessionID, c.Subject, c.IssuedAt.Unix()}
}
