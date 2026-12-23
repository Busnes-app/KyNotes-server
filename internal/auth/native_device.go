package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// NativeDevice is what a native SSO sign-in registers: the app's PQ public identity, base64 as
// PUT /me/identity and /devices/register take it, its platform and sealed label.
type NativeDevice struct {
	PublicKey   string
	Fingerprint string
	Platform    string
	Label       []byte
}

// MintNativeDevice registers (or, for the same key, renews) a paired device bound directly to the
// SSO login: no cookie session, so no web expiry, but its own 14 d idle / 30 d hard limits and the
// logout scope of identity. It rechecks the issuer, revocation and logout fences under the writer
// lock like MintSSOSession, then runs within in the same transaction (the keyring binding).
func MintNativeDevice(ctx context.Context, db *sql.DB, userID string, identity SSOIdentity, dev NativeDevice, requestID string, within func(tx *sql.Tx, deviceID string) error) (deviceID, secret string, err error) {
	var org string
	if storage.IsPostgres(db) {
		if err := db.QueryRowContext(ctx, `SELECT org_id FROM users WHERE id=?`, userID).Scan(&org); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", "", ErrSSOLoginRejected
			}
			return "", "", err
		}
	}
	raw := make([]byte, 24)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	secret = hex.EncodeToString(raw)
	hash := sha256.Sum256([]byte(secret))
	deviceID, err = ids.Mint("dev")
	if err != nil {
		return "", "", err
	}
	tx, err := db.BeginTx(storage.OrgWrite(ctx, org), nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	if identity.Issuer == "" || identity.ClientID == "" || identity.Subject == "" || identity.IssuedAt.IsZero() || !now.Before(identity.LoginExpires) {
		return "", "", ErrSSOLoginRejected
	}
	if err = checkSSOIdentityTx(tx, userID, identity, now); err != nil {
		return "", "", err
	}
	stamp := now.Format(time.RFC3339)
	idle, hard := now.Add(NativeDeviceIdle).Format(time.RFC3339), now.Add(NativeDeviceHard).Format(time.RFC3339)
	var existing string
	switch e := tx.QueryRow(`SELECT id FROM devices WHERE user_id=? AND fingerprint=? AND platform<>'identity'`, userID, dev.Fingerprint).Scan(&existing); {
	case e == nil:
		deviceID = existing
		_, err = tx.Exec(`UPDATE devices SET public_key=?,secret_hash=?,label_ciphertext=?,platform=?,revoked_at='',sso_session_id='',sso_issuer=?,sso_client_id=?,sso_subject=?,sso_sid=?,sso_issued_at=?,expires_at=?,hard_expires_at=? WHERE id=?`,
			dev.PublicKey, "sha256:"+hex.EncodeToString(hash[:]), dev.Label, dev.Platform, identity.Issuer, identity.ClientID, identity.Subject, identity.SessionID, identity.IssuedAt.Unix(), idle, hard, existing)
	case errors.Is(e, sql.ErrNoRows):
		_, err = tx.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,label_ciphertext,platform,created_at,sso_issuer,sso_client_id,sso_subject,sso_sid,sso_issued_at,expires_at,hard_expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			deviceID, userID, dev.PublicKey, dev.Fingerprint, "sha256:"+hex.EncodeToString(hash[:]), dev.Label, dev.Platform, stamp, identity.Issuer, identity.ClientID, identity.Subject, identity.SessionID, identity.IssuedAt.Unix(), idle, hard)
	default:
		err = e
	}
	if err != nil {
		return "", "", err
	}
	if err = storage.RecordAuditOutcomeTx(tx, userID, "auth.sso_native_login", "", deviceID, "success", "", requestID); err != nil {
		return "", "", err
	}
	if within != nil {
		if err = within(tx, deviceID); err != nil {
			return "", "", err
		}
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	return deviceID, secret, nil
}

// Typed verdicts of RecheckNativeDeviceTx. Both wrap ErrSessionInvalid, so a caller that does not
// tell them apart still refuses; the HTTP layer maps them to CodeDeviceRevoked and CodeSessionExpired.
var (
	ErrDeviceRevoked = fmt.Errorf("native device revoked: %w", ErrSessionInvalid)
	ErrDeviceExpired = fmt.Errorf("native device expired: %w", ErrSessionInvalid)
)

// ErrOrgStopped: KyIdentity's last answer stops the account's org, or this app for it
// (storage.AccountPaused). Sessions and devices stay: 403, never 401.
var ErrOrgStopped = errors.New("org no longer serves")

// standing: the account keeps its sessions and devices. A disabled one has lost them.
func standing(status string) bool { return status == "active" || status == storage.AccountPaused }

// accountEnded: the account was disabled or removed on purpose, or erased. A status it doesn't know is
// neither standing nor ended: refused, but no phone is told to erase.
func accountEnded(status string) bool { return status == "disabled" || status == "erased" }

// RecheckNativeDeviceTx repeats, inside a write transaction, what RequireDevice admitted: a logout or
// revocation, or the org's stop, can commit between the middleware and the write. It returns the
// same verdict the middleware would (nativeDeviceState, then the org's), so the app wipes the right tier.
func RecheckNativeDeviceTx(tx *sql.Tx, d Device, now time.Time) error {
	var status, revoked, expires, hard string
	var issuedAt int64
	var orgState int
	err := tx.QueryRow(`SELECT u.status,d.revoked_at,d.expires_at,d.hard_expires_at,d.sso_issued_at,`+storage.OrgState("u.org_id")+` FROM devices d JOIN users u ON u.id=d.user_id WHERE d.id=? AND d.user_id=? AND d.sso_issuer<>''`, d.ID, d.UserID).Scan(&status, &revoked, &expires, &hard, &issuedAt, &orgState)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSessionInvalid
	}
	if err != nil {
		return err
	}
	switch nativeDeviceState(status, revoked, orgState, expires, hard, issuedAt, now) {
	case "":
		return orgVerdict(status, orgState)
	case CodeDeviceRevoked:
		return ErrDeviceRevoked
	case CodeSessionExpired:
		return ErrDeviceExpired
	}
	return ErrSessionInvalid
}
