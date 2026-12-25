package auth

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// SSOLoginLifetime bounds a callback even when token exchange outlives its admission.
const SSOLoginLifetime = 5 * time.Minute

// SSOKeyringLoginLifetime is the same bound for a keyring_pk flow: the user may unlock at KyIdentity
// first, and KyIdentity's handoff lives ten minutes.
const SSOKeyringLoginLifetime = 10 * time.Minute

// SSOLogoutFenceSkew covers clock skew between logout receipt and a pending login committing.
const SSOLogoutFenceSkew = 2 * time.Minute

// SSOMaxPendingLoginLifetime is the longest any pending SSO login (browser, keyring or native)
// can stay admissible, plus clock-skew margin; logout fences live at least this long.
const SSOMaxPendingLoginLifetime = max(SSOLoginLifetime, SSOKeyringLoginLifetime, storage.NativeFlowTTL) + SSOLogoutFenceSkew

var ErrSSOLoginRejected = errors.New("expired or revoked SSO login")

// SSOIdentity is constructed only from an issuer-verified ID token and login transaction.
type SSOIdentity struct {
	Issuer, ClientID, Subject, SessionID string
	IssuedAt, LoginExpires               time.Time
	AppAdmin                             bool
	FixedConfiguration                   bool // server-owned immutable deployment snapshot, never a token claim
	ExportOnly                           bool // the token's export_only claim (tenancy N11)
	// Started is when this server began the sign-in, on its own clock (zero: unknown, a flow an
	// older replica began). A cutoff refuses a proof whose sign-in began at or before it, whatever
	// the issuer's clock puts in IssuedAt.
	Started time.Time
}

// MintSSOSession serializes login with logout and account disablement. Cookies are
// emitted only after the bound session and its audit have committed.
func MintSSOSession(ctx context.Context, db *sql.DB, w http.ResponseWriter, userID string, identity SSOIdentity, insecure bool, requestID string) (Session, error) {
	c, err := prepareSession(userID, time.Now().UTC())
	if err != nil {
		return Session{}, err
	}
	var org string
	if storage.IsPostgres(db) {
		if err := db.QueryRowContext(ctx, `SELECT org_id FROM users WHERE id=?`, userID).Scan(&org); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return Session{}, ErrSSOLoginRejected
			}
			return Session{}, err
		}
	}
	tx, err := db.BeginTx(storage.OrgWrite(ctx, org), nil)
	if err != nil {
		return Session{}, err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	if identity.Issuer == "" || identity.ClientID == "" || identity.Subject == "" || identity.IssuedAt.IsZero() || !now.Before(identity.LoginExpires) {
		return Session{}, ErrSSOLoginRejected
	}
	if err := checkSSOIdentityTx(tx, userID, identity, now); err != nil {
		return Session{}, err
	}
	multi, err := isMultiMode(tx)
	if err != nil {
		return Session{}, err
	}
	c.applyLimits(now, multi, identity.ExportOnly)
	if multi && identity.ExportOnly && !identity.Started.IsZero() {
		// The org was listed as serving since this sign-in began: the token is from before that. The session is
		// made as expired, as the listing ended the others (orgsync.endExportSignIns), and the person signs in again.
		// Both times are of this server's clocks, which are taken to agree: replicas a few seconds apart cost one more
		// sign-in, or leave an export_only session for its hour at most.
		var resumed bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.id=? AND `+storage.OrgServes("u.org_id")+` AND o.seen_at>=?)`, userID, identity.Started.UTC().Format(time.RFC3339)).Scan(&resumed); err != nil {
			return Session{}, err
		}
		if resumed {
			c.session.ExpiresAt = now.Add(-time.Hour)
		}
	}

	s := c.session
	_, err = tx.Exec(`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,sso_issuer,sso_client_id,sso_subject,sso_sid,sso_issued_at,sso_app_admin,export_only) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, s.ID, userID, c.tokenHash, c.csrfHash, s.CreatedAt.Format(time.RFC3339), s.ExpiresAt.Format(time.RFC3339), s.HardExpiresAt.Format(time.RFC3339), identity.Issuer, identity.ClientID, identity.Subject, identity.SessionID, identity.IssuedAt.Unix(), identity.AppAdmin, identity.ExportOnly)
	if err != nil {
		return Session{}, err
	}
	if err = storage.RecordAuditOutcomeTx(tx, userID, "auth.sso_login", "", "", "success", "", requestID); err != nil {
		return Session{}, err
	}
	if err = tx.Commit(); err != nil {
		return Session{}, err
	}
	c.setCookies(w, insecure)
	return s, nil
}

// checkSSOIdentityTx rechecks the issuer configuration and revocation fences under the writer lock.
// The cutoffs (directory and role change, both on this server's clock) refuse a proof issued at or
// before them, and one whose sign-in this server began at or before them (Started): an issuer
// whose clock runs ahead cannot carry a proof from before a cutoff past it.
func checkSSOIdentityTx(tx *sql.Tx, userID string, identity SSOIdentity, now time.Time) error {
	fence := identity.IssuedAt.Unix()
	if started := identity.Started.Unix(); started > 0 && started < fence { // zero or the epoch: unknown
		fence = started
	}
	var allowed int
	err := tx.QueryRow(`SELECT count(*) FROM users u WHERE id=? AND status='active' AND sso_issuer=? AND sso_subject=?
 AND (`+storage.OrgServes("u.org_id")+` OR (?=1 AND `+exportOrg+`))
 AND (COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')<>'multi' OR NOT EXISTS(SELECT 1 FROM erased_subjects WHERE subject=?))
 AND NOT EXISTS(SELECT 1 FROM sso_directory_state WHERE issuer=? AND subject=? AND revoked_before>=?)
 AND NOT EXISTS(SELECT 1 FROM sso_login_cutoffs WHERE issuer=? AND subject=? AND revoked_before>=?)
 AND ((COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')='multi' AND ?=1) OR (EXISTS(SELECT 1 FROM server_settings WHERE key='sso_enabled' AND value IN ('true','1'))
 AND EXISTS(SELECT 1 FROM server_settings WHERE key='sso_issuer_url' AND value=?)
 AND EXISTS(SELECT 1 FROM server_settings WHERE key='sso_client_id' AND value=?)))
 AND NOT EXISTS(SELECT 1 FROM sso_logout_events WHERE issuer=? AND client_id=? AND retain_until>=? AND (?=1 OR jti NOT LIKE '`+exportFence+`%')
 AND ((sid<>'' AND sid=? AND (subject='' OR subject=?))
 OR (?='' AND subject<>'' AND subject=? AND issued_at>=?)
 OR (sid='' AND subject=? AND issued_at>=?)))`,
		userID, identity.Issuer, identity.Subject, identity.ExportOnly, identity.Subject, identity.Issuer, identity.Subject, fence, identity.Issuer, identity.Subject, fence, identity.FixedConfiguration, identity.Issuer, identity.ClientID, identity.Issuer, identity.ClientID, now.Unix(), identity.ExportOnly, identity.SessionID, identity.Subject, identity.SessionID, identity.Subject, identity.IssuedAt.Unix(), identity.Subject, identity.IssuedAt.Unix()).Scan(&allowed)
	if err != nil {
		return err
	}
	if allowed != 1 {
		return ErrSSOLoginRejected
	}
	return nil
}
