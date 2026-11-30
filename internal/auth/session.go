package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const sessionCookie = "kynotes_session"
const csrfCookie = "csrf_token"

type Session struct {
	ID, UserID, OrgID, CSRF             string
	SSOIssuer, SSOClientID, SSOSubject  string
	CreatedAt, ExpiresAt, HardExpiresAt time.Time
	StepUpAt                            time.Time // zero until the login secret was re-proven
	AccountKind                         string    // KindEveryday or KindAdmin, fixed when the account was created
	// PasswordChangeRequired: a password session on a password someone else set (users.password_admin_known).
	// SSO sessions never carry it: they did not use the password.
	PasswordChangeRequired bool
	// ExportOnly: signed in with KyIdentity's export_only claim (tenancy N11); it reaches only
	// ExportRoutes, and is admitted while its org is deletion_scheduled.
	ExportOnly bool
	// What the request was authorized against, for RecheckUserStepUpTx.
	stepUpRaw, passwordHash string
}

type sessionCredentials struct {
	session   Session
	token     string
	tokenHash string
	csrfHash  string
}

func prepareSession(userID string, now time.Time) (sessionCredentials, error) {
	id, err := ids.Mint("ses")
	if err != nil {
		return sessionCredentials{}, err
	}
	token := make([]byte, 32)
	if _, err = rand.Read(token); err != nil {
		return sessionCredentials{}, err
	}
	raw := base64.RawURLEncoding.EncodeToString(token)
	hash := sha256.Sum256(token)
	csrf := CSRFToken(raw) // bound to this session; CheckCSRF recomputes it from the cookie
	csrfHash := sha256.Sum256([]byte(csrf))
	s := Session{ID: id, UserID: userID, CSRF: csrf, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour), HardExpiresAt: now.Add(7 * 24 * time.Hour)}
	return sessionCredentials{session: s, token: raw, tokenHash: hex.EncodeToString(hash[:]), csrfHash: hex.EncodeToString(csrfHash[:])}, nil
}

func (c sessionCredentials) setCookies(w http.ResponseWriter, insecure bool) {
	secure := !insecure
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: c.token, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: 7 * 24 * 60 * 60})
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: c.session.CSRF, Path: "/", HttpOnly: false, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: 7 * 24 * 60 * 60})
}

func MintSession(db *sql.DB, w http.ResponseWriter, userID string, insecure bool, now time.Time) (Session, error) {
	c, err := prepareSession(userID, now)
	if err != nil {
		return Session{}, err
	}
	s := c.session
	result, err := db.Exec(`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) SELECT ?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=? AND status='active')`, s.ID, userID, c.tokenHash, c.csrfHash, s.CreatedAt.UTC().Format(time.RFC3339), s.ExpiresAt.UTC().Format(time.RFC3339), s.HardExpiresAt.UTC().Format(time.RFC3339), userID)
	if err != nil {
		return Session{}, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return Session{}, errors.New("account is not active")
	}
	c.setCookies(w, insecure)
	return s, nil
}

// MintPasswordSession mints a session only if the password verifier is still
// passwordHash, running within in the same transaction; cookies follow the commit.
func MintPasswordSession(db *sql.DB, w http.ResponseWriter, userID, passwordHash string, insecure bool, now time.Time, within func(*sql.Tx) error) (Session, error) {
	c, err := prepareSession(userID, now)
	if err != nil {
		return Session{}, err
	}
	tx, err := db.Begin()
	if err != nil {
		return Session{}, err
	}
	defer tx.Rollback()
	s := c.session
	result, err := tx.Exec(`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) SELECT ?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM users WHERE id=? AND status='active' AND auth_secret_hash=?)`, s.ID, userID, c.tokenHash, c.csrfHash, s.CreatedAt.UTC().Format(time.RFC3339), s.ExpiresAt.UTC().Format(time.RFC3339), s.HardExpiresAt.UTC().Format(time.RFC3339), userID, passwordHash)
	if err != nil {
		return Session{}, err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return Session{}, ErrSessionInvalid
	}
	if err = within(tx); err != nil {
		return Session{}, err
	}
	if err = tx.Commit(); err != nil {
		return Session{}, err
	}
	c.setCookies(w, insecure)
	return s, nil
}

// exportOrg: the account's org admits an export_only session (storage.OrgExports).
var exportOrg = storage.OrgExports("u.org_id")

func HasSessionCookie(r *http.Request) bool {
	_, err := r.Cookie(sessionCookie)
	return err == nil
}

func ResolveSession(db *sql.DB, r *http.Request, now time.Time) (Session, error) {
	return resolveSession(db, r, now, true)
}

// CheckSession validates intake priority without extending a session before the route runs.
func CheckSession(db *sql.DB, r *http.Request, now time.Time) (Session, error) {
	return resolveSession(db, r, now, false)
}

func resolveSession(db *sql.DB, r *http.Request, now time.Time, renew bool) (Session, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return Session{}, errors.New("unauthenticated")
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return Session{}, errors.New("unauthenticated")
	}
	h := sha256.Sum256(raw)
	var s Session
	var created, expires, hard, revoked, status, stepup string
	var adminKnown, exportOnly int
	err = db.QueryRow(`SELECT s.id,s.user_id,s.created_at,s.expires_at,s.hard_expires_at,s.revoked_at,s.stepup_at,u.status,s.sso_issuer,s.sso_client_id,s.sso_subject,u.auth_secret_hash,u.account_kind,u.password_admin_known,s.export_only,u.org_id FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND (`+storage.OrgServes("u.org_id")+` OR s.export_only=1 AND `+exportOrg+`)`, hex.EncodeToString(h[:])).Scan(&s.ID, &s.UserID, &created, &expires, &hard, &revoked, &stepup, &status, &s.SSOIssuer, &s.SSOClientID, &s.SSOSubject, &s.passwordHash, &s.AccountKind, &adminKnown, &exportOnly, &s.OrgID)
	if err != nil || revoked != "" || status != "active" {
		return Session{}, errors.New("unauthenticated")
	}
	s.PasswordChangeRequired = adminKnown != 0 && s.SSOIssuer == ""
	s.ExportOnly = exportOnly == 1
	s.CreatedAt, _ = time.Parse(time.RFC3339, created)
	s.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
	s.HardExpiresAt, _ = time.Parse(time.RFC3339, hard)
	s.stepUpRaw = stepup
	if stepup != "" {
		s.StepUpAt, _ = time.Parse(time.RFC3339, stepup)
	}
	if now.After(s.ExpiresAt) || now.After(s.HardExpiresAt) {
		return Session{}, errors.New("unauthenticated")
	}
	newExpiry := now.Add(24 * time.Hour)
	if newExpiry.After(s.HardExpiresAt) {
		newExpiry = s.HardExpiresAt
	}
	if renew && newExpiry.Sub(s.ExpiresAt) >= 5*time.Minute {
		if _, e := db.ExecContext(storage.AtomicWrite(context.Background()), `UPDATE sessions SET expires_at=? WHERE id=?`, newExpiry.UTC().Format(time.RFC3339), s.ID); e == nil {
			s.ExpiresAt = newExpiry
		}
	}
	return s, nil
}

func RevokeSession(db *sql.DB, s Session) error {
	_, err := db.ExecContext(storage.OrgWrite(context.Background(), s.OrgID), `UPDATE sessions SET revoked_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339), s.ID)
	return err
}
