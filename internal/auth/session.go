package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const sessionCookie = "kynotes_session"
const csrfCookie = "csrf_token"

const (
	// Single-tenant web session limits (unchanged for self-hosted installs).
	SingleSessionIdle = 24 * time.Hour
	SingleSessionHard = 7 * 24 * time.Hour

	// Hosted multi-tenant web session ceiling: 8 h sliding idle / 24 h absolute; export-only 1 h absolute.
	MultiSessionIdle      = 8 * time.Hour
	MultiSessionHard      = 24 * time.Hour
	ExportOnlySessionHard = time.Hour

	sessionRenewGranularity = 5 * time.Minute
	sessionRenewMaxRetries  = 3
)

func isMultiMode(q interface {
	QueryRow(string, ...any) *sql.Row
}) (bool, error) {
	t, err := storage.TenancyOf(q)
	if err != nil {
		return false, err
	}
	return t.Multi() || os.Getenv("KYNOTES_TENANCY") == "multi", nil
}

func sessionLimits(multi, exportOnly bool) (idle, hard time.Duration) {
	if !multi {
		return SingleSessionIdle, SingleSessionHard
	}
	if exportOnly {
		return ExportOnlySessionHard, ExportOnlySessionHard
	}
	return MultiSessionIdle, MultiSessionHard
}

// SessionCookieMaxAge returns the cookie Max-Age in seconds for the tenancy mode and session kind.
func SessionCookieMaxAge(multi, exportOnly bool) int {
	_, hard := sessionLimits(multi, exportOnly)
	return int(hard / time.Second)
}

// sessionBounds parses stored RFC3339 session limits and enforces the multi-tenant ceiling even for
// sessions minted before this change.
func sessionBounds(createdRaw, expiresRaw, hardRaw string, exportOnly, multi bool) (created, expires, hard time.Time, ok bool) {
	var err1, err2, err3 error
	created, err1 = time.Parse(time.RFC3339, createdRaw)
	expires, err2 = time.Parse(time.RFC3339, expiresRaw)
	hard, err3 = time.Parse(time.RFC3339, hardRaw)
	if err2 != nil || err3 != nil {
		return time.Time{}, time.Time{}, time.Time{}, false
	}
	if multi {
		if err1 != nil {
			return time.Time{}, time.Time{}, time.Time{}, false
		}
		idle, maxHard := sessionLimits(true, exportOnly)
		if !exportOnly && hard.After(created.Add(MultiSessionHard)) {
			// Legacy (pre-upgrade) multi-tenant session: stored hard_expires_at exceeds 24 h
			// (old 7 d hard) and stored expires_at reflects the old 24 h idle window. Re-derive
			// idle expiry from that implied last-activity time before authenticating.
			if legacyIdle := expires.Add(-SingleSessionIdle).Add(idle); legacyIdle.Before(expires) {
				expires = legacyIdle
			}
		}
		if capAt := created.Add(maxHard); capAt.Before(hard) {
			hard = capAt
		}
		if expires.After(hard) {
			expires = hard
		}
	}
	return created, expires, hard, true
}

// SessionLive reports whether stored session timestamps are valid and live at now under the tenancy mode.
func SessionLive(createdRaw, expiresRaw, hardRaw string, exportOnly, multi bool, now time.Time) bool {
	_, expires, hard, ok := sessionBounds(createdRaw, expiresRaw, hardRaw, exportOnly, multi)
	return ok && now.Before(expires) && now.Before(hard)
}

// sessionExpired reports whether now is past the idle or hard limit. Multi-tenant uses a strict
// ceiling; single-tenant keeps the original non-strict comparison (now == expires_at stays live).
func sessionExpired(now, expires, hard time.Time, multi bool) bool {
	if multi {
		return !now.Before(expires) || !now.Before(hard)
	}
	return now.After(expires) || now.After(hard)
}

// HeaderSessionMark carries the mark of the session a page believes it is using (SessionMark).
const HeaderSessionMark = "X-Kynotes-Session"

// SessionMark names a session to its own web page without being a credential or needing a secret:
// SHA-256 over a fixed prefix and the session row's random ID (never the token). It is the same for
// the session's whole life (renewal keeps the row), differs for every sign-in, survives a change
// of the pairing secret, and cannot be turned back into anything that signs in. Never logged.
func SessionMark(sessionID string) string {
	sum := sha256.Sum256([]byte("kynotes/session-mark/v1\x00" + sessionID))
	return hex.EncodeToString(sum[:16])
}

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
	// ExportRoutes, and is admitted while its org is open for exports (storage.OrgExports).
	ExportOnly bool
	// What the request was authorized against, for RecheckUserStepUpTx.
	stepUpRaw, passwordHash string
}

type sessionCredentials struct {
	session   Session
	token     string
	tokenHash string
	csrfHash  string
	maxAge    int
}

func prepareSession(userID string, now time.Time) (sessionCredentials, error) {
	return prepareSessionWithLimits(userID, now, false, false)
}

func prepareSessionWithLimits(userID string, now time.Time, multi, exportOnly bool) (sessionCredentials, error) {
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
	idle, hard := sessionLimits(multi, exportOnly)
	s := Session{ID: id, UserID: userID, CSRF: csrf, CreatedAt: now, ExpiresAt: now.Add(idle), HardExpiresAt: now.Add(hard), ExportOnly: exportOnly}
	return sessionCredentials{session: s, token: raw, tokenHash: hex.EncodeToString(hash[:]), csrfHash: hex.EncodeToString(csrfHash[:]), maxAge: int(hard / time.Second)}, nil
}

func (c *sessionCredentials) applyLimits(now time.Time, multi, exportOnly bool) {
	idle, hard := sessionLimits(multi, exportOnly)
	c.session.CreatedAt = now
	c.session.ExpiresAt = now.Add(idle)
	c.session.HardExpiresAt = now.Add(hard)
	c.session.ExportOnly = exportOnly
	c.maxAge = int(hard / time.Second)
}

func (c sessionCredentials) setCookies(w http.ResponseWriter, insecure bool) {
	secure := !insecure
	maxAge := c.maxAge
	if maxAge <= 0 {
		maxAge = int(SingleSessionHard / time.Second)
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: c.token, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: c.session.CSRF, Path: "/", HttpOnly: false, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

func MintSession(db *sql.DB, w http.ResponseWriter, userID string, insecure bool, now time.Time) (Session, error) {
	multi, err := isMultiMode(db)
	if err != nil {
		return Session{}, err
	}
	c, err := prepareSessionWithLimits(userID, now, multi, false)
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
	multi, err := isMultiMode(tx)
	if err != nil {
		return Session{}, err
	}
	c.applyLimits(now, multi, false)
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

// sessionOrgState is SQL over s and u: storage.OrgState of the account's org, for this session. An
// org open for exports still serves an export_only session. A session of an org that is pending or
// stopped is refused with ErrOrgUnknown or ErrOrgStopped, never answered as signed out.
var sessionOrgState = `CASE WHEN s.export_only=1 AND ` + exportOrg + ` THEN 1 WHEN s.export_only=1 AND ` + storage.OrgExportPending("u.org_id") + ` THEN 2 ELSE ` + storage.OrgState("u.org_id") + ` END`

// orgVerdict refuses a credential, otherwise good, whose account is paused or whose org does not serve.
func orgVerdict(status string, orgState int) error {
	switch {
	case orgState == storage.OrgStateDeleted:
		return ErrSignedOut
	case status == storage.AccountPaused || orgState == storage.OrgStateStopped:
		return ErrOrgStopped
	case orgState == storage.OrgStatePending:
		return ErrOrgUnknown
	}
	return nil
}

// ErrOrgUnknown: the account's org is pending (storage.OrgPending): KyIdentity's org feed was
// last read completely too long ago, or a restore's replay is running. Not SignedOut: the session,
// devices and keys stay, and the caller answers 503 until a feed read decides.
var ErrOrgUnknown = errors.New("org state unknown until the org feed is read")

func HasSessionCookie(r *http.Request) bool {
	_, err := r.Cookie(sessionCookie)
	return err == nil
}

// maxSessionCacheAge bounds how long a request-scoped cached session stays reusable without
// re-querying live revocation and user status from the database.
const maxSessionCacheAge = 100 * time.Millisecond

type cachedSessionKey struct{}

type cachedSession struct {
	db         *sql.DB
	session    Session
	createdRaw string
	expiresRaw string
	hardRaw    string
	checkedAt  time.Time
	multi      bool
	renewed    bool
}

// WithoutCachedSession strips any request-scoped cached session from ctx so downstream
// middleware re-queries the database (for example, RequireAdmin after reading the body).
func WithoutCachedSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, cachedSessionKey{}, (*cachedSession)(nil))
}

// CachedSessionUserID returns the user ID of a fresh session already verified on this request for db.
func CachedSessionUserID(r *http.Request, db *sql.DB) (string, bool) {
	cs, ok := r.Context().Value(cachedSessionKey{}).(*cachedSession)
	if !ok || cs == nil || cs.db != db || time.Since(cs.checkedAt) >= maxSessionCacheAge {
		return "", false
	}
	return cs.session.UserID, true
}

func ResolveSession(db *sql.DB, r *http.Request, now time.Time) (Session, error) {
	s, _, err := resolveSession(db, r, now, true)
	return s, err
}

// CheckSession validates intake priority without extending a session before the route runs.
func CheckSession(db *sql.DB, r *http.Request, now time.Time) (Session, error) {
	s, _, err := resolveSession(db, r, now, false)
	return s, err
}

// CheckSessionWithContext validates a session without extending it and stores the verified
// snapshot on the returned context so downstream middleware on the same request can skip
// repeating the sessions JOIN users query.
func CheckSessionWithContext(db *sql.DB, r *http.Request, now time.Time) (Session, context.Context, error) {
	s, cs, err := resolveSession(db, r, now, false)
	if err != nil {
		return Session{}, r.Context(), err
	}
	return s, context.WithValue(r.Context(), cachedSessionKey{}, cs), nil
}

// ResolveSessionCached returns the request's verified session, reusing a fresh snapshot already
// loaded earlier on the same request for db when within maxSessionCacheAge (running sliding
// renewal once if not yet run).
func ResolveSessionCached(db *sql.DB, r *http.Request, now time.Time) (Session, context.Context, error) {
	if cs, ok := r.Context().Value(cachedSessionKey{}).(*cachedSession); ok && cs != nil && cs.db == db && time.Since(cs.checkedAt) < maxSessionCacheAge {
		if cs.renewed {
			return cs.session, r.Context(), nil
		}
		s, err := renewSession(db, cs.session, cs.createdRaw, cs.expiresRaw, cs.hardRaw, cs.multi, now)
		if err != nil {
			return Session{}, WithoutCachedSession(r.Context()), err
		}
		next := *cs
		next.session = s
		next.renewed = true
		return s, context.WithValue(r.Context(), cachedSessionKey{}, &next), nil
	}
	s, cs, err := resolveSession(db, r, now, true)
	if err != nil {
		return Session{}, WithoutCachedSession(r.Context()), err
	}
	return s, context.WithValue(r.Context(), cachedSessionKey{}, cs), nil
}

// ErrSignedOut is the one session failure that means signed out: no cookie, a malformed token,
// or a session that is missing, revoked, expired or whose account is disabled or in a deleted org.
// ErrOrgStopped is answered 403. Any other error from a session lookup is the store failing; callers
// answer it with 503, never 401, so a passing outage cannot make a browser drop its key or show the
// sign-in page.
var ErrSignedOut = errors.New("unauthenticated")

// SignedOut reports whether err from a session lookup means the caller is signed out.
func SignedOut(err error) bool { return errors.Is(err, ErrSignedOut) }

// sessionRowErr maps a session row lookup error: no row is signed out, anything else is the store.
func sessionRowErr(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSignedOut
	}
	return fmt.Errorf("session lookup: %w", err)
}

// beforeSessionRenew is a test hook invoked in resolveSession right before the renewal UPDATE.
var beforeSessionRenew func()

func resolveSession(db *sql.DB, r *http.Request, now time.Time, renew bool) (Session, *cachedSession, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return Session{}, nil, ErrSignedOut
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return Session{}, nil, ErrSignedOut
	}
	h := sha256.Sum256(raw)
	var s Session
	var created, expires, hard, revoked, status, stepup, mode string
	var adminKnown, exportOnly, orgState int
	err = db.QueryRow(`SELECT s.id,s.user_id,s.created_at,s.expires_at,s.hard_expires_at,s.revoked_at,s.stepup_at,u.status,s.sso_issuer,s.sso_client_id,s.sso_subject,u.auth_secret_hash,u.account_kind,u.password_admin_known,s.export_only,u.org_id,COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single'),`+sessionOrgState+` FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?`, hex.EncodeToString(h[:])).Scan(&s.ID, &s.UserID, &created, &expires, &hard, &revoked, &stepup, &status, &s.SSOIssuer, &s.SSOClientID, &s.SSOSubject, &s.passwordHash, &s.AccountKind, &adminKnown, &exportOnly, &s.OrgID, &mode, &orgState)
	if err != nil {
		return Session{}, nil, sessionRowErr(err)
	}
	if revoked != "" || !standing(status) {
		return Session{}, nil, ErrSignedOut
	}
	s.PasswordChangeRequired = adminKnown != 0 && s.SSOIssuer == ""
	s.ExportOnly = exportOnly == 1
	multi := mode == "multi" || os.Getenv("KYNOTES_TENANCY") == "multi"
	createdAt, effectiveExpires, effectiveHard, ok := sessionBounds(created, expires, hard, s.ExportOnly, multi)
	if !ok || sessionExpired(now, effectiveExpires, effectiveHard, multi) {
		return Session{}, nil, ErrSignedOut
	}
	if multi && s.SSOIssuer == "" {
		return Session{}, nil, ErrSignedOut // a password sign-in from before multi mode refused them (N5)
	}
	if err := orgVerdict(status, orgState); err != nil {
		return Session{}, nil, err
	}
	s.CreatedAt = createdAt
	s.ExpiresAt = effectiveExpires
	s.HardExpiresAt = effectiveHard
	s.stepUpRaw = stepup
	if stepup != "" {
		s.StepUpAt, _ = time.Parse(time.RFC3339, stepup)
	}
	if renew {
		s, err = renewSession(db, s, created, expires, hard, multi, now)
		if err != nil {
			return Session{}, nil, err
		}
	}
	cs := &cachedSession{
		db:         db,
		session:    s,
		createdRaw: created,
		expiresRaw: expires,
		hardRaw:    hard,
		checkedAt:  time.Now(),
		multi:      multi,
		renewed:    renew,
	}
	return s, cs, nil
}

func renewSession(db *sql.DB, s Session, createdRaw, expiresRaw, hardRaw string, multi bool, now time.Time) (Session, error) {
	idle, _ := sessionLimits(multi, s.ExportOnly)
	desiredBase := now.UTC().Truncate(time.Second).Add(idle)
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			var revoked, status string
			var orgState int
			err := db.QueryRow(
				`SELECT s.expires_at,s.hard_expires_at,s.revoked_at,u.status,`+sessionOrgState+` FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?`,
				s.ID,
			).Scan(&expiresRaw, &hardRaw, &revoked, &status, &orgState)
			if err != nil {
				return Session{}, sessionRowErr(err)
			}
			if revoked != "" || !standing(status) {
				return Session{}, ErrSignedOut
			}
			if err := orgVerdict(status, orgState); err != nil {
				return Session{}, err
			}
		}
		storedExpires, err1 := time.Parse(time.RFC3339, expiresRaw)
		storedHard, err2 := time.Parse(time.RFC3339, hardRaw)
		_, effectiveExpires, effectiveHard, ok := sessionBounds(createdRaw, expiresRaw, hardRaw, s.ExportOnly, multi)
		if err1 != nil || err2 != nil || !ok || sessionExpired(now, effectiveExpires, effectiveHard, multi) {
			return Session{}, ErrSignedOut
		}
		s.ExpiresAt = effectiveExpires
		s.HardExpiresAt = effectiveHard

		desired := desiredBase
		if desired.After(effectiveHard) {
			desired = effectiveHard
		}
		target := effectiveExpires
		if desired.After(target) {
			target = desired
		}
		tightenHard := storedHard.After(effectiveHard)
		tightenExpires := storedExpires.After(target)
		if !tightenHard && !tightenExpires && target.Sub(effectiveExpires) < sessionRenewGranularity {
			return s, nil
		}
		if attempt > sessionRenewMaxRetries {
			return s, nil
		}
		if beforeSessionRenew != nil {
			beforeSessionRenew()
		}
		var (
			res sql.Result
			e   error
		)
		if tightenHard {
			res, e = db.ExecContext(
				storage.AtomicWrite(context.Background()),
				`UPDATE sessions SET expires_at=?,hard_expires_at=? WHERE id=? AND revoked_at='' AND expires_at=? AND hard_expires_at=?`,
				target.UTC().Format(time.RFC3339), effectiveHard.UTC().Format(time.RFC3339), s.ID, expiresRaw, hardRaw,
			)
		} else {
			res, e = db.ExecContext(
				storage.AtomicWrite(context.Background()),
				`UPDATE sessions SET expires_at=? WHERE id=? AND revoked_at='' AND expires_at=? AND hard_expires_at=?`,
				target.UTC().Format(time.RFC3339), s.ID, expiresRaw, hardRaw,
			)
		}
		if e != nil {
			return s, nil
		}
		n, err := res.RowsAffected()
		if err != nil {
			return s, nil
		}
		if n == 1 {
			s.ExpiresAt = target
			return s, nil
		}
	}
}

// RevokeSession ends one session and the push subscription its sign-in made.
func RevokeSession(db *sql.DB, s Session) error {
	tx, err := db.BeginTx(storage.OrgWrite(context.Background(), s.OrgID), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339), s.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM web_push_subscriptions WHERE session_id=?`, s.ID); err != nil {
		return err
	}
	return tx.Commit()
}
