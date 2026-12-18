package auth

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type sessionFixture struct {
	db      *sql.DB
	session Session
	close   func()
}

func newSessionFixture(t *testing.T) sessionFixture {
	t.Helper()
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_session','session','hash','salt',100000,'now','now')`)
	if err != nil {
		t.Fatal(err)
	}
	f := sessionFixture{db: s.DB(), close: func() { _ = s.Close() }}
	return f
}

func mintFixtureSession(t *testing.T, f *sessionFixture, now time.Time, insecure bool) (*httptest.ResponseRecorder, http.Request) {
	t.Helper()
	w := httptest.NewRecorder()
	f.session, _ = MintSession(f.db, w, "usr_session", insecure, now)
	var r http.Request
	r.Header = make(http.Header)
	for _, c := range w.Result().Cookies() {
		r.AddCookie(c)
	}
	return w, r
}

func TestLoginSucceedsAndSetsBothCookies(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	w, _ := mintFixtureSession(t, &f, time.Now().UTC(), true)
	if len(w.Result().Cookies()) != 2 {
		t.Fatalf("cookies=%d", len(w.Result().Cookies()))
	}
}

func TestSessionCookieIsHttpOnlySecureLax(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	w, _ := mintFixtureSession(t, &f, time.Now().UTC(), false)
	var c *http.Cookie
	for _, x := range w.Result().Cookies() {
		if x.Name == sessionCookie {
			c = x
		}
	}
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad session cookie %#v", c)
	}
}

func TestCSRFCookieIsReadableByJS(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	w, _ := mintFixtureSession(t, &f, time.Now().UTC(), false)
	for _, c := range w.Result().Cookies() {
		if c.Name == csrfCookie && c.HttpOnly {
			t.Fatal("csrf cookie is HttpOnly")
		}
	}
}

func TestMutatingRequestWithoutCSRFHeaderIsRejected(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: "session"})
	r.AddCookie(&http.Cookie{Name: csrfCookie, Value: "csrf"})
	if CheckCSRF(r) == nil {
		t.Fatal("missing CSRF header accepted")
	}
}

func TestSessionSlidesOnlyPastGranularity(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	now := time.Now().UTC().Truncate(time.Second)
	_, r := mintFixtureSession(t, &f, now, true)
	before := f.session.ExpiresAt
	if _, err := ResolveSession(f.db, &r, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var exp string
	_ = f.db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, f.session.ID).Scan(&exp)
	if exp != before.Format(time.RFC3339) {
		t.Fatal("session slid too early")
	}
	if _, err := ResolveSession(f.db, &r, now.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var changed string
	_ = f.db.QueryRow(`SELECT expires_at FROM sessions WHERE id=?`, f.session.ID).Scan(&changed)
	if changed == exp {
		t.Fatal("session did not slide")
	}
}

func TestSessionExpiresAfterIdleTimeout(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	now := time.Now().UTC()
	_, r := mintFixtureSession(t, &f, now, true)
	_, _ = f.db.Exec(`UPDATE sessions SET expires_at=? WHERE id=?`, now.Add(-time.Second).Format(time.RFC3339), f.session.ID)
	if _, err := ResolveSession(f.db, &r, now); err == nil {
		t.Fatal("idle session accepted")
	}
}

func TestSessionExpiresAtHardLifetimeDespiteActivity(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	now := time.Now().UTC()
	_, r := mintFixtureSession(t, &f, now, true)
	if _, err := ResolveSession(f.db, &r, now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("hard-expired session accepted")
	}
}

func TestRevokedSessionIsRejectedImmediately(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	now := time.Now().UTC()
	_, r := mintFixtureSession(t, &f, now, true)
	_, _ = f.db.Exec(`UPDATE sessions SET revoked_at='now' WHERE id=?`, f.session.ID)
	if _, err := ResolveSession(f.db, &r, now); err == nil {
		t.Fatal("revoked session accepted")
	}
}

func TestLockoutAfterThreeFailedLogins(t *testing.T) {
	l := NewLockout(3, time.Minute, 10)
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !l.Try("user\x00ip", now) {
			t.Fatal("early lock")
		}
		l.Fail("user\x00ip", now)
	}
	if l.Try("user\x00ip", now) {
		t.Fatal("lockout absent")
	}
}

func TestLockoutIsScopedToUsernameAndIP(t *testing.T) {
	l := NewLockout(1, time.Minute, 10)
	now := time.Now()
	if !l.Try("a\x001.1.1.1", now) {
		t.Fatal()
	}
	l.Fail("a\x001.1.1.1", now)
	if !l.Try("b\x001.1.1.1", now) || !l.Try("a\x002.2.2.2", now) {
		t.Fatal("lockout scope leaked")
	}
}

func TestLockoutTableShedsNewKeysWithoutEvictingLiveLockouts(t *testing.T) {
	l := NewLockout(1, time.Hour, 2)
	now := time.Now()
	if !l.Try("live", now) {
		t.Fatal()
	}
	l.Fail("live", now)
	if !l.Try("other", now) {
		t.Fatal()
	}
	l.Fail("other", now)
	if l.Try("new", now) {
		t.Fatal("capacity did not shed new key")
	}
	if l.Try("live", now) {
		t.Fatal("live lockout was evicted")
	}
}

func TestDisabledUserCannotUseValidSessionOrDevice(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	now := time.Now().UTC()
	_, r := mintFixtureSession(t, &f, now, true)
	_, _ = f.db.Exec(`UPDATE users SET status='disabled' WHERE id='usr_session'`)
	if _, err := ResolveSession(f.db, &r, now); err == nil {
		t.Fatal("disabled user session accepted")
	}
}

// The writing transaction must see what the middleware could not: changes committed after it ran.
func TestRecheckTxSeesCommitsAfterMiddleware(t *testing.T) {
	f := newSessionFixture(t)
	defer f.close()
	now := time.Now().UTC()
	_, r := mintFixtureSession(t, &f, now, true)
	if _, err := f.db.Exec(`UPDATE sessions SET stepup_at=? WHERE id=?`, now.Format(time.RFC3339), f.session.ID); err != nil {
		t.Fatal(err)
	}
	s, err := ResolveSession(f.db, &r, now)
	if err != nil {
		t.Fatal(err)
	}
	recheck := func(change string) (string, error, error) {
		t.Helper()
		if change != "" {
			if _, err := f.db.Exec(change, s.ID); err != nil {
				t.Fatal(err)
			}
		}
		tx, err := f.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		hash, sessErr := RecheckSessionTx(tx, s, now)
		return hash, sessErr, RecheckUserStepUpTx(tx, s, now)
	}
	if hash, sessErr, stepErr := recheck(""); hash != "hash" || sessErr != nil || stepErr != nil {
		t.Fatalf("unchanged: %q %v %v", hash, sessErr, stepErr)
	}
	if _, sessErr, stepErr := recheck(`UPDATE users SET auth_secret_hash='changed' WHERE id=(SELECT user_id FROM sessions WHERE id=?)`); sessErr != nil || stepErr != ErrStepUpInvalid {
		t.Fatalf("password changed: %v %v", sessErr, stepErr)
	}
	if _, err := f.db.Exec(`UPDATE users SET auth_secret_hash='hash'`); err != nil {
		t.Fatal(err)
	}
	if _, _, stepErr := recheck(`UPDATE sessions SET stepup_at='' WHERE id=?`); stepErr != ErrStepUpInvalid {
		t.Fatalf("step-up cleared: %v", stepErr)
	}
	if _, sessErr, stepErr := recheck(`UPDATE sessions SET revoked_at='now' WHERE id=?`); sessErr != ErrSessionInvalid || stepErr != ErrSessionInvalid {
		t.Fatalf("revoked: %v %v", sessErr, stepErr)
	}
}

func TestResolveSessionCachedExpiresByAge(t *testing.T) {
	for _, action := range []struct {
		name string
		sql  string
	}{
		{"revoked_session", `UPDATE sessions SET revoked_at='2026-01-01T00:00:00Z' WHERE id=?`},
		{"disabled_user", `UPDATE users SET status='disabled' WHERE id=(SELECT user_id FROM sessions WHERE id=?)`},
	} {
		t.Run(action.name, func(t *testing.T) {
			f := newSessionFixture(t)
			defer f.close()
			now := time.Now().UTC()
			_, r := mintFixtureSession(t, &f, now, true)

			_, ctx, err := CheckSessionWithContext(f.db, &r, now)
			if err != nil {
				t.Fatal(err)
			}
			req := r.WithContext(ctx)
			if uid, ok := CachedSessionUserID(req, f.db); !ok || uid != "usr_session" {
				t.Fatalf("fresh CachedSessionUserID = %q, %v; want usr_session, true", uid, ok)
			}

			// Age the cached snapshot past maxSessionCacheAge, then revoke/disable in the DB.
			cs := req.Context().Value(cachedSessionKey{}).(*cachedSession)
			cs.checkedAt = time.Now().Add(-maxSessionCacheAge - time.Millisecond)

			if _, err := f.db.Exec(action.sql, f.session.ID); err != nil {
				t.Fatal(err)
			}
			if _, ok := CachedSessionUserID(req, f.db); ok {
				t.Fatal("stale cached session accepted by CachedSessionUserID")
			}
			_, nextCtx, err := ResolveSessionCached(f.db, req, now)
			if err == nil {
				t.Fatalf("stale cached session accepted after %s", action.name)
			}
			if _, ok := CachedSessionUserID(req.WithContext(nextCtx), f.db); ok {
				t.Fatal("failed ResolveSessionCached did not clear cached session")
			}
		})
	}
}
