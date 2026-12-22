package auth

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A session lookup the store could not complete is not a sign-out: every wrapper answers 503 with
// code "unavailable" and never runs the handler, so a browser keeps its key and its unsent edits.
func TestSessionWrappersAnswer503WhenTheStoreFails(t *testing.T) {
	wrappers := map[string]func(*sql.DB, http.Handler) http.Handler{
		"RequireAccount":          RequireAccount,
		"RequireSession":          RequireSession,
		"RequireEveryday":         RequireEveryday,
		"RequireEither":           RequireEither,
		"RequireAdmin":            RequireAdmin,
		"RequireStepUp":           RequireStepUp,
		"RequireUserActionStepUp": RequireUserActionStepUp,
	}
	for name, wrap := range wrappers {
		t.Run(name, func(t *testing.T) {
			f := newSessionFixture(t)
			_, r := mintFixtureSession(t, &f, time.Now().UTC(), true)
			f.close() // the store is gone: every lookup now fails with something other than "no row"
			ran := false
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header = r.Header
			wrap(f.db, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true })).ServeHTTP(rec, req)
			if ran || rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"unavailable"`) || rec.Header().Get("Retry-After") == "" {
				t.Fatalf("ran=%v status=%d retry=%q body=%s", ran, rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
			}
		})
	}
}

// The administrator's role lookup failing after the session resolved is the store, not a demotion.
func TestRequireAdminAnswers503WhenTheRoleLookupFails(t *testing.T) {
	db, done := openCeilingFixture(t, false)
	defer done()
	seedCeilingUser(t, db, "usr_admin", "admin", KindAdmin, "", "", "")
	w := httptest.NewRecorder()
	if _, err := MintSession(db, w, "usr_admin", true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	req := reqWithCookies(w.Result().Cookies())
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	rec := httptest.NewRecorder()
	RequireAdmin(db, ok).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("live admin: %d %s", rec.Code, rec.Body.String())
	}
	// Only the role query reads this column; the session lookup still succeeds.
	if _, err := db.Exec(`ALTER TABLE sessions DROP COLUMN sso_app_admin`); err != nil {
		t.Fatal(err)
	}
	ran := false
	rec = httptest.NewRecorder()
	RequireAdmin(db, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true })).ServeHTTP(rec, reqWithCookies(w.Result().Cookies()))
	if ran || rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"unavailable"`) {
		t.Fatalf("ran=%v status=%d body=%s", ran, rec.Code, rec.Body.String())
	}
}

// Real sign-outs keep their answers: no cookie, a malformed or unknown token, a revoked or expired
// session and a disabled account are all 401 "unauthenticated" on a healthy store.
func TestSessionWrappersKeep401WhenSignedOut(t *testing.T) {
	cases := map[string]func(t *testing.T, f *sessionFixture, r *http.Request){
		"no cookie": func(t *testing.T, f *sessionFixture, r *http.Request) { r.Header.Del("Cookie") },
		"malformed": func(t *testing.T, f *sessionFixture, r *http.Request) {
			r.Header.Set("Cookie", sessionCookie+"=not-a-token")
		},
		"unknown token": func(t *testing.T, f *sessionFixture, r *http.Request) {
			r.Header.Set("Cookie", sessionCookie+"=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		},
		"revoked": func(t *testing.T, f *sessionFixture, r *http.Request) {
			mustExec(t, f, `UPDATE sessions SET revoked_at='2026-01-01T00:00:00Z'`)
		},
		"expired": func(t *testing.T, f *sessionFixture, r *http.Request) {
			mustExec(t, f, `UPDATE sessions SET expires_at='2000-01-01T00:00:00Z'`)
		},
		"disabled account": func(t *testing.T, f *sessionFixture, r *http.Request) {
			mustExec(t, f, `UPDATE users SET status='disabled'`)
		},
	}
	for name, spoil := range cases {
		for wname, wrap := range map[string]func(*sql.DB, http.Handler) http.Handler{"RequireAccount": RequireAccount, "RequireEither": RequireEither, "RequireAdmin": RequireAdmin} {
			t.Run(name+"/"+wname, func(t *testing.T) {
				f := newSessionFixture(t)
				defer f.close()
				_, base := mintFixtureSession(t, &f, time.Now().UTC(), true)
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				req.Header = base.Header.Clone()
				spoil(t, &f, req)
				ran := false
				rec := httptest.NewRecorder()
				wrap(f.db, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true })).ServeHTTP(rec, req)
				if ran || rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"unauthenticated"`) {
					t.Fatalf("ran=%v status=%d body=%s", ran, rec.Code, rec.Body.String())
				}
			})
		}
	}
}

func mustExec(t *testing.T, f *sessionFixture, q string) {
	t.Helper()
	if _, err := f.db.Exec(q); err != nil {
		t.Fatal(err)
	}
}
