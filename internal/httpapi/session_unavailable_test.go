package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func signedInAdmin(t *testing.T) (*http.ServeMux, func(method, path string) *httptest.ResponseRecorder, func(string)) {
	t.Helper()
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	adminID, _ := createAdminUser(t, db)
	rec := httptest.NewRecorder()
	s, err := auth.MintSession(db, rec, adminID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	do := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-CSRF-Token", s.CSRF)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return mux, do, exec
}

func wantUnavailable(t *testing.T, what string, rr *httptest.ResponseRecorder) {
	t.Helper()
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), `"unavailable"`) || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("%s: %d retry=%q %s", what, rr.Code, rr.Header().Get("Retry-After"), rr.Body)
	}
}

// GET /auth/session is what the web app checks at startup: a role lookup the store could not
// finish is 503, never the 401 that would make the browser forget its key.
func TestSessionRouteAnswers503WhenTheRoleLookupFails(t *testing.T) {
	mux, do, exec := signedInAdmin(t)
	if rr := do(http.MethodGet, "/api/v1/auth/session"); rr.Code != http.StatusOK {
		t.Fatalf("live session: %d %s", rr.Code, rr.Body)
	}
	anon := httptest.NewRecorder()
	mux.ServeHTTP(anon, httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil))
	if anon.Code != http.StatusUnauthorized {
		t.Fatalf("no cookie: %d %s", anon.Code, anon.Body)
	}
	// Only the role query reads this column: the session itself still resolves.
	exec(`ALTER TABLE sessions DROP COLUMN sso_app_admin`)
	wantUnavailable(t, "role lookup failed", do(http.MethodGet, "/api/v1/auth/session"))
}

// A sign-out whose revocation does not commit leaves the session working, so it must not clear the
// cookies or answer success: 503, and a retry once the store is back really ends the session.
func TestSignOutDuringAnOutageKeepsTheSessionAndItsCookies(t *testing.T) {
	for _, path := range []string{"/api/v1/auth/logout", "/api/v1/auth/logout-all"} {
		t.Run(path, func(t *testing.T) {
			_, do, exec := signedInAdmin(t)
			if storage.OnPostgresTest() {
				exec(`CREATE FUNCTION refuse_revoke() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'store unavailable'; END $$; CREATE TRIGGER refuse_revoke BEFORE UPDATE OF revoked_at ON sessions FOR EACH ROW EXECUTE FUNCTION refuse_revoke()`)
			} else {
				exec(`CREATE TRIGGER refuse_revoke BEFORE UPDATE OF revoked_at ON sessions BEGIN SELECT RAISE(ABORT, 'store unavailable'); END`)
			}
			rr := do(http.MethodPost, path)
			wantUnavailable(t, "revoke failed", rr)
			if got := rr.Header().Values("Set-Cookie"); len(got) != 0 {
				t.Fatalf("cookies changed by an unfinished sign-out: %q", got)
			}
			if !strings.Contains(rr.Body.String(), "not signed out") {
				t.Fatalf("answer does not say the sign-out is unfinished: %s", rr.Body)
			}
			if rr := do(http.MethodGet, "/api/v1/auth/session"); rr.Code != http.StatusOK {
				t.Fatalf("session after the failed sign-out: %d %s", rr.Code, rr.Body)
			}
			exec(`DROP TRIGGER refuse_revoke` + map[bool]string{true: ` ON sessions`}[storage.OnPostgresTest()])
			if rr := do(http.MethodPost, path); rr.Code != http.StatusNoContent {
				t.Fatalf("retry: %d %s", rr.Code, rr.Body)
			}
			if rr := do(http.MethodGet, "/api/v1/auth/session"); rr.Code != http.StatusUnauthorized {
				t.Fatalf("session after the retried sign-out: %d %s", rr.Code, rr.Body)
			}
		})
	}
}

// An administrator request with a body is checked at intake: the store failing there is 503,
// while a token the store does not know stays 401 and a paused administrator's is 403.
func TestAdminIntakeAnswers503WhenTheStoreFails(t *testing.T) {
	db, _ := setupTestDB(t)
	adminID, _ := createAdminUser(t, db)
	rec := httptest.NewRecorder()
	if _, err := auth.MintSession(db, rec, adminID, true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	ran := false
	h := limitDatabaseRequests(nil, DatabaseRequestSlots(4), 0, config.Server{}, db, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true }))
	post := func(cookies []*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/users", strings.NewReader(`{}`))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}
	unknown := []*http.Cookie{{Name: "kynotes_session", Value: strings.Repeat("A", 43)}}
	if rr := post(unknown); rr.Code != http.StatusUnauthorized || ran {
		t.Fatalf("unknown token: ran=%v %d %s", ran, rr.Code, rr.Body)
	}
	if _, err := db.Exec(`UPDATE users SET status=? WHERE id=?`, storage.AccountPaused, adminID); err != nil {
		t.Fatal(err)
	}
	if rr := post(rec.Result().Cookies()); rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), `"org_not_active"`) || ran {
		t.Fatalf("paused: ran=%v %d %s", ran, rr.Code, rr.Body)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	rr := post(rec.Result().Cookies())
	if ran {
		t.Fatal("the handler ran without a verified caller")
	}
	wantUnavailable(t, "store closed", rr)
}

// A step-up callback whose session lookup fails in the store (the one-use state is already taken)
// asks for a fresh sign-in; it never reports the session as changed.
func TestSSOStepUpCallbackRestartsWhenTheSessionLookupFails(t *testing.T) {
	f, cookies := reauthFixture(t)
	_, callback := reauthStart(f, cookies)
	// Only the session lookup reads this column before the callback answers.
	if _, err := f.db.Exec(`ALTER TABLE users DROP COLUMN password_admin_known`); err != nil {
		t.Fatal(err)
	}
	r := f.send(callback)
	if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), `"invalid_state"`) {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

// A sign-out that would leave a presented credential alive reports no success: a device credential
// sent with the session cookie is refused, and the session and its cookies stay as they were.
func TestSignOutRefusesADeviceCredentialItWouldNotEnd(t *testing.T) {
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	adminID, _ := createAdminUser(t, db)
	rec := httptest.NewRecorder()
	s, err := auth.MintSession(db, rec, adminID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, device bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("X-CSRF-Token", s.CSRF)
		if device {
			req.Header.Set("X-Kynotes-Device-Id", "dev_x")
			req.Header.Set("X-Kynotes-Device-Secret", "secret")
		}
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}
	rr := do(http.MethodPost, "/api/v1/auth/logout", true)
	if rr.Code != http.StatusBadRequest || len(rr.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("mixed credentials: %d cookies=%q %s", rr.Code, rr.Header().Values("Set-Cookie"), rr.Body)
	}
	if rr := do(http.MethodGet, "/api/v1/auth/session", false); rr.Code != http.StatusOK {
		t.Fatalf("session after the refused sign-out: %d", rr.Code)
	}
	if rr := do(http.MethodPost, "/api/v1/auth/logout", false); rr.Code != http.StatusNoContent {
		t.Fatalf("cookie-only sign-out: %d %s", rr.Code, rr.Body)
	}
}

// The page recovers a lost CSRF cookie without exempting sign-out: the session read re-issues it.
func TestSessionReadReissuesALostCSRFCookie(t *testing.T) {
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	adminID, _ := createAdminUser(t, db)
	rec := httptest.NewRecorder()
	s, err := auth.MintSession(db, rec, adminID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "kynotes_session" {
			session = c
		}
	}
	send := func(method, path, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.AddCookie(session)
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}
	if rr := send(http.MethodPost, "/api/v1/auth/logout", ""); rr.Code != http.StatusForbidden {
		t.Fatalf("sign-out without a token: %d", rr.Code)
	}
	rr := send(http.MethodGet, "/api/v1/auth/session", "")
	var reissued string
	for _, c := range rr.Result().Cookies() {
		if c.Name == "csrf_token" {
			reissued = c.Value
		}
	}
	if rr.Code != http.StatusOK || reissued != s.CSRF {
		t.Fatalf("session read: %d csrf=%q want %q", rr.Code, reissued, s.CSRF)
	}
	if rr := send(http.MethodPost, "/api/v1/auth/logout", reissued); rr.Code != http.StatusNoContent {
		t.Fatalf("sign-out with the re-issued token: %d %s", rr.Code, rr.Body)
	}
}
