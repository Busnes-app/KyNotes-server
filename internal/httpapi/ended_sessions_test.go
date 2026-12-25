package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const lastSessionCookie = "kynotes_last_session"

// endedAnswer is what the page's session check hears: the reason and the session it names.
func endedAnswer(t *testing.T, res *httptest.ResponseRecorder) (reason, mark string) {
	t.Helper()
	var out struct {
		Error struct{ Code, Reason, SessionMark string }
	}
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s: %v", res.Code, res.Body, err)
	}
	if res.Code != 401 || out.Error.Code != "unauthenticated" {
		t.Fatalf("the session check: %d %s", res.Code, res.Body)
	}
	return out.Error.Reason, out.Error.SessionMark
}

// openPage is the page's start-up check. It returns the answer and the browser's cookies after it.
func (p *pauseFixture) openPage(cookies []*http.Cookie) (*httptest.ResponseRecorder, []*http.Cookie) {
	p.t.Helper()
	req := httptest.NewRequest("GET", "/api/v1/auth/session", nil)
	req.Header.Set("X-Kynotes-Start", "1")
	return p.ask(req, cookies)
}

func (p *pauseFixture) ask(req *http.Request, cookies []*http.Cookie) (*httptest.ResponseRecorder, []*http.Cookie) {
	p.t.Helper()
	res := p.send(withCookies(req, cookies))
	jar := map[string]*http.Cookie{}
	for _, c := range append(cookies[:len(cookies):len(cookies)], res.Result().Cookies()...) {
		jar[c.Name] = c
	}
	var left []*http.Cookie
	for _, c := range jar {
		if c.MaxAge >= 0 {
			left = append(left, c)
		}
	}
	return res, left
}

// only keeps the cookies a browser still has when the session's own have run out.
func only(cookies []*http.Cookie, name string) (kept []*http.Cookie) {
	for _, c := range cookies {
		if c.Name == name {
			kept = append(kept, c)
		}
	}
	return kept
}

// openedOnce signs in, opens the page and returns its cookies and the session's mark.
func (p *pauseFixture) openedOnce() ([]*http.Cookie, string) {
	p.t.Helper()
	res, cookies := p.openPage(p.cookies)
	ok200(p.t, "open", res)
	var out struct{ SessionMark string }
	if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil || out.SessionMark == "" {
		p.t.Fatalf("the session's mark: %s (%v)", res.Body, err)
	}
	return cookies, out.SessionMark
}

// A browser whose session was ended on purpose hears it once, with the mark of that session, also days later
// when only the last session's cookie is left. An expiry, a stopped organization and a session nobody ended
// stay a plain 401.
func TestABrowserLearnsOnceThatItsSessionWasEnded(t *testing.T) {
	// restored is what a restore does to every session, days ago, with the clean-up runs since.
	restored := func(p *pauseFixture) {
		tx, err := p.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := storage.RevokeRestoredCredentials(t.Context(), tx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		past := time.Now().UTC().Add(-3 * 24 * time.Hour).Format(time.RFC3339)
		if _, err := p.db.Exec(`UPDATE sessions SET revoked_at=?,hard_expires_at=?`, past, past); err != nil {
			t.Fatal(err)
		}
		if _, err := storage.RunGC(p.db, nil, time.Now().UTC(), time.Hour, false); err != nil {
			t.Fatal(err)
		}
	}
	noObjects := func(context.Context, string, func(context.Context) error) error { return nil }
	for name, c := range map[string]struct {
		end   func(p *pauseFixture, cookies []*http.Cookie)
		ended bool
	}{
		"signed out by KyIdentity": {func(p *pauseFixture, _ []*http.Cookie) { ok200(t, "logout", p.logoutFor(nil)) }, true},
		"its session alone": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "logout", p.logoutNaming("org_a", "", "sid-browser", nil))
		}, true},
		"asked to sign in again": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "logout", p.logoutFor("sign_in_again"))
			p.expired("the phone keeps its data")
		}, true},
		"for a reason not known here": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "logout", p.logoutFor("something_new"))
			p.revoked("the phone erases")
		}, true},
		"organization stopped, then disabled": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "stop", p.logoutFor("org_not_active"))
			ok200(t, "disable", p.update("user.updated", 2, false, nil))
		}, true},
		"organization stopped, then signed out": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "stop", p.logoutFor("org_not_active"))
			ok200(t, "logout", p.logoutFor("sign_in_again"))
		}, true},
		"disabled": {func(p *pauseFixture, _ []*http.Cookie) { ok200(t, "disable", p.update("user.updated", 2, false, nil)) }, true},
		"removed":  {func(p *pauseFixture, _ []*http.Cookie) { ok200(t, "remove", p.update("user.deleted", 2, false, nil)) }, true},
		"erased, account gone": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "erase", p.update("user.erased", 5, false, nil))
			if err := storage.EraseMembers(t.Context(), p.db); err != nil {
				t.Fatal(err)
			}
			if n := count(t, p.db, `SELECT count(*) FROM sessions`); n != 0 {
				t.Fatalf("%d sessions left", n)
			}
		}, true},
		"organization deleted": {func(p *pauseFixture, _ []*http.Cookie) {
			p.at("deleted", true)
			if err := p.orgPoll.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := p.purge(noObjects); err != nil {
				t.Fatal(err)
			}
		}, true},
		"signed out everywhere": {func(p *pauseFixture, _ []*http.Cookie) {
			res := p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-other"})
			other := res.Result().Cookies()
			req := withCookies(httptest.NewRequest("POST", "/api/v1/auth/logout-all", nil), other)
			req.Header.Set("X-CSRF-Token", responseCookie(res, "csrf_token").Value)
			if res := p.send(req); res.Code != 204 {
				t.Fatalf("sign out everywhere: %d %s", res.Code, res.Body)
			}
		}, true},
		"ran out, then disabled": {func(p *pauseFixture, _ []*http.Cookie) {
			past := time.Now().UTC().Add(-3 * 24 * time.Hour)
			if _, err := p.db.Exec(`UPDATE sessions SET expires_at=?,hard_expires_at=?`, past.Format(time.RFC3339), past.Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ {
				if _, err := storage.RunGC(p.db, nil, time.Now().UTC(), time.Hour, false); err != nil {
					t.Fatal(err)
				}
			}
			if live := liveSessions(t, p.db); live != 0 || count(t, p.db, `SELECT count(*) FROM sessions`) == 0 {
				t.Fatalf("%d live sessions, or none kept", live)
			}
			ok200(t, "disable", p.update("user.updated", 2, false, nil))
		}, true},
		"restored, then disabled": {func(p *pauseFixture, _ []*http.Cookie) {
			restored(p)
			ok200(t, "disable", p.update("user.updated", 2, false, nil))
		}, true},
		"restored, then erased": {func(p *pauseFixture, _ []*http.Cookie) {
			restored(p)
			ok200(t, "erase", p.update("user.erased", 5, false, nil))
			if err := storage.EraseMembers(t.Context(), p.db); err != nil {
				t.Fatal(err)
			}
		}, true},
		"restored, then organization deleted": {func(p *pauseFixture, _ []*http.Cookie) {
			restored(p)
			p.at("deleted", true)
			if err := p.orgPoll.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := p.purge(noObjects); err != nil {
				t.Fatal(err)
			}
		}, true},

		"restored": {func(p *pauseFixture, _ []*http.Cookie) { restored(p) }, false},
		"ran out": {func(p *pauseFixture, _ []*http.Cookie) {
			if _, err := p.db.Exec(`UPDATE sessions SET expires_at='2020-01-01T00:00:00Z',hard_expires_at='2020-01-01T00:00:00Z'`); err != nil {
				t.Fatal(err)
			}
		}, false},
		"organization stopped, not known here": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "logout", p.logoutFor("org_not_active"))
		}, false},
		"ended 31 days ago": {func(p *pauseFixture, _ []*http.Cookie) {
			ok200(t, "logout", p.logoutFor(nil))
			if _, err := storage.RunGC(p.db, nil, time.Now().UTC().Add(storage.EndedSessionsKept+time.Hour), time.Hour, false); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		for _, closed := range []bool{false, true} {
			when := name
			if closed {
				when += ", opened days later"
			}
			t.Run(when, func(t *testing.T) {
				p := newPauseFixture(t)
				cookies, mark := p.openedOnce()
				if last := only(cookies, lastSessionCookie); len(last) != 1 || !last[0].HttpOnly || last[0].Path != "/api/" || last[0].MaxAge != 30*24*3600 || last[0].SameSite != http.SameSiteLaxMode || last[0].Value == only(cookies, "kynotes_session")[0].Value {
					t.Fatalf("the last session's cookie: %v", last)
				}
				c.end(p, cookies)
				if closed {
					cookies = only(cookies, lastSessionCookie)
				}
				res, left := p.openPage(cookies)
				reason, got := endedAnswer(t, res)
				if !c.ended {
					if reason != "" || got != "" || len(left) != len(cookies) {
						t.Errorf("reason %q, mark %q, %d of %d cookies left", reason, got, len(left), len(cookies))
					}
					return
				}
				if reason != "ended" || got != mark {
					t.Errorf("reason %q, mark %q, want %q", reason, got, mark)
				}
				if len(left) != 0 {
					t.Errorf("cookies left: %v", left)
				}
				res, _ = p.openPage(left)
				if reason, _ := endedAnswer(t, res); reason != "" {
					t.Errorf("said again: %q", reason)
				}
				// The answer was lost: the same cookies are told again.
				res, _ = p.openPage(cookies)
				if reason, _ := endedAnswer(t, res); reason != "ended" {
					t.Errorf("after a lost answer: %q", reason)
				}
			})
		}
	}
}

// Every other session check, such as an open tab's, gets a plain 401 and leaves the answer to the next start.
func TestOnlyAStartingPageIsToldThatItsSessionWasEnded(t *testing.T) {
	p := newPauseFixture(t)
	cookies, mark := p.openedOnce()
	ok200(t, "logout", p.logoutFor(nil))
	for range 2 {
		res, left := p.ask(httptest.NewRequest("GET", "/api/v1/auth/session", nil), cookies)
		if reason, got := endedAnswer(t, res); reason != "" || got != "" || len(left) != len(cookies) || len(res.Result().Cookies()) != 0 {
			t.Errorf("reason %q, mark %q, %d of %d cookies left", reason, got, len(left), len(cookies))
		}
	}
	res, _ := p.openPage(cookies)
	if reason, got := endedAnswer(t, res); reason != "ended" || got != mark {
		t.Errorf("the next start: reason %q, mark %q, want %q", reason, got, mark)
	}
}

// Only the session the browser's own cookie names is spoken of, and a stopped organization or a live session comes first.
func TestAnEndedSessionIsSpokenOfOnlyToItsBrowser(t *testing.T) {
	p := newPauseFixture(t)
	cookies, _ := p.openedOnce()
	ok200(t, "logout", p.logoutNaming("org_a", "", "sid-browser", nil))

	// Somebody else signed in here since: their session is live, and the older cookie is not looked at.
	next := p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-next"}).Result().Cookies()
	if last := only(next, lastSessionCookie); len(last) != 1 || last[0].Value == only(cookies, lastSessionCookie)[0].Value {
		t.Errorf("a new sign-in doesn't replace the last session: %v", last)
	}
	next = append(only(next, "kynotes_session"), only(cookies, lastSessionCookie)...)
	res, _ := p.openPage(next)
	ok200(t, "a live session beside an ended one", res)
	if _, err := p.db.Exec(`UPDATE sessions SET expires_at='2020-01-01T00:00:00Z' WHERE sso_sid='sid-next'`); err != nil {
		t.Fatal(err)
	}
	res, _ = p.openPage(next)
	if reason, _ := endedAnswer(t, res); reason != "" {
		t.Errorf("a session that ran out was called ended, by the older cookie")
	}
	for _, value := range []string{"", "x", "not-a-hash", auth.SessionMark("ses_1")} {
		res, _ = p.openPage([]*http.Cookie{{Name: lastSessionCookie, Value: value}})
		if reason, _ := endedAnswer(t, res); reason != "" {
			t.Errorf("cookie %q: %q", value, reason)
		}
	}
	// The table can't be read: no answer either way, and the cookies stay for the next try.
	if _, err := p.db.Exec(`ALTER TABLE ended_sessions RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	res, left := p.openPage(cookies)
	if res.Code != 503 || len(left) != len(cookies) {
		t.Errorf("table unreadable: %d %s, %d of %d cookies left", res.Code, res.Body, len(left), len(cookies))
	}
	// What can't be a token's hash is never looked up.
	for _, value := range []string{"x", strings.Repeat("A", 64), strings.Repeat("a", 65)} {
		if res, _ := p.openPage([]*http.Cookie{{Name: lastSessionCookie, Value: value}}); res.Code != 401 {
			t.Errorf("cookie %q: %d %s", value, res.Code, res.Body)
		}
	}
	if _, err := p.db.Exec(`ALTER TABLE away RENAME TO ended_sessions`); err != nil {
		t.Fatal(err)
	}

	q := newPauseFixture(t)
	cookies, _ = q.openedOnce()
	q.at("suspended", true)
	ok200(t, "logout", q.logoutFor("org_not_active"))
	if res, left := q.openPage(cookies); res.Code != 403 || authErrorCode(t, res) != "org_not_active" || len(left) != len(cookies) {
		t.Errorf("stopped: %d %s, %d of %d cookies left", res.Code, res.Body, len(left), len(cookies))
	}
}

func liveSessions(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	n, err := storage.LiveSessionsTx(tx, `1=1`)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// The row of a session that ran out stays, and is no sign-in: a logout doesn't count it.
func TestALogoutCountsNoSessionThatRanOut(t *testing.T) {
	p := newPauseFixture(t)
	p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-next"})
	for _, at := range []string{"expires_at", "hard_expires_at"} {
		p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": at})
		if _, err := p.db.Exec(`UPDATE sessions SET `+at+`='2020-01-01T00:00:00Z' WHERE sso_sid=?`, at); err != nil {
			t.Fatal(err)
		}
	}
	ok200(t, "logout", p.logoutFor(nil))
	if n := count(t, p.db, `SELECT count(*) FROM audit_events WHERE event='auth.sso_logout' AND reason_code LIKE 'sessions=2,%'`); n != 1 {
		t.Error("the logout didn't count the two live sessions")
	}
	if n := count(t, p.db, `SELECT count(*) FROM ended_sessions`); n != 4 {
		t.Errorf("%d noted, want all four", n)
	}
}

// The person's own sign-out takes the last session's cookie along and records nothing.
func TestOwnSignOutForgetsTheLastSession(t *testing.T) {
	p := newPauseFixture(t)
	cookies, _ := p.openedOnce()
	req := withCookies(httptest.NewRequest("POST", "/api/v1/auth/logout", nil), cookies)
	req.Header.Set("X-CSRF-Token", only(cookies, "csrf_token")[0].Value)
	res := p.send(req)
	if last := responseCookie(res, lastSessionCookie); res.Code != 204 || last == nil || last.MaxAge >= 0 {
		t.Errorf("sign out: %d, %v", res.Code, last)
	}
	if n := count(t, p.db, `SELECT count(*) FROM ended_sessions`); n != 0 {
		t.Errorf("%d recorded", n)
	}
}

// A single-tenant server records nothing, sets no further cookie and answers as before.
func TestASingleTenantServerRecordsNoEndedSessions(t *testing.T) {
	f := newLogoutFixture(t)
	cookies := f.login("alice", "sid-a")
	res := f.send(withCookies(httptest.NewRequest("GET", "/api/v1/auth/session", nil), cookies))
	if res.Code != 200 || responseCookie(res, lastSessionCookie) != nil {
		t.Fatalf("open: %d %v", res.Code, res.Result().Cookies())
	}
	ok200(t, "logout", f.logout(f.sign("logout+jwt", f.logoutClaims("single", "alice", "sid-a"))))
	res = f.send(withCookies(httptest.NewRequest("GET", "/api/v1/auth/session", nil), cookies))
	if reason, _ := endedAnswer(t, res); reason != "" || len(res.Result().Cookies()) != 0 {
		t.Errorf("reason %q, cookies %v", reason, res.Result().Cookies())
	}
	if n := count(t, f.db, `SELECT count(*) FROM ended_sessions`); n != 0 {
		t.Errorf("%d recorded", n)
	}
}
