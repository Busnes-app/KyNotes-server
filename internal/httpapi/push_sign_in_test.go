package httpapi

import (
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

const pushPath = "/api/v1/push/web/subscriptions"

// pushOf gives the account three push subscriptions, one of the live sign-in session, one of a sign-in
// whose session is long gone and one from before sign-ins were recorded, and returns the check for
// afterwards: the first stays only where that sign-in does, the others never.
func pushOf(t *testing.T, db *sql.DB, user, session string) func(after string, kept bool) {
	t.Helper()
	for id, s := range map[string]string{"wps_here": session, "wps_gone": "ses_gone", "wps_old": ""} {
		if _, err := db.Exec(`INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at,session_id,ends_at) VALUES(?,?,?,'t',?,'2099-01-01T00:00:00Z')`, id, user, "https://fcm.googleapis.com/"+id, s); err != nil {
			t.Fatal(err)
		}
	}
	return func(after string, kept bool) {
		t.Helper()
		if n := count(t, db, `SELECT count(*) FROM web_push_subscriptions WHERE id IN ('wps_gone','wps_old')`); n != 0 {
			t.Errorf("%s left %d push subscriptions of earlier sign-ins", after, n)
		}
		if n := count(t, db, `SELECT count(*) FROM web_push_subscriptions WHERE id='wps_here'`); (n == 1) != kept {
			t.Errorf("%s: %d push subscriptions of the current sign-in, kept %t", after, n, kept)
		}
		if _, err := db.Exec(`DELETE FROM web_push_subscriptions WHERE user_id=?`, user); err != nil {
			t.Fatal(err)
		}
	}
}

// Signing out ends the push of that sign-in alone, signing out everywhere every one, and disabling the
// account too, so enabling it brings none back.
func TestSigningOutEndsPush(t *testing.T) {
	p, admin, _ := reminderServer(t)
	admin.stepUp(t)
	disable := func(state string) {
		t.Helper()
		if code, out := setAccount(t, admin, p.id, "user", state, "0"); code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", state, code, out)
		}
	}
	push := pushOf(t, p.db, p.id, p.sessionID)
	disable("disabled")
	disable("active")
	push("disabling the account", false)

	mintClientSession(t, p.pairClient, p.id)
	push = pushOf(t, p.db, p.id, p.sessionID)
	if code, out := status(t, p.do(t, http.MethodPost, "/api/v1/auth/logout-all", nil, true, false)); code != http.StatusNoContent {
		t.Fatalf("logout-all: %d %s", code, out)
	}
	push("signing out everywhere", false)

	mintClientSession(t, p.pairClient, p.id)
	_ = pushOf(t, p.db, p.id, p.sessionID)
	if code, out := status(t, p.do(t, http.MethodPost, "/api/v1/auth/logout", nil, true, false)); code != http.StatusNoContent {
		t.Fatalf("logout: %d %s", code, out)
	}
	if n := count(t, p.db, `SELECT count(*) FROM web_push_subscriptions WHERE id='wps_here'`); n != 0 {
		t.Error("signing out left its push subscription")
	}
	if n := count(t, p.db, `SELECT count(*) FROM web_push_subscriptions WHERE id='wps_gone'`); n != 1 {
		t.Error("signing out ended the push of another sign-in")
	}
}

// subscribe registers endpoint as the page does on every visit.
func (p *pauseFixture) subscribe(cookies []*http.Cookie, endpoint string) int {
	p.t.Helper()
	req := httptest.NewRequest(http.MethodPut, pushPath, strings.NewReader(`{"endpoint":`+quote(endpoint)+`}`))
	return p.send(withCookies(req, cookies)).Code
}

const annsPush = "https://fcm.googleapis.com/ann"

func (p *pauseFixture) subscribed() bool {
	p.t.Helper()
	return count(p.t, p.db, `SELECT count(*) FROM web_push_subscriptions WHERE endpoint=?`, annsPush) == 1
}

func newPushFixture(t *testing.T) *pauseFixture {
	t.Helper()
	p := newPauseFixture(t)
	key, err := webpush.LoadKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sender, err := webpush.New(key)
	if err != nil {
		t.Fatal(err)
	}
	ReminderRoutes(p.router.(RouteMux), p.db, sender)
	if code := p.subscribe(p.cookies, annsPush); code != http.StatusNoContent || !p.subscribed() {
		t.Fatalf("subscribe: %d", code)
	}
	return p
}

// A subscription belongs to the KyIdentity sign-in that made it, also once that sign-in's session has
// expired and its row is gone: the logout of that sign-in ends it, another's doesn't.
func TestAKyIdentityLogoutEndsItsPush(t *testing.T) {
	for _, c := range []struct {
		name, subject, sid string
		reason             any
		ends               bool
	}{
		{"this sign-in", "ann", "sid-browser", nil, true},
		{"this sign-in, by sid alone", "", "sid-browser", nil, true},
		{"every sign-in", "ann", "", nil, true},
		{"sign in again", "ann", "sid-browser", "sign_in_again", true},
		{"a stop that isn't known here", "ann", "sid-browser", "org_not_active", true},
		{"another sign-in", "ann", "sid-other", nil, false},
		{"another person", "bob", "", nil, false},
	} {
		for _, expired := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, expired %t", c.name, expired), func(t *testing.T) {
				p := newPushFixture(t)
				if expired {
					if _, err := p.db.Exec(`DELETE FROM sessions`); err != nil {
						t.Fatal(err)
					}
				}
				ok200(t, "logout", p.logoutNaming("org_a", c.subject, c.sid, c.reason))
				if p.subscribed() == c.ends {
					t.Errorf("subscribed %t after the logout", !c.ends)
				}
			})
		}
	}
}

// The logout of a stopped organisation keeps the push, also by the sid alone once the session's row is
// gone: the subscription still names the sign-in. While the organisation is active it ends it.
func TestAStoppedOrgsLogoutKeepsItsPush(t *testing.T) {
	for _, c := range []struct{ name, subject, sid string }{
		{"this sign-in", "ann", "sid-browser"},
		{"by sid alone", "", "sid-browser"},
		{"every sign-in", "ann", ""},
	} {
		for _, expired := range []bool{false, true} {
			for _, status := range []string{"suspended", "active"} {
				t.Run(fmt.Sprintf("%s, expired %t, %s", c.name, expired, status), func(t *testing.T) {
					p := newPushFixture(t)
					if expired {
						if _, err := p.db.Exec(`DELETE FROM sessions`); err != nil {
							t.Fatal(err)
						}
					}
					p.at(status, true)
					ok200(t, "logout", p.logoutNaming("org_a", c.subject, c.sid, "org_not_active"))
					if p.subscribed() != (status == "suspended") {
						t.Errorf("subscribed %t after the logout", p.subscribed())
					}
				})
			}
		}
	}
}

// Disabling a person ends the push, and enabling them brings none back. A pause keeps it.
func TestPushFollowsThePersonsAccess(t *testing.T) {
	p := newPushFixture(t)
	ok200(t, "pause", p.update("user.updated", 2, false, "org_not_active"))
	if !p.subscribed() {
		t.Error("a pause ended the push")
	}
	ok200(t, "return", p.update("user.updated", 3, true, nil))
	if !p.subscribed() {
		t.Error("a return ended the push")
	}
	ok200(t, "disable", p.update("user.updated", 4, false, "access_ended"))
	ok200(t, "enable", p.update("user.updated", 5, true, nil))
	if p.subscribed() {
		t.Error("a disabled person's push is back")
	}

	p = newPushFixture(t)
	tx, err := p.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := storage.RevokeSSOCredentialsTx(tx, "t"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if p.subscribed() {
		t.Error("another identity provider left the push")
	}
}

// Every visit makes the subscription the current sign-in's. It ends 30 days after that sign-in; one from
// before sign-ins were recorded is renewed the same way.
func TestAVisitRenewsPush(t *testing.T) {
	p := newPushFixture(t)
	type row struct{ id, session, sid, ends string }
	read := func() (r row) {
		t.Helper()
		if err := p.db.QueryRow(`SELECT id,session_id,sso_sid,ends_at FROM web_push_subscriptions WHERE endpoint=?`, annsPush).Scan(&r.id, &r.session, &r.sid, &r.ends); err != nil {
			t.Fatal(err)
		}
		return r
	}
	var first row
	var session, created string
	// The whole session a minute earlier: its length has a ceiling.
	for _, column := range []string{"created_at", "expires_at", "hard_expires_at"} {
		if err := p.db.QueryRow(`SELECT ` + column + ` FROM sessions`).Scan(&created); err != nil {
			t.Fatal(err)
		}
		at, err := time.Parse(time.RFC3339, created)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.db.Exec(`UPDATE sessions SET `+column+`=?`, at.Add(-time.Minute).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.db.QueryRow(`SELECT id,created_at FROM sessions`).Scan(&session, &created); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`DELETE FROM web_push_subscriptions`); err != nil {
		t.Fatal(err)
	}
	if code := p.subscribe(p.cookies, annsPush); code != http.StatusNoContent {
		t.Fatalf("subscribe a minute after the sign-in: %d", code)
	}
	first = read()
	at, err := time.Parse(time.RFC3339, created)
	if want := at.Add(30 * 24 * time.Hour).Format(time.RFC3339); err != nil || first.session != session || first.sid != "sid-browser" || first.ends != want {
		t.Fatalf("%+v, want session %s until %s (%v)", first, session, want, err)
	}
	if code := p.subscribe(p.cookies, annsPush); code != http.StatusNoContent || read() != first {
		t.Errorf("the same sign-in: %d, %+v, want %+v", code, read(), first)
	}
	if _, err := p.db.Exec(`UPDATE web_push_subscriptions SET session_id='',sso_issuer='',sso_client_id='',sso_subject='',sso_sid='',sso_issued_at=0,ends_at=''`); err != nil {
		t.Fatal(err)
	}
	res := p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-later"})
	if res.Code != http.StatusFound {
		t.Fatalf("sign-in: %d", res.Code)
	}
	if code := p.subscribe(res.Result().Cookies(), annsPush); code != http.StatusNoContent {
		t.Fatalf("a later sign-in: %d", code)
	}
	if got := read(); got.id != first.id || got.sid != "sid-later" || got.session == session || got.ends < first.ends {
		t.Errorf("after a later sign-in: %+v", got)
	}
	ok200(t, "the first sign-in's logout", p.logoutNaming("org_a", "ann", "sid-browser", nil))
	if !p.subscribed() {
		t.Error("the logout of an earlier sign-in ended the push of the current one")
	}
}

// A subscription from before migration 0045 names no sign-in, so the logout of its browser can't find it.
// It has ended already, as has one an old server adds afterwards: neither gets a push until a visit.
func TestPushFromBeforeTheUpdateHasEnded(t *testing.T) {
	p := newPushFixture(t)
	key, err := webpush.LoadKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sender, err := webpush.New(key)
	if err != nil {
		t.Fatal(err)
	}
	ps := newPushService(t)
	sender.Client = webpush.NewClient(ps.srv.Client().Transport)
	sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.srv.URL+"/") }
	run := func(q string, args ...any) {
		t.Helper()
		if _, err := p.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	files := "migrations"
	if storage.IsPostgres(p.db) {
		files = "postgres"
	}
	migration, err := os.ReadFile("../storage/" + files + "/0045_push_sign_in.sql")
	if err != nil {
		t.Fatal(err)
	}
	var ann string
	if err := p.db.QueryRow(`SELECT user_id FROM web_push_subscriptions`).Scan(&ann); err != nil {
		t.Fatal(err)
	}
	const old = `INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at) VALUES(?,?,?,'t')`
	run(`DELETE FROM web_push_subscriptions`)
	for _, column := range []string{"session_id", "sso_issuer", "sso_client_id", "sso_subject", "sso_sid", "sso_issued_at", "ends_at"} {
		run(`ALTER TABLE web_push_subscriptions DROP COLUMN ` + column)
	}
	run(old, "wps_before", ann, ps.srv.URL+"/before")
	run(string(migration))
	run(old, "wps_after", ann, ps.srv.URL+"/after")

	remind := func(before, after int) {
		t.Helper()
		now := time.Now()
		addReminder(t, p.db, ann, reminderID, now.Add(-time.Second))
		if err := sender.Fire(t.Context(), p.db, now); err != nil {
			t.Fatal(err)
		}
		if ps.count("/before") != before || ps.count("/after") != after {
			t.Errorf("pushes: %v, want %d and %d", ps.hits, before, after)
		}
	}
	ok200(t, "logout", p.logoutNaming("org_a", "ann", "sid-browser", nil))
	remind(0, 0)
	res := p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-later"})
	run(`UPDATE web_push_subscriptions SET endpoint=? WHERE id='wps_before'`, annsPush)
	if code := p.subscribe(res.Result().Cookies(), annsPush); code != http.StatusNoContent {
		t.Fatalf("the next visit: %d", code)
	}
	run(`UPDATE web_push_subscriptions SET endpoint=? WHERE id='wps_before'`, ps.srv.URL+"/before")
	remind(1, 0)
}

// A sign-out that commits while a registration is under way wins: the registration is refused and
// leaves nothing behind.
func TestASignOutBeatsALateRegistration(t *testing.T) {
	p := newPushFixture(t)
	if _, err := p.db.Exec(`DELETE FROM web_push_subscriptions`); err != nil {
		t.Fatal(err)
	}
	body := readHook{strings.NewReader(`{"endpoint":` + quote(annsPush) + `}`), func() { // after the session check
		if _, err := p.db.Exec(`UPDATE sessions SET revoked_at=?`, time.Now().UTC().Format(time.RFC3339)); err != nil {
			t.Error(err)
		}
	}}
	res := p.send(withCookies(httptest.NewRequest(http.MethodPut, pushPath, body), p.cookies))
	if res.Code != http.StatusUnauthorized || p.subscribed() {
		t.Errorf("%d %s, subscribed %t", res.Code, res.Body, p.subscribed())
	}
}

// readHook runs hook before each read.
type readHook struct {
	io.Reader
	hook func()
}

func (r readHook) Read(b []byte) (int, error) { r.hook(); return r.Reader.Read(b) }

// A subscription past its end gets nothing, frees its place and is deleted.
func TestPushEndsThirtyDaysAfterTheSignIn(t *testing.T) {
	p, _, sender := reminderServer(t)
	ps := newPushService(t)
	sender.Client = webpush.NewClient(ps.srv.Client().Transport)
	sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.srv.URL+"/") }
	now := time.Now()
	addSubscription(t, p.db, p.id, "wps_live", ps.srv.URL+"/live")
	for i := range maxSubscriptions - 1 {
		id := fmt.Sprintf("wps_over%d", i)
		addSubscription(t, p.db, p.id, id, ps.srv.URL+"/over")
		if _, err := p.db.Exec(`UPDATE web_push_subscriptions SET endpoint=endpoint||id,ends_at=? WHERE id=?`, now.UTC().Add(-time.Second).Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
	}
	addReminder(t, p.db, p.id, reminderID, now.Add(-time.Second))
	if err := sender.Fire(t.Context(), p.db, now); err != nil {
		t.Fatal(err)
	}
	if ps.count("/live") != 1 || ps.count("/overwps_over0") != 0 {
		t.Errorf("pushes: live %d, over %d", ps.count("/live"), ps.count("/overwps_over0"))
	}
	for i := range 2 {
		if code, out := status(t, p.do(t, http.MethodPut, pushPath, []byte(fmt.Sprintf(`{"endpoint":"https://fcm.googleapis.com/%d"}`, i)), true, false)); code != http.StatusNoContent {
			t.Errorf("subscription %d beside ended ones: %d %s", i, code, out)
		}
	}
}

// A sign-out, a removal or a pause between two sends of one reminder stops the rest. A pause also keeps
// the reminder for the return.
func TestPushAsksAgainBeforeEachSend(t *testing.T) {
	for _, c := range []struct {
		name, change string
		second, kept int
	}{
		{"nothing changes", `UPDATE users SET updated_at=updated_at`, 1, 0},
		{"the second signs out", `DELETE FROM web_push_subscriptions WHERE id='wps_b'`, 0, 0},
		{"the person is disabled", `UPDATE users SET status='disabled'`, 0, 0},
		{"the person is paused", `UPDATE users SET status='` + storage.AccountPaused + `'`, 0, 1},
		{"the org isn't served any more", `UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`, 0, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, _, sender := reminderServer(t)
			ps := newPushService(t)
			sender.Client = webpush.NewClient(ps.srv.Client().Transport)
			sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.srv.URL+"/") }
			addSubscription(t, p.db, p.id, "wps_a", ps.srv.URL+"/a")
			addSubscription(t, p.db, p.id, "wps_b", ps.srv.URL+"/b")
			now := time.Now()
			addReminder(t, p.db, p.id, reminderID, now.Add(-time.Second))
			ps.onPush = func() {
				if _, err := p.db.Exec(c.change); err != nil {
					t.Error(err)
				}
			}
			if err := sender.Fire(t.Context(), p.db, now); err != nil {
				t.Fatal(err)
			}
			if ps.count("/a") != 1 || ps.count("/b") != c.second {
				t.Errorf("pushes: first %d, second %d, want 1 and %d", ps.count("/a"), ps.count("/b"), c.second)
			}
			if n := count(t, p.db, `SELECT count(*) FROM reminders`); n != c.kept {
				t.Errorf("%d reminders left, want %d", n, c.kept)
			}
		})
	}
}

// A reminder is kept for a retry only if a send was tried and each one tried failed for a moment. Someone
// disabled after the round began has none tried, so theirs goes.
func TestSkippedPushesAreNoFailure(t *testing.T) {
	p, _, sender := reminderServer(t)
	later := (&pairClient{db: p.db, url: p.url}).addUser(t, "later")
	first, second := p, later
	if second.id < first.id { // Fire takes them by ID
		first, second = second, first
	}
	ps := newPushService(t)
	sender.Client = webpush.NewClient(ps.srv.Client().Transport)
	sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.srv.URL+"/") }
	ps.codes["/busy"] = http.StatusServiceUnavailable
	addSubscription(t, p.db, first.id, "wps_a", ps.srv.URL+"/busy")
	addSubscription(t, p.db, first.id, "wps_b", ps.srv.URL+"/skipped")
	addSubscription(t, p.db, second.id, "wps_c", ps.srv.URL+"/skipped2")
	now := time.Now()
	addReminder(t, p.db, first.id, strings.Repeat("a", 26), now.Add(-time.Second))
	addReminder(t, p.db, second.id, strings.Repeat("b", 26), now.Add(-time.Second))
	ps.onPush = func() {
		for _, q := range []string{`DELETE FROM web_push_subscriptions WHERE id='wps_b'`, `UPDATE users SET status='disabled' WHERE id='` + second.id + `'`} {
			if _, err := p.db.Exec(q); err != nil {
				t.Error(err)
			}
		}
	}
	if err := sender.Fire(t.Context(), p.db, now); err != nil {
		t.Fatal(err)
	}
	if ps.count("/busy") != 1 || ps.count("/skipped") != 0 || ps.count("/skipped2") != 0 {
		t.Errorf("pushes: %v, want one to /busy", ps.hits)
	}
	if n := count(t, p.db, `SELECT count(*) FROM reminders WHERE user_id=?`, first.id); n != 1 {
		t.Errorf("%d reminders left where the one send failed for a moment, want 1", n)
	}
	if n := count(t, p.db, `SELECT count(*) FROM reminders WHERE user_id=?`, second.id); n != 0 {
		t.Errorf("%d reminders left where nothing was sent, want 0", n)
	}
}
