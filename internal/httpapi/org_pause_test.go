package httpapi

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/oidcverify"
	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// pauseFixture is a hosted install with a member of org_a signed in by browser and by phone, and a
// KyIdentity whose org list the test sets.
type pauseFixture struct {
	*logoutFixture
	t        *testing.T
	cookies  []*http.Cookie
	phone    nativeCreds
	mu       sync.Mutex
	status   string
	enabled  bool
	export   bool
	revision int64
	down     bool
	reads    atomic.Int32
}

func newPauseFixture(t *testing.T) *pauseFixture {
	t.Helper()
	p := &pauseFixture{logoutFixture: nativeFixture(t), t: t, status: "active", enabled: true, revision: 1}
	p.orgPoll = orgsync.New(p.db, func(_ context.Context, since int64) ([]suitedir.Org, int64, error) {
		p.reads.Add(1)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.down {
			return nil, 0, errors.New("KyIdentity is down")
		}
		if since >= p.revision {
			return nil, since, nil
		}
		return []suitedir.Org{{ID: "org_a", Status: p.status, Revision: p.revision, HomeRegion: "local", Enabled: p.enabled, Export: suitedir.OptIn(p.export)}}, p.revision, nil
	})
	settings := p.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := p.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	p.restartRouter()
	res := p.signInWith("ann", map[string]any{"org_id": "org_a", "sid": "sid-browser"})
	if res.Code != 302 {
		t.Fatalf("browser sign-in: %d %s", res.Code, res.Body)
	}
	p.cookies = res.Result().Cookies()
	p.phone = p.nativeLogin(t, "ann", delivered(false))
	return p
}

func (p *pauseFixture) at(status string, enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.enabled, p.revision = status, enabled, p.revision+1
}

// want checks the browser's session and the phone: a status and an error code. The phone is asked on the two
// routes its app goes by before it erases anything (/sync/pending and /me/identity) and one more.
func (p *pauseFixture) want(when string, browser int, browserCode string, phone int, phoneCode string) {
	p.t.Helper()
	check := func(who string, res *httptest.ResponseRecorder, status int, code string) {
		p.t.Helper()
		if res.Code != status || code != "" && authErrorCode(p.t, res) != code {
			p.t.Errorf("%s: %s: %d %s, want %d %s", when, who, res.Code, res.Body, status, code)
		}
	}
	for _, path := range []string{"/protected", "/api/v1/auth/session"} {
		status := browser
		if status == 204 && path != "/protected" {
			status = 200
		}
		check("the browser on "+path, p.send(withCookies(httptest.NewRequest("GET", path, nil), p.cookies)), status, browserCode)
	}
	check("the phone on /device-protected", p.asDevice(p.phone, "GET", "/device-protected", ""), phone, phoneCode)
	pending := phone
	if pending == 204 {
		pending = 200
	}
	check("the phone on /sync/pending", p.asDevice(p.phone, "GET", "/api/v1/sync/pending", ""), pending, phoneCode)
	status := phone
	if status == 204 {
		status = 404 // no identity yet, which only an admitted phone learns
	}
	check("the phone on /me/identity", p.asDevice(p.phone, "GET", "/api/v1/me/identity", ""), status, phoneCode)
}
func (p *pauseFixture) works(when string) { p.t.Helper(); p.want(when, 204, "", 204, "") }
func (p *pauseFixture) paused(when string) {
	p.t.Helper()
	p.want(when, 403, "org_not_active", 403, "org_not_active")
}

// expired: the sign-ins are over, but a phone keeps its copy and asks for a new one.
func (p *pauseFixture) expired(when string) {
	p.t.Helper()
	p.want(when, 401, "unauthenticated", 401, "session_expired")
}
func (p *pauseFixture) revoked(when string) {
	p.t.Helper()
	p.want(when, 401, "unauthenticated", 401, "device_revoked")
}

// paired is a phone paired by QR code from the fixture's browser.
func (p *pauseFixture) paired() nativeCreds {
	p.t.Helper()
	var d struct{ DeviceID, DeviceSecret string }
	if res := p.register(p.pairing(p.cookies)); res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &d) != nil {
		p.t.Fatalf("pair a phone: %d %s", res.Code, res.Body)
	}
	return nativeCreds{ID: d.DeviceID, Secret: d.DeviceSecret}
}

// closed: the org is deleted, but its purge hasn't begun: nobody gets in and no phone is told to erase.
func (p *pauseFixture) closed(when string) {
	p.t.Helper()
	p.want(when, 401, "unauthenticated", 403, "org_not_active")
}

// purge runs the org purge as the elected worker does, just after a complete read of KyIdentity's list.
func (p *pauseFixture) purge(objects storage.PurgeObjects) error {
	p.t.Helper()
	setFeedAge(p.t, func(q string, args ...any) error { _, err := p.db.Exec(q, args...); return err }, 0)
	return storage.PurgeDeletedOrgs(p.t.Context(), p.db, objects)
}

const orgAPurging = `INSERT INTO server_settings(key,value,updated_at) VALUES('purge_fence:org_a','1','t')`

var logoutSerial atomic.Int64

func (p *pauseFixture) logoutFor(reason any) *httptest.ResponseRecorder {
	p.t.Helper()
	return p.logoutNaming("org_a", "ann", "", reason)
}

// logoutNaming sends a logout token for an org, a subject and a sid; "" leaves the claim out.
func (p *pauseFixture) logoutNaming(org, subject, sid string, reason any) *httptest.ResponseRecorder {
	p.t.Helper()
	claims := p.logoutClaims(fmt.Sprintf("jti-pause-%d", logoutSerial.Add(1)), subject, sid)
	if org != "" {
		claims["org_id"] = org
	}
	if subject == "" {
		delete(claims, "sub")
	}
	if reason != nil {
		claims["ky_reason"] = reason
	}
	return p.logout(p.sign("logout+jwt", claims))
}

// update sends the person's directory update; reason nil leaves ky_reason out.
func (p *pauseFixture) update(kind string, version int64, active bool, reason any) *httptest.ResponseRecorder {
	p.t.Helper()
	return p.updateNaming("org_a", kind, version, active, reason)
}

func (p *pauseFixture) updateNaming(org, kind string, version int64, active bool, reason any) *httptest.ResponseRecorder {
	p.t.Helper()
	body := directoryPayload("ann", "ann", version, active)
	if org != "" {
		body["org_id"] = org
	}
	if reason != nil {
		body["ky_reason"] = reason
	}
	return sendDirectory(p.t, p.router, "/api/v1/sync/events", strings.Repeat("s", 32), fmt.Sprintf("evt-pause-%d", logoutSerial.Add(1)), kind, body)
}

func ok200(t *testing.T, what string, res *httptest.ResponseRecorder) {
	t.Helper()
	if res.Code != 200 {
		t.Fatalf("%s: %d %s", what, res.Code, res.Body)
	}
}

// A logout because the organisation stopped revokes nothing: the stop is read before the answer, so
// the session and the phone answer 403 at once, and work again with the same credentials after it.
func TestALogoutForAStoppedOrgKeepsEverySignIn(t *testing.T) {
	for _, c := range []struct {
		name, status string
		enabled      bool
	}{{"suspended", "suspended", true}, {"deletion scheduled", "deletion_scheduled", true}, {"app turned off", "active", false}} {
		t.Run(c.name, func(t *testing.T) {
			p := newPauseFixture(t)
			p.works("before")
			p.at(c.status, c.enabled)
			ok200(t, "logout", p.logoutFor("org_not_active"))
			p.paused("stopped")
			reads := p.reads.Load()
			ok200(t, "another logout", p.logoutFor("org_not_active"))
			if n := p.reads.Load(); n != reads {
				t.Errorf("a stop already known was read again: %d reads after %d", n, reads)
			}
			p.at("active", true)
			if err := p.orgPoll.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
			p.works("resumed")
			ok200(t, "a late logout", p.logoutFor("org_not_active"))
			p.expired("a late delivery after the resume")
			// The person's own access ends later: the same logout comes without the reason.
			ok200(t, "the second logout", p.logoutFor(nil))
			p.revoked("the second logout")
		})
	}
}

// A sign-in that may only export ends with every org_not_active logout that names it, as expired, also while the
// mirror still lets the org export and when KyIdentity can't be asked, and none under way becomes one. The
// person's ordinary sign-ins are kept, and an ordinary one under way still works after the resume.
func TestALogoutForAStoppedOrgEndsItsExportSignIns(t *testing.T) {
	for _, c := range []struct {
		name, status string
		sid          string // the logout's; "" names the person
		down         bool
	}{
		{"paused, by person", "suspended", "", false},
		{"paused, by sid", "suspended", "sid-export", false},
		{"due for deletion", "deletion_scheduled", "", false},
		{"active here, KyIdentity down", "active", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPauseFixture(t)
			p.export = true
			begin := func(sid string, export bool) *http.Request {
				req := p.beginLogin("ann", sid, time.Now())
				p.mu.Lock()
				proof := p.proofs[req.URL.Query().Get("state")]
				proof["org_id"], proof["export_only"] = "org_a", export
				p.mu.Unlock()
				return req
			}
			first := "suspended"
			if c.status == "active" {
				first = "active" // the pause isn't mirrored yet
			}
			p.at(first, true)
			if err := p.orgPoll.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := p.db.Exec(`UPDATE orgs SET seen_at=? WHERE id='org_a'`, time.Now().UTC().Add(-10*time.Second).Format(time.RFC3339)); err != nil {
				t.Fatal(err)
			}
			res := p.send(begin("sid-export", true))
			if res.Code != 302 {
				t.Fatalf("export sign-in: %d %s", res.Code, res.Body)
			}
			exporting := res.Result().Cookies()
			session := func() int {
				return p.send(withCookies(httptest.NewRequest("GET", "/api/v1/auth/session", nil), exporting)).Code
			}
			if c.status != first {
				p.at(c.status, true)
			}
			if err := p.orgPoll.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			if code := session(); code != 200 {
				t.Fatalf("the export before the logout: %d", code)
			}
			lateExport, late := begin("sid-export", true), begin("sid-export", false)
			subject := "ann"
			if c.sid != "" {
				subject = ""
			}
			claims := p.logoutClaims("jti-export", subject, c.sid)
			if subject == "" {
				delete(claims, "sub")
			}
			claims["org_id"], claims["ky_reason"] = "org_a", "org_not_active"
			token := p.sign("logout+jwt", claims)
			p.down = c.down
			reads := p.reads.Load()
			want := 200
			if c.down {
				want = 503
			}
			for range 2 { // KyIdentity sends it again when the answer was lost
				if res := p.logout(token); res.Code != want {
					t.Fatalf("logout: %d %s, want %d", res.Code, res.Body, want)
				}
			}
			if n := p.reads.Load(); !c.down && c.sid == "" && n != reads {
				t.Errorf("a stop already known was read again: %d reads after %d", n, reads)
			}
			if code := session(); code != 401 {
				t.Errorf("the export after the logout: %d", code)
			}
			if n := count(t, p.db, `SELECT (SELECT count(*) FROM sessions WHERE revoked_at<>'')+(SELECT count(*) FROM devices WHERE revoked_at<>'')`); n != 0 {
				t.Errorf("%d sessions and devices revoked", n)
			}
			if res := p.send(lateExport); res.Code == 302 {
				t.Errorf("an export sign-in under way: %d", res.Code)
			}
			if n := count(t, p.db, `SELECT count(*) FROM sessions WHERE export_only=1`); n != 1 {
				t.Errorf("%d export sessions, want the ended one", n)
			}
			if !c.down {
				p.paused("the ordinary sign-ins")
			}
			p.down = false
			p.at("active", true)
			if err := p.orgPoll.Poll(t.Context()); err != nil {
				t.Fatal(err)
			}
			p.works("resumed")
			if res := p.send(late); res.Code != 302 {
				t.Errorf("an ordinary sign-in under way, after the resume: %d %s", res.Code, res.Body)
			}
		})
	}
}

// An org that is active again ends its export sign-ins, one under way too, and the next one is an ordinary one.
// While a pause isn't mirrored yet, an export sign-in stays: ending it would only bring the next one like it.
func TestAnActiveOrgEndsItsExportSignIns(t *testing.T) {
	p := newPauseFixture(t)
	p.export = true
	begin := func(sid string, export bool) *http.Request {
		req := p.beginLoginAt("/api/v1/auth/oidc/login?return_to=%2F", "ann", sid, time.Now())
		p.mu.Lock()
		proof := p.proofs[req.URL.Query().Get("state")]
		proof["org_id"], proof["export_only"] = "org_a", export
		p.mu.Unlock()
		return req
	}
	markerCleared := false // the loop marker, by the last sign-in: only then the next one starts by itself
	signIn := func(req *http.Request) func(string) int {
		t.Helper()
		res := p.send(req)
		if res.Code != 302 {
			t.Fatalf("sign-in: %d %s", res.Code, res.Body)
		}
		cookies := res.Result().Cookies()
		markerCleared = slices.ContainsFunc(cookies, func(c *http.Cookie) bool { return c.Name == ssoLoopCookie && c.MaxAge < 0 })
		return func(path string) int { return p.send(withCookies(httptest.NewRequest("GET", path, nil), cookies)).Code }
	}
	poll := func(status string) {
		t.Helper()
		p.at(status, true)
		if err := p.orgPoll.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	const session = "/api/v1/auth/session"
	poll("suspended")
	exporting := signIn(begin("sid-export", true))
	late := begin("sid-late", true)
	if !markerCleared {
		t.Error("a good sign-in keeps the loop marker")
	}
	if code := exporting(session); code != 200 {
		t.Fatalf("the export sign-in: %d", code)
	}
	poll("active")
	if code := exporting(session); code != 401 {
		t.Errorf("the export sign-in of an active org: %d", code)
	}
	if code := signIn(late)(session); code != 401 {
		t.Errorf("an export sign-in begun before the org was active: %d", code)
	}
	if markerCleared {
		t.Error("a sign-in made as expired clears the loop marker")
	}
	if code := signIn(begin("sid-next", false))("/protected"); code != 204 {
		t.Errorf("the next sign-in: %d", code)
	}
	p.works("the ordinary sign-ins from before")
	if n := count(t, p.db, `SELECT (SELECT count(*) FROM sessions WHERE revoked_at<>'')+(SELECT count(*) FROM devices WHERE revoked_at<>'')`); n != 0 {
		t.Errorf("%d sessions and devices revoked", n)
	}
	// KyIdentity paused the org a while after that listing, which this server doesn't know yet.
	if _, err := p.db.Exec(`UPDATE orgs SET seen_at=? WHERE id='org_a'`, time.Now().UTC().Add(-10*time.Second).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	early := signIn(begin("sid-early", true))
	if err := p.orgPoll.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code := early(session); code != 200 {
		t.Errorf("an export sign-in ahead of its pause: %d", code)
	}
	if code := early("/protected"); code != 403 {
		t.Errorf("an export sign-in ahead of its pause, on another route: %d", code)
	}
}

// The app is turned off for a person, and their own update is late or lost: the org and the person still
// look active here. The logout then ends the sign-in it names, as expired, so that nothing goes on
// working and no phone erases its copy.
func TestAStopNotKnownHereExpiresTheSignIn(t *testing.T) {
	phoneSID := func(p *pauseFixture) (sid string) {
		if err := p.db.QueryRow(`SELECT sso_sid FROM devices WHERE id=?`, p.phone.ID).Scan(&sid); err != nil || sid == "" {
			t.Fatalf("the phone's sid %q (%v)", sid, err)
		}
		return sid
	}
	for name, sids := range map[string]func(p *pauseFixture) [][2]string{
		"by subject":         func(*pauseFixture) [][2]string { return [][2]string{{"ann", ""}} },
		"by subject and sid": func(p *pauseFixture) [][2]string { return [][2]string{{"ann", "sid-browser"}, {"ann", phoneSID(p)}} },
		"by sid":             func(p *pauseFixture) [][2]string { return [][2]string{{"", "sid-browser"}, {"", phoneSID(p)}} },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPauseFixture(t)
			for _, s := range sids(p) {
				ok200(t, "logout", p.logoutNaming("org_a", s[0], s[1], "org_not_active"))
			}
			p.expired("the person's update is missing")
			if n := count(t, p.db, `SELECT (SELECT count(*) FROM sessions WHERE revoked_at<>'')+(SELECT count(*) FROM devices WHERE revoked_at<>'')`); n != 0 {
				t.Errorf("%d sessions and devices revoked", n)
			}
			ok200(t, "the late update", p.update("user.updated", 2, false, "org_not_active"))
			if res := p.asDevice(p.phone, "GET", "/device-protected", ""); authErrorCode(t, res) == "device_revoked" {
				t.Errorf("the phone would erase: %d %s", res.Code, res.Body)
			}
			ok200(t, "back", p.update("user.updated", 3, true, nil))
			p.expired("the old sign-ins after the return")

			q := newPauseFixture(t) // the update came first: everything is kept
			ok200(t, "pause", q.update("user.updated", 2, false, "org_not_active"))
			for _, s := range sids(q) {
				ok200(t, "logout", q.logoutNaming("org_a", s[0], s[1], "org_not_active"))
			}
			q.paused("the logout after the update")
			ok200(t, "resume", q.update("user.updated", 3, true, nil))
			q.works("resumed")
		})
	}
	// An organisation whose status can't be judged yet, as during a restore, is not a stopped one.
	p := newPauseFixture(t)
	if _, err := p.db.Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'1','t')`, storage.RestoreReplayKey); err != nil {
		t.Fatal(err)
	}
	if kept, err := logoutAlreadyRefused(t.Context(), p.db, oidcverify.LogoutClaims{Issuer: p.settings.Load().IssuerURL, Subject: "ann"}); kept || !errors.Is(err, errOrgUnknown) {
		t.Errorf("status unknown: kept %t, %v", kept, err)
	}
}

// A single-tenant server knows no organisation status: the person alone decides. A linked device goes by
// its session, so it is refused without being revoked, and an app keeps its copy.
func TestAStopInSingleModeGoesByThePerson(t *testing.T) {
	for _, paused := range []bool{false, true} {
		f := newLogoutFixture(t)
		settings := f.settings.Load()
		settings.HMACSecret = strings.Repeat("s", 32)
		if err := f.settings.Save(settings); err != nil {
			t.Fatal(err)
		}
		f.restartRouter()
		update := func(version int64, active bool) {
			t.Helper()
			body := directoryPayload("alice", "alice", version, active)
			if !active {
				body["ky_reason"] = "org_not_active"
			}
			ok200(t, "update", sendDirectory(t, f.router, "/sync/events", settings.HMACSecret, fmt.Sprintf("evt-single-%d", version), "user.updated", body))
		}
		cookies := f.login("alice", "sid-a")
		var linked struct{ DeviceID, DeviceSecret string }
		if res := f.register(f.pairing(cookies)); res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &linked) != nil {
			t.Fatalf("link a device: %d %s", res.Code, res.Body)
		}
		answers := func() (browser, device int, code string) {
			res := f.asDevice(nativeCreds{ID: linked.DeviceID, Secret: linked.DeviceSecret}, "GET", "/device-protected", "")
			return f.protected(cookies), res.Code, authErrorCode(t, res)
		}
		if paused {
			update(2, false)
		}
		claims := f.logoutClaims("single", "alice", "sid-a")
		claims["ky_reason"] = "org_not_active"
		ok200(t, "logout", f.logout(f.sign("logout+jwt", claims)))
		wantBrowser, wantDevice, wantCode := 401, 401, "unauthenticated"
		if paused {
			update(3, true)
			wantBrowser, wantDevice, wantCode = 204, 204, ""
		}
		if browser, device, code := answers(); browser != wantBrowser || device != wantDevice || code != wantCode {
			t.Errorf("paused first %t: browser %d, device %d %q", paused, browser, device, code)
		}
		if n := count(t, f.db, `SELECT (SELECT count(*) FROM sessions WHERE revoked_at<>'')+(SELECT count(*) FROM devices WHERE revoked_at<>'')`); n != 0 {
			t.Errorf("paused first %t: %d sessions and devices revoked", paused, n)
		}
	}
}

// KyIdentity sends the logout again when its status can't be read: nothing has changed until then.
func TestALogoutForAStoppedOrgWaitsForItsStatus(t *testing.T) {
	p := newPauseFixture(t)
	p.at("suspended", true)
	p.down = true
	claims := p.logoutClaims("jti-again", "ann", "")
	claims["org_id"], claims["ky_reason"] = "org_a", "org_not_active"
	token := p.sign("logout+jwt", claims)
	if res := p.logout(token); res.Code != 503 || res.Header().Get("Retry-After") == "" || errorCode(t, res.Body.String()) != "unavailable" {
		t.Fatalf("status unreadable: %d %s", res.Code, res.Body)
	}
	p.works("after the refused delivery")
	p.down = false
	ok200(t, "the same delivery again", p.logout(token))
	p.paused("after the repeated delivery")
	// A member disabled meanwhile is revoked, whatever the org's state.
	ok200(t, "logout of a disabled member", p.logoutFor(nil))
	p.revoked("disabled while the org is stopped")
}

// After a restore of KyIdentity every sign-in ends as expired: an app keeps its data and asks for a
// new one. A reason this server doesn't know still revokes.
func TestALogoutThatAsksForANewSignInExpires(t *testing.T) {
	p := newPauseFixture(t)
	ok200(t, "logout", p.logoutFor("sign_in_again"))
	p.want("sign_in_again", 401, "unauthenticated", 401, "session_expired")
	if n := count(t, p.db, `SELECT (SELECT count(*) FROM sessions WHERE revoked_at<>'')+(SELECT count(*) FROM devices WHERE revoked_at<>'')`); n != 0 {
		t.Errorf("%d sessions and devices revoked", n)
	}
	ok200(t, "the person's own end", p.logoutFor(nil))
	p.revoked("revoked after expiring")

	q := newPauseFixture(t)
	ok200(t, "logout", q.logoutFor("something_new"))
	q.revoked("an unknown reason")

	r := newPauseFixture(t)
	ok200(t, "logout", r.logoutFor("sign_in_again"))
	r.expired("sign_in_again")
	ok200(t, "disable", r.update("user.updated", 2, false, nil))
	r.revoked("disabled after expiring")
}

// A sign-in ended on purpose, without a reason or as access_revoked, is told to the phone, also when it had been
// asked for a new sign-in long before and the clean-up has run since.
func TestALogoutOnPurposeRevokesLongAfterAnExpiry(t *testing.T) {
	const later = 97 * 24 * time.Hour
	for _, reason := range []any{nil, "access_revoked"} {
		p := newPauseFixture(t)
		var sid, expires, hard string
		var issued int64
		logout := func(reason any) {
			t.Helper()
			for _, s := range []string{"sid-browser", sid} {
				ok200(t, "logout", p.logoutNaming("org_a", "ann", s, reason))
			}
		}
		read := func() {
			t.Helper()
			if err := p.db.QueryRow(`SELECT sso_sid,expires_at,hard_expires_at,sso_issued_at FROM devices WHERE id=?`, p.phone.ID).Scan(&sid, &expires, &hard, &issued); err != nil || sid == "" {
				t.Fatalf("the phone's sid %q: %v", sid, err)
			}
		}
		earlier := func(s string) string {
			at, err := time.Parse(time.RFC3339, s)
			if err != nil {
				t.Fatal(err)
			}
			return at.Add(-later).Format(time.RFC3339)
		}
		read()
		logout("sign_in_again")
		p.expired("sign_in_again")
		read()
		if _, err := p.db.Exec(`UPDATE devices SET expires_at=?,hard_expires_at=?,sso_issued_at=? WHERE id=?`, earlier(expires), earlier(hard), issued-int64(later/time.Second), p.phone.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := p.db.Exec(`UPDATE sessions SET hard_expires_at=?`, earlier(expires)); err != nil {
			t.Fatal(err)
		}
		if _, err := storage.RunGC(p.db, nil, time.Now().UTC(), time.Hour, false); err != nil {
			t.Fatal(err)
		}
		if n := count(t, p.db, `SELECT count(*) FROM sessions`); n != 0 {
			t.Fatalf("%d sessions after the clean-up", n)
		}
		logout(reason)
		p.revoked(fmt.Sprintf("reason %v, much later", reason))
	}
}

// Turning the app off sends every member an inactive update. With org_not_active it pauses: refused
// everywhere, nothing revoked, no fence against the kept sign-ins. active lifts it; access_ended,
// no reason, an unknown one and a deletion end access, also from a pause.
func TestADirectoryUpdatePausesOrEndsAPerson(t *testing.T) {
	for _, end := range []struct {
		kind   string
		reason any
	}{{"user.updated", "access_ended"}, {"user.updated", nil}, {"user.updated", "something_new"}, {"user.updated", ""}, {"user.deleted", "org_not_active"}} {
		t.Run(fmt.Sprint(end.kind, " ", end.reason), func(t *testing.T) {
			p := newPauseFixture(t)
			ok200(t, "pause", p.update("user.updated", 2, false, "org_not_active"))
			p.paused("paused")
			if n := count(t, p.db, `SELECT count(*) FROM sso_directory_state WHERE revoked_before>0`); n != 0 {
				t.Error("the pause wrote a cutoff")
			}
			if res := p.signInWith("ann", map[string]any{"org_id": "org_a"}); res.Code != 403 || errorCode(t, res.Body.String()) != "org_not_active" {
				t.Errorf("sign-in while paused: %d %s", res.Code, res.Body)
			}
			ok200(t, "resume", p.update("user.updated", 3, true, nil))
			p.works("resumed")
			ok200(t, "pause again", p.update("user.updated", 4, false, "org_not_active"))
			p.paused("paused again")
			ok200(t, "end", p.update(end.kind, 5, false, end.reason))
			p.revoked("ended while paused")
			// A late or repeated pause doesn't bring an ended person back to paused.
			ok200(t, "pause after the end", p.update("user.updated", 6, false, "org_not_active"))
			p.revoked("paused after the end")
			ok200(t, "back", p.update("user.updated", 7, true, nil))
			p.expired("the old sign-ins of a person who is back")
		})
	}
}

// A stop pauses only the accounts of the organisation it names. One that names another, or none,
// takes the way every mismatch takes: a logout and a removal end the sign-ins, and nothing in it
// gives access back, also not to a person who is paused.
func TestAStopForAnotherOrgPausesNobody(t *testing.T) {
	audits := func(p *pauseFixture) int {
		return count(t, p.db, `SELECT count(*) FROM audit_events WHERE event IN ('auth.sso_org_mismatch','sso.webhook_org_mismatch')`)
	}
	for _, org := range []string{"org_b", ""} {
		for _, paused := range []bool{false, true} {
			for name, send := range map[string]func(p *pauseFixture) *httptest.ResponseRecorder{
				"logout": func(p *pauseFixture) *httptest.ResponseRecorder {
					return p.logoutNaming(org, "ann", "", "org_not_active")
				},
				"directory": func(p *pauseFixture) *httptest.ResponseRecorder {
					return p.updateNaming(org, "user.updated", 9, false, "org_not_active")
				},
			} {
				t.Run(fmt.Sprintf("%s, org %q, paused %t", name, org, paused), func(t *testing.T) {
					p := newPauseFixture(t)
					if paused {
						ok200(t, "pause", p.update("user.updated", 2, false, "org_not_active"))
						ok200(t, "another org's activation", p.updateNaming(org, "user.updated", 3, true, nil))
						p.paused("after another org's activation")
					}
					before := audits(p)
					ok200(t, name, send(p))
					p.revoked("a stop for another org")
					if n := audits(p); n != before+1 {
						t.Errorf("%d mismatches audited, want 1", n-before)
					}
					if _, err := p.db.Exec(`UPDATE orgs SET status='active',enabled=1 WHERE id='org_a'`); err != nil {
						t.Fatal(err)
					}
					ok200(t, "own activation", p.update("user.updated", 10, true, nil))
					if name == "directory" { // it disabled the account, which is over
						p.expired("the old sign-ins after the return")
					} else {
						p.revoked("the old sign-ins after the return")
					}
				})
			}
		}
	}
	// Without a subject the token names the accounts of its sid.
	p := newPauseFixture(t)
	ok200(t, "own sid", p.logoutNaming("org_a", "", "sid-browser", "org_not_active"))
	p.want("a late stop of the own org, by sid", 401, "unauthenticated", 204, "")
	ok200(t, "another org's sid", p.logoutNaming("org_b", "", "sid-browser", "org_not_active"))
	p.want("another org's stop, by sid", 401, "unauthenticated", 204, "")
	var sid string
	if err := p.db.QueryRow(`SELECT sso_sid FROM devices WHERE id=?`, p.phone.ID).Scan(&sid); err != nil || sid == "" {
		t.Fatalf("the phone's sid %q (%v)", sid, err)
	}
	ok200(t, "another org's sid on the phone", p.logoutNaming("org_b", "", sid, "org_not_active"))
	p.revoked("another org's stop, by the phone's sid")
}

// An account an administrator disabled here is not lifted into a pause by the directory.
func TestAPauseLeavesADisabledAccountDisabled(t *testing.T) {
	p := newPauseFixture(t)
	if _, err := p.db.Exec(`UPDATE users SET status='disabled' WHERE sso_subject='ann'`); err != nil {
		t.Fatal(err)
	}
	ok200(t, "pause", p.update("user.updated", 2, false, "org_not_active"))
	p.revoked("disabled, then paused")
}

// A pause between the phone's check and its write refuses the write with the same answer.
func TestAPhonesWriteRechecksThePause(t *testing.T) {
	p := newPauseFixture(t)
	tx, err := p.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	device := auth.Device{ID: p.phone.ID, UserID: p.phone.UserID}
	if err := auth.RecheckNativeDeviceTx(tx, device, time.Now()); err != nil {
		t.Fatalf("active: %v", err)
	}
	for q, want := range map[string]error{
		`UPDATE users SET status='` + storage.AccountPaused + `' WHERE sso_subject='ann'`: auth.ErrOrgStopped,
		`UPDATE users SET status='disabled' WHERE sso_subject='ann'`:                      auth.ErrDeviceRevoked,
		`UPDATE users SET status='unheard-of' WHERE sso_subject='ann'`:                    auth.ErrSessionInvalid,
		`UPDATE orgs SET status='deleted' WHERE id='org_a'`:                               auth.ErrOrgStopped,
		`UPDATE orgs SET status='deleted' WHERE id='org_a'; ` + orgAPurging:               auth.ErrDeviceRevoked,
	} {
		if _, err := tx.Exec(`SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(q); err != nil {
			t.Fatal(err)
		}
		if err := auth.RecheckNativeDeviceTx(tx, device, time.Now()); err != want {
			t.Errorf("%s: %v, want %v", q, err, want)
		}
		if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
	}
}

// waiting returns once n goroutines wait in function. It fails the test after a minute.
func waiting(t *testing.T, n int, function string) {
	t.Helper()
	buf := make([]byte, 8<<20)
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		found := 0
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			state, stack, _ := strings.Cut(g, "\n")
			frame, _, _ := strings.Cut(stack, "\n")
			if strings.Contains(state, "[select") && strings.Contains(frame, function+"(") {
				found++
			}
		}
		if found == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d calls wait in %s, want %d", found, function, n)
		}
	}
}

// Every caller waiting for the org's status gives its slot back, and a whole org's logouts share
// the reads: a big suspension neither blocks the server nor asks KyIdentity once per sign-in.
func TestManyLogoutsOfAStoppedOrgShareTheRead(t *testing.T) {
	defer func(w time.Duration) { orgAskWait = w }(orgAskWait)
	orgAskWait = 2 * time.Minute // the events below decide, not the machine's speed
	p := newPauseFixture(t)
	p.at("suspended", true)
	const n = 24
	requests := make([]*http.Request, n)
	for i := range requests {
		claims := p.logoutClaims(fmt.Sprintf("jti-many-%d", i), "ann", "")
		claims["org_id"], claims["ky_reason"] = "org_a", "org_not_active"
		requests[i] = httptest.NewRequest("POST", logoutPath, strings.NewReader(url.Values{"logout_token": {p.sign("logout+jwt", claims)}}.Encode()))
		requests[i].Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	p.mu.Lock() // the first read waits in KyIdentity until every other logout waits behind it
	answer := sync.OnceFunc(p.mu.Unlock)
	defer answer()
	before := p.reads.Load()
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := range requests {
		wg.Go(func() { codes[i] = p.send(requests[i]).Code })
		if i == 0 {
			for deadline := time.Now().Add(time.Minute); p.reads.Load() == before; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the first logout asked for no read")
				}
			}
		}
	}
	waiting(t, n-1, "orgsync.(*Poller).acquire")
	answer()
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Errorf("logout %d: %d", i, code)
		}
	}
	if reads := p.reads.Load() - before; reads != 2 {
		t.Errorf("%d reads for %d logouts of one org, want the first one's and one for the rest", reads, n)
	}
	p.paused("after the burst")
}

// While a logout waits for KyIdentity it holds no request slot, and takes one again before it goes on.
func TestALogoutWaitingForAnOrgHoldsNoSlot(t *testing.T) {
	p := newPauseFixture(t)
	slot, ctx := heldSlot(t)
	p.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- refreshStoppedOrg(ctx, p.db, p.orgPoll, p.issuer.URL, "ann") }()
	func() {
		defer p.mu.Unlock()
		slotGivenBack(t, slot, 3*time.Second)
	}()
	if err := <-done; err != nil || !slotHeld(ctx) {
		t.Fatalf("after the read: %v, slot held %v", err, slotHeld(ctx))
	}
}

// So does the check of a logout token, which may read KyIdentity's keys, and the wait for an organization
// a sign-in names before its list came.
func TestNoSlotWhileALogoutTokenOrANewOrgIsChecked(t *testing.T) {
	p := newPauseFixture(t)
	p.restartRouter() // one that has not read the keys yet
	for name, ask := range map[string]func(context.Context) error{
		"logout token": func(ctx context.Context) error {
			req := httptest.NewRequestWithContext(ctx, "POST", logoutPath, strings.NewReader(url.Values{"logout_token": {p.sign("logout+jwt", p.logoutClaims("jti-slot", "nobody", ""))}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if res := p.send(req); res.Code != 200 {
				return fmt.Errorf("%d %s", res.Code, res.Body)
			}
			return nil
		},
		"new org": func(ctx context.Context) error {
			_, _, err := tenancyRefusal(ctx, p.db, storage.Tenancy{Mode: "multi", StaffOrg: "org_staff"}, &sso.Claims{Subject: "zoe", OrgID: "org_new"}, p.orgPoll)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			slot, ctx := heldSlot(t)
			asked, answer := make(chan struct{}, 8), make(chan struct{})
			wait := func() { asked <- struct{}{}; <-answer }
			if name == "new org" {
				p.mu.Lock()
			} else {
				p.logoutFixture.mu.Lock()
				p.discoveryHook, p.jwksHook = wait, wait
				p.logoutFixture.mu.Unlock()
			}
			goOn := sync.OnceFunc(func() {
				if close(answer); name == "new org" {
					p.mu.Unlock()
				}
			})
			defer goOn()
			done := make(chan error, 1)
			go func() { done <- ask(ctx) }()
			slotGivenBack(t, slot, 3*time.Second)
			goOn()
			if err := <-done; err != nil && !errors.Is(err, errOrgUnknown) || !slotHeld(ctx) {
				t.Fatalf("%v, slot held %v", err, slotHeld(ctx))
			}
		})
	}
}

// heldSlot is a request that holds the only slot there is.
func heldSlot(t *testing.T) (databaseAdmission, context.Context) {
	t.Helper()
	slot := newDatabaseAdmission(1)
	if !slot.admit(context.Background()) {
		t.Fatal("no slot")
	}
	users := newUserAdmissionPool(1, 1)
	return slot, context.WithValue(context.Background(), requestAdmissionKey{}, &requestAdmission{db: slot, bodies: newDatabaseAdmission(1), userAPI: users, userBodies: users, held: true})
}

func slotHeld(ctx context.Context) bool {
	return ctx.Value(requestAdmissionKey{}).(*requestAdmission).held
}

// slotGivenBack waits until the request has given its slot back.
func slotGivenBack(t *testing.T, slot databaseAdmission, within time.Duration) {
	t.Helper()
	free, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	for !slot.admit(free) {
		if free.Err() != nil {
			t.Fatal("the slot stayed taken while KyIdentity was asked")
		}
		time.Sleep(5 * time.Millisecond)
	}
	slot.release()
}

// The console sends an account's status back with every edit: a paused one stays paused and keeps
// its sign-ins. An edit can't pause anyone, and can't lift a pause, disable the person or change
// their role under it.
func TestAnAdministratorsEditKeepsAPause(t *testing.T) {
	actor, target := roleChange(t)
	if _, err := target.db.Exec(`UPDATE users SET status=? WHERE id=?`, storage.AccountPaused, target.id); err != nil {
		t.Fatal(err)
	}
	if code := adminRead(t, target); code != 403 {
		t.Fatalf("a paused administrator: %d", code)
	}
	if code, out := setAccount(t, actor, target.id, "admin", storage.AccountPaused, "5"); code != 204 {
		t.Fatalf("a quota edit: %d %s", code, out)
	}
	for _, c := range [][2]string{{"admin", "active"}, {"admin", "disabled"}, {"user", storage.AccountPaused}, {"user", "active"}} {
		if code, out := setAccount(t, actor, target.id, c[0], c[1], "6"); code != 409 || errorCode(t, out) != "account_paused" {
			t.Errorf("role %s, status %s: %d %s", c[0], c[1], code, out)
		}
	}
	if n := count(t, target.db, `SELECT count(*) FROM users u JOIN sessions s ON s.user_id=u.id AND s.revoked_at='' WHERE u.status='paused' AND u.role='admin' AND u.quota_bytes=5`); n != 1 {
		t.Fatalf("%d paused accounts with their session and the new quota", n)
	}
	if code, out := status(t, target.do(t, http.MethodPatch, "/api/v1/admin/users/"+actor.id, []byte(`{}`), true, false)); code != 403 || errorCode(t, out) != "org_not_active" {
		t.Fatalf("a paused administrator's write: %d %s", code, out)
	}
	if _, err := target.db.Exec(`UPDATE users SET status='active' WHERE id=?`, target.id); err != nil {
		t.Fatal(err)
	}
	if code, out := setAccount(t, actor, target.id, "admin", storage.AccountPaused, "5"); code != 400 {
		t.Fatalf("pausing by hand: %d %s", code, out)
	}
	if code := adminRead(t, target); code != 200 {
		t.Fatalf("resumed: %d", code)
	}
}

// A pause takes no key and no sign-in away: an administrator's password reset is refused, and the
// person's own recovery waits, its code unspent.
func TestAPasswordResetWaitsOutAPause(t *testing.T) {
	p, notebook := pairedOnly(t)
	p.createIdentity(t)
	admin := p.addAdmin(t, "ops")
	admin.stepUp(t)
	recovery, hash, err := auth.NewRecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`UPDATE users SET recovery_hash=?,password_admin_known=0,status=? WHERE id=?`, hash, storage.AccountPaused, pairUser); err != nil {
		t.Fatal(err)
	}
	secret := `"newAuthSecret":"` + strings.Repeat("d", 64) + `","newLoginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}`
	reset := func() (int, string) {
		return status(t, admin.do(t, http.MethodPost, "/api/v1/admin/users/"+pairUser+"/password", []byte("{"+secret), true, false))
	}
	recoverWith := func(code string) (int, string) {
		return status(t, p.do(t, http.MethodPost, "/api/v1/auth/recover", []byte(`{"username":"pair","recoveryCode":`+quote(code)+`,`+secret), false, false))
	}
	kept := func() string {
		var sessions, devices, wraps int
		var hash, recovery string
		if err := p.db.QueryRow(`SELECT auth_secret_hash,recovery_hash,(SELECT count(*) FROM sessions WHERE user_id=u.id AND revoked_at=''),(SELECT count(*) FROM devices WHERE user_id=u.id AND revoked_at=''),(SELECT count(*) FROM user_identities WHERE user_id=u.id AND length(wrapped_private_key)>0) FROM users u WHERE id=?`, pairUser).Scan(&hash, &recovery, &sessions, &devices, &wraps); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(hash, recovery, sessions, devices, wraps, envelopes(t, p, p.deviceID, notebook))
	}
	before := kept()
	if code, out := reset(); code != 409 || errorCode(t, out) != "account_paused" {
		t.Errorf("reset: %d %s", code, out)
	}
	if code, out := recoverWith(recovery); code != 403 || errorCode(t, out) != "org_not_active" {
		t.Errorf("recovery: %d %s", code, out)
	}
	if code, out := recoverWith(recovery + "x"); code != 401 {
		t.Errorf("a wrong code: %d %s", code, out)
	}
	if after := kept(); after != before {
		t.Errorf("the pause changed %s to %s", before, after)
	}
	if _, err := p.db.Exec(`UPDATE users SET status='active' WHERE id=?`, pairUser); err != nil {
		t.Fatal(err)
	}
	if code, out := recoverWith(recovery); code != 200 {
		t.Errorf("recovery after the pause: %d %s", code, out)
	}
	if code, out := reset(); code != 204 {
		t.Errorf("reset after the pause: %d %s", code, out)
	}
}

// An organisation whose purge began between the credential check and the attachment, or ended by then,
// answers as the credential's own check would: only that tells a phone to erase. A stopped one, or a
// deleted one before its purge, still answers org_not_active.
func TestAnOrgDeletedUnderAnAttachmentEndsTheCredential(t *testing.T) {
	for _, c := range []struct {
		name, change, browser, phone string
		code                         int
	}{
		{"suspended", `UPDATE orgs SET status='suspended' WHERE id='org_a'`, "org_not_active", "org_not_active", 403},
		{"deleted", `UPDATE orgs SET status='deleted' WHERE id='org_a'`, "org_not_active", "org_not_active", 403},
		{"being purged", `UPDATE orgs SET status='deleted' WHERE id='org_a'; ` + orgAPurging, "unauthenticated", "device_revoked", 401},
		{"purged", `DELETE FROM users WHERE org_id='org_a'`, "unauthenticated", "device_revoked", 401},
	} {
		for who, want := range map[string]string{"browser": c.browser, "phone": c.phone, "paired phone": c.phone} {
			p := newPauseFixture(t)
			if who == "paired phone" {
				p.phone = p.paired()
			}
			h := auth.RequireEither(p.db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := p.db.Exec(c.change); err != nil {
					t.Error(err)
				}
				blobs, done := requestBlobs(r, &replicaBlobs{db: p.db})
				defer done()
				writeBlobError(w, r, prepareBlobOpen(blobs))
			}))
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Pattern = "GET /api/v1/attachments/{id}" // a route a phone may use, as the mux names it
			if who != "browser" {
				r.Header.Set("X-Kynotes-Device-Id", p.phone.ID)
				r.Header.Set("X-Kynotes-Device-Secret", p.phone.Secret)
			} else {
				for _, cookie := range p.cookies {
					r.AddCookie(cookie)
				}
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != c.code || errorCode(t, rec.Body.String()) != want {
				t.Errorf("%s, %s: %d %s, want %d %s", c.name, who, rec.Code, rec.Body, c.code, want)
			}
		}
	}
}

// The last check before a save claims its file goes by the organisation, also when the notebook is
// gone: a purge deletes notebooks first, and a missing one says nothing about a stop.
func TestAClaimGoesByTheOrgNotTheNotebook(t *testing.T) {
	p := newPauseFixture(t)
	b := &requestObjects{db: p.db, org: "org_a"}
	for _, c := range []struct {
		status string
		want   error
	}{{"active", nil}, {"suspended", auth.ErrOrgStopped}, {"deleted", auth.ErrOrgStopped}, {"purging", errAccountEnded}, {"purged", errAccountEnded}} {
		q := `UPDATE orgs SET status='` + c.status + `' WHERE id='org_a'`
		switch c.status { // both still deleted
		case "purging":
			q = orgAPurging
		case "purged":
			q = `DELETE FROM server_settings WHERE key='purge_fence:org_a'; UPDATE orgs SET purged_at='t' WHERE id='org_a'`
		}
		if _, err := p.db.Exec(q); err != nil {
			t.Fatal(err)
		}
		tx, err := p.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := b.checkServes(tx, "ctr_gone"); err == nil || c.want != nil && !errors.Is(err, c.want) || c.want == nil && (errors.Is(err, auth.ErrOrgStopped) || errors.Is(err, errAccountEnded)) {
			t.Errorf("%s: %v, want %v", c.status, err, c.want)
		}
		tx.Rollback()
	}
}

// A phone whose account was erased, or whose organisation was purged, is still told so once its row is gone,
// and nobody without its secret is.
func TestAPhoneLearnsItsAccountIsGoneAfterThePurge(t *testing.T) {
	noObjects := func(context.Context, string, func(context.Context) error) error { return nil }
	for name, remove := range map[string]func(p *pauseFixture) error{
		"organisation purged": func(p *pauseFixture) error {
			p.at("deleted", true)
			if err := p.orgPoll.Poll(t.Context()); err != nil {
				return err
			}
			return p.purge(noObjects)
		},
		"person erased": func(p *pauseFixture) error {
			ok200(t, "erase", p.update("user.erased", 5, false, nil))
			return storage.EraseMembers(t.Context(), p.db)
		},
		// The record's time starts at the deletion, so the next sweep leaves it.
		"person erased long after the phone was revoked": func(p *pauseFixture) error {
			if _, err := p.db.Exec(`UPDATE devices SET revoked_at='2020-01-31T23:59:59Z'`); err != nil {
				return err
			}
			ok200(t, "erase", p.update("user.erased", 5, false, nil))
			if err := storage.EraseMembers(t.Context(), p.db); err != nil || !storage.OnPostgresTest() {
				return err
			}
			return storage.SweepSharedState(t.Context(), p.db)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPauseFixture(t)
			sum := sha256.Sum256([]byte(p.phone.Secret))
			if _, err := p.db.Exec(`INSERT INTO ended_devices(secret_hash,ended_on) VALUES(?,'2026-12-01')`, "sha256:"+hex.EncodeToString(sum[:])); err != nil {
				t.Fatal(err)
			}
			p.works("a live device with an old record") // as after restoring a backup
			if _, err := p.db.Exec(`DELETE FROM ended_devices`); err != nil {
				t.Fatal(err)
			}
			if err := remove(p); err != nil {
				t.Fatal(err)
			}
			if n := count(t, p.db, `SELECT count(*) FROM devices`); n != 0 {
				t.Fatalf("%d devices left", n)
			}
			p.revoked("after the purge")
			stranger := p.phone
			stranger.Secret += "x"
			if res := p.asDevice(stranger, "GET", "/device-protected", ""); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
				t.Errorf("another secret: %d %s", res.Code, res.Body)
			}
			if _, err := p.db.Exec(`ALTER TABLE ended_devices RENAME TO away`); err != nil {
				t.Fatal(err)
			}
			if res := p.asDevice(p.phone, "GET", "/device-protected", ""); res.Code != 503 {
				t.Errorf("unreadable record: %d %s", res.Code, res.Body)
			}
		})
	}
}

// Nothing before an organisation's final purge tells a phone to erase: not a scheduled deletion, not its
// cancellation, not the deletion itself. Once the purge's first transaction is committed it hears
// device_revoked, whatever is listed later and wherever the purge stops. So does a phone paired from the
// browser, which goes by that browser session until then.
func TestAPhoneLearnsOnlyFromTheFinalPurge(t *testing.T) {
	p := newPauseFixture(t)
	linked := p.paired()
	paired := func(when string, status int, code string) {
		t.Helper()
		for _, path := range []string{"/api/v1/sync/pending", "/api/v1/me/identity"} {
			want, wantCode := status, code
			if status == 200 && path == "/api/v1/me/identity" {
				want, wantCode = 401, "unauthenticated" // not a paired phone's route
			}
			if res := p.asDevice(linked, "GET", path, ""); res.Code != want || wantCode != "" && authErrorCode(t, res) != wantCode {
				t.Errorf("%s: the paired phone on %s: %d %s, want %d %s", when, path, res.Code, res.Body, want, wantCode)
			}
		}
		if res := p.asDevice(nativeCreds{ID: linked.ID, Secret: linked.Secret + "x"}, "GET", "/api/v1/sync/pending", ""); status == 401 && (res.Code != 401 || authErrorCode(t, res) != "unauthenticated") {
			t.Errorf("%s: another secret for the paired phone: %d %s", when, res.Code, res.Body)
		}
	}
	paired("before", 200, "")
	poll := func(status string) {
		t.Helper()
		p.at(status, true)
		if err := p.orgPoll.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	noObjects := func(context.Context, string, func(context.Context) error) error { return nil }
	poll("deletion_scheduled")
	p.paused("scheduled")
	paired("scheduled", 403, "org_not_active")
	if err := p.purge(noObjects); err != nil {
		t.Fatal(err)
	}
	p.paused("scheduled, after a purge run")
	poll("active")
	p.works("cancelled")
	paired("cancelled", 200, "")
	late := p.pairing(p.cookies) // a phone about to be paired when the organisation is deleted
	poll("deletion_scheduled")
	poll("deleted")
	if res := p.register(late); res.Code != 409 {
		t.Errorf("a phone paired after the deletion: %d %s", res.Code, res.Body)
	}
	p.closed("deleted")
	paired("deleted", 401, "unauthenticated")

	// The purge can't record that it begins: nothing is deleted and no phone is told.
	if _, err := p.db.Exec(`ALTER TABLE audit_events RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if err := p.purge(noObjects); err == nil {
		t.Fatal("purged without a record of it")
	}
	if _, err := p.db.Exec(`ALTER TABLE away RENAME TO audit_events`); err != nil {
		t.Fatal(err)
	}
	p.closed("a purge that could not begin")
	paired("a purge that could not begin", 401, "unauthenticated")

	// It begins and stops before it deletes anything.
	if _, err := p.db.Exec(`ALTER TABLE activity RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if err := p.purge(noObjects); err == nil {
		t.Fatal("purged without a table")
	}
	if _, err := p.db.Exec(`ALTER TABLE away RENAME TO activity`); err != nil {
		t.Fatal(err)
	}
	if n := count(t, p.db, `SELECT count(*) FROM devices WHERE platform<>'identity'`); n != 2 {
		t.Fatalf("%d devices left before the first deletion, want both", n)
	}
	p.revoked("purge begun")
	paired("purge begun", 401, "device_revoked")

	// The object store is down: the rows are gone, the purge goes on another time.
	down := errors.New("object store is down")
	if err := p.purge(func(context.Context, string, func(context.Context) error) error { return down }); !errors.Is(err, down) {
		t.Fatalf("purge: %v", err)
	}
	p.revoked("purge stopped half-way")
	paired("purge stopped half-way", 401, "device_revoked")
	poll("active")
	p.revoked("listed as active during the purge")
	if err := p.purge(noObjects); err != nil {
		t.Fatal(err)
	}
	p.revoked("purged")
	paired("purged", 401, "device_revoked")
}

// Restoring a backup, or accepting another identity provider's settings, ends every sign-in, but no phone
// is told to erase: it hears session_expired and goes on after signing in again.
func TestARestoreOrAProviderChangeErasesNoPhone(t *testing.T) {
	for name, end := range map[string]func(tx *sql.Tx) error{
		"restore": func(tx *sql.Tx) error { return storage.RevokeRestoredCredentials(t.Context(), tx) },
		"provider change": func(tx *sql.Tx) error {
			return storage.RevokeSSOCredentialsTx(tx, time.Now().UTC().Format(time.RFC3339))
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPauseFixture(t)
			tx, err := p.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if err := end(tx); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			p.expired("after the " + name)
			p.phone = p.nativeLogin(t, "ann", delivered(false))
			if res := p.asDevice(p.phone, "GET", "/api/v1/sync/pending", ""); res.Code != 200 {
				t.Errorf("after signing in again: %d %s", res.Code, res.Body)
			}
		})
	}
}

// The phones of an account that was disabled or removed are told to erase, whether the app signed in
// itself or was paired by QR code. A paused account's phones aren't, nor is one that was only unpaired.
func TestADisabledAccountsPhonesErase(t *testing.T) {
	p := newPauseFixture(t)
	want := func(when string, c nativeCreds, status int, code string) {
		t.Helper()
		for _, path := range []string{"/api/v1/sync/pending", "/api/v1/me/identity"} {
			if res := p.asDevice(c, "GET", path, ""); res.Code != status || authErrorCode(t, res) != code {
				t.Errorf("%s: %s: %d %s, want %d %s", when, path, res.Code, res.Body, status, code)
			}
		}
	}
	unpair := func(c nativeCreds) {
		t.Helper()
		if _, err := p.db.Exec(`UPDATE devices SET revoked_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339), c.ID); err != nil {
			t.Fatal(err)
		}
		want("unpaired", c, 401, "unauthenticated")
	}
	unpair(p.paired())
	linked := p.paired() // the same phone, paired again
	ok200(t, "pause", p.update("user.updated", 2, false, "org_not_active"))
	want("paused, native", p.phone, 403, "org_not_active")
	want("paused, paired", linked, 403, "org_not_active")

	ok200(t, "disable", p.update("user.updated", 3, false, nil))
	for name, c := range map[string]nativeCreds{"native": p.phone, "paired": linked} {
		want("disabled, "+name, c, 401, "device_revoked")
		want("disabled, "+name+" with another secret", nativeCreds{ID: c.ID, Secret: c.Secret + "x"}, 401, "unauthenticated")
	}
	want("disabled, an unknown phone", nativeCreds{ID: "dev_unknown", Secret: linked.Secret}, 401, "unauthenticated")
	ok200(t, "KyIdentity's logout for the disabled person", p.logoutFor(nil))
	want("disabled and logged out", p.phone, 401, "device_revoked")

	// A phone that was offline all the while keeps its copy and asks for a new sign-in.
	ok200(t, "enable", p.update("user.updated", 4, true, nil))
	want("enabled again, paired", linked, 401, "unauthenticated") // pairs again
	want("enabled again, native", p.phone, 401, "session_expired")
	// A role change ends sign-ins too, and says nothing about the person's copy. A phone that was itself
	// removed is told so, whatever happens to its account later.
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(1100 * time.Millisecond))) // a sign-in started in the second of the disabling is refused
	kept, removed := p.nativeLogin(t, "ann", delivered(false)), p.nativeLogin(t, "ann", delivered(false))
	if res := p.asDevice(removed, "POST", "/api/v1/devices/self/revoke", ""); res.Code != 204 {
		t.Fatalf("remove one phone: %d %s", res.Code, res.Body)
	}
	want("removed", removed, 401, "device_revoked")
	ok200(t, "disable again", p.update("user.updated", 5, false, "access_ended"))
	ok200(t, "enable again", p.update("user.updated", 6, true, nil))
	want("removed, its account back", removed, 401, "device_revoked")
	want("only disabled for a while", kept, 401, "session_expired")
}

// A status this version doesn't know refuses a native phone too, without telling it to erase.
func TestAnUnknownStatusErasesNoPhone(t *testing.T) {
	p := newPauseFixture(t)
	for status, code := range map[string]string{"unheard-of": "unauthenticated", "": "unauthenticated", "erased": "device_revoked", "disabled": "device_revoked"} {
		if _, err := p.db.Exec(`UPDATE users SET status=? WHERE sso_subject='ann'`, status); err != nil {
			t.Fatal(err)
		}
		p.want("status "+status, 401, "unauthenticated", 401, code)
	}
	if _, err := p.db.Exec(`UPDATE users SET status='active' WHERE sso_subject='ann'`); err != nil {
		t.Fatal(err)
	}
	p.works("active again")
}

// A sign-in kept because the organisation stopped is still found by its sid: after a restore KyIdentity
// asks for a new one, which ends it as expired.
func TestAPausedSignInIsFoundByItsSID(t *testing.T) {
	p := newPauseFixture(t)
	var phone string
	if err := p.db.QueryRow(`SELECT sso_sid FROM devices WHERE id=?`, p.phone.ID).Scan(&phone); err != nil || phone == "" {
		t.Fatalf("the phone's sid %q: %v", phone, err)
	}
	ok200(t, "pause", p.update("user.updated", 2, false, "org_not_active"))
	for _, sid := range []string{"sid-browser", phone} {
		ok200(t, "kept", p.logoutNaming("org_a", "", sid, "org_not_active"))
	}
	p.paused("kept")
	for _, sid := range []string{"sid-browser", phone} {
		ok200(t, "sign in again", p.logoutNaming("org_a", "", sid, "sign_in_again"))
	}
	if n := count(t, p.db, `SELECT (SELECT count(*) FROM sessions WHERE revoked_at<>'')+(SELECT count(*) FROM devices WHERE revoked_at<>'')`); n != 0 {
		t.Errorf("%d sessions and devices revoked", n)
	}
	ok200(t, "resume", p.update("user.updated", 3, true, nil))
	p.expired("after the return")
}
