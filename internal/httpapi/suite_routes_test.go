package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

const suiteSecret = "suite-client-secret"

// suiteFixture: SSO configured with a client secret, and a fake KyIdentity directory that answers
// each sub with its own one-app list, or 500 while failing is set.
type suiteFixture struct {
	*logoutFixture
	mu      sync.Mutex
	asked   []string
	failing bool
}

func newSuiteFixture(t *testing.T) *suiteFixture {
	f := &suiteFixture{logoutFixture: newLogoutFixture(t)}
	if err := f.settings.Save(sso.SSOSettings{Enabled: true, IssuerURL: f.issuer.URL, ClientID: "kynotes", ClientSecret: suiteSecret, AutoProvision: true}); err != nil {
		t.Fatal(err)
	}
	f.restartRouter()
	f.logoutFixture.suite = func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); !ok || id != "kynotes" || secret != suiteSecret {
			http.Error(w, `{"error":"invalid_client"}`, 401)
			return
		}
		sub := r.URL.Query().Get("sub")
		f.mu.Lock()
		f.asked = append(f.asked, sub)
		failing := f.failing
		f.mu.Unlock()
		if failing {
			http.Error(w, "down", 500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"apps": []map[string]string{{"id": "kypost", "name": "KyPost for " + sub, "url": "https://mail.example.com/api/auth/oidc/login"}}})
	}
	return f
}

func (f *suiteFixture) ssoCookies(subject string) []*http.Cookie {
	f.t.Helper()
	res := f.send(f.beginLogin(subject, "sid-"+subject, time.Now()))
	if res.Code != 302 {
		f.t.Fatalf("callback: %d %s", res.Code, res.Body.String())
	}
	return liveCookies(res)
}

func (f *suiteFixture) apps(cookies []*http.Cookie) []map[string]string {
	f.t.Helper()
	res := f.send(withCookies(httptest.NewRequest("GET", "/api/v1/suite/apps", nil), cookies))
	var body struct {
		Apps []map[string]string `json:"apps"`
	}
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.Apps == nil {
		f.t.Fatalf("suite apps: %d %s", res.Code, res.Body.String())
	}
	if res.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatal("suite apps response is cacheable")
	}
	return body.Apps
}

func (f *suiteFixture) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.asked...)
}

func TestSuiteAppsForSSOUser(t *testing.T) {
	f := newSuiteFixture(t)
	apps := f.apps(f.ssoCookies("alice"))
	if len(apps) != 1 || apps[0]["id"] != "kypost" || apps[0]["name"] != "KyPost for alice" || apps[0]["url"] != "https://mail.example.com/api/auth/oidc/login" {
		t.Fatalf("apps = %v", apps)
	}
	if got := f.calls(); len(got) != 1 || got[0] != "alice" {
		t.Fatalf("KyIdentity asked for %v, want the session's subject", got)
	}
}

func TestSuiteAppsEmptyForLocalUser(t *testing.T) {
	f := newSuiteFixture(t)
	userID, _ := ids.Mint("usr")
	secret := testAuthSecretHash(t, strings.Repeat("a", 64))
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.db.Exec(`INSERT INTO users(id, username, auth_secret_hash, login_salt, login_iterations, role, account_kind, status, created_at, updated_at) VALUES(?, 'local', ?, 'salt', 600000, 'user', 'user', 'active', ?, ?)`, userID, secret, now, now); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if _, err := auth.MintSession(f.db, rec, userID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if apps := f.apps(liveCookies(rec)); len(apps) != 0 {
		t.Fatalf("local user got %v", apps)
	}
	if got := f.calls(); len(got) != 0 {
		t.Fatalf("a local session asked KyIdentity: %v", got)
	}
	if res := f.send(httptest.NewRequest("GET", "/api/v1/suite/apps", nil)); res.Code != 401 {
		t.Fatalf("anonymous: %d", res.Code)
	}
}

func TestSuiteAppsEmptyWhenKyIdentityFails(t *testing.T) {
	var logged bytes.Buffer
	original := errorLog
	errorLog = logging.New(&logged, "info", "json")
	t.Cleanup(func() { errorLog = original })
	f := newSuiteFixture(t)
	cookies := f.ssoCookies("carol")
	f.mu.Lock()
	f.failing = true
	f.mu.Unlock()
	if apps := f.apps(cookies); len(apps) != 0 {
		t.Fatalf("failure gave %v", apps)
	}
	if !strings.Contains(logged.String(), "suite.apps") || strings.Contains(logged.String(), "carol") || strings.Contains(logged.String(), suiteSecret) {
		t.Fatalf("log = %s", logged.String())
	}
	// A failure is remembered for a moment, so that nobody asks a struggling KyIdentity again and again.
	f.mu.Lock()
	f.failing = false
	f.mu.Unlock()
	if apps := f.apps(cookies); len(apps) != 0 || len(f.calls()) != 1 {
		t.Fatalf("right after the failure: %v, asked %v", apps, f.calls())
	}
}

// Everybody who wants the same list waits for one question; a failure counts for ten seconds, a list for a minute.
func TestSuiteCacheAsksOnceAndRemembers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &suiteCache{entries: map[string]*suiteEntry{}}
		var asked, yielded atomic.Int32
		var fail atomic.Bool
		get := func() int {
			return len(c.get("ann", func() { yielded.Add(1) }, func() ([]suitedir.App, error) {
				asked.Add(1)
				time.Sleep(2 * time.Second)
				if fail.Load() {
					return nil, errors.New("down")
				}
				return []suitedir.App{{ID: "kypost"}}, nil
			}))
		}
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() {
				if n := get(); n != 1 {
					t.Errorf("%d apps", n)
				}
			})
		}
		wg.Wait()
		if asked.Load() != 1 || yielded.Load() != 5 {
			t.Fatalf("asked %d times, %d of 5 gave their slot back", asked.Load(), yielded.Load())
		}
		fail.Store(true)
		time.Sleep(suiteAppsTTL - time.Second)
		if n := get(); n != 1 || asked.Load() != 1 || yielded.Load() != 5 {
			t.Fatalf("within the minute: %d apps, asked %d times", n, asked.Load())
		}
		time.Sleep(time.Second)
		for range 2 {
			if n := get(); n != 0 || asked.Load() != 2 {
				t.Fatalf("a failure: %d apps, asked %d times", n, asked.Load())
			}
		}
		fail.Store(false)
		time.Sleep(suiteAppsRetry)
		if n := get(); n != 1 || asked.Load() != 3 {
			t.Fatalf("after the failure: %d apps, asked %d times", n, asked.Load())
		}
	})
}

// While KyIdentity is slow the request holds no slot, and it gives up after suiteAppsTimeout.
func TestSuiteAppsHoldNoSlotAndGiveUp(t *testing.T) {
	f := newSuiteFixture(t)
	cookies := f.ssoCookies("dora")
	f.mu.Lock()
	f.logoutFixture.suite = func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	f.mu.Unlock()
	slot, ctx := heldSlot(t)
	start := time.Now()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- f.send(withCookies(httptest.NewRequestWithContext(ctx, "GET", "/api/v1/suite/apps", nil), cookies))
	}()
	slotGivenBack(t, slot, suiteAppsTimeout/2)
	res := <-done
	if took := time.Since(start); res.Code != 200 || strings.TrimSpace(res.Body.String()) != `{"apps":[]}` || took > 2*suiteAppsTimeout {
		t.Fatalf("after %v: %d %s", took, res.Code, res.Body)
	}
}

func TestSuiteAppsCachedPerUser(t *testing.T) {
	f := newSuiteFixture(t)
	alice, bob := f.ssoCookies("alice"), f.ssoCookies("bob")
	f.apps(alice)
	if apps := f.apps(alice); apps[0]["name"] != "KyPost for alice" {
		t.Fatalf("cached apps = %v", apps)
	}
	if apps := f.apps(bob); len(apps) != 1 || apps[0]["name"] != "KyPost for bob" {
		t.Fatalf("bob got %v", apps)
	}
	if got := f.calls(); len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("KyIdentity asked %v, want alice once then bob", got)
	}
}

// Somebody looks for a person to invite: whom KyIdentity names for them, each with the account an
// invitation needs, or none while they have never opened KyNotes.
func TestSuitePeople(t *testing.T) {
	var logged bytes.Buffer
	original := errorLog
	errorLog = logging.New(&logged, "info", "json")
	t.Cleanup(func() { errorLog = original })
	f := newSuiteFixture(t)
	status := 200
	f.logoutFixture.suite = func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if id, secret, _ := r.BasicAuth(); r.URL.Path != "/api/suite/people" || id != "kynotes" || secret != suiteSecret || q.Get("sub") != "alice" || q.Get("q") != "Be" {
			t.Errorf("KyIdentity was asked %s as %s", r.URL, id)
		}
		if status != 200 {
			http.Error(w, "down", status)
			return
		}
		people := []map[string]string{}
		for _, sub := range []string{"ben", "beata", "bella", "berta", "bert", "beth"} {
			people = append(people, map[string]string{"sub": sub, "name": "Be " + sub, "email": sub + "@example.com"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"people": people})
	}
	alice := f.ssoCookies("alice")
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_other','active','local')`); err != nil {
		t.Fatal(err)
	}
	account := func(sub, issuer, status, kind, org string) string {
		id, _ := ids.Mint("usr")
		if _, err := f.db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,created_at,updated_at,sso_subject,sso_issuer,org_id) VALUES(?,?,'','',600000,?,?,?,?,?,?,?,?)`, id, sub+"-"+kind+org, kind, kind, status, now, now, sub, issuer, org); err != nil {
			t.Fatal(err)
		}
		return id
	}
	var home string
	if err := f.db.QueryRow(`SELECT org_id FROM users WHERE sso_subject='alice'`).Scan(&home); err != nil {
		t.Fatal(err)
	}
	ben := account("ben", f.issuer.URL, "active", "user", home)
	account("beata", "https://other.example", "active", "user", home) // another provider's person
	account("bella", f.issuer.URL, "disabled", "user", home)
	account("berta", f.issuer.URL, "active", "admin", home)
	account("bert", f.issuer.URL, "active", "user", "org_other")

	ask := func(cookies []*http.Cookie, q string) *httptest.ResponseRecorder {
		return f.send(withCookies(httptest.NewRequest("GET", "/api/v1/suite/people?q="+q, nil), cookies))
	}
	res := ask(alice, "+Be+")
	want := `{"people":[{"name":"Be ben","email":"ben@example.com","userId":"` + ben + `"},` + // and no username
		`{"name":"Be beata","email":"beata@example.com","userId":""},{"name":"Be bella","email":"bella@example.com","userId":""},` +
		`{"name":"Be beth","email":"beth@example.com","userId":""}]}`
	if res.Code != 200 || strings.TrimSpace(res.Body.String()) != want || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s\nwant %s", res.Code, res.Body, want)
	}
	// KyIdentity is asked without a database slot, and the accounts are looked up with one again.
	slot, ctx := heldSlot(t)
	answer := f.logoutFixture.suite
	f.logoutFixture.suite = func(w http.ResponseWriter, r *http.Request) {
		slotGivenBack(t, slot, 3*time.Second)
		answer(w, r)
	}
	if res := f.send(withCookies(httptest.NewRequestWithContext(ctx, "GET", "/api/v1/suite/people?q=Be", nil), alice)); res.Code != 200 || !slotHeld(ctx) {
		t.Fatalf("%d %s, slot held %v", res.Code, res.Body, slotHeld(ctx))
	}
	f.logoutFixture.suite = answer
	for _, q := range []string{"", "B", "+B+", strings.Repeat("b", 65), "%ff%fe"} {
		if res := ask(alice, q); res.Code != 400 {
			t.Fatalf("q=%q: %d", q, res.Code)
		}
	}
	status = 500
	if res := ask(alice, "Be"); res.Code != 503 || strings.Contains(logged.String(), "Be") || strings.Contains(logged.String(), "alice") || !strings.Contains(logged.String(), "suite.people") {
		t.Fatalf("%d, log %s", res.Code, logged.String())
	}

	// Nobody to ask for somebody who signed in with a password.
	id := account("", "", "active", "user", home)
	rec := httptest.NewRecorder()
	if _, err := auth.MintSession(f.db, rec, id, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if res := ask(liveCookies(rec), "Be"); res.Code != 404 {
		t.Fatalf("password session: %d", res.Code)
	}
	if res := ask(nil, "Be"); res.Code != 401 {
		t.Fatalf("signed out: %d", res.Code)
	}
	// Nor under a sign-in from another provider than the one configured now.
	f.logoutFixture.suite = func(http.ResponseWriter, *http.Request) { t.Error("KyIdentity was asked") }
	if _, err := f.db.Exec(`UPDATE sessions SET sso_issuer='https://other.example' WHERE sso_issuer=?`, f.issuer.URL); err != nil {
		t.Fatal(err)
	}
	if res := ask(alice, "Be"); res.Code != 404 {
		t.Fatalf("another provider's session: %d", res.Code)
	}
	// One account's searches in a minute, whatever they ask; somebody else's go on.
	limited := rateLimitMiddleware(config.Defaults(), f.db, f.router)
	ask = func(cookies []*http.Cookie, path string) *httptest.ResponseRecorder {
		res := httptest.NewRecorder()
		limited.ServeHTTP(res, withCookies(httptest.NewRequest("GET", path+"?q=B", nil), cookies))
		return res
	}
	for n := range 61 {
		want := 400
		if n == 60 {
			want = 429
		}
		res := ask(alice, []string{"/api/v1/suite/people", "/api/suite/people"}[n%2])
		if res.Code != want && !(want == 400 && res.Code == 404) {
			t.Fatalf("search %d: %d", n+1, res.Code)
		}
		if after := res.Header().Get("Retry-After"); (after != "") != (n == 60) {
			t.Fatalf("search %d: Retry-After %q", n+1, after)
		}
	}
	if res := ask(liveCookies(rec), "/api/v1/suite/people"); res.Code != 400 {
		t.Fatalf("somebody else: %d", res.Code)
	}
}

// A paused organization's people find nobody, and KyIdentity isn't asked.
func TestSuitePeopleOfAPausedOrganization(t *testing.T) {
	p := newPauseFixture(t)
	p.at("suspended", true)
	if err := p.orgPoll.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	p.suite = func(_ http.ResponseWriter, r *http.Request) { t.Errorf("KyIdentity was asked %s", r.URL) }
	res := p.send(withCookies(httptest.NewRequest("GET", "/api/v1/suite/people?q=Be", nil), p.cookies))
	if res.Code != 403 || authErrorCode(t, res) != "org_not_active" {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
}
