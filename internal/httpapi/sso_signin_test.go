package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const signInRoutePath = "/api/v1/auth/sign-in-route"
const oidcLoginPath = "/api/v1/auth/oidc/login"
const oidcCallbackPath = "/api/v1/auth/oidc/callback"

func TestSingleSignInRoutesByDomainNotAccount(t *testing.T) {
	t.Setenv("KYNOTES_SSO_EMAIL_DOMAINS", " suite.example, other.example ")
	f := newLogoutFixture(t)
	id, _ := createAdminUser(t, f.db)
	if _, err := f.db.Exec(`UPDATE users SET username='known@suite.example' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	decision := func(email string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"email": email})
		return f.send(httptest.NewRequest(http.MethodPost, signInRoutePath, strings.NewReader(string(body))))
	}
	known, unknown := decision("known@suite.example"), decision("unknown@SUITE.example")
	if known.Code != 200 || known.Body.String() != "{\"kind\":\"sso\"}\n" || unknown.Code != known.Code || known.Body.String() != unknown.Body.String() {
		t.Fatalf("known: %d %s, unknown: %d %s", known.Code, known.Body, unknown.Code, unknown.Body)
	}
	for _, email := range []string{"name@local.example", "name@child.suite.example"} {
		if res := decision(email); res.Code != 200 || res.Body.String() != "{\"kind\":\"password\"}\n" {
			t.Fatalf("%s: got %d %s", email, res.Code, res.Body)
		}
	}
	if res := decision("not-an-email"); res.Code != 200 || res.Body.String() != "{\"kind\":\"password\"}\n" {
		t.Fatalf("invalid email: %d %s", res.Code, res.Body)
	}
}

func TestSingleSignInUsesSuiteDirectoryPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, override, policy, wantKind string
		status, directoryCalls           int
		wantRouting                      bool
	}{
		{"suite", "", `{"domains":["suite.example","xn--bcher-kva.example"]}`, "sso", 200, 1, true},
		{"override", "override.example", `{"domains":["suite.example"]}`, "password", 200, 0, true},
		{"existing-empty-policy", "", `{"domains":[]}`, "password", 200, 1, false},
		{"existing-unsupported-issuer", "", "", "password", 404, 1, false},
		{"unavailable", "", "", "password", 503, 1, false},
		{"redirect-refused", "", "", "password", 302, 1, false},
		{"malformed", "", `{"domains":["suite.example"]} trailing`, "password", 200, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KYNOTES_SSO_EMAIL_DOMAINS", tc.override)
			f := newLogoutFixture(t)
			settings := f.settings.Load()
			settings.ClientSecret = "test-client-secret"
			if err := f.settings.Save(settings); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			f.mu.Lock()
			f.suite = func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				id, secret, ok := r.BasicAuth()
				if r.Method != http.MethodGet || r.URL.Path != "/api/suite/email-domains" || r.URL.RawQuery != "" || !ok || id != settings.ClientID || secret != settings.ClientSecret {
					t.Error("unexpected suite policy request")
				}
				w.Header().Set("Location", "/api/suite/apps")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.policy))
			}
			f.mu.Unlock()
			f.restartRouter()
			request := func(method, path, body string) *httptest.ResponseRecorder {
				return f.send(httptest.NewRequest(method, path, strings.NewReader(body)))
			}
			const configPath = "/api/v1/auth/sso-config"
			if res := request(http.MethodGet, configPath, ""); res.Code != 200 || calls.Load() != 0 || strings.Contains(res.Body.String(), "domainRouting") {
				t.Fatalf("non-browser config: %d %s; directory calls %d", res.Code, res.Body, calls.Load())
			}
			res := request(http.MethodGet, configPath+"?browser=1", "")
			var out struct{ Enabled, DomainRouting bool }
			if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || !out.Enabled || out.DomainRouting != tc.wantRouting || strings.Contains(res.Body.String(), "suite.example") {
				t.Fatalf("browser config: %d %s", res.Code, res.Body)
			}
			checkRoute := func(email, want string) {
				t.Helper()
				body, _ := json.Marshal(map[string]string{"email": email})
				res := request(http.MethodPost, signInRoutePath, string(body))
				if res.Code != 200 || res.Body.String() != "{\"kind\":\""+want+"\"}\n" {
					t.Fatalf("routing: %d %s, want %s", res.Code, res.Body, want)
				}
			}
			checkRoute("name@suite.example", tc.wantKind)
			if tc.name == "suite" {
				checkRoute("name@bücher.example", "sso")
			}
			if tc.name == "override" {
				checkRoute("name@override.example", "sso")
			}
			if calls.Load() != int32(tc.directoryCalls) {
				t.Fatalf("directory called %d times, want %d", calls.Load(), tc.directoryCalls)
			}
			if !tc.wantRouting {
				start := request(http.MethodGet, oidcLoginPath+"?return_to=%2F", "")
				if start.Code != 302 || !strings.HasPrefix(start.Header().Get("Location"), f.issuer.URL+"/authorize?") {
					t.Fatalf("existing SSO cannot start: %d %s", start.Code, start.Body)
				}
			}
		})
	}
}

func TestSingleBrowserSSOPassesLoginHint(t *testing.T) {
	t.Setenv("KYNOTES_SSO_EMAIL_DOMAINS", "suite.example")
	f := newLogoutFixture(t)
	query := url.Values{"login_hint": {"unknown@SUITE.example"}, "return_to": {"/"}}
	res := f.send(httptest.NewRequest(http.MethodGet, oidcLoginPath+"?"+query.Encode(), nil))
	dest, err := url.Parse(res.Header().Get("Location"))
	if res.Code != 302 || err != nil || dest.Query().Get("login_hint") != "unknown@SUITE.example" {
		t.Fatalf("provider login hint: %d %s (%v)", res.Code, res.Header().Get("Location"), err)
	}
}

func TestSingleBrowserSSOOmitsAnOverlongLoginHint(t *testing.T) {
	domain := strings.Repeat("ü", 48) + "." + strings.Repeat("ü", 48) + "." + strings.Repeat("ü", 48) + ".example"
	t.Setenv("KYNOTES_SSO_EMAIL_DOMAINS", domain)
	f := newLogoutFixture(t)
	body, _ := json.Marshal(map[string]string{"email": "name@" + domain})
	if res := f.send(httptest.NewRequest(http.MethodPost, signInRoutePath, strings.NewReader(string(body)))); res.Code != 200 || res.Body.String() != "{\"kind\":\"sso\"}\n" {
		t.Fatalf("IDN route: %d %s", res.Code, res.Body)
	}
	query := url.Values{"login_hint": {"name@" + domain}, "return_to": {"/"}}
	res := f.send(httptest.NewRequest(http.MethodGet, oidcLoginPath+"?"+query.Encode(), nil))
	dest, err := url.Parse(res.Header().Get("Location"))
	if res.Code != 302 || err != nil || dest.Query().Has("login_hint") {
		t.Fatalf("sign-in should start without the optional hint: %d %v", res.Code, err)
	}
}

func TestSignInRouteUsesTheSSOBudget(t *testing.T) {
	f := newLogoutFixture(t)
	f.cfg.RateLimit.LoginPerMinute = 1
	f.cfg.RateLimit.SSOStartPerMinute = 1
	h := rateLimitMiddleware(f.cfg, f.db, f.router)
	route := func() int {
		res := httptest.NewRecorder()
		h.ServeHTTP(res, httptest.NewRequest(http.MethodPost, signInRoutePath, strings.NewReader(`{"email":"name@suite.example"}`)))
		return res.Code
	}
	if got := route(); got != 200 {
		t.Fatalf("first route lookup: %d", got)
	}
	params := httptest.NewRecorder()
	h.ServeHTTP(params, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login-params", strings.NewReader(`{"username":"name"}`)))
	if params.Code != 200 {
		t.Fatalf("the route lookup spent the password-login bucket: %d", params.Code)
	}
	if got := route(); got != 429 {
		t.Fatalf("second route lookup past sso_start_per_minute: %d, want 429", got)
	}
}

func TestHostedBrowserSSOConfig(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	f.mount(sso.NewFixedStore(f.settings.Load()))
	for _, path := range []string{"/api/v1/auth/sso-config?browser=1", "/api/auth/sso-config"} {
		res := f.send(httptest.NewRequest(http.MethodGet, path, nil))
		var out struct{ Enabled, Hosted, DomainRouting bool }
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || !out.Enabled || !out.Hosted || out.DomainRouting {
			t.Fatalf("%s: missing hosted mode in %d %s", path, res.Code, res.Body)
		}
	}
	res := f.send(httptest.NewRequest(http.MethodPost, signInRoutePath, strings.NewReader(`{"email":"name@suite.example"}`)))
	if res.Code != 404 {
		t.Fatalf("hosted email routing was enabled: %d", res.Code)
	}
}

func TestHostedBrowserSSOPreservesReturnPath(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','local')`); err != nil {
		t.Fatal(err)
	}
	settings := f.settings.Load()
	f.mount(sso.NewFixedStore(settings))
	const returnTo = "/?view=recent#/notes/one"
	callback := beginBrowserSSO(t, f, returnTo)
	state := callback.URL.Query().Get("state")
	now := time.Now()
	f.proofs[state] = map[string]any{
		"iss": f.issuer.URL, "aud": "kynotes", "sub": "sso-user", "sid": "sess", "preferred_username": "sso-user", "org_id": "org_a",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": f.proofs[state]["nonce"],
	}
	if storage.IsPostgres(f.db) {
		f.mount(sso.NewFixedStore(settings))
	}
	res := f.send(callback)
	if res.Code != 302 || res.Header().Get("Location") != returnTo {
		t.Fatalf("callback: %d %s; Location %q", res.Code, res.Body, res.Header().Get("Location"))
	}
	session := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	cleared := false
	for _, cookie := range res.Result().Cookies() {
		if cookie.Name == ssoLoopCookie {
			cleared = cookie.MaxAge < 0 && cookie.Path == "/" && cookie.Secure
		} else {
			session.AddCookie(cookie)
		}
	}
	if !cleared {
		t.Fatal("successful hosted callback did not clear the loop marker")
	}
	if res := f.send(session); res.Code != 200 {
		t.Fatalf("callback did not mint a session: %d %s", res.Code, res.Body)
	}
}

func TestHostedBrowserSSOLoopStopsAutomaticRetry(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	f.mount(sso.NewFixedStore(f.settings.Load()))
	start := func(marker *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, oidcLoginPath+"?return_to=%2F", nil)
		req.Header.Set("Accept", "text/html")
		if marker != nil {
			req.AddCookie(marker)
		}
		return f.send(req)
	}
	first := start(nil)
	var marker *http.Cookie
	for _, cookie := range first.Result().Cookies() {
		if cookie.Name == ssoLoopCookie {
			marker = cookie
		}
	}
	if first.Code != 302 || marker == nil || marker.MaxAge != 60 || marker.Path != "/" || marker.Domain != "" || !marker.Secure || !marker.HttpOnly || marker.SameSite != http.SameSiteLaxMode {
		t.Fatalf("missing secure automatic-attempt marker: %d %v", first.Code, first.Result().Cookies())
	}
	f.mount(sso.NewFixedStore(f.settings.Load()))
	for _, cookie := range []*http.Cookie{marker, {Name: ssoLoopCookie, Value: "invalid"}, {Name: ssoLoopCookie}} {
		if res := start(cookie); res.Code != 303 || res.Header().Get("Location") != "/?sso_failed=1" {
			t.Fatalf("second automatic start: %d %s", res.Code, res.Header().Get("Location"))
		}
	}
	if f.discoveryRequests != 1 {
		t.Fatal("loop rejection contacted the identity provider")
	}
	retry := func(site string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, oidcLoginPath, strings.NewReader(`{"returnTo":"/"}`))
		req.Header.Set("Sec-Fetch-Site", site)
		req.AddCookie(marker)
		return f.send(req)
	}
	if res := retry("cross-site"); res.Code != 403 || f.discoveryRequests != 1 {
		t.Fatalf("cross-origin retry: %d", res.Code)
	}
	if res := retry("same-origin"); res.Code != 200 || !strings.Contains(res.Body.String(), f.issuer.URL+"/authorize?") || f.discoveryRequests != 2 {
		t.Fatalf("explicit retry: %d %s", res.Code, res.Body)
	}
}

func TestSingleModeBrowserSSORefusesHostedRetry(t *testing.T) {
	f := newLogoutFixture(t)
	req := httptest.NewRequest(http.MethodPost, oidcLoginPath, strings.NewReader(`{"returnTo":"/"}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res := f.send(req)
	if res.Code != 404 || f.discoveryRequests != 0 || len(res.Result().Cookies()) != 0 {
		t.Fatalf("hosted retry in single mode: %d %s", res.Code, res.Body)
	}
}

func TestBrowserSSORefusesExternalReturnPath(t *testing.T) {
	f := newLogoutFixture(t)
	query := url.Values{"return_to": {"https://example.invalid/notes"}}
	res := f.send(httptest.NewRequest(http.MethodGet, oidcLoginPath+"?"+query.Encode(), nil))
	if res.Code != 400 || res.Header().Get("Location") != "" || f.discoveryRequests != 0 {
		t.Fatalf("external return: %d %s", res.Code, res.Header().Get("Location"))
	}
}

func TestBrowserSSOFallsBackToHomeForInvalidReturnPath(t *testing.T) {
	f := newLogoutFixture(t)
	callback := beginBrowserSSO(t, f, "https://example.invalid/notes")
	state := callback.URL.Query().Get("state")
	now := time.Now()
	f.proofs[state] = map[string]any{
		"iss": f.issuer.URL, "aud": "kynotes", "sub": "sso-user", "sid": "sess", "preferred_username": "sso-user",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": f.proofs[state]["nonce"],
	}
	if res := f.send(callback); res.Code != 302 || res.Header().Get("Location") != "/" {
		t.Fatalf("callback must return to home: %d %s", res.Code, res.Header().Get("Location"))
	}
}

func TestBrowserSSOCancellationReturnsToRetryScreen(t *testing.T) {
	f := newLogoutFixture(t)
	callback := beginBrowserSSO(t, f, "/?view=recent")
	query := callback.URL.Query()
	query.Del("code")
	query.Set("error", "access_denied")
	callback.URL.RawQuery = query.Encode()
	res := f.send(callback)
	if res.Code != 303 || res.Header().Get("Location") != "/?sso_failed=1" {
		t.Fatalf("cancellation: %d %s", res.Code, res.Body)
	}
}

func beginBrowserSSO(t *testing.T, f *logoutFixture, returnTo string) *http.Request {
	t.Helper()
	query := url.Values{"return_to": {returnTo}}
	start := httptest.NewRequest(http.MethodGet, oidcLoginPath+"?"+query.Encode(), nil)
	start.Header.Set("Accept", "text/html")
	res := f.send(start)
	if res.Code != 302 {
		t.Fatalf("start: %d %s", res.Code, res.Body)
	}
	dest, err := url.Parse(res.Header().Get("Location"))
	if err != nil || dest.Query().Has("return_to") {
		t.Fatalf("return path left KyNotes: %q (%v)", res.Header().Get("Location"), err)
	}
	state := dest.Query().Get("state")
	f.proofs[state] = map[string]any{"nonce": dest.Query().Get("nonce")}
	callback := httptest.NewRequest(http.MethodGet, oidcCallbackPath+"?code="+state+"&state="+state, nil)
	callback.Header.Set("Accept", "text/html")
	for _, cookie := range res.Result().Cookies() {
		callback.AddCookie(cookie)
	}
	return callback
}

// A finished callback replayed by the browser (Back, a bookmark, a restored tab) must not show
// raw JSON, also for a sign-in started without return_to, whose state has no browser marker.
func TestReplayedCallbackSendsBrowserToAppOrRetryScreen(t *testing.T) {
	f := newLogoutFixture(t)
	start := httptest.NewRequest(http.MethodGet, oidcLoginPath, nil)
	res := f.send(start)
	dest, err := url.Parse(res.Header().Get("Location"))
	if res.Code != 302 || err != nil {
		t.Fatalf("start: %d %s", res.Code, res.Body)
	}
	state := dest.Query().Get("state")
	if strings.HasPrefix(state, browserSSOState) {
		t.Fatalf("a start without return_to unexpectedly marked the state as a browser sign-in")
	}
	now := time.Now()
	f.proofs[state] = map[string]any{
		"iss": f.issuer.URL, "aud": "kynotes", "sub": "sso-user", "sid": "sess", "preferred_username": "sso-user",
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": dest.Query().Get("nonce"),
	}
	callbackURL := oidcCallbackPath + "?code=" + state + "&state=" + state
	callback := httptest.NewRequest(http.MethodGet, callbackURL, nil)
	for _, c := range res.Result().Cookies() {
		callback.AddCookie(c)
	}
	first := f.send(callback)
	var session *http.Cookie
	for _, c := range first.Result().Cookies() {
		if c.Name == "kynotes_session" && c.Value != "" {
			session = c
		}
	}
	if first.Code != 302 || session == nil {
		t.Fatalf("first callback: %d, session cookie %v", first.Code, session)
	}
	replay := func(cookies []*http.Cookie, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, callbackURL, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		return f.send(req)
	}
	navigate := map[string]string{"Sec-Fetch-Mode": "navigate", "Accept": "text/html,application/xhtml+xml"}
	for _, tc := range []struct {
		name    string
		cookies []*http.Cookie
		headers map[string]string
		want    string
	}{
		{"same browser, still signed in", []*http.Cookie{session}, navigate, "/"},
		{"fresh browser", nil, navigate, "/?sso_failed=1"},
		{"browser without fetch metadata", nil, map[string]string{"Accept": "text/html"}, "/?sso_failed=1"},
		{"revoked or unknown session", []*http.Cookie{{Name: "kynotes_session", Value: "not-a-session"}}, navigate, "/?sso_failed=1"},
	} {
		for range 2 { // replaying again answers the same: no state is created, so nothing can loop
			got := replay(tc.cookies, tc.headers)
			loc := got.Header().Get("Location")
			if got.Code != http.StatusSeeOther || loc != tc.want || got.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: %d Location %q Cache-Control %q, want 303 to %q, no-store", tc.name, got.Code, loc, got.Header().Get("Cache-Control"), tc.want)
			}
			if strings.Contains(got.Body.String(), state) || len(got.Result().Cookies()) != 0 || strings.Contains(loc, "/auth/") || strings.Contains(loc, "/api/") {
				t.Fatalf("%s: echoed the query or set cookies: %s", tc.name, got.Body)
			}
		}
	}
	// Both targets are app pages, never a sign-in route; the retry screen starts nothing by itself
	// (web/e2e/sso-signin.e2e.ts), so a replay cannot loop.
	// API and native callers keep the machine-readable error.
	for _, headers := range []map[string]string{{"Sec-Fetch-Mode": "cors", "Accept": "application/json"}, {"Accept": "application/json"}, {"Sec-Fetch-Mode": "cors", "Accept": "text/html"}} {
		got := replay([]*http.Cookie{session}, headers)
		if got.Code != http.StatusBadRequest || !strings.Contains(got.Body.String(), `"invalid_state"`) || got.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("API replay %v: %d %s", headers, got.Code, got.Body)
		}
	}
}
