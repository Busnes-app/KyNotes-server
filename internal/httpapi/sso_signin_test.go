package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	if res := decision("not-an-email"); res.Code != 400 {
		t.Fatalf("invalid email: %d %s", res.Code, res.Body)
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

func TestSignInRouteUsesPasswordLoginBudget(t *testing.T) {
	f := newLogoutFixture(t)
	f.cfg.RateLimit.LoginPerMinute = 1
	h := rateLimitMiddleware(f.cfg, f.db, f.router)
	allowed := httptest.NewRecorder()
	h.ServeHTTP(allowed, httptest.NewRequest(http.MethodPost, signInRoutePath, strings.NewReader(`{"email":"name@suite.example"}`)))
	limited := httptest.NewRecorder()
	h.ServeHTTP(limited, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login-params", strings.NewReader(`{"username":"name"}`)))
	if allowed.Code != 200 || limited.Code != 429 {
		t.Fatalf("expected one shared attempt, got %d then %d", allowed.Code, limited.Code)
	}
}

func TestHostedBrowserSSOConfig(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	f.mount(sso.NewFixedStore(f.settings.Load()))
	for _, path := range []string{"/api/v1/auth/sso-config", "/api/auth/sso-config"} {
		res := f.send(httptest.NewRequest(http.MethodGet, path, nil))
		var out struct{ Enabled, Hosted bool }
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || !out.Enabled || !out.Hosted {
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
	for _, cookie := range res.Result().Cookies() {
		session.AddCookie(cookie)
	}
	if res := f.send(session); res.Code != 200 {
		t.Fatalf("callback did not mint a session: %d %s", res.Code, res.Body)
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
