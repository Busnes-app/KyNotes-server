package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

const (
	keyringStartPath   = "/api/v1/auth/oidc/login"
	keyringBindingPath = "/api/v1/auth/sso/keyring-binding"
)

func keyringPK(t *testing.T) string {
	t.Helper()
	k, err := xwing.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(k.Public().Bytes())
}

func keyringFixture(t *testing.T) *logoutFixture {
	t.Helper()
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','local')`); err != nil {
		t.Fatal(err)
	}
	f.mount(sso.NewFixedStore(f.settings.Load()))
	return f
}

func (f *logoutFixture) keyringStart(pk, returnTo string, extra ...*http.Cookie) *httptest.ResponseRecorder {
	return f.keyringStartBody(map[string]any{"returnTo": returnTo, "keyring_pk": pk}, extra...)
}

func (f *logoutFixture) keyringStartBody(in map[string]any, extra ...*http.Cookie) *httptest.ResponseRecorder {
	body, _ := json.Marshal(in)
	req := httptest.NewRequest(http.MethodPost, keyringStartPath, strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	for _, c := range extra {
		req.AddCookie(c)
	}
	return f.send(req)
}

// keyringLogin runs a keyring_pk sign-in whose ID token carries claim (nil: none) and extra, and
// returns the callback response with the cookies it set.
func (f *logoutFixture) keyringLogin(t *testing.T, subject string, claim map[string]any, extra map[string]any) (*httptest.ResponseRecorder, []*http.Cookie) {
	t.Helper()
	start := f.keyringStart(keyringPK(t), "/")
	if start.Code != 200 {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	var out struct{ AuthorizeURL string }
	if json.Unmarshal(start.Body.Bytes(), &out) != nil {
		t.Fatal("no authorizeUrl")
	}
	dest, _ := url.Parse(out.AuthorizeURL)
	state := dest.Query().Get("state")
	now := time.Now()
	proof := map[string]any{"iss": f.issuer.URL, "aud": "kynotes", "sub": subject, "sid": "sid-" + subject, "preferred_username": subject, "org_id": "org_a", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": dest.Query().Get("nonce")}
	if claim != nil {
		proof["keyring_handoff"] = claim
	}
	for k, v := range extra {
		proof[k] = v
	}
	f.mu.Lock()
	f.proofs[state] = proof
	f.mu.Unlock()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/callback?code="+state+"&state="+state, nil)
	for _, c := range start.Result().Cookies() {
		req.AddCookie(c)
	}
	res := f.send(req)
	var cookies []*http.Cookie
	for _, c := range res.Result().Cookies() {
		if c.Value != "" && c.MaxAge >= 0 {
			cookies = append(cookies, c)
		}
	}
	return res, cookies
}

func delivered(v bool) map[string]any {
	return map[string]any{"org_id": "org_a", "keyring_version": "0b0ad7a4-3c41-4f0e-9a39-0d2a9d4d6f01", "key_version": 1, "delivered": v}
}

func (f *logoutFixture) claim(cookies []*http.Cookie) *httptest.ResponseRecorder {
	return f.send(withCookies(httptest.NewRequest(http.MethodPost, keyringBindingPath, nil), cookies))
}

func keyringIdentityBody(wrapped []byte, extra string) string {
	return `{"publicKey":"` + base64.StdEncoding.EncodeToString(identityPub) + `","wrapAlg":"keyring/1","wrappedPrivateKey":"` + base64.StdEncoding.EncodeToString(wrapped) + `"` + extra + `}`
}

func keyringEnvelope() []byte {
	b := make([]byte, keyringWrappedBytes)
	b[0] = 1
	return b
}

func (f *logoutFixture) putIdentity(cookies []*http.Cookie, body string) *httptest.ResponseRecorder {
	req := withCookies(httptest.NewRequest(http.MethodPut, "/api/v1/me/identity", strings.NewReader(body)), cookies)
	req.Header.Set("Content-Type", "application/json")
	return f.send(req)
}

// Test 9 (flow start): POST only, a keyring_pk flow lives the handoff's ten minutes, and nothing that can
// leave the origin or carry a fragment is a return path.
func TestKeyringStartHardening(t *testing.T) {
	f := keyringFixture(t)
	pk := keyringPK(t)
	get := f.send(httptest.NewRequest(http.MethodGet, keyringStartPath+"?return_to=%2F&keyring_pk="+pk, nil))
	if get.Code != 400 || strings.Contains(get.Header().Get("Location"), "keyring_pk") {
		t.Fatalf("GET with keyring_pk: %d", get.Code)
	}
	for _, bad := range []string{"https://evil.example/", "//evil.example/", `/\evil.example`, "/#kh=x", "relative"} {
		if res := f.keyringStart(pk, bad); res.Code != 400 {
			t.Fatalf("returnTo %q: %d %s", bad, res.Code, res.Body)
		}
	}
	for _, badKey := range []string{"", "AAAA", strings.Repeat("+", 1622), strings.Repeat("A", 87)} {
		body, _ := json.Marshal(map[string]string{"returnTo": "/", "keyring_pk": badKey})
		req := httptest.NewRequest(http.MethodPost, keyringStartPath, strings.NewReader(string(body)))
		res := f.send(req)
		if badKey != "" && res.Code != 400 {
			t.Fatalf("keyring_pk %q accepted: %d", badKey[:4], res.Code)
		}
	}
	res := f.keyringStart(pk, "/?view=recent")
	var out struct{ AuthorizeURL string }
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil {
		t.Fatalf("start: %d %s", res.Code, res.Body)
	}
	dest, _ := url.Parse(out.AuthorizeURL)
	if got := dest.Query()["keyring_pk"]; len(got) != 1 || got[0] != pk || dest.Query().Get("prompt") != "" {
		t.Fatalf("authorize URL carries keyring_pk %v", got)
	}
	seen := false
	for _, c := range res.Result().Cookies() {
		if c.Name == ssoCookieName {
			seen = true
			if c.MaxAge != 600 || len(c.String()) > 4096 {
				t.Fatalf("flow cookie %v", c)
			}
		}
	}
	if !seen {
		t.Fatal("no flow cookie")
	}
}

// Single-tenant parity: a keyring_pk start is refused outside hosted mode.
func TestKeyringStartRefusedInSingleMode(t *testing.T) {
	f := newLogoutFixture(t)
	if res := f.keyringStart(keyringPK(t), "/"); res.Code != 404 && res.Code != 400 {
		t.Fatalf("single mode keyring start: %d %s", res.Code, res.Body)
	}
}

func TestKeyringBindingIsSingleUseAndServerVerified(t *testing.T) {
	f := keyringFixture(t)
	res, cookies := f.keyringLogin(t, "alice", delivered(true), nil)
	if res.Code != 302 || res.Header().Get("Location") != "/" || strings.Contains(res.Header().Get("Location"), "#") {
		t.Fatalf("callback: %d Location %q", res.Code, res.Header().Get("Location"))
	}
	// No session, or no CSRF token: nothing is claimed.
	if res := f.send(httptest.NewRequest(http.MethodPost, keyringBindingPath, nil)); res.Code != 401 {
		t.Fatalf("no session: %d", res.Code)
	}
	noCSRF := httptest.NewRequest(http.MethodPost, keyringBindingPath, nil)
	for _, c := range cookies {
		noCSRF.AddCookie(c)
	}
	if res := f.send(noCSRF); res.Code != 403 {
		t.Fatalf("no CSRF: %d", res.Code)
	}
	claim := f.claim(cookies)
	var b map[string]any
	if claim.Code != 200 || json.Unmarshal(claim.Body.Bytes(), &b) != nil || claim.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("claim: %d %s", claim.Code, claim.Body)
	}
	if b["issuer"] != f.issuer.URL || b["org_id"] != "org_a" || b["user_id"] != "alice" || b["client_id"] != "kynotes" || b["handoff_expected"] != true ||
		!strings.HasSuffix(b["redirect_uri"].(string), "/api/v1/auth/oidc/callback") || b["code"] == "" || b["nonce"] == "" || len(b["keyring_pk"].(string)) != 1622 {
		t.Fatalf("binding %v", b)
	}
	if replay := f.claim(cookies); replay.Code != 404 {
		t.Fatalf("replayed claim: %d", replay.Code)
	}
	// Over 60 s: refused and gone.
	res, cookies = f.keyringLogin(t, "bob", delivered(true), nil)
	if res.Code != 302 {
		t.Fatal(res.Code)
	}
	if _, err := f.db.Exec(`UPDATE sso_keyring_bindings SET expires_at=1`); err != nil {
		t.Fatal(err)
	}
	if expired := f.claim(cookies); expired.Code != 404 {
		t.Fatalf("expired claim: %d", expired.Code)
	}
	var left int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_keyring_bindings`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("bindings left: %d %v", left, err)
	}
}

// Test 8: no first write without proven delivery.
func TestKeyringFirstWriteNeedsDeliveredAndIsInsertOnly(t *testing.T) {
	f := keyringFixture(t)
	denied := func(name string, claim map[string]any, extra map[string]any) {
		t.Helper()
		res, cookies := f.keyringLogin(t, name, claim, extra)
		if res.Code != 302 {
			t.Fatalf("%s: %d %s", name, res.Code, res.Body)
		}
		if c := f.claim(cookies); c.Code != 200 {
			t.Fatalf("%s claim: %d", name, c.Code)
		}
		put := f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), `,"delivered":true`))
		if put.Code != 403 || errorCode(t, put.Body.String()) != "sso_step_up_required" {
			t.Fatalf("%s: first write %d %s, want sso_step_up_required", name, put.Code, put.Body)
		}
	}
	denied("nokey", nil, nil)                     // Continue without encryption key: no claim at all
	denied("notdelivered", delivered(false), nil) // a non-fresh session with no device wrapper
	denied("stolen", delivered(false), map[string]any{"delivered": true})

	res, cookies := f.keyringLogin(t, "carol", delivered(true), nil)
	if res.Code != 302 || f.claim(cookies).Code != 200 {
		t.Fatal("carol sign-in")
	}
	// The allowance is for keyring/1 and nothing else: any other wrap keeps its step-up.
	other := `{"publicKey":"` + base64.StdEncoding.EncodeToString(identityPub) + `","wrapAlg":"none","wrappedPrivateKey":""}`
	if put := f.putIdentity(cookies, other); put.Code != 403 {
		t.Fatalf("allowance covered wrapAlg none: %d %s", put.Code, put.Body)
	}
	if put := f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), `,"replace":true,"expectedDeviceId":""`)); put.Code != 403 {
		t.Fatalf("allowance covered a replace: %d %s", put.Code, put.Body)
	}
	short := keyringEnvelope()[:keyringWrappedBytes-1]
	if put := f.putIdentity(cookies, keyringIdentityBody(short, "")); put.Code != 400 {
		t.Fatalf("short envelope: %d", put.Code)
	}
	badVersion := keyringEnvelope()
	badVersion[0] = 2
	if put := f.putIdentity(cookies, keyringIdentityBody(badVersion, "")); put.Code != 400 {
		t.Fatalf("bad envelope version: %d", put.Code)
	}
	forged := withCookies(httptest.NewRequest(http.MethodPut, "/api/v1/me/identity", strings.NewReader(keyringIdentityBody(keyringEnvelope(), ""))), cookies)
	forged.Header.Set("Content-Type", "application/json")
	forged.Header.Set("X-Kynotes-Step-Up", "rea_forged,extra=1")
	if put := f.send(forged); put.Code != 200 {
		t.Fatalf("first write: %d %s", put.Code, put.Body)
	}
	var reason string
	if err := f.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='identity.create' AND reason_code LIKE '%keyring%'`).Scan(&reason); err != nil || reason != "wrap=keyring/1,proof=keyring-allowance" {
		t.Fatalf("audit reason %q (%v): a client header must never reach it", reason, err)
	}
	var live int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_key_setup`).Scan(&live); err != nil || live != 0 {
		t.Fatalf("allowance not spent: %d %v", live, err)
	}
	// Insert-only: a second write finds the key.
	if again := f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), "")); again.Code == 200 {
		t.Fatalf("second write replaced the key: %d", again.Code)
	}
	// A session may read a keyring/1 copy back (a 256-bit key cannot be guessed offline).
	get := f.send(withCookies(httptest.NewRequest(http.MethodGet, "/api/v1/me/identity", nil), cookies))
	var identity map[string]string
	if get.Code != 200 || json.Unmarshal(get.Body.Bytes(), &identity) != nil || identity["wrapAlg"] != "keyring/1" || identity["wrappedPrivateKey"] == "" {
		t.Fatalf("GET identity: %d %s", get.Code, get.Body)
	}
}

func TestKeyringAllowanceExpiresAndNeedsNoExistingKey(t *testing.T) {
	f := keyringFixture(t)
	res, cookies := f.keyringLogin(t, "dave", delivered(true), nil)
	if res.Code != 302 || f.claim(cookies).Code != 200 {
		t.Fatal("dave sign-in")
	}
	if _, err := f.db.Exec(`UPDATE sso_key_setup SET expires_at=1`); err != nil {
		t.Fatal(err)
	}
	if put := f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), "")); put.Code != 403 {
		t.Fatalf("expired allowance: %d %s", put.Code, put.Body)
	}
}

func TestKeyringClaimOrgMustMatchToken(t *testing.T) {
	f := keyringFixture(t)
	claim := delivered(true)
	claim["org_id"] = "org_other"
	if res, _ := f.keyringLogin(t, "erin", claim, nil); res.Code != 502 {
		t.Fatalf("mismatched keyring_handoff org: %d %s", res.Code, res.Body)
	}
}

func TestKeyringSessionReportsItsScope(t *testing.T) {
	f := keyringFixture(t)
	res, cookies := f.keyringLogin(t, "frank", delivered(true), nil)
	if res.Code != 302 {
		t.Fatal(res.Code)
	}
	got := f.send(withCookies(httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil), cookies))
	var out struct{ KeyringScope []string }
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &out) != nil || len(out.KeyringScope) != 4 || out.KeyringScope[0] != f.issuer.URL || out.KeyringScope[1] != "org_a" || out.KeyringScope[2] != "frank" || out.KeyringScope[3] != "kynotes" {
		t.Fatalf("session: %d %s", got.Code, got.Body)
	}
}

// Single-tenant golden parity: keyring/1 is refused where no keyring exists.
func TestKeyringWrapRefusedInSingleMode(t *testing.T) {
	f := newLogoutFixture(t)
	cookies := f.login("alice", "sid-a")
	// Even a (forged) live allowance opens nothing where no keyring exists.
	if _, err := f.db.Exec(`INSERT INTO sso_key_setup(session_id,expires_at) SELECT id,? FROM sessions`, time.Now().Add(time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if put := f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), "")); put.Code != 400 {
		t.Fatalf("single mode accepted keyring/1: %d", put.Code)
	}
}

// An export-only session of an org that is due for deletion opens the key its account has, in any browser, and
// never makes or changes one, whatever KyIdentity says of the delivery.
func TestKeyringExportOnlySessionOnlyOpensItsKey(t *testing.T) {
	f := keyringFixture(t)
	first, everyday := f.keyringLogin(t, "gina", delivered(true), nil)
	kept := keyringEnvelope()
	if first.Code != 302 || f.claim(everyday).Code != 200 || f.putIdentity(everyday, keyringIdentityBody(kept, "")).Code != 200 {
		t.Fatal("gina's key")
	}
	if _, err := f.db.Exec(`UPDATE orgs SET status='deletion_scheduled' WHERE id='org_a'`); err != nil {
		t.Fatal(err)
	}
	identity := func(cookies []*http.Cookie) *httptest.ResponseRecorder {
		return f.send(withCookies(httptest.NewRequest(http.MethodGet, "/api/v1/me/identity", nil), cookies))
	}
	if got := identity(everyday); got.Code != 403 || errorCode(t, got.Body.String()) != "org_not_active" {
		t.Fatalf("the sign-in from before: %d %s", got.Code, got.Body)
	}
	if again, _ := f.keyringLogin(t, "gina", delivered(true), nil); again.Code == 302 {
		t.Fatal("an everyday sign-in to an org that is due for deletion")
	}
	res, cookies := f.keyringLogin(t, "gina", delivered(true), map[string]any{"export_only": true})
	if res.Code != 302 {
		t.Fatalf("export-only sign-in: %d %s", res.Code, res.Body)
	}
	claim := f.claim(cookies)
	var binding struct {
		HandoffExpected bool `json:"handoff_expected"`
	}
	if claim.Code != 200 || json.Unmarshal(claim.Body.Bytes(), &binding) != nil || !binding.HandoffExpected {
		t.Fatalf("export-only claim: %d %s", claim.Code, claim.Body)
	}
	var allowed int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_key_setup`).Scan(&allowed); err != nil || allowed != 0 {
		t.Fatalf("an export-only session was allowed a first key: %d %v", allowed, err)
	}
	if put := f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), "")); put.Code != 403 || errorCode(t, put.Body.String()) != "export_only" {
		t.Fatalf("export-only session writing a key: %d %s", put.Code, put.Body)
	}
	if own := identity(cookies); own.Code != 200 || !strings.Contains(own.Body.String(), base64.StdEncoding.EncodeToString(kept)) {
		t.Fatalf("the account's key: %d %s", own.Code, own.Body)
	}
	got := f.send(withCookies(httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil), cookies))
	var session struct {
		ExportOnly   bool
		KeyringScope []string
	}
	if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &session) != nil || !session.ExportOnly || len(session.KeyringScope) != 4 {
		t.Fatalf("export-only session: %d %s", got.Code, got.Body)
	}
}

// The allowance is for a first key only: an account that already has one is granted none.
func TestKeyringAccountWithAKeyGetsNoAllowance(t *testing.T) {
	f := keyringFixture(t)
	res, cookies := f.keyringLogin(t, "hank", delivered(true), nil)
	if res.Code != 302 || f.claim(cookies).Code != 200 || f.putIdentity(cookies, keyringIdentityBody(keyringEnvelope(), "")).Code != 200 {
		t.Fatal("hank's first key")
	}
	res, cookies = f.keyringLogin(t, "hank", delivered(true), nil)
	if res.Code != 302 || f.claim(cookies).Code != 200 {
		t.Fatal("hank's second sign-in")
	}
	var live int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_key_setup`).Scan(&live); err != nil || live != 0 {
		t.Fatalf("an account with a key was granted an allowance: %d %v", live, err)
	}
}

// The page's automatic launch keeps the GET start's loop guard, which a POST would otherwise skip;
// a user's click on Try again is never limited.
func TestKeyringAutomaticStartKeepsTheLoopGuard(t *testing.T) {
	f := keyringFixture(t)
	pk := keyringPK(t)
	first := f.keyringStartBody(map[string]any{"returnTo": "/", "keyring_pk": pk, "auto": true})
	var marker *http.Cookie
	for _, c := range first.Result().Cookies() {
		if c.Name == ssoLoopCookie {
			marker = c
		}
	}
	if first.Code != 200 || marker == nil {
		t.Fatalf("first automatic start: %d %v", first.Code, first.Result().Cookies())
	}
	if again := f.keyringStartBody(map[string]any{"returnTo": "/", "keyring_pk": pk, "auto": true}, marker); again.Code != 409 || errorCode(t, again.Body.String()) != "sso_retry_required" {
		t.Fatalf("second automatic start: %d %s", again.Code, again.Body)
	}
	if click := f.keyringStart(pk, "/", marker); click.Code != 200 {
		t.Fatalf("explicit retry: %d %s", click.Code, click.Body)
	}
}
