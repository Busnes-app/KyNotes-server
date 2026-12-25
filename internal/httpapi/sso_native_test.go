package httpapi

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

const (
	nativeCallbackURL = "https://notes.example/auth/android/callback"
	deviceBindingPath = "/api/v1/auth/sso/keyring-binding"
)

// nativeFixture is a hosted (multi mode) install whose KyIdentity client has a registered https
// redirect URI, as a hosted cell does.
func nativeFixture(t *testing.T) *logoutFixture {
	t.Helper()
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','local')`); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.Save(sso.SSOSettings{Enabled: true, IssuerURL: f.issuer.URL, ClientID: "kynotes", AutoProvision: true, RedirectURI: "https://notes.example/api/v1/auth/oidc/callback"}); err != nil {
		t.Fatal(err)
	}
	f.restartRouter()
	return f
}

type nativeFlow struct {
	state, nonce, verifier, pk string
	start                      *httptest.ResponseRecorder
	authorize                  url.Values
}

func pkce() (verifier, challenge string) {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *logoutFixture) nativePost(path, ip string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
	req.Header.Set("Content-Type", "application/json")
	if ip != "" {
		req.RemoteAddr = ip
	}
	return f.send(req)
}

// nativeBegin runs POST start from ip ("" for the default) with a fresh key and PKCE pair.
func (f *logoutFixture) nativeBegin(t *testing.T, ip string) nativeFlow {
	t.Helper()
	verifier, challenge := pkce()
	fl := nativeFlow{verifier: verifier, pk: keyringPK(t)}
	fl.start = f.nativePost(nativeStartPath, ip, map[string]string{"keyring_pk": fl.pk, "code_challenge": challenge, "code_challenge_method": "S256"})
	if fl.start.Code != 200 {
		return fl
	}
	var out struct {
		AuthorizeURL string `json:"authorize_url"`
		State        string `json:"state"`
	}
	if json.Unmarshal(fl.start.Body.Bytes(), &out) != nil {
		t.Fatalf("start body %s", fl.start.Body)
	}
	dest, err := url.Parse(out.AuthorizeURL)
	if err != nil {
		t.Fatal(err)
	}
	fl.authorize, fl.state, fl.nonce = dest.Query(), out.State, dest.Query().Get("nonce")
	return fl
}

func x25519Pub(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

// nativeFinish has KyIdentity authorize fl as subject (claim: the keyring_handoff claim, nil for none) and
// posts the exchange. tweak edits the ID token claims and the request body.
func (f *logoutFixture) nativeFinish(t *testing.T, fl nativeFlow, subject string, claim map[string]any, tweak func(proof, body map[string]any)) *httptest.ResponseRecorder {
	t.Helper()
	now := time.Now()
	proof := map[string]any{"iss": f.issuer.URL, "aud": "kynotes", "sub": subject, "sid": "sid-" + subject, "preferred_username": subject, "org_id": "org_a", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": fl.nonce}
	if claim != nil {
		proof["keyring_handoff"] = claim
	}
	body := map[string]any{"code": fl.state, "state": fl.state, "code_verifier": fl.verifier, "keyring_pk": fl.pk, "device_public_key": x25519Pub(t)}
	if tweak != nil {
		tweak(proof, body)
	}
	f.mu.Lock()
	f.proofs[fl.state] = proof
	f.mu.Unlock()
	return f.nativePost(nativeExchangePath, "", body)
}

type nativeCreds struct{ ID, Secret, UserID string }

// nativeLogin runs a whole native sign-in and returns the minted device credential.
func (f *logoutFixture) nativeLogin(t *testing.T, subject string, claim map[string]any) nativeCreds {
	t.Helper()
	fl := f.nativeBegin(t, "")
	if fl.start.Code != 200 {
		t.Fatalf("start: %d %s", fl.start.Code, fl.start.Body)
	}
	res := f.nativeFinish(t, fl, subject, claim, nil)
	var out struct {
		DeviceID     string `json:"device_id"`
		DeviceSecret string `json:"device_secret"`
		UserID       string `json:"user_id"`
		OrgID        string `json:"org_id"`
		Expected     bool   `json:"handoff_expected"`
	}
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || out.DeviceID == "" || out.DeviceSecret == "" || out.OrgID != "org_a" {
		t.Fatalf("exchange: %d %s", res.Code, res.Body)
	}
	return nativeCreds{out.DeviceID, out.DeviceSecret, out.UserID}
}

func (c nativeCreds) sign(req *http.Request) *http.Request {
	req.Header.Set("X-Kynotes-Device-Id", c.ID)
	req.Header.Set("X-Kynotes-Device-Secret", c.Secret)
	return req
}

func (f *logoutFixture) asDevice(c nativeCreds, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return f.send(c.sign(req))
}

func authErrorCode(t *testing.T, res *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct{ Error struct{ Code string } }
	_ = json.Unmarshal(res.Body.Bytes(), &out)
	return out.Error.Code
}

func TestNativeStartAndExchange(t *testing.T) {
	f := nativeFixture(t)
	fl := f.nativeBegin(t, "")
	if fl.start.Code != 200 || fl.start.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("start: %d %s", fl.start.Code, fl.start.Body)
	}
	q := fl.authorize
	if q.Get("redirect_uri") != nativeCallbackURL || q.Get("keyring_pk") != fl.pk || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 64 || len(q.Get("nonce")) != 64 ||
		q.Get("client_id") != "kynotes" || q.Get("prompt") != "" || len(q["keyring_pk"]) != 1 {
		t.Fatalf("authorize URL %v", q)
	}
	var stored struct {
		hash, nonce string
		n           int
	}
	if err := f.db.QueryRow(`SELECT keyring_pk_hash,nonce,(SELECT count(*) FROM sso_native_flows) FROM sso_native_flows WHERE state=?`, fl.state).Scan(&stored.hash, &stored.nonce, &stored.n); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(fl.pk))
	if fmt.Sprintf("%x", sum) != stored.hash || stored.nonce != fl.nonce || strings.Contains(stored.hash, fl.pk) {
		t.Fatal("the row must keep only SHA-256(keyring_pk)")
	}
	creds := f.nativeLogin(t, "alice", delivered(true))
	// The credential is a paired device, never a session cookie, and reaches a real device route.
	if res := f.asDevice(creds, "GET", "/device-protected", ""); res.Code != 204 {
		t.Fatalf("device route: %d %s", res.Code, res.Body)
	}
	// ...and no cookie route accepts it: resolveSession and CheckCSRF stay cookie-only.
	if res := f.asDevice(creds, "GET", "/protected", ""); res.Code != 401 {
		t.Fatalf("a device credential on a session route: %d", res.Code)
	}
	var issuer, sid, subject, expires, hard, session string
	if err := f.db.QueryRow(`SELECT sso_issuer,sso_sid,sso_subject,expires_at,hard_expires_at,sso_session_id FROM devices WHERE id=?`, creds.ID).Scan(&issuer, &sid, &subject, &expires, &hard, &session); err != nil {
		t.Fatal(err)
	}
	e, _ := time.Parse(time.RFC3339, expires)
	h, _ := time.Parse(time.RFC3339, hard)
	if issuer != f.issuer.URL || sid != "sid-alice" || subject != "alice" || session != "" || time.Until(e) < 13*24*time.Hour || time.Until(e) > 14*24*time.Hour+time.Minute || time.Until(h) < 29*24*time.Hour || time.Until(h) > 30*24*time.Hour+time.Minute || !e.Before(h) {
		t.Fatalf("device columns: %q %q %q %q %q %q", issuer, sid, subject, expires, hard, session)
	}
	var sessions int
	if err := f.db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("a native sign-in mints no cookie session: %d %v", sessions, err)
	}
}

// The app shows the name the account has here, which need not be the one KyIdentity sent just now.
func TestNativeExchangeNamesTheAccount(t *testing.T) {
	f := nativeFixture(t)
	named := func() (id, name string) {
		t.Helper()
		res := f.nativeFinish(t, f.nativeBegin(t, ""), "subject-1", delivered(true), func(proof, _ map[string]any) { proof["preferred_username"] = "alice" })
		var out struct {
			UserID   string `json:"user_id"`
			Username string `json:"username"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &out); res.Code != 200 || err != nil {
			t.Fatalf("exchange: %d %s", res.Code, res.Body)
		}
		return out.UserID, out.Username
	}
	id, name := named()
	if name != "alice" {
		t.Errorf("username %q, want alice", name)
	}
	if _, err := f.db.Exec(`UPDATE users SET username='alice.renamed' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	var stored string
	if _, name = named(); f.db.QueryRow(`SELECT username FROM users WHERE id=?`, id).Scan(&stored) != nil || name != stored {
		t.Errorf("username %q, the account has %q", name, stored)
	}
}

// Test 11: single-use 60 s binding, keyring_pk_hash, PKCE and code_expired.
func TestNativeExchangeVerification(t *testing.T) {
	f := nativeFixture(t)
	refused := func(name string, tweak func(proof, body map[string]any), status int, code string) {
		t.Helper()
		fl := f.nativeBegin(t, "")
		res := f.nativeFinish(t, fl, "alice", delivered(true), tweak)
		if res.Code != status || (code != "" && authErrorCode(t, res) != code) {
			t.Fatalf("%s: %d %s", name, res.Code, res.Body)
		}
		// Once the flow was consumed, whatever failed, the same state never exchanges twice.
		// A malformed body is refused before it touches the flow.
		wantReplay := 404
		if code == "invalid_request" && !strings.Contains(name, "wrong") && !strings.Contains(name, "swapped") {
			wantReplay = status
		}
		if again := f.nativeFinish(t, fl, "alice", delivered(true), tweak); again.Code != wantReplay {
			t.Fatalf("%s: replay %d %s", name, again.Code, again.Body)
		}
	}
	other, _ := pkce()
	refused("wrong verifier", func(_, b map[string]any) { b["code_verifier"] = other }, 400, "invalid_request")
	refused("swapped keyring_pk", func(_, b map[string]any) { b["keyring_pk"] = keyringPK(t) }, 400, "invalid_request")
	refused("code expired", func(p, _ map[string]any) { p["invalid_grant"] = true }, 400, "code_expired")
	refused("wrong nonce", func(p, _ map[string]any) { p["nonce"] = "other" }, 502, "invalid_claims")
	refused("org claim mismatch", func(p, _ map[string]any) {
		p["keyring_handoff"] = map[string]any{"org_id": "org_b", "keyring_version": "v", "key_version": 1, "delivered": true}
	}, 502, "invalid_claims")
	refused("bad device key", func(_, b map[string]any) { b["device_public_key"] = base64.StdEncoding.EncodeToString([]byte("short")) }, 400, "invalid_request")
	refused("unknown field", func(_, b map[string]any) { b["admin"] = true }, 400, "invalid_request")

	// An unknown state, and a flow past its 18 minutes, are the same 404.
	fl := f.nativeBegin(t, "")
	if _, err := f.db.Exec(`UPDATE sso_native_flows SET expires_at=1 WHERE state=?`, fl.state); err != nil {
		t.Fatal(err)
	}
	if res := f.nativeFinish(t, fl, "alice", delivered(true), nil); res.Code != 404 {
		t.Fatalf("expired flow: %d", res.Code)
	}
	var devices int
	if err := f.db.QueryRow(`SELECT count(*) FROM devices`).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("a refused exchange minted %d devices (%v)", devices, err)
	}
}

func TestNativeStartRefusals(t *testing.T) {
	f := nativeFixture(t)
	_, challenge := pkce()
	pk := keyringPK(t)
	for name, body := range map[string]map[string]string{
		"bad key":      {"keyring_pk": "AAAA", "code_challenge": challenge, "code_challenge_method": "S256"},
		"plain method": {"keyring_pk": pk, "code_challenge": challenge, "code_challenge_method": "plain"},
		"bad chal":     {"keyring_pk": pk, "code_challenge": "short", "code_challenge_method": "S256"},
	} {
		if res := f.nativePost(nativeStartPath, "", body); res.Code != 400 {
			t.Errorf("%s: %d %s", name, res.Code, res.Body)
		}
	}
	req := httptest.NewRequest(http.MethodPost, nativeStartPath, strings.NewReader(`keyring_pk=x`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := f.send(req); res.Code != 415 {
		t.Errorf("form body: %d", res.Code)
	}
	if res := f.send(httptest.NewRequest(http.MethodGet, nativeStartPath+"?keyring_pk="+pk, nil)); res.Code == 200 || res.Code == 302 {
		t.Errorf("GET start: %d", res.Code)
	}
	var rows int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_native_flows`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a refused start stored %d rows (%v)", rows, err)
	}
}

// A native route does not exist outside hosted mode: single-tenant installs keep their behaviour.
func TestNativeRoutesAreHostedOnly(t *testing.T) {
	f := newLogoutFixture(t)
	for _, c := range []struct{ method, path string }{{"POST", nativeStartPath}, {"POST", nativeExchangePath}, {"GET", nativeCallbackPath}} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		if res := f.send(req); res.Code != 404 {
			t.Errorf("%s %s in single mode: %d", c.method, c.path, res.Code)
		}
	}
	// And a legacy paired device is not a native one: it cannot reach the keyring routes.
	cookies := f.login("alice", "sid-a")
	reg := f.register(f.pairing(cookies))
	var legacy struct{ DeviceID, DeviceSecret string }
	if reg.Code != 200 || json.Unmarshal(reg.Body.Bytes(), &legacy) != nil {
		t.Fatalf("register: %d %s", reg.Code, reg.Body)
	}
	creds := nativeCreds{legacy.DeviceID, legacy.DeviceSecret, ""}
	for _, c := range []struct{ method, path, body string }{{"POST", deviceBindingPath, ""}, {"GET", "/api/v1/me/identity", ""}, {"PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), "")}} {
		if res := f.asDevice(creds, c.method, c.path, c.body); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
			t.Errorf("legacy device %s %s: %d %s", c.method, c.path, res.Code, res.Body)
		}
	}
}

func TestNativeCallbackFallbackPage(t *testing.T) {
	f := nativeFixture(t)
	res := f.send(httptest.NewRequest(http.MethodGet, nativeCallbackPath+"?code=SECRET&state=s", nil))
	sum := sha256.Sum256([]byte(nativeFallbackScript))
	wantCSP := "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	body := res.Body.String()
	if res.Code != 200 || res.Header().Get("Content-Security-Policy") != wantCSP || res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("Referrer-Policy") != "no-referrer" ||
		!strings.Contains(body, "<script>"+nativeFallbackScript+"</script>") || strings.Contains(body, "SECRET") || strings.Count(body, "<script") != 1 {
		t.Fatalf("fallback page: %d %v\n%s", res.Code, res.Header(), body)
	}
}

func TestAssetLinksServedOnlyWhenConfigured(t *testing.T) {
	f := nativeFixture(t)
	if res := f.send(httptest.NewRequest(http.MethodGet, assetLinksPath, nil)); res.Code != 404 {
		t.Fatalf("unset: %d", res.Code)
	}
	f.cfg.Server.AndroidAssetLinksJSON = `[{"relation":["delegate_permission/common.handle_all_urls"],"target":{"namespace":"android_app","package_name":"org.kysecurity.notes","sha256_cert_fingerprints":["AA"]}}]`
	f.restartRouter()
	res := f.send(httptest.NewRequest(http.MethodGet, assetLinksPath, nil))
	if res.Code != 200 || res.Header().Get("Content-Type") != "application/json" || res.Header().Get("Cache-Control") != "public, max-age=3600" || res.Header().Get("Location") != "" || res.Body.String() != f.cfg.Server.AndroidAssetLinksJSON {
		t.Fatalf("configured: %d %v %s", res.Code, res.Header(), res.Body)
	}
}

// Test 11 (binding): single-use, 60 s, claimed with the device credential.
func TestNativeBindingIsSingleUseAndServerVerified(t *testing.T) {
	f := nativeFixture(t)
	creds := f.nativeLogin(t, "bob", delivered(true))
	if res := f.send(httptest.NewRequest(http.MethodPost, deviceBindingPath, nil)); res.Code != 401 {
		t.Fatalf("no credential: %d", res.Code)
	}
	claim := f.asDevice(creds, "POST", deviceBindingPath, "")
	var b map[string]any
	if claim.Code != 200 || json.Unmarshal(claim.Body.Bytes(), &b) != nil || claim.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("claim: %d %s", claim.Code, claim.Body)
	}
	if b["issuer"] != f.issuer.URL || b["org_id"] != "org_a" || b["user_id"] != "bob" || b["client_id"] != "kynotes" || b["handoff_expected"] != true || b["redirect_uri"] != nativeCallbackURL ||
		b["code"] == "" || b["nonce"] == "" || len(b["keyring_pk"].(string)) != 1622 {
		t.Fatalf("binding %v", b)
	}
	if replay := f.asDevice(creds, "POST", deviceBindingPath, ""); replay.Code != 404 {
		t.Fatalf("replayed claim: %d", replay.Code)
	}
	late := f.nativeLogin(t, "carol", delivered(true))
	if _, err := f.db.Exec(`UPDATE sso_device_keyring_bindings SET expires_at=1 WHERE device_id=?`, late.ID); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(late, "POST", deviceBindingPath, ""); res.Code != 404 {
		t.Fatalf("expired claim: %d", res.Code)
	}
	var left int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_device_keyring_bindings WHERE device_id=?`, late.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("expired binding not spent: %d %v", left, err)
	}
	// One device cannot claim another's binding.
	other := f.nativeLogin(t, "dave", delivered(true))
	stranger := f.nativeLogin(t, "erin", delivered(true))
	if res := f.asDevice(stranger, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatalf("own claim: %d", res.Code)
	}
	if res := f.asDevice(other, "POST", deviceBindingPath, ""); res.Code != 200 || !strings.Contains(res.Body.String(), `"user_id":"dave"`) {
		t.Fatalf("dave's binding is dave's: %d %s", res.Code, res.Body)
	}
}

// Test 12: no first write without a proven delivery, and a narrow device credential.
func TestNativeFirstWriteNeedsDeliveredAndIsInsertOnly(t *testing.T) {
	f := nativeFixture(t)
	put := func(c nativeCreds, body string) *httptest.ResponseRecorder {
		return f.asDevice(c, "PUT", "/api/v1/me/identity", body)
	}
	for name, claim := range map[string]map[string]any{"nokey": nil, "notdelivered": delivered(false)} {
		c := f.nativeLogin(t, name, claim)
		if res := f.asDevice(c, "POST", deviceBindingPath, ""); res.Code != 200 {
			t.Fatalf("%s claim: %d", name, res.Code)
		}
		if res := put(c, keyringIdentityBody(keyringEnvelope(), "")); res.Code != 403 || authErrorCode(t, res) != "step_up_required" {
			t.Fatalf("%s: first write %d %s", name, res.Code, res.Body)
		}
	}
	// Delivered, but never claimed: no allowance yet.
	unclaimed := f.nativeLogin(t, "unclaimed", delivered(true))
	if res := put(unclaimed, keyringIdentityBody(keyringEnvelope(), "")); res.Code != 403 {
		t.Fatalf("unclaimed: %d %s", res.Code, res.Body)
	}

	c := f.nativeLogin(t, "carol", delivered(true))
	if res := f.asDevice(c, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatal("carol claim")
	}
	if res := put(c, `{"publicKey":"`+base64.StdEncoding.EncodeToString(identityPub)+`","wrapAlg":"none","wrappedPrivateKey":""}`); res.Code != 403 {
		t.Fatalf("allowance covered wrapAlg none: %d %s", res.Code, res.Body)
	}
	if res := put(c, keyringIdentityBody(keyringEnvelope(), `,"replace":true,"expectedDeviceId":""`)); res.Code != 403 {
		t.Fatalf("allowance covered a replace: %d %s", res.Code, res.Body)
	}
	if res := put(c, keyringIdentityBody(keyringEnvelope()[:keyringWrappedBytes-1], "")); res.Code != 400 {
		t.Fatalf("short envelope: %d", res.Code)
	}
	bad := keyringEnvelope()
	bad[0] = 2
	if res := put(c, keyringIdentityBody(bad, "")); res.Code != 400 {
		t.Fatalf("bad version: %d", res.Code)
	}
	// A cookie-less request that merely claims a step-up gets nothing extra.
	forged := httptest.NewRequest(http.MethodPut, "/api/v1/me/identity", strings.NewReader(keyringIdentityBody(keyringEnvelope(), "")))
	forged.Header.Set("Content-Type", "application/json")
	forged.Header.Set("X-Kynotes-Step-Up", "rea_forged,extra=1")
	if res := f.send(forged); res.Code != 401 {
		t.Fatalf("no credential: %d", res.Code)
	}
	forged = c.sign(forged.Clone(forged.Context()))
	forged.Body = httptest.NewRequest("PUT", "/", strings.NewReader(keyringIdentityBody(keyringEnvelope(), ""))).Body
	if res := f.send(forged); res.Code != 200 {
		t.Fatalf("first write: %d %s", res.Code, res.Body)
	}
	var reason string
	if err := f.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='identity.create' AND reason_code LIKE '%keyring%'`).Scan(&reason); err != nil || reason != "wrap=keyring/1,proof=keyring-allowance" {
		t.Fatalf("audit reason %q (%v)", reason, err)
	}
	var live int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_device_key_setup`).Scan(&live); err != nil || live != 0 {
		// carol's was spent; the undelivered and unclaimed logins were never granted one
		t.Fatalf("allowances left: %d %v", live, err)
	}
	if again := put(c, keyringIdentityBody(keyringEnvelope(), "")); again.Code == 200 {
		t.Fatalf("second write replaced the key: %d", again.Code)
	}
	// The device reads its keyring/1 copy back, and only that.
	get := f.asDevice(c, "GET", "/api/v1/me/identity", "")
	var identity map[string]string
	if get.Code != 200 || json.Unmarshal(get.Body.Bytes(), &identity) != nil || identity["wrapAlg"] != "keyring/1" || identity["wrappedPrivateKey"] == "" {
		t.Fatalf("GET identity: %d %s", get.Code, get.Body)
	}
	if _, err := f.db.Exec(`UPDATE user_identities SET wrap_alg='pbkdf2-aesgcm-v1'`); err != nil {
		t.Fatal(err)
	}
	if get := f.asDevice(c, "GET", "/api/v1/me/identity", ""); get.Code != 403 || authErrorCode(t, get) != "legacy_key" || strings.Contains(get.Body.String(), "wrappedPrivateKey") {
		t.Fatalf("a password copy must never reach a device: %d %s", get.Code, get.Body)
	}
}

func TestNativeAllowanceExpires(t *testing.T) {
	f := nativeFixture(t)
	c := f.nativeLogin(t, "dave", delivered(true))
	if res := f.asDevice(c, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatal("claim")
	}
	if _, err := f.db.Exec(`UPDATE sso_device_key_setup SET expires_at=1`); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(c, "PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), "")); res.Code != 403 {
		t.Fatalf("expired allowance: %d %s", res.Code, res.Body)
	}
	// An account that already has a key is granted no allowance.
	e := f.nativeLogin(t, "erin", delivered(true))
	if res := f.asDevice(e, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatal("claim")
	}
	if res := f.asDevice(e, "PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), "")); res.Code != 200 {
		t.Fatalf("first write: %d %s", res.Code, res.Body)
	}
	again := f.nativeLogin(t, "erin", delivered(true))
	if res := f.asDevice(again, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatal("second claim")
	}
	var live int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_device_key_setup WHERE device_id=?`, again.ID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("an account with a key got an allowance: %d %v", live, err)
	}
}

func TestNativeRefusesAdministratorAndExportOnly(t *testing.T) {
	f := nativeFixture(t)
	if _, err := f.db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,created_at,updated_at,org_id,sso_subject,sso_issuer) VALUES('usr_staffadmin','root','x','x',1,'admin','admin','now','now','org_staff','root',?)`, f.issuer.URL); err != nil {
		t.Fatal(err)
	}
	admin := func(p, _ map[string]any) {
		p["org_id"] = "org_staff"
		p["roles"] = []string{"kynotes.admin"}
	}
	for name, c := range map[string]struct {
		subject string
		tweak   func(p, b map[string]any)
		code    string
	}{
		"export_only":           {"mallory", func(p, _ map[string]any) { p["export_only"] = true }, "export_only"},
		"admin role, no admin":  {"newadmin", admin, "admin_account_not_provisioned"},
		"existing admin signin": {"root", admin, "admin_account"},
	} {
		fl := f.nativeBegin(t, "")
		res := f.nativeFinish(t, fl, c.subject, nil, c.tweak)
		if res.Code != 403 || authErrorCode(t, res) != c.code {
			t.Errorf("%s: %d %s", name, res.Code, res.Body)
		}
	}
	var devices int
	if err := f.db.QueryRow(`SELECT count(*) FROM devices`).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("minted %d devices (%v)", devices, err)
	}
}

// A logout that landed before the exchange fences the sign-in, as it does a browser callback.
func TestNativeExchangeHonoursALogoutFence(t *testing.T) {
	f := nativeFixture(t)
	fl := f.nativeBegin(t, "")
	if res := f.logout(f.sign("logout+jwt", f.logoutClaims("jti-fence", "", "sid-frank"))); res.Code != 200 {
		t.Fatalf("logout: %d %s", res.Code, res.Body)
	}
	res := f.nativeFinish(t, fl, "frank", delivered(true), nil)
	if res.Code != 403 || authErrorCode(t, res) != "sso_login_rejected" {
		t.Fatalf("exchange after logout: %d %s", res.Code, res.Body)
	}
	var devices int
	if err := f.db.QueryRow(`SELECT count(*) FROM devices`).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("minted %d devices after a logout (%v)", devices, err)
	}
}

// A logout fence outlives the full native flow lifetime (past the 10-minute browser keyring lifetime),
// including surviving cleanup from unrelated logouts while the pending native flow is still valid.
func TestNativeExchangeHonoursALogoutFencePastBrowserLifetime(t *testing.T) {
	f := nativeFixture(t)
	fl := f.nativeBegin(t, "")
	if res := f.logout(f.sign("logout+jwt", f.logoutClaims("jti-fence-aged", "", "sid-frank"))); res.Code != 200 {
		t.Fatalf("logout: %d %s", res.Code, res.Body)
	}
	age := int64((storage.NativeFlowTTL - time.Minute).Seconds()) // 17 m: past 10 m browser TTL, within 18 m NativeFlowTTL
	if _, err := f.db.Exec(`UPDATE sso_native_flows SET created_at=created_at-?,expires_at=expires_at-? WHERE state=?`, age, age, fl.state); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE sso_logout_events SET retain_until=retain_until-? WHERE jti=?`, age, "jti-fence-aged"); err != nil {
		t.Fatal(err)
	}
	// An unrelated logout runs the retain_until sweep; our aged fence must still be retained.
	if res := f.logout(f.sign("logout+jwt", f.logoutClaims("jti-fence-sweep", "", "sid-other"))); res.Code != 200 {
		t.Fatalf("sweep logout: %d %s", res.Code, res.Body)
	}
	res := f.nativeFinish(t, fl, "frank", delivered(true), nil)
	if res.Code != 403 || authErrorCode(t, res) != "sso_login_rejected" {
		t.Fatalf("exchange after aged logout fence: %d %s", res.Code, res.Body)
	}
	var devices int
	if err := f.db.QueryRow(`SELECT count(*) FROM devices`).Scan(&devices); err != nil || devices != 0 {
		t.Fatalf("minted %d devices after an aged logout fence (%v)", devices, err)
	}
}

// Test 13: a native device outlives the 24 h cookie session, up to 14 d idle / 30 d hard; devices from
// before never expire in single mode; renewal is bounded by the hard limit.
func TestNativeDeviceLifetime(t *testing.T) {
	f := nativeFixture(t)
	c := f.nativeLogin(t, "alice", delivered(true))
	check := func(at time.Time) (auth.Device, bool) {
		req := c.sign(httptest.NewRequest("GET", "/", nil))
		return auth.CheckDevice(f.db, req, at)
	}
	for _, d := range []time.Duration{25 * time.Hour, 7 * 24 * time.Hour, 13 * 24 * time.Hour} {
		if _, ok := check(time.Now().Add(d)); !ok {
			t.Fatalf("native device refused after %v", d)
		}
	}
	if _, ok := check(time.Now().Add(15 * 24 * time.Hour)); ok {
		t.Fatal("native device admitted past its 14 d idle limit")
	}
	expired := func(set string, want string) {
		t.Helper()
		if _, err := f.db.Exec(`UPDATE devices SET `+set+` WHERE id=?`, c.ID); err != nil {
			t.Fatal(err)
		}
		res := f.asDevice(c, "GET", "/device-protected", "")
		if res.Code != 401 || authErrorCode(t, res) != want {
			t.Fatalf("%s: %d %s", set, res.Code, res.Body)
		}
	}
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	expired("expires_at='"+past+"'", "session_expired")
	expired("expires_at='"+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+"',hard_expires_at='"+past+"'", "session_expired")
	// A wrong secret learns nothing of the expiry.
	bad := httptest.NewRequest("GET", "/device-protected", nil)
	bad.Header.Set("X-Kynotes-Device-Id", c.ID)
	bad.Header.Set("X-Kynotes-Device-Secret", "wrong")
	if res := f.send(bad); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
		t.Fatalf("wrong secret on an expired device: %d %s", res.Code, res.Body)
	}
	// Use renews the idle limit, never past the hard one.
	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	hard := time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := f.db.Exec(`UPDATE devices SET expires_at=?,hard_expires_at=? WHERE id=?`, soon, hard, c.ID); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(c, "GET", "/device-protected", ""); res.Code != 204 {
		t.Fatal(res.Code)
	}
	var got string
	if err := f.db.QueryRow(`SELECT expires_at FROM devices WHERE id=?`, c.ID).Scan(&got); err != nil || got != hard {
		t.Fatalf("renewal %q, want the hard limit %q (%v)", got, hard, err)
	}
}

// Test 13: back-channel logout revokes native devices; revoked and expired are distinct only after the
// secret verified; the tombstone lasts 100 days; a database fault is a 5xx, never a 401.
func TestNativeDeviceRevocation(t *testing.T) {
	f := nativeFixture(t)
	a := f.nativeLogin(t, "alice", delivered(true))
	b := f.nativeLogin(t, "alice", delivered(true))
	bob := f.nativeLogin(t, "bob", delivered(true))
	if res := f.asDevice(a, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatal("claim")
	}
	if res := f.logout(f.sign("logout+jwt", f.logoutClaims("jti-1", "alice", "sid-alice"))); res.Code != 200 {
		t.Fatalf("logout: %d %s", res.Code, res.Body)
	}
	for name, c := range map[string]nativeCreds{"first": a, "second": b} {
		res := f.asDevice(c, "GET", "/device-protected", "")
		if res.Code != 401 || authErrorCode(t, res) != "device_revoked" {
			t.Fatalf("%s device after logout: %d %s", name, res.Code, res.Body)
		}
	}
	if res := f.asDevice(bob, "GET", "/device-protected", ""); res.Code != 204 {
		t.Fatalf("another account's device: %d", res.Code)
	}
	var left int
	if err := f.db.QueryRow(`SELECT (SELECT count(*) FROM sso_device_keyring_bindings WHERE device_id IN (?,?)) + (SELECT count(*) FROM sso_device_key_setup WHERE device_id IN (?,?))`, a.ID, b.ID, a.ID, b.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("pending binding/allowance survived the logout: %d %v", left, err)
	}
	// Unknown ID and wrong secret are the one generic 401: no enumeration oracle.
	for name, c := range map[string]nativeCreds{"wrong secret": {a.ID, "nope", ""}, "unknown id": {"dev_unknown", a.Secret, ""}} {
		if res := f.asDevice(c, "GET", "/device-protected", ""); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
			t.Fatalf("%s: %d %s", name, res.Code, res.Body)
		}
	}
	// The 100 d tombstone comfortably outlives the 30 d hard cap, then the answer is generic.
	revokedAt := func(ago time.Duration) {
		if _, err := f.db.Exec(`UPDATE devices SET revoked_at=? WHERE id=?`, time.Now().Add(-ago).UTC().Format(time.RFC3339), a.ID); err != nil {
			t.Fatal(err)
		}
	}
	revokedAt(99 * 24 * time.Hour)
	if res := f.asDevice(a, "GET", "/device-protected", ""); authErrorCode(t, res) != "device_revoked" {
		t.Fatalf("day 99: %d %s", res.Code, res.Body)
	}
	revokedAt(101 * 24 * time.Hour)
	if res := f.asDevice(a, "GET", "/device-protected", ""); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
		t.Fatalf("day 101: %d %s", res.Code, res.Body)
	}
	// A subject-wide logout (no sid) also takes a later device of that subject.
	c := f.nativeLogin(t, "carol", delivered(true))
	if res := f.logout(f.sign("logout+jwt", f.logoutClaims("jti-2", "carol", ""))); res.Code != 200 {
		t.Fatalf("subject logout: %d", res.Code)
	}
	if res := f.asDevice(c, "GET", "/device-protected", ""); authErrorCode(t, res) != "device_revoked" {
		t.Fatalf("subject logout: %d %s", res.Code, res.Body)
	}
	// A disabled account is a revoked device, after the secret.
	d := f.nativeLogin(t, "dave", delivered(true))
	if _, err := f.db.Exec(`UPDATE users SET status='disabled' WHERE username='dave'`); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(d, "GET", "/device-protected", ""); authErrorCode(t, res) != "device_revoked" {
		t.Fatalf("disabled account: %d %s", res.Code, res.Body)
	}
	// A database fault is 503: never a 401 that would make the app wipe its key.
	e := f.nativeLogin(t, "erin", delivered(true))
	if _, err := f.db.Exec(`ALTER TABLE devices RENAME TO devices_gone`); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(e, "GET", "/device-protected", ""); res.Code != 503 || res.Header().Get("Retry-After") == "" || authErrorCode(t, res) != "unavailable" {
		t.Fatalf("database fault: %d %s", res.Code, res.Body)
	}
}

// A device paired before this release never expires and, once revoked, keeps the generic 401:
// single-tenant behaviour is unchanged.
func TestLegacyDeviceKeepsItsContract(t *testing.T) {
	f := newLogoutFixture(t)
	cookies := f.login("alice", "sid-a")
	reg := f.register(f.pairing(cookies))
	var legacy struct{ DeviceID, DeviceSecret string }
	if reg.Code != 200 || json.Unmarshal(reg.Body.Bytes(), &legacy) != nil {
		t.Fatal(reg.Body)
	}
	c := nativeCreds{legacy.DeviceID, legacy.DeviceSecret, ""}
	if res := f.asDevice(c, "GET", "/device-protected", ""); res.Code != 204 {
		t.Fatal(res.Code)
	}
	var expires, hard string
	if err := f.db.QueryRow(`SELECT expires_at,hard_expires_at FROM devices`).Scan(&expires, &hard); err != nil || expires != "" || hard != "" {
		t.Fatalf("a pre-existing device carries limits: %q %q %v", expires, hard, err)
	}
	// Paired outside an SSO login (no session link), it has no limit at all.
	if _, err := f.db.Exec(`UPDATE devices SET sso_session_id=''`); err != nil {
		t.Fatal(err)
	}
	if _, ok := auth.CheckDevice(f.db, c.sign(httptest.NewRequest("GET", "/", nil)), time.Now().Add(400*24*time.Hour)); !ok {
		t.Fatal("a pre-existing device expired")
	}
	if _, err := f.db.Exec(`UPDATE devices SET revoked_at=?`, time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(c, "GET", "/device-protected", ""); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
		t.Fatalf("revoked legacy device: %d %s", res.Code, res.Body)
	}
}

// Test 10: per-prefix rate limits on start and exchange.
func TestNativeStartRateLimit(t *testing.T) {
	f := nativeFixture(t)
	f.cfg.RateLimit.SSOStartPerMinute = 20 // the default 300 is sized for an office NAT
	f.restartRouter()
	begin := func(addr string) func(int) (int, http.Header) {
		return func(i int) (int, http.Header) {
			res := f.nativeBegin(t, fmt.Sprintf(addr, i+1)).start
			return res.Code, res.Header()
		}
	}
	untilLimited(t, 20, 200, "60", begin("198.51.100.7:%d"))
	// Another host in the same /24 has its own /32 budget.
	if res := f.nativeBegin(t, "198.51.100.8:1").start; res.Code != 200 {
		t.Fatalf("another /32: %d", res.Code)
	}
	// IPv6: one /64 shares a budget however the host bits rotate.
	untilLimited(t, 20, 200, "60", begin("[2001:db8:1:2:%x::9]:1"))
	if res := f.nativeBegin(t, "[2001:db8:1:3::1]:1").start; res.Code != 200 {
		t.Fatalf("another /64: %d", res.Code)
	}
	// The exchange registers a device: its own tight per-prefix limit (20), whatever the start's.
	untilLimited(t, 20, 400, "60", func(int) (int, http.Header) {
		res := f.nativePost(nativeExchangePath, "203.0.113.9:1", map[string]string{"state": "x"})
		return res.Code, res.Header()
	})
}

func nativeFlowRow(t *testing.T, f *logoutFixture, ip string, at time.Time) storage.NativeFlow {
	t.Helper()
	ip = strings.Trim(ip, "[]")
	leaf, mid, agg := storage.NativePrefixHierarchy(ip)
	state := mint(t, "flw")
	return storage.NativeFlow{State: state, Nonce: "n", CodeChallenge: "c", KeyringPKHash: "h", RedirectURI: nativeCallbackURL, PrefixLeaf: leaf, PrefixMid: mid, PrefixAgg: agg, CreatedAt: at.Unix(), ExpiresAt: at.Add(storage.NativeFlowTTL).Unix()}
}

// Test 10: the /56 (2,400), /48 (6,000) and v4 /24 (3,000) row ceilings and the /64 and /32 (600).
func TestNativeFlowRowQuotas(t *testing.T) {
	f := nativeFixture(t)
	now := time.Now()
	fill := func(n int, addr func(i int) string) {
		t.Helper()
		for i := 0; i < n; i++ {
			if err := storage.CreateNativeFlow(t.Context(), f.db, nativeFlowRow(t, f, addr(i), now), now); err != nil {
				t.Fatalf("row %d: %v", i, err)
			}
		}
	}
	over := func(name, ip string) {
		t.Helper()
		if err := storage.CreateNativeFlow(t.Context(), f.db, nativeFlowRow(t, f, ip, now), now); err != storage.ErrNativeFlowQuota {
			t.Fatalf("%s: %v, want the quota", name, err)
		}
	}
	// 600 rows per leaf.
	fill(600, func(int) string { return "192.0.2.1" })
	over("/32 at 600", "192.0.2.1")
	fill(600, func(int) string { return "[2001:db8:a:1::1]" })
	over("/64 at 600", "[2001:db8:a:1::9]")
	// /56 at 2,400: fill the rest of the /56 (one /64 already has 600).
	for _, sub := range []string{"2", "3", "4"} {
		fill(600, func(int) string { return "[2001:db8:a:" + sub + "::1]" })
	}
	over("/56 at 2,400", "[2001:db8:a:5::1]")
	// /48 at 6,000: ten /56s (the fourth hextet's high byte) of 600 each.
	for k := 1; k <= 10; k++ {
		fill(600, func(int) string { return fmt.Sprintf("[2001:db8:f:%x00::1]", k) })
	}
	if got := countFlows(t, f, "v6:2001:db8:f::/48"); got != 6000 {
		t.Fatalf("/48 holds %d, want 6000", got)
	}
	over("/48 at 6,000", "[2001:db8:f:b00::1]")
	// v4 /24 at 3,000.
	for i := 0; i < 5; i++ {
		fill(600, func(int) string { return fmt.Sprintf("198.18.0.%d", i+1) })
	}
	over("/24 at 3,000", "198.18.0.200")
}

func countFlows(t *testing.T, f *logoutFixture, agg string) (n int) {
	t.Helper()
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_native_flows WHERE prefix_agg=?`, agg).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A 200-person office behind one address starts 200 Android sign-ins without finishing any, and
// every one is admitted; the stored flows carry no address or prefix. Past the per-address quota
// (600) a start is refused 429.
func TestNativeOfficeBehindOneAddress(t *testing.T) {
	f := nativeFixture(t)
	f.cfg.RateLimit.SSOStartPerMinute = 1000 // isolate the pending-flow quota from the start bucket
	f.restartRouter()
	for i := 0; i < 600; i++ {
		if fl := f.nativeBegin(t, fmt.Sprintf("198.51.100.7:%d", 1000+i)); fl.start.Code != 200 {
			t.Fatalf("office start %d: %d %s", i+1, fl.start.Code, fl.start.Body)
		}
		if i == 199 {
			var n int
			if err := f.db.QueryRow(`SELECT count(*) FROM sso_native_flows`).Scan(&n); err != nil || n != 200 {
				t.Fatalf("200 office starts stored %d flows (%v)", n, err)
			}
		}
	}
	res := f.nativeBegin(t, "198.51.100.7:9999").start
	if res.Code != 429 || res.Header().Get("Retry-After") == "" {
		t.Fatalf("start past the per-address quota: %d %s", res.Code, res.Body)
	}
	if fl := f.nativeBegin(t, "[2001:db8:7:1::1]:1"); fl.start.Code != 200 {
		t.Fatalf("another address: %d", fl.start.Code)
	}
	rows, err := f.db.Query(`SELECT prefix_leaf, prefix_mid, prefix_agg FROM sso_native_flows`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var leaf, mid, agg string
		if err := rows.Scan(&leaf, &mid, &agg); err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{leaf, mid, agg} {
			if strings.Contains(v, "198.51.100") || strings.Contains(v, "2001:db8") || strings.Contains(v, "/") || !strings.Contains(v, ":iph_") {
				t.Fatalf("stored quota key %q is not an opaque token", v)
			}
		}
	}
}

// At the cap a start is refused 503 with Retry-After, and no flow in flight is evicted: an earlier
// flow, however old, still completes.
func TestNativeStartFullRefusesNeverEvicts(t *testing.T) {
	f := nativeFixture(t)
	storage.SetNativeFlowMaxRowsForTest(20)
	t.Cleanup(func() { storage.SetNativeFlowMaxRowsForTest(0) })
	old := time.Now().Add(-10 * time.Minute)
	earlier := f.nativeBegin(t, "192.0.2.77:1")
	if earlier.start.Code != 200 {
		t.Fatal(earlier.start.Body)
	}
	if _, err := f.db.Exec(`UPDATE sso_native_flows SET created_at=? WHERE state=?`, old.Unix(), earlier.state); err != nil {
		t.Fatal(err)
	}
	// A heavy /24 fills the rest of the table.
	for i := 0; i < 19; i++ {
		if err := storage.CreateNativeFlow(t.Context(), f.db, nativeFlowRow(t, f, "203.0.113.9", old), old); err != nil {
			t.Fatalf("fill %d: %v", i, err)
		}
	}
	if res := f.nativeBegin(t, "198.51.100.9:1").start; res.Code != 503 || res.Header().Get("Retry-After") == "" {
		t.Fatalf("start into a full table: %d %s", res.Code, res.Body)
	}
	if got := countFlows(t, f, "v4:203.0.113.0/24"); got != 19 {
		t.Fatalf("the fill lost rows: %d left", got)
	}
	if res := f.nativeFinish(t, earlier, "alice", delivered(true), nil); res.Code != 200 {
		t.Fatalf("the earlier flow was evicted or refused: %d %s", res.Code, res.Body)
	}
}

// The allowance is spent inside the write's transaction: with none left the write fails, even when
// the pre-check passed a moment earlier.
func TestConsumeKeyringSetupTx(t *testing.T) {
	f := nativeFixture(t)
	c := f.nativeLogin(t, "alice", delivered(true))
	spend := func(setup bool) error {
		tx, err := f.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return consumeKeyringSetupTx(tx, c.ID, true, setup, time.Now())
	}
	if _, err := f.db.Exec(`DELETE FROM sso_device_key_setup`); err != nil {
		t.Fatal(err)
	}
	if err := spend(true); err != errKeyringAllowance {
		t.Fatalf("no allowance left: %v", err)
	}
	if err := spend(false); err != nil {
		t.Fatalf("a write that needs no allowance: %v", err)
	}
}

// An exchange with a post-quantum device identity and the largest permitted label (4,096 bytes) fits
// the body limit; a body past it is refused before any work.
func TestNativeExchangeAcceptsAPostQuantumIdentityAndMaxLabel(t *testing.T) {
	f := nativeFixture(t)
	_, pq, err := teamkeys.GeneratePQIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	fl := f.nativeBegin(t, "")
	if fl.start.Code != 200 {
		t.Fatal(fl.start.Body)
	}
	res := f.nativeFinish(t, fl, "alice", delivered(true), func(_, b map[string]any) {
		b["device_public_key"] = base64.StdEncoding.EncodeToString(pq)
		b["label_ciphertext"] = base64.StdEncoding.EncodeToString(make([]byte, 4096))
	})
	if res.Code != 200 {
		t.Fatalf("post-quantum identity with a maximum label: %d %s", res.Code, res.Body)
	}
	fl = f.nativeBegin(t, "")
	res = f.nativeFinish(t, fl, "bob", delivered(true), func(_, b map[string]any) {
		b["label_ciphertext"] = strings.Repeat("A", nativeExchangeBodyLimit)
	})
	if res.Code != 400 {
		t.Fatalf("an oversized body: %d %s", res.Code, res.Body)
	}
}

// The table never grows past the cap, however many distinct prefixes call.
func TestNativeStartCapIsHard(t *testing.T) {
	f := nativeFixture(t)
	storage.SetNativeFlowMaxRowsForTest(20)
	t.Cleanup(func() { storage.SetNativeFlowMaxRowsForTest(0) })
	now := time.Now()
	admitted := 0
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("198.51.%d.1", i)
		err := storage.CreateNativeFlow(t.Context(), f.db, nativeFlowRow(t, f, ip, now), now)
		if err == nil {
			admitted++
		} else if err != storage.ErrNativeFlowsFull {
			t.Fatal(err)
		}
	}
	var total int
	_ = f.db.QueryRow(`SELECT count(*) FROM sso_native_flows`).Scan(&total)
	if total != 20 || admitted != 20 {
		t.Fatalf("table holds %d (admitted %d), want the cap of 20", total, admitted)
	}
	if res := f.nativeBegin(t, "192.0.2.200:1").start; res.Code != 503 {
		t.Fatalf("a start past the cap: %d %s", res.Code, res.Body)
	}
}

// The fragment-clearing page is served even when the tenancy lookup fails: #kh= must never stay in
// the browser URL or history because of an outage. Outside hosted mode the route still does not exist.
func TestNativeCallbackClearsFragmentWhenTheTenancyLookupFails(t *testing.T) {
	f := nativeFixture(t)
	if _, err := f.db.Exec(`ALTER TABLE server_settings RENAME TO server_settings_gone`); err != nil {
		t.Fatal(err)
	}
	res := f.send(httptest.NewRequest(http.MethodGet, nativeCallbackPath+"?code=SECRET&state=s", nil))
	body := res.Body.String()
	if res.Code != 200 || !strings.Contains(body, "<script>"+nativeFallbackScript+"</script>") || res.Header().Get("Content-Security-Policy") != nativeFallbackCSP || res.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "SECRET") {
		t.Fatalf("callback during a lookup outage: %d %v\n%s", res.Code, res.Header(), body)
	}
	// The other native routes still fail closed with a 503.
	req := httptest.NewRequest("POST", nativeStartPath, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	if res := f.send(req); res.Code != 503 {
		t.Fatalf("start during a lookup outage: %d", res.Code)
	}
}

// RecheckNativeDeviceTx answers the middleware's verdicts, so a revocation or expiry that commits
// between the middleware and the write still reaches the app as the right wipe tier.
func TestRecheckNativeDeviceTxKeepsTheWipeTiers(t *testing.T) {
	f := nativeFixture(t)
	c := f.nativeLogin(t, "alice", delivered(true))
	dev := auth.Device{ID: c.ID, UserID: c.UserID}
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	recheck := func() error {
		tx, err := f.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return auth.RecheckNativeDeviceTx(tx, dev, time.Now().UTC())
	}
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.Exec(q, append(args, c.ID)...); err != nil {
			t.Fatal(err)
		}
	}
	code := func(err error) string {
		w := httptest.NewRecorder()
		writeIdentityError(w, httptest.NewRequest("PUT", "/", nil), err)
		return authErrorCode(t, w)
	}
	if err := recheck(); err != nil {
		t.Fatalf("live device: %v", err)
	}
	set(`UPDATE devices SET expires_at=? WHERE id=?`, past)
	if err := recheck(); !errors.Is(err, auth.ErrDeviceExpired) || errors.Is(err, auth.ErrDeviceRevoked) || code(err) != "session_expired" {
		t.Fatalf("idle expiry: %v (%s)", err, code(err))
	}
	set(`UPDATE devices SET expires_at=?,hard_expires_at=? WHERE id=?`, future, past)
	if err := recheck(); !errors.Is(err, auth.ErrDeviceExpired) {
		t.Fatalf("hard expiry: %v", err)
	}
	// Revoked and expired together: revocation wins, as in the middleware.
	set(`UPDATE devices SET revoked_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339))
	if err := recheck(); !errors.Is(err, auth.ErrDeviceRevoked) || errors.Is(err, auth.ErrDeviceExpired) || code(err) != "device_revoked" {
		t.Fatalf("revoked: %v (%s)", err, code(err))
	}
	// Past the tombstone, or a device that is gone, the answer is the generic one.
	set(`UPDATE devices SET revoked_at=? WHERE id=?`, time.Now().Add(-101*24*time.Hour).UTC().Format(time.RFC3339))
	if err := recheck(); !errors.Is(err, auth.ErrSessionInvalid) || errors.Is(err, auth.ErrDeviceRevoked) || code(err) != "unauthenticated" {
		t.Fatalf("lapsed tombstone: %v", err)
	}
	set(`UPDATE devices SET revoked_at='',expires_at=?,hard_expires_at=? WHERE id=?`, future, future)
	set(`UPDATE users SET status='disabled' WHERE id=(SELECT user_id FROM devices WHERE id=?)`)
	if err := recheck(); !errors.Is(err, auth.ErrDeviceRevoked) {
		t.Fatalf("disabled account: %v", err)
	}
	set(`DELETE FROM devices WHERE id=?`)
	if err := recheck(); !errors.Is(err, auth.ErrSessionInvalid) || errors.Is(err, auth.ErrDeviceRevoked) {
		t.Fatalf("missing device: %v", err)
	}
}

// Accepting a changed issuer, client or disabling SSO ends, as expired, the native devices minted under the old
// configuration, with their pending bindings and allowances; an unchanged save leaves them alone.
func TestNativeDevicesDieWithTheSSOConfiguration(t *testing.T) {
	f := nativeFixture(t)
	c := f.nativeLogin(t, "alice", delivered(true))
	settings := f.settings.Load()
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(c, "GET", "/device-protected", ""); res.Code != 204 {
		t.Fatalf("an unchanged save revoked the device: %d %s", res.Code, res.Body)
	}
	other := settings
	other.ClientID = "rotated"
	if err := f.settings.Save(other); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(c, "GET", "/device-protected", ""); res.Code != 401 || authErrorCode(t, res) != "session_expired" {
		t.Fatalf("device after a client rotation: %d %s", res.Code, res.Body)
	}
	var left int
	if err := f.db.QueryRow(`SELECT (SELECT count(*) FROM sso_device_keyring_bindings WHERE device_id=?) + (SELECT count(*) FROM sso_device_key_setup WHERE device_id=?)`, c.ID, c.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("binding/allowance survived the rotation: %d %v", left, err)
	}
}

// The exchange registers a paired device: login_per_minute per account, however many
// addresses the sign-ins come from; the claim of its binding is limited per account the same way.
func TestNativeExchangeAndBindingArePerAccountTight(t *testing.T) {
	f := nativeFixture(t)
	f.cfg.RateLimit.LoginPerMinute = 2
	f.restartRouter()
	for i := 0; i < 3; i++ {
		fl := f.nativeBegin(t, fmt.Sprintf("198.51.100.%d:1", i+1))
		if fl.start.Code != 200 {
			t.Fatalf("start %d: %d %s", i, fl.start.Code, fl.start.Body)
		}
		res := f.nativeFinish(t, fl, "alice", nil, nil)
		want := 200
		if i == 2 {
			want = 429
		}
		if res.Code != want {
			t.Fatalf("exchange %d for one account: %d %s, want %d", i, res.Code, res.Body, want)
		}
		if i == 2 {
			// The code is redeemed and the flow taken before the account is known: the refusal says
			// to restart sign-in, with no Retry-After inviting a retry of this exchange.
			if code := authErrorCode(t, res); code != "restart_sign_in" || res.Header().Get("Retry-After") != "" {
				t.Fatalf("per-account refusal: code %q, Retry-After %q; want restart_sign_in and none", code, res.Header().Get("Retry-After"))
			}
			var left int
			if err := f.db.QueryRow(`SELECT count(*) FROM sso_native_flows WHERE state=?`, fl.state).Scan(&left); err != nil || left != 0 {
				t.Fatalf("refused exchange left its flow: %d (%v)", left, err)
			}
		}
	}
	creds := f.nativeLogin(t, "bob", nil)
	codes := []int{}
	for i := 0; i < 3; i++ {
		codes = append(codes, f.asDevice(creds, "POST", deviceBindingPath, "").Code)
	}
	if codes[2] != 429 {
		t.Fatalf("binding claims for one account: %v, want the third refused", codes)
	}
}
