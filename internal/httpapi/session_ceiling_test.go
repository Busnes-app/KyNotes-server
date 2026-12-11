package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
)

func responseCookie(res *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range res.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestMultiModeHTTPSessionCeiling(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region,enabled) VALUES('org_a','active','local',1),('org_closing','deletion_scheduled','local',1) ON CONFLICT(id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}

	// 1. Hosted multi-mode ordinary SSO web session: 8 h idle / 24 h hard, cookie MaxAge 24 h.
	res := f.signInWith("alice", map[string]any{"org_id": "org_a"})
	if res.Code != http.StatusFound {
		t.Fatalf("ordinary multi SSO login: %d %s", res.Code, res.Body.String())
	}
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		c := responseCookie(res, name)
		if c == nil || c.MaxAge != 24*60*60 {
			t.Fatalf("multi SSO login cookie %s=%#v, want MaxAge=%d", name, c, 24*60*60)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	for _, c := range res.Result().Cookies() {
		req.AddCookie(c)
	}
	sessRes := f.send(req)
	if sessRes.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/session: %d %s", sessRes.Code, sessRes.Body.String())
	}
	var payload struct {
		ExpiresAt     string `json:"expiresAt"`
		HardExpiresAt string `json:"hardExpiresAt"`
	}
	if err := json.Unmarshal(sessRes.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	expAt, err1 := time.Parse(time.RFC3339, payload.ExpiresAt)
	hardAt, err2 := time.Parse(time.RFC3339, payload.HardExpiresAt)
	if err1 != nil || err2 != nil {
		t.Fatalf("bad timestamps: %q %q", payload.ExpiresAt, payload.HardExpiresAt)
	}
	if d := time.Until(expAt); d < 7*time.Hour+55*time.Minute || d > 8*time.Hour+5*time.Minute {
		t.Fatalf("multi SSO expiresAt=%v (in %v), want ~8h", expAt, d)
	}
	if d := time.Until(hardAt); d < 23*time.Hour+55*time.Minute || d > 24*time.Hour+5*time.Minute {
		t.Fatalf("multi SSO hardExpiresAt=%v (in %v), want ~24h", hardAt, d)
	}
	if c := responseCookie(sessRes, "csrf_token"); c == nil || c.MaxAge != 24*60*60 {
		t.Fatalf("refreshed csrf_token on multi session=%#v, want MaxAge=%d", c, 24*60*60)
	}

	// 2. Hosted multi-mode export-only SSO web session: 1 h absolute, cookie MaxAge 1 h.
	expRes := f.signInWith("exporter", map[string]any{"org_id": "org_closing", "export_only": true})
	if expRes.Code != http.StatusFound {
		t.Fatalf("export_only multi SSO login: %d %s", expRes.Code, expRes.Body.String())
	}
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		c := responseCookie(expRes, name)
		if c == nil || c.MaxAge != 60*60 {
			t.Fatalf("export_only cookie %s=%#v, want MaxAge=%d", name, c, 60*60)
		}
	}
	expReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	for _, c := range expRes.Result().Cookies() {
		expReq.AddCookie(c)
	}
	expSessRes := f.send(expReq)
	if expSessRes.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/session (export_only): %d %s", expSessRes.Code, expSessRes.Body.String())
	}
	if err := json.Unmarshal(expSessRes.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	expAt, _ = time.Parse(time.RFC3339, payload.ExpiresAt)
	hardAt, _ = time.Parse(time.RFC3339, payload.HardExpiresAt)
	if !expAt.Equal(hardAt) {
		t.Fatalf("export_only expiresAt=%v != hardExpiresAt=%v", expAt, hardAt)
	}
	if d := time.Until(hardAt); d < 55*time.Minute || d > 65*time.Minute {
		t.Fatalf("export_only hardExpiresAt=%v (in %v), want ~1h", hardAt, d)
	}
	if c := responseCookie(expSessRes, "csrf_token"); c == nil || c.MaxAge != 60*60 {
		t.Fatalf("refreshed csrf_token on export_only=%#v, want MaxAge=%d", c, 60*60)
	}

	// 3. Hosted multi-mode staff-admin password login: 8 h idle / 24 h hard, cookie MaxAge 24 h.
	staffSecret := strings.Repeat("b", 64)
	staffHash := testAuthSecretHash(t, staffSecret)
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	if _, err := f.db.Exec(
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,created_at,updated_at,org_id) VALUES('usr_staff_login','stafflogin',?,?,600000,'admin','admin','active','2026-12-11T00:00:00Z','2026-12-11T00:00:00Z','org_staff')`,
		staffHash, salt,
	); err != nil {
		t.Fatal(err)
	}
	loginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"stafflogin","authSecret":"`+staffSecret+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginRes := f.send(loginReq)
	if loginRes.Code != http.StatusOK {
		t.Fatalf("staff multi password login: %d %s", loginRes.Code, loginRes.Body.String())
	}
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		c := responseCookie(loginRes, name)
		if c == nil || c.MaxAge != 24*60*60 {
			t.Fatalf("staff password cookie %s=%#v, want MaxAge=%d", name, c, 24*60*60)
		}
	}
	if err := json.Unmarshal(loginRes.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	expAt, _ = time.Parse(time.RFC3339, payload.ExpiresAt)
	hardAt, _ = time.Parse(time.RFC3339, payload.HardExpiresAt)
	if d := time.Until(expAt); d < 7*time.Hour+55*time.Minute || d > 8*time.Hour+5*time.Minute {
		t.Fatalf("staff password expiresAt=%v (in %v), want ~8h", expAt, d)
	}
	if d := time.Until(hardAt); d < 23*time.Hour+55*time.Minute || d > 24*time.Hour+5*time.Minute {
		t.Fatalf("staff password hardExpiresAt=%v (in %v), want ~24h", hardAt, d)
	}
}

func TestMultiModeDeviceRegisterRefusesUnboundPairing(t *testing.T) {
	secret := strings.Repeat("p", 32)
	p := newPairClient(t, secret)
	toMultiMode(t, p.db, "org_staff")

	// Unbound pairing token (no SSO session ID) must be refused in multi mode.
	tok, _, err := auth.MintPairingToken(secret, pairUser, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, _, code := p.register(t, tok, bytes.Repeat([]byte{9}, 32))
	if code == http.StatusOK {
		t.Fatal("unbound pairing token succeeded in multi mode")
	}

	// Pairing token from a non-SSO session must also be refused in multi mode.
	tok2 := p.mintToken(t)
	_, _, code = p.register(t, tok2, bytes.Repeat([]byte{8}, 32))
	if code == http.StatusOK {
		t.Fatal("non-SSO session pairing token succeeded in multi mode")
	}

	// Verify no device row was created.
	var n int
	if err := p.db.QueryRow(`SELECT count(*) FROM devices WHERE user_id=? AND platform<>'identity'`, pairUser).Scan(&n); err != nil || n != 0 {
		t.Fatalf("devices created=%d (%v), want 0", n, err)
	}
}

func TestSingleModeHTTPSessionUnchanged(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	// Password login in single mode keeps 24 h idle / 7 d hard and 7 d cookie MaxAge.
	body := []byte(`{"username":"pair","authSecret":"` + strings.Repeat("a", 64) + `"}`)
	res := p.do(t, http.MethodPost, "/api/v1/auth/login", body, false, false)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("single login=%d", res.StatusCode)
	}
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		var found *http.Cookie
		for _, c := range res.Cookies() {
			if c.Name == name {
				found = c
			}
		}
		if found == nil || found.MaxAge != 7*24*60*60 {
			t.Fatalf("single login cookie %s=%#v, want MaxAge=%d", name, found, 7*24*60*60)
		}
	}
	var out struct {
		ExpiresAt     string `json:"expiresAt"`
		HardExpiresAt string `json:"hardExpiresAt"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	expAt, _ := time.Parse(time.RFC3339, out.ExpiresAt)
	hardAt, _ := time.Parse(time.RFC3339, out.HardExpiresAt)
	if d := time.Until(expAt); d < 23*time.Hour+55*time.Minute || d > 24*time.Hour+5*time.Minute {
		t.Fatalf("single login expiresAt in %v, want ~24h", d)
	}
	if d := time.Until(hardAt); d < 7*24*time.Hour-5*time.Minute || d > 7*24*time.Hour+5*time.Minute {
		t.Fatalf("single login hardExpiresAt in %v, want ~7d", d)
	}

	// Single-mode GET /api/v1/auth/session refreshes csrf_token with 7 d MaxAge.
	sessRes := p.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)
	defer sessRes.Body.Close()
	var csrf *http.Cookie
	for _, c := range sessRes.Cookies() {
		if c.Name == "csrf_token" {
			csrf = c
		}
	}
	if csrf == nil || csrf.MaxAge != 7*24*60*60 {
		t.Fatalf("single refreshed csrf_token=%#v, want MaxAge=%d", csrf, 7*24*60*60)
	}

	// Single-mode device registration from a password session still works unchanged.
	id, sec, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{7}, 32))
	if code != http.StatusOK || id == "" || sec == "" {
		t.Fatalf("single device register: code=%d id=%q", code, id)
	}
}
