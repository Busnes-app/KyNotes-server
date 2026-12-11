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
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		c := responseCookie(sessRes, name)
		if c == nil || c.MaxAge <= 24*60*60-60 || c.MaxAge > 24*60*60 {
			t.Fatalf("refreshed %s on multi session=%#v, want MaxAge in (%d, %d]", name, c, 24*60*60-60, 24*60*60)
		}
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
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		c := responseCookie(expSessRes, name)
		if c == nil || c.MaxAge <= 60*60-60 || c.MaxAge > 60*60 {
			t.Fatalf("refreshed %s on export_only=%#v, want MaxAge in (%d, %d]", name, c, 60*60-60, 60*60)
		}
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

	// Single-mode GET /api/v1/auth/session refreshes only csrf_token with 7 d MaxAge (does not rewrite kynotes_session).
	sessRes := p.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)
	defer sessRes.Body.Close()
	var csrf, sess *http.Cookie
	for _, c := range sessRes.Cookies() {
		switch c.Name {
		case "csrf_token":
			csrf = c
		case "kynotes_session":
			sess = c
		}
	}
	if sess != nil {
		t.Fatalf("single GET /api/v1/auth/session unexpectedly rewrote kynotes_session: %#v", sess)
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

func TestMultiModeSessionEndpointRewritesPreUpgradeSessionCookie(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region,enabled) VALUES('org_a','active','local',1),('org_closing','deletion_scheduled','local',1) ON CONFLICT(id) DO NOTHING`); err != nil {
		t.Fatal(err)
	}

	// Pre-upgrade ordinary multi-tenant session: created 10 h ago, active 6 h ago (still within 8 h idle),
	// with stored 7 d hard expiry. Remaining hard lifetime under the 24 h ceiling is ~14 h.
	res := f.signInWith("alice", map[string]any{"org_id": "org_a"})
	if res.Code != http.StatusFound {
		t.Fatalf("login=%d %s", res.Code, res.Body.String())
	}
	origSess := responseCookie(res, "kynotes_session")
	if origSess == nil {
		t.Fatal("missing kynotes_session cookie on login")
	}
	now := time.Now().UTC().Truncate(time.Second)
	created := now.Add(-10 * time.Hour)
	// Implied last activity at now-6h under the old 24 h idle rule -> expires_at = now+18h.
	if _, err := f.db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=?`,
		created.Format(time.RFC3339), now.Add(18*time.Hour).Format(time.RFC3339), created.Add(7*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	for _, c := range res.Result().Cookies() {
		req.AddCookie(c)
	}
	sessRes := f.send(req)
	if sessRes.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/session: %d %s", sessRes.Code, sessRes.Body.String())
	}
	wantRemaining := int((14 * time.Hour) / time.Second)
	rewrittenSess := responseCookie(sessRes, "kynotes_session")
	if rewrittenSess == nil {
		t.Fatal("GET /api/v1/auth/session did not rewrite kynotes_session cookie in multi mode")
	}
	if rewrittenSess.Value != origSess.Value || !rewrittenSess.HttpOnly || rewrittenSess.SameSite != http.SameSiteLaxMode || rewrittenSess.Path != "/" {
		t.Fatalf("rewritten kynotes_session attributes mismatch: %#v", rewrittenSess)
	}
	if rewrittenSess.MaxAge <= wantRemaining-60 || rewrittenSess.MaxAge > wantRemaining {
		t.Fatalf("rewritten kynotes_session MaxAge=%d, want in (%d, %d]", rewrittenSess.MaxAge, wantRemaining-60, wantRemaining)
	}
	rewrittenCSRF := responseCookie(sessRes, "csrf_token")
	if rewrittenCSRF == nil || rewrittenCSRF.MaxAge <= wantRemaining-60 || rewrittenCSRF.MaxAge > wantRemaining {
		t.Fatalf("rewritten csrf_token=%#v, want MaxAge in (%d, %d]", rewrittenCSRF, wantRemaining-60, wantRemaining)
	}

	// Export-only session created 20 m ago: remaining hard lifetime is ~40 m.
	expRes := f.signInWith("exporter", map[string]any{"org_id": "org_closing", "export_only": true})
	if expRes.Code != http.StatusFound {
		t.Fatalf("export login=%d %s", expRes.Code, expRes.Body.String())
	}
	expCreated := now.Add(-20 * time.Minute)
	if _, err := f.db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE export_only=1`,
		expCreated.Format(time.RFC3339), expCreated.Add(24*time.Hour).Format(time.RFC3339), expCreated.Add(7*24*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	expReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	for _, c := range expRes.Result().Cookies() {
		expReq.AddCookie(c)
	}
	expSessRes := f.send(expReq)
	if expSessRes.Code != http.StatusOK {
		t.Fatalf("export GET /api/v1/auth/session: %d %s", expSessRes.Code, expSessRes.Body.String())
	}
	wantExpRem := int((40 * time.Minute) / time.Second)
	for _, name := range []string{"kynotes_session", "csrf_token"} {
		c := responseCookie(expSessRes, name)
		if c == nil || c.MaxAge <= wantExpRem-60 || c.MaxAge > wantExpRem {
			t.Fatalf("export rewritten %s=%#v, want MaxAge in (%d, %d]", name, c, wantExpRem-60, wantExpRem)
		}
	}
}

func TestMultiModeLinkRoutesEnforceSessionLiveCeiling(t *testing.T) {
	commitment, newcomerKey, approverKey := firstLinkVector(t)
	bundleBody := []byte(`{"bundle":` + quote(b64(bytes.Repeat([]byte{6}, linkBundleBytes))) + `}`)
	now := time.Now().UTC().Truncate(time.Second)

	// Stale pre-upgrade hosted session: created 9 h ago, unused (old 24 h idle -> expires_at = +15 h, hard = +7 d).
	// Raw SQL timestamps are in the future, but SessionLive rejects it past the derived 8 h idle ceiling.
	makeStaleIdle := func(t *testing.T, p *pairClient, sessionSubquery, id string) {
		t.Helper()
		created := now.Add(-9 * time.Hour)
		if _, err := p.db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE id=(`+sessionSubquery+`)`,
			created.Format(time.RFC3339), created.Add(24*time.Hour).Format(time.RFC3339), created.Add(7*24*time.Hour).Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
	}
	// Stale pre-upgrade hosted session past the derived 24 h hard ceiling (created 25 h ago, active 1 h ago -> expires_at = +23 h, hard = +7 d).
	makeStaleHard := func(t *testing.T, p *pairClient, sessionSubquery, id string) {
		t.Helper()
		created := now.Add(-25 * time.Hour)
		if _, err := p.db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE id=(`+sessionSubquery+`)`,
			created.Format(time.RFC3339), now.Add(23*time.Hour).Format(time.RFC3339), created.Add(7*24*time.Hour).Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
	}

	// 1. list + claim: refuse newcomer past derived 8 h idle and 24 h hard ceilings in multi mode.
	for _, tc := range []struct {
		name  string
		stale func(*testing.T, *pairClient, string, string)
	}{
		{"idle_ceiling", makeStaleIdle},
		{"hard_ceiling", makeStaleHard},
	} {
		t.Run("list_and_claim_"+tc.name, func(t *testing.T) {
			trusted := newPairClient(t, strings.Repeat("p", 32))
			trusted.createIdentity(t)
			newcomer := trusted.secondSession(t)
			id := createLinkRequest(t, newcomer, commitment)
			toMultiMode(t, trusted.db, "org_staff")
			tc.stale(t, trusted, `SELECT newcomer_session_id FROM link_requests WHERE id=?`, id)

			if code, body := status(t, trusted.do(t, http.MethodGet, "/api/v1/me/link-requests", nil, false, false)); code != http.StatusOK || strings.Contains(body, id) {
				t.Fatalf("list returned link for stale newcomer (%s): %d %s", tc.name, code, body)
			}
			if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/claim"), []byte(`{"approverKey":`+quote(b64(approverKey))+`}`), true, false)); code != http.StatusNotFound {
				t.Fatalf("claim admitted stale newcomer (%s): %d %s", tc.name, code, body)
			}
		})
	}

	// 2. reveal: refuse approver past derived 8 h idle and 24 h hard ceilings in multi mode.
	for _, tc := range []struct {
		name  string
		stale func(*testing.T, *pairClient, string, string)
	}{
		{"idle_ceiling", makeStaleIdle},
		{"hard_ceiling", makeStaleHard},
	} {
		t.Run("reveal_"+tc.name, func(t *testing.T) {
			trusted := newPairClient(t, strings.Repeat("p", 32))
			trusted.createIdentity(t)
			newcomer := trusted.secondSession(t)
			id := createLinkRequest(t, newcomer, commitment)
			if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/claim"), []byte(`{"approverKey":`+quote(b64(approverKey))+`}`), true, false)); code != http.StatusNoContent {
				t.Fatalf("claim=%d %s", code, body)
			}
			toMultiMode(t, trusted.db, "org_staff")
			tc.stale(t, trusted, `SELECT approver_session_id FROM link_requests WHERE id=?`, id)

			if code, body := status(t, newcomer.do(t, http.MethodPost, linkPath(id, "/reveal"), []byte(`{"newcomerKey":`+quote(b64(newcomerKey))+`}`), true, false)); code != http.StatusNotFound {
				t.Fatalf("reveal admitted stale approver (%s): %d %s", tc.name, code, body)
			}
		})
	}

	// 3. approve: refuse newcomer past derived 8 h idle and 24 h hard ceilings in multi mode.
	for _, tc := range []struct {
		name  string
		stale func(*testing.T, *pairClient, string, string)
	}{
		{"idle_ceiling", makeStaleIdle},
		{"hard_ceiling", makeStaleHard},
	} {
		t.Run("approve_"+tc.name, func(t *testing.T) {
			trusted, _, id := openLink(t)
			trusted.stepUp(t)
			toMultiMode(t, trusted.db, "org_staff")
			tc.stale(t, trusted, `SELECT newcomer_session_id FROM link_requests WHERE id=?`, id)

			if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/approve"), bundleBody, true, false)); code != http.StatusNotFound {
				t.Fatalf("approve admitted stale newcomer (%s): %d %s", tc.name, code, body)
			}
		})
	}

	// 4. Positive multi-mode case: pre-upgrade newcomer still within 8 h idle / 24 h hard succeeds through list/claim/reveal/approve.
	t.Run("live_pre_upgrade_succeeds_in_multi", func(t *testing.T) {
		trusted := newPairClient(t, strings.Repeat("p", 32))
		trusted.createIdentity(t)
		trusted.stepUp(t)
		newcomer := trusted.secondSession(t)
		id := createLinkRequest(t, newcomer, commitment)
		toMultiMode(t, trusted.db, "org_staff")
		created := now.Add(-2 * time.Hour)
		if _, err := trusted.db.Exec(`UPDATE sessions SET created_at=?,expires_at=?,hard_expires_at=? WHERE id=(SELECT newcomer_session_id FROM link_requests WHERE id=?)`,
			created.Format(time.RFC3339), created.Add(24*time.Hour).Format(time.RFC3339), created.Add(7*24*time.Hour).Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
		if code, body := status(t, trusted.do(t, http.MethodGet, "/api/v1/me/link-requests", nil, false, false)); code != http.StatusOK || !strings.Contains(body, id) {
			t.Fatalf("list hid live pre-upgrade newcomer: %d %s", code, body)
		}
		if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/claim"), []byte(`{"approverKey":`+quote(b64(approverKey))+`}`), true, false)); code != http.StatusNoContent {
			t.Fatalf("claim refused live pre-upgrade newcomer: %d %s", code, body)
		}
		if code, body := status(t, newcomer.do(t, http.MethodPost, linkPath(id, "/reveal"), []byte(`{"newcomerKey":`+quote(b64(newcomerKey))+`}`), true, false)); code != http.StatusNoContent {
			t.Fatalf("reveal refused live approver: %d %s", code, body)
		}
		if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/approve"), bundleBody, true, false)); code != http.StatusNoContent {
			t.Fatalf("approve refused live pre-upgrade newcomer: %d %s", code, body)
		}
	})

	// 5. Single-tenant parity: session created 9 h ago (within 24 h idle / 7 d hard) stays live across all steps.
	t.Run("single_tenant_unchanged", func(t *testing.T) {
		trusted := newPairClient(t, strings.Repeat("p", 32))
		trusted.createIdentity(t)
		trusted.stepUp(t)
		newcomer := trusted.secondSession(t)
		id := createLinkRequest(t, newcomer, commitment)
		makeStaleIdle(t, trusted, `SELECT newcomer_session_id FROM link_requests WHERE id=?`, id)

		if code, body := status(t, trusted.do(t, http.MethodGet, "/api/v1/me/link-requests", nil, false, false)); code != http.StatusOK || !strings.Contains(body, id) {
			t.Fatalf("single list hid 9h-old newcomer: %d %s", code, body)
		}
		if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/claim"), []byte(`{"approverKey":`+quote(b64(approverKey))+`}`), true, false)); code != http.StatusNoContent {
			t.Fatalf("single claim refused 9h-old newcomer: %d %s", code, body)
		}
		if code, body := status(t, newcomer.do(t, http.MethodPost, linkPath(id, "/reveal"), []byte(`{"newcomerKey":`+quote(b64(newcomerKey))+`}`), true, false)); code != http.StatusNoContent {
			t.Fatalf("single reveal refused: %d %s", code, body)
		}
		if code, body := status(t, trusted.do(t, http.MethodPost, linkPath(id, "/approve"), bundleBody, true, false)); code != http.StatusNoContent {
			t.Fatalf("single approve refused 9h-old newcomer: %d %s", code, body)
		}
	})
}
