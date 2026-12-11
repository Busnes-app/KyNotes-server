package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func setupTestDB(t *testing.T) (*sql.DB, config.Config) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "kynotes_test.db")
	store, err := storage.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open storage: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	cfg := config.Defaults()
	cfg.DataDir = dir
	cfg.Secrets.ServerSaltKey = "test-salt-key-32-bytes-long-1234"
	cfg.Server.DevInsecureCookies = true
	if err := os.MkdirAll(filepath.Join(dir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(SetupTokenPath(dir), []byte(testSetupToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	return store.DB(), cfg
}

// testSetupToken is the first-run setup token setupTestDB leaves in its data directory.
const testSetupToken = "0123456789abcdef0123456789abcdef"

func createAdminUser(t *testing.T, db *sql.DB) (string, string) {
	userID, _ := ids.Mint("usr")
	secret := testAuthSecretHash(t, strings.Repeat("a", 64))
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := db.Exec(`INSERT INTO users(id, username, auth_secret_hash, login_salt, login_iterations, role, account_kind, status, created_at, updated_at) VALUES(?, 'admin', ?, 'salt', 600000, 'admin', 'admin', 'active', ?, ?)`, userID, secret, now, now)
	if err != nil {
		t.Fatalf("failed to create admin: %v", err)
	}
	return userID, "admin"
}

func TestSSOConfigEndpoint(t *testing.T) {
	db, cfg := setupTestDB(t)
	ssoStore := sso.NewStore(db, testSSOKey)

	mux := http.NewServeMux()
	SSORoutes(mux, db, cfg, ssoStore)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/auth/sso-config", nil)
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var res map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&res)
	if res["enabled"] != false {
		t.Fatalf("expected enabled=false initially")
	}

	// Update settings
	_ = ssoStore.Save(sso.SSOSettings{
		Enabled:   true,
		IssuerURL: "https://auth.example.com",
		ClientID:  "kynotes",
	})

	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req)
	var res2 map[string]any
	_ = json.NewDecoder(rec2.Body).Decode(&res2)
	if res2["enabled"] != true || res2["issuerUrl"] != "https://auth.example.com" || res2["clientId"] != "kynotes" {
		t.Fatalf("expected updated settings in response, got %+v", res2)
	}
}

func TestDirectorySyncWebhook(t *testing.T) {
	db, cfg := setupTestDB(t)
	ssoStore := sso.NewStore(db, testSSOKey)
	secret := "shared-hmac-secret-123"

	_ = ssoStore.Save(sso.SSOSettings{
		Enabled:    true,
		HMACSecret: secret,
		IssuerURL:  "https://issuer.example",
	})

	router := NewRouter(logging.New(io.Discard, "error", "json"), 1048576, func() bool { return true }, db, cfg)

	eventPayload := directoryPayload("kysignon-user-999", "charlie", 1, true)
	eventPayload["roles"] = []any{map[string]any{"value": "admin", "primary": true}}
	bodyBytes, _ := json.Marshal(eventPayload)

	req := httptest.NewRequest("POST", "/api/v1/sync/events", bytes.NewReader(bodyBytes))
	signSync(t, req, secret, "ev_1", "user.created", bodyBytes)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from sync event, got %d: %s", rec.Code, rec.Body.String())
	}

	var uRole, uStatus string
	err := db.QueryRow(`SELECT role, status FROM users WHERE sso_subject='kysignon-user-999'`).Scan(&uRole, &uStatus)
	if err != nil || uRole != "user" || uStatus != "active" {
		t.Fatalf("failed to replicate user from sync event: err=%v, role=%s, status=%s", err, uRole, uStatus)
	}

	// 2. Disable user event
	eventPayload2 := directoryPayload("kysignon-user-999", "", 2, false)
	bodyBytes2, _ := json.Marshal(eventPayload2)
	req2 := httptest.NewRequest("POST", "/api/v1/sync/events", bytes.NewReader(bodyBytes2))
	signSync(t, req2, secret, "ev_2", "user.updated", bodyBytes2)

	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 from sync event, got %d", rec2.Code)
	}

	_ = db.QueryRow(`SELECT status FROM users WHERE sso_subject='kysignon-user-999'`).Scan(&uStatus)
	if uStatus != "disabled" {
		t.Fatalf("expected status=disabled, got %s", uStatus)
	}
}

func TestAdminSSOAndPairing(t *testing.T) {
	db, cfg := setupTestDB(t)
	adminID, _ := createAdminUser(t, db)

	// Mint admin session and get cookies
	mintRec := httptest.NewRecorder()
	sess, err := auth.MintSession(db, mintRec, adminID, true, time.Now().UTC())
	if err != nil {
		t.Fatalf("failed to mint session: %v", err)
	}

	var sessionCookie, csrfCookie *http.Cookie
	for _, c := range mintRec.Result().Cookies() {
		if c.Name == "kynotes_session" {
			sessionCookie = c
		}
		if c.Name == "csrf_token" {
			csrfCookie = c
		}
	}

	// Mock KySignOn Server for System Pairing
	var mockKySignOn *httptest.Server
	mockKySignOn = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/systems/register" {
			var in sso.SystemPairingRequest
			_ = json.NewDecoder(r.Body).Decode(&in)
			secret := "shared-hmac-secret-xyz"
			switch in.PairingToken {
			case "valid-pairing-token":
			case "short-secret-token":
				secret = strings.Repeat("s", 15)
			case "control-secret-token":
				secret = "\x1fsealed:v1:paired-control-secret"
			default:
				http.Error(w, `{"error":"invalid_token"}`, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sso.SystemPairingResponse{
				SystemID:   "sys_paired_123",
				HMACSecret: secret,
				Status:     "active",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockKySignOn.Close()
	original := http.DefaultTransport
	http.DefaultTransport = mockKySignOn.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = original })
	var plainRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { plainRequests.Add(1) }))
	defer plain.Close()

	router := NewRouter(logging.New(io.Discard, "error", "json"), 1048576, func() bool { return true }, db, cfg)
	send := func(path string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", sess.CSRF)
		req.AddCookie(sessionCookie)
		req.AddCookie(csrfCookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	pairJSON, _ := json.Marshal(map[string]string{"issuerUrl": mockKySignOn.URL, "pairingToken": "valid-pairing-token"})
	settingsJSON, _ := json.Marshal(sso.SSOSettings{Enabled: true, IssuerURL: "https://attacker.example", HMACSecret: strings.Repeat("x", 32)})

	// SSO settings decide who may sign in as whom: an admin cookie alone cannot change them.
	for _, tc := range []struct {
		path string
		body []byte
	}{{"/api/v1/admin/sso/pair", pairJSON}, {"/api/admin/sso/pair", pairJSON}, {"/api/v1/admin/sso", settingsJSON}, {"/api/admin/sso", settingsJSON}} {
		if rec := send(tc.path, tc.body); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_required") {
			t.Fatalf("%s without step-up: %d %s", tc.path, rec.Code, rec.Body.String())
		}
	}
	var audits int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event IN ('admin.sso_update','admin.sso_pair')`).Scan(&audits); err != nil || audits != 0 || sso.NewStore(db, testSSOKey).Load().Enabled {
		t.Fatal("SSO settings changed without step-up", audits, err)
	}
	if rec := send("/api/v1/auth/step-up", []byte(`{"authSecret":"`+strings.Repeat("a", 64)+`"}`)); rec.Code != http.StatusNoContent {
		t.Fatalf("step-up: %d %s", rec.Code, rec.Body.String())
	}

	// A refused or unreachable pairing answers a fixed message: never the remote body or a dial error.
	// Pairing returns the directory secret: plain HTTP is never contacted, a short secret is never stored.
	dead := httptest.NewTLSServer(http.NotFoundHandler())
	dead.Close()
	for _, tc := range []struct{ issuer, token, want string }{
		{mockKySignOn.URL, "bad", "KySignOn refused the pairing (status 400)"},
		{dead.URL, "valid-pairing-token", "KySignOn pairing failed"},
		{plain.URL, "valid-pairing-token", "KySignOn pairing failed"},
		{mockKySignOn.URL, "short-secret-token", "KySignOn sent a directory secret shorter than 16 bytes"},
		{mockKySignOn.URL, "control-secret-token", "KySignOn sent a directory secret containing control characters"},
	} {
		body, _ := json.Marshal(map[string]string{"issuerUrl": tc.issuer, "pairingToken": tc.token})
		rec := send("/api/v1/admin/sso/pair", body)
		var e ErrorBody
		if rec.Code != http.StatusBadRequest || json.Unmarshal(rec.Body.Bytes(), &e) != nil || e.Error.Message != tc.want || strings.Contains(rec.Body.String(), "invalid_token") || strings.Contains(rec.Body.String(), "127.0.0.1") {
			t.Fatalf("pairing with %s: %d %s", tc.token, rec.Code, rec.Body.String())
		}
	}
	if plainRequests.Load() != 0 || sso.NewStore(db, testSSOKey).Load().Enabled {
		t.Fatal("pairing contacted plain HTTP or stored a refused secret")
	}

	rec := send("/api/v1/admin/sso/pair", pairJSON)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "shared-hmac-secret-xyz") {
		t.Fatalf("admin sso pair: %d %s", rec.Code, rec.Body.String())
	}
	var pairRes map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&pairRes)
	if pairRes["success"] != true || pairRes["systemId"] != "sys_paired_123" {
		t.Fatalf("unexpected pair result: %+v", pairRes)
	}

	// Secrets are write-only: no admin response carries one, on any alias; GET says only whether each is set.
	get := func(want map[string]any) {
		t.Helper()
		for _, path := range []string{"/api/v1/admin/sso", "/api/admin/sso"} {
			req := httptest.NewRequest("GET", path, nil)
			req.AddCookie(sessionCookie)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			body := rec.Body.String()
			var got map[string]any
			if rec.Code != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil {
				t.Fatalf("GET %s: %d %s", path, rec.Code, body)
			}
			for _, secret := range []string{"shared-hmac-secret-xyz", strings.Repeat("x", 32), strings.Repeat("c", 32), "hmacSecret\"", "clientSecret\""} {
				if strings.Contains(body, secret) {
					t.Fatalf("GET %s echoed a secret (%s): %s", path, secret, body)
				}
			}
			for k, v := range want {
				if got[k] != v {
					t.Fatalf("GET %s %s=%v want %v: %s", path, k, got[k], v, body)
				}
			}
		}
	}
	get(map[string]any{"enabled": true, "issuerUrl": mockKySignOn.URL, "hmacSecretSet": true, "clientSecretSet": false})

	withClient, _ := json.Marshal(sso.SSOSettings{Enabled: true, IssuerURL: "https://issuer.example", ClientID: "kynotes", ClientSecret: strings.Repeat("c", 32), HMACSecret: strings.Repeat("x", 32)})
	if rec := send("/api/v1/admin/sso", withClient); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), strings.Repeat("c", 32)) || strings.Contains(rec.Body.String(), strings.Repeat("x", 32)) {
		t.Fatalf("settings save after step-up: %d %s", rec.Code, rec.Body.String())
	}
	get(map[string]any{"issuerUrl": "https://issuer.example", "hmacSecretSet": true, "clientSecretSet": true})
	// Saving with empty secret fields keeps the stored secrets.
	if rec := send("/api/admin/sso", []byte(`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes"}`)); rec.Code != http.StatusOK {
		t.Fatalf("save without secrets: %d %s", rec.Code, rec.Body.String())
	}
	if kept := sso.NewStore(db, testSSOKey).Load(); kept.ClientSecret != strings.Repeat("c", 32) || kept.HMACSecret != strings.Repeat("x", 32) {
		t.Fatalf("an empty field replaced a secret: %+v", kept)
	}
	// A new directory secret below syncauth's floor is refused and the stored one stays.
	if rec := send("/api/v1/admin/sso", []byte(`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes","hmacSecret":"`+strings.Repeat("s", 15)+`"}`)); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at least 16 bytes") {
		t.Fatalf("short directory secret: %d %s", rec.Code, rec.Body.String())
	}
	if kept := sso.NewStore(db, testSSOKey).Load(); kept.HMACSecret != strings.Repeat("x", 32) {
		t.Fatalf("a refused directory secret replaced the stored one: %+v", kept)
	}
	// Secrets containing control characters (including the internal sealed prefix) are refused.
	for _, body := range []string{
		`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes","clientSecret":"\u001fsealed:v1:forged"}`,
		`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes","clientSecret":"bad\nsecret"}`,
		`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes","hmacSecret":"\u001fsealed:v1:0123456789abcdef"}`,
		`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes","hmacSecret":"directory-secret\u0000with-nul"}`,
	} {
		if rec := send("/api/v1/admin/sso", []byte(body)); rec.Code != http.StatusBadRequest {
			t.Fatalf("control char secret %s: got %d %s, want 400", body, rec.Code, rec.Body.String())
		}
	}
	if kept := sso.NewStore(db, testSSOKey).Load(); kept.ClientSecret != strings.Repeat("c", 32) || kept.HMACSecret != strings.Repeat("x", 32) {
		t.Fatalf("a control-char secret replaced the stored one: %+v", kept)
	}
	// A kept secret never follows the settings to another provider or client; clearing is explicit.
	for _, body := range []string{
		`{"enabled":true,"issuerUrl":"https://other.example","clientId":"kynotes"}`,
		`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"another"}`,
		`{"enabled":true,"issuerUrl":"https://issuer.example","clientId":"kynotes","clientSecret":"new","clearClientSecret":true}`,
	} {
		if rec := send("/api/v1/admin/sso", []byte(body)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body.String())
		}
	}
	if kept := sso.NewStore(db, testSSOKey).Load(); kept.IssuerURL != "https://issuer.example" || kept.ClientSecret != strings.Repeat("c", 32) {
		t.Fatalf("a refused save changed the settings: %+v", kept)
	}
	if rec := send("/api/v1/admin/sso", []byte(`{"enabled":true,"issuerUrl":"https://other.example","clientId":"kynotes","clearClientSecret":true,"clearHmacSecret":true}`)); rec.Code != http.StatusOK {
		t.Fatalf("clear both: %d %s", rec.Code, rec.Body.String())
	}
	get(map[string]any{"issuerUrl": "https://other.example", "hmacSecretSet": false, "clientSecretSet": false})
	var audits2 int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE reason_code LIKE '%xxxx%' OR reason_code LIKE '%cccc%' OR object_id LIKE '%xxxx%' OR object_id LIKE '%cccc%' OR object_id LIKE '%shared-hmac%'`).Scan(&audits2); err != nil || audits2 != 0 {
		t.Fatal("an audit row carries a secret", audits2, err)
	}
}

// postSyncEvent sends a directory sync event to path, signing it when secret is non-empty.
func postSyncEvent(t *testing.T, router http.Handler, path, secret string, payload map[string]any) int {
	t.Helper()
	wire := make(map[string]any, len(payload))
	for key, value := range payload {
		if key != "eventId" && key != "eventType" {
			wire[key] = value
		}
	}
	body, _ := json.Marshal(wire)
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		signSync(t, req, secret, fmt.Sprint(payload["eventId"]), fmt.Sprint(payload["eventType"]), body)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec.Code
}

// The webhook has no session authentication, so the signature is the only control on it.
func TestDirectorySyncRejectsUnsignedEvents(t *testing.T) {
	db, cfg := setupTestDB(t)
	ssoStore := sso.NewStore(db, testSSOKey)
	const secret = "shared-hmac-secret-123"
	_ = ssoStore.Save(sso.SSOSettings{Enabled: true, HMACSecret: secret, IssuerURL: "https://issuer.example"})
	router := NewRouter(logging.New(io.Discard, "error", "json"), 1048576, func() bool { return true }, db, cfg)

	event := directoryPayload("attacker-sub", "mallory", 1, true)
	event["eventId"], event["eventType"] = "ev_x", "user.created"

	// Every alias must reject: omitting the header is the whole attack.
	for _, path := range []string{"/api/v1/sync/events", "/api/sync/events", "/sync/events"} {
		if code := postSyncEvent(t, router, path, "", event); code != http.StatusUnauthorized {
			t.Errorf("unsigned event on %s: got %d, want 401", path, code)
		}
		if code := postSyncEvent(t, router, path, "wrong-secret", event); code != http.StatusUnauthorized {
			t.Errorf("badly signed event on %s: got %d, want 401", path, code)
		}
	}

	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM users WHERE username='mallory'`).Scan(&n)
	if n != 0 {
		t.Fatal("an unsigned sync event created an admin account")
	}

	if code := postSyncEvent(t, router, "/api/v1/sync/events", secret, event); code != http.StatusOK {
		t.Fatalf("correctly signed event: got %d, want 200", code)
	}
	_ = db.QueryRow(`SELECT COUNT(*) FROM users WHERE username='mallory'`).Scan(&n)
	if n != 1 {
		t.Fatal("correctly signed event did not replicate the user")
	}
}

// With no secret configured the endpoint must fail closed, not accept everything.
func TestDirectorySyncFailsClosedWithoutSecret(t *testing.T) {
	db, cfg := setupTestDB(t)
	ssoStore := sso.NewStore(db, testSSOKey)
	_ = ssoStore.Save(sso.SSOSettings{Enabled: true, HMACSecret: ""})
	router := NewRouter(logging.New(io.Discard, "error", "json"), 1048576, func() bool { return true }, db, cfg)

	code := postSyncEvent(t, router, "/api/v1/sync/events", "", map[string]any{
		"eventId": "ev_y", "eventType": "user.created",
		"user": map[string]any{"id": "s", "username": "nobody", "role": "admin"},
	})
	if code != http.StatusUnauthorized {
		t.Errorf("event with no secret configured: got %d, want 401", code)
	}
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM users WHERE username='nobody'`).Scan(&n)
	if n != 0 {
		t.Fatal("sync event was applied with no secret configured")
	}
}

// syncSingleUser writes sso_subject on update, so an unsigned event could rebind an
// existing admin to an attacker-controlled OIDC identity: account takeover, not just
// privilege escalation.
func TestDirectorySyncCannotRebindAdminSSOSubject(t *testing.T) {
	db, cfg := setupTestDB(t)
	createAdminUser(t, db)
	ssoStore := sso.NewStore(db, testSSOKey)
	_ = ssoStore.Save(sso.SSOSettings{Enabled: true, HMACSecret: "shared-hmac-secret-123"})
	router := NewRouter(logging.New(io.Discard, "error", "json"), 1048576, func() bool { return true }, db, cfg)

	code := postSyncEvent(t, router, "/api/v1/sync/events", "", map[string]any{
		"eventId": "ev_z", "eventType": "user.updated",
		"user": map[string]any{"id": "attacker-controlled-sub", "username": "admin", "role": "admin"},
	})
	if code != http.StatusUnauthorized {
		t.Errorf("unsigned rebinding event: got %d, want 401", code)
	}

	var subject string
	_ = db.QueryRow(`SELECT COALESCE(sso_subject,'') FROM users WHERE username='admin'`).Scan(&subject)
	if subject == "attacker-controlled-sub" {
		t.Fatal("an unsigned sync event rebound the admin account to an attacker's SSO identity")
	}
}

func signSync(t *testing.T, req *http.Request, secret, id, kind string, body []byte) {
	t.Helper()
	h, err := syncauth.Sign([]byte(secret), time.Now().UTC(), kind, id, body)
	if err != nil {
		req.Header.Set(syncauth.HeaderSignature, "invalid")
		return
	}
	h.Apply(req)
}
