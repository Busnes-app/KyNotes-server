package httpapi

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

// A stolen admin cookie must not mint local credentials: creating a user or
// resetting a password would otherwise let the thief log in as a local user
// and take the weaker password step-up branch.
func TestCredentialRoutesRequireStepUp(t *testing.T) {
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	AdminRoutes(mux, db, sso.NewStore(db, testSSOKey), cfg)

	adminID, _ := createAdminUser(t, db) // secret is 64 x "a"
	rec := httptest.NewRecorder()
	s, err := auth.MintSession(db, rec, adminID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", s.CSRF)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}
	create := `{"username":"mallory","authSecret":"` + strings.Repeat("c", 64) + `","loginSalt":"salt","iterations":600000,"accountKind":"admin"}`
	reset := `{"newAuthSecret":"` + strings.Repeat("d", 64) + `","newLoginSalt":"salt","iterations":600000}`

	if rr := do("POST", "/api/v1/admin/users", create); rr.Code != 403 || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("create without step-up: %d %s", rr.Code, rr.Body)
	}
	if rr := do("POST", "/api/v1/admin/users/"+adminID+"/password", reset); rr.Code != 403 || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("reset without step-up: %d %s", rr.Code, rr.Body)
	}
	other, _ := ids.Mint("usr")
	if _, err := db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,status,created_at,updated_at) VALUES(?,'bob','x','salt',600000,'user','active','','')`, other); err != nil {
		t.Fatal(err)
	}
	patch := `{"role":"user","status":"disabled","quotaBytes":0}`
	if rr := do("PATCH", "/api/v1/admin/users/"+other, patch); rr.Code != 403 || !strings.Contains(rr.Body.String(), "step_up_required") {
		t.Fatalf("patch without step-up: %d %s", rr.Code, rr.Body)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id=? AND status='active'`, other).Scan(&n); err != nil || n != 1 {
		t.Fatalf("user changed without step-up: %v %d", err, n)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE username='mallory'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("user created without step-up: %v %d", err, n)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event IN ('admin.user.create','admin.user.password_reset')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("refused credential change audited as done: %v %d", err, n)
	}

	if rr := do("POST", "/api/v1/auth/step-up", `{"authSecret":"`+strings.Repeat("a", 64)+`"}`); rr.Code != 204 {
		t.Fatalf("step-up: %d %s", rr.Code, rr.Body)
	}
	if rr := do("POST", "/api/v1/admin/users", create); rr.Code != 200 {
		t.Fatalf("create after step-up: %d %s", rr.Code, rr.Body)
	}
	var victim, kind string
	var known int
	if err := db.QueryRow(`SELECT id,password_admin_known,account_kind FROM users WHERE username='mallory'`).Scan(&victim, &known, &kind); err != nil || known != 1 || kind != "admin" {
		t.Fatalf("admin-created user not flagged or not an admin account: %d %q %v", known, kind, err)
	}
	if rr := do("POST", "/api/v1/admin/users/"+victim+"/password", reset); rr.Code != 204 {
		t.Fatalf("reset after step-up: %d %s", rr.Code, rr.Body)
	}
	if rr := do("PATCH", "/api/v1/admin/users/"+other, patch); rr.Code != 204 {
		t.Fatalf("patch after step-up: %d %s", rr.Code, rr.Body)
	}
}

// An administrator disabled while their request body is still arriving cannot finish it: a slow
// self-update must not re-enable them (hostile-review pass 4).
func TestAdminDisabledMidRequestCannotReenableThemselves(t *testing.T) {
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	AdminRoutes(mux, db, sso.NewStore(db, testSSOKey), cfg)
	adminID, _ := createAdminUser(t, db)
	rec := httptest.NewRecorder()
	s, err := auth.MintSession(db, rec, adminID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET stepup_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339), s.ID); err != nil {
		t.Fatal(err)
	}
	body, sending := io.Pipe()
	req := httptest.NewRequest("PATCH", "/api/v1/admin/users/"+adminID, body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.CSRF)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { mux.ServeHTTP(rr, req); close(done) }()
	if _, err := sending.Write([]byte(`{"role":"admin",`)); err != nil {
		t.Fatal(err)
	}
	// Another administrator disables this one meanwhile.
	if _, err := db.Exec(`UPDATE users SET status='disabled' WHERE id=?`, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE sessions SET revoked_at='now' WHERE user_id=?`, adminID); err != nil {
		t.Fatal(err)
	}
	_, _ = sending.Write([]byte(`"status":"active","quotaBytes":0}`))
	sending.Close()
	<-done
	var status string
	if err := db.QueryRow(`SELECT status FROM users WHERE id=?`, adminID).Scan(&status); err != nil || status != "disabled" || rr.Code < 400 {
		t.Fatalf("disabled administrator finished a self-update: %d %s, status %q %v", rr.Code, rr.Body, status, err)
	}
}
