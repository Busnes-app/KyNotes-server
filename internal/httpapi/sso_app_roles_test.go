package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/applysetup"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

// seedSSOAdmin creates the administrator account bound to subject at the fixture's issuer, as
// apply-setup or directory sync would, before the subject first signs in. It returns the ID.
func seedSSOAdmin(f *logoutFixture, subject string) string {
	f.t.Helper()
	id, err := ids.Mint("usr")
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,sso_subject,sso_issuer,created_at,updated_at) VALUES(?,?,'unusable','salt',600000,'admin','admin',?,?,'now','now')`, id, subject, subject, f.settings.Load().IssuerURL); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func roleCallback(f *logoutFixture, subject string, roles any, legacy string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := f.beginLogin(subject, "role-session", time.Now().Add(time.Second))
	f.mu.Lock()
	claims := f.proofs[req.URL.Query().Get("state")]
	claims["role"] = legacy
	if roles != nil {
		claims["roles"] = roles
	}
	f.mu.Unlock()
	return f.send(req)
}

func TestSSOAppRolesRequireExplicitTokenAndAccountPermission(t *testing.T) {
	f := newLogoutFixture(t)
	f.router.(*http.ServeMux).Handle("GET /admin-protected", auth.RequireAdmin(f.db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	admin := func(cookies []*http.Cookie) int {
		return f.send(withCookies(httptest.NewRequest("GET", "/admin-protected", nil), cookies)).Code
	}
	provision := func(version int64, roles []any, want int) {
		t.Helper()
		p := directoryPayload("alice", "alice", version, true)
		p["roles"] = roles
		r := sendDirectory(t, f.router, "/sync/events", settings.HMACSecret, "roles-"+time.Now().String(), "user.updated", p)
		if r.Code != want {
			t.Fatalf("provision %d %s", r.Code, r.Body.String())
		}
	}
	if _, err := f.db.Exec(`INSERT INTO users(id,username,role,account_kind,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('fallback','fallback','admin','admin','hash','salt',1,'now','now')`); err != nil {
		t.Fatal(err)
	}
	// An administrator account whose grant directory sync has not given yet.
	if _, err := f.db.Exec(`UPDATE users SET role='user' WHERE id=?`, seedSSOAdmin(f, "alice")); err != nil {
		t.Fatal(err)
	}
	// A legacy global administrator claim never grants product administration, nor signs an administrator account in.
	if legacy := roleCallback(f, "alice", nil, "admin"); legacy.Code != 403 || errorCode(t, legacy.Body.String()) != "admin_role_required" {
		t.Fatalf("legacy role admitted %d", legacy.Code)
	}
	// The token alone is insufficient; provisioning/local account permission must agree.
	tokenOnly := roleCallback(f, "alice", []string{sso.AdminAppRole}, "admin")
	if tokenOnly.Code != 302 || admin(tokenOnly.Result().Cookies()) != 403 {
		t.Fatal("token bypassed account permission")
	}
	provision(1, []any{map[string]any{"value": "admin"}}, 200)
	if res := roleCallback(f, "alice", []string{"admin"}, "admin"); res.Code != 403 || errorCode(t, res.Body.String()) != "admin_role_required" {
		t.Fatalf("administrator login without the app role: %d %s", res.Code, res.Body.String())
	}
	provision(2, []any{map[string]any{"value": sso.AdminAppRole}}, 200)
	if admin(tokenOnly.Result().Cookies()) != 401 {
		t.Fatal("promotion revived old sessions")
	}
	if res := roleCallback(f, "alice", []string{}, "admin"); res.Code != 403 || errorCode(t, res.Body.String()) != "admin_role_required" {
		t.Fatal("account role bypassed token ceiling")
	}
	pastCutoff() // the promotion cut off sign-ins this server began up to its second
	elevated := roleCallback(f, "alice", []string{sso.AdminAppRole}, "user")
	if elevated.Code != 302 || admin(elevated.Result().Cookies()) != 204 {
		t.Fatalf("app role not granted: %d", elevated.Code)
	}
	me := f.send(withCookies(httptest.NewRequest("GET", "/api/v1/auth/session", nil), elevated.Result().Cookies()))
	var session struct {
		User struct{ Role, AccountKind string }
	}
	if me.Code != 200 || json.Unmarshal(me.Body.Bytes(), &session) != nil || session.User.Role != "admin" || session.User.AccountKind != "admin" {
		t.Fatalf("session reported wrong permission: %d %s", me.Code, me.Body.String())
	}
	// A local password session has the same account role and is also revoked on loss.
	var uid string
	if err := f.db.QueryRow(`SELECT id FROM users WHERE username='alice'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	local := httptest.NewRecorder()
	if _, err := auth.MintSession(f.db, local, uid, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if admin(local.Result().Cookies()) != 204 {
		t.Fatal("local account admin denied")
	}
	// An administrator account holds no device credential.
	if res := f.send(withCookies(httptest.NewRequest("POST", "/api/v1/devices/pairing-token", nil), local.Result().Cookies())); res.Code != 403 || errorCode(t, res.Body.String()) != "admin_account" {
		t.Fatalf("local device pairing: %d %s", res.Code, res.Body.String())
	}

	// Failed audit cannot partially demote or consume a role revision.
	refuseTrigger(t, f.db, "fail_role_audit", "BEFORE INSERT", "audit_events", `NEW.event='directory.apply'`, "fixture")
	provision(3, []any{}, 503)
	if admin(elevated.Result().Cookies()) != 204 {
		t.Fatal("failed role mutation changed access")
	}
	dropTrigger(t, f.db, "fail_role_audit", "audit_events")
	pending := f.beginLogin("alice", "old-admin-proof", time.Now().Add(-time.Second))
	f.mu.Lock()
	f.proofs[pending.URL.Query().Get("state")]["roles"] = []string{sso.AdminAppRole}
	f.mu.Unlock()
	provision(3, []any{}, 200)
	if admin(elevated.Result().Cookies()) != 401 || admin(local.Result().Cookies()) != 401 {
		t.Fatal("role removal retained credentials")
	}
	var liveDevices int
	if err := f.db.QueryRow(`SELECT count(*) FROM devices WHERE user_id=? AND revoked_at=''`, uid).Scan(&liveDevices); err != nil || liveDevices != 0 {
		t.Fatalf("role removal retained devices: %d %v", liveDevices, err)
	}

	// A signed old ID token can finish login, but cannot override the newer directory role.
	pastCutoff() // the role removal cut off sign-ins this server began up to its second
	old := roleCallback(f, "alice", []string{sso.AdminAppRole}, "admin")
	if old.Code != 302 || admin(old.Result().Cookies()) != 403 {
		t.Fatal("old roles overrode directory")
	}
	provision(4, []any{map[string]any{"value": sso.AdminAppRole}}, 200)
	if res := f.send(pending); res.Code != 403 {
		t.Fatalf("role regrant revived old callback: %d %s", res.Code, res.Body.String())
	}

	if admin(elevated.Result().Cookies()) != 401 {
		t.Fatal("role regrant revived session")
	}
}

func TestSSOAppRolesIgnoreUnrelatedClaims(t *testing.T) {
	f := newLogoutFixture(t)
	f.router.(*http.ServeMux).Handle("GET /admin-protected", auth.RequireAdmin(f.db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
	seedSSOAdmin(f, "alice")
	many := make([]string, 100)
	many[99] = sso.AdminAppRole
	for _, tc := range []struct {
		roles any
		want  int
	}{
		{[]string{"Finance Team", sso.AdminAppRole}, 204}, {many, 204}, {[]any{map[string]any{"value": sso.AdminAppRole}}, 204},
		{"kynotes.admin", 403}, {[]any{1}, 403}, {[]string{"bad role"}, 403}, {json.RawMessage("null"), 403}, {[]string{"kynotes.admin.extra"}, 403},
	} {
		r := roleCallback(f, "alice", tc.roles, "admin")
		if tc.want == 403 {
			// Without the app role an administrator account does not sign in at all.
			if r.Code != 403 || errorCode(t, r.Body.String()) != "admin_role_required" {
				t.Fatalf("roles %#v login: %d %s", tc.roles, r.Code, r.Body.String())
			}
			continue
		}
		if r.Code != 302 {
			t.Fatalf("roles %#v login: %d %s", tc.roles, r.Code, r.Body.String())
		}
		if got := f.send(withCookies(httptest.NewRequest("GET", "/admin-protected", nil), r.Result().Cookies())).Code; got != tc.want {
			t.Fatalf("roles %#v permission: %d want %d", tc.roles, got, tc.want)
		}
	}
}

func TestDirectoryDeactivationIgnoresRoles(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		roles      any
	}{
		{"missing", "user.updated", nil}, {"unrelated", "user.deleted", []any{map[string]any{"value": "Finance Team"}}}, {"wrong-shape", "user.updated", 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLogoutFixture(t)
			settings := f.settings.Load()
			settings.HMACSecret = strings.Repeat("s", 32)
			if err := f.settings.Save(settings); err != nil {
				t.Fatal(err)
			}
			// An administrator account holds no device; directory revocation of devices is TestDirectoryRevocationsSpareIdentity's.
			seedSSOAdmin(f, "alice")
			if login := roleCallback(f, "alice", []string{sso.AdminAppRole}, ""); login.Code != 302 {
				t.Fatal(login.Code)
			}
			p := directoryPayload("alice", "alice", 1, false)
			delete(p, "roles")
			if tc.roles != nil {
				p["roles"] = tc.roles
			}
			r := sendDirectory(t, f.router, "/sync/events", settings.HMACSecret, "disable", ""+tc.kind, p)
			if r.Code != 200 {
				t.Fatalf("deactivate: %d %s", r.Code, r.Body.String())
			}
			var status string
			var sessions, devices int
			if err := f.db.QueryRow(`SELECT status FROM users WHERE sso_subject='alice'`).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if err := f.db.QueryRow(`SELECT count(*) FROM sessions WHERE revoked_at=''`).Scan(&sessions); err != nil {
				t.Fatal(err)
			}
			if err := f.db.QueryRow(`SELECT count(*) FROM devices WHERE revoked_at=''`).Scan(&devices); err != nil {
				t.Fatal(err)
			}
			if status != "disabled" || sessions != 0 || devices != 0 {
				t.Fatalf("status=%s sessions=%d devices=%d", status, sessions, devices)
			}
		})
	}
}

func TestDirectoryRetainsLastActiveAdminGrant(t *testing.T) {
	f := newLogoutFixture(t)
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	seedSSOAdmin(f, "alice")
	if login := roleCallback(f, "alice", []string{sso.AdminAppRole}, ""); login.Code != 302 {
		t.Fatal(login.Code)
	}
	p := directoryPayload("alice", "alice", 1, true)
	p["roles"] = []any{}
	r := sendDirectory(t, f.router, "/sync/events", settings.HMACSecret, "demote", "user.updated", p)
	if r.Code != 200 {
		t.Fatalf("demote %d %s", r.Code, r.Body.String())
	}
	var admins, sessions int
	var reason string
	if err := f.db.QueryRow(`SELECT count(*) FROM users WHERE status='active' AND role='admin'`).Scan(&admins); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow(`SELECT count(*) FROM sessions WHERE revoked_at=''`).Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if err := f.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='directory.apply'`).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if admins != 1 || sessions != 0 || !strings.Contains(reason, "admin_retained=true") {
		t.Fatalf("admins=%d sessions=%d audit=%s", admins, sessions, reason)
	}
	f.router.(*http.ServeMux).Handle("GET /admin-protected", auth.RequireAdmin(f.db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
	if fresh := roleCallback(f, "alice", []string{}, "admin"); fresh.Code != 403 || errorCode(t, fresh.Body.String()) != "admin_role_required" {
		t.Fatal("retained grant bypassed verified app role")
	}
}

func TestDirectoryAppRoleShapes(t *testing.T) {
	db, cfg := setupTestDB(t)
	store := sso.NewStore(db, testSSOKey)
	secret := strings.Repeat("s", 32)
	if err := store.Save(sso.SSOSettings{HMACSecret: secret, IssuerURL: "https://issuer.example"}); err != nil {
		t.Fatal(err)
	}
	router := http.NewServeMux()
	SSORoutes(router, db, cfg, store)
	many := make([]any, 100)
	many[99] = map[string]any{"value": sso.AdminAppRole}
	for i, tc := range []struct {
		roles any
		want  string
	}{
		{nil, "user"}, {42, "user"}, {[]any{map[string]any{"value": 1}}, "user"},
		{[]any{"Finance Team", map[string]any{"value": sso.AdminAppRole}}, "admin"}, {many, "admin"},
	} {
		subject := fmt.Sprintf("shape-%d", i)
		p := directoryPayload(subject, subject, 1, true)
		delete(p, "roles")
		if tc.roles != nil {
			p["roles"] = tc.roles
		}
		r := sendDirectory(t, router, "/sync/events", secret, subject, "user.updated", p)
		if r.Code != 200 {
			t.Fatalf("roles %#v: %d %s", tc.roles, r.Code, r.Body.String())
		}
		var role string
		if err := db.QueryRow(`SELECT role FROM users WHERE username=?`, subject).Scan(&role); err != nil || role != tc.want {
			t.Fatalf("role=%s want=%s err=%v", role, tc.want, err)
		}
	}
}

// pendingAdminCallback seeds subject as an administrator account without the grant and with
// no directory state, then starts an app-admin login whose proof predates any later promotion.
func pendingAdminCallback(f *logoutFixture, subject string) *http.Request {
	f.t.Helper()
	if _, err := f.db.Exec(`UPDATE users SET role='user' WHERE id=?`, seedSSOAdmin(f, subject)); err != nil {
		f.t.Fatal(err)
	}
	var states int
	if err := f.db.QueryRow(`SELECT count(*) FROM sso_directory_state WHERE subject=?`, subject).Scan(&states); err != nil || states != 0 {
		f.t.Fatalf("fixture has directory state: %d %v", states, err)
	}
	pending := f.beginLogin(subject, "pre-promotion", time.Now().Add(-time.Second))
	f.mu.Lock()
	f.proofs[pending.URL.Query().Get("state")]["roles"] = []string{sso.AdminAppRole}
	f.mu.Unlock()
	return pending
}

func assertPromotionRefusesCallback(f *logoutFixture, pending *http.Request) {
	f.t.Helper()
	if res := f.send(pending); res.Code != 403 {
		f.t.Fatalf("pre-promotion callback admitted: %d %s", res.Code, res.Body.String())
	}
	var n int
	if err := f.db.QueryRow(`SELECT count(*) FROM sessions WHERE sso_sid='pre-promotion'`).Scan(&n); err != nil || n != 0 {
		f.t.Fatalf("pre-promotion session created: %d %v", n, err)
	}
}

func TestSSOAppRolesApplySetupPromotionFencesPendingCallback(t *testing.T) {
	f := newLogoutFixture(t)
	pending := pendingAdminCallback(f, "bob")
	res, _ := applyAdmin(f.db, f.cfg, f.issuer.URL, applysetup.Admin{Issuer: f.issuer.URL, Subject: "bob", Username: "bob"})
	if res.Status != applysetup.Created {
		t.Fatalf("grant: %+v", res)
	}
	assertPromotionRefusesCallback(f, pending)
}

func TestSSOAppRolesDirectoryPromotionFencesPendingCallback(t *testing.T) {
	f := newLogoutFixture(t)
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	pending := pendingAdminCallback(f, "bob")
	p := directoryPayload("bob", "bob", 1, true)
	p["roles"] = []any{map[string]any{"value": sso.AdminAppRole}}
	if r := sendDirectory(t, f.router, "/sync/events", settings.HMACSecret, "promote-bob", "user.updated", p); r.Code != 200 {
		t.Fatalf("promote: %d %s", r.Code, r.Body.String())
	}
	assertPromotionRefusesCallback(f, pending)
}
