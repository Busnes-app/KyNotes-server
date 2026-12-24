package httpapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func staffClaims(extra map[string]any) map[string]any {
	claims := map[string]any{"org_id": "org_staff", "roles": []string{sso.AdminAppRole}}
	for k, v := range extra {
		claims[k] = v
	}
	return claims
}

func emptyCell(t *testing.T) *logoutFixture {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','local')`); err != nil {
		t.Fatal(err)
	}
	mux := f.router.(*http.ServeMux)
	AdminRoutes(mux, f.db, f.settings, f.cfg)
	ExemptNetworkRoutes(mux, f.db, loadExemptNetworks(f.cfg, f.db, logging.New(io.Discard, "info", "json")))
	return f
}

func (f *logoutFixture) count(query string, args ...any) (n int) {
	f.t.Helper()
	if err := f.db.QueryRow(query, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// The whole way on an empty multi-tenant server: no account exists, a staff administrator signs in with
// KyIdentity, has an administrator account, and confirms the first action with KyIdentity like any other.
func TestAStaffAdministratorStartsOnAnEmptyServer(t *testing.T) {
	f := emptyCell(t)
	if n := f.count(`SELECT count(*) FROM users`); n != 0 {
		t.Fatalf("%d accounts before", n)
	}
	in := f.signInWith("adm_boss", staffClaims(nil))
	if in.Code != http.StatusFound {
		t.Fatalf("first sign-in: %d %s", in.Code, in.Body)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE username='adm_boss' AND role='admin' AND account_kind='admin' AND status='active' AND org_id='org_staff' AND sso_subject='adm_boss' AND sso_issuer=? AND password_admin_known=0 AND recovery_hash=''`, f.issuer.URL); n != 1 {
		t.Fatal("no administrator account bound to issuer and subject")
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event='admin.user.create' AND outcome='success' AND reason_code='kind=admin,source=sso' AND object_id=(SELECT id FROM users) AND container_id='' AND org_id IS NULL`); n != 1 {
		t.Fatal("creation not audited once, with the ID alone")
	}
	cookies := liveCookies(in)
	if res := f.send(withCookies(httptest.NewRequest(http.MethodGet, "/api/v1/admin/orgs", nil), cookies)); res.Code != 200 {
		t.Fatalf("administration: %d %s", res.Code, res.Body)
	}
	// Right after the first sign-in too, an action asks for a fresh confirmation, and once only.
	const path, body = "/api/v1/admin/rate-limit-networks", `{"networks":"192.0.2.0/24"}`
	id, callback := reauthStartWith(f, cookies, "adm_boss", http.MethodPut, path, body, nil, staffClaims(nil))
	if res := reauthRequest(f, cookies, id, http.MethodPut, path, body); res.Code != 403 {
		t.Fatalf("unconfirmed: %d %s", res.Code, res.Body)
	}
	if res := f.send(callback); res.Code != 200 {
		t.Fatalf("confirmation: %d %s", res.Code, res.Body)
	}
	if res := reauthRequest(f, cookies, id, http.MethodPut, path, body); res.Code != 200 {
		t.Fatalf("confirmed: %d %s", res.Code, res.Body)
	}
	if res := reauthRequest(f, cookies, id, http.MethodPut, path, body); res.Code != 403 {
		t.Fatalf("a confirmation used twice: %d %s", res.Code, res.Body)
	}
	const settings, theme = "/api/v1/admin/settings", `{"defaultTheme":"Forest"}`
	id, callback = reauthStartWith(f, cookies, "adm_boss", http.MethodPatch, settings, theme, nil, staffClaims(nil))
	if res := reauthRequest(f, cookies, id, http.MethodPatch, settings, theme); res.Code != 403 {
		t.Fatalf("settings unconfirmed: %d %s", res.Code, res.Body)
	}
	if res := f.send(callback); res.Code != 200 {
		t.Fatalf("confirmation: %d %s", res.Code, res.Body)
	}
	if res := reauthRequest(f, cookies, id, http.MethodPatch, settings, theme); res.Code != 204 {
		t.Fatalf("settings confirmed: %d %s", res.Code, res.Body)
	}
	// The role is taken away in KyIdentity: the next action isn't confirmed, in the session still open.
	id, callback = reauthStartWith(f, cookies, "adm_boss", http.MethodPut, path, body, nil, map[string]any{"org_id": "org_staff"})
	if res := f.send(callback); res.Code != 403 {
		t.Fatalf("confirmation without the role: %d %s", res.Code, res.Body)
	}
	if res := reauthRequest(f, cookies, id, http.MethodPut, path, body); res.Code != 403 {
		t.Fatalf("an action without the role: %d %s", res.Code, res.Body)
	}
	// The next sign-in finds the account; without the role there is none.
	if res := f.signInWith("adm_boss", staffClaims(nil)); res.Code != http.StatusFound {
		t.Fatalf("second sign-in: %d %s", res.Code, res.Body)
	}
	if res := f.signInWith("adm_boss", map[string]any{"org_id": "org_staff"}); res.Code != 403 || errorCode(t, res.Body.String()) != "admin_role_required" {
		t.Fatalf("without the role: %d %s", res.Code, res.Body)
	}
	if n := f.count(`SELECT count(*) FROM users`); n != 1 {
		t.Fatalf("%d accounts after", n)
	}
}

// Who gets no administrator account, and what the sign-in page is told.
func TestWhoGetsNoStaffAccount(t *testing.T) {
	f := emptyCell(t)
	for _, q := range []string{
		`INSERT INTO erased_subjects(subject,org_id,revision) VALUES('adm_erased','org_staff',1)`,
		`INSERT INTO sso_directory_state(issuer,subject,revision,digest,active,event_id,revoked_before) VALUES('` + f.issuer.URL + `','adm_ended',1,'d',0,'e',0)`,
		// Whoever holds the name keeps the account: a customer, and an administrator from before.
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,created_at,updated_at,org_id) VALUES('usr_c','adm_customer','x','x',600000,'user','user','active','t','t','org_a'),('usr_o','adm_old','x','x',600000,'admin','admin','active','t','t','org_staff')`,
	} {
		if _, err := f.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if res := f.signInWith("eve", map[string]any{"org_id": "org_staff"}); res.Code != http.StatusFound { // staff, everyday account
		t.Fatalf("everyday: %d %s", res.Code, res.Body)
	}
	before := f.count(`SELECT count(*) FROM users`)
	for _, c := range []struct{ subject, username, code string }{
		{"adm_erased", "", "account_erased"},
		{"adm_ended", "", "account_disabled"},
		{"adm_1", "adm_customer", "admin_username_taken"},
		{"adm_2", "ADM_Old", "admin_username_taken"},
		{"eve", "", "admin_role_on_everyday_account"},
	} {
		claims := staffClaims(nil)
		if c.username != "" {
			claims["preferred_username"] = c.username
		}
		if res := f.signInWith(c.subject, claims); res.Code != 403 || errorCode(t, res.Body.String()) != c.code {
			t.Errorf("%s: %d %s, want %s", c.subject, res.Code, res.Body, c.code)
		}
		// A browser goes to the sign-in page. It is told what the person can act on, and no more.
		want := "1"
		if strings.HasPrefix(c.code, "admin_") {
			want = c.code
		}
		callback := beginBrowserSSO(t, f, "/")
		state := callback.URL.Query().Get("state")
		req := f.beginLogin(c.subject, "sid-"+c.subject, time.Now())
		f.mu.Lock()
		proof := f.proofs[req.URL.Query().Get("state")]
		proof["nonce"] = f.proofs[state]["nonce"]
		for k, v := range claims {
			proof[k] = v
		}
		f.proofs[state] = proof
		f.mu.Unlock()
		if res := f.send(callback); res.Code != http.StatusSeeOther || res.Header().Get("Location") != "/?sso_failed="+url.QueryEscape(want) {
			t.Errorf("%s in a browser: %d %s", c.subject, res.Code, res.Header().Get("Location"))
		}
	}
	if n := f.count(`SELECT count(*) FROM users`); n != before {
		t.Errorf("accounts %d, before %d", n, before)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE id IN ('usr_c','usr_o') AND sso_subject='' AND sso_issuer=''`); n != 2 {
		t.Error("an account was taken over")
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event='auth.sso_admin_refused' AND outcome='denied' AND reason_code='admin_username_taken' AND object_id IN ('adm_1','adm_2')`); n != 4 {
		t.Errorf("refusals audited: %d", n)
	}
	// The role counts from the staff organisation alone.
	if res := f.signInWith("adm_x", map[string]any{"org_id": "org_a", "roles": []string{sso.AdminAppRole}}); res.Code != http.StatusFound {
		t.Fatalf("customer: %d %s", res.Code, res.Body)
	}
	if n := f.count(`SELECT count(*) FROM users WHERE sso_subject='adm_x' AND account_kind='user' AND role='user' AND org_id='org_a'`); n != 1 {
		t.Error("a customer's token made an administrator")
	}
	// On a single-tenant server nothing changes: such a token makes no account.
	single := newLogoutFixture(t)
	if res := single.signInWith("adm_y", staffClaims(nil)); res.Code != 403 || errorCode(t, res.Body.String()) != "admin_account_not_provisioned" {
		t.Errorf("single mode: %d %s", res.Code, res.Body)
	}
}

func TestTwoFirstStaffSignInsMakeOneAccount(t *testing.T) {
	f := emptyCell(t)
	var wg sync.WaitGroup
	codes := make([]int, 4)
	requests := make([]*http.Request, len(codes))
	for i := range requests {
		requests[i] = f.beginLogin("adm_boss", "sid", time.Now())
		f.mu.Lock()
		for k, v := range staffClaims(nil) {
			f.proofs[requests[i].URL.Query().Get("state")][k] = v
		}
		f.mu.Unlock()
	}
	for i := range requests {
		wg.Go(func() { codes[i] = f.send(requests[i]).Code })
	}
	wg.Wait()
	for _, code := range codes {
		if code != http.StatusFound {
			t.Errorf("sign-ins: %v", codes)
		}
	}
	if n := f.count(`SELECT count(*) FROM users`); n != 1 {
		t.Errorf("%d accounts", n)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event='admin.user.create'`); n != 1 {
		t.Errorf("%d audit rows", n)
	}
}

// An erasure that is stored while the first sign-in waits for the organisation's lock wins: the
// account is looked up again under the lock.
func TestAnErasureDuringTheFirstStaffSignInWins(t *testing.T) {
	f := emptyCell(t)
	req := f.beginLogin("adm_boss", "sid", time.Now())
	f.mu.Lock()
	for k, v := range staffClaims(nil) {
		f.proofs[req.URL.Query().Get("state")][k] = v
	}
	f.mu.Unlock()
	tx, err := f.db.BeginTx(storage.OrgWrite(t.Context(), "org_staff"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO erased_subjects(subject,org_id,revision) VALUES('adm_boss','org_staff',1)`); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.send(req) }()
	select {
	case res := <-done:
		t.Fatalf("answered without the lock: %d %s", res.Code, res.Body)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if res := <-done; res.Code != 403 || errorCode(t, res.Body.String()) != "account_erased" {
		t.Errorf("%d %s", res.Code, res.Body)
	}
	if n := f.count(`SELECT count(*) FROM users`); n != 0 {
		t.Errorf("%d accounts", n)
	}
}

// KyIdentity lists the staff org in the region "local" whatever this database's cell is called. Its
// administrators sign in after that listing as before, and not while the org's status is a stop.
func TestAStaffAdministratorSignsInWhateverTheCellIsCalled(t *testing.T) {
	f := emptyCell(t)
	for _, q := range []string{
		`DELETE FROM server_settings WHERE key='cell:local'`,
		`INSERT INTO server_settings(key,value,updated_at) VALUES('cell:us-east-2','','t')`,
		`UPDATE server_settings SET value='us-east-2' WHERE key='region'`,
		`UPDATE orgs SET home_region='us-east-2'`,
	} {
		if _, err := f.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var listed suitedir.Org
	poll := orgsync.New(f.db, func(context.Context, int64) ([]suitedir.Org, int64, error) {
		return []suitedir.Org{listed}, listed.Revision, nil
	})
	for i, step := range []struct {
		status  string
		enabled bool
		want    int
	}{{"active", true, 302}, {"active", false, 302}, {"suspended", true, 403}, {"active", true, 302}} {
		listed = suitedir.Org{ID: "org_staff", Status: step.status, Revision: int64(i + 1), HomeRegion: "local", Enabled: step.enabled}
		if err := poll.Poll(t.Context()); err != nil {
			t.Fatal(err)
		}
		in := f.signInWith("adm_boss", staffClaims(nil))
		if in.Code != step.want {
			t.Fatalf("step %d, %s: sign-in %d %s", i, step.status, in.Code, in.Body)
		}
		if step.want != http.StatusFound {
			continue
		}
		if res := f.send(withCookies(httptest.NewRequest(http.MethodGet, "/api/v1/admin/orgs", nil), liveCookies(in))); res.Code != 200 {
			t.Fatalf("step %d: administration %d %s", i, res.Code, res.Body)
		}
	}
}
