package httpapi

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// The routes that take a password or a recovery code.
var passwordRoutes = map[string]bool{
	"POST /api/v1/auth/login-params": true, "POST /api/auth/login-params": true, "POST /api/v1/auth/login": true, "POST /api/auth/login": true,
	"POST /api/v1/auth/password": true, "POST /api/v1/auth/login-upgrade": true, "POST /api/v1/auth/step-up": true, "POST /api/v1/auth/recover": true,
}

type unreadBody struct{ t *testing.T }

func (b unreadBody) Read([]byte) (int, error) { b.t.Error("the body was read"); return 0, io.EOF }

// N5: in multi mode nobody gets in with a password, a staff administrator neither: every route that takes
// one answers 404 without reading it, signed in or not, and a password sign-in from before is over.
func TestMultiModeRefusesEveryPassword(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	mintClientSession(t, p, pairUser)
	before := *p
	staff := p.addAdminInOrg(t, "staff-admin", storage.DefaultOrgID)
	old := p.addAdminInOrg(t, "staff-old", storage.DefaultOrgID)
	if code, body := status(t, old.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)); code != http.StatusOK {
		t.Fatalf("single mode: %d %s", code, body)
	}
	toMultiMode(t, p.db, storage.DefaultOrgID)
	if _, err := p.db.Exec(`UPDATE sessions SET sso_issuer='',sso_client_id='',sso_subject='' WHERE id IN (?,?)`, old.sessionID, before.sessionID); err != nil {
		t.Fatal(err)
	}
	for who, c := range map[string]*pairClient{"administrator": old.pairClient, "member": &before} {
		if code, body := status(t, c.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)); code != http.StatusUnauthorized {
			t.Errorf("a password session of a(n) %s goes on: %d %s", who, code, body)
		}
	}
	mux := http.NewServeMux()
	AuthRoutes(mux, p.db, config.Defaults())
	served := servedRoutes(t)
	for _, mode := range []string{"recorded", "process"} {
		if mode == "process" { // a database writer can't bring passwords back
			if _, err := p.db.Exec(`UPDATE server_settings SET value='single' WHERE key='tenancy_mode'`); err != nil {
				t.Fatal(err)
			}
			t.Setenv("KYNOTES_TENANCY", "multi")
			if code, _ := status(t, old.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)); code != http.StatusUnauthorized {
				t.Errorf("a password session is back: %d", code)
			}
		}
		for route := range passwordRoutes {
			if !slices.Contains(served, route) {
				t.Errorf("%s is not served", route)
			}
			method, path, _ := strings.Cut(route, " ")
			res := httptest.NewRecorder()
			mux.ServeHTTP(res, httptest.NewRequest(method, path, unreadBody{t}))
			if res.Code != http.StatusNotFound || errorCode(t, res.Body.String()) != "not_found" {
				t.Errorf("%s, %s: %d %s, want 404", mode, route, res.Code, res.Body)
			}
			if code, body := status(t, staff.do(t, method, path, []byte(`{}`), true, false)); code != http.StatusNotFound {
				t.Errorf("%s, %s signed in: %d %s, want 404", mode, route, code, body)
			}
		}
	}
}

// Capsules, pairing, deposits and drills belong to a single-tenant install: a hosted server is backed up
// with its database, and its router has none of these routes.
func TestMultiModeServesNoBackupRoutes(t *testing.T) {
	var routes []string
	for _, route := range servedRoutes(t) {
		if strings.Contains(route, "/admin/backup/") {
			routes = append(routes, route)
		}
	}
	if len(routes) != 9 {
		t.Fatalf("backup routes of a single-tenant server: %v", routes)
	}
	p := newPairClient(t, strings.Repeat("p", 32)) // its router has no backup service, like a replica's
	staff := p.addAdminInOrg(t, "staff-admin", storage.DefaultOrgID)
	toMultiMode(t, p.db, storage.DefaultOrgID)
	for _, route := range routes {
		method, path, _ := strings.Cut(route, " ")
		if code, body := status(t, staff.do(t, method, path, []byte(`{}`), true, false)); code != http.StatusNotFound {
			t.Errorf("%s: %d %s, want 404", route, code, body)
		}
	}
}

// The whole server refuses these routes first in multi mode: everybody hears the same 404, whatever the
// size of the request, how often it comes, or whether a sign-in, a database slot or the database is there.
func TestMultiModeRefusesSingleModeRoutesFirst(t *testing.T) {
	st, err := storage.Open(filepath.Join(t.TempDir(), "kynotes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	routes := []string{"POST /api/v1/setup", "POST /api/v1/admin/sso/pair"}
	for _, route := range servedRoutes(t) {
		if passwordRoutes[route] || strings.Contains(route, "/admin/backup/") {
			routes = append(routes, route)
		}
	}
	if len(routes) != 2+len(passwordRoutes)+9 {
		t.Fatalf("routes: %v", routes)
	}
	cfg := config.Defaults()
	cfg.RateLimit.LoginPerMinute = 1
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, st.DB(), cfg, DatabaseRequestSlots(1))
	ask := func(route string) *httptest.ResponseRecorder {
		method, path, _ := strings.Cut(route, " ")
		req := httptest.NewRequest(method, path, unreadBody{t})
		req.ContentLength = cfg.Server.MaxRequestBytes + 1
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		return res
	}
	if res := ask("POST /api/v1/auth/login"); res.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("single mode: %d %s, want 413", res.Code, res.Body)
	}
	t.Setenv("KYNOTES_TENANCY", "multi")
	st.Close()
	for _, route := range routes {
		for range 3 {
			if res := ask(route); res.Code != http.StatusNotFound || errorCode(t, res.Body.String()) != "not_found" || res.Header().Get("X-Request-ID") == "" {
				t.Fatalf("%s: %d %s, want 404", route, res.Code, res.Body)
			}
		}
	}
	if res := ask("PATCH /api/v1/admin/settings"); res.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a route multi mode serves: %d %s, want 413", res.Code, res.Body)
	}
}

// N5: a hosted install is never set up or configured through KyNotes: first-run setup, the
// admin SSO writes and apply-setup answer 404 in multi mode, before any other check.
func TestMultiModeRefusesSetupAndSSOConfiguration(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	toMultiMode(t, p.db, "org_staff")
	staff := p.addAdminInOrg(t, "staff-admin", "org_staff")
	for _, c := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/setup", ""}, {http.MethodGet, "/api/setup", ""},
		{http.MethodPost, "/api/v1/setup", `{}`}, {http.MethodPost, "/api/setup", `{}`},
		{http.MethodPost, "/api/v1/admin/sso", `{}`}, {http.MethodPost, "/api/admin/sso", `{}`},
		{http.MethodPost, "/api/v1/admin/sso/pair", `{}`}, {http.MethodPost, "/api/admin/sso/pair", `{}`},
	} {
		if code, body := status(t, staff.do(t, c.method, c.path, []byte(c.body), true, false)); code != http.StatusNotFound || errorCode(t, body) != "not_found" {
			t.Errorf("%s %s: %d %s, want 404", c.method, c.path, code, body)
		}
	}
	// Even a stepped-up staff session must get 404 on both v1 and legacy pairing paths without
	// initiating an outbound request to the supplied issuer URL.
	staff.markSteppedUp(t)
	var conns atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	target.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	target.StartTLS()
	defer target.Close()
	pairBody := []byte(`{"issuerUrl":` + quote(target.URL+"/pair") + `,"pairingToken":"token"}`)
	for _, path := range []string{"/api/v1/admin/sso/pair", "/api/admin/sso/pair"} {
		if code, body := status(t, staff.do(t, http.MethodPost, path, pairBody, true, false)); code != http.StatusNotFound || errorCode(t, body) != "not_found" {
			t.Errorf("stepped-up POST %s: %d %s, want 404", path, code, body)
		}
	}
	if n := conns.Load(); n != 0 {
		t.Fatalf("multi mode admin SSO pair contacted target %d times, want 0", n)
	}
	cfg := config.Defaults()
	h := SetupHandler(SetupDeps{DB: p.db, Config: cfg, SSO: sso.NewStore(p.db, testSSOKey), Log: logging.New(io.Discard, "info", "json")})
	res := httptest.NewRecorder()
	h.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/v1/apply-setup", strings.NewReader(`{}`)))
	if res.Code != http.StatusNotFound {
		t.Fatalf("apply-setup: %d %s", res.Code, res.Body.String())
	}
}
