package httpapi

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// An export_only session reaches the export routes and nothing else: every other session route
// answers 403 export_only before its handler runs (spec N11, Export).
func TestExportOnlyAdmitsOnlyTheExportRoutes(t *testing.T) {
	everyday, _, _, _ := kindsServer(t)
	if _, err := everyday.db.Exec(`UPDATE sessions SET export_only=1`); err != nil {
		t.Fatal(err)
	}
	served := map[string]bool{}
	routes := servedRoutes(t)
	// Sign-out ends the session, so it is driven last.
	sort.SliceStable(routes, func(i, j int) bool {
		return !strings.HasSuffix(routes[i], "/logout") && strings.HasSuffix(routes[j], "/logout")
	})
	for _, route := range routes {
		served[route] = true
		if catchAllRoutes[route] || publicRoutes[route] || deviceRoutes[route] {
			continue
		}
		parts := strings.SplitN(route, " ", 2)
		path := pathParam.ReplaceAllString(parts[1], "x")
		var body []byte
		if parts[0] != http.MethodGet && parts[0] != http.MethodHead && parts[0] != http.MethodDelete {
			body = []byte(`{}`)
		}
		code, out := status(t, everyday.do(t, parts[0], path, body, true, false))
		refused := code == http.StatusForbidden && (strings.Contains(out, `"export_only"`) || parts[0] == http.MethodHead) // a HEAD answer has no body
		if auth.ExportRoutes[route] == refused {
			t.Errorf("%s: %d %s (export route: %v)", route, code, out, auth.ExportRoutes[route])
		}
	}
	for route := range auth.ExportRoutes {
		if !served[route] {
			t.Errorf("%s is an export route but not served", route)
		}
	}
}

// An export_only session survives its org's deletion_scheduled state and keeps working on the
// export routes; an ordinary session does not. A suspended org admits neither, unless KyIdentity
// opens it for exports. The session answer names the org's status.
func TestExportOnlySessionSurvives(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	var exporting string
	if err := p.db.QueryRow(`SELECT id FROM sessions WHERE user_id=?`, pairUser).Scan(&exporting); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`UPDATE sessions SET export_only=1 WHERE id=?`, exporting); err != nil {
		t.Fatal(err)
	}
	ordinary := p.secondSession(t)
	toMultiMode(t, p.db, "org_staff")
	if _, err := p.db.Exec(`UPDATE orgs SET status='deletion_scheduled' WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 10; i++ {
		if code, body := status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusOK {
			t.Fatalf("export_only request %d: %d %s", i, code, body)
		}
	}
	// Daybreak DB-H6: the browser's key pass reads the member list and each member's identity
	// before it can open a shared notebook's key, so the export reaches both.
	colleague := mint(t, "usr")
	for _, q := range []string{
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('` + colleague + `','colleague','x','x',100000,'now','now')`,
		`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at) VALUES('dev_colleague','` + colleague + `','pk-colleague','fp-colleague','identity:00','identity','now')`,
		`INSERT INTO containers(id,kind,owner_user_id,key_generation,shared_generation,created_at,updated_at) VALUES('cnt_shared','team','` + colleague + `',1,1,'t','t')`,
		`INSERT INTO memberships(id,container_id,user_id,role,approved,created_at) VALUES('mem_a','cnt_shared','` + colleague + `','owner',1,'t'),('mem_b','cnt_shared','` + pairUser + `','editor',1,'t')`,
	} {
		if _, err := p.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for path, want := range map[string]string{"/api/v1/containers/cnt_shared/members": `"` + colleague + `"`, "/api/v1/users/" + colleague + "/identity": `"pk-colleague"`} {
		if code, body := status(t, p.do(t, http.MethodGet, path, nil, false, false)); code != http.StatusOK || !strings.Contains(body, want) {
			t.Fatalf("export key read %s: %d %s", path, code, body)
		}
	}
	if code, _ := status(t, ordinary.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusForbidden {
		t.Fatalf("an ordinary session in a deletion_scheduled org: %d", code)
	}
	// A restored database exports nothing until its feed replay finishes, since the org may be
	// gone since; the session waits (503) and exports again once the replay ends.
	if _, err := p.db.Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'1','t')`, storage.RestoreReplayKey); err != nil {
		t.Fatal(err)
	}
	if code, _ := status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusServiceUnavailable {
		t.Fatalf("an export_only session during restore replay: %d", code)
	}
	if _, err := p.db.Exec(`DELETE FROM server_settings WHERE key=?`, storage.RestoreReplayKey); err != nil {
		t.Fatal(err)
	}
	if code, _ := status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusOK {
		t.Fatalf("the export_only session after the restore replay: %d", code)
	}
	if _, err := p.db.Exec(`UPDATE orgs SET status='suspended' WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	if code, _ := status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusForbidden {
		t.Fatalf("an export_only session in a suspended org: %d", code)
	}
	if _, err := p.db.Exec(`UPDATE orgs SET revision=7,export_revision=7 WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	if code, _ := status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusOK {
		t.Fatalf("an export_only session in a paused org that may export: %d", code)
	}
	if code, body := status(t, p.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)); code != http.StatusOK || !strings.Contains(body, `"organizationStatus":"suspended"`) {
		t.Fatalf("the session answer of a paused org: %d %s", code, body)
	}
	if code, _ := status(t, ordinary.do(t, http.MethodGet, "/api/v1/containers", nil, false, false)); code != http.StatusForbidden {
		t.Fatalf("an ordinary session in a paused org that may export: %d", code)
	}
}
