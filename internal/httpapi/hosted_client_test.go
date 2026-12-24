package httpapi

import (
	"net/http"
	"strings"
	"testing"
)

// The browser's hosted key rules (owner D8) follow the process's KYNOTES_TENANCY as well as the
// recorded mode, so a database writer cannot switch them off by changing tenancy_mode.
func TestSessionReportsHostedFromTheProcessNotOnlyTheDatabase(t *testing.T) {
	everyday, _, _, _ := kindsServer(t)
	ssoSessions(t, everyday.db)
	session := func() string {
		code, body := status(t, everyday.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false))
		if code != http.StatusOK {
			t.Fatalf("session: %d %s", code, body)
		}
		return body
	}
	if strings.Contains(session(), `"tenancy"`) {
		t.Fatal("a single-mode process reports hosted rules")
	}
	// A multi process whose database row says single (a writer's downgrade) still reports multi.
	t.Setenv("KYNOTES_TENANCY", "multi")
	if !strings.Contains(session(), `"tenancy":"multi"`) {
		t.Fatal("a downgraded tenancy row switched the hosted key rules off")
	}
}
