package httpapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/config"
)

// An office signs in through one NAT address: 200 people must each start SSO within the minute,
// while a flood from that address still meets the SSO bucket and password login keeps its own.
func TestSSOStartAdmitsAnOfficeBehindOneAddress(t *testing.T) {
	cfg := config.Defaults()
	cfg.Server.BehindProxy = false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := rateLimitMiddleware(cfg, nil, next)
	call := func(method, path, peer string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	starts := []string{"/auth/oidc/login", "/api/v1/auth/oidc/login", "/api/auth/oidc/login"}
	for user := 0; user < 200; user++ {
		if got := call("POST", "/api/v1/auth/sign-in-route", "203.0.113.7:1").Code; got != 200 {
			t.Fatalf("user %d sign-in route: %d", user, got)
		}
		if got := call("GET", starts[user%len(starts)], "203.0.113.7:1").Code; got != 200 {
			t.Fatalf("user %d SSO start from the office address: %d", user, got)
		}
		// IPv6 offices share one /64: rotating host bits is the same office.
		if got := call("GET", starts[0], fmt.Sprintf("[2001:db8:5:6::%x]:1", user+1)).Code; got != 200 {
			t.Fatalf("user %d SSO start from the office /64: %d", user, got)
		}
	}
	// Past the 300-a-minute ceiling a flood from one address is refused.
	limited := 0
	for i := 200; i < 340; i++ {
		res := call("GET", starts[0], "203.0.113.7:1")
		if res.Code == http.StatusTooManyRequests {
			limited++
			if res.Header().Get("Retry-After") == "" {
				t.Fatal("429 without Retry-After")
			}
		}
	}
	if limited < 30 {
		t.Fatalf("a flood above the SSO ceiling got through: only %d of 140 refused", limited)
	}
	if got := call("GET", starts[0], "[2001:db8:5:6:ffff::1]:1").Code; got != 200 {
		// 200 of the /64's 300 spent: it still has room, and is not the IPv4 office's bucket.
		t.Fatalf("another address shared the flooded bucket: %d", got)
	}
	// Password login keeps login_per_minute (10), separate from SSO, for every address.
	for i := 0; i < cfg.RateLimit.LoginPerMinute; i++ {
		if got := call("POST", "/api/v1/auth/login", "203.0.113.7:1").Code; got != 200 {
			t.Fatalf("password login %d after the SSO flood: %d", i, got)
		}
	}
	if got := call("POST", "/api/v1/auth/login-params", "203.0.113.7:1").Code; got != http.StatusTooManyRequests {
		t.Fatalf("password login past login_per_minute: %d, want 429", got)
	}
}
