package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/logging"
)

func TestDeviceRevokeAuditUsesSanitizedRequestID(t *testing.T) {
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")

	for _, tc := range []struct {
		name       string
		remoteAddr string
		header     string
		wantExact  string
	}{
		{
			name:       "untrusted caller with CRLF is replaced",
			remoteAddr: "192.0.2.10:1234",
			header:     "forged\r\nInjected: evil",
		},
		{
			name:       "trusted proxy strips CRLF",
			remoteAddr: "127.0.0.1:4444",
			header:     "trace-1\r\nInjected: evil",
			wantExact:  "trace-1Injected: evil",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPairClient(t, strings.Repeat("p", 32))
			tok := p.mintToken(t)
			devID, _, code := p.register(t, tok, bytes.Repeat([]byte{7}, 32))
			if code != http.StatusOK || devID == "" {
				t.Fatalf("register=%d id=%q", code, devID)
			}

			mux := http.NewServeMux()
			cfg := config.Defaults()
			cfg.Secrets.PairingSecret = strings.Repeat("p", 32)
			DeviceRoutes(mux, p.db, cfg)
			h := MiddlewareWithProxies(logging.New(io.Discard, "info", "json"), 1<<20, []*net.IPNet{loopback})(mux)

			req := httptest.NewRequest(http.MethodDelete, p.url+"/api/v1/devices/"+devID, nil)
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set("X-Request-Id", tc.header)
			for _, cookie := range p.hc.Jar.Cookies(req.URL) {
				req.AddCookie(cookie)
				if cookie.Name == "csrf_token" {
					req.Header.Set("X-CSRF-Token", cookie.Value)
				}
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("revoke=%d %s", rec.Code, rec.Body.String())
			}

			reply := rec.Header().Get("X-Request-Id")
			var audited string
			if err := p.db.QueryRow(`SELECT request_id FROM audit_events WHERE event='device.revoke' AND actor_device_id=?`, devID).Scan(&audited); err != nil {
				t.Fatalf("query audit_events: %v", err)
			}
			if audited != reply {
				t.Fatalf("audit request_id=%q want reply=%q", audited, reply)
			}
			if strings.ContainsAny(audited, "\r\n") {
				t.Fatalf("audit request_id retained CR/LF: %q", audited)
			}
			if tc.wantExact != "" {
				if audited != tc.wantExact {
					t.Fatalf("audit request_id=%q want %q", audited, tc.wantExact)
				}
			} else {
				if strings.Contains(audited, "forged") || ids.Validate("req", audited) != nil {
					t.Fatalf("untrusted X-Request-Id leaked or was not replaced: %q", audited)
				}
			}
		})
	}
}

func TestSSOStepUpAuditRecordsRoutePatternNotRawPath(t *testing.T) {
	f, cookies := reauthFixture(t)
	const (
		pattern    = "POST /api/v1/test-stepup/{id}/rotate"
		concreteID = "cnt_secret_canary_99"
	)
	f.router.(*http.ServeMux).Handle(pattern, auth.RequireStepUp(f.db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))

	res := reauthAction(f, cookies, "", "/api/v1/test-stepup/"+concreteID+"/rotate", `{"ok":true}`)
	var detail struct {
		Error struct {
			Code      string `json:"code"`
			Challenge string `json:"challenge"`
		} `json:"error"`
	}
	if res.Code != http.StatusForbidden || json.Unmarshal(res.Body.Bytes(), &detail) != nil || detail.Error.Code != "sso_step_up_required" || detail.Error.Challenge == "" {
		t.Fatalf("expected 403 sso_step_up_required, got %d %s", res.Code, res.Body.String())
	}

	var reason string
	if err := f.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='auth.sso_step_up.start' AND object_id=?`, detail.Error.Challenge).Scan(&reason); err != nil {
		t.Fatalf("query audit_events: %v", err)
	}
	if reason != pattern {
		t.Fatalf("reason_code=%q want %q", reason, pattern)
	}
	if strings.Contains(reason, concreteID) {
		t.Fatalf("reason_code leaked raw path parameter: %q", reason)
	}

	// Direct invocation without ServeMux leaves r.Pattern empty; fallback must stay bounded.
	direct := auth.RequireStepUp(f.db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := withCookies(httptest.NewRequest(http.MethodPost, "/raw/unmatched/"+concreteID, strings.NewReader(`{"ok":true}`)), cookies)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	direct.ServeHTTP(rec, req)
	var directDetail struct {
		Error struct {
			Code      string `json:"code"`
			Challenge string `json:"challenge"`
		} `json:"error"`
	}
	if rec.Code != http.StatusForbidden || json.Unmarshal(rec.Body.Bytes(), &directDetail) != nil || directDetail.Error.Code != "sso_step_up_required" || directDetail.Error.Challenge == "" {
		t.Fatalf("direct step-up=%d %s", rec.Code, rec.Body.String())
	}

	var directReason string
	if err := f.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='auth.sso_step_up.start' AND object_id=?`, directDetail.Error.Challenge).Scan(&directReason); err != nil {
		t.Fatalf("query direct audit_events: %v", err)
	}
	if directReason != "scope=admin" {
		t.Fatalf("direct reason_code=%q want scope=admin", directReason)
	}
	if strings.Contains(directReason, concreteID) {
		t.Fatalf("direct reason_code leaked raw path: %q", directReason)
	}
}
