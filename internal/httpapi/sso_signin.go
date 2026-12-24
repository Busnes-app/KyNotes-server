package httpapi

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/ssoroute"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

const browserSSOState = "web-"
const ssoLoopCookie = "__Host-kynotes-sso-loop"

func ssoLoopKey(secret string) []byte {
	if len(secret) < 32 {
		return nil
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("kynotes/sso-loop/v1"))
	return mac.Sum(nil)
}

func writeSSOLoopCookie(w http.ResponseWriter, marker string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: ssoLoopCookie, Value: marker, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}

type signInDomains struct {
	override string
	mu       sync.Mutex
	settings sso.SSOSettings
	until    time.Time
	domains  []string
}

func (d *signInDomains) load(ctx context.Context, settings sso.SSOSettings) []string {
	if !settings.Enabled || settings.IssuerURL == "" {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.settings == settings && time.Now().Before(d.until) {
		return d.domains
	}
	var domains []string
	if d.override != "" {
		domains = strings.Split(d.override, ",")
	} else {
		// A disconnected browser must not cache a canceled lookup for every other browser.
		lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		domains = settings.SuiteEmailDomains(lookup)
	}
	var valid []string
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if ssoroute.Decide("route-check@"+domain, []string{domain}) == ssoroute.SSO {
			valid = append(valid, domain)
		}
	}
	d.settings, d.until, d.domains = settings, time.Now().Add(time.Minute), valid
	return valid
}

func signInRoute(store *sso.Store, domains *signInDomains) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var in struct{ Email string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "Enter an email address")
			return
		}
		kind := "password"
		if ssoroute.Decide(strings.TrimSpace(in.Email), domains.load(r.Context(), store.Load())) == ssoroute.SSO {
			kind = "sso"
		}
		writeJSON(w, map[string]string{"kind": kind})
	}
}

// Only browser sign-in navigations get the retry screen; API callers and step-up retain their errors.
type browserSSOResponse struct {
	http.ResponseWriter
	failed bool
	reason string // for the sign-in page: "1", or a code it explains (refuseSignIn)
}

// refuseSignIn answers 403 code; a browser's page load goes to the sign-in page, which explains the codes
// of ssoKindMessages: only somebody with the administrator role, or an administrator without it, gets one.
func refuseSignIn(w http.ResponseWriter, r *http.Request, code, message string) {
	if browser, ok := w.(*browserSSOResponse); ok && ssoKindMessages[code] != "" {
		browser.reason = code
	}
	WriteError(w, r, http.StatusForbidden, code, message)
}

func (w *browserSSOResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *browserSSOResponse) WriteHeader(status int) {
	if status >= 400 {
		w.failed = true
		w.Header().Del("Content-Type")
		w.Header().Set("Location", "/?sso_failed="+cmp.Or(w.reason, "1"))
		status = http.StatusSeeOther
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *browserSSOResponse) Write(p []byte) (int, error) {
	if w.failed {
		return len(p), nil
	}
	return w.ResponseWriter.Write(p)
}
