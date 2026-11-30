package httpapi

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"unicode"

	"github.com/Busnes-app/kynotes-server/internal/sso"
)

const browserSSOState = "web-"

func emailDomain(value string) string {
	if len(value) > 254 || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value {
		return ""
	}
	return strings.ToLower(value[strings.LastIndexByte(value, '@')+1:])
}

func ssoEmailDomains(csv string) map[string]bool {
	domains := make(map[string]bool)
	for _, value := range strings.Split(csv, ",") {
		if domain := emailDomain("signin@" + strings.TrimSpace(value)); domain != "" {
			domains[domain] = true
		}
	}
	return domains
}

func signInRoute(store *sso.Store, domains map[string]bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var in struct{ Email string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "Enter an email address")
			return
		}
		domain := emailDomain(strings.TrimSpace(in.Email))
		if domain == "" {
			WriteError(w, r, 400, "invalid_request", "Enter an email address")
			return
		}
		settings := store.Load()
		kind := "password"
		if settings.Enabled && settings.IssuerURL != "" && domains[domain] {
			kind = "sso"
		}
		writeJSON(w, map[string]string{"kind": kind})
	}
}

func validSSOReturnPath(raw string) bool {
	if len(raw) > 2048 || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return false
	}
	target, err := url.Parse(raw)
	return err == nil && target.Host == "" && !target.IsAbs() &&
		!strings.HasPrefix(target.Path, "//") && !strings.Contains(target.Path, "\\") &&
		!strings.ContainsFunc(target.Path, unicode.IsControl)
}

// Only browser sign-in navigations get the retry screen; API callers and step-up retain their errors.
type browserSSOResponse struct {
	http.ResponseWriter
	failed bool
}

func (w *browserSSOResponse) WriteHeader(status int) {
	if status >= 400 {
		w.failed = true
		w.Header().Del("Content-Type")
		w.Header().Set("Location", "/?sso_failed=1")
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
