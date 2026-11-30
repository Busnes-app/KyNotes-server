package httpapi

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// DatabaseRequestSlots enables bounded admission for a budgeted PostgreSQL replica.
type DatabaseRequestSlots int

const databaseAdmissionWait = 250 * time.Millisecond

type databaseAdmission struct {
	active, waiting chan struct{}
}

func newDatabaseAdmission(n int) databaseAdmission {
	return databaseAdmission{make(chan struct{}, n), make(chan struct{}, n)}
}

func (a databaseAdmission) admit(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case a.active <- struct{}{}:
		return true
	default:
	}
	select {
	case a.waiting <- struct{}{}:
		defer func() { <-a.waiting }()
	default:
		return false
	}
	wait, cancel := context.WithTimeout(ctx, databaseAdmissionWait)
	defer cancel()
	select {
	case a.active <- struct{}{}:
		if wait.Err() != nil {
			<-a.active
			return false
		}
		return true
	case <-wait.Done():
		return false
	}
}

func limitDatabaseRequests(slots DatabaseRequestSlots, next http.Handler) http.Handler {
	api, probe := newDatabaseAdmission(int(slots)), newDatabaseAdmission(1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var admission databaseAdmission
		path := r.URL.Path
		switch {
		case path == "/healthz" || path == "/readyz":
			admission = probe
		case strings.HasPrefix(path, "/api/") || path == "/auth/oidc/login" || path == "/auth/oidc/callback":
			admission = api
		default:
			next.ServeHTTP(w, r)
			return
		}
		if !admission.admit(r.Context()) {
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Cache-Control", "no-store")
			WriteError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "database busy; retry shortly")
			return
		}
		defer func() { <-admission.active }()
		next.ServeHTTP(w, r)
	})
}
