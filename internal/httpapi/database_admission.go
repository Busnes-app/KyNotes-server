package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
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

func (a databaseAdmission) release() { <-a.active }

type requestAdmissionKey struct{}

type requestAdmission struct {
	db, bodies databaseAdmission
	held       bool
}

func (a *requestAdmission) release() {
	if a.held {
		a.db.release()
		a.held = false
	}
}

// readStreamedBody runs before the save or chunk handler pins a PostgreSQL lease.
func readStreamedBody(w http.ResponseWriter, r *http.Request, read func() error) (error, bool) {
	a, ok := r.Context().Value(requestAdmissionKey{}).(*requestAdmission)
	if !ok {
		return read(), true
	}
	a.release()
	if !a.bodies.admit(r.Context()) {
		writeAdmissionBusy(w, r)
		return nil, false
	}
	err := func() error {
		defer a.bodies.release()
		return read()
	}()
	if !a.db.admit(r.Context()) {
		writeAdmissionBusy(w, r)
		return nil, false
	}
	a.held = true
	return err, true
}

func writeAdmissionBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	WriteError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "service busy; retry shortly")
}

func limitDatabaseRequests(slots DatabaseRequestSlots, maxControlBytes int64, next http.Handler) http.Handler {
	api, probe, bodies := newDatabaseAdmission(int(slots)), newDatabaseAdmission(1), newDatabaseAdmission(int(slots))
	if maxControlBytes <= 0 {
		maxControlBytes = 16 << 20
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case path == "/healthz" || path == "/readyz":
			if !probe.admit(r.Context()) {
				writeAdmissionBusy(w, r)
				return
			}
			defer probe.release()
		case strings.HasPrefix(path, "/api/") || path == "/auth/oidc/login" || path == "/auth/oidc/callback":
			// Body-free requests bypass the intake gate, even when all body readers are busy.
			if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) && !ciphertextRequest(r) {
				if !bodies.admit(r.Context()) {
					writeAdmissionBusy(w, r)
					return
				}
				defer bodies.release()
				body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxControlBytes))
				if err != nil {
					if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
						WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "payload too large")
					} else {
						WriteError(w, r, http.StatusBadRequest, "invalid_request", "could not read request body")
					}
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
			if !api.admit(r.Context()) {
				writeAdmissionBusy(w, r)
				return
			}
			permit := requestAdmission{db: api, bodies: bodies, held: true}
			defer permit.release()
			r = r.WithContext(context.WithValue(r.Context(), requestAdmissionKey{}, &permit))
		}
		next.ServeHTTP(w, r)
	})
}
