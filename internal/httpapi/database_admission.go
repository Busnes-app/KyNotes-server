package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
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

const anonymousBodyTimeout = 5 * time.Second

func bufferControlBody(w http.ResponseWriter, r *http.Request, maxBytes int64) bool {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "payload too large")
		} else {
			WriteError(w, r, http.StatusBadRequest, "invalid_request", "could not read request body")
		}
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

func limitDatabaseRequests(slots DatabaseRequestSlots, maxControlBytes int64, server config.Server, db *sql.DB, next http.Handler) http.Handler {
	api, probe := newDatabaseAdmission(int(slots)), newDatabaseAdmission(1)
	verifiedBodies := newDatabaseAdmission(int(slots))
	publicBodies := newDatabaseAdmission(max(2, int(slots)))
	var publicReaders sync.Map
	proxies := parseTrustedProxies(server.TrustedProxies)
	readTimeout, _ := time.ParseDuration(server.ReadTimeout)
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
			if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) && !ciphertextRequest(r) {
				var verified bool
				admin := strings.HasPrefix(canonicalAPIPath(path), "/api/v1/admin/")
				if db != nil && auth.HasSessionCookie(r) {
					if !api.admit(r.Context()) {
						writeAdmissionBusy(w, r)
						return
					}
					func() {
						defer api.release()
						session, err := auth.CheckSession(db, r, time.Now().UTC())
						verified = err == nil
						if admin && verified {
							role, err := auth.SessionRole(db, session)
							verified = err == nil && role == "admin"
						}
					}()
				}
				if admin && !verified {
					auth.WriteAuthError(w, "unauthenticated", "authentication required")
					return
				}
				lane := publicBodies
				if verified {
					lane = verifiedBodies
				}
				if !lane.admit(r.Context()) {
					writeAdmissionBusy(w, r)
					return
				}
				defer lane.release()
				if !verified {
					ip := rateLimitClientIP(r, server.BehindProxy, proxies)
					if _, busy := publicReaders.LoadOrStore(ip, struct{}{}); busy {
						writeAdmissionBusy(w, r)
						return
					}
					ok := func() bool {
						defer publicReaders.Delete(ip)
						if readTimeout == 0 || readTimeout > anonymousBodyTimeout {
							_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(anonymousBodyTimeout))
						}
						return bufferControlBody(w, r, maxControlBytes)
					}()
					if !ok {
						return
					}
				} else if !bufferControlBody(w, r, maxControlBytes) {
					return
				}
			}
			if !api.admit(r.Context()) {
				writeAdmissionBusy(w, r)
				return
			}
			permit := requestAdmission{db: api, bodies: verifiedBodies, held: true}
			defer permit.release()
			r = r.WithContext(context.WithValue(r.Context(), requestAdmissionKey{}, &permit))
		}
		next.ServeHTTP(w, r)
	})
}
