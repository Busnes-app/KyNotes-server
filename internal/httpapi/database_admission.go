package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
)

// DatabaseRequestSlots enables bounded admission for a budgeted PostgreSQL replica.
type DatabaseRequestSlots int

// A burst of cheap reads (session, notebook list: about 40 ms of server time each when loaded,
// 82 ms at p90) of about 75 requests per replica needs 68 places behind 7 slots and drains in
// about 0.45 s, 0.9 s at p90: 10 waiters per slot and a 1 s wait absorb it. A flood still gets
// 503 with Retry-After once the queue is full or the wait runs out.
const (
	databaseAdmissionWait     = time.Second
	minDatabaseRequestSlots   = 2
	maxPerUserBlobTransfers   = 4
	defaultBlobTransferSlots  = 64
	maxReplicaBlobTransfers   = 128
	anonymousBodyTimeout      = 5 * time.Second
	verifiedBodyIdleTimeout   = 5 * time.Second
	verifiedBodyProgressBytes = 16 << 10
	streamedBodyIdleTimeout   = 5 * time.Second
	streamedBodyProgressBytes = 64 << 10
)

type databaseAdmission struct {
	active, waiting chan struct{}
}

func newDatabaseAdmission(n int) databaseAdmission {
	return newDatabaseAdmissionWithWait(n, n)
}

func newDatabaseAdmissionWithWait(active, waiting int) databaseAdmission {
	return databaseAdmission{make(chan struct{}, active), make(chan struct{}, max(1, waiting))}
}

// onAdmissionWait is an optional test hook invoked when a request enters the admission wait queue.
var onAdmissionWait atomic.Pointer[func()]

func (a databaseAdmission) admitWithWait(ctx context.Context) (admitted, waited bool) {
	if ctx.Err() != nil {
		return false, false
	}
	select {
	case a.active <- struct{}{}:
		return true, false
	default:
	}
	select {
	case a.waiting <- struct{}{}:
		defer func() { <-a.waiting }()
	default:
		return false, true
	}
	if fn := onAdmissionWait.Load(); fn != nil && *fn != nil {
		(*fn)()
	}
	wait, cancel := context.WithTimeout(ctx, databaseAdmissionWait)
	defer cancel()
	select {
	case a.active <- struct{}{}:
		if wait.Err() != nil {
			<-a.active
			return false, true
		}
		return true, true
	case <-wait.Done():
		return false, true
	}
}

func (a databaseAdmission) admit(ctx context.Context) bool {
	ok, _ := a.admitWithWait(ctx)
	return ok
}

func (a databaseAdmission) release() { <-a.active }

// Wait-queue floors keep small slot budgets (KYNOTES_DB_MAX_OPEN_CONNS 5 leaves 2 request slots)
// from answering 503 to a short burst: below 4 slots the scaled queues would hold only a
// handful of waiters, so a brief slowdown refused requests that would have been admitted
// well within databaseAdmissionWait.
const (
	minAPIWaiters     = 16
	minPerUserWaiters = 8
)

// admissionQueueSizes returns the replica-wide wait queue, the verified body-intake slots and
// each user's own wait queue for n request slots. Every size is bounded; the per-user active
// cap (perUserAdmissionCap) is unchanged, and a user's own queue sits in front of the
// replica-wide one, so one account still occupies at most its cap there.
func admissionQueueSizes(n int) (apiWait, bodySlots, userWait int) {
	return min(max(n*10, minAPIWaiters), 256), min(n*2, 128), min(max(n*2, minPerUserWaiters), 64)
}

// perUserAdmissionCap keeps every single account strictly below the replica's total slots.
func perUserAdmissionCap(slots int) int {
	return max(1, slots/2)
}

type userAdmissionPool struct {
	mu    sync.Mutex
	cap   int
	wait  int
	users map[string]*userSlot
}

type userSlot struct {
	lane databaseAdmission
	refs int
}

func newUserAdmissionPool(cap, wait int) *userAdmissionPool {
	return &userAdmissionPool{cap: cap, wait: wait, users: make(map[string]*userSlot)}
}

func (p *userAdmissionPool) acquire(userID string) *userSlot {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.users[userID]
	if s == nil {
		s = &userSlot{lane: databaseAdmission{
			active:  make(chan struct{}, p.cap),
			waiting: make(chan struct{}, p.wait),
		}}
		p.users[userID] = s
	}
	s.refs++
	return s
}

func (p *userAdmissionPool) drop(userID string, s *userSlot) {
	p.mu.Lock()
	s.refs--
	if s.refs == 0 && p.users[userID] == s {
		delete(p.users, userID)
	}
	p.mu.Unlock()
}

func (p *userAdmissionPool) admitWithWait(ctx context.Context, userID string) (release func(), admitted, waited bool) {
	if p == nil || userID == "" {
		return func() {}, true, false
	}
	s := p.acquire(userID)
	ok, w := s.lane.admitWithWait(ctx)
	if !ok {
		p.drop(userID, s)
		return nil, false, w
	}
	return sync.OnceFunc(func() {
		s.lane.release()
		p.drop(userID, s)
	}), true, w
}

func (p *userAdmissionPool) admit(ctx context.Context, userID string) (func(), bool) {
	rel, ok, _ := p.admitWithWait(ctx, userID)
	return rel, ok
}

func (p *userAdmissionPool) tryAdmit(userID string) (func(), bool) {
	if p == nil || userID == "" {
		return func() {}, true
	}
	s := p.acquire(userID)
	select {
	case s.lane.active <- struct{}{}:
		return sync.OnceFunc(func() {
			s.lane.release()
			p.drop(userID, s)
		}), true
	default:
		p.drop(userID, s)
		return nil, false
	}
}

type requestAdmissionKey struct{}

type requestAdmission struct {
	db, bodies          databaseAdmission
	userAPI, userBodies *userAdmissionPool
	userID              string
	releaseUser         func()
	readTimeout         time.Duration
	held                bool
}

func (a *requestAdmission) release() {
	if a.held {
		a.db.release()
		if a.releaseUser != nil {
			a.releaseUser()
			a.releaseUser = nil
		}
		a.held = false
	}
}

// readStreamedBody runs before the save or chunk handler pins a PostgreSQL lease.
func readStreamedBody(w http.ResponseWriter, r *http.Request, read func(io.Reader) error) (error, bool) {
	a, ok := r.Context().Value(requestAdmissionKey{}).(*requestAdmission)
	if !ok {
		return read(r.Body), true
	}
	userID := a.userID
	if userID == "" {
		if id, ok := auth.CredentialUserID(r); ok {
			userID = id
			a.userID = id
		}
	}
	a.release()
	releaseUserBody, ok := a.userBodies.admit(r.Context(), userID)
	if !ok {
		writeAdmissionBusy(w, r)
		return nil, false
	}
	if !a.bodies.admit(r.Context()) {
		releaseUserBody()
		writeAdmissionBusy(w, r)
		return nil, false
	}
	err := func() error {
		defer releaseUserBody()
		defer a.bodies.release()
		guard := startBodyDeadline(w, a.readTimeout, streamedBodyIdleTimeout, streamedBodyProgressBytes)
		reader := &progressBodyReader{Reader: r.Body, guard: guard}
		err := read(reader)
		if err == nil && reader.sawEOF {
			guard.clear()
		} else if !reader.sawEOF {
			w.Header().Set("Connection", "close")
			guard.abort()
		}
		return err
	}()
	if err != nil && isReadTimeout(err) {
		w.Header().Set("Connection", "close")
		WriteError(w, r, http.StatusRequestTimeout, "request_timeout", "request body timed out")
		return nil, false
	}
	if !a.reacquire(r.Context()) {
		writeAdmissionBusy(w, r)
		return nil, false
	}
	return err, true
}

// reacquire waits, bounded like any admission, for the user and API slots release gave up.
func (a *requestAdmission) reacquire(ctx context.Context) bool {
	releaseUser, ok := a.userAPI.admit(ctx, a.userID)
	if !ok {
		return false
	}
	if !a.db.admit(ctx) {
		releaseUser()
		return false
	}
	a.releaseUser = releaseUser
	a.held = true
	return true
}

// yieldAdmission gives the request's slots back across a call to another service, which
// holds no database connection. The returned func takes them again through the bounded
// queue; false means the server is overloaded and the caller must answer busy.
func yieldAdmission(ctx context.Context) func() bool {
	a, ok := ctx.Value(requestAdmissionKey{}).(*requestAdmission)
	if !ok || !a.held {
		return func() bool { return true }
	}
	a.release()
	return func() bool { return a.reacquire(ctx) }
}

type blobTransferLimiterKey struct{ upload bool }

// blobTransferLimiter bounds concurrent blob downloads (and therefore active scratch temp copies
// created by Objects.Open), or, in one of their own, the storage calls of uploads, per authenticated user and across the replica, independently of
// database admission slots.
type blobTransferLimiter struct {
	global  databaseAdmission
	perUser *userAdmissionPool
}

func newBlobTransferLimiter(slots DatabaseRequestSlots) *blobTransferLimiter {
	total := defaultBlobTransferSlots
	if slots > 0 {
		total = min(max(int(slots)*2, maxPerUserBlobTransfers*4), maxReplicaBlobTransfers)
	}
	return &blobTransferLimiter{
		global:  newDatabaseAdmissionWithWait(total, total),
		perUser: newUserAdmissionPool(maxPerUserBlobTransfers, maxPerUserBlobTransfers),
	}
}

// withBlobTransferLimiter gives uploads a limiter of their own: slow ones never use up the downloads' places.
func withBlobTransferLimiter(slots DatabaseRequestSlots, next http.Handler) http.Handler {
	downloads, uploads := newBlobTransferLimiter(slots), newBlobTransferLimiter(slots)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), blobTransferLimiterKey{}, downloads)
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, blobTransferLimiterKey{upload: true}, uploads)))
	})
}

// acquireBlobTransfer releases database admission slots and, for replica object-store backends
// (*requestObjects, where Objects.Open stages a temporary scratch copy on disk), acquires a
// separate bounded per-user and replica-wide transfer permit held through response completion
// (after f.Close removes the scratch copy). Local-volume backends read immutable files directly
// without staging scratch copies, so they only yield database admission and apply no transfer cap.
func acquireBlobTransfer(w http.ResponseWriter, r *http.Request, backend blobstore.Backend, userID string) (func(), bool) {
	yieldAdmission(r.Context())
	return blobTransferPermit(w, r, backend, userID, false)
}

// acquireUploadTransfer is the same for an upload's storage calls, each of which has a chunk in memory or
// the whole file in scratch. The request has its database slots again afterwards.
func acquireUploadTransfer(w http.ResponseWriter, r *http.Request, backend blobstore.Backend, userID string) (func(), bool) {
	if _, isReplica := backend.(*requestObjects); !isReplica {
		return func() {}, true
	}
	retake := yieldAdmission(r.Context())
	release, ok := blobTransferPermit(w, r, backend, userID, true)
	if ok && !retake() {
		release()
		writeAdmissionBusy(w, r)
		return nil, false
	}
	return release, ok
}

func blobTransferPermit(w http.ResponseWriter, r *http.Request, backend blobstore.Backend, userID string, upload bool) (func(), bool) {
	if _, isReplica := backend.(*requestObjects); !isReplica {
		return func() {}, true
	}
	limiter, ok := r.Context().Value(blobTransferLimiterKey{upload: upload}).(*blobTransferLimiter)
	if !ok || limiter == nil {
		return func() {}, true
	}
	releaseUser, ok := limiter.perUser.admit(r.Context(), userID)
	if !ok {
		writeAdmissionBusy(w, r)
		return nil, false
	}
	if !limiter.global.admit(r.Context()) {
		releaseUser()
		writeAdmissionBusy(w, r)
		return nil, false
	}
	return sync.OnceFunc(func() {
		limiter.global.release()
		releaseUser()
	}), true
}

func writeAdmissionBusy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		// Prevent net/http from draining up to 256 KiB of a slow unread body before flushing 503.
		w.Header().Set("Connection", "close")
	}
	WriteError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", "service busy; retry shortly")
}

// bodyDeadlineGuard enforces a short idle/no-progress read deadline (never exceeding server
// ReadTimeout) and clears it once the body is read so net/http's post-EOF background probe
// cannot cancel r.Context() while the handler runs.
type bodyDeadlineGuard struct {
	ctrl          *http.ResponseController
	idle          time.Duration
	ceiling       time.Time
	progressBytes int64
	sinceExtend   int64
	active        bool
}

func startBodyDeadline(w http.ResponseWriter, readTimeout, idle time.Duration, progressBytes int64) *bodyDeadlineGuard {
	now := time.Now()
	g := &bodyDeadlineGuard{
		ctrl:          http.NewResponseController(w),
		idle:          idle,
		progressBytes: progressBytes,
	}
	if readTimeout > 0 {
		g.ceiling = now.Add(readTimeout)
	}
	if readTimeout == 0 || readTimeout > idle {
		g.set(now.Add(idle))
	}
	return g
}

func (g *bodyDeadlineGuard) set(deadline time.Time) {
	if !g.ceiling.IsZero() && deadline.After(g.ceiling) {
		deadline = g.ceiling
	}
	if g.ctrl.SetReadDeadline(deadline) == nil {
		g.active = true
	}
}

func (g *bodyDeadlineGuard) onRead(n int) {
	if !g.active || g.progressBytes <= 0 || n <= 0 {
		return
	}
	g.sinceExtend += int64(n)
	if g.sinceExtend >= g.progressBytes {
		g.sinceExtend = 0
		g.set(time.Now().Add(g.idle))
	}
}

func (g *bodyDeadlineGuard) clear() {
	if g.active {
		_ = g.ctrl.SetReadDeadline(time.Time{})
		g.active = false
	}
}

// abort expires the connection read deadline immediately when unread body bytes remain so
// net/http's post-handler r.Body.Close drain terminates without waiting on a stalled peer.
func (g *bodyDeadlineGuard) abort() {
	_ = g.ctrl.SetReadDeadline(time.Now())
	g.active = false
}

type progressBodyReader struct {
	io.Reader
	guard  *bodyDeadlineGuard
	sawEOF bool
}

func (r *progressBodyReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && r.guard != nil {
		r.guard.onRead(n)
	}
	if errors.Is(err, io.EOF) {
		r.sawEOF = true
	}
	return n, err
}

func isReadTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	ne, ok := errors.AsType[net.Error](err)
	return ok && ne.Timeout()
}

func bufferControlBody(w http.ResponseWriter, r *http.Request, maxBytes int64, guard *bodyDeadlineGuard) bool {
	reader := &progressBodyReader{Reader: http.MaxBytesReader(w, r.Body, maxBytes), guard: guard}
	body, err := io.ReadAll(reader)
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			w.Header().Set("Connection", "close")
			WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "payload too large")
		} else if isReadTimeout(err) {
			w.Header().Set("Connection", "close")
			WriteError(w, r, http.StatusRequestTimeout, "request_timeout", "request body timed out")
		} else {
			w.Header().Set("Connection", "close")
			WriteError(w, r, http.StatusBadRequest, "invalid_request", "could not read request body")
		}
		return false
	}
	if guard != nil {
		if reader.sawEOF {
			guard.clear()
		} else {
			w.Header().Set("Connection", "close")
			guard.abort()
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return true
}

func hasAdmissionCredential(r *http.Request) bool {
	return auth.HasSessionCookie(r) || auth.HasDeviceHeaders(r)
}

// isSafeReadMethod reports whether method is a read-only HTTP method that may reuse a fresh
// pre-admission session check when the request did not wait in admission.
func isSafeReadMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

// checkAdmissionCaller verifies the caller for intake priority. failure is why an admin caller's
// session or role could not be read, nil when it was read and found signed out or no administrator.
// large says that a route with a higher body limit (controlBodyLimit) lets this caller in.
func checkAdmissionCaller(db *sql.DB, r *http.Request, admin bool) (userID string, verified, large bool, nextCtx context.Context, failure error) {
	if db == nil {
		return "", false, false, r.Context(), nil
	}
	now := time.Now().UTC()
	// As on its route (auth.RequireEither), a request with a live device credential is the device's.
	if !admin && auth.HasDeviceHeaders(r) {
		if d, ok := auth.CheckDevice(db, r, now); ok {
			return d.UserID, true, d.Native && strings.HasSuffix(r.URL.Path, "/key-rotations"), r.Context(), nil
		}
	}
	if auth.HasSessionCookie(r) {
		session, ctx, err := auth.CheckSessionWithContext(db, r, now)
		if err == nil {
			if admin {
				role, err := auth.SessionRole(db, session)
				// Never cache pre-body sessions for admin routes; RequireAdmin rechecks after body read.
				if errors.Is(err, sql.ErrNoRows) {
					err = nil
				}
				return session.UserID, err == nil && role == "admin", false, r.Context(), err
			}
			return session.UserID, true, auth.MayWriteContent(r, session), ctx, nil
		}
		if admin && !auth.SignedOut(err) {
			return "", false, false, r.Context(), err
		}
	}
	return "", false, false, r.Context(), nil
}

func limitDatabaseRequests(log *logging.Logger, slots DatabaseRequestSlots, maxControlBytes int64, server config.Server, db *sql.DB, next http.Handler) http.Handler {
	n := int(slots)
	if n < minDatabaseRequestSlots {
		if log != nil {
			log.Warn("database admission slots clamped to minimum", "event", "admission_slots_clamped", "count", minDatabaseRequestSlots, "reason_code", "below_minimum")
		}
		n = minDatabaseRequestSlots
	}
	apiWait, bodySlots, userWait := admissionQueueSizes(n)
	api, probe := newDatabaseAdmissionWithWait(n, apiWait), newDatabaseAdmission(1)
	verifiedBodies := newDatabaseAdmissionWithWait(bodySlots, apiWait)
	// A body over the usual limit stays in memory until its request ends: four at once, one per account, and
	// never more than half of the places for bodies.
	largeBodies, largeUser := newDatabaseAdmissionWithWait(min(4, bodySlots/2), apiWait), newUserAdmissionPool(1, userWait)
	publicBodies := newDatabaseAdmission(n)
	perUser := perUserAdmissionCap(n)
	userBodies := newUserAdmissionPool(perUser, userWait)
	userAPI := newUserAdmissionPool(perUser, userWait)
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
		case strings.HasPrefix(path, "/api/") || path == "/auth/oidc/login" || path == "/auth/oidc/callback" || path == nativeCallbackPath:
			ip := rateLimitClientIP(r, server.BehindProxy, proxies)
			checkReq := r.WithContext(auth.WithClientIP(r.Context(), ip))
			var userID string
			checkedCaller := false
			waitedAfterCheck := false
			reqCtx := r.Context()
			if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) && !ciphertextRequest(r) {
				var verified, large bool
				var failure error
				admin := strings.HasPrefix(canonicalAPIPath(path), "/api/v1/admin/")
				if db != nil && hasAdmissionCredential(r) {
					if !api.admit(r.Context()) {
						writeAdmissionBusy(w, r)
						return
					}
					func() {
						defer api.release()
						checkedCaller = true
						var sessionCtx context.Context
						userID, verified, large, sessionCtx, failure = checkAdmissionCaller(db, checkReq, admin)
						if verified && !admin {
							reqCtx = sessionCtx
						}
					}()
				}
				if admin && !verified {
					w.Header().Set("Connection", "close")
					if failure != nil {
						auth.SessionFailure(w, failure)
						return
					}
					auth.WriteAuthError(w, "unauthenticated", "authentication required")
					return
				}
				if !verified {
					if _, busy := publicReaders.LoadOrStore(ip, struct{}{}); busy {
						writeAdmissionBusy(w, r)
						return
					}
					ok := func() bool {
						defer publicReaders.Delete(ip)
						if !publicBodies.admit(r.Context()) {
							writeAdmissionBusy(w, r)
							return false
						}
						defer publicBodies.release()
						guard := startBodyDeadline(w, readTimeout, anonymousBodyTimeout, 0)
						return bufferControlBody(w, r, maxControlBytes, guard)
					}()
					if !ok {
						return
					}
				} else {
					limit := maxControlBytes
					if large {
						limit = controlBodyLimit(r, maxControlBytes)
					}
					if limit > maxControlBytes && (r.ContentLength < 0 || r.ContentLength > maxControlBytes) {
						releaseLarge, ok, waitedUser := largeUser.admitWithWait(r.Context(), userID)
						if !ok {
							writeAdmissionBusy(w, r)
							return
						}
						defer releaseLarge()
						ok, waited := largeBodies.admitWithWait(r.Context())
						if !ok {
							writeAdmissionBusy(w, r)
							return
						}
						defer largeBodies.release()
						waitedAfterCheck = waitedUser || waited
					}
					ok := func() bool {
						releaseUser, ok, waitedUserBody := userBodies.admitWithWait(r.Context(), userID)
						if !ok {
							writeAdmissionBusy(w, r)
							return false
						}
						defer releaseUser()
						ok, waitedVerifiedBody := verifiedBodies.admitWithWait(r.Context())
						if !ok {
							writeAdmissionBusy(w, r)
							return false
						}
						defer verifiedBodies.release()
						if waitedUserBody || waitedVerifiedBody {
							waitedAfterCheck = true
						}
						guard := startBodyDeadline(w, readTimeout, verifiedBodyIdleTimeout, verifiedBodyProgressBytes)
						return bufferControlBody(w, r, limit, guard)
					}()
					if !ok {
						return
					}
				}
			}
			var releaseUserAPI func()
			if userID != "" {
				var ok, waitedUser, waitedAPI bool
				releaseUserAPI, ok, waitedUser = userAPI.admitWithWait(r.Context(), userID)
				if !ok {
					writeAdmissionBusy(w, r)
					return
				}
				ok, waitedAPI = api.admitWithWait(r.Context())
				if !ok {
					releaseUserAPI()
					writeAdmissionBusy(w, r)
					return
				}
				if waitedUser || waitedAPI {
					waitedAfterCheck = true
				}
			} else {
				if !api.admit(r.Context()) {
					writeAdmissionBusy(w, r)
					return
				}
				if !checkedCaller && db != nil && hasAdmissionCredential(r) {
					if id, ok, _, sessionCtx, _ := checkAdmissionCaller(db, checkReq, false); ok && id != "" {
						userID = id
						reqCtx = sessionCtx
						var admitted bool
						releaseUserAPI, admitted = userAPI.tryAdmit(userID)
						if !admitted {
							// Release the global API slot before waiting on this user's own cap.
							api.release()
							waitedAfterCheck = true
							releaseUserAPI, admitted = userAPI.admit(r.Context(), userID)
							if !admitted {
								writeAdmissionBusy(w, r)
								return
							}
							if !api.admit(r.Context()) {
								releaseUserAPI()
								writeAdmissionBusy(w, r)
								return
							}
						}
					}
				}
			}
			// Never authorize a mutating request or any request that queued in admission
			// against a pre-admission session snapshot; downstream auth must re-query live
			// revocation and user status.
			if waitedAfterCheck || !isSafeReadMethod(r.Method) {
				reqCtx = auth.WithoutCachedSession(reqCtx)
			}
			permit := requestAdmission{
				db:          api,
				bodies:      verifiedBodies,
				userAPI:     userAPI,
				userBodies:  userBodies,
				userID:      userID,
				releaseUser: releaseUserAPI,
				readTimeout: readTimeout,
				held:        true,
			}
			defer permit.release()
			r = r.WithContext(context.WithValue(reqCtx, requestAdmissionKey{}, &permit))
		}
		next.ServeHTTP(w, r)
	})
}
