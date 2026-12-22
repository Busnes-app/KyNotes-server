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

// Request admission waits are sized from the measured service time of the cheap reads that
// arrive in bursts (session, notebook list): about 40 ms of server time per request on a
// loaded replica (mean; median 24 ms, p90 82 ms). A burst of 150 reads on 7 slots drains in
// about 0.9 s at the mean and 1.8 s at p90, so databaseAdmissionWait lets it finish instead
// of answering 503. It is also the whole budget a request may spend waiting in admission, far
// below the server write timeout and the shutdown grace, so a real overload still answers 503
// with Retry-After quickly. The long wait is only for credentials this replica verified
// recently; anonymous and unverified callers, body intake, blob transfers and probes wait at
// most intakeAdmissionWait per queue, as before.
const (
	databaseAdmissionWait     = 2 * time.Second
	admissionServiceTime      = 40 * time.Millisecond
	intakeAdmissionWait       = 650 * time.Millisecond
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
	wait            time.Duration
	// parked, when set, is the replica-wide cap on waiting requests shared by every queue.
	parked chan struct{}
}

func newDatabaseAdmission(n int) databaseAdmission {
	return newDatabaseAdmissionWithWait(n, n, intakeAdmissionWait)
}

func newDatabaseAdmissionWithWait(active, waiting int, wait time.Duration) databaseAdmission {
	return databaseAdmission{active: make(chan struct{}, active), waiting: make(chan struct{}, max(1, waiting)), wait: wait}
}

// errAdmissionBudget marks a wait cut short by the request's admission budget: the request
// still takes a free slot, it just cannot wait for one.
var errAdmissionBudget = errors.New("admission wait budget spent")

// admissionBudget is the one wait budget for a request's whole admission: every queue it waits
// in, before or after reading its body or calling another service, draws from it.
type admissionBudget struct{ left time.Duration }

// start bounds the waits that follow by the budget left; stop charges the time since start.
func (b *admissionBudget) start(ctx context.Context) (context.Context, func()) {
	began := time.Now()
	c, cancel := context.WithTimeoutCause(ctx, max(b.left, 0), errAdmissionBudget)
	return c, sync.OnceFunc(func() { cancel(); b.left -= time.Since(began) })
}

// verifiedCredentials remembers, as hashes (auth.CredentialKey), the credentials this replica
// verified within verifiedCredentialTTL. It is bounded: when full of live entries, new
// credentials wait in the short queue until some expire. A restart starts it empty.
type verifiedCredentials struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

const (
	verifiedCredentialTTL  = 10 * time.Minute
	maxVerifiedCredentials = 16384
)

func (v *verifiedCredentials) has(key string) bool {
	if key == "" {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	until, ok := v.seen[key]
	return ok && time.Now().Before(until)
}

func (v *verifiedCredentials) add(key string) {
	if key == "" {
		return
	}
	now := time.Now()
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, ok := v.seen[key]; !ok && len(v.seen) >= maxVerifiedCredentials {
		for k, until := range v.seen {
			if !now.Before(until) {
				delete(v.seen, k)
			}
		}
		if len(v.seen) >= maxVerifiedCredentials {
			return
		}
	}
	v.seen[key] = now.Add(verifiedCredentialTTL)
}

// onAdmissionWait is an optional test hook invoked when a request enters the admission wait queue.
var onAdmissionWait atomic.Pointer[func()]

func (a databaseAdmission) admitWithWait(ctx context.Context) (admitted, waited bool) {
	if ctx.Err() != nil && !errors.Is(context.Cause(ctx), errAdmissionBudget) {
		return false, false
	}
	select {
	case a.active <- struct{}{}:
		return true, false
	default:
	}
	if a.parked != nil {
		select {
		case a.parked <- struct{}{}:
			defer func() { <-a.parked }()
		default:
			return false, true
		}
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
	wait, cancel := context.WithTimeout(ctx, a.wait)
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
	return min(max(n*4, minAPIWaiters), 256), min(n*2, 128), min(max(n*2, minPerUserWaiters), 64)
}

// maxRequestWaiters bounds all waiting requests of a replica, in every lane and queue together,
// whatever the slot count: a waiter is one parked goroutine on a connection net/http already
// holds, a few KiB each.
const maxRequestWaiters = 1024

// requestQueueSize is how many requests n slots can serve within databaseAdmissionWait at
// the measured service time (50 per slot). A longer queue would only answer 503 later; a
// shorter one refuses requests that would have been served in time.
func requestQueueSize(n int) int {
	return min(n*int(databaseAdmissionWait/admissionServiceTime), maxRequestWaiters)
}

// perUserAdmissionCap keeps every single account strictly below the replica's total slots.
func perUserAdmissionCap(slots int) int {
	return max(1, slots/2)
}

type userAdmissionPool struct {
	mu     sync.Mutex
	cap    int
	wait   int
	delay  time.Duration
	parked chan struct{}
	users  map[string]*userSlot
}

type userSlot struct {
	lane databaseAdmission
	refs int
}

func newUserAdmissionPool(cap, wait int, delay time.Duration) *userAdmissionPool {
	return &userAdmissionPool{cap: cap, wait: wait, delay: delay, users: make(map[string]*userSlot)}
}

func (p *userAdmissionPool) acquire(userID string) *userSlot {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.users[userID]
	if s == nil {
		s = &userSlot{lane: databaseAdmission{
			active:  make(chan struct{}, p.cap),
			waiting: make(chan struct{}, p.wait),
			wait:    p.delay,
			parked:  p.parked,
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
	budget              *admissionBudget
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
	ctx, stop := a.wait(r.Context())
	releaseUserBody, ok := a.userBodies.admit(ctx, userID)
	if !ok {
		stop()
		writeAdmissionBusy(w, r)
		return nil, false
	}
	ok = a.bodies.admit(ctx)
	stop()
	if !ok {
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

// wait bounds a later wait by what is left of the request's admission budget.
func (a *requestAdmission) wait(ctx context.Context) (context.Context, func()) {
	if a.budget == nil {
		return ctx, func() {}
	}
	return a.budget.start(ctx)
}

// reacquire waits, bounded like any admission, for the user and API slots release gave up.
func (a *requestAdmission) reacquire(ctx context.Context) bool {
	ctx, stop := a.wait(ctx)
	defer stop()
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

type blobTransferLimiterKey struct{}

// blobTransferLimiter bounds concurrent blob downloads (and therefore active scratch temp copies
// created by Objects.Open) per authenticated user and across the replica, independently of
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
		global:  newDatabaseAdmissionWithWait(total, total, intakeAdmissionWait),
		perUser: newUserAdmissionPool(maxPerUserBlobTransfers, maxPerUserBlobTransfers, intakeAdmissionWait),
	}
}

func withBlobTransferLimiter(limiter *blobTransferLimiter, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), blobTransferLimiterKey{}, limiter)))
	})
}

// acquireBlobTransfer releases database admission slots and, for replica object-store backends
// (*requestObjects, where Objects.Open stages a temporary scratch copy on disk), acquires a
// separate bounded per-user and replica-wide transfer permit held through response completion
// (after f.Close removes the scratch copy). Local-volume backends read immutable files directly
// without staging scratch copies, so they only yield database admission and apply no transfer cap.
func acquireBlobTransfer(w http.ResponseWriter, r *http.Request, backend blobstore.Backend, userID string) (func(), bool) {
	yieldAdmission(r.Context())
	if _, isReplica := backend.(*requestObjects); !isReplica {
		return func() {}, true
	}
	limiter, ok := r.Context().Value(blobTransferLimiterKey{}).(*blobTransferLimiter)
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

func checkAdmissionCaller(db *sql.DB, r *http.Request, admin bool) (userID string, verified bool, nextCtx context.Context) {
	if db == nil {
		return "", false, r.Context()
	}
	now := time.Now().UTC()
	if auth.HasSessionCookie(r) {
		session, ctx, err := auth.CheckSessionWithContext(db, r, now)
		if err == nil {
			if admin {
				role, err := auth.SessionRole(db, session)
				// Never cache pre-body sessions for admin routes; RequireAdmin rechecks after body read.
				return session.UserID, err == nil && role == "admin", r.Context()
			}
			return session.UserID, true, ctx
		}
	}
	if !admin && auth.HasDeviceHeaders(r) {
		if d, ok := auth.CheckDevice(db, r, now); ok {
			return d.UserID, true, r.Context()
		}
	}
	return "", false, r.Context()
}

func limitDatabaseRequests(log *logging.Logger, slots DatabaseRequestSlots, maxControlBytes int64, server config.Server, db *sql.DB, next http.Handler) http.Handler {
	n := int(slots)
	if n < minDatabaseRequestSlots {
		if log != nil {
			log.Warn("database admission slots clamped to minimum", "event", "admission_slots_clamped", "count", minDatabaseRequestSlots, "reason_code", "below_minimum")
		}
		n = minDatabaseRequestSlots
	}
	shortWait, bodySlots, userWait := admissionQueueSizes(n)
	// One cap on every request waiting anywhere below, taken before any lane or queue.
	parked := make(chan struct{}, maxRequestWaiters)
	// Both tiers share the same slots: verified callers wait in the long queue, everyone else
	// in the short one, sized and timed as before bursts were measured.
	api := newDatabaseAdmissionWithWait(n, requestQueueSize(n), databaseAdmissionWait)
	api.parked = parked
	unverified := databaseAdmission{active: api.active, waiting: make(chan struct{}, shortWait), wait: intakeAdmissionWait, parked: parked}
	probe := newDatabaseAdmission(1)
	verifiedBodies := newDatabaseAdmissionWithWait(bodySlots, shortWait, intakeAdmissionWait)
	verifiedBodies.parked = parked
	publicBodies := newDatabaseAdmission(n)
	publicBodies.parked = parked
	perUser := perUserAdmissionCap(n)
	userBodies := newUserAdmissionPool(perUser, userWait, intakeAdmissionWait)
	userAPI := newUserAdmissionPool(perUser, userWait, databaseAdmissionWait)
	userBodies.parked, userAPI.parked = parked, parked
	known := &verifiedCredentials{seen: make(map[string]time.Time)}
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
			budget := &admissionBudget{left: databaseAdmissionWait}
			credential := auth.CredentialKey(r)
			// Only a credential this replica verified recently earns the long queue and its own
			// lane; a made-up or rotated one waits like an anonymous caller.
			tier := unverified
			if known.has(credential) {
				tier = api
			}
			var userID string
			checkedCaller := false
			waitedAfterCheck := false
			reqCtx := r.Context()
			if r.Body != nil && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) && !ciphertextRequest(r) {
				var verified bool
				admin := strings.HasPrefix(canonicalAPIPath(path), "/api/v1/admin/")
				if db != nil && hasAdmissionCredential(r) {
					ctx, stop := budget.start(r.Context())
					ok := tier.admit(ctx)
					stop()
					if !ok {
						writeAdmissionBusy(w, r)
						return
					}
					func() {
						defer tier.release()
						checkedCaller = true
						var sessionCtx context.Context
						userID, verified, sessionCtx = checkAdmissionCaller(db, checkReq, admin)
						if verified && !admin {
							reqCtx = sessionCtx
						}
					}()
				}
				if admin && !verified {
					w.Header().Set("Connection", "close")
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
						ctx, stop := budget.start(r.Context())
						ok := publicBodies.admit(ctx)
						stop()
						if !ok {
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
					known.add(credential)
					ok := func() bool {
						ctx, stop := budget.start(r.Context())
						releaseUser, ok, waitedUserBody := userBodies.admitWithWait(ctx, userID)
						if !ok {
							stop()
							writeAdmissionBusy(w, r)
							return false
						}
						defer releaseUser()
						ok, waitedVerifiedBody := verifiedBodies.admitWithWait(ctx)
						stop()
						if !ok {
							writeAdmissionBusy(w, r)
							return false
						}
						defer verifiedBodies.release()
						if waitedUserBody || waitedVerifiedBody {
							waitedAfterCheck = true
						}
						guard := startBodyDeadline(w, readTimeout, verifiedBodyIdleTimeout, verifiedBodyProgressBytes)
						return bufferControlBody(w, r, maxControlBytes, guard)
					}()
					if !ok {
						return
					}
				}
			}
			var releaseUserAPI func()
			if userID != "" {
				tier = api
				var ok, waitedUser, waitedAPI bool
				ctx, stop := budget.start(r.Context())
				releaseUserAPI, ok, waitedUser = userAPI.admitWithWait(ctx, userID)
				if !ok {
					stop()
					writeAdmissionBusy(w, r)
					return
				}
				ok, waitedAPI = api.admitWithWait(ctx)
				stop()
				if !ok {
					releaseUserAPI()
					writeAdmissionBusy(w, r)
					return
				}
				if waitedUser || waitedAPI {
					waitedAfterCheck = true
				}
			} else {
				// A verified credential's own lane sits in front of the long queue, so one account
				// cannot fill it; the lanes exist only for credentials in the bounded known set.
				releaseCredential := func() {}
				ctx, stop := budget.start(r.Context())
				if tier == api {
					var ok bool
					if releaseCredential, ok = userAPI.admit(ctx, credential); !ok {
						stop()
						writeAdmissionBusy(w, r)
						return
					}
				}
				ok := tier.admit(ctx)
				stop()
				if !ok {
					releaseCredential()
					writeAdmissionBusy(w, r)
					return
				}
				releaseUserAPI = releaseCredential
				if !checkedCaller && db != nil && hasAdmissionCredential(r) {
					if id, ok, sessionCtx := checkAdmissionCaller(db, checkReq, false); ok && id != "" {
						known.add(credential)
						userID = id
						reqCtx = sessionCtx
						releaseUser, admitted := userAPI.tryAdmit(userID)
						if !admitted {
							// Release the slot before waiting on this user's own cap.
							tier.release()
							waitedAfterCheck = true
							ctx, stop := budget.start(r.Context())
							releaseUser, admitted = userAPI.admit(ctx, userID)
							if !admitted {
								stop()
								releaseCredential()
								writeAdmissionBusy(w, r)
								return
							}
							tier = api
							admitted = api.admit(ctx)
							stop()
							if !admitted {
								releaseUser()
								releaseCredential()
								writeAdmissionBusy(w, r)
								return
							}
						}
						releaseUserAPI = func() { releaseUser(); releaseCredential() }
					}
				}
			}
			// Never authorize a mutating request or any request that queued in admission
			// against a pre-admission session snapshot; downstream auth must re-query live
			// revocation and user status.
			if waitedAfterCheck || !isSafeReadMethod(r.Method) {
				reqCtx = auth.WithoutCachedSession(reqCtx)
			}
			if userID != "" {
				tier = api // a verified request retakes its slot from the long queue
			}
			permit := requestAdmission{
				db:          tier,
				bodies:      verifiedBodies,
				userAPI:     userAPI,
				userBodies:  userBodies,
				userID:      userID,
				releaseUser: releaseUserAPI,
				readTimeout: readTimeout,
				budget:      budget,
				held:        true,
			}
			defer permit.release()
			r = r.WithContext(context.WithValue(reqCtx, requestAdmissionKey{}, &permit))
		}
		next.ServeHTTP(w, r)
	})
}
