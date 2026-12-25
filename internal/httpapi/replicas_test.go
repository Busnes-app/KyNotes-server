package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

// replicaDB opens a second pool on db's schema, as another replica does. params are extra
// connection settings, as key/value pairs (for example "lock_timeout", "300ms").
func replicaDB(t *testing.T, db *sql.DB, params ...string) *sql.DB {
	t.Helper()
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	var schema string
	if err := db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	dsn, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := dsn.Query()
	q.Set("search_path", schema)
	for i := 0; i+1 < len(params); i += 2 {
		q.Set(params[i], params[i+1])
	}
	dsn.RawQuery = q.Encode()
	other, err := sql.Open("kynotespg", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	if err := other.Ping(); err != nil {
		t.Fatal(err)
	}
	return other
}

func TestReplicaSSOCallbackCrossesPoolsAndRemainsOneUse(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	f := newLogoutFixture(t)
	db2 := replicaDB(t, f.db)
	other := &logoutFixture{t: t, db: db2, cfg: f.cfg}
	other.restartRouter()
	toMultiMode(t, f.db, "org_staff")
	for _, org := range []string{storage.DefaultOrgID, "org_other"} {
		if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local') ON CONFLICT(id) DO NOTHING`, org); err != nil {
			t.Fatal(err)
		}
	}
	request := func(org string) *http.Request {
		req := f.beginLogin("replica-user", "sid", time.Now())
		state := req.URL.Query().Get("state")
		f.mu.Lock()
		f.proofs[state]["org_id"] = org
		f.mu.Unlock()
		return req
	}
	req := request(storage.DefaultOrgID)
	if res := other.send(req); res.Code != 302 {
		t.Fatalf("cross-replica callback: %d %s", res.Code, res.Body.String())
	}
	if res := f.send(req); res.Code != 400 {
		t.Fatalf("replayed callback: %d %s", res.Code, res.Body.String())
	}
	if res := other.send(request("org_other")); res.Code != 403 || errorCode(t, res.Body.String()) != "org_mismatch" {
		t.Fatalf("wrong-org callback: %d %s", res.Code, res.Body.String())
	}
	// The durable PKCE payload contains no copied client or directory secret.
	settings := f.settings.Load()
	settings.ClientSecret = "environment-client-secret"
	settings.HMACSecret = strings.Repeat("h", 32)
	pending := newSSOTransactions(f.db, config.Defaults())
	if err := pending.add("inspect", "192.0.2.1", ssoTransaction{Settings: settings, Verifier: "verifier", Nonce: "nonce", Expires: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := db2.QueryRow(`SELECT payload FROM replica_logins WHERE state_hash=?`, storage.StateHash("inspect")).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), settings.ClientSecret) || strings.Contains(string(payload), settings.HMACSecret) {
		t.Fatal("environment secrets copied into PKCE state")
	}
	// Nor the client's address or any hash of it: per-address accounting stays in memory.
	if strings.Contains(string(payload), "192.0.2.1") || strings.Contains(string(payload), "iph_") || pending.pending["inspect"].tx.Verifier != "" {
		t.Fatal("client address in PKCE state, or the payload kept in memory in shared mode")
	}
	if _, err := f.db.Exec(`DROP TABLE replica_logins`); err != nil {
		t.Fatal(err)
	}
	if err := pending.add("must-not-fallback", "192.0.2.1", ssoTransaction{Expires: time.Now().Add(time.Minute)}); err == nil || len(pending.pending) != 1 {
		t.Fatal("failed shared state fell back to memory")
	}
}

// Run 21u (20 Dec 2026): sign-ins failed with 503 after 5 s while one connection held the
// install-wide writer gate. Starting a sign-in and spending its state now take no gate; the
// org-scoped provision and mint still wait for it (logout and directory fences). A timeout there
// comes after the state is spent, so it is a terminal "start sign-in again" (cookie cleared,
// no-store, no Retry-After); only a pending-state store failure at the start is a retryable 503.
func TestReplicaSSOSignInWhileInstallWriterHeld(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	f := newLogoutFixture(t)
	other := &logoutFixture{t: t, db: replicaDB(t, f.db, "lock_timeout", "300ms"), cfg: f.cfg}
	other.restartRouter()
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local') ON CONFLICT(id) DO NOTHING`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	// start begins a sign-in on replica r and returns its callback, with the IdP's proof set.
	start := func(r *logoutFixture, subject string) (*http.Request, *httptest.ResponseRecorder) {
		res := r.send(httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil))
		if res.Code != 302 {
			return nil, res
		}
		dest, err := url.Parse(res.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		state := dest.Query().Get("state")
		now := time.Now()
		f.mu.Lock()
		f.proofs[state] = map[string]any{"iss": f.issuer.URL, "aud": "kynotes", "sub": subject, "sid": "sid", "preferred_username": subject, "role": "user", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "nonce": dest.Query().Get("nonce"), "org_id": storage.DefaultOrgID}
		f.mu.Unlock()
		req := httptest.NewRequest("GET", "/api/v1/auth/oidc/callback?code="+state+"&state="+state, nil)
		for _, c := range res.Result().Cookies() {
			req.AddCookie(c)
		}
		return req, res
	}
	// Provision the account first: auto-provisioning is an org write, like the mint.
	if req, res := start(f, "gate-user"); req == nil {
		t.Fatalf("login: %d %s", res.Code, res.Body.String())
	} else if res := f.send(req); res.Code != 302 {
		t.Fatalf("first sign-in: %d %s", res.Code, res.Body.String())
	}

	holder, err := f.db.BeginTx(t.Context(), nil) // the exclusive install writer, held throughout
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	began := time.Now()
	req, res := start(other, "gate-user")
	if req == nil {
		t.Fatalf("sign-in start behind the writer gate: %d %s", res.Code, res.Body.String())
	}
	if elapsed := time.Since(began); elapsed > time.Second {
		t.Fatalf("sign-in start waited %v for the writer gate", elapsed)
	}
	// terminal checks the post-consume answer: start again, never "retry this callback".
	terminal := func(what string, res *httptest.ResponseRecorder, began time.Time) {
		t.Helper()
		cleared := false
		for _, c := range res.Result().Cookies() {
			cleared = cleared || (c.Name == ssoCookieName && c.MaxAge < 0)
		}
		if res.Code != 400 || errorCode(t, res.Body.String()) != "invalid_state" || !cleared ||
			res.Header().Get("Retry-After") != "" || res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s behind the writer gate: %d Retry-After=%q Cache-Control=%q cleared=%v %s", what, res.Code, res.Header().Get("Retry-After"), res.Header().Get("Cache-Control"), cleared, res.Body.String())
		}
		if elapsed := time.Since(began); elapsed > 2*time.Second {
			t.Fatalf("%s refusal took %v", what, elapsed)
		}
	}
	began = time.Now()
	terminal("mint", other.send(req), began)
	newcomer, res := start(other, "gate-newcomer")
	if newcomer == nil {
		t.Fatalf("newcomer start behind the writer gate: %d %s", res.Code, res.Body.String())
	}
	began = time.Now()
	terminal("auto-provision", other.send(newcomer), began)
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	// The states were spent before the org writes; a fresh sign-in completes once the gate is free.
	for _, spent := range []*http.Request{req, newcomer} {
		if res := other.send(spent); res.Code != 400 {
			t.Fatalf("spent state replayed: %d %s", res.Code, res.Body.String())
		}
	}
	req, res = start(other, "gate-user")
	if req == nil {
		t.Fatalf("restart: %d %s", res.Code, res.Body.String())
	}
	if res := f.send(req); res.Code != 302 {
		t.Fatalf("retried sign-in: %d %s", res.Code, res.Body.String())
	}

	// A pending-state store failure is a quick retryable 503 that sets no cookie.
	if _, err := f.db.Exec(`DROP TABLE replica_logins`); err != nil {
		t.Fatal(err)
	}
	res = other.send(httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil))
	if res.Code != 503 || res.Header().Get("Retry-After") != "1" || len(res.Result().Cookies()) != 0 {
		t.Fatalf("store failure: %d Retry-After=%q cookies=%v %s", res.Code, res.Header().Get("Retry-After"), res.Result().Cookies(), res.Body.String())
	}
}

// Pending sign-ins are capped install-wide, not per replica: once two replicas together hold
// storage.LoginStateMax live ones, either refuses a new start (503, Retry-After) and keeps nothing.
func TestReplicaSSOPendingCapIsInstallWide(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	f := newLogoutFixture(t)
	other := &logoutFixture{t: t, db: replicaDB(t, f.db), cfg: f.cfg}
	other.restartRouter()
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO replica_logins(state_hash,payload,expires_at) SELECT 'live-'||n,X'00',floor(extract(epoch FROM clock_timestamp()))::bigint+300 FROM generate_series(1,?) n`, storage.LoginStateMax-1); err != nil {
		t.Fatal(err)
	}
	a, b := newSSOTransactions(f.db, f.cfg), newSSOTransactions(other.db, f.cfg)
	if err := a.add("last-place", "192.0.2.1", ssoTransaction{Expires: time.Now().Add(time.Minute)}); err != nil {
		t.Fatalf("replica A, last place: %v", err)
	}
	if err := b.add("over", "198.51.100.1", ssoTransaction{Expires: time.Now().Add(time.Minute)}); !errors.Is(err, errSSOPendingFull) || len(b.pending) != 0 || len(b.counts) != 0 {
		t.Fatalf("replica B over the install cap: %v, %d kept in memory", err, len(b.pending))
	}
	res := other.send(httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil))
	if res.Code != 503 || res.Header().Get("Retry-After") != "30" || len(res.Result().Cookies()) != 0 {
		t.Fatalf("start over the install cap: %d Retry-After=%q %s", res.Code, res.Header().Get("Retry-After"), res.Body.String())
	}
	if _, ok, err := a.take("last-place"); err != nil || !ok {
		t.Fatalf("take: ok=%v err=%v", ok, err)
	}
	if res := other.send(httptest.NewRequest("GET", "/api/v1/auth/oidc/login", nil)); res.Code != 302 {
		t.Fatalf("start after a place freed: %d %s", res.Code, res.Body.String())
	}
}

// A failed take may already have spent the state, so it is terminal: the callback clears the
// cookie and asks for a fresh sign-in (400 invalid_state, no-store), never a retryable 503.
func TestReplicaSSOTakeFailureIsTerminal(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local') ON CONFLICT(id) DO NOTHING`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	begin := func() *http.Request {
		req := f.beginLogin("take-user", "sid", time.Now())
		f.mu.Lock()
		f.proofs[req.URL.Query().Get("state")]["org_id"] = storage.DefaultOrgID
		f.mu.Unlock()
		return req
	}
	req := begin()
	if _, err := f.db.Exec(`ALTER TABLE replica_logins RENAME TO replica_logins_away`); err != nil {
		t.Fatal(err)
	}
	res := f.send(req)
	cleared := false
	for _, c := range res.Result().Cookies() {
		cleared = cleared || (c.Name == ssoCookieName && c.MaxAge < 0)
	}
	if res.Code != 400 || errorCode(t, res.Body.String()) != "invalid_state" || !cleared ||
		res.Header().Get("Retry-After") != "" || res.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("failed take: %d Retry-After=%q Cache-Control=%q cleared=%v %s", res.Code, res.Header().Get("Retry-After"), res.Header().Get("Cache-Control"), cleared, res.Body.String())
	}
	if _, err := f.db.Exec(`ALTER TABLE replica_logins_away RENAME TO replica_logins`); err != nil {
		t.Fatal(err)
	}
	if res := f.send(begin()); res.Code != 302 {
		t.Fatalf("fresh sign-in after a failed take: %d %s", res.Code, res.Body.String())
	}
}

func TestReplicaPresenceMembershipAndRateLimits(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	p := newPairClient(t, strings.Repeat("p", 32))
	db2 := replicaDB(t, p.db)
	cid := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	outsider := p.addUserInOrg(t, "outsider", "org_other")
	cfg := config.Defaults()
	cfg.RateLimit.LoginPerMinute = 2
	a, b := http.NewServeMux(), http.NewServeMux()
	PushRoutes(a, p.db)
	PushRoutes(b, db2)
	toMultiMode(t, p.db, "org_staff")
	send := func(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		u, _ := url.Parse(p.url)
		for _, cookie := range p.hc.Jar.Cookies(u) {
			req.AddCookie(cookie)
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	if res := send(a, "POST", "/api/v1/presence", `{"containerId":`+quote(cid)+`,"state":"editing"}`); res.Code != 204 {
		t.Fatalf("presence: %d %s", res.Code, res.Body.String())
	}
	res := send(b, "GET", "/api/v1/presence?containerId="+cid, "")
	var got []map[string]string
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &got) != nil || len(got) != 1 || got[0]["userId"] != pairUser {
		t.Fatalf("presence missing on second pool: %d %s", res.Code, res.Body.String())
	}
	if _, err := db2.Exec(`INSERT INTO replica_presence(user_id,container_id,state,expires_at) VALUES(?,?,?,9999999999)`, outsider.id, cid, "editing"); err == nil {
		t.Fatal("cross-org presence accepted")
	}
	if _, err := p.db.Exec(`UPDATE memberships SET revoked_at='gone' WHERE user_id=? AND container_id=?`, pairUser, cid); err != nil {
		t.Fatal(err)
	}
	if res := send(b, "GET", "/api/v1/presence?containerId="+cid, ""); res.Code != 404 {
		t.Fatalf("removed member sees presence: %d", res.Code)
	}
	// Two fresh middleware instances cannot each spend a private sign-in burst.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	ra, rb := rateLimitMiddleware(cfg, p.db, handler), rateLimitMiddleware(cfg, db2, handler)
	for i, h := range []http.Handler{ra, rb, ra} {
		res := send(h, "POST", "/api/v1/auth/login-params", `{}`)
		want := 204
		if i == 2 {
			want = 429
		}
		if res.Code != want {
			t.Fatalf("shared rate request %d: %d %s", i, res.Code, res.Body.String())
		}
	}
}

func TestReplicaReminderClaimExcludesOtherWorkerAndProtectsReschedule(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	p, _, sender := reminderServer(t)
	db2 := replicaDB(t, p.db)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	var hits atomic.Int32
	ps := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.WriteHeader(201)
	}))
	defer ps.Close()
	sender.Client = webpush.NewClient(ps.Client().Transport)
	sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.URL+"/") }
	addSubscription(t, p.db, p.id, "wps_claim", ps.URL+"/push")
	now := time.Now().UTC().Truncate(time.Second)
	id := strings.Repeat("c", 26)
	addReminder(t, p.db, p.id, id, now)
	toMultiMode(t, p.db, "org_staff")
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- sender.Fire(ctx, p.db, now) }()
	select {
	case <-entered:
	case <-ctx.Done():
		close(release)
		t.Fatal("reminder never sent")
	}
	if err := sender.Fire(ctx, db2, now); err != nil {
		close(release)
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		close(release)
		t.Fatalf("duplicate reminder: %d", hits.Load())
	}
	// The scheduling UPDATE clears the old claim; old completion must keep the new due time.
	if _, err := db2.Exec(`UPDATE reminders SET at=? WHERE id=?`, now.Add(time.Hour).Format(time.RFC3339), id); err != nil {
		close(release)
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if count(t, p.db, `SELECT count(*) FROM reminders WHERE id=? AND claim_token='' AND claimed_until=0`, id) != 1 {
		t.Fatal("old worker deleted rescheduled reminder")
	}
}

func TestReplicaReadinessPingsAndDrainsWithoutChangingLiveness(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	p := newPairClient(t, strings.Repeat("p", 32))
	db2 := replicaDB(t, p.db)
	var draining atomic.Bool
	h := NewRouter(logging.New(io.Discard, "info", "json"), config.Defaults().Server.MaxRequestBytes, func() bool { return !draining.Load() }, db2, config.Defaults())
	probe := func(path string) int {
		res := httptest.NewRecorder()
		h.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
		return res.Code
	}
	if probe("/readyz") != 200 {
		t.Fatal("healthy replica not ready")
	}
	draining.Store(true)
	if probe("/readyz") != 503 || probe("/livez") != 200 {
		t.Fatal("drain did not immediately remove readiness only")
	}
	draining.Store(false)
	db2.Close()
	time.Sleep(1100 * time.Millisecond) // expire the documented one-second ping cache
	if probe("/readyz") != 503 || probe("/livez") != 200 {
		t.Fatal("database loss did not remove readiness only")
	}
}

// A hosted server says when no replica has read KyIdentity's organisations for five minutes, stays
// ready meanwhile, and takes the word back with the next complete read. A server without the org list
// (self-hosted) never says it, however old the stamp in its database.
func TestReadyzSaysWhenNoReplicaReadsTheOrgList(t *testing.T) {
	grace := orgFeedGrace
	t.Cleanup(func() { orgFeedGrace = grace })
	p := newPairClient(t, strings.Repeat("p", 32))
	exec := func(q string, args ...any) error { _, err := p.db.Exec(q, args...); return err }
	poll := orgsync.New(p.db, func(_ context.Context, since int64) ([]suitedir.Org, int64, error) { return nil, since, nil })
	replica := func(wait time.Duration, extra ...any) func(when, body string) {
		db := p.db
		if storage.OnPostgresTest() {
			db = replicaDB(t, p.db)
		}
		orgFeedGrace = wait
		h := NewRouter(logging.New(io.Discard, "info", "json"), config.Defaults().Server.MaxRequestBytes, func() bool { return true }, append(extra, db, config.Defaults())...)
		return func(when, body string) {
			t.Helper()
			res := httptest.NewRecorder()
			h.ServeHTTP(res, httptest.NewRequest("GET", "/readyz", nil))
			if got := strings.TrimSpace(res.Body.String()); res.Code != 200 || got != body {
				t.Errorf("%s: %d %s, want 200 %s", when, res.Code, got, body)
			}
		}
	}
	const well, failing = `{"status":"ready"}`, `{"status":"ready","tenancy_sync":"failing"}`
	if !storage.OnPostgresTest() {
		setFeedAge(t, exec, storage.OrgFeedMaxAge)
		replica(0, poll)("SQLite, even with an org list", well)
		t.Skip("the rest needs PostgreSQL: a server on SQLite is always self-hosted")
	}
	one, other, started, alone := replica(0, poll), replica(0, poll), replica(time.Hour, poll), replica(0)
	each := func(when, body string) {
		t.Helper()
		one(when+", one replica", body)
		other(when+", the other replica", body)
		started(when+", just started", well)
		alone(when+", no org list", well)
		time.Sleep(1100 * time.Millisecond) // expire the documented one-second cache
	}
	setFeedAge(t, exec, storage.OrgFeedLateAfter-30*time.Second)
	each("some polls missed", well)
	setFeedAge(t, exec, storage.OrgFeedLateAfter+30*time.Second)
	each("late", failing)
	if err := poll.Poll(t.Context()); err != nil { // any one replica's read counts for all
		t.Fatal(err)
	}
	each("recovered", well)
	// Nobody can rely on the org list while a restore's replay still runs, however fresh the last read.
	if err := exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'pending','t')`, storage.RestoreReplayKey); err != nil {
		t.Fatal(err)
	}
	each("a restore's replay still runs", failing)
	if err := exec(`DELETE FROM server_settings WHERE key=?`, storage.RestoreReplayKey); err != nil {
		t.Fatal(err)
	}
	each("the replay is done", well)
	if err := exec(`DELETE FROM server_settings WHERE key=?`, storage.OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
	each("never read", failing)
}

// The shared directory is a test fixture for the blob seam, not a hosted-volume backend.
// Both HTTP routers have independent pools and limiter state; PostgreSQL serializes retries.
func TestReplicaUploadAlternatesPoolsAndSerializesDuplicateChunks(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	db2 := replicaDB(t, u.db)
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.Limits.ChunkBytes = 4
	cfg.Limits.AttachmentMaxBytes = 100
	cfg.Limits.UserQuotaBytes = 1000000
	srv := httptest.NewServer(NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, db2, u.blobs, cfg))
	defer srv.Close()
	second := *u
	second.url, second.db = srv.URL, db2
	id := u.upload(t, 8, []byte("abcdefgh"))
	toMultiMode(t, u.db, "org_staff")
	type answer struct {
		code int
		body string
	}
	answers := make(chan answer, 2)
	var wg sync.WaitGroup
	for _, client := range []*uploadClient{u, &second} {
		wg.Add(1)
		go func(client *uploadClient) {
			defer wg.Done()
			res := client.chunk(t, id, 0, "abcd")
			body, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil {
				t.Error(err)
			}
			answers <- answer{res.StatusCode, string(body)}
		}(client)
	}
	wg.Wait()
	close(answers)
	for answer := range answers {
		if answer.code != 200 {
			t.Fatalf("duplicate chunk: %d %s", answer.code, answer.body)
		}
	}
	var received, next int
	if err := u.db.QueryRow(`SELECT received_bytes,next_chunk FROM upload_sessions WHERE id=?`, id).Scan(&received, &next); err != nil || received != 4 || next != 1 {
		t.Fatalf("chunk counted twice: %d %d %v", received, next, err)
	}
	if res := second.chunk(t, id, 1, "efgh"); res.StatusCode != 200 {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		t.Fatalf("second replica chunk: %d %s", res.StatusCode, body)
	} else {
		res.Body.Close()
	}
	res := second.do(t, http.MethodPost, "/api/v1/uploads/"+id+"/finalize", []byte(`{"metadataCiphertext":"","keyGeneration":`+strconv.FormatInt(u.generation, 10)+`}`), true)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("finalize after alternating replicas: %d %s", res.StatusCode, body)
	}
	var digest string
	if err := u.db.QueryRow(`SELECT finalized_digest FROM upload_sessions WHERE id=? AND status='finalized'`, id).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	reader, n, err := u.blobs.Open(digest)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	raw, err := io.ReadAll(reader)
	if err != nil || n != 8 || string(raw) != "abcdefgh" {
		t.Fatalf("shared upload changed bytes: %q %d %v", raw, n, err)
	}
}
