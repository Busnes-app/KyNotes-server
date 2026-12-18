package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// countingDriver wraps an existing database/sql/driver to count exact SQL queries matching a substring.
type countingDriver struct {
	base    driver.Driver
	match   string
	counter *atomic.Int64
}

func (d *countingDriver) Open(name string) (driver.Conn, error) {
	c, err := d.base.Open(name)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: c, match: d.match, counter: d.counter}, nil
}

type countingConn struct {
	driver.Conn
	match   string
	counter *atomic.Int64
}

func (c *countingConn) count(q string) {
	if strings.Contains(q, c.match) {
		c.counter.Add(1)
	}
}

func (c *countingConn) Prepare(q string) (driver.Stmt, error) {
	c.count(q)
	return c.Conn.Prepare(q)
}

func (c *countingConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	c.count(q)
	if pc, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return pc.PrepareContext(ctx, q)
	}
	return c.Conn.Prepare(q)
}

func (c *countingConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	c.count(q)
	if qc, ok := c.Conn.(driver.QueryerContext); ok {
		return qc.QueryContext(ctx, q, args)
	}
	return nil, driver.ErrSkip
}

func (c *countingConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if ec, ok := c.Conn.(driver.ExecerContext); ok {
		return ec.ExecContext(ctx, q, args)
	}
	return nil, driver.ErrSkip
}

var (
	countingDriverOnce sync.Once
	sessionQueryCount  atomic.Int64
)

func openCountingSQLiteDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	storage.SkipOnPostgres(t, "uses SQLite driver wrapper to count exact session queries")
	path := filepath.Join(t.TempDir(), "counting.sqlite")
	st, err := storage.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	baseDriver := st.DB().Driver()
	st.Close()

	countingDriverOnce.Do(func() {
		sql.Register("kynotes_counting_sqlite", &countingDriver{
			base:    baseDriver,
			match:   "FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=",
			counter: &sessionQueryCount,
		})
	})
	db, err := sql.Open("kynotes_counting_sqlite", fmt.Sprintf("file:%s?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, path
}

func TestSingleSessionLookupPerHTTPRequest(t *testing.T) {
	db, _ := openCountingSQLiteDB(t)
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,created_at,updated_at) VALUES('usr_one','one','h','s',1,'user','user',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,created_at,updated_at) VALUES('usr_adm','adm','h','s',1,'admin','admin',?,?)`, now, now); err != nil {
		t.Fatal(err)
	}
	cid, _ := ids.Mint("cnt")
	oid, _ := ids.Mint("obj")
	if _, err := db.Exec(`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at) VALUES(?,'workbook','usr_one',?,?)`, cid, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('mem_1',?,'usr_one','owner',?)`, cid, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO objects(id,container_id,kind,change_seq,created_at,updated_at) VALUES(?,?,'note',1,?,?)`, oid, cid, now, now); err != nil {
		t.Fatal(err)
	}

	mintCookies := func(userID string) ([]*http.Cookie, string) {
		rec := httptest.NewRecorder()
		s, err := auth.MintSession(db, rec, userID, true, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return rec.Result().Cookies(), s.CSRF
	}
	userCookies, userCSRF := mintCookies("usr_one")
	adminCookies, adminCSRF := mintCookies("usr_adm")

	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	blobs, err := blobstore.New(filepath.Join(cfg.DataDir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, db, blobs, cfg, DatabaseRequestSlots(4))

	do := func(method, path, body string, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, rdr)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		sessionQueryCount.Store(0)
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1) Bodyless GET through admission + rateLimit + RequireSession => exactly 1 session query.
	if rec := do(http.MethodGet, "/api/v1/containers", "", userCookies, ""); rec.Code != 200 {
		t.Fatalf("GET containers: %d %s", rec.Code, rec.Body)
	}
	if got := sessionQueryCount.Load(); got != 1 {
		t.Fatalf("GET /api/v1/containers executed %d session lookups, want 1", got)
	}

	// 2) Mutating control POST (/presence): pre-body intake + fresh post-admission RequireSession => 2 queries
	//    (mutating routes never authorize from a pre-admission snapshot).
	if rec := do(http.MethodPost, "/api/v1/presence", `{"containerId":"`+cid+`","state":"editing"}`, userCookies, userCSRF); rec.Code != http.StatusNoContent {
		t.Fatalf("POST presence: %d %s", rec.Code, rec.Body)
	}
	if got := sessionQueryCount.Load(); got != 2 {
		t.Fatalf("POST /api/v1/presence executed %d session lookups, want 2", got)
	}

	// 3) Rate-limited mutating POST (/uploads): pre-body intake + one shared post-admission lookup
	//    across rateLimit and RequireSession => 2 queries (down from 3).
	rec := do(http.MethodPost, "/api/v1/containers/"+cid+"/uploads", `{"declaredBytes":10,"kind":"attachment"}`, userCookies, userCSRF)
	if rec.Code != 200 && rec.Code != 409 {
		t.Fatalf("POST uploads: %d %s", rec.Code, rec.Body)
	}
	if got := sessionQueryCount.Load(); got != 2 {
		t.Fatalf("POST /uploads executed %d session lookups, want 2", got)
	}

	// 4) Rate-limited mutating POST (/comments) => 2 queries (pre-body intake + shared post-admission lookup).
	rec = do(http.MethodPost, "/api/v1/objects/"+oid+"/comments", `{"bodyCiphertext":"`+base64.StdEncoding.EncodeToString([]byte("hi"))+`","keyGeneration":1}`, userCookies, userCSRF)
	if rec.Code != 200 && rec.Code != 409 {
		t.Fatalf("POST comments unexpected status: %d %s", rec.Code, rec.Body)
	}
	if got := sessionQueryCount.Load(); got != 2 {
		t.Fatalf("POST /comments executed %d session lookups, want 2", got)
	}

	// 5) Admin route must STILL re-check the DB after body read (security invariant: last-byte auth).
	if rec := do(http.MethodGet, "/api/v1/admin/users", "", adminCookies, adminCSRF); rec.Code != 200 {
		t.Fatalf("GET admin/users: %d %s", rec.Code, rec.Body)
	}
	if got := sessionQueryCount.Load(); got < 2 {
		t.Fatalf("RequireAdmin must re-query session after body read, got %d lookups", got)
	}
}

type blockingOpenBackend struct {
	blobstore.Backend
	entered chan struct{}
	release chan struct{}
}

func (b *blockingOpenBackend) Open(digest string) (io.ReadSeekCloser, int64, error) {
	b.entered <- struct{}{}
	<-b.release
	return b.Backend.Open(digest)
}

func TestBlobReadYieldsDatabaseAdmission(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Now().UTC().Format(time.RFC3339)
	cookie, _ := mintAdmissionUser(t, s, "usr_blob_yield", "blobyield")
	otherCookie, _ := mintAdmissionUser(t, s, "usr_blob_other", "blobother")

	dir := t.TempDir()
	realBlobs, err := blobstore.New(filepath.Join(dir, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := realBlobs.NewTemp("seed")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("ciphertext-payload")
	if _, err := tmp.Write(payload); err != nil {
		t.Fatal(err)
	}
	digest, size, err := tmp.Finalize("")
	if err != nil {
		t.Fatal(err)
	}

	cid, _ := ids.Mint("cnt")
	oid, _ := ids.Mint("obj")
	cfl, _ := ids.Mint("cfl")
	att, _ := ids.Mint("att")
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at) VALUES(?,'workbook','usr_blob_yield',?,?)`, []any{cid, now, now}},
		{`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('mem_y',?,'usr_blob_yield','owner',?)`, []any{cid, now}},
		{`INSERT INTO blobs(digest,size_bytes,created_at) VALUES(?,?,?)`, []any{digest, size, now}},
		{`INSERT INTO objects(id,container_id,kind,current_version,change_seq,created_at,updated_at) VALUES(?,?,'note',1,1,?,?)`, []any{oid, cid, now, now}},
		{`INSERT INTO object_versions(object_id,version,blob_digest,ciphertext_bytes,key_generation,base_version,change_seq,created_at,author_user_id) VALUES(?,1,?,?,1,0,1,?,'usr_blob_yield')`, []any{oid, digest, size, now}},
		{`INSERT INTO conflicts(id,object_id,container_id,base_version,current_version,blob_digest,ciphertext_bytes,key_generation,change_seq,created_at) VALUES(?,?,?,0,1,?,?,1,1,?)`, []any{cfl, oid, cid, digest, size, now}},
		{`INSERT INTO attachments(id,container_id,blob_digest,preview_digest,ciphertext_bytes,metadata_ciphertext,key_generation,change_seq,created_at) VALUES(?,?,?,?,?,X'',1,1,?)`, []any{att, cid, digest, digest, size, now}},
	} {
		if _, err := s.DB().Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}

	blocking := &blockingOpenBackend{
		Backend: realBlobs,
		entered: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
	cfg := config.Defaults()
	cfg.DataDir = dir
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), blocking, cfg, DatabaseRequestSlots(2))

	paths := []string{
		"/api/v1/objects/" + oid,
		"/api/v1/conflicts/" + cfl,
		"/api/v1/attachments/" + att,
		"/api/v1/attachments/" + att + "/preview",
	}
	var wg sync.WaitGroup
	results := make(chan int, len(paths))
	for _, p := range paths {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("Cookie", cookie)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			results <- rec.Code
		}(p)
		select {
		case <-blocking.entered:
		case <-time.After(5 * time.Second):
			close(blocking.release)
			t.Fatalf("download %s did not reach blobs.Open (admission slot not yielded?)", p)
		}
	}

	// All 4 downloads (2x total slots!) are blocked in blobs.Open, yet unrelated API requests pass!
	for range 4 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/containers", nil)
		req.Header.Set("Cookie", otherCookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			close(blocking.release)
			t.Fatalf("GET /api/v1/containers answered %d while 4 blob reads yielded admission", rec.Code)
		}
	}
	close(blocking.release)
	wg.Wait()
	close(results)
	for code := range results {
		if code != http.StatusOK {
			t.Fatalf("blob download returned %d, want 200", code)
		}
	}
}

func TestReplicaPresenceUsesAtomicWrite(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	p, b, cid, _ := orgBWriter(t)
	otherDB := replicaDB(t, p.db)
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, nil, otherDB, cfg)

	// Hold org_b's exclusive OrgWrite lock on p.db (simulating a concurrent note save in org_b).
	tx, err := p.db.BeginTx(storage.OrgWrite(t.Context(), "org_b"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, b.url+"/api/v1/presence", strings.NewReader(`{"containerId":"`+cid+`","state":"editing"}`)).WithContext(ctx)
	for _, cookie := range b.hc.Jar.Cookies(req.URL) {
		req.AddCookie(cookie)
		if cookie.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /api/v1/presence blocked on OrgWrite or failed: %d %s", rec.Code, rec.Body)
	}
}

func TestReplicaObjectSaveYieldsPoolAndAdmissionDuringS3Put(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	u.db.SetMaxOpenConns(1)
	toMultiMode(t, u.db, "org_staff")
	if _, err := u.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES(?,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	objects := map[string][]byte{}
	var headCount, putCount, inmCount atomic.Int32
	var pausePut atomic.Bool
	putEntered, resumePut := make(chan struct{}), make(chan struct{})
	releasePut := sync.OnceFunc(func() { close(resumePut) })
	defer releasePut()

	s3server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		switch r.Method {
		case "HEAD":
			headCount.Add(1)
			mu.Lock()
			raw, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		case "GET":
			mu.Lock()
			raw, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
			_, _ = w.Write(raw)
		case "PUT":
			putCount.Add(1)
			if r.Header.Get("If-None-Match") == "*" {
				inmCount.Add(1)
			}
			if pausePut.CompareAndSwap(true, false) {
				close(putEntered)
				select {
				case <-resumePut:
				case <-r.Context().Done():
					return
				}
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			if r.Header.Get("If-None-Match") == "*" {
				if _, exists := objects[key]; exists {
					mu.Unlock()
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
			}
			objects[key] = body
			mu.Unlock()
			w.Header().Set("ETag", `"etag"`)
		default:
			w.WriteHeader(400)
		}
	}))
	defer s3server.Close()

	client, err := shareds3.New(shareds3.Config{Endpoint: s3server.URL, Bucket: "bucket", AccessKey: "test", SecretKey: "test", HTTP: s3server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	stores := storage.ObjectStores(func(_ context.Context, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, "kynotes", "local", org, scratch, 1024)
	})
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.DataDir = scratch
	handler := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, cfg, stores, DatabaseRequestSlots(2))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	u.url = srv.URL

	res := u.do(t, "POST", "/api/v1/containers/"+u.container+"/objects", []byte(`{"kind":"note"}`), true)
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(res.Body).Decode(&obj); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	// Pause inside S3 PutIfAbsent on the 1-connection DB pool.
	pausePut.Store(true)
	putDone := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+obj.ID, bytes.NewReader([]byte("fresh-note-body")))
		req.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
		req.Header.Set("X-Kynotes-Base-Version", "0")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, cookie := range u.hc.Jar.Cookies(req.URL) {
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := u.hc.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		putDone <- resp
	}()
	select {
	case <-putEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("note save never reached S3 PUT")
	}

	// While S3 PUT is paused, the SINGLE PostgreSQL connection in u.db AND the admission slot
	// must both be free for another HTTP request!
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	listReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.url+"/api/v1/containers", nil)
	listResp, err := u.hc.Do(listReq)
	if err != nil {
		t.Fatalf("concurrent request deadlocked on 1-conn pool during S3 PUT: %v", err)
	}
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("concurrent GET /containers during S3 PUT = %d, want 200", listResp.StatusCode)
	}

	releasePut()
	resp := <-putDone
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first note save failed: %d %s", resp.StatusCode, raw)
	}
	if headCount.Load() != 0 || putCount.Load() != 1 || inmCount.Load() != 1 {
		t.Fatalf("new note save S3 calls: HEAD=%d PUT=%d If-None-Match=%d, want 0/1/1", headCount.Load(), putCount.Load(), inmCount.Load())
	}

	// Saving the exact same ciphertext again (existing digest) must succeed cleanly via fallback.
	sum := sha256.Sum256([]byte("fresh-note-body"))
	req2, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+obj.ID, bytes.NewReader([]byte("fresh-note-body")))
	req2.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
	req2.Header.Set("X-Kynotes-Base-Version", "1")
	req2.Header.Set(keySchemeHeader, keySchemeShared)
	for _, cookie := range u.hc.Jar.Cookies(req2.URL) {
		if cookie.Name == "csrf_token" {
			req2.Header.Set("X-CSRF-Token", cookie.Value)
		}
	}
	resp2, err := u.hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(raw2), hex.EncodeToString(sum[:])) {
		t.Fatalf("duplicate ciphertext save failed: %d %s", resp2.StatusCode, raw2)
	}
}

func TestReplicaSmallObjectOverQuotaWritesNoRemoteBlob(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	toMultiMode(t, u.db, "org_staff")
	if _, err := u.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES(?,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	objects := map[string][]byte{}
	var putCount atomic.Int32
	s3server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		switch r.Method {
		case "HEAD":
			mu.Lock()
			raw, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		case "GET":
			mu.Lock()
			raw, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
			_, _ = w.Write(raw)
		case "PUT":
			putCount.Add(1)
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.Header().Set("ETag", `"etag"`)
		default:
			w.WriteHeader(400)
		}
	}))
	defer s3server.Close()

	client, err := shareds3.New(shareds3.Config{Endpoint: s3server.URL, Bucket: "bucket", AccessKey: "test", SecretKey: "test", HTTP: s3server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	stores := storage.ObjectStores(func(_ context.Context, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, "kynotes", "local", org, scratch, 1024)
	})
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.DataDir = scratch
	handler := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, cfg, stores, DatabaseRequestSlots(2))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	u.url = srv.URL

	res := u.do(t, "POST", "/api/v1/containers/"+u.container+"/objects", []byte(`{"kind":"note"}`), true)
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(res.Body).Decode(&obj); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	saveSmall := func(body []byte) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+obj.ID, bytes.NewReader(body))
		req.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
		req.Header.Set("X-Kynotes-Base-Version", "0")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, cookie := range u.hc.Jar.Cookies(req.URL) {
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := u.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// 1) Exhaust user quota below the small (<= 1 MiB) payload size; no remote blob may be written.
	if _, err := u.db.Exec(`UPDATE users SET quota_bytes=16 WHERE id=(SELECT owner_user_id FROM containers WHERE id=?)`, u.container); err != nil {
		t.Fatal(err)
	}
	code, body := saveSmall([]byte("small-distinct-note-exceeding-user-quota-limit"))
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(body, "quota_exceeded") {
		t.Fatalf("over-user-quota small save = %d %s, want 413 quota_exceeded", code, body)
	}
	mu.Lock()
	storedCount := len(objects)
	mu.Unlock()
	if putCount.Load() != 0 || storedCount != 0 {
		t.Fatalf("over-user-quota small save wrote remote blob: puts=%d stored=%d, want 0/0", putCount.Load(), storedCount)
	}

	// 2) Exhaust org pool ceiling below the small payload size; still zero remote blobs written.
	if _, err := u.db.Exec(`UPDATE users SET quota_bytes=0 WHERE id=(SELECT owner_user_id FROM containers WHERE id=?)`, u.container); err != nil {
		t.Fatal(err)
	}
	if _, err := u.db.Exec(`UPDATE org_pool SET ceiling_bytes=16 WHERE org_id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	code, body = saveSmall([]byte("small-distinct-note-exceeding-org-pool-ceiling"))
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(body, "quota_exceeded") {
		t.Fatalf("over-pool-quota small save = %d %s, want 413 quota_exceeded", code, body)
	}
	mu.Lock()
	storedCount = len(objects)
	mu.Unlock()
	if putCount.Load() != 0 || storedCount != 0 {
		t.Fatalf("over-pool-quota small save wrote remote blob: puts=%d stored=%d, want 0/0", putCount.Load(), storedCount)
	}

	// 3) Restoring quota headroom allows the small save to write its remote blob and succeed.
	if _, err := u.db.Exec(`UPDATE org_pool SET ceiling_bytes=100000000 WHERE org_id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	code, body = saveSmall([]byte("small-distinct-note-within-quota-headroom"))
	if code != http.StatusOK {
		t.Fatalf("within-quota small save = %d %s, want 200", code, body)
	}
	mu.Lock()
	storedCount = len(objects)
	mu.Unlock()
	if putCount.Load() != 1 || storedCount != 1 {
		t.Fatalf("within-quota small save S3 state: puts=%d stored=%d, want 1/1", putCount.Load(), storedCount)
	}
}

func TestReplicaPublishToClaimSurvivesConcurrentOrphanGC(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	toMultiMode(t, u.db, "org_staff")
	if _, err := u.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES(?,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	objects := map[string][]byte{}
	modified := map[string]time.Time{}
	var headCount, putCount, inmCount, deleteCount atomic.Int32
	s3server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		if r.URL.Path == "/bucket" {
			key = ""
		}
		switch r.Method {
		case http.MethodGet:
			if key == "" {
				prefix := r.URL.Query().Get("prefix")
				mu.Lock()
				var keys []string
				for k := range objects {
					if strings.HasPrefix(k, prefix) {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				type entry struct {
					Key       string
					Size      int64
					VersionID string `xml:"VersionId,omitempty"`
					Latest    bool   `xml:"IsLatest,omitempty"`
					Modified  string `xml:"LastModified,omitempty"`
				}
				var entries []entry
				for _, k := range keys {
					mod := ""
					if at, ok := modified[k]; ok && !at.IsZero() {
						mod = at.UTC().Format(time.RFC3339)
					}
					if r.URL.Query().Has("versions") {
						entries = append(entries, entry{Key: k, Size: int64(len(objects[k])), VersionID: "null", Latest: true, Modified: mod})
					} else {
						entries = append(entries, entry{Key: k, Size: int64(len(objects[k])), Modified: mod})
					}
				}
				mu.Unlock()
				if r.URL.Query().Has("versions") {
					_ = xml.NewEncoder(w).Encode(struct {
						XMLName   xml.Name `xml:"ListVersionsResult"`
						Truncated bool     `xml:"IsTruncated"`
						Entries   []entry  `xml:"Version"`
					}{Entries: entries})
				} else {
					_ = xml.NewEncoder(w).Encode(struct {
						XMLName   xml.Name `xml:"ListBucketResult"`
						Truncated bool     `xml:"IsTruncated"`
						Entries   []entry  `xml:"Contents"`
					}{Entries: entries})
				}
				return
			}
			mu.Lock()
			body, ok := objects[key]
			body = bytes.Clone(body)
			at, aged := modified[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if aged && !at.IsZero() {
				w.Header().Set("Last-Modified", at.UTC().Format(http.TimeFormat))
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Header().Set("X-Amz-Version-Id", "null")
			_, _ = w.Write(body)
		case http.MethodHead:
			headCount.Add(1)
			mu.Lock()
			body, ok := objects[key]
			at, aged := modified[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if aged && !at.IsZero() {
				w.Header().Set("Last-Modified", at.UTC().Format(http.TimeFormat))
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Header().Set("X-Amz-Version-Id", "null")
		case http.MethodPut:
			putCount.Add(1)
			if r.Header.Get("If-None-Match") == "*" {
				inmCount.Add(1)
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			if r.Header.Get("If-None-Match") == "*" {
				if _, exists := objects[key]; exists {
					mu.Unlock()
					w.WriteHeader(http.StatusPreconditionFailed)
					return
				}
			}
			objects[key] = body
			modified[key] = time.Now().UTC()
			mu.Unlock()
			w.Header().Set("ETag", `"etag"`)
			w.Header().Set("X-Amz-Version-Id", "null")
		case http.MethodDelete:
			deleteCount.Add(1)
			mu.Lock()
			delete(objects, key)
			delete(modified, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer s3server.Close()

	client, err := shareds3.New(shareds3.Config{Endpoint: s3server.URL, Bucket: "bucket", AccessKey: "test", SecretKey: "test", HTTP: s3server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	stores := storage.ObjectStores(func(_ context.Context, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, "kynotes", "local", org, scratch, 4096)
	})
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.DataDir = scratch
	handler := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, cfg, stores, DatabaseRequestSlots(4))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	u.url = srv.URL

	// Pre-seed a genuinely old unreferenced S3 orphan (> 1h old, no blobs row) in the same org.
	oldPayload := []byte("genuinely-old-unreferenced-s3-orphan")
	oldSum := sha256.Sum256(oldPayload)
	oldDigest := hex.EncodeToString(oldSum[:])
	oldKey, err := blobstore.BlobKey("kynotes", "local", storage.DefaultOrgID, oldDigest)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	objects[oldKey] = oldPayload
	modified[oldKey] = time.Now().UTC().Add(-2 * time.Hour)
	mu.Unlock()

	res := u.do(t, "POST", "/api/v1/containers/"+u.container+"/objects", []byte(`{"kind":"note"}`), true)
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(res.Body).Decode(&obj); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	freshPayload := []byte("freshly-published-note-survives-orphan-gc")
	freshSum := sha256.Sum256(freshPayload)
	freshDigest := hex.EncodeToString(freshSum[:])
	freshKey, err := blobstore.BlobKey("kynotes", "local", storage.DefaultOrgID, freshDigest)
	if err != nil {
		t.Fatal(err)
	}

	// 1) Pause deterministically right between Finalize (S3 object published & unlocked) and claimBlob.
	paused := make(chan struct{})
	resume := make(chan struct{})
	var pauseOnce sync.Once
	hook := func() {
		pauseOnce.Do(func() {
			close(paused)
			<-resume
		})
	}
	onAfterObjectFinalize.Store(&hook)
	t.Cleanup(func() {
		onAfterObjectFinalize.Store(nil)
		replicaBlobNow.Store(nil)
	})

	putDone := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+obj.ID, bytes.NewReader(freshPayload))
		req.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
		req.Header.Set("X-Kynotes-Base-Version", "0")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, cookie := range u.hc.Jar.Cookies(req.URL) {
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := u.hc.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		putDone <- resp
	}()

	select {
	case <-paused:
	case <-time.After(10 * time.Second):
		t.Fatal("save never reached post-Finalize pause")
	}

	// Verify we are in the exact unlocked fast-path gap: S3 key exists, no blobs row, digest lock free.
	if headCount.Load() != 0 || putCount.Load() != 1 || inmCount.Load() != 1 {
		close(resume)
		t.Fatalf("fast-path S3 calls = HEAD:%d PUT:%d INM:%d, want 0/1/1", headCount.Load(), putCount.Load(), inmCount.Load())
	}
	serves, existsInDB, lockFree, err := storage.ProbeBlobWrite(t.Context(), u.db, storage.DefaultOrgID, freshDigest)
	if err != nil || !serves || existsInDB || !lockFree {
		close(resume)
		t.Fatalf("unexpected pre-claim probe: serves=%v existsInDB=%v lockFree=%v err=%v", serves, existsInDB, lockFree, err)
	}
	mu.Lock()
	_, freshPresentBeforeGC := objects[freshKey]
	_, oldPresentBeforeGC := objects[oldKey]
	mu.Unlock()
	if !freshPresentBeforeGC || !oldPresentBeforeGC {
		close(resume)
		t.Fatalf("pre-GC S3 presence fresh=%v old=%v, want true/true", freshPresentBeforeGC, oldPresentBeforeGC)
	}

	// 2) Run maintenance and full object/orphan GC while paused between Finalize and claimBlob.
	if err := storage.RunObjectMaintenance(t.Context(), u.db, stores, time.Now().UTC()); err != nil {
		close(resume)
		t.Fatalf("RunObjectMaintenance failed: %v", err)
	}
	deleted, err := storage.RunObjectGC(t.Context(), u.db, stores, time.Now().UTC(), time.Hour)
	if err != nil {
		close(resume)
		t.Fatalf("RunObjectGC failed: %v", err)
	}
	if deleted != 1 {
		close(resume)
		t.Fatalf("RunObjectGC deleted=%d, want 1 (only the >1h old orphan)", deleted)
	}
	swept, err := storage.SweepOrphanObjects(t.Context(), u.db, stores)
	if err != nil || swept != 0 {
		close(resume)
		t.Fatalf("SweepOrphanObjects swept=%d err=%v, want 0/nil", swept, err)
	}

	// 3) Assert freshly published S3 object SURVIVED GC while the >1h old orphan WAS cleaned up.
	mu.Lock()
	gotFreshS3, freshPresentAfterGC := objects[freshKey]
	_, oldPresentAfterGC := objects[oldKey]
	mu.Unlock()
	if !freshPresentAfterGC || !bytes.Equal(gotFreshS3, freshPayload) {
		close(resume)
		t.Fatalf("fresh S3 object lost during orphan GC: present=%v", freshPresentAfterGC)
	}
	if oldPresentAfterGC {
		close(resume)
		t.Fatalf("old unreferenced S3 orphan survived GC")
	}

	// 4) Resume claimBlob and verify 200 OK, blobs row exists, and GET returns exact payload bytes.
	onAfterObjectFinalize.Store(nil)
	close(resume)
	resp := <-putDone
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), freshDigest) {
		t.Fatalf("resumed save failed: %d %s", resp.StatusCode, raw)
	}

	var blobSize int64
	if err := u.db.QueryRow(`SELECT size_bytes FROM blobs WHERE org_id=? AND digest=?`, storage.DefaultOrgID, freshDigest).Scan(&blobSize); err != nil {
		t.Fatalf("claimed blobs row missing after save: %v", err)
	}
	if blobSize != int64(len(freshPayload)) {
		t.Fatalf("claimed blobs size_bytes=%d, want %d", blobSize, len(freshPayload))
	}

	getResp := u.do(t, http.MethodGet, "/api/v1/objects/"+obj.ID, nil, false)
	gotBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotBody, freshPayload) {
		t.Fatalf("GET saved object = %d %q, want 200 %q", getResp.StatusCode, gotBody, freshPayload)
	}

	// 5) Defense-in-depth: if an unlocked fast-path save stalls past fastPathClaimWindow before
	// claimBlob, claimBlob refuses to commit a blobs row that could point to a swept object.
	var clockNanos atomic.Int64
	clockNanos.Store(time.Now().UnixNano())
	nowFn := func() time.Time { return time.Unix(0, clockNanos.Load()) }
	replicaBlobNow.Store(&nowFn)

	paused2 := make(chan struct{})
	resume2 := make(chan struct{})
	var pauseOnce2 sync.Once
	hook2 := func() {
		pauseOnce2.Do(func() {
			close(paused2)
			<-resume2
		})
	}
	onAfterObjectFinalize.Store(&hook2)

	stalePayload := []byte("stalled-fast-path-save-past-claim-window")
	staleSum := sha256.Sum256(stalePayload)
	staleDigest := hex.EncodeToString(staleSum[:])

	putDone2 := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+obj.ID, bytes.NewReader(stalePayload))
		req.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
		req.Header.Set("X-Kynotes-Base-Version", "1")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, cookie := range u.hc.Jar.Cookies(req.URL) {
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := u.hc.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		putDone2 <- resp
	}()

	select {
	case <-paused2:
	case <-time.After(10 * time.Second):
		t.Fatal("second save never reached post-Finalize pause")
	}

	clockNanos.Store(time.Unix(0, clockNanos.Load()).Add(fastPathClaimWindow + time.Minute).UnixNano())
	onAfterObjectFinalize.Store(nil)
	close(resume2)

	resp2 := <-putDone2
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode == http.StatusOK {
		t.Fatalf("stalled fast-path save past claim window unexpectedly succeeded: %s", raw2)
	}
	var staleRowCount int
	if err := u.db.QueryRow(`SELECT count(*) FROM blobs WHERE org_id=? AND digest=?`, storage.DefaultOrgID, staleDigest).Scan(&staleRowCount); err != nil {
		t.Fatal(err)
	}
	if staleRowCount != 0 {
		t.Fatalf("stalled fast-path save inserted blobs row count=%d, want 0", staleRowCount)
	}
}

func TestLocalPublishToClaimSurvivesConcurrentGC(t *testing.T) {
	if storage.OnPostgresTest() {
		t.Skip("SQLite single-mode RunGC path")
	}
	u := newUploadClient(t)
	res := u.do(t, "POST", "/api/v1/containers/"+u.container+"/objects", []byte(`{"kind":"note"}`), true)
	var obj struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(res.Body).Decode(&obj); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()

	payload := []byte("sqlite-publish-to-claim-survives-gc")
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])

	paused := make(chan struct{})
	resume := make(chan struct{})
	var pauseOnce sync.Once
	hook := func() {
		pauseOnce.Do(func() {
			close(paused)
			<-resume
		})
	}
	onAfterObjectFinalize.Store(&hook)
	t.Cleanup(func() { onAfterObjectFinalize.Store(nil) })

	putDone := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+obj.ID, bytes.NewReader(payload))
		req.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
		req.Header.Set("X-Kynotes-Base-Version", "0")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, cookie := range u.hc.Jar.Cookies(req.URL) {
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		resp, err := u.hc.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		putDone <- resp
	}()

	select {
	case <-paused:
	case <-time.After(10 * time.Second):
		t.Fatal("save never reached post-Finalize pause")
	}

	if _, ok, err := u.blobs.Stat(digest); err != nil || !ok {
		close(resume)
		t.Fatalf("finalized local blob missing before GC: ok=%v err=%v", ok, err)
	}
	if _, err := storage.RunGC(u.db, u.blobs, time.Now().UTC().Add(2*time.Hour), time.Hour, true); err != nil {
		close(resume)
		t.Fatalf("RunGC failed: %v", err)
	}
	if _, ok, err := u.blobs.Stat(digest); err != nil || !ok {
		close(resume)
		t.Fatalf("finalized local blob deleted by RunGC before claimBlob: ok=%v err=%v", ok, err)
	}

	onAfterObjectFinalize.Store(nil)
	close(resume)
	resp := <-putDone
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resumed local save failed: %d %s", resp.StatusCode, raw)
	}
	var count int
	if err := u.db.QueryRow(`SELECT count(*) FROM blobs WHERE digest=?`, digest).Scan(&count); err != nil || count != 1 {
		t.Fatalf("blobs row count=%d err=%v, want 1/nil", count, err)
	}
	getResp := u.do(t, http.MethodGet, "/api/v1/objects/"+obj.ID, nil, false)
	gotBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotBody, payload) {
		t.Fatalf("GET saved local object = %d %q, want 200 %q", getResp.StatusCode, gotBody, payload)
	}
}
