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
	"os"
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
		onAfterBlobPublishReserve.Store(nil)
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

	// Verify we are in the exact unlocked fast-path gap: S3 key exists, no blobs row,
	// durable replica_blob_publishes lease active, and digest session lock free.
	if headCount.Load() != 0 || putCount.Load() != 1 || inmCount.Load() != 1 {
		close(resume)
		t.Fatalf("fast-path S3 calls = HEAD:%d PUT:%d INM:%d, want 0/1/1", headCount.Load(), putCount.Load(), inmCount.Load())
	}
	var leaseCount, blobRows int
	if err := u.db.QueryRow(`SELECT (SELECT count(*) FROM replica_blob_publishes WHERE org_id=? AND digest=? AND expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint), (SELECT count(*) FROM blobs WHERE org_id=? AND digest=?)`, storage.DefaultOrgID, freshDigest, storage.DefaultOrgID, freshDigest).Scan(&leaseCount, &blobRows); err != nil || leaseCount != 1 || blobRows != 0 {
		close(resume)
		t.Fatalf("unexpected pre-claim state: leases=%d blobs=%d err=%v", leaseCount, blobRows, err)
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
	if err := u.db.QueryRow(`SELECT count(*) FROM replica_blob_publishes WHERE org_id=? AND digest=?`, storage.DefaultOrgID, freshDigest).Scan(&leaseCount); err != nil || leaseCount != 0 {
		t.Fatalf("publish lease not consumed on commit: %d %v", leaseCount, err)
	}

	getResp := u.do(t, http.MethodGet, "/api/v1/objects/"+obj.ID, nil, false)
	gotBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotBody, freshPayload) {
		t.Fatalf("GET saved object = %d %q, want 200 %q", getResp.StatusCode, gotBody, freshPayload)
	}

	// 5) Defense-in-depth: if an unlocked fast-path save stalls past BlobPublishClaimWindow
	// (entering BlobPublishSafetyMargin) before claimBlob, claimBlob refuses to commit.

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

	if _, err := u.db.Exec(`UPDATE replica_blob_publishes SET expires_at=floor(extract(epoch FROM clock_timestamp()))::bigint+60 WHERE org_id=? AND digest=?`, storage.DefaultOrgID, staleDigest); err != nil {
		close(resume2)
		t.Fatal(err)
	}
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

func TestReplicaSameKeyPublishFencedAgainstConcurrentOrphanDeletion(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	toMultiMode(t, u.db, "org_staff")
	if _, err := u.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES(?,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}

	type objVersion struct {
		id       string
		body     []byte
		modified time.Time
	}
	var mu sync.Mutex
	versions := map[string][]objVersion{}
	nextVer := 0
	var putCount, deleteCount atomic.Int32
	var forceOldTimestamp atomic.Bool
	var pauseAfterFirstDelete atomic.Bool
	deletePaused := make(chan struct{})
	resumeDelete := make(chan struct{})
	var pauseDeleteOnce sync.Once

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
				for k, vs := range versions {
					if len(vs) > 0 && strings.HasPrefix(k, prefix) {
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
					vs := versions[k]
					if r.URL.Query().Has("versions") {
						for i, v := range vs {
							entries = append(entries, entry{
								Key:       k,
								Size:      int64(len(v.body)),
								VersionID: v.id,
								Latest:    i == len(vs)-1,
								Modified:  v.modified.UTC().Format(time.RFC3339),
							})
						}
					} else {
						latest := vs[len(vs)-1]
						mod := latest.modified
						if forceOldTimestamp.Load() {
							mod = time.Now().UTC().Add(-2 * time.Hour)
						}
						entries = append(entries, entry{
							Key:      k,
							Size:     int64(len(latest.body)),
							Modified: mod.UTC().Format(time.RFC3339),
						})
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
			vs := versions[key]
			var body []byte
			var ver objVersion
			ok := len(vs) > 0
			if ok {
				ver = vs[len(vs)-1]
				body = bytes.Clone(ver.body)
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Last-Modified", ver.modified.UTC().Format(http.TimeFormat))
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Header().Set("X-Amz-Version-Id", ver.id)
			_, _ = w.Write(body)
		case http.MethodHead:
			mu.Lock()
			vs := versions[key]
			ok := len(vs) > 0
			var ver objVersion
			if ok {
				ver = vs[len(vs)-1]
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Last-Modified", ver.modified.UTC().Format(http.TimeFormat))
			w.Header().Set("Content-Length", strconv.Itoa(len(ver.body)))
			w.Header().Set("X-Amz-Version-Id", ver.id)
		case http.MethodPut:
			putCount.Add(1)
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			if r.Header.Get("If-None-Match") == "*" && len(versions[key]) > 0 {
				mu.Unlock()
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			nextVer++
			vid := fmt.Sprintf("v%d", nextVer)
			versions[key] = append(versions[key], objVersion{id: vid, body: body, modified: time.Now().UTC()})
			mu.Unlock()
			w.Header().Set("ETag", `"etag"`)
			w.Header().Set("X-Amz-Version-Id", vid)
		case http.MethodDelete:
			deleteCount.Add(1)
			vid := r.URL.Query().Get("versionId")
			mu.Lock()
			if vid == "" {
				delete(versions, key)
			} else {
				vs := versions[key]
				kept := vs[:0]
				for _, v := range vs {
					if v.id != vid {
						kept = append(kept, v)
					}
				}
				if len(kept) == 0 {
					delete(versions, key)
				} else {
					versions[key] = kept
				}
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			if pauseAfterFirstDelete.Load() {
				pauseDeleteOnce.Do(func() {
					close(deletePaused)
					select {
					case <-resumeDelete:
					case <-r.Context().Done():
					}
				})
			}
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

	t.Cleanup(func() {
		onAfterBlobPublishReserve.Store(nil)
		onAfterObjectFinalize.Store(nil)
	})

	newNote := func() string {
		t.Helper()
		res := u.do(t, "POST", "/api/v1/containers/"+u.container+"/objects", []byte(`{"kind":"note"}`), true)
		var obj struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(res.Body).Decode(&obj); err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return obj.ID
	}
	startSave := func(oid string, base int, payload []byte) <-chan *http.Response {
		ch := make(chan *http.Response, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodPut, u.url+"/api/v1/objects/"+oid, bytes.NewReader(payload))
			req.Header.Set("X-Kynotes-Key-Generation", fmt.Sprint(u.generation))
			req.Header.Set("X-Kynotes-Base-Version", fmt.Sprint(base))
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
			ch <- resp
		}()
		return ch
	}

	// Case 1: Cleanup acquires SessionLock first and pauses mid-DeleteAllVersions right after
	// deleting old version v1 (before DeleteAllVersions's second ListObjectVersions pass).
	// A concurrent save for the EXACT SAME digest must wait for DeleteAllVersions to finish
	// rather than publishing into its delete loop, and must stay readable after cleanup finishes.
	oid1 := newNote()
	payload1 := []byte("same-key-orphan-race-cleanup-first")
	sum1 := sha256.Sum256(payload1)
	digest1 := hex.EncodeToString(sum1[:])
	key1, err := blobstore.BlobKey("kynotes", "local", storage.DefaultOrgID, digest1)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	versions[key1] = []objVersion{{id: "old-v1", body: payload1, modified: time.Now().UTC().Add(-2 * time.Hour)}}
	mu.Unlock()

	pauseAfterFirstDelete.Store(true)
	gcDone1 := make(chan error, 1)
	go func() {
		_, err := storage.RunObjectGC(t.Context(), u.db, stores, time.Now().UTC(), time.Hour)
		gcDone1 <- err
	}()
	select {
	case <-deletePaused:
	case <-time.After(10 * time.Second):
		t.Fatal("RunObjectGC never paused mid-DeleteAllVersions")
	}

	// Start save for the exact same digest while DeleteAllVersions is paused between delete and re-list.
	save1Ch := startSave(oid1, 0, payload1)
	time.Sleep(100 * time.Millisecond)
	if got := putCount.Load(); got != 0 {
		close(resumeDelete)
		t.Fatalf("save published into active DeleteAllVersions loop: putCount=%d, want 0", got)
	}

	// Release DeleteAllVersions so cleanup completes, then verify save succeeds and remains readable.
	pauseAfterFirstDelete.Store(false)
	close(resumeDelete)
	if err := <-gcDone1; err != nil {
		t.Fatalf("Case 1 RunObjectGC: %v", err)
	}
	resp1 := <-save1Ch
	raw1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || !strings.Contains(string(raw1), digest1) {
		t.Fatalf("Case 1 save failed: %d %s", resp1.StatusCode, raw1)
	}
	get1 := u.do(t, http.MethodGet, "/api/v1/objects/"+oid1, nil, false)
	got1, _ := io.ReadAll(get1.Body)
	get1.Body.Close()
	if get1.StatusCode != http.StatusOK || !bytes.Equal(got1, payload1) {
		t.Fatalf("Case 1 GET after cleanup = %d %q, want 200 %q", get1.StatusCode, got1, payload1)
	}

	// Case 2: Save reserves its durable publish lease FIRST and pauses before PutIfAbsent while
	// an >1h old orphan already exists at the exact same key. Concurrent orphan cleanup must skip
	// the leased key so the save succeeds and remains readable after cleanup finishes.
	oid2 := newNote()
	payload2 := []byte("same-key-orphan-race-save-reserves-first")
	sum2 := sha256.Sum256(payload2)
	digest2 := hex.EncodeToString(sum2[:])
	key2, err := blobstore.BlobKey("kynotes", "local", storage.DefaultOrgID, digest2)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	versions[key2] = []objVersion{{id: "old-v2", body: payload2, modified: time.Now().UTC().Add(-2 * time.Hour)}}
	mu.Unlock()
	deletesBeforeCase2 := deleteCount.Load()

	reservedPaused := make(chan struct{})
	resumeReserved := make(chan struct{})
	var reserveOnce sync.Once
	reserveHook := func() {
		reserveOnce.Do(func() {
			close(reservedPaused)
			<-resumeReserved
		})
	}
	onAfterBlobPublishReserve.Store(&reserveHook)

	save2Ch := startSave(oid2, 0, payload2)
	select {
	case <-reservedPaused:
	case <-time.After(10 * time.Second):
		t.Fatal("Case 2 save never reached post-ReserveBlobPublish pause")
	}

	deleted2, err := storage.RunObjectGC(t.Context(), u.db, stores, time.Now().UTC(), time.Hour)
	if err != nil {
		close(resumeReserved)
		t.Fatalf("Case 2 RunObjectGC: %v", err)
	}
	if deleted2 != 0 || deleteCount.Load() != deletesBeforeCase2 {
		close(resumeReserved)
		t.Fatalf("Case 2 RunObjectGC deleted leased same-key orphan: deleted=%d s3Deletes=%d", deleted2, deleteCount.Load()-deletesBeforeCase2)
	}

	onAfterBlobPublishReserve.Store(nil)
	close(resumeReserved)
	resp2 := <-save2Ch
	raw2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(raw2), digest2) {
		t.Fatalf("Case 2 save failed: %d %s", resp2.StatusCode, raw2)
	}
	get2 := u.do(t, http.MethodGet, "/api/v1/objects/"+oid2, nil, false)
	got2, _ := io.ReadAll(get2.Body)
	get2.Body.Close()
	if get2.StatusCode != http.StatusOK || !bytes.Equal(got2, payload2) {
		t.Fatalf("Case 2 GET after cleanup = %d %q, want 200 %q", get2.StatusCode, got2, payload2)
	}

	// Case 3: Save publishes via PutIfAbsent and pauses before claimBlob while S3 reports an
	// aged (>1h) LastModified on that key. The durable lease still fences cleanup from deleting it.
	oid3 := newNote()
	payload3 := []byte("same-key-orphan-race-aged-post-put")
	sum3 := sha256.Sum256(payload3)
	digest3 := hex.EncodeToString(sum3[:])
	deletesBeforeCase3 := deleteCount.Load()

	finPaused := make(chan struct{})
	resumeFin := make(chan struct{})
	var finOnce sync.Once
	finHook := func() {
		finOnce.Do(func() {
			close(finPaused)
			<-resumeFin
		})
	}
	onAfterObjectFinalize.Store(&finHook)

	save3Ch := startSave(oid3, 0, payload3)
	select {
	case <-finPaused:
	case <-time.After(10 * time.Second):
		t.Fatal("Case 3 save never reached post-Finalize pause")
	}

	forceOldTimestamp.Store(true)
	deleted3, err := storage.RunObjectGC(t.Context(), u.db, stores, time.Now().UTC(), time.Hour)
	forceOldTimestamp.Store(false)
	if err != nil {
		close(resumeFin)
		t.Fatalf("Case 3 RunObjectGC: %v", err)
	}
	if deleted3 != 0 || deleteCount.Load() != deletesBeforeCase3 {
		close(resumeFin)
		t.Fatalf("Case 3 RunObjectGC deleted leased freshly-published key: deleted=%d s3Deletes=%d", deleted3, deleteCount.Load()-deletesBeforeCase3)
	}

	onAfterObjectFinalize.Store(nil)
	close(resumeFin)
	resp3 := <-save3Ch
	raw3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || !strings.Contains(string(raw3), digest3) {
		t.Fatalf("Case 3 save failed: %d %s", resp3.StatusCode, raw3)
	}
	get3 := u.do(t, http.MethodGet, "/api/v1/objects/"+oid3, nil, false)
	got3, _ := io.ReadAll(get3.Body)
	get3.Body.Close()
	if get3.StatusCode != http.StatusOK || !bytes.Equal(got3, payload3) {
		t.Fatalf("Case 3 GET after cleanup = %d %q, want 200 %q", get3.StatusCode, got3, payload3)
	}
	var remainingLeases int
	if err := u.db.QueryRow(`SELECT count(*) FROM replica_blob_publishes`).Scan(&remainingLeases); err != nil || remainingLeases != 0 {
		t.Fatalf("replica_blob_publishes left %d rows after all saves committed: %v", remainingLeases, err)
	}
}

func TestReplicaAttachmentDownloadsBoundedByPerUserTransferPermit(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	toMultiMode(t, u.db, "org_staff")
	if _, err := u.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES(?,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}

	// Seed a second active user in the same org to prove per-user isolation and yielded DB admission.
	now := time.Now().UTC().Format(time.RFC3339)

	if _, err := u.db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,status,created_at,updated_at,org_id) VALUES('usr_att_other2','attother2','h','s',1,'user','active',?,?,?)`, now, now, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	if _, err := u.db.Exec(`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('mem_att_other2',?,'usr_att_other2','editor',?)`, u.container, now); err != nil {
		t.Fatal(err)
	}
	otherRec := httptest.NewRecorder()
	if _, err := auth.MintSession(u.db, otherRec, "usr_att_other2", true, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	ssoSessions(t, u.db)
	var otherCookies []string
	for _, c := range otherRec.Result().Cookies() {
		otherCookies = append(otherCookies, c.Name+"="+c.Value)
	}
	otherCookieHeader := strings.Join(otherCookies, "; ")

	payload := bytes.Repeat([]byte("A"), 64<<10) // 64 KiB attachment ciphertext
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	attKey, err := blobstore.BlobKey("kynotes", "local", storage.DefaultOrgID, digest)
	if err != nil {
		t.Fatal(err)
	}

	var activeGets, peakGets atomic.Int32
	var pauseGets atomic.Bool
	getEntered := make(chan struct{}, 32)
	releaseGets := make(chan struct{})

	s3server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/bucket/")
		switch r.Method {
		case http.MethodGet:
			if key != attKey {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			cur := activeGets.Add(1)
			defer activeGets.Add(-1)
			for {
				prev := peakGets.Load()
				if cur <= prev || peakGets.CompareAndSwap(prev, cur) {
					break
				}
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("X-Amz-Version-Id", "v1")
			// Write the first chunk and flush so Objects.snapshot opens its scratch temp file on disk,
			// then pause mid-transfer while pauseGets is true.
			_, _ = w.Write(payload[:1024])
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			if pauseGets.Load() {
				getEntered <- struct{}{}
				select {
				case <-releaseGets:
				case <-r.Context().Done():
					return
				}
			}
			_, _ = w.Write(payload[1024:])
		case http.MethodHead:
			if key != attKey {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("X-Amz-Version-Id", "v1")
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
		return blobstore.NewObjects(client, "kynotes", "local", org, scratch, 1<<20)
	})
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.DataDir = scratch
	handler := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, cfg, stores, DatabaseRequestSlots(2))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	u.url = srv.URL

	attID, _ := ids.Mint("att")
	if _, err := u.db.Exec(`INSERT INTO blobs(org_id,digest,size_bytes,created_at) VALUES(?,?,?,?)`, storage.DefaultOrgID, digest, len(payload), now); err != nil {
		t.Fatal(err)
	}
	if _, err := u.db.Exec(`INSERT INTO blob_containers(org_id,digest,container_id,first_seen_at) VALUES(?,?,?,?)`, storage.DefaultOrgID, digest, u.container, now); err != nil {
		t.Fatal(err)
	}
	if _, err := u.db.Exec(`INSERT INTO attachments(id,container_id,blob_digest,ciphertext_bytes,metadata_ciphertext,key_generation,change_seq,created_at,org_id) VALUES(?,?,?,?,X'',1,1,?,?)`, attID, u.container, digest, len(payload), now, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}

	countScratchTemps := func() int {
		entries, err := os.ReadDir(scratch)
		if err != nil {
			t.Fatalf("ReadDir(scratch): %v", err)
		}
		n := 0
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".kynotes-object-") {
				n++
			}
		}
		return n
	}

	// Fire 3x the per-user transfer limit concurrently from one authenticated member.
	pauseGets.Store(true)
	totalReqs := maxPerUserBlobTransfers * 3
	type dlResult struct {
		status int
		size   int
		body   []byte
	}
	results := make(chan dlResult, totalReqs)
	for range totalReqs {
		go func() {
			req, _ := http.NewRequest(http.MethodGet, u.url+"/api/v1/attachments/"+attID, nil)
			resp, err := u.hc.Do(req)
			if err != nil {
				results <- dlResult{status: -1}
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			results <- dlResult{status: resp.StatusCode, size: len(body), body: body}
		}()
	}

	// Wait for the maxPerUserBlobTransfers allowed downloads to enter S3 GET.
	for range maxPerUserBlobTransfers {
		select {
		case <-getEntered:
		case <-time.After(10 * time.Second):
			close(releaseGets)
			t.Fatal("admitted attachment downloads did not reach S3 GET")
		}
	}

	// Wait for all excess requests (totalReqs - maxPerUserBlobTransfers) to finish with 503
	// while the maxPerUserBlobTransfers active downloads remain paused mid-transfer.
	excessCount := totalReqs - maxPerUserBlobTransfers
	var excess503 int
	for range excessCount {
		select {
		case res := <-results:
			if res.status != http.StatusServiceUnavailable {
				close(releaseGets)
				t.Fatalf("excess attachment download status = %d, want 503", res.status)
			}
			excess503++
		case <-time.After(10 * time.Second):
			close(releaseGets)
			t.Fatalf("timed out waiting for excess downloads to shed (got %d/%d)", excess503, excessCount)
		}
		if temps := countScratchTemps(); temps > maxPerUserBlobTransfers {
			close(releaseGets)
			t.Fatalf("active scratch temp copies = %d, exceeds per-user cap %d", temps, maxPerUserBlobTransfers)
		}
	}

	// Verify active temp files on disk and peak concurrent S3 GETs never exceeded maxPerUserBlobTransfers.
	if peak := int(peakGets.Load()); peak > maxPerUserBlobTransfers {
		close(releaseGets)
		t.Fatalf("peak concurrent S3 GETs = %d, exceeds per-user cap %d", peak, maxPerUserBlobTransfers)
	}
	if temps := countScratchTemps(); temps == 0 || temps > maxPerUserBlobTransfers {
		close(releaseGets)
		t.Fatalf("active scratch temp copies while paused = %d, want in [1, %d]", temps, maxPerUserBlobTransfers)
	}

	// Another authenticated user on the same replica can still call API routes AND download the
	// attachment (proving DB admission was yielded AND transfer permits are isolated per user).
	otherClient := &http.Client{Timeout: 5 * time.Second}
	listReq, _ := http.NewRequest(http.MethodGet, u.url+"/api/v1/containers", nil)
	listReq.Header.Set("Cookie", otherCookieHeader)
	listResp, err := otherClient.Do(listReq)
	if err != nil {
		close(releaseGets)
		t.Fatalf("other user GET /containers failed: %v", err)
	}
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		close(releaseGets)
		t.Fatalf("other user GET /containers = %d, want 200", listResp.StatusCode)
	}

	// Unblock paused transfers and verify all maxPerUserBlobTransfers admitted downloads succeed.
	pauseGets.Store(false)
	close(releaseGets)
	for range maxPerUserBlobTransfers {
		res := <-results
		if res.status != http.StatusOK || !bytes.Equal(res.body, payload) {
			t.Fatalf("admitted attachment download = status %d len %d, want 200 len %d", res.status, res.size, len(payload))
		}
	}

	// Wait briefly for server-side defers (f.Close + releaseTransfer) to finish, then confirm
	// zero scratch temp files remain and the user can download again cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for countScratchTemps() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if temps := countScratchTemps(); temps != 0 {
		t.Fatalf("scratch temp copies leaked after completion: %d", temps)
	}
	afterResp := u.do(t, http.MethodGet, "/api/v1/attachments/"+attID, nil, false)
	afterBody, _ := io.ReadAll(afterResp.Body)
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusOK || !bytes.Equal(afterBody, payload) {
		t.Fatalf("post-release attachment download = %d len %d, want 200 len %d", afterResp.StatusCode, len(afterBody), len(payload))
	}
}

func TestLocalVolumeConcurrentDownloadsNoTransferCap(t *testing.T) {
	for _, slots := range []DatabaseRequestSlots{0, 2} {
		name := fmt.Sprintf("slots=%d", slots)
		t.Run(name, func(t *testing.T) {
			s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			now := time.Now().UTC().Format(time.RFC3339)
			cookie, _ := mintAdmissionUser(t, s, "usr_local_dl", "localdl")

			dir := t.TempDir()
			realBlobs, err := blobstore.New(filepath.Join(dir, "blobs"))
			if err != nil {
				t.Fatal(err)
			}
			tmp, err := realBlobs.NewTemp("seed-local")
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte("local-volume-attachment-payload")
			if _, err := tmp.Write(payload); err != nil {
				t.Fatal(err)
			}
			digest, size, err := tmp.Finalize("")
			if err != nil {
				t.Fatal(err)
			}

			cid, _ := ids.Mint("cnt")
			att, _ := ids.Mint("att")
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at) VALUES(?,'workbook','usr_local_dl',?,?)`, []any{cid, now, now}},
				{`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('mem_ldl',?,'usr_local_dl','owner',?)`, []any{cid, now}},
				{`INSERT INTO blobs(digest,size_bytes,created_at) VALUES(?,?,?)`, []any{digest, size, now}},
				{`INSERT INTO attachments(id,container_id,blob_digest,ciphertext_bytes,metadata_ciphertext,key_generation,change_seq,created_at) VALUES(?,?,?,?,X'',1,1,?)`, []any{att, cid, digest, size, now}},
			} {
				if _, err := s.DB().Exec(q.sql, q.args...); err != nil {
					t.Fatalf("%s: %v", q.sql, err)
				}
			}

			const concurrent = 12 // > 8 and 3x maxPerUserBlobTransfers
			blocking := &blockingOpenBackend{
				Backend: realBlobs,
				entered: make(chan struct{}, concurrent),
				release: make(chan struct{}),
			}
			cfg := config.Defaults()
			cfg.DataDir = dir
			extras := []any{s.DB(), blocking, cfg}
			if slots > 0 {
				extras = append(extras, slots)
			}
			h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, extras...)

			var wg sync.WaitGroup
			codes := make(chan int, concurrent)
			for i := range concurrent {
				wg.Add(1)
				go func() {
					defer wg.Done()
					req := httptest.NewRequest(http.MethodGet, "/api/v1/attachments/"+att, nil)
					req.Header.Set("Cookie", cookie)
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					codes <- rec.Code
				}()
				// When DB admission is enabled (slots=2), wait for each download to yield its DB
				// admission slot into blobs.Open so all 12 overlap simultaneously inside Open.
				if slots > 0 {
					select {
					case <-blocking.entered:
					case <-time.After(5 * time.Second):
						close(blocking.release)
						t.Fatalf("only %d/%d local downloads reached blobs.Open concurrently", i, concurrent)
					}
				}
			}

			// Every single concurrent local download must reach Open simultaneously without 503.
			if slots == 0 {
				for i := range concurrent {
					select {
					case <-blocking.entered:
					case <-time.After(5 * time.Second):
						close(blocking.release)
						t.Fatalf("only %d/%d local downloads reached blobs.Open concurrently", i, concurrent)
					}
				}
			}
			close(blocking.release)
			wg.Wait()
			close(codes)
			for code := range codes {
				if code != http.StatusOK {
					t.Fatalf("local volume download returned %d, want 200 (no 503 transfer cap)", code)
				}
			}
		})
	}
}
