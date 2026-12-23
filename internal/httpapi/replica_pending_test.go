package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// An org can turn pending between a request's session check and its blob route's own check. Each
// blob route then answers as the session check would have, 503 with Retry-After, changes nothing,
// and the same request works once the feed is read. A definite stop there stays a refusal.
func TestBlobRoutesWaitForAnOrgThatTurnsPendingMidRequest(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	toMultiMode(t, u.db, "org_staff")
	var schema string
	if err := u.db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	// Plain pgx, outside the writer locks: the changes below land while a request holds them.
	dsn, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	side, err := sql.Open("pgx", dsn.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { side.Close() })
	must := func(q string, args ...any) {
		t.Helper()
		if _, err := side.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	must(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES($1,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID)
	feedAge := func(age time.Duration) {
		must(`UPDATE server_settings SET value=CAST(floor(extract(epoch FROM clock_timestamp()))::bigint-$1::bigint AS TEXT) WHERE key=$2`, int64(age.Seconds()), storage.OrgFeedReadKey)
	}
	setStatus := func(status string) {
		must(`UPDATE orgs SET status=$1 WHERE id=$2`, status, storage.DefaultOrgID)
	}
	pending := func() { feedAge(storage.OrgFeedMaxAge + time.Minute) }
	stopped := func() { setStatus("suspended") }
	serving := func() { setStatus("active"); feedAge(0) }
	serving()

	var mu sync.Mutex
	objects := map[string][]byte{}
	var onPartRead atomic.Pointer[func()] // runs once, while a finalize reads the upload's parts
	s3server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			if hook := onPartRead.Swap(nil); hook != nil {
				(*hook)()
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if q := r.URL.Query(); q.Has("list-type") || q.Has("versions") {
			root, entry := "ListBucketResult", "Contents"
			if q.Has("versions") {
				root, entry = "ListVersionsResult", "Version"
			}
			fmt.Fprintf(w, "<%s><IsTruncated>false</IsTruncated>", root)
			for path, raw := range objects {
				if key := strings.TrimPrefix(path, "/bucket/"); strings.HasPrefix(key, q.Get("prefix")) {
					fmt.Fprintf(w, "<%s><Key>%s</Key><Size>%d</Size><VersionId>null</VersionId><IsLatest>true</IsLatest></%s>", entry, key, len(raw), entry)
				}
			}
			fmt.Fprintf(w, "</%s>", root)
			return
		}
		switch raw, ok := objects[r.URL.Path]; {
		case r.Method == "PUT":
			objects[r.URL.Path], _ = io.ReadAll(r.Body)
			w.Header().Set("ETag", `"object"`)
		case r.Method == "DELETE":
			delete(objects, r.URL.Path)
			w.WriteHeader(204)
		case !ok:
			w.WriteHeader(404)
		default:
			w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
			if r.Method == "GET" {
				_, _ = w.Write(raw)
			}
		}
	}))
	defer s3server.Close()
	client, err := shareds3.New(shareds3.Config{Endpoint: s3server.URL, Bucket: "bucket", AccessKey: "test", SecretKey: "test", HTTP: s3server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	var onStore atomic.Pointer[func(context.Context) error] // runs once, as a request opens its org's store
	stores := storage.ObjectStores(func(ctx context.Context, org string) (*blobstore.Objects, error) {
		if hook := onStore.Swap(nil); hook != nil {
			if err := (*hook)(ctx); err != nil {
				return nil, err
			}
		}
		return blobstore.NewObjects(client, "kynotes", "local", org, scratch, 1000)
	})
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.Limits.ChunkBytes = 4
	cfg.DataDir = scratch
	server := httptest.NewServer(NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, cfg, stores))
	defer server.Close()
	u.url = server.URL

	type answer struct {
		code   int
		header http.Header
		body   string
	}
	send := func(method, path string, body io.Reader, size int, header ...string) answer {
		req, err := http.NewRequest(method, u.url+path, body)
		if err != nil {
			t.Error(err)
			return answer{}
		}
		if _, stalls := body.(*stallReader); stalls {
			req.ContentLength = int64(size)
			req.Header.Set("Expect", "100-continue") // the body is read only once the handler asks for it
		}
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for i := 0; i+1 < len(header); i += 2 {
			req.Header.Set(header[i], header[i+1])
		}
		for _, c := range u.hc.Jar.Cookies(req.URL) {
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		res, err := u.hc.Do(req)
		if err != nil {
			t.Error(err)
			return answer{}
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return answer{res.StatusCode, res.Header, string(raw)}
	}
	text := func(method, path, body string, header ...string) answer {
		return send(method, path, strings.NewReader(body), len(body), header...)
	}
	post := func(path, body string) answer { return text("POST", path, body) }
	ok := func(what string, a answer) answer {
		t.Helper()
		if a.code != 200 {
			t.Fatalf("%s: %d %s", what, a.code, a.body)
		}
		return a
	}
	field := func(a answer, name string) string {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal([]byte(a.body), &out); err != nil {
			t.Fatal(err)
		}
		s, _ := out[name].(string)
		return s
	}
	waits := func(what string, a answer) { t.Helper(); waitsResponse(t, what, a.code, a.header, a.body) }

	// hold keeps every other connection out of table until the returned func runs; blocked waits
	// for a request to stop there.
	hold := func(table string) func() {
		t.Helper()
		tx, err := side.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`LOCK TABLE ` + table + ` IN ACCESS EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		release := sync.OnceFunc(func() { _ = tx.Rollback() })
		t.Cleanup(release)
		return release
	}
	blocked := func(table string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			var n int
			if err := side.QueryRow(`SELECT count(*) FROM pg_locks WHERE NOT granted AND relation=CAST('` + table + `' AS regclass)`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				return
			}
		}
		t.Fatalf("no request reached %s", table)
	}
	// during sends a request whose session check has passed by the time it reads table, and runs
	// change before it goes on.
	during := func(table string, change func(), request func() answer) answer {
		t.Helper()
		release := hold(table)
		done := make(chan answer, 1)
		go func() { done <- request() }()
		blocked(table)
		change()
		release()
		return <-done
	}

	// signedIn sends body only once the handler asks for it, after its session check, and runs
	// then, before it goes on.
	signedIn := func(then func(), method, path, body string, header ...string) chan answer {
		t.Helper()
		stall := &stallReader{started: make(chan struct{}), release: make(chan struct{}), body: strings.NewReader(body)}
		done := make(chan answer, 1)
		go func() { done <- send(method, path, stall, len(body), header...) }()
		<-stall.started
		then()
		close(stall.release)
		return done
	}

	page := field(ok("create page", post("/api/v1/containers/"+u.container+"/objects", `{"kind":"note"}`)), "id")
	save := func(body string, base int) answer {
		return text("PUT", "/api/v1/objects/"+page, body, "X-Kynotes-Key-Generation", fmt.Sprint(u.generation), "X-Kynotes-Base-Version", fmt.Sprint(base))
	}
	ok("first save", save("version-one", 0))
	conflict := save("another-one", 0)
	if conflict.code != 409 {
		t.Fatalf("a stale save: %d %s", conflict.code, conflict.body)
	}
	chunk := func(id string, index int, body string) answer {
		return text("PATCH", "/api/v1/uploads/"+id, body, "X-Kynotes-Chunk-Index", fmt.Sprint(index))
	}
	start := func(kind, body string) string {
		t.Helper()
		return field(ok("start "+kind, post("/api/v1/containers/"+u.container+"/uploads", fmt.Sprintf(`{"declaredBytes":%d,"kind":%q}`, len(body), kind))), "uploadId")
	}
	finalize := func(id, preview string) answer {
		return post("/api/v1/uploads/"+id+"/finalize", fmt.Sprintf(`{"metadataCiphertext":"","keyGeneration":%d,"previewUploadId":%q}`, u.generation, preview))
	}
	preview := start("preview", "tiny")
	ok("preview chunk", chunk(preview, 0, "tiny"))
	ok("preview", finalize(preview, ""))
	first := start("attachment", "file")
	ok("attachment chunk", chunk(first, 0, "file"))
	attachment := field(ok("attachment", finalize(first, preview)), "attachmentId")

	t.Run("reads", func(t *testing.T) {
		for _, c := range []struct{ name, table, path, want string }{
			{"page", "object_versions", "/api/v1/objects/" + page, "version-one"},
			{"conflict", "conflicts", "/api/v1/conflicts/" + field(conflict, "conflictId"), "another-one"},
			{"attachment", "attachments", "/api/v1/attachments/" + attachment, "file"},
			{"preview", "attachments", "/api/v1/attachments/" + attachment + "/preview", "tiny"},
		} {
			get := func() answer { return text("GET", c.path, "") }
			waits(c.name, during(c.table, pending, get))
			serving()
			if a := get(); a.code != 200 || a.body != c.want {
				t.Errorf("%s once the feed is read: %d %q", c.name, a.code, a.body)
			}
			if a := during(c.table, stopped, get); a.code != 403 || !strings.Contains(a.body, `"org_not_active"`) || a.header.Get("Retry-After") != "" {
				t.Errorf("%s of an org stopped meanwhile: %d %q", c.name, a.code, a.body)
			}
			serving()
		}
	})

	t.Run("save", func(t *testing.T) {
		defer onAfterObjectFinalize.Store(nil)
		save2 := func() answer { return save("version-two", 1) }
		waits("a save not started", during("objects", pending, save2))
		serving()
		waits("a save not stored", during("replica_blob_publishes", pending, save2))
		serving()
		if a := during("replica_blob_publishes", stopped, save2); a.code != 403 || !strings.Contains(a.body, `"org_not_active"`) || a.header.Get("Retry-After") != "" {
			t.Errorf("a save of an org stopped meanwhile: %d %q", a.code, a.body)
		}
		serving()
		hook := func() { pending() }
		onAfterObjectFinalize.Store(&hook)
		waits("a save not committed", save2())
		serving()
		waits("a conflicting save not committed", save("stale-again", 0))
		onAfterObjectFinalize.Store(nil)
		serving()
		var versions, conflicts int
		if err := side.QueryRow(`SELECT (SELECT count(*) FROM object_versions WHERE object_id=$1),(SELECT count(*) FROM conflicts WHERE object_id=$1)`, page).Scan(&versions, &conflicts); err != nil || versions != 1 || conflicts != 1 {
			t.Fatalf("waiting saves left %d versions and %d conflicts (%v), want 1 and 1", versions, conflicts, err)
		}
		ok("the same save once the feed is read", save2())
	})

	// An upload is recorded, and its declared bytes charged, before its store is opened. If that
	// fails the client gets no upload ID, so the record goes too and the same upload fits again.
	t.Run("upload never announced", func(t *testing.T) {
		const size = 1000
		used, err := storage.OrgChargedBytes(u.db, u.db, storage.DefaultOrgID, "")
		if err != nil {
			t.Fatal(err)
		}
		must(`UPDATE org_pool SET ceiling_bytes=$1 WHERE org_id=$2`, used+size, storage.DefaultOrgID) // room for one
		defer must(`UPDATE org_pool SET ceiling_bytes=100000000 WHERE org_id=$1`, storage.DefaultOrgID)
		path, body := "/api/v1/containers/"+u.container+"/uploads", fmt.Sprintf(`{"declaredBytes":%d,"kind":"attachment"}`, size)
		uploads := func() (n int) {
			t.Helper()
			if err := side.QueryRow(`SELECT count(*) FROM upload_sessions WHERE declared_bytes=$1`, size).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		fitsOnce := func(what string) {
			t.Helper()
			if n := uploads(); n != 0 {
				t.Errorf("%s left %d uploads, want 0", what, n)
			}
			ok("the same upload after "+what, post(path, body))
			if a := post(path, body); a.code != 413 {
				t.Errorf("a second upload after %s: %d %s, want 413", what, a.code, a.body)
			}
			must(`DELETE FROM upload_sessions WHERE declared_bytes=$1`, size)
		}

		// The feed turns old in the very commit that records the upload.
		must(`CREATE FUNCTION feed_turns_old() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			UPDATE server_settings SET value=CAST(floor(extract(epoch FROM clock_timestamp()))::bigint-` + fmt.Sprint(int64((storage.OrgFeedMaxAge + time.Minute).Seconds())) + ` AS TEXT) WHERE key='` + storage.OrgFeedReadKey + `';
			RETURN NULL; END $$`)
		must(`CREATE CONSTRAINT TRIGGER feed_turns_old AFTER INSERT ON upload_sessions DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION feed_turns_old()`)
		waits("an upload recorded as the feed turns old", post(path, body))
		must(`DROP TRIGGER feed_turns_old ON upload_sessions`)
		must(`DROP FUNCTION feed_turns_old()`)
		serving()
		fitsOnce("the feed turned old")

		broken := func(context.Context) error { return errors.New("store unavailable") }
		onStore.Store(&broken)
		if a := post(path, body); a.code != 500 {
			t.Errorf("an upload whose store fails: %d %s", a.code, a.body)
		}
		fitsOnce("a store failure")

		// The record is unreadable once its lock pins a connection, here the pool's only one.
		must(`CREATE FUNCTION no_chunks() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.chunk_bytes=0; RETURN NEW; END $$`)
		must(`CREATE TRIGGER no_chunks BEFORE INSERT ON upload_sessions FOR EACH ROW EXECUTE FUNCTION no_chunks()`)
		most := u.db.Stats().MaxOpenConnections
		u.db.SetMaxOpenConns(1)
		a := post(path, body)
		u.db.SetMaxOpenConns(most)
		if a.code != 500 {
			t.Errorf("an upload with an unreadable record: %d %s", a.code, a.body)
		}
		must(`DROP TRIGGER no_chunks ON upload_sessions`)
		must(`DROP FUNCTION no_chunks()`)
		fitsOnce("an unreadable record")

		// The client goes away meanwhile: the record still goes.
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		recorded := make(chan int, 1)
		gone := func(request context.Context) error {
			var n int
			_ = side.QueryRow(`SELECT count(*) FROM upload_sessions WHERE declared_bytes=$1`, size).Scan(&n)
			recorded <- n
			cancel()
			<-request.Done()
			return request.Err()
		}
		onStore.Store(&gone)
		req, err := http.NewRequestWithContext(ctx, "POST", u.url+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, c := range u.hc.Jar.Cookies(req.URL) {
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		if res, err := u.hc.Do(req); err == nil {
			res.Body.Close()
			t.Fatalf("the abandoned upload was answered %d", res.StatusCode)
		}
		if n := <-recorded; n != 1 {
			t.Fatalf("%d uploads recorded as the store opened, want 1", n)
		}
		for deadline := time.Now().Add(5 * time.Second); uploads() != 0 && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		}
		fitsOnce("the client left")
	})

	t.Run("upload", func(t *testing.T) {
		id := ""
		live := func(what string, received int) {
			t.Helper()
			var status string
			var got int
			if err := side.QueryRow(`SELECT status,received_bytes FROM upload_sessions WHERE id=$1`, id).Scan(&status, &got); err != nil || status != "pending" || got != received {
				t.Fatalf("%s: upload %s with %d bytes (%v), want pending with %d", what, status, got, err, received)
			}
		}
		waits("an upload being created", <-signedIn(pending, "POST", "/api/v1/containers/"+u.container+"/uploads", `{"declaredBytes":8,"kind":"attachment"}`))
		serving()
		id = start("attachment", "abcdefgh")
		waits("a chunk before the store is bound", during("upload_sessions", pending, func() answer { return chunk(id, 0, "abcd") }))
		live("a chunk before the store is bound", 0)
		serving()

		// A stop or a deletion refuses the step and keeps the upload, as pending does.
		refused := func(what string, a answer, code int, name string) {
			t.Helper()
			if a.code != code || !strings.Contains(a.body, `"code":"`+name+`"`) {
				t.Errorf("%s: %d %s, want %d %s", what, a.code, a.body, code, name)
			}
		}
		// deleted is an org gone for good: its purge has begun.
		deleted := func() {
			setStatus("deleted")
			must(`INSERT INTO server_settings(key,value,updated_at) VALUES('purge_fence:'||$1,'1','t') ON CONFLICT(key) DO NOTHING`, storage.DefaultOrgID)
		}

		// Step the handler past the store's binding (users), then change the org before it admits the chunk.
		boundChunk := func(change func()) answer {
			t.Helper()
			var releaseUsers func()
			done := signedIn(func() { releaseUsers = hold("users") }, "PATCH", "/api/v1/uploads/"+id, "abcd", "X-Kynotes-Chunk-Index", "0")
			blocked("users")
			releaseUploads := hold("upload_sessions")
			releaseUsers()
			blocked("upload_sessions")
			change()
			releaseUploads()
			return <-done
		}
		waits("a chunk after the store is bound", boundChunk(pending))
		live("a chunk after the store is bound", 0)
		serving()
		refused("a chunk of an org stopped meanwhile", boundChunk(stopped), 403, "org_not_active")
		live("a chunk of an org stopped meanwhile", 0)
		serving()
		refused("a chunk of an org deleted meanwhile", boundChunk(deleted), 401, "unauthenticated")
		live("a chunk of an org deleted meanwhile", 0)
		serving()

		ok("chunk 0", chunk(id, 0, "abcd"))
		waits("a repeated chunk", during("upload_sessions", pending, func() answer { return chunk(id, 0, "abcd") }))
		serving()
		ok("chunk 1", chunk(id, 1, "efgh"))
		waits("a finalize before the store is bound", during("upload_sessions", pending, func() answer { return finalize(id, "") }))
		live("a finalize before the store is bound", 8)
		serving()
		reading := func(change func()) answer {
			onPartRead.Store(&change)
			return finalize(id, "")
		}
		waits("a finalize reading its parts", reading(pending))
		live("a finalize reading its parts", 8)
		serving()
		refused("a finalize of an org stopped meanwhile", reading(stopped), 403, "org_not_active")
		live("a finalize of an org stopped meanwhile", 8)
		serving()
		refused("a finalize of an org deleted meanwhile", reading(deleted), 401, "unauthenticated")
		live("a finalize of an org deleted meanwhile", 8)
		serving()
		// The last check, in the transaction that records the attachment.
		var releaseMembers func()
		held := make(chan struct{})
		hook := func() { releaseMembers = hold("memberships"); close(held) }
		onPartRead.Store(&hook)
		committing := make(chan answer, 1)
		go func() { committing <- finalize(id, "") }()
		<-held
		blocked("memberships")
		deleted()
		releaseMembers()
		refused("a finalize committing for a deleted org", <-committing, 401, "unauthenticated")
		live("a finalize committing for a deleted org", 8)
		serving()
		ok("the same finalize once the feed is read", finalize(id, ""))
	})
}
