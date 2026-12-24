package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// storedUploads is a replica with one database connection, one request slot and an object store that hook sees.
func storedUploads(t *testing.T, hook func(http.ResponseWriter, *http.Request) bool) (*uploadClient, storage.ObjectStores) {
	t.Helper()
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	u := newUploadClient(t)
	toMultiMode(t, u.db, "org_staff")
	if _, err := u.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES(?,100000000,'2099-01-01T00:00:00Z',1)`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	u.db.SetMaxOpenConns(1)
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.Limits.ChunkBytes, cfg.Limits.AttachmentMaxBytes = 4, 100
	cfg.RateLimit.UploadPerMinute = 10000
	cfg.DataDir = t.TempDir()
	stores := memoryS3(t, cfg.DataDir, hook)
	server := httptest.NewServer(NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, cfg, stores, DatabaseRequestSlots(1)))
	t.Cleanup(server.Close)
	u.url = server.URL
	return u, stores
}

func (u *uploadClient) begin(t *testing.T, kind, declared string) string {
	t.Helper()
	code, out := status(t, u.do(t, "POST", "/api/v1/containers/"+u.container+"/uploads", fmt.Appendf(nil, `{"declaredBytes":%d,"expectedDigest":"%x","kind":%q}`, len(declared), sha256.Sum256([]byte(declared)), kind), true))
	var v struct{ UploadID string }
	if code != 200 || json.Unmarshal([]byte(out), &v) != nil {
		t.Fatalf("begin: %d %s", code, out)
	}
	return v.UploadID
}

func (u *uploadClient) parts(t *testing.T, stores storage.ObjectStores, id string) (n int) {
	t.Helper()
	o, err := stores(t.Context(), storage.DefaultOrgID)
	if err != nil {
		t.Fatal(err)
	}
	for i := range int64(3) {
		if f, _, err := o.OpenPart(t.Context(), id, i); err == nil {
			_ = f.Close()
			n++
		}
	}
	return n
}

// During every call to storage that an upload or a save makes, the replica's only database connection and
// its only request slot serve somebody else.
func TestNoStorageCallHoldsASlotOrAConnection(t *testing.T) {
	var u *uploadClient
	var calls atomic.Int32
	var watching atomic.Bool
	u, _ = storedUploads(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if !watching.Load() {
			return false
		}
		calls.Add(1)
		ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
		defer cancel()
		var one int
		if err := u.db.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
			t.Errorf("%s %s: the connection is taken: %v", r.Method, r.URL.Path, err)
		}
		if res := <-u.request(t, "GET", "/api/v1/containers", ""); res[0] != "200" {
			t.Errorf("%s %s: the slot is taken: %s", r.Method, r.URL.Path, res)
		}
		return false
	})
	watching.Store(true)
	defer watching.Store(false)
	step := func(name string, want int, res *http.Response) string {
		t.Helper()
		before := calls.Swap(0)
		code, out := status(t, res)
		if code != want {
			t.Fatalf("%s: %d %s", name, code, out)
		}
		if before == 0 {
			t.Fatalf("%s: no call to storage", name)
		}
		return out
	}
	finish := func(id string) *http.Response {
		return u.do(t, "POST", "/api/v1/uploads/"+id+"/finalize", fmt.Appendf(nil, `{"metadataCiphertext":"","keyGeneration":%d}`, u.generation), true)
	}
	for _, name := range []string{"new file", "the same file again"} {
		id := u.begin(t, "attachment", "abcdefgh")
		step("first chunk", 200, u.chunk(t, id, 0, "abcd"))
		step("repeated chunk", 200, u.chunk(t, id, 0, "abcd"))
		step("repeated chunk with other bytes", 409, u.chunk(t, id, 0, "abcx"))
		step("last chunk", 200, u.chunk(t, id, 1, "efgh"))
		step(name, 200, finish(id))
	}
	preview := u.begin(t, "preview", "tiny")
	step("preview chunk", 200, u.chunk(t, preview, 0, "tiny"))
	step("preview", 200, finish(preview))
	cancelled := u.begin(t, "attachment", "abcdefgh")
	step("chunk", 200, u.chunk(t, cancelled, 0, "abcd"))
	step("cancel", 204, u.do(t, "DELETE", "/api/v1/uploads/"+cancelled, nil, true))
	ended := u.begin(t, "attachment", "abcdefgh")
	step("chunk", 200, u.chunk(t, ended, 0, "abcd"))
	step("a chunk that can't belong", 413, u.chunk(t, ended, 1, "e"))
	other := u.begin(t, "attachment", "good")
	step("chunk", 200, u.chunk(t, other, 0, "oops"))
	step("other bytes than declared", 422, finish(other))
}

// Only a wrong size or digest ends an upload. Whatever else goes wrong at the storage is 503, changes
// nothing, and the same request succeeds afterwards.
func TestAStorageFaultLeavesTheUploadPending(t *testing.T) {
	var u *uploadClient
	var stores storage.ObjectStores
	type fault struct {
		method, path string // "LIST" is a GET of the bucket
		answer       string // "500", "404", "cut" (the answer breaks off), "other" (other bytes) or "turn" (another replica took the upload over)
	}
	var active atomic.Pointer[fault]
	var hits atomic.Int32
	u, stores = storedUploads(t, func(w http.ResponseWriter, r *http.Request) bool {
		f := active.Load()
		method := r.Method
		if r.URL.Query().Has("list-type") {
			method = "LIST"
		}
		if f == nil || method != f.method || !strings.Contains(r.URL.Path+"?"+r.URL.Query().Get("prefix"), f.path) {
			return false
		}
		hits.Add(1)
		switch f.answer {
		case "500", "404":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(map[string]int{"500": 500, "404": 404}[f.answer])
		case "cut":
			w.Header().Set("Content-Length", "4")
			_, _ = w.Write([]byte("ab"))
			panic(http.ErrAbortHandler)
		case "other":
			w.Header().Set("Content-Length", "4")
			_, _ = w.Write([]byte("zzzz"))
		case "turn":
			if _, err := u.db.Exec(`UPDATE replica_blob_publishes SET lease_id='another' WHERE digest LIKE 'upload/%'`); err != nil {
				t.Error(err)
			}
			return false
		}
		return true
	})
	const parts, blobs = "/uploads/", "/blobs/"
	finish := func(id string) *http.Response {
		return u.do(t, "POST", "/api/v1/uploads/"+id+"/finalize", fmt.Appendf(nil, `{"metadataCiphertext":"","keyGeneration":%d}`, u.generation), true)
	}
	content := 0
	fresh := func() string { content++; return fmt.Sprintf("%04d", content) }
	stored := func(t *testing.T, body string) string {
		t.Helper()
		id := u.begin(t, "attachment", body)
		if code, out := status(t, u.chunk(t, id, 0, body)); code != 200 {
			t.Fatalf("chunk: %d %s", code, out)
		}
		return id
	}
	chunk := func(t *testing.T) (string, func() *http.Response) {
		body := fresh()
		id := u.begin(t, "attachment", body)
		return id, func() *http.Response { return u.chunk(t, id, 0, body) }
	}
	repeat := func(t *testing.T) (string, func() *http.Response) {
		body := fresh()
		id := stored(t, body)
		return id, func() *http.Response { return u.chunk(t, id, 0, body) }
	}
	finalize := func(t *testing.T) (string, func() *http.Response) {
		id := stored(t, fresh())
		return id, func() *http.Response { return finish(id) }
	}
	duplicate := func(t *testing.T) (string, func() *http.Response) {
		body := fresh()
		if code, out := status(t, finish(stored(t, body))); code != 200 {
			t.Fatalf("first: %d %s", code, out)
		}
		id := stored(t, body)
		return id, func() *http.Response { return finish(id) }
	}
	for _, c := range []struct {
		name  string
		setup func(*testing.T) (string, func() *http.Response)
		fault fault
	}{
		{"chunk", chunk, fault{"LIST", parts, "500"}},
		{"chunk", chunk, fault{"HEAD", parts, "500"}},
		{"chunk", chunk, fault{"PUT", parts, "500"}},
		{"repeated chunk", repeat, fault{"GET", parts, "500"}},
		{"repeated chunk", repeat, fault{"GET", parts, "cut"}},
		{"finalize", finalize, fault{"GET", parts, "500"}},
		{"finalize", finalize, fault{"GET", parts, "404"}},
		{"finalize", finalize, fault{"GET", parts, "cut"}},
		{"finalize", finalize, fault{"PUT", blobs, "500"}},
		{"finalize of a known file", duplicate, fault{"HEAD", blobs, "500"}},
		{"finalize of a known file", duplicate, fault{"GET", blobs, "500"}},
		{"finalize of a known file", duplicate, fault{"GET", blobs, "cut"}},
		{"finalize of a known file", duplicate, fault{"GET", blobs, "other"}},
		{"chunk", chunk, fault{"PUT", parts, "turn"}},
		{"finalize", finalize, fault{"PUT", blobs, "turn"}},
		{"finalize of a known file", duplicate, fault{"HEAD", blobs, "turn"}},
	} {
		t.Run(fmt.Sprintf("%s, %s %s", c.name, c.fault.method, c.fault.answer), func(t *testing.T) {
			id, send := c.setup(t)
			before := u.parts(t, stores, id)
			if c.fault == (fault{"PUT", parts, "turn"}) {
				before = 1 // stored, but not counted: sent again, it is the same
			}
			_, received := u.session(t, id)
			hits.Store(0)
			active.Store(&c.fault)
			res := send()
			retry := res.Header.Get("Retry-After")
			code, out := status(t, res)
			active.Store(nil)
			if hits.Load() == 0 {
				t.Fatal("the fault wasn't met")
			}
			if state, now := u.session(t, id); code != 503 || retry == "" || state != "pending" || now != received || u.parts(t, stores, id) != before {
				t.Fatalf("%d %s, Retry-After %q; upload %s with %d bytes and %d parts", code, out, retry, state, now, u.parts(t, stores, id))
			}
			if _, err := u.db.Exec(`DELETE FROM replica_blob_publishes WHERE lease_id='another'`); err != nil {
				t.Fatal(err)
			}
			if code, out := status(t, send()); code != 200 {
				t.Fatalf("sent again: %d %s", code, out)
			}
		})
	}
	t.Run("a part of another size", func(t *testing.T) {
		id := stored(t, fresh())
		o, err := stores(t.Context(), storage.DefaultOrgID)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.DeleteParts(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := o.PutPart(t.Context(), id, 0, strings.NewReader("ab"), 2); err != nil {
			t.Fatal(err)
		}
		if code, out := status(t, finish(id)); code != 422 {
			t.Fatalf("%d %s", code, out)
		}
		if state, _ := u.session(t, id); state != "failed" || u.parts(t, stores, id) != 0 {
			t.Fatalf("upload %s with %d parts", state, u.parts(t, stores, id))
		}
	})
}

// Slow uploads take neither the slots nor the places of downloads; one person has four at a time. Giving
// one up doesn't wait for its chunk, which then isn't counted and drops its parts.
func TestSlowUploadsLeaveRoomForEverybody(t *testing.T) {
	entered, release := make(chan struct{}, 8), make(chan struct{})
	var slow atomic.Bool
	u, stores := storedUploads(t, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.Method == "PUT" && slow.Load() {
			entered <- struct{}{}
			<-release
		}
		return false
	})
	free := sync.OnceFunc(func() { close(release) })
	defer free()
	id := u.begin(t, "attachment", "file")
	if code, out := status(t, u.chunk(t, id, 0, "file")); code != 200 {
		t.Fatalf("chunk: %d %s", code, out)
	}
	res := u.do(t, "POST", "/api/v1/uploads/"+id+"/finalize", fmt.Appendf(nil, `{"metadataCiphertext":"","keyGeneration":%d}`, u.generation), true)
	var att struct{ AttachmentID string }
	if err := json.NewDecoder(res.Body).Decode(&att); err != nil || res.StatusCode != 200 {
		t.Fatalf("finalize: %d %v", res.StatusCode, err)
	}
	res.Body.Close()
	uploads := []string{}
	for range maxPerUserBlobTransfers + 1 {
		uploads = append(uploads, u.begin(t, "attachment", "abcdefgh"))
	}
	slow.Store(true)
	chunks := []<-chan [2]string{}
	for _, id := range uploads[:maxPerUserBlobTransfers] {
		chunks = append(chunks, u.request(t, "PATCH", "/api/v1/uploads/"+id, "abcd"))
		<-entered
	}
	if res := <-u.request(t, "GET", "/api/v1/attachments/"+att.AttachmentID, ""); res != [2]string{"200", "file"} {
		t.Errorf("a download beside slow uploads: %s", res)
	}
	if res := <-u.request(t, "PATCH", "/api/v1/uploads/"+uploads[maxPerUserBlobTransfers], "abcd"); res[0] != "503" {
		t.Errorf("one person's fifth transfer: %s", res)
	}
	if res := <-u.request(t, "DELETE", "/api/v1/uploads/"+uploads[0], ""); res[0] != "204" {
		t.Errorf("giving up during a chunk: %s", res)
	}
	slow.Store(false)
	free()
	for i, want := range []string{"410", "200", "200", "200"} {
		if res := <-chunks[i]; res[0] != want {
			t.Errorf("chunk %d: %s, want %s", i, res, want)
		}
	}
	if n := u.parts(t, stores, uploads[0]); n != 0 {
		t.Errorf("%d parts of the upload given up", n)
	}
	if code, out := status(t, u.chunk(t, uploads[maxPerUserBlobTransfers], 0, "abcd")); code != 200 {
		t.Errorf("the refused chunk again: %d %s", code, out)
	}
}
