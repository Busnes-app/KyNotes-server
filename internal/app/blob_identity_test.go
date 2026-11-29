package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/backup"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// fakeObjects is a conditional-PUT object store: If-None-Match: * and If-Match on the ETag.
func fakeObjects(t *testing.T) *shareds3.Client {
	t.Helper()
	var mu sync.Mutex
	objects := map[string][]byte{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, ok := objects[r.URL.Path]
		etag := fmt.Sprintf(`"%x"`, body)
		switch r.Method {
		case "GET", "HEAD":
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("ETag", etag)
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			w.Write(body)
		case "PUT":
			if (r.Header.Get("If-None-Match") == "*" && ok) || (r.Header.Get("If-Match") != "" && (!ok || r.Header.Get("If-Match") != etag)) {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			objects[r.URL.Path] = raw
			w.Header().Set("ETag", fmt.Sprintf(`"%x"`, raw))
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(server.Close)
	client, err := shareds3.New(shareds3.Config{Endpoint: server.URL, Bucket: "bucket", AccessKey: "access", SecretKey: "secret", HTTP: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// KyNotes H2: docs/RESTORE.md's sequence (prepare the restored database, stop the old install,
// adopt --confirm-cutover) works as written on a fresh restore, with no start in between.
func TestBlobCutoverAdoptsAFreshRestoreAsDocumented(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	st, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'; INSERT INTO server_settings(key,value,updated_at) VALUES('staff_org_id','org_staff',''),('region','us-east-2','')`); err != nil {
		t.Fatal(err)
	}
	ctx, db, client := context.Background(), st.DB(), fakeObjects(t)
	control, err := blobstore.ControlPrefix(blobstore.DefaultAppPrefix, "us-east-2")
	if err != nil {
		t.Fatal(err)
	}
	read := controlReader(client, control)
	start := func() error { // what Serve's replica startup does
		return blobstore.VerifySharedIdentity(ctx, db, read, func(ctx context.Context, name string, raw []byte) error {
			_, err := client.PutIfAbsent(ctx, control+name, bytes.NewReader(raw), int64(len(raw)))
			return err
		})
	}
	if err := start(); err != nil {
		t.Fatalf("live install start: %v", err)
	}
	if err := backup.PreparePostgresRestore(ctx, st); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := db.QueryRow(`SELECT value FROM server_settings WHERE key='blob_store_id'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := blobCutover(ctx, db, client, control, id, &out); err != nil {
		t.Fatalf("adopt --confirm-cutover on a fresh restore: %v", err)
	}
	if err := start(); err != nil {
		t.Fatalf("restored database refused after cutover: %v", err)
	}
	if err := blobstore.CheckLineage(ctx, db, read); err != nil {
		t.Fatalf("restored database does not hold the lineage: %v", err)
	}
	// Still fail-closed: a database whose store-id is not the store's mints nothing and adopts nothing.
	if _, err := db.Exec(`DELETE FROM server_settings WHERE key='blob_lineage'`); err != nil {
		t.Fatal(err)
	}
	if err := blobCutover(ctx, db, client, control, "another-store", &out); err == nil {
		t.Fatal("a foreign database adopted the store")
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM server_settings WHERE key='blob_lineage'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a refused cutover minted a lineage: %d %v", n, err)
	}
}
