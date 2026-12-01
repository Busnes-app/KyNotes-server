package httpapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func TestReplicaOrgWriteAdmission(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs KYNOTES_TEST_DATABASE_URL")
	}
	p, b, cid, _ := orgBWriter(t)
	db := replicaDB(t, p.db)
	db.SetMaxOpenConns(1)
	var pid int
	if err := db.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, nil, db, cfg,
		storage.ObjectStores(func(context.Context, string) (*blobstore.Objects, error) {
			return &blobstore.Objects{}, nil // Reserving an upload does not call S3.
		}))
	post := func(ctx context.Context, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, b.url+path, strings.NewReader(body)).WithContext(ctx)
		for _, cookie := range b.hc.Jar.Cookies(req.URL) {
			req.AddCookie(cookie)
			if cookie.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", cookie.Value)
			}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	upload := func(ctx context.Context) *httptest.ResponseRecorder {
		return post(ctx, "/api/v1/containers/"+cid+"/uploads", `{"declaredBytes":64,"kind":"attachment"}`)
	}
	grant(t, p, "org_b", 128, time.Now().Add(time.Hour))

	t.Run("unrelated-org-progress", func(t *testing.T) {
		a, err := p.db.BeginTx(storage.OrgWrite(t.Context(), storage.DefaultOrgID), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Rollback()
		if _, err := a.Exec(`UPDATE orgs SET revision=revision+1 WHERE id=?`, storage.DefaultOrgID); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if w := upload(ctx); w.Code != http.StatusOK {
			t.Fatalf("org B could not reserve quota while org A held a writer: %d %s", w.Code, w.Body)
		}
		if w := post(ctx, "/api/v1/containers", `{"kind":"workbook"}`); w.Code != http.StatusOK {
			t.Fatalf("org B could not create a container while org A held a writer: %d %s", w.Code, w.Body)
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE event='container.create' AND org_id='org_b'`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("org B create audits while A was held=%d err=%v", n, err)
		}
	})

	t.Run("same-org-last-reservation", func(t *testing.T) {
		if _, err := db.Exec(`DELETE FROM upload_sessions WHERE org_id='org_b'`); err != nil {
			t.Fatal(err)
		}
		grant(t, p, "org_b", 64, time.Now().Add(time.Hour))
		a, err := p.db.BeginTx(storage.OrgWrite(t.Context(), "org_b"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Rollback()
		if _, err := a.Exec(`INSERT INTO upload_sessions(id,user_id,container_id,org_id,declared_bytes,chunk_bytes,created_at,updated_at,expires_at) VALUES(?,?,?,'org_b',64,64,'t','t','2099-01-01T00:00:00Z')`, mint(t, "ups"), b.id, cid); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		done := make(chan struct{})
		var w *httptest.ResponseRecorder
		go func() {
			defer close(done)
			w = upload(ctx)
		}()
		defer func() { cancel(); <-done }()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var waiting bool
			if err := p.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=? AND wait_event='advisory')`, pid).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			select {
			case <-done:
				t.Fatalf("same-org reservation did not wait: %d %s", w.Code, w.Body)
			case <-ctx.Done():
				t.Fatal("same-org request never reached its writer key")
			case <-tick.C:
			}
		}
		if err := a.Commit(); err != nil {
			t.Fatal(err)
		}
		<-done
		if w.Code != http.StatusRequestEntityTooLarge || errorCode(t, w.Body.String()) != "quota_exceeded" {
			t.Fatalf("reservation did not see the committed charge: %d %s", w.Code, w.Body)
		}
		used, err := storage.OrgChargedBytes(db, db, "org_b", "")
		if err != nil || used != 64 {
			t.Fatalf("committed org charge=%d err=%v", used, err)
		}
	})
}
