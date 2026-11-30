package httpapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func TestDatabaseAdmissionQueuesAndBoundsWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newDatabaseAdmission(1)
		if !a.admit(t.Context()) {
			t.Fatal("free slot refused")
		}
		waiting := make(chan bool, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { waiting <- a.admit(ctx) }()
		synctest.Wait()
		start := time.Now()
		if a.admit(t.Context()) || time.Since(start) != 0 {
			t.Fatal("full queue did not reject immediately")
		}
		cancel()
		if <-waiting {
			t.Fatal("cancelled waiter was admitted")
		}
		if a.admit(t.Context()) || time.Since(start) != databaseAdmissionWait {
			t.Fatal("queue without a free slot did not time out")
		}
		go func() { waiting <- a.admit(t.Context()) }()
		synctest.Wait()
		<-a.active
		if !<-waiting {
			t.Fatal("queued request did not take the released slot")
		}
		<-a.active
	})
}

func TestDatabaseAdmissionSlowAdminBodyDoesNotBlockReads(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg := config.Defaults()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(1))
	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", nil)
	res := serveWithPausedBody(t, h, r, "{}")
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated admin route returned %d: %s", res.Code, res.Body)
	}
}

type pausedAdmissionBody struct {
	io.Reader
	onRead func()
}

func (b pausedAdmissionBody) Read(p []byte) (int, error) {
	b.onRead()
	return b.Reader.Read(p)
}

func serveWithPausedBody(t *testing.T, h http.Handler, r *http.Request, body string) *httptest.ResponseRecorder {
	t.Helper()
	started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	r.Body = io.NopCloser(pausedAdmissionBody{strings.NewReader(body), sync.OnceFunc(func() {
		close(started)
		<-resume
	})})
	r.ContentLength = -1
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	out := httptest.NewRecorder()
	go func() {
		defer close(done)
		h.ServeHTTP(out, r.WithContext(ctx))
	}()
	select {
	case <-started:
	case <-done:
		t.Fatalf("request did not read its body: %d %s", out.Code, out.Body)
	case <-ctx.Done():
		t.Fatal("request did not start reading")
	}
	unrelated := httptest.NewRecorder()
	h.ServeHTTP(unrelated, httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/theme", nil))
	if unrelated.Code != http.StatusOK {
		t.Errorf("waiting for a body occupied the database slot: %d %s", unrelated.Code, unrelated.Body)
	}
	release()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("request did not resume after body arrived")
	}
	return out
}
