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

	"github.com/Busnes-app/kynotes-server/internal/auth"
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

func TestDatabaseAdmissionAnonymousBodiesDoNotBlockSessionWrites(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	const user = "usr_intake_test"
	if _, err := s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, user, "intake"); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	session, err := auth.MintSession(s.DB(), login, user, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(1))
	publicRequest := func(ip string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login-params", strings.NewReader(`{"username":"intake"}`))
		r.RemoteAddr = ip + ":1234"
		return r
	}
	first := publicRequest("192.0.2.10")
	first.AddCookie(&http.Cookie{Name: "kynotes_session", Value: strings.Repeat("A", 43)})
	finishFirst := pauseRequestBody(t, h, first, `{"username":"intake"}`)

	duplicate := httptest.NewRecorder()
	h.ServeHTTP(duplicate, publicRequest("192.0.2.10"))
	if duplicate.Code != http.StatusServiceUnavailable {
		t.Errorf("another anonymous body from the same client received %d", duplicate.Code)
	}
	finishSecond := pauseRequestBody(t, h, publicRequest("192.0.2.11"), `{"username":"intake"}`)
	assertThemeAvailable(t, h)

	admin := httptest.NewRecorder()
	h.ServeHTTP(admin, httptest.NewRequest(http.MethodGet, "/api/v1/admin/users", strings.NewReader(`{}`)))
	if admin.Code != http.StatusUnauthorized {
		t.Errorf("anonymous admin body should be refused before intake: %d %s", admin.Code, admin.Body)
	}

	write := httptest.NewRequest(http.MethodPost, "/api/v1/containers", strings.NewReader(`{"kind":"workbook","metaCiphertext":""}`))
	for _, cookie := range login.Result().Cookies() {
		write.AddCookie(cookie)
	}
	write.Header.Set("X-CSRF-Token", session.CSRF)
	out := httptest.NewRecorder()
	h.ServeHTTP(out, write)
	if out.Code != http.StatusOK {
		t.Fatalf("anonymous intake blocked an authenticated write: %d %s", out.Code, out.Body)
	}
	if a, b := finishFirst(), finishSecond(); a.Code != 200 || b.Code != 200 {
		t.Fatalf("admitted sign-in requests did not finish: %d, %d", a.Code, b.Code)
	}
	deadline := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	h.ServeHTTP(deadline, publicRequest("192.0.2.12"))
	if deadline.Code != 200 || deadline.readDeadline.Before(started) || deadline.readDeadline.After(time.Now().Add(anonymousBodyTimeout)) {
		t.Fatalf("anonymous intake did not set a short read deadline: %d %v", deadline.Code, deadline.readDeadline)
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadline time.Time
}

func (w *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.readDeadline = deadline
	return nil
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
	finish := pauseRequestBody(t, h, r, body)
	assertThemeAvailable(t, h)
	return finish()
}

func assertThemeAvailable(t *testing.T, h http.Handler) {
	t.Helper()
	unrelated := httptest.NewRecorder()
	h.ServeHTTP(unrelated, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/theme", nil))
	if unrelated.Code != http.StatusOK {
		t.Errorf("waiting for a body occupied the database slot: %d %s", unrelated.Code, unrelated.Body)
	}
}

func pauseRequestBody(t *testing.T, h http.Handler, r *http.Request, body string) func() *httptest.ResponseRecorder {
	t.Helper()
	started, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	r.Body = io.NopCloser(pausedAdmissionBody{strings.NewReader(body), sync.OnceFunc(func() {
		close(started)
		<-resume
	})})
	r.ContentLength = -1
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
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
	return func() *httptest.ResponseRecorder {
		release()
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("request did not resume after body arrived")
		}
		return out
	}
}
