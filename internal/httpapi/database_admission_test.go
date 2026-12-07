package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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

func mintAdmissionUser(t *testing.T, s *storage.Store, id, name string) (string, string) {
	t.Helper()
	if _, err := s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, id, name); err != nil {
		t.Fatal(err)
	}
	return mintAdmissionSession(t, s, id)
}

func mintAdmissionSession(t *testing.T, s *storage.Store, userID string) (string, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	sess, err := auth.MintSession(s.DB(), rec, userID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	for _, c := range rec.Result().Cookies() {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; "), sess.CSRF
}

func newAuthedWriteRequest(path, cookieHeader, csrf, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Cookie", cookieHeader)
	r.Header.Set("X-CSRF-Token", csrf)
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.7:4444"
	return r
}

func TestDatabaseAdmissionClampsMinimumSlotsWithLog(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookieA, csrfA := mintAdmissionUser(t, s, "usr_clamp_a", "clampa")
	cookieB, csrfB := mintAdmissionUser(t, s, "usr_clamp_b", "clampb")

	var logs bytes.Buffer
	cfg := config.Defaults()
	h := NewRouter(logging.New(&logs, "warn", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(1))
	logged := logs.String()
	if !strings.Contains(logged, "admission_slots_clamped") || strings.Contains(logged, "dropped_fields") {
		t.Fatalf("expected clean clamp warning log, got: %s", logged)
	}

	finishA := pauseRequestBody(t, h, newAuthedWriteRequest("/api/v1/containers", cookieA, csrfA, ""), `{"kind":"workbook","metaCiphertext":""}`)
	outB := httptest.NewRecorder()
	h.ServeHTTP(outB, newAuthedWriteRequest("/api/v1/containers", cookieB, csrfB, `{"kind":"workbook","metaCiphertext":""}`))
	if outB.Code != http.StatusOK {
		t.Fatalf("second user's write was blocked despite minimum slot clamp: %d %s", outB.Code, outB.Body)
	}
	if outA := finishA(); outA.Code != http.StatusOK {
		t.Fatalf("first user's write did not finish: %d %s", outA.Code, outA.Body)
	}
}

func TestDatabaseAdmissionVerifiedBodyShortReadDeadline(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookie, csrf := mintAdmissionUser(t, s, "usr_deadline", "deadlineuser")

	cfg := config.Defaults() // ReadTimeout = 60s
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(2))
	deadline := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	h.ServeHTTP(deadline, newAuthedWriteRequest("/api/v1/containers", cookie, csrf, `{"kind":"workbook","metaCiphertext":""}`))
	if deadline.Code != http.StatusOK {
		t.Fatalf("verified write failed: %d %s", deadline.Code, deadline.Body)
	}
	if deadline.readDeadline.Before(started) || deadline.readDeadline.After(time.Now().Add(verifiedBodyTimeout)) {
		t.Fatalf("verified body intake did not set a short read deadline: %v (started %v)", deadline.readDeadline, started)
	}

	// A shorter server ReadTimeout must not be extended.
	shortCfg := config.Defaults()
	shortCfg.Server.ReadTimeout = "2s"
	hShort := NewRouter(logging.New(io.Discard, "info", "json"), shortCfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), shortCfg, DatabaseRequestSlots(2))
	noExtend := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	hShort.ServeHTTP(noExtend, newAuthedWriteRequest("/api/v1/containers", cookie, csrf, `{"kind":"workbook","metaCiphertext":""}`))
	if noExtend.Code != http.StatusOK || !noExtend.readDeadline.IsZero() {
		t.Fatalf("shorter ReadTimeout was extended: code=%d deadline=%v", noExtend.Code, noExtend.readDeadline)
	}

	// A timed-out body read returns 408 and closes the connection.
	timeoutReq := newAuthedWriteRequest("/api/v1/containers", cookie, csrf, "")
	timeoutReq.Body = io.NopCloser(errReader{os.ErrDeadlineExceeded})
	timeoutReq.ContentLength = 100
	out := httptest.NewRecorder()
	h.ServeHTTP(out, timeoutReq)
	if out.Code != http.StatusRequestTimeout || out.Header().Get("Connection") != "close" {
		t.Fatalf("expected 408 + Connection: close on read timeout, got %d conn=%q body=%s", out.Code, out.Header().Get("Connection"), out.Body)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type blockingAdmissionWriter struct {
	*httptest.ResponseRecorder
	started chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (w *blockingAdmissionWriter) Write(p []byte) (int, error) {
	w.once.Do(func() {
		close(w.started)
		<-w.resume
	})
	return w.ResponseRecorder.Write(p)
}

func TestDatabaseAdmissionPerUserCapAcrossSessionsAndLanes(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	aCookie1, aCSRF1 := mintAdmissionUser(t, s, "usr_cap_attacker", "capattacker")
	aCookie2, aCSRF2 := mintAdmissionSession(t, s, "usr_cap_attacker")
	vCookie, vCSRF := mintAdmissionUser(t, s, "usr_cap_victim", "capvictim")

	cfg := config.Defaults()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(2))

	// 1) Body-lane per-user cap: attacker holds slot 1 with session 1; session 2 gets 503; victim still succeeds.
	finishBody := pauseRequestBody(t, h, newAuthedWriteRequest("/api/v1/containers", aCookie1, aCSRF1, ""), `{"kind":"workbook","metaCiphertext":""}`)
	dupBody := httptest.NewRecorder()
	h.ServeHTTP(dupBody, newAuthedWriteRequest("/api/v1/containers", aCookie2, aCSRF2, `{"kind":"workbook","metaCiphertext":""}`))
	if dupBody.Code != http.StatusServiceUnavailable {
		t.Fatalf("attacker's second session was allowed to consume the last body slot: %d %s", dupBody.Code, dupBody.Body)
	}
	victimWrite := httptest.NewRecorder()
	h.ServeHTTP(victimWrite, newAuthedWriteRequest("/api/v1/containers", vCookie, vCSRF, `{"kind":"workbook","metaCiphertext":""}`))
	if victimWrite.Code != http.StatusOK {
		t.Fatalf("victim write failed while attacker stalled body lane: %d %s", victimWrite.Code, victimWrite.Body)
	}
	if out := finishBody(); out.Code != http.StatusOK {
		t.Fatalf("attacker first body did not finish: %d %s", out.Code, out.Body)
	}

	// 2) API-lane per-user cap: attacker stalls response on session 1; session 2 gets 503; victim read+write succeed.
	bw := &blockingAdmissionWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r := httptest.NewRequest(http.MethodGet, "/api/v1/containers", nil)
		r.Header.Set("Cookie", aCookie1)
		h.ServeHTTP(bw, r)
	}()
	<-bw.started
	dupAPI := httptest.NewRecorder()
	r2 := httptest.NewRequest(http.MethodGet, "/api/v1/containers", nil)
	r2.Header.Set("Cookie", aCookie2)
	h.ServeHTTP(dupAPI, r2)
	if dupAPI.Code != http.StatusServiceUnavailable {
		close(bw.resume)
		<-done
		t.Fatalf("attacker's second session was allowed to consume the last API slot: %d %s", dupAPI.Code, dupAPI.Body)
	}
	victimRead := httptest.NewRecorder()
	vr := httptest.NewRequest(http.MethodGet, "/api/v1/containers", nil)
	vr.Header.Set("Cookie", vCookie)
	h.ServeHTTP(victimRead, vr)
	if victimRead.Code != http.StatusOK {
		close(bw.resume)
		<-done
		t.Fatalf("victim read failed while attacker held API slot: %d %s", victimRead.Code, victimRead.Body)
	}
	victimWrite2 := httptest.NewRecorder()
	h.ServeHTTP(victimWrite2, newAuthedWriteRequest("/api/v1/containers", vCookie, vCSRF, `{"kind":"workbook","metaCiphertext":""}`))
	if victimWrite2.Code != http.StatusOK {
		close(bw.resume)
		<-done
		t.Fatalf("victim write failed while attacker held API slot: %d %s", victimWrite2.Code, victimWrite2.Body)
	}
	close(bw.resume)
	<-done
	if bw.Code != http.StatusOK {
		t.Fatalf("attacker first read did not finish: %d", bw.Code)
	}
}

func TestUserAdmissionPoolCleansIdleEntries(t *testing.T) {
	p := newUserAdmissionPool(1, 2)
	rel, ok := p.admit(t.Context(), "usr_1")
	if !ok {
		t.Fatal("first admit failed")
	}
	if _, ok := p.tryAdmit("usr_1"); ok {
		t.Fatal("tryAdmit exceeded cap")
	}
	rel()
	rel() // idempotent
	p.mu.Lock()
	remaining := len(p.users)
	p.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected idle user entry cleaned up, remaining=%d", remaining)
	}
}

// Inverted audit F-2-03 PoC (r25_tcp_body_lane_test.go): real http.Server over a unix socket with
// production 60s ReadTimeout. One signed-in user stalls a verified body on session 1 and tries to
// occupy a second slot with session 2; another user's writes still succeed, the attacker's second
// slow body gets 503, and the stalled verified body is cut off by verifiedBodyTimeout (~5s << 60s).
func TestDatabaseAdmissionSlowLorisVerifiedBodyRealServer(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	aCookie1, aCSRF1 := mintAdmissionUser(t, s, "usr_attacker_tcp", "attacker_tcp")
	aCookie2, aCSRF2 := mintAdmissionSession(t, s, "usr_attacker_tcp")
	vCookie, vCSRF := mintAdmissionUser(t, s, "usr_victim_tcp", "victim_tcp")

	cfg := config.Defaults() // ReadTimeout = 60s
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(4-3))

	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
	}

	// Attacker session 1: send headers + 1 byte of a 1000-byte body, then stall.
	conn1, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.Close()
	if _, err := fmt.Fprintf(conn1, "POST /api/v1/anything HTTP/1.1\r\nHost: x\r\nCookie: %s\r\nX-CSRF-Token: %s\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{", aCookie1, aCSRF1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	// Attacker session 2: attempts to occupy the second slot; per-user cap must refuse with 503.
	conn2, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	if _, err := fmt.Fprintf(conn2, "POST /api/v1/anything HTTP/1.1\r\nHost: x\r\nCookie: %s\r\nX-CSRF-Token: %s\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{", aCookie2, aCSRF2); err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	if err != nil {
		t.Fatalf("reading attacker session 2 response: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("attacker second session got %d, want 503", resp2.StatusCode)
	}

	// Victim writes must keep succeeding while attacker session 1 is stalled.
	doWrite := func(cookie, csrf string) int {
		req, _ := http.NewRequest(http.MethodPost, "http://x/api/v1/containers", strings.NewReader(`{"kind":"workbook","metaCiphertext":""}`))
		req.Header.Set("Cookie", cookie)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for i := range 4 {
		if code := doWrite(vCookie, vCSRF); code != http.StatusOK {
			t.Fatalf("victim write %d during slow-loris stall returned %d, want 200", i, code)
		}
	}

	// Attacker session 1 must be cut off by verifiedBodyTimeout (~5s), far before the 60s ReadTimeout.
	_ = conn1.SetReadDeadline(time.Now().Add(verifiedBodyTimeout + 3*time.Second))
	resp1, err := http.ReadResponse(bufio.NewReader(conn1), nil)
	if err != nil {
		t.Fatalf("stalled verified body was not cut off by short read deadline: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("stalled verified body got %d, want 408", resp1.StatusCode)
	}

	// Once timed out, attacker's slot is released and a normal write succeeds.
	if code := doWrite(aCookie1, aCSRF1); code != http.StatusOK {
		t.Fatalf("attacker normal write after timeout returned %d, want 200", code)
	}
}

func TestDatabaseAdmissionStreamedBodySharesPerUserCapAndDeadline(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	aCookie, aCSRF := mintAdmissionUser(t, s, "usr_stream_attacker", "streamattacker")
	vCookie, vCSRF := mintAdmissionUser(t, s, "usr_stream_victim", "streamvictim")

	streamHit := make(chan struct{}, 1)
	streamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/objects/") {
			_, admitted := readStreamedBody(w, r, func() error {
				_, err := io.ReadAll(r.Body)
				return err
			})
			if !admitted {
				return
			}
			select {
			case streamHit <- struct{}{}:
			default:
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	cfg := config.Defaults()
	h := limitDatabaseRequests(logging.New(io.Discard, "info", "json"), DatabaseRequestSlots(2), cfg.Server.MaxRequestBytes, cfg.Server, s.DB(), streamHandler)

	// Attacker stalls a control body; a concurrent streamed ciphertext upload by the same user must get 503.
	finishControl := pauseRequestBody(t, h, newAuthedWriteRequest("/api/v1/containers", aCookie, aCSRF, ""), `{}`)
	streamReq := httptest.NewRequest(http.MethodPut, "/api/v1/objects/obj_test", strings.NewReader("ciphertext"))
	streamReq.Header.Set("Cookie", aCookie)
	streamRec := httptest.NewRecorder()
	h.ServeHTTP(streamRec, streamReq)
	if streamRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("same user's streamed upload bypassed per-user body cap: %d %s", streamRec.Code, streamRec.Body)
	}
	// Victim's streamed upload still succeeds and gets a short read deadline (< 60s ReadTimeout).
	victimStream := httptest.NewRequest(http.MethodPut, "/api/v1/objects/obj_victim", strings.NewReader("ciphertext"))
	victimStream.Header.Set("Cookie", vCookie)
	victimStream.Header.Set("X-CSRF-Token", vCSRF)
	deadline := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	h.ServeHTTP(deadline, victimStream)
	if deadline.Code != http.StatusOK {
		t.Fatalf("victim streamed upload failed while attacker stalled control body: %d %s", deadline.Code, deadline.Body)
	}
	if deadline.readDeadline.Before(started) || deadline.readDeadline.After(time.Now().Add(streamedBodyTimeout)) {
		t.Fatalf("streamed upload did not set a short read deadline: %v (started %v)", deadline.readDeadline, started)
	}
	if out := finishControl(); out.Code != http.StatusOK {
		t.Fatalf("attacker control body did not finish: %d", out.Code)
	}
	// A timed-out streamed upload returns 408 and closes the connection without reacquiring a DB slot.
	timedOutStream := httptest.NewRequest(http.MethodPut, "/api/v1/objects/obj_timeout", errReader{os.ErrDeadlineExceeded})
	timedOutStream.Header.Set("Cookie", vCookie)
	timedOutRec := httptest.NewRecorder()
	h.ServeHTTP(timedOutRec, timedOutStream)
	if timedOutRec.Code != http.StatusRequestTimeout || timedOutRec.Header().Get("Connection") != "close" {
		t.Fatalf("expected 408 + Connection: close on streamed body timeout, got %d conn=%q body=%s", timedOutRec.Code, timedOutRec.Header().Get("Connection"), timedOutRec.Body)
	}
}
