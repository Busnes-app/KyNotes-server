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
	"sync/atomic"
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
		if a.admit(t.Context()) || time.Since(start) != intakeAdmissionWait {
			t.Fatal("queue without a free slot did not time out")
		}
		go func() { waiting <- a.admit(t.Context()) }()
		synctest.Wait()
		// A 350ms micro-burst must succeed cleanly without returning 503 while still bounding
		// worst-case queuing at intakeAdmissionWait (650ms).
		time.Sleep(350 * time.Millisecond)
		<-a.active
		if !<-waiting {
			t.Fatal("queued request did not survive a 350ms micro-burst and take the released slot")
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
	if !deadline.finalDeadline.IsZero() {
		t.Fatalf("anonymous intake did not clear read deadline after buffering: %v", deadline.finalDeadline)
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadline  time.Time
	finalDeadline time.Time
}

func (w *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	if !deadline.IsZero() && w.readDeadline.IsZero() {
		w.readDeadline = deadline
	}
	w.finalDeadline = deadline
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
	if deadline.readDeadline.Before(started) || deadline.readDeadline.After(time.Now().Add(verifiedBodyIdleTimeout)) {
		t.Fatalf("verified body intake did not set a short read deadline: %v (started %v)", deadline.readDeadline, started)
	}
	if !deadline.finalDeadline.IsZero() {
		t.Fatalf("verified body intake did not clear read deadline after buffering: %v", deadline.finalDeadline)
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
	p := newUserAdmissionPool(1, 2, intakeAdmissionWait)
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

	// Attacker session 1 must be cut off by verifiedBodyIdleTimeout (~5s), far before the 60s ReadTimeout.
	_ = conn1.SetReadDeadline(time.Now().Add(verifiedBodyIdleTimeout + 3*time.Second))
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
			_, admitted := readStreamedBody(w, r, func(body io.Reader) error {
				_, err := io.ReadAll(body)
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
	// Victim's streamed upload still succeeds, sets a short read deadline, and clears it after EOF.
	victimStream := httptest.NewRequest(http.MethodPut, "/api/v1/objects/obj_victim", strings.NewReader("ciphertext"))
	victimStream.Header.Set("Cookie", vCookie)
	victimStream.Header.Set("X-CSRF-Token", vCSRF)
	deadline := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	h.ServeHTTP(deadline, victimStream)
	if deadline.Code != http.StatusOK {
		t.Fatalf("victim streamed upload failed while attacker stalled control body: %d %s", deadline.Code, deadline.Body)
	}
	if deadline.readDeadline.Before(started) || deadline.readDeadline.After(time.Now().Add(streamedBodyIdleTimeout)) {
		t.Fatalf("streamed upload did not set a short read deadline: %v (started %v)", deadline.readDeadline, started)
	}
	if !deadline.finalDeadline.IsZero() {
		t.Fatalf("streamed upload did not clear read deadline after EOF: %v", deadline.finalDeadline)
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
	// A streamed read that stops before EOF (e.g. LimitReader on oversized upload) must NOT clear the read deadline.
	shortReadHandler := limitDatabaseRequests(logging.New(io.Discard, "info", "json"), DatabaseRequestSlots(2), cfg.Server.MaxRequestBytes, cfg.Server, s.DB(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, admitted := readStreamedBody(w, r, func(body io.Reader) error {
			_, err := io.ReadAll(io.LimitReader(body, 4))
			return err
		})
		if !admitted {
			return
		}
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	overReq := httptest.NewRequest(http.MethodPatch, "/api/v1/uploads/ups_short", strings.NewReader("0123456789"))
	overReq.Header.Set("Cookie", vCookie)
	overRec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	shortReadHandler.ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusRequestEntityTooLarge || overRec.finalDeadline.IsZero() || overRec.Header().Get("Connection") != "close" {
		t.Fatalf("partial streamed read cleared deadline or omitted Connection: close: code=%d final=%v conn=%q", overRec.Code, overRec.finalDeadline, overRec.Header().Get("Connection"))
	}
}

// Real http.Server proof for Security P2 and Reviewer Guide:
// 1) A steady ~100 KiB/s streamed ciphertext PUT lasting longer than streamedBodyIdleTimeout (5s) succeeds (200).
// 2) A stalled streamed ciphertext PUT that stops sending after headers is cut off with 408 in ~5s (<< 60s ReadTimeout).
// 3) A verified control POST whose handler runs longer than verifiedBodyIdleTimeout (5s) after a fast body is NOT cancelled.
func TestDatabaseAdmissionStreamedBodySteadyUploadAndStall(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cookie1, _ := mintAdmissionUser(t, s, "usr_stream_steady", "streamsteady")
	cookie2, _ := mintAdmissionUser(t, s, "usr_stream_stall", "streamstall")
	cookie3, csrf3 := mintAdmissionUser(t, s, "usr_slow_handler", "slowhandler")
	cookie4, _ := mintAdmissionUser(t, s, "usr_stream_over", "streamover")

	const testChunkLimit int64 = 1024
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/v1/objects/"):
			var got int64
			err, admitted := readStreamedBody(w, r, func(body io.Reader) error {
				n, e := io.Copy(io.Discard, body)
				got = n
				return e
			})
			if !admitted {
				return
			}
			if err != nil {
				WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error())
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "%d", got)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v1/uploads/"):
			var body []byte
			err, admitted := readStreamedBody(w, r, func(raw io.Reader) error {
				var e error
				body, e = io.ReadAll(io.LimitReader(raw, testChunkLimit+1))
				return e
			})
			if !admitted {
				return
			}
			if err != nil || int64(len(body)) > testChunkLimit {
				WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "payload too large")
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/slow-handler":
			// Wait past verifiedBodyIdleTimeout after body was already buffered; r.Context() must stay alive.
			timer := time.NewTimer(verifiedBodyIdleTimeout + 500*time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				w.WriteHeader(http.StatusOK)
			case <-r.Context().Done():
				w.WriteHeader(http.StatusRequestTimeout)
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	cfg := config.Defaults() // ReadTimeout = 60s
	h := limitDatabaseRequests(logging.New(io.Discard, "info", "json"), DatabaseRequestSlots(4), cfg.Server.MaxRequestBytes, cfg.Server, s.DB(), handler)
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
		},
	}

	// Run steady streamed upload, stalled streamed upload, slow post-body handler, and oversized stalled PATCH concurrently.
	const totalBytes = 640 << 10 // 640 KiB at ~100 KiB/s => ~6.4s (> 5s streamedBodyIdleTimeout)
	errCh := make(chan error, 4)

	// 1) Steady ~100 KiB/s PUT upload -> must succeed with 200.
	go func() {
		pr, pw := io.Pipe()
		go func() {
			chunk := bytes.Repeat([]byte("a"), 16<<10) // 16 KiB every 160ms => 100 KiB/s
			for sent := 0; sent < totalBytes; sent += len(chunk) {
				if _, err := pw.Write(chunk); err != nil {
					return
				}
				time.Sleep(160 * time.Millisecond)
			}
			_ = pw.Close()
		}()
		req, _ := http.NewRequest(http.MethodPut, "http://x/api/v1/objects/obj_steady", pr)
		req.ContentLength = totalBytes
		req.Header.Set("Cookie", cookie1)
		resp, err := client.Do(req)
		if err != nil {
			errCh <- fmt.Errorf("steady streamed upload error: %w", err)
			return
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(raw) != fmt.Sprint(totalBytes) {
			errCh <- fmt.Errorf("steady streamed upload got %d %q, want 200 %d", resp.StatusCode, raw, totalBytes)
			return
		}
		errCh <- nil
	}()

	// 2) Stalled PUT upload (stops after headers) -> must receive 408 in ~5s (<< 60s ReadTimeout).
	go func() {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		if _, err := fmt.Fprintf(conn, "PUT /api/v1/objects/obj_stall HTTP/1.1\r\nHost: x\r\nCookie: %s\r\nContent-Length: 100000\r\n\r\n", cookie2); err != nil {
			errCh <- err
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(streamedBodyIdleTimeout + 3*time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			errCh <- fmt.Errorf("stalled streamed upload was not cut off: %w", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			errCh <- fmt.Errorf("stalled streamed upload got %d, want 408", resp.StatusCode)
			return
		}
		errCh <- nil
	}()

	// 3) Fast verified POST whose handler sleeps > verifiedBodyIdleTimeout -> must NOT be cancelled.
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://x/api/v1/slow-handler", strings.NewReader(`{"ok":true}`))
		req.Header.Set("Cookie", cookie3)
		req.Header.Set("X-CSRF-Token", csrf3)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			errCh <- fmt.Errorf("slow post-body handler error: %w", err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			errCh <- fmt.Errorf("slow post-body handler was cancelled or refused: got %d, want 200", resp.StatusCode)
			return
		}
		errCh <- nil
	}()

	// 4) Oversized PATCH upload (stops after chunk+1 bytes while unread bytes remain):
	// deadline must NOT be cleared without EOF, and server must return 413 + close connection promptly.
	go func() {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		partial := strings.Repeat("x", int(testChunkLimit+1))
		if _, err := fmt.Fprintf(conn, "PATCH /api/v1/uploads/ups_over HTTP/1.1\r\nHost: x\r\nCookie: %s\r\nContent-Length: %d\r\n\r\n%s", cookie4, testChunkLimit+500, partial); err != nil {
			errCh <- err
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			errCh <- fmt.Errorf("oversized PATCH did not return 413 promptly: %w", err)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge || !resp.Close {
			errCh <- fmt.Errorf("oversized PATCH got status=%d close=%v, want 413 close=true", resp.StatusCode, resp.Close)
			return
		}
		// Server must close the connection rather than hanging trying to drain the remaining 499 bytes.
		if _, err := br.ReadByte(); err != io.EOF {
			errCh <- fmt.Errorf("server did not close oversized stalled connection promptly: %v", err)
			return
		}
		errCh <- nil
	}()

	for range 4 {
		if err := <-errCh; err != nil {
			t.Error(err)
		}
	}
}

// A request waiting on another service (the SSO identity provider) holds no database slot.
func TestDatabaseAdmissionYieldsSlotsAcrossExternalCall(t *testing.T) {
	const slots = 2
	idp := make(chan struct{})
	inIDP := make(chan struct{}, 64)
	h := limitDatabaseRequests(nil, slots, 0, config.Server{}, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/slow" {
			retake := yieldAdmission(r.Context())
			inIDP <- struct{}{}
			<-idp
			if !retake() {
				writeAdmissionBusy(w, r)
			}
		}
	}))
	var wg sync.WaitGroup
	defer func() {
		close(idp)
		wg.Wait()
	}()
	for range 12 { // far past slots and the waiter queue, all waiting outside admission
		wg.Add(1)
		go func() {
			defer wg.Done()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/slow", nil))
		}()
		// Wait for this request to yield before admitting another. Starting all twelve
		// together can correctly shed a request before its handler gets to yield.
		select {
		case <-inIDP:
		case <-time.After(10 * time.Second):
			t.Fatal("sign-ins queued behind held slots instead of yielding them")
		}
	}
	for range 2 * slots { // list requests still run while all 12 wait on the identity provider
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/notebooks", nil))
		if rec.Code != 200 {
			t.Fatalf("notebook list answered %d while sign-ins waited on the identity provider", rec.Code)
		}
	}
}

// Yielding must not turn into queueing without bound: retake sheds when the slots are taken.
func TestDatabaseAdmissionRetakeShedsUnderOverload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slots = 2
		idp, hold := make(chan struct{}), make(chan struct{})
		h := limitDatabaseRequests(nil, slots, 0, config.Server{}, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/slow":
				retake := yieldAdmission(r.Context())
				<-idp
				if !retake() {
					writeAdmissionBusy(w, r)
				}
			case "/api/v1/hold":
				<-hold
			}
		}))
		serve := func(path string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
			return rec
		}
		slow := make(chan int, 1)
		go func() { slow <- serve("/api/v1/slow").Code }()
		synctest.Wait()
		for range slots {
			go serve("/api/v1/hold")
		}
		synctest.Wait()
		close(idp)
		if code := <-slow; code != 503 {
			t.Fatalf("retake with every slot held answered %d, want 503", code)
		}
		close(hold)
	})
}

// A request that passes intake (checkAdmissionCaller) and waits in admission must re-query
// live session revocation and user status before authorization, on both buffered-body
// mutation requests and no-body requests. Mutating requests must also re-query even when
// they did not wait in admission.
func TestDatabaseAdmissionRechecksRevokedAndDisabledSessions(t *testing.T) {
	type revokeMode struct {
		name string
		run  func(t *testing.T, s *storage.Store, userID, sessionID string)
	}
	modes := []revokeMode{
		{
			name: "revoke_session",
			run: func(t *testing.T, s *storage.Store, _, sessionID string) {
				t.Helper()
				if _, err := s.DB().Exec(`UPDATE sessions SET revoked_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339), sessionID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "disable_user",
			run: func(t *testing.T, s *storage.Store, userID, _ string) {
				t.Helper()
				if _, err := s.DB().Exec(`UPDATE users SET status='disabled' WHERE id=?`, userID); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	mintWithID := func(t *testing.T, s *storage.Store, userID string) (cookieHeader, csrf, sessionID string) {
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
		return strings.Join(parts, "; "), sess.CSRF, sess.ID
	}

	for _, mode := range modes {
		for _, tc := range []struct {
			name   string
			method string
			path   string
			body   string
		}{
			{"buffered_body_mutation", http.MethodPost, "/api/v1/containers", `{"kind":"workbook","metaCiphertext":""}`},
			{"no_body_read", http.MethodGet, "/api/v1/containers", ""},
		} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { s.Close() })
				const userID = "usr_adm_revoke"
				if _, err := s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, userID, "admrevoke"); err != nil {
					t.Fatal(err)
				}
				holdCookie, _, _ := mintWithID(t, s, userID)
				victimCookie, victimCSRF, victimSessID := mintWithID(t, s, userID)

				var victimExecuted atomic.Bool
				cfg := config.Defaults()
				router := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(2))
				// Also verify a direct admission -> RequireSession handler so no-body GET
				// explicitly asserts the downstream handler body never runs.
				gated := limitDatabaseRequests(logging.New(io.Discard, "info", "json"), DatabaseRequestSlots(2), cfg.Server.MaxRequestBytes, cfg.Server, s.DB(),
					auth.RequireSession(s.DB(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Header.Get("X-Test-Role") == "victim" {
							victimExecuted.Store(true)
						}
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte("ok"))
					})),
				)

				runBlocked := func(h http.Handler, holdReq, victimReq *http.Request) *httptest.ResponseRecorder {
					bw := &blockingAdmissionWriter{
						ResponseRecorder: httptest.NewRecorder(),
						started:          make(chan struct{}),
						resume:           make(chan struct{}),
					}
					holdDone := make(chan struct{})
					go func() {
						defer close(holdDone)
						h.ServeHTTP(bw, holdReq)
					}()
					<-bw.started

					queued := make(chan struct{}, 1)
					var once sync.Once
					hook := func() {
						once.Do(func() { close(queued) })
					}
					onAdmissionWait.Store(&hook)
					t.Cleanup(func() { onAdmissionWait.Store(nil) })

					victimRec := httptest.NewRecorder()
					victimDone := make(chan struct{})
					go func() {
						defer close(victimDone)
						h.ServeHTTP(victimRec, victimReq)
					}()

					select {
					case <-queued:
					case <-victimDone:
						close(bw.resume)
						<-holdDone
						t.Fatalf("victim request did not queue in admission: code=%d body=%s", victimRec.Code, victimRec.Body)
					case <-time.After(5 * time.Second):
						close(bw.resume)
						<-holdDone
						t.Fatal("timed out waiting for victim request to queue in admission")
					}
					onAdmissionWait.Store(nil)

					// Revoke session or disable user while victim is queued in admission.
					mode.run(t, s, userID, victimSessID)

					// Release the blocker so victim acquires admission well within maxSessionCacheAge.
					close(bw.resume)
					<-holdDone
					<-victimDone
					if bw.Code != http.StatusOK {
						t.Fatalf("blocker request failed: %d", bw.Code)
					}
					return victimRec
				}

				holdReq := httptest.NewRequest(http.MethodGet, "/api/v1/containers", nil)
				holdReq.Header.Set("Cookie", holdCookie)
				var victimReq *http.Request
				if tc.body != "" {
					victimReq = newAuthedWriteRequest(tc.path, victimCookie, victimCSRF, tc.body)
				} else {
					victimReq = httptest.NewRequest(tc.method, tc.path, nil)
					victimReq.Header.Set("Cookie", victimCookie)
				}
				victimReq.Header.Set("X-Test-Role", "victim")

				if tc.body != "" {
					rec := runBlocked(router, holdReq, victimReq)
					if rec.Code != http.StatusUnauthorized {
						t.Fatalf("blocked %s after %s returned %d (%s), want 401", tc.name, mode.name, rec.Code, rec.Body)
					}
					var count int
					if err := s.DB().QueryRow(`SELECT count(*) FROM containers WHERE owner_user_id=?`, userID).Scan(&count); err != nil {
						t.Fatal(err)
					}
					if count != 0 {
						t.Fatalf("handler executed mutation despite %s: created %d containers", mode.name, count)
					}
				} else {
					rec := runBlocked(gated, holdReq, victimReq)
					if rec.Code != http.StatusUnauthorized {
						t.Fatalf("blocked %s after %s returned %d (%s), want 401", tc.name, mode.name, rec.Code, rec.Body)
					}
					if victimExecuted.Load() {
						t.Fatalf("handler executed no-body request despite %s while queued in admission", mode.name)
					}
				}
			})
		}

		// Also verify unblocked buffered-body mutation: revoked during a fast (<100ms) body read
		// with ZERO admission wait must still return 401 and never execute the mutation.
		t.Run("unblocked_mutation/"+mode.name, func(t *testing.T) {
			s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			const userID = "usr_mut_revoke"
			if _, err := s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, userID, "mutrevoke"); err != nil {
				t.Fatal(err)
			}
			cookie, csrf, sessID := mintWithID(t, s, userID)
			cfg := config.Defaults()
			router := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), cfg, DatabaseRequestSlots(2))

			req := newAuthedWriteRequest("/api/v1/containers", cookie, csrf, "")
			finish := pauseRequestBody(t, router, req, `{"kind":"workbook","metaCiphertext":""}`)
			mode.run(t, s, userID, sessID)
			rec := finish()
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("unblocked mutation after %s returned %d (%s), want 401", mode.name, rec.Code, rec.Body)
			}
			var count int
			if err := s.DB().QueryRow(`SELECT count(*) FROM containers WHERE owner_user_id=?`, userID).Scan(&count); err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatalf("unblocked mutation executed despite %s: created %d containers", mode.name, count)
			}
		})
	}
}

// The standard cell gives each replica 2 request slots (KYNOTES_DB_MAX_OPEN_CONNS=5). A short
// slowdown there must queue and succeed, not answer 503, while a flood past the bounded
// queue is still refused at once.
func TestDatabaseAdmissionTwoSlotBurstWaitsAndFloodIsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 2 running and a full short queue: callers without a verified credential.
		const slots = 2
		shortWait, _, _ := admissionQueueSizes(slots)
		burst := slots + shortWait
		hold := make(chan struct{})
		h := limitDatabaseRequests(nil, slots, 0, config.Server{}, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-hold
		}))
		serve := func() int {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/notebooks", nil))
			return rec.Code
		}
		codes := make(chan int, burst)
		for range burst {
			go func() { codes <- serve() }()
		}
		synctest.Wait() // slots running, the rest queued
		start := time.Now()
		if code := serve(); code != http.StatusServiceUnavailable || time.Since(start) != 0 {
			t.Fatalf("request past the full queue answered %d after %v, want an immediate 503", code, time.Since(start))
		}
		time.Sleep(200 * time.Millisecond) // the slowdown, well inside databaseAdmissionWait
		close(hold)
		for range burst {
			if code := <-codes; code != http.StatusOK {
				t.Fatalf("burst request answered %d, want 200 after waiting", code)
			}
		}
	})
}

// One account still runs at most perUserAdmissionCap requests and queues a bounded number
// behind them at 2 slots; its queued requests do not take the replica-wide slots.
func TestDatabaseAdmissionTwoSlotPerUserQueueBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// One running and 8 queued: a page load's parallel requests from one account.
		const slots, userWait = 2, 8
		_, _, queue := admissionQueueSizes(slots)
		pool := newUserAdmissionPool(perUserAdmissionCap(slots), queue, databaseAdmissionWait)
		release, ok := pool.admit(t.Context(), "usr_a")
		if !ok {
			t.Fatal("first request refused")
		}
		results := make(chan bool, userWait)
		for range userWait {
			go func() {
				rel, ok := pool.admit(t.Context(), "usr_a")
				if ok {
					rel()
				}
				results <- ok
			}()
		}
		synctest.Wait()
		start := time.Now()
		if _, ok := pool.admit(t.Context(), "usr_a"); ok || time.Since(start) != 0 {
			t.Fatal("same user's request past its queue was not refused at once")
		}
		other, ok := pool.tryAdmit("usr_b")
		if !ok {
			t.Fatal("another user was blocked by usr_a's queue")
		}
		other()
		time.Sleep(50 * time.Millisecond)
		release()
		for range userWait {
			if !<-results {
				t.Fatal("same user's queued request was refused after a short wait")
			}
		}
	})
}

func TestAdmissionQueueSizesBounded(t *testing.T) {
	for _, n := range []int{minDatabaseRequestSlots, 3, 4, 7, 64, 1000} {
		apiWait, bodySlots, userWait := admissionQueueSizes(n)
		if apiWait < minAPIWaiters || apiWait > 256 || bodySlots < n && n <= 64 || bodySlots > 128 ||
			userWait < minPerUserWaiters || userWait > 64 {
			t.Fatalf("slots %d: apiWait=%d bodySlots=%d userWait=%d out of bounds", n, apiWait, bodySlots, userWait)
		}
		if perUserAdmissionCap(n) >= n {
			t.Fatalf("slots %d: per-user cap %d not below total", n, perUserAdmissionCap(n))
		}
	}
}

// KYNOTES_DB_MAX_OPEN_CONNS=10 leaves 7 request slots per replica (3 are reserved).
const burstReplicaSlots = 7

// burstReplica is one replica's admission over a real session store. Its handler holds a slot
// for hold() once warm is set; until then every request returns at once.
type burstReplica struct {
	h     http.Handler
	warm  atomic.Bool
	users []*http.Cookie
}

// newBurstReplica signs in users accounts, then has each make one request so this replica has
// verified their sessions, as it has for people already using it.
func newBurstReplica(t *testing.T, slots, users int, hold func()) *burstReplica {
	t.Helper()
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	b := &burstReplica{}
	for i := range users {
		id := fmt.Sprintf("usr_burst_%04d", i)
		if _, err := s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, id, id); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		if _, err := auth.MintSession(s.DB(), rec, id, true, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == "kynotes_session" {
				b.users = append(b.users, c)
			}
		}
	}
	b.h = limitDatabaseRequests(nil, DatabaseRequestSlots(slots), 0, config.Server{}, s.DB(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if b.warm.Load() {
			hold()
		}
	}))
	for _, c := range b.users {
		if code := b.get(c).Code; code != http.StatusOK {
			t.Fatalf("warm-up read answered %d", code)
		}
	}
	b.warm.Store(true)
	return b
}

func (b *burstReplica) get(cookie *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/api/v1/notebooks", nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	b.h.ServeHTTP(rec, req)
	return rec
}

// A stalled network then sends everything at once: 150 people's cheap reads reach one replica
// in the same instant. Each holds its slot for the measured service time; all are answered.
func TestDatabaseAdmissionBurstOfCheapReadsWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const burst = 150
		b := newBurstReplica(t, burstReplicaSlots, burst, func() { time.Sleep(40 * time.Millisecond) })
		codes := make(chan int, burst)
		for _, c := range b.users {
			go func() { codes <- b.get(c).Code }()
		}
		refused := 0
		for range burst {
			if <-codes != http.StatusOK {
				refused++
			}
		}
		if refused != 0 {
			t.Fatalf("%d of %d burst reads answered busy", refused, burst)
		}
	})
}

// A lasting overload still answers 503 with Retry-After: past the full queue at once, and in
// the queue when the 2 s budget runs out, well before a proxy or client gives up.
func TestDatabaseAdmissionSustainedOverloadStillRefuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slots = 2
		stuck := make(chan struct{})
		defer close(stuck)
		queued := slots + requestQueueSize(slots)
		b := newBurstReplica(t, slots, queued+1, func() { <-stuck })
		codes := make(chan int, queued)
		for _, c := range b.users[:queued] {
			go func() { codes <- b.get(c).Code }()
		}
		synctest.Wait()
		start := time.Now()
		rec := b.get(b.users[queued])
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" || time.Since(start) != 0 {
			t.Fatalf("request past the full queue: %d Retry-After %q after %v, want an immediate 503", rec.Code, rec.Header().Get("Retry-After"), time.Since(start))
		}
		time.Sleep(databaseAdmissionWait)
		synctest.Wait()
		if got := len(codes); got != queued-slots {
			t.Fatalf("%d queued requests answered after databaseAdmissionWait, want %d", got, queued-slots)
		}
		for range queued - slots {
			if code := <-codes; code != http.StatusServiceUnavailable {
				t.Fatalf("queued request under lasting overload answered %d, want 503", code)
			}
		}
	})
}

// One account flooding reads holds at most its own cap: its extra requests queue on its own
// lane, and another account's read is admitted at once.
func TestDatabaseAdmissionOneAccountFloodDoesNotStarveAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stuck := make(chan struct{})
		b := newBurstReplica(t, burstReplicaSlots, 2, func() { <-stuck })
		const flood = 1000
		codes := make(chan int, flood)
		for range flood {
			go func() { codes <- b.get(b.users[0]).Code }()
		}
		synctest.Wait()
		other := make(chan int, 1)
		go func() { other <- b.get(b.users[1]).Code }()
		synctest.Wait()
		close(stuck)
		if code := <-other; code != http.StatusOK {
			t.Fatalf("another account's read answered %d during one account's flood", code)
		}
		served := 0
		for range flood {
			if <-codes == http.StatusOK {
				served++
			}
		}
		_, _, userWait := admissionQueueSizes(burstReplicaSlots)
		if limit := perUserAdmissionCap(burstReplicaSlots) + userWait; served > limit {
			t.Fatalf("flooding account had %d requests served from one instant, want at most its cap and own queue (%d)", served, limit)
		}
	})
}

// Callers without a verified credential (no cookie, or a made-up one per request) flood the
// replica with cheap requests for 3 s. They get only the short queue, as before, so a person
// already using the replica is still answered; the flood itself is refused in part.
func TestDatabaseAdmissionUnverifiedFloodDoesNotRefuseVerifiedUser(t *testing.T) {
	for _, mode := range []string{"no cookie", "rotating made-up cookies"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBurstReplica(t, burstReplicaSlots, 1, func() { time.Sleep(40 * time.Millisecond) })
				var refused, sent atomic.Int64
				stop := time.Now().Add(3 * time.Second)
				var flood sync.WaitGroup
				for sender := range 400 {
					flood.Go(func() {
						for i := 0; time.Now().Before(stop); i++ {
							var cookie *http.Cookie
							if mode != "no cookie" {
								// A few requests per made-up cookie, so per-cookie lanes would fill.
								cookie = &http.Cookie{Name: "kynotes_session", Value: fmt.Sprintf("forged-%d-%d", sender, i/4)}
							}
							sent.Add(1)
							if b.get(cookie).Code != http.StatusOK {
								refused.Add(1)
							}
							time.Sleep(50 * time.Millisecond) // 400 senders: ~8,000 requests a second
						}
					})
				}
				time.Sleep(time.Second)
				if code := b.get(b.users[0]).Code; code != http.StatusOK {
					t.Errorf("verified user answered %d during the flood", code)
				}
				flood.Wait()
				if refused.Load() == 0 {
					t.Fatalf("%d flood requests and none refused: the flood did not saturate the replica", sent.Load())
				}
			})
		})
	}
}

// Every queue and lane of a replica draws on one cap of waiting requests, taken before any of
// them, so no mix of lanes can park more than maxRequestWaiters.
func TestAdmissionWaitersShareOneCap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parked := make(chan struct{}, 3)
		a := newDatabaseAdmissionWithWait(1, 10, time.Second)
		b := databaseAdmission{active: a.active, waiting: make(chan struct{}, 10), wait: time.Second, parked: parked}
		a.parked = parked
		lanes := newUserAdmissionPool(1, 10, time.Second)
		lanes.parked = parked
		if !a.admit(t.Context()) {
			t.Fatal("free slot refused")
		}
		releaseLane, ok := lanes.admit(t.Context(), "k1")
		if !ok {
			t.Fatal("free lane refused")
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.admit(ctx)
		go b.admit(ctx)
		go lanes.admit(ctx, "k1")
		synctest.Wait()
		start := time.Now()
		if b.admit(t.Context()) || time.Since(start) != 0 {
			t.Fatal("a fourth waiter was parked past the shared cap")
		}
		if _, ok := lanes.admit(t.Context(), "k1"); ok || time.Since(start) != 0 {
			t.Fatal("a lane parked a waiter past the shared cap")
		}
		if _, ok := lanes.admit(t.Context(), "k2"); !ok {
			t.Fatal("a free lane must still admit without waiting")
		}
		cancel()
		releaseLane()
	})
}

// One budget covers a request's whole admission: time spent waiting early is not available
// later, a spent budget still takes a free slot, and a cancelled request is never admitted.
func TestAdmissionBudgetCoversEveryWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newDatabaseAdmissionWithWait(1, 4, databaseAdmissionWait)
		if !a.admit(t.Context()) {
			t.Fatal("free slot refused")
		}
		budget := &admissionBudget{left: databaseAdmissionWait}
		go func() { time.Sleep(1500 * time.Millisecond); a.release() }()
		ctx, stop := budget.start(t.Context())
		start := time.Now()
		if !a.admit(ctx) || time.Since(start) != 1500*time.Millisecond {
			t.Fatalf("first wait: %v", time.Since(start))
		}
		stop()
		ctx, stop = budget.start(t.Context())
		start = time.Now()
		if a.admit(ctx) || time.Since(start) != 500*time.Millisecond {
			t.Fatalf("second wait took %v, want the 500ms left of the budget", time.Since(start))
		}
		stop()
		a.release()
		ctx, stop = budget.start(t.Context())
		if !a.admit(ctx) {
			t.Fatal("a spent budget refused a free slot")
		}
		stop()
		a.release()
		cancelled, cancel := context.WithCancel(t.Context())
		cancel()
		if a.admit(cancelled) {
			t.Fatal("cancelled request admitted")
		}
	})
}

func TestRequestQueueSizeBounded(t *testing.T) {
	if got := requestQueueSize(burstReplicaSlots); got != 350 {
		t.Fatalf("7 slots queue %d, want 350 (50 per slot at the measured service time)", got)
	}
	if got := requestQueueSize(1000); got != maxRequestWaiters {
		t.Fatalf("queue %d not capped at %d", got, maxRequestWaiters)
	}
}
