package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/backup"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// otherMark is a well-formed mark no session has.
const otherMark = "00000000000000000000000000000000"

// marked sends p's request with its cookies, its CSRF token and mark as X-Kynotes-Session.
func (p *pairClient) marked(t *testing.T, method, path string, body []byte, mark string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, p.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(keySchemeHeader, keySchemeShared)
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range p.hc.Jar.Cookies(req.URL) {
		req.AddCookie(c)
		if c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	if mark != "" {
		req.Header.Set(auth.HeaderSessionMark, mark)
	}
	res, err := p.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// sessionMark reads the mark GET /auth/session gives p's session, and its csrf_token cookie.
func (p *pairClient) sessionMark(t *testing.T) (mark, csrf string) {
	t.Helper()
	code, body := status(t, p.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false))
	var s struct {
		SessionMark string `json:"sessionMark"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &s) != nil || len(s.SessionMark) != 32 {
		t.Fatalf("session: %d %s", code, body)
	}
	for _, c := range p.hc.Jar.Cookies(mustURL(t, p.url).URL) {
		if c.Name == "csrf_token" {
			csrf = c.Value
		}
	}
	return s.SessionMark, csrf
}

func mustURL(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// Every write a cookie session reaches refuses a page that names another session, with 409
// session_changed before the handler runs: a route added later without the session wrapper fails
// here. Reads are not refused, and public and device-only routes take no session.
func TestEveryCookieWriteRefusesAnotherSessionsMark(t *testing.T) {
	everyday, admin, _, _ := kindsServer(t)
	driven := 0
	for _, route := range servedRoutes(t) {
		if catchAllRoutes[route] || publicRoutes[route] || deviceRoutes[route] || !routeShape.MatchString(route) {
			continue
		}
		method, path, _ := strings.Cut(route, " ")
		if method == http.MethodGet || method == http.MethodHead {
			continue
		}
		path = pathParam.ReplaceAllString(path, "x")
		caller := everyday
		if strings.HasPrefix(path, "/api/v1/admin/") || strings.HasPrefix(path, "/api/admin/") {
			caller = admin
		}
		code, body := status(t, caller.marked(t, method, path, []byte(`{}`), otherMark))
		if code != http.StatusConflict || errorCode(t, body) != "session_changed" {
			t.Errorf("%s with another session's mark: %d %s, want 409 session_changed", route, code, body)
		}
		driven++
	}
	if driven < 50 {
		t.Fatalf("only %d cookie writes driven", driven)
	}
	// Both sessions still work: no refused write ended or changed anything.
	for _, c := range []*pairClient{everyday, admin} {
		c.sessionMark(t)
	}
}

// The mark stays the same for a session's life, also when the pairing secret (and with it the CSRF
// token) changes between two reads, and a new sign-in gets another one.
func TestSessionMarkSurvivesAPairingSecretChange(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	auth.SetCSRFKey(strings.Repeat("k", 32))
	first, csrf1 := p.sessionMark(t)
	auth.SetCSRFKey(strings.Repeat("q", 32))
	t.Cleanup(func() { auth.SetCSRFKey(strings.Repeat("k", 32)) })
	again, csrf2 := p.sessionMark(t)
	if again != first {
		t.Fatalf("the mark changed with the pairing secret: %s then %s", first, again)
	}
	if csrf1 == csrf2 {
		t.Fatal("the CSRF token did not change with the secret; the test proves nothing")
	}
	mintClientSession(t, p, "usr_pair_test")
	if next, _ := p.sessionMark(t); next == first {
		t.Fatal("a new sign-in has the old session's mark")
	}
}

// Sign-out ends only the session the page names: with another session's mark it answers 409 and
// changes nothing (no cookie, no session ended), with its own mark it ends it, and without the
// header it behaves as before. The mark never reaches the log or the audit.
func TestSignOutEndsOnlyTheSessionThePageNames(t *testing.T) {
	cfg := config.Defaults()
	cfg.DataDir = t.TempDir()
	cfg.Backup.Dir = t.TempDir()
	cfg.Server.DevInsecureCookies = true
	st, err := storage.Open(filepath.Join(cfg.DataDir, "kynotes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blobstore.New(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	srv := httptest.NewServer(NewRouter(logging.New(&logs, "debug", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, st.DB(), blobs, cfg, backup.New(cfg, st, "test")))
	t.Cleanup(func() { srv.Close(); st.Close() })
	jar, _ := cookiejar.New(nil)
	base := &pairClient{hc: &http.Client{Jar: jar}, db: st.DB(), url: srv.URL}
	p := base.addUser(t, "leaver").pairClient
	mark, _ := p.sessionMark(t)

	res := p.marked(t, http.MethodPost, "/api/v1/auth/logout", nil, otherMark)
	if code, body := status(t, res); code != http.StatusConflict || errorCode(t, body) != "session_changed" {
		t.Fatalf("another session's mark: %d %s", code, body)
	}
	if got := res.Header.Values("Set-Cookie"); len(got) != 0 {
		t.Fatalf("a refused sign-out changed cookies: %q", got)
	}
	if again, _ := p.sessionMark(t); again != mark {
		t.Fatal("the session changed")
	}
	if code, body := status(t, p.marked(t, http.MethodPost, "/api/v1/auth/logout", nil, mark)); code != http.StatusNoContent {
		t.Fatalf("its own mark: %d %s", code, body)
	}
	if code, _ := status(t, p.do(t, http.MethodGet, "/api/v1/auth/session", nil, false, false)); code != http.StatusUnauthorized {
		t.Fatalf("after sign-out the session answers %d", code)
	}
	q := base.addUser(t, "older-client").pairClient
	if code, body := status(t, q.marked(t, http.MethodPost, "/api/v1/auth/logout", nil, "")); code != http.StatusNoContent {
		t.Fatalf("without the header: %d %s", code, body)
	}

	var audit strings.Builder
	rows, err := st.DB().Query(`SELECT id||user_id||event||container_id||object_id||outcome||actor_user_id||request_id||reason_code FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		audit.WriteString(line)
	}
	rows.Close()
	if strings.Contains(logs.String(), mark) || strings.Contains(audit.String(), mark) {
		t.Fatal("the session mark reached the log or the audit")
	}
	if logs.Len() == 0 {
		t.Fatal("nothing was logged; the check proves nothing")
	}
	_, _ = io.Copy(io.Discard, res.Body)
}

// The answers that start a session name it the way GET /auth/session does, so a page that signed in
// or ran setup names its own session on its first write; each sign-in gets another mark.
func TestSetupAndSignInNameTheirSession(t *testing.T) {
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	send := func(method, path string, body []byte, cookies []*http.Cookie) (*httptest.ResponseRecorder, string) {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out struct {
			SessionMark string `json:"sessionMark"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out.SessionMark
	}
	marks := map[string]bool{}
	for _, step := range []struct {
		name  string
		start func() (*httptest.ResponseRecorder, string)
	}{
		{"setup", func() (*httptest.ResponseRecorder, string) {
			return send("POST", "/api/v1/setup", setupBody("admin", "owner"), nil)
		}},
		{"login", func() (*httptest.ResponseRecorder, string) {
			return send("POST", "/api/v1/auth/login", []byte(`{"username":"owner","authSecret":"`+strings.Repeat("b", 64)+`"}`), nil)
		}},
	} {
		rec, mark := step.start()
		if rec.Code != http.StatusOK || len(mark) != 32 || marks[mark] {
			t.Fatalf("%s: %d mark=%q %s", step.name, rec.Code, mark, rec.Body.String())
		}
		marks[mark] = true
		read, again := send("GET", "/api/v1/auth/session", nil, rec.Result().Cookies())
		if read.Code != http.StatusOK || again != mark {
			t.Fatalf("%s: the session read names %q, the answer %q (%d)", step.name, again, mark, read.Code)
		}
	}
}
