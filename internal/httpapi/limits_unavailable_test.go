package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// lateBody runs before when the handler starts to read it: past the session check, which reads the
// same database.
type lateBody struct {
	*strings.Reader
	before func()
}

func (b *lateBody) Read(p []byte) (int, error) {
	if b.before != nil {
		b.before()
		b.before = nil
	}
	return b.Reader.Read(p)
}

// While the database can't answer, a password route says so: never a wrong password, the same for a
// name that exists and one that doesn't, and none of the three attempts is spent.
func TestAnOutageIsNoWrongPassword(t *testing.T) {
	db, cfg := setupTestDB(t)
	mux := http.NewServeMux()
	AuthRoutes(mux, db, cfg)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	code, recovery, err := auth.NewRecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	const id, right = "usr_outage", "a"
	now := time.Now().UTC().Format(time.RFC3339)
	exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,recovery_hash,role,status,created_at,updated_at) VALUES(?,'outage',?,'salt',600000,?,'user','active',?,?)`, id, testAuthSecretHash(t, strings.Repeat(right, 64)), recovery, now, now)
	rec := httptest.NewRecorder()
	s, err := auth.MintSession(db, rec, id, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cookies := rec.Result().Cookies()
	outage := func() {} // begins as a handler reads its request
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/"+path, &lateBody{strings.NewReader(body), outage})
		req.RemoteAddr = "203.0.113.91:4000"
		req.Header.Set("Content-Type", "application/json")
		if path == "password" || path == "login-upgrade" || path == "step-up" {
			req.Header.Set("X-CSRF-Token", s.CSRF)
			for _, c := range cookies {
				req.AddCookie(c)
			}
		}
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr
	}
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	x := func(c string) string { return strings.Repeat(c, 64) }
	login := func(name, secret string) *httptest.ResponseRecorder {
		return post("login", `{"username":"`+name+`","authSecret":"`+x(secret)+`"}`)
	}
	recover := func(name, code string) *httptest.ResponseRecorder {
		return post("recover", `{"username":"`+name+`","recoveryCode":"`+code+`","newAuthSecret":"`+x("1")+`","newLoginSalt":"`+salt+`","iterations":600000}`)
	}
	change := `{"currentAuthSecret":"` + x("b") + `","newAuthSecret":"` + x("c") + `","newLoginSalt":"` + salt + `","iterations":600000}`

	// More rounds than the lockout allows attempts.
	for range 4 {
		for _, column := range []string{"auth_secret_hash", "login_salt", "recovery_hash"} {
			exec(`ALTER TABLE users RENAME COLUMN ` + column + ` TO away`)
			for _, name := range []string{"outage", "nobody"} {
				switch column {
				case "login_salt":
					wantUnavailable(t, "login parameters of "+name, post("login-params", `{"username":"`+name+`"}`))
				case "recovery_hash":
					wantUnavailable(t, "recovery of "+name, recover(name, code))
				default:
					wantUnavailable(t, "sign-in of "+name, login(name, right))
				}
			}
			exec(`ALTER TABLE users RENAME COLUMN away TO ` + column)
		}
		for _, q := range [][2]string{{"step-up", `{"authSecret":"` + x("b") + `"}`}, {"password", change}, {"login-upgrade", change}} {
			outage = func() { exec(`ALTER TABLE users RENAME COLUMN auth_secret_hash TO away`) }
			wantUnavailable(t, q[0], post(q[0], q[1]))
			outage = func() {}
			exec(`ALTER TABLE users RENAME COLUMN away TO auth_secret_hash`)
		}
	}

	// The right secret, and the write that fails after it.
	for range 4 {
		exec(`ALTER TABLE sessions RENAME COLUMN csrf_hash TO away`)
		wantUnavailable(t, "a sign-in that can't be stored", login("outage", right))
		exec(`ALTER TABLE sessions RENAME COLUMN away TO csrf_hash`)
		exec(`ALTER TABLE sessions RENAME COLUMN revoked_at TO away`)
		wantUnavailable(t, "a recovery that can't be stored", recover("outage", code))
		exec(`ALTER TABLE sessions RENAME COLUMN away TO revoked_at`)
	}

	for i, want := range []int{401, 401, 401, 429} {
		if rr := post("step-up", `{"authSecret":"`+x("b")+`"}`); rr.Code != want {
			t.Errorf("wrong step-up %d after the outage: %d %s, want %d", i+1, rr.Code, rr.Body, want)
		}
		if rr := login("outage", "b"); rr.Code != want {
			t.Errorf("wrong password %d after the outage: %d %s, want %d", i+1, rr.Code, rr.Body, want)
		}
	}
	if rr := recover("outage", code); rr.Code != http.StatusOK {
		t.Errorf("the recovery code after the outage: %d %s", rr.Code, rr.Body)
	}
}

// Replicas count limits and lockouts in PostgreSQL. When it can't answer, a request gets 503, not 429
// or a refused device, and the outage spends nothing.
func TestALimitThatCantBeCountedIsNotReached(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("shared limits need PostgreSQL")
	}
	f := nativeFixture(t)
	f.cfg.RateLimit.SSOStartPerMinute = 2
	f.restartRouter()
	limited := rateLimitMiddleware(f.cfg, f.db, f.router)
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "203.0.113.92:4000"
		rr := httptest.NewRecorder()
		limited.ServeHTTP(rr, req)
		return rr
	}
	away := func(table string) (back func()) {
		t.Helper()
		if _, err := f.db.Exec(`ALTER TABLE ` + table + ` RENAME TO ` + table + `_away`); err != nil {
			t.Error(err)
		}
		return func() {
			t.Helper()
			if _, err := f.db.Exec(`ALTER TABLE ` + table + `_away RENAME TO ` + table); err != nil {
				t.Error(err)
			}
		}
	}
	phone := f.nativeLogin(t, "alice", delivered(true))
	fl := f.nativeBegin(t, "")

	back := away("replica_rates")
	for range 4 {
		wantUnavailable(t, "browser sign-in", get("/api/v1/auth/oidc/login"))
	}
	wantUnavailable(t, "app sign-in", f.nativeBegin(t, "").start)
	wantUnavailable(t, "app exchange", f.nativeFinish(t, fl, "alice", delivered(true), nil))
	wantUnavailable(t, "app key handoff", f.asDevice(phone, http.MethodPost, deviceBindingPath, `{}`))
	wantUnavailable(t, "a logout that isn't one", f.logout("not-a-token"))
	back()
	for i, want := range []int{302, 302, 429} {
		if rr := get("/api/v1/auth/oidc/login"); rr.Code != want {
			t.Errorf("browser sign-in %d after the outage: %d %s, want %d", i+1, rr.Code, rr.Body, want)
		}
	}

	// The account's own limit comes after the one-use code is spent: only a new start helps.
	again := f.nativeBegin(t, "192.0.2.7:1")
	f.mu.Lock()
	f.discoveryHook = func() { back = away("replica_rates") }
	f.mu.Unlock()
	res := f.nativeFinish(t, again, "alice", delivered(true), nil)
	f.mu.Lock()
	f.discoveryHook = nil
	f.mu.Unlock()
	back()
	if res.Code != 503 || authErrorCode(t, res) != "restart_sign_in" || res.Header().Get("Retry-After") != "" {
		t.Errorf("app exchange after its code was spent: %d %v %s", res.Code, res.Header(), res.Body)
	}

	minted := httptest.NewRecorder()
	s, err := auth.MintSession(f.db, minted, phone.UserID, true, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	back = away("replica_lockouts")
	for range 11 { // more than the lockout's ten
		wantUnavailable(t, "device request", f.asDevice(phone, http.MethodGet, "/device-protected", ""))
	}
	login := func() *httptest.ResponseRecorder {
		return f.send(httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"x","authSecret":"`+strings.Repeat("b", 64)+`"}`)))
	}
	wantUnavailable(t, "password sign-in", login())
	recovery := `{"username":"x","recoveryCode":"x","newAuthSecret":"` + strings.Repeat("b", 64) + `","newLoginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}`
	wantUnavailable(t, "recovery", f.send(httptest.NewRequest(http.MethodPost, "/api/v1/auth/recover", strings.NewReader(recovery))))
	change := `{"currentAuthSecret":"` + strings.Repeat("b", 64) + `","newAuthSecret":"` + strings.Repeat("c", 64) + `","newLoginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}`
	bodies := map[string]string{"step-up": `{"authSecret":"` + strings.Repeat("b", 64) + `"}`, "password": change, "login-upgrade": change}
	check := func(path string, before func()) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/"+path, &lateBody{strings.NewReader(bodies[path]), before})
		req.Header.Set("X-CSRF-Token", s.CSRF)
		for _, c := range minted.Result().Cookies() {
			req.AddCookie(c)
		}
		return f.send(req)
	}
	for path := range bodies {
		wantUnavailable(t, path, check(path, nil))
	}
	back()
	// The attempt is counted, but the account can't be read: it is handed back.
	rename := func(from, to string) {
		t.Helper()
		if _, err := f.db.Exec(`ALTER TABLE users RENAME COLUMN ` + from + ` TO ` + to); err != nil {
			t.Error(err)
		}
	}
	for path := range bodies {
		for range 4 { // more than the lockout's three
			wantUnavailable(t, path, check(path, func() { rename("auth_secret_hash", "away") }))
			rename("away", "auth_secret_hash")
		}
		if n := count(t, f.db, `SELECT COALESCE(sum(failures),0) FROM replica_lockouts WHERE namespace='login'`); n != 0 {
			t.Errorf("%s: %d attempts spent by an outage", path, n)
		}
	}
	if res := f.asDevice(phone, http.MethodGet, "/device-protected", ""); res.Code != 204 {
		t.Errorf("device after the outage: %d %s", res.Code, res.Body)
	}
}
