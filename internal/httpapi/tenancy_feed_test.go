package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// setFeedAge dates the last complete org feed read age ago by the database's clock; past
// storage.OrgFeedMaxAge it is what an unreachable KyIdentity leaves.
func setFeedAge(t *testing.T, exec func(string, ...any) error, age time.Duration) {
	t.Helper()
	if err := exec(`UPDATE server_settings SET value=CAST(unixepoch()-? AS TEXT) WHERE key=?`, int64(age.Seconds()), storage.OrgFeedReadKey); err != nil {
		t.Fatal(err)
	}
}

// waitsResponse fails t unless the answer is the 503 that keeps the credential: code unavailable
// and a Retry-After.
func waitsResponse(t *testing.T, what string, code int, header http.Header, body string) {
	t.Helper()
	var out struct{ Error struct{ Code string } }
	_ = json.Unmarshal([]byte(body), &out)
	if code != http.StatusServiceUnavailable || out.Error.Code != "unavailable" || header.Get("Retry-After") == "" {
		t.Errorf("%s: %d %q Retry-After %q, want 503 unavailable", what, code, body, header.Get("Retry-After"))
	}
}

// With KyIdentity's org feed last read completely more than storage.OrgFeedMaxAge ago, an org whose
// last answer serves is pending: its session, paired device and share link answer 503 and are
// kept, and all three work again once a feed read completes. An org whose last answer stops it
// is refused as before, however old the answer.
func TestAnOldOrgFeedWaitsAndKeepsEveryCredential(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	cid := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	generation := keyForTest(t, p.db, cid, pairUser)
	if _, code := p.save(t, cid, "", generation); code != http.StatusOK {
		t.Fatalf("save=%d", code)
	}
	var code int
	p.deviceID, p.deviceSecret, code = p.register(t, p.mintToken(t), bytes.Repeat([]byte{1}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	if _, err := p.db.Exec(`UPDATE devices SET sso_issuer='https://idp',expires_at=?,hard_expires_at=? WHERE id=?`,
		time.Now().UTC().Add(auth.NativeDeviceIdle).Format(time.RFC3339), time.Now().UTC().Add(auth.NativeDeviceHard).Format(time.RFC3339), p.deviceID); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	_, sealedBody := status(t, p.do(t, http.MethodPost, "/api/v1/share-links", []byte(`{"ciphertext":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`","expiresAt":"`+expires+`"}`), true, false))
	var sealed struct{ Token string }
	if json.Unmarshal([]byte(sealedBody), &sealed) != nil || sealed.Token == "" {
		t.Fatalf("links: %s", sealedBody)
	}
	toMultiMode(t, p.db, "org_staff")
	exec := func(q string, args ...any) error { _, err := p.db.Exec(q, args...); return err }
	read := func(res *http.Response) (int, http.Header, string) {
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header, string(b)
	}
	requests := map[string]func() *http.Response{
		"session": func() *http.Response { return p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false) },
		"device":  func() *http.Response { return p.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil) },
		"share link": func() *http.Response {
			return p.do(t, http.MethodGet, "/api/v1/share-links/"+sealed.Token, nil, false, false)
		},
	}
	all := func(want int) {
		t.Helper()
		for name, req := range requests {
			if got, _, body := read(req()); got != want {
				t.Errorf("%s: %d %s, want %d", name, got, body, want)
			}
		}
	}
	live := func() (sessions, devices int) {
		t.Helper()
		if err := p.db.QueryRow(`SELECT (SELECT count(*) FROM sessions WHERE user_id=? AND revoked_at=''),(SELECT count(*) FROM devices WHERE id=? AND revoked_at='')`, pairUser, p.deviceID).Scan(&sessions, &devices); err != nil {
			t.Fatal(err)
		}
		return
	}
	all(200)
	sessions, devices := live()

	setFeedAge(t, exec, storage.OrgFeedMaxAge+time.Second)
	for name, req := range requests {
		code, header, body := read(req())
		waitsResponse(t, name+" with an old feed", code, header, body)
	}
	if s, d := live(); s != sessions || d != devices {
		t.Fatalf("an old feed ended credentials: %d of %d sessions, %d of %d devices live", s, sessions, d, devices)
	}
	if err := orgsync.New(p.db, func(_ context.Context, since int64) ([]suitedir.Org, int64, error) { return nil, since, nil }).Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	all(200)

	// A stopping answer is decisive however old: the org is refused, not pending.
	if err := exec(`UPDATE orgs SET status='suspended' WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	setFeedAge(t, exec, storage.OrgFeedMaxAge+time.Second)
	for name, req := range requests {
		want := http.StatusUnauthorized
		switch name {
		case "share link":
			want = http.StatusNotFound
		case "device":
			want = http.StatusForbidden // org_not_active: the native device stays
		}
		if got, _, body := read(req()); got != want {
			t.Errorf("%s of a suspended org with an old feed: %d %s, want %d", name, got, body, want)
		}
	}
}

// During a restore's replay only an org that would serve, or that the replay has not read yet
// (stale), waits: a stop stays a refusal for an ordinary credential, and an export_only session
// waits only for the state it exports in. Neither answer ends a session, device or share link, so
// each works again once the replay is over and its org serves, or exports.
func TestARestoreReplayKeepsStopsRefused(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	var code int
	p.deviceID, p.deviceSecret, code = p.register(t, p.mintToken(t), bytes.Repeat([]byte{1}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	expires := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	_, sealedBody := status(t, p.do(t, http.MethodPost, "/api/v1/share-links", []byte(`{"ciphertext":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`","expiresAt":"`+expires+`"}`), true, false))
	var sealed struct{ Token string }
	if json.Unmarshal([]byte(sealedBody), &sealed) != nil || sealed.Token == "" {
		t.Fatalf("links: %s", sealedBody)
	}
	var exporting string
	if err := p.db.QueryRow(`SELECT id FROM sessions WHERE user_id=?`, pairUser).Scan(&exporting); err != nil {
		t.Fatal(err)
	}
	ordinary := p.secondSession(t)
	toMultiMode(t, p.db, "org_staff")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := p.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE sessions SET export_only=1 WHERE id=?`, exporting)
	exec(`UPDATE devices SET sso_issuer='https://idp',expires_at=?,hard_expires_at=? WHERE id=?`,
		time.Now().UTC().Add(auth.NativeDeviceIdle).Format(time.RFC3339), time.Now().UTC().Add(auth.NativeDeviceHard).Format(time.RFC3339), p.deviceID)
	exec(`UPDATE server_settings SET value='eu' WHERE key='region'`)
	exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('cell:eu','','')`)
	answers := func() (out [4]int) {
		t.Helper()
		out[0], _ = status(t, ordinary.do(t, http.MethodGet, "/api/v1/containers", nil, false, false))
		out[1], _ = status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil))
		out[2], _ = status(t, p.do(t, http.MethodGet, "/api/v1/share-links/"+sealed.Token, nil, false, false))
		out[3], _ = status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false))
		return
	}
	set := func(status string, enabled int, region string) {
		t.Helper()
		exec(`UPDATE orgs SET status=?,enabled=?,home_region=? WHERE id=?`, status, enabled, region, storage.DefaultOrgID)
	}
	const replay = `INSERT INTO server_settings(key,value,updated_at) VALUES('` + storage.RestoreReplayKey + `','pending','t')`
	exec(replay)
	refused := [4]int{401, 403, 404, 401}
	for _, c := range []struct {
		status  string
		enabled int
		region  string
		want    [4]int
	}{
		{"active", 1, "eu", [4]int{503, 503, 503, 503}},
		{"stale", 1, "eu", [4]int{503, 503, 503, 503}},
		{"deletion_scheduled", 1, "eu", [4]int{401, 403, 404, 503}},
		{"suspended", 1, "eu", refused},
		{"deleted", 1, "eu", refused},
		{"active", 0, "eu", refused},
		{"active", 1, "us", refused},
		{"stale", 0, "eu", refused},
		{"stale", 1, "us", refused},
		{"deletion_scheduled", 0, "eu", refused},
		{"deletion_scheduled", 1, "us", refused},
	} {
		set(c.status, c.enabled, c.region)
		if got := answers(); got != c.want {
			t.Errorf("%s enabled=%d in %s during a replay: session, device, share link, export session %v, want %v", c.status, c.enabled, c.region, got, c.want)
		}
	}
	exec(`DELETE FROM server_settings WHERE key=?`, storage.RestoreReplayKey)
	set("active", 1, "eu")
	if got := answers(); got != [4]int{200, 200, 200, 200} {
		t.Errorf("served after the replay: %v", got)
	}
	set("deletion_scheduled", 1, "eu")
	if got := answers(); got != [4]int{401, 403, 404, 200} {
		t.Errorf("exporting after the replay: %v", got)
	}
}

// Sign-in waits while the org cannot be checked: on a cold start whose poll fails, with an old
// feed, and during a restore's replay, the browser callback answers 503 unavailable and the native
// exchange 503 restart_sign_in, never org_not_active, and no account is written. A complete feed
// read lets the same people in.
func TestSignInWaitsWhileTheOrgCannotBeChecked(t *testing.T) {
	f := nativeFixture(t)
	exec := func(q string, args ...any) error { _, err := f.db.Exec(q, args...); return err }
	f.orgPoll = orgsync.New(f.db, func(context.Context, int64) ([]suitedir.Org, int64, error) {
		return nil, 0, errors.New("KyIdentity unreachable")
	})
	f.restartRouter()
	browser := func(subject, org string) *httptest.ResponseRecorder {
		return f.signInWith(subject, map[string]any{"org_id": org})
	}
	native := func(subject string) *httptest.ResponseRecorder {
		fl := f.nativeBegin(t, "")
		return f.nativeFinish(t, fl, subject, nil, nil)
	}
	accounts := func(subject string) (n int) {
		t.Helper()
		_ = f.db.QueryRow(`SELECT count(*) FROM users WHERE sso_subject=?`, subject).Scan(&n)
		return
	}

	res := browser("newcomer", "org_new")
	waitsResponse(t, "a cold start whose poll failed", res.Code, res.Header(), res.Body.String())
	for name, restore := range map[string]func(){
		"an old feed": func() { setFeedAge(t, exec, storage.OrgFeedMaxAge+time.Second) },
		"a restore replay": func() {
			if err := exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'pending','t')`, storage.RestoreReplayKey); err != nil {
				t.Fatal(err)
			}
		},
	} {
		restore()
		res := browser("alice", "org_a")
		waitsResponse(t, "browser sign-in with "+name, res.Code, res.Header(), res.Body.String())
		if res := native("bob"); res.Code != http.StatusServiceUnavailable || authErrorCode(t, res) != "restart_sign_in" || res.Header().Get("Retry-After") != "" {
			t.Errorf("native sign-in with %s: %d %s", name, res.Code, res.Body)
		}
		// A stop is an answer, however old and also during a replay.
		if err := exec(`UPDATE orgs SET status='suspended' WHERE id='org_a'`); err != nil {
			t.Fatal(err)
		}
		if res := browser("alice", "org_a"); res.Code != 403 || errorCode(t, res.Body.String()) != "org_not_active" {
			t.Errorf("sign-in to a suspended org with %s: %d %s", name, res.Code, res.Body)
		}
		if err := exec(`UPDATE orgs SET status='active' WHERE id='org_a'`); err != nil {
			t.Fatal(err)
		}
		if err := exec(`DELETE FROM server_settings WHERE key=?`, storage.RestoreReplayKey); err != nil {
			t.Fatal(err)
		}
		setFeedAge(t, exec, 0)
	}
	for _, s := range []string{"newcomer", "alice", "bob"} {
		if n := accounts(s); n != 0 {
			t.Fatalf("a waiting sign-in created %d accounts for %s", n, s)
		}
	}
	if res := browser("alice", "org_a"); res.Code != 302 {
		t.Fatalf("browser sign-in with a current feed: %d %s", res.Code, res.Body)
	}
	f.nativeLogin(t, "bob", delivered(true))
}
