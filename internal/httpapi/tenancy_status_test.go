package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

// In multi mode an org that does not serve (suspended, disabled or in another region) is refused
// on every credential at the next request: sessions and devices answer 403 org_not_active, which no
// app takes for a revocation, and its share links 404. When it serves again, all of them work with
// no new sign-in or re-linking (spec, Lifecycle).
func TestStoppedOrgIsRefusedOnEveryCredential(t *testing.T) {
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
	if _, err := p.db.Exec(`UPDATE server_settings SET value='eu' WHERE key='region'; INSERT INTO server_settings(key,value,updated_at) VALUES('cell:eu','','')`); err != nil {
		t.Fatal(err)
	}
	set := func(q string) {
		t.Helper()
		if _, err := p.db.Exec(q, storage.DefaultOrgID); err != nil {
			t.Fatal(err)
		}
	}
	answers := func() [3]int {
		t.Helper()
		var out [3]int
		out[0], _ = status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false))
		out[1], _ = status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil))
		out[2], _ = status(t, p.do(t, http.MethodGet, "/api/v1/share-links/"+sealed.Token, nil, false, false))
		return out
	}
	serving, stopped := [3]int{200, 200, 200}, [3]int{403, 403, 404}
	set(`UPDATE orgs SET home_region='eu' WHERE id=?`)
	if got := answers(); got != serving {
		t.Fatalf("a serving org: %v", got)
	}
	for _, stop := range []string{`UPDATE orgs SET status='suspended' WHERE id=?`, `UPDATE orgs SET status='active',enabled=0 WHERE id=?`, `UPDATE orgs SET enabled=1,home_region='us' WHERE id=?`} {
		set(stop)
		if got := answers(); got != stopped {
			t.Fatalf("after %q: %v, want %v", stop, got, stopped)
		}
	}
	set(`UPDATE orgs SET status='active',enabled=1,home_region='eu' WHERE id=?`)
	if got := answers(); got != serving {
		t.Fatalf("after resuming: %v", got)
	}
	// A restore's replay gate makes a serving org wait until the feeds are replayed: its
	// credentials get 503 and keep working afterwards.
	set(`INSERT INTO server_settings(key,value,updated_at) SELECT '` + storage.RestoreReplayKey + `','pending',?`)
	if got, waiting := answers(), [3]int{503, 503, 503}; got != waiting {
		t.Fatalf("during the restore replay: %v, want %v", got, waiting)
	}
	set(`DELETE FROM server_settings WHERE key='` + storage.RestoreReplayKey + `' AND ?<>''`)
	if got := answers(); got != serving {
		t.Fatalf("after the restore replay: %v", got)
	}
}

// A stopped org's reminders wait: none is pushed, and none is lost, until it serves again.
func TestStoppedOrgsRemindersWait(t *testing.T) {
	p, _, sender := reminderServer(t)
	ps := newPushService(t)
	sender.Client = webpush.NewClient(ps.srv.Client().Transport)
	sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.srv.URL+"/") }
	addSubscription(t, p.db, p.id, "wps_live", ps.srv.URL+"/live")
	now := time.Now().UTC().Truncate(time.Minute)
	addReminder(t, p.db, p.id, strings.Repeat("a", 26), now)
	toMultiMode(t, p.db, "org_staff")
	for _, q := range []string{`UPDATE server_settings SET value='eu' WHERE key='region'; INSERT INTO server_settings(key,value,updated_at) VALUES('cell:eu','','')`, `UPDATE orgs SET status='suspended',home_region='eu' WHERE id='` + storage.DefaultOrgID + `'`} {
		if _, err := p.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := sender.Fire(context.Background(), p.db, now); err != nil {
		t.Fatal(err)
	}
	if ps.count("/live") != 0 || count(t, p.db, `SELECT COUNT(*) FROM reminders`) != 1 {
		t.Fatalf("a suspended org's reminder was pushed (%v) or dropped", ps.hits)
	}
	if _, err := p.db.Exec(`UPDATE orgs SET status='active' WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	if err := sender.Fire(context.Background(), p.db, now); err != nil {
		t.Fatal(err)
	}
	if ps.count("/live") != 1 {
		t.Fatalf("the resumed org's reminder was not pushed: %v", ps.hits)
	}
}

// The same for one person whose organisation lost this app; a disabled one's reminders are dropped.
func TestAPausedPersonsRemindersWait(t *testing.T) {
	t.Run("single", func(t *testing.T) { pausedReminders(t, false) })
	t.Run("multi", func(t *testing.T) { pausedReminders(t, true) }) // on PostgreSQL, the claiming sender
}

func pausedReminders(t *testing.T, multi bool) {
	p, _, sender := reminderServer(t)
	ps := newPushService(t)
	sender.Client = webpush.NewClient(ps.srv.Client().Transport)
	sender.Allow = func(endpoint string) bool { return strings.HasPrefix(endpoint, ps.srv.URL+"/") }
	addSubscription(t, p.db, p.id, "wps_live", ps.srv.URL+"/live")
	now := time.Now().UTC().Truncate(time.Minute)
	addReminder(t, p.db, p.id, strings.Repeat("a", 26), now)
	if multi {
		toMultiMode(t, p.db, "org_staff")
	}
	fire := func(status string) (pushed, left int) {
		t.Helper()
		if _, err := p.db.Exec(`UPDATE users SET status=? WHERE id=?`, status, p.id); err != nil {
			t.Fatal(err)
		}
		if err := sender.Fire(context.Background(), p.db, now); err != nil {
			t.Fatal(err)
		}
		return ps.count("/live"), count(t, p.db, `SELECT COUNT(*) FROM reminders`)
	}
	if pushed, left := fire(storage.AccountPaused); pushed != 0 || left != 1 {
		t.Fatalf("paused: %d pushed, %d left", pushed, left)
	}
	if pushed, left := fire("active"); pushed != 1 || left != 0 {
		t.Fatalf("resumed: %d pushed, %d left", pushed, left)
	}
	// A pause, or the org's stop, that commits after the reminder was picked: it isn't dropped either.
	for i, q := range []string{`UPDATE users SET status='` + storage.AccountPaused + `'`, `UPDATE orgs SET status='suspended'`} {
		if i == 1 && !multi {
			continue
		}
		addReminder(t, p.db, p.id, strings.Repeat("c", 26), now)
		ps.onPush = func() {
			if _, err := p.db.Exec(q); err != nil {
				t.Error(err)
			}
		}
		if _, left := fire("active"); left != 1 {
			t.Fatalf("%s while sending: %d left", q, left)
		}
		ps.onPush = nil
		if _, err := p.db.Exec(`UPDATE orgs SET status='active'`); err != nil {
			t.Fatal(err)
		}
		if storage.IsPostgres(p.db) { // the claim ran out
			if _, err := p.db.Exec(`UPDATE reminders SET claimed_until=0`); err != nil {
				t.Fatal(err)
			}
		}
		if _, left := fire("active"); left != 0 {
			t.Fatalf("%s, then resumed: %d left", q, left)
		}
	}
	pushedBefore := ps.count("/live")
	addReminder(t, p.db, p.id, strings.Repeat("b", 26), now)
	if pushed, left := fire("disabled"); pushed != pushedBefore || left != 0 {
		t.Fatalf("disabled: %d pushed, %d left", pushed, left)
	}
}

// Through the org poll: a suspension refuses the org's sessions and devices and ends none, so each
// works again after the resume, also a device paired from an SSO session, which is bound to it. A
// deletion ends the sessions, and once its purge begins the devices: a phone may then erase its copy.
func TestSuspendAndResumeThroughThePoll(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	var code int
	p.deviceID, p.deviceSecret, code = p.register(t, p.mintToken(t), bytes.Repeat([]byte{1}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	if _, err := p.db.Exec(`UPDATE devices SET sso_issuer='https://idp',expires_at=?,hard_expires_at=? WHERE id=?`,
		time.Now().UTC().Add(auth.NativeDeviceIdle).Format(time.RFC3339), time.Now().UTC().Add(auth.NativeDeviceHard).Format(time.RFC3339), p.deviceID); err != nil {
		t.Fatal(err)
	}
	ssoDevice := *p
	ssoDevice.deviceID, ssoDevice.deviceSecret, code = p.register(t, p.mintToken(t), bytes.Repeat([]byte{2}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	if _, err := p.db.Exec(`UPDATE devices SET sso_session_id=(SELECT id FROM sessions WHERE user_id=? LIMIT 1) WHERE id=?`, pairUser, ssoDevice.deviceID); err != nil {
		t.Fatal(err)
	}
	toMultiMode(t, p.db, "org_staff")
	revision := int64(0)
	setStatus := func(s string) {
		t.Helper()
		revision++
		list := func(context.Context, int64) ([]suitedir.Org, int64, error) {
			return []suitedir.Org{{ID: storage.DefaultOrgID, Status: s, Revision: revision, HomeRegion: "local", Enabled: true}}, revision, nil
		}
		if err := orgsync.New(p.db, list).Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	device := func(c *pairClient) int {
		code, _ := status(t, c.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil))
		return code
	}
	setStatus("active")
	if device(p) != 200 || device(&ssoDevice) != 200 {
		t.Fatal("devices refused while the org serves")
	}
	setStatus("suspended")
	session := func() int {
		code, _ := status(t, p.do(t, http.MethodGet, "/api/v1/containers", nil, false, false))
		return code
	}
	if got := [3]int{device(p), device(&ssoDevice), session()}; got != [3]int{403, 403, 403} {
		t.Fatalf("a suspended org's native device, paired device and session: %v", got)
	}
	setStatus("active")
	if got := [3]int{device(p), device(&ssoDevice), session()}; got != [3]int{200, 200, 200} {
		t.Fatalf("after the resume: %v", got)
	}
	// A purge that has begun is final by itself, also for a device whose session is still there.
	purging := func(q string) {
		t.Helper()
		if _, err := p.db.Exec(q, "purge_fence:"+storage.DefaultOrgID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.db.Exec(`UPDATE orgs SET status='deleted' WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	purging(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'1','t')`)
	if code, body := status(t, ssoDevice.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil)); code != 401 || errorCode(t, body) != "device_revoked" {
		t.Fatalf("a purged org's paired device with its session: %d %s", code, body)
	}
	purging(`DELETE FROM server_settings WHERE key=?`)
	setStatus("deleted")
	if code, body := status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil)); code != 403 || errorCode(t, body) != "org_not_active" {
		t.Fatalf("a deleted org's native device before the purge: %d %s", code, body)
	}
	purging(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,'1','t')`)
	if code, body := status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/sync/pending", nil)); code != 401 || errorCode(t, body) != "device_revoked" {
		t.Fatalf("a deleted org's native device: %d %s", code, body)
	}
	if got := [2]int{device(&ssoDevice), session()}; got != [2]int{401, 401} || count(t, p.db, `SELECT COUNT(*) FROM sessions`) != 0 {
		t.Fatalf("a deleted org's paired device and session: %v", got)
	}
}
