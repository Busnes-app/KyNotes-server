package httpapi

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// memoryS3 is the least of S3 the object store needs. A hook sees each request first, and answers it if it says so.
func memoryS3(t *testing.T, scratch string, hooks ...func(http.ResponseWriter, *http.Request) bool) storage.ObjectStores {
	t.Helper()
	var mu sync.Mutex
	objects := map[string][]byte{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, hook := range hooks {
			if hook(w, r) {
				return
			}
		}
		mu.Lock()
		defer mu.Unlock()
		if q := r.URL.Query(); q.Has("list-type") || q.Has("versions") {
			root, entry := "ListBucketResult", "Contents"
			if q.Has("versions") {
				root, entry = "ListVersionsResult", "Version"
			}
			fmt.Fprintf(w, "<%s><IsTruncated>false</IsTruncated>", root)
			for path, raw := range objects {
				if key := strings.TrimPrefix(path, "/bucket/"); strings.HasPrefix(key, q.Get("prefix")) {
					fmt.Fprintf(w, "<%s><Key>%s</Key><Size>%d</Size><VersionId>null</VersionId><IsLatest>true</IsLatest></%s>", entry, key, len(raw), entry)
				}
			}
			fmt.Fprintf(w, "</%s>", root)
			return
		}
		switch raw, ok := objects[r.URL.Path]; {
		case r.Method == "PUT" && ok && r.Header.Get("If-None-Match") == "*":
			w.WriteHeader(http.StatusPreconditionFailed)
		case r.Method == "PUT":
			objects[r.URL.Path], _ = io.ReadAll(r.Body)
			w.Header().Set("ETag", `"object"`)
		case r.Method == "DELETE":
			delete(objects, r.URL.Path)
			w.WriteHeader(204)
		case !ok:
			w.WriteHeader(404)
		default:
			w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
			if r.Method == "GET" {
				_, _ = w.Write(raw)
			}
		}
	}))
	t.Cleanup(srv.Close)
	client, err := shareds3.New(shareds3.Config{Endpoint: srv.URL, Bucket: "bucket", AccessKey: "test", SecretKey: "test", HTTP: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return func(_ context.Context, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, "kynotes", "local", org, scratch, 1000)
	}
}

// nativeApp is nativeFixture behind the whole router, admission and rate limits included, as a hosted
// replica serves it: on PostgreSQL its blobs are in an object store.
func nativeApp(t *testing.T, tweak func(*config.Config)) *logoutFixture {
	t.Helper()
	f := nativeFixture(t)
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at,seq) VALUES('org_a',100000000,'2099-01-01T00:00:00Z',1)`); err != nil {
		t.Fatal(err)
	}
	cfg := f.cfg
	cfg.Limits.ChunkBytes, cfg.Limits.AttachmentMaxBytes = 4, 100
	if tweak != nil {
		tweak(&cfg)
	}
	blobs, err := blobstore.New(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	extras := []any{f.db, blobs, cfg, f.settings, DatabaseRequestSlots(8)}
	if storage.OnPostgresTest() {
		extras = append(extras, memoryS3(t, t.TempDir()))
	}
	f.router = NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, extras...)
	return f
}

// phone is a native device with its person's key; browser is the same person's hosted browser session.
type phone struct {
	*logoutFixture
	nativeCreds
	identity string
	browser  []*http.Cookie
}

func (f *logoutFixture) phone(t *testing.T, subject string) *phone {
	t.Helper()
	p := &phone{logoutFixture: f, nativeCreds: f.nativeLogin(t, subject, delivered(true))}
	p.want(t, 200, "POST", deviceBindingPath, "", nil)
	var made struct{ DeviceID string }
	p.json(t, &made, "PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), ""), nil)
	p.identity = made.DeviceID
	res := f.signInWith(subject, map[string]any{"org_id": "org_a"})
	if res.Code != 302 {
		t.Fatalf("browser sign-in: %d %s", res.Code, res.Body)
	}
	p.browser = res.Result().Cookies()
	return p
}

func newContentRequest(method, path, body string, headers map[string]string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(keySchemeHeader, keySchemeShared)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req
}

func (p *phone) call(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	return p.send(p.nativeCreds.sign(newContentRequest(method, path, body, headers)))
}

func (p *phone) inBrowser(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	return p.send(withCookies(newContentRequest(method, path, body, headers), p.browser))
}

func (p *phone) want(t *testing.T, code int, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	res := p.call(method, path, body, headers)
	if res.Code != code {
		t.Fatalf("%s %s: %d %s, want %d", method, path, res.Code, res.Body, code)
	}
	return res
}

func (p *phone) json(t *testing.T, out any, method, path, body string, headers map[string]string) {
	t.Helper()
	if res := p.want(t, 200, method, path, body, headers); json.Unmarshal(res.Body.Bytes(), out) != nil {
		t.Fatalf("%s %s: %s", method, path, res.Body)
	}
}

func saveHeaders(generation, base int64) map[string]string {
	return map[string]string{"X-Kynotes-Key-Generation": strconv.FormatInt(generation, 10), "X-Kynotes-Base-Version": strconv.FormatInt(base, 10)}
}

// notebook is what a phone made: a keyed notebook with a page of two versions, a conflict, a comment,
// a linked attachment and an unfinished upload.
type notebook struct{ id, page, conflict, comment, attachment, upload string }

func (p *phone) create(t *testing.T) string {
	t.Helper()
	var made struct{ ID string }
	p.json(t, &made, "POST", "/api/v1/containers", `{"kind":"workbook"}`, nil)
	return made.ID
}

func (p *phone) notebook(t *testing.T) (n notebook) {
	t.Helper()
	var made struct {
		ID, ConflictID, UploadID, AttachmentID, Digest string
		KeyGeneration, Version                         int64
	}
	n.id = p.create(t)
	p.json(t, &made, "POST", "/api/v1/containers/"+n.id+"/key-rotations", string(rotationBody(1, envJSON(p.identity, 2, 1))), nil)
	if made.KeyGeneration != 2 {
		t.Fatalf("first key: %+v", made)
	}
	p.want(t, 200, "PATCH", "/api/v1/containers/"+n.id, `{"metaCiphertext":"bmFtZQ==","baseVersion":0,"keyGeneration":2}`, nil)
	p.json(t, &made, "POST", "/api/v1/containers/"+n.id+"/objects", `{"kind":"note"}`, nil)
	n.page = made.ID
	p.want(t, 200, "PUT", "/api/v1/objects/"+n.page, "first", saveHeaders(2, 0))
	p.want(t, 200, "PUT", "/api/v1/objects/"+n.page, "second", saveHeaders(2, 1))
	stale := p.want(t, 409, "PUT", "/api/v1/objects/"+n.page, "stale", saveHeaders(2, 1))
	if json.Unmarshal(stale.Body.Bytes(), &made) != nil || made.ConflictID == "" {
		t.Fatalf("conflict: %s", stale.Body)
	}
	n.conflict = made.ConflictID
	p.json(t, &made, "POST", "/api/v1/objects/"+n.page+"/comments", `{"bodyCiphertext":"Y29tbWVudA==","keyGeneration":2}`, nil)
	n.comment = made.ID
	for _, last := range []bool{false, true} {
		p.json(t, &made, "POST", "/api/v1/containers/"+n.id+"/uploads", `{"declaredBytes":6,"kind":"attachment"}`, nil)
		n.upload = made.UploadID
		p.want(t, 200, "PATCH", "/api/v1/uploads/"+n.upload, "abcd", map[string]string{"X-Kynotes-Chunk-Index": "0"})
		if last {
			break
		}
		p.want(t, 200, "PATCH", "/api/v1/uploads/"+n.upload, "ef", map[string]string{"X-Kynotes-Chunk-Index": "1"})
		p.json(t, &made, "POST", "/api/v1/uploads/"+n.upload+"/finalize", `{"metadataCiphertext":"bWV0YQ==","keyGeneration":2}`, nil)
		n.attachment = made.AttachmentID
		p.want(t, 204, "POST", "/api/v1/objects/"+n.page+"/attachments", `{"attachmentId":"`+n.attachment+`","objectVersion":2}`, nil)
	}
	return n
}

// What the phone writes, the same person's browser reads, and the other way round; the phone can
// also take back what it wrote, but a notebook that holds something is deleted in the browser.
func TestAPhoneAndTheBrowserShareTheNotebooks(t *testing.T) {
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	digestPath := ""
	reads := map[string]string{
		"/api/v1/containers": n.id, "/api/v1/containers/" + n.id + "/changes": n.comment, "/api/v1/containers/" + n.id + "/envelopes": p.identity,
		"/api/v1/containers/" + n.id + "/members": p.UserID, "/api/v1/users/" + p.UserID + "/identity": p.identity,
		"/api/v1/objects/" + n.page: "second", "/api/v1/objects/" + n.page + "?version=1": "first",
		"/api/v1/objects/" + n.page + "/conflicts": n.conflict, "/api/v1/conflicts/" + n.conflict: "stale",
		"/api/v1/objects/" + n.page + "/comments": "Y29tbWVudA==", "/api/v1/objects/" + n.page + "/attachments": n.attachment,
		"/api/v1/attachments/" + n.attachment: "abcdef", "/api/v1/uploads/" + n.upload: `"nextChunk":1`,
	}
	for path, want := range reads {
		for who, res := range map[string]*httptest.ResponseRecorder{"phone": p.call("GET", path, "", nil), "browser": p.inBrowser("GET", path, "", nil)} {
			if res.Code != 200 || !strings.Contains(res.Body.String(), want) {
				t.Errorf("%s GET %s: %d %s, want %s", who, path, res.Code, res.Body, want)
			}
		}
	}
	for who, res := range map[string]*httptest.ResponseRecorder{"phone": p.call("GET", "/api/v1/users/"+p.UserID+"/identity", "", nil), "browser": p.inBrowser("GET", "/api/v1/users/"+p.UserID+"/identity", "", nil)} {
		var identity struct{ OrgID, UserID string }
		if err := json.Unmarshal(res.Body.Bytes(), &identity); err != nil || identity.OrgID != "org_a" || identity.UserID != p.UserID {
			t.Errorf("%s reads an identity without its organization: %s", who, res.Body)
		}
	}
	p.want(t, 404, "GET", "/api/v1/attachments/"+n.attachment+"/preview", "", nil)
	if err := f.db.QueryRow(`SELECT blob_digest FROM attachments WHERE id=?`, n.attachment).Scan(&digestPath); err != nil {
		t.Fatal(err)
	}
	p.want(t, 200, "HEAD", "/api/v1/containers/"+n.id+"/attachments/by-digest/"+digestPath, "", nil)
	if res := p.want(t, 200, "GET", "/api/v1/sync/pending", "", nil); !strings.Contains(res.Body.String(), n.id) {
		t.Errorf("sync/pending: %s", res.Body)
	}
	if res := p.inBrowser("PUT", "/api/v1/objects/"+n.page, "from the browser", saveHeaders(2, 2)); res.Code != 200 {
		t.Fatalf("browser save: %d %s", res.Code, res.Body)
	}
	if res := p.want(t, 200, "GET", "/api/v1/objects/"+n.page, "", nil); res.Body.String() != "from the browser" {
		t.Fatalf("the phone reads the browser's save: %s", res.Body)
	}
	p.want(t, 204, "POST", "/api/v1/conflicts/"+n.conflict+"/resolve", "", nil)
	p.want(t, 204, "DELETE", "/api/v1/comments/"+n.comment, "", nil)
	p.want(t, 204, "DELETE", "/api/v1/objects/"+n.page+"/attachments/"+n.attachment, "", nil)
	p.want(t, 204, "DELETE", "/api/v1/uploads/"+n.upload, "", nil)
	p.want(t, 204, "DELETE", "/api/v1/objects/"+n.page, "", nil)
	if res := p.inBrowser("GET", "/api/v1/objects/"+n.page, "", nil); res.Code != 404 {
		t.Errorf("the deleted page: %d", res.Code)
	}
	if res := p.want(t, 403, "DELETE", "/api/v1/containers/"+n.id, "", nil); authErrorCode(t, res) != "forbidden" {
		t.Errorf("deleting a notebook that was used: %s", res.Body)
	}
	blank := p.create(t)
	p.want(t, 204, "DELETE", "/api/v1/containers/"+blank, "", nil)

	// The audit names the device that acted.
	want := map[string]string{"container.create": "device=" + p.ID, "container.key_rotate": "device=" + p.ID, "container.delete": "blank,device=" + p.ID}
	if storage.IsPostgres(f.db) { // SQLite's preallocated cleanup slot has no reason, and never serves a phone
		want["comment.delete"] = "device=" + p.ID
	}
	for event, reason := range want {
		var got string
		if err := f.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event=? AND actor_user_id=? LIMIT 1`, event, p.UserID).Scan(&got); err != nil || got != reason {
			t.Errorf("%s audited %q (%v), want %q", event, got, err, reason)
		}
	}
}

// A person who has worked only in the browser signs in on a phone: it finds the notebook without
// anybody selecting it, gets the key sealed to the person's identity, reads and writes, and the browser
// reads that. Once the phone is removed in the browser, it is told so and reaches nothing.
func TestAPhoneSignedInLaterWorksUntilItIsRemoved(t *testing.T) {
	f := nativeApp(t, nil)
	web := f.phone(t, "alice") // only its browser and the identity are used
	browser := func(method, path, body string, headers map[string]string) (made struct{ ID string }) {
		t.Helper()
		res := web.inBrowser(method, path, body, headers)
		if res.Code == 403 && authErrorCode(t, res) == "sso_step_up_required" {
			var asked struct{ Error struct{ Challenge string } }
			_ = json.Unmarshal(res.Body.Bytes(), &asked)
			// What the person's confirmation in KyIdentity records.
			if _, err := f.db.Exec(`UPDATE sso_stepup SET verified=1,proof_sid='sid-alice',proof_iat=? WHERE id=?`, time.Now().Unix(), asked.Error.Challenge); err != nil {
				t.Fatal(err)
			}
			res = web.inBrowser(method, path, body, map[string]string{"X-Kynotes-Step-Up": asked.Error.Challenge})
		}
		if res.Code != 200 {
			t.Fatalf("browser %s %s: %d %s", method, path, res.Code, res.Body)
		}
		_ = json.Unmarshal(res.Body.Bytes(), &made)
		return made
	}
	book := browser("POST", "/api/v1/containers", `{"kind":"workbook"}`, nil).ID
	browser("POST", "/api/v1/containers/"+book+"/key-rotations", string(rotationBody(1, envJSON(web.identity, 2, 1))), nil)
	page := browser("POST", "/api/v1/containers/"+book+"/objects", `{"kind":"note"}`, nil).ID
	browser("PUT", "/api/v1/objects/"+page, "from the web", saveHeaders(2, 0))

	p := &phone{logoutFixture: f, nativeCreds: f.nativeLogin(t, "alice", delivered(true)), browser: web.browser}
	p.want(t, 200, "POST", deviceBindingPath, "", nil)
	var identity struct{ DeviceID string }
	p.json(t, &identity, "GET", "/api/v1/me/identity", "", nil)
	if identity.DeviceID != web.identity || p.ID == web.ID {
		t.Fatalf("identity %q on phone %s, want %q on a second phone", identity.DeviceID, p.ID, web.identity)
	}
	for path, want := range map[string]string{
		"/api/v1/containers": book, "/api/v1/containers/" + book + "/changes": page,
		"/api/v1/containers/" + book + "/envelopes": identity.DeviceID, "/api/v1/objects/" + page: "from the web",
	} {
		if res := p.want(t, 200, "GET", path, "", nil); !strings.Contains(res.Body.String(), want) {
			t.Errorf("GET %s: %s, want %s", path, res.Body, want)
		}
	}
	p.want(t, 200, "PUT", "/api/v1/objects/"+page, "from the phone", saveHeaders(2, 1))
	var made struct{ ID string }
	p.json(t, &made, "POST", "/api/v1/containers/"+book+"/objects", `{"kind":"note"}`, nil)
	p.want(t, 200, "PUT", "/api/v1/objects/"+made.ID, "new on the phone", saveHeaders(2, 0))
	inBrowser := func(id, want string) {
		t.Helper()
		if res := web.inBrowser("GET", "/api/v1/objects/"+id, "", nil); res.Code != 200 || res.Body.String() != want {
			t.Errorf("the browser reads %d %s, want %s", res.Code, res.Body, want)
		}
	}
	inBrowser(page, "from the phone")
	inBrowser(made.ID, "new on the phone")

	if res := web.inBrowser("DELETE", "/api/v1/devices/"+p.ID, "", nil); res.Code != 204 {
		t.Fatalf("removing the phone: %d %s", res.Code, res.Body)
	}
	for _, c := range [][2]string{{"GET", "/api/v1/containers"}, {"GET", "/api/v1/containers/" + book + "/envelopes"}, {"GET", "/api/v1/objects/" + page}, {"PUT", "/api/v1/objects/" + page}, {"POST", "/api/v1/containers"}} {
		if res := p.want(t, 401, c[0], c[1], `{"kind":"workbook"}`, saveHeaders(2, 2)); authErrorCode(t, res) != "device_revoked" {
			t.Errorf("a removed phone's %s %s: %s", c[0], c[1], res.Body)
		}
	}
	inBrowser(page, "from the phone") // and the person keeps everything
}

const selfRevoke = "POST /api/v1/devices/self/revoke"

// A phone's sign-out ends that phone and nothing else: not another phone, not the browser, not by a
// cookie, a wrong secret or somebody else's credential. The notebooks and their keys stay.
func TestAPhoneSignsItselfOut(t *testing.T) {
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	other := &phone{logoutFixture: f, nativeCreds: f.nativeLogin(t, "alice", delivered(true))}
	bob := f.phone(t, "bob")
	_, path, _ := strings.Cut(selfRevoke, " ")
	audits := func(device string) (reasons []string) {
		t.Helper()
		rows, err := f.db.Query(`SELECT reason_code FROM audit_events WHERE event='device.revoke' AND actor_device_id=?`, device)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var reason string
			if err := rows.Scan(&reason); err != nil {
				t.Fatal(err)
			}
			reasons = append(reasons, reason)
		}
		return reasons
	}

	if res := p.inBrowser("POST", path, "", nil); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
		t.Errorf("a browser: %d %s", res.Code, res.Body)
	}
	wrong := nativeCreds{ID: p.ID, Secret: "x" + p.Secret}
	if res := f.asDevice(wrong, "POST", path, ""); res.Code != 401 || authErrorCode(t, res) != "unauthenticated" {
		t.Errorf("a wrong secret: %d %s", res.Code, res.Body)
	}
	identity := nativeCreds{ID: p.identity, Secret: p.Secret}
	if res := f.asDevice(identity, "POST", path, ""); res.Code != 401 {
		t.Errorf("the identity's device: %d %s", res.Code, res.Body)
	}
	p.want(t, 200, "GET", "/api/v1/containers", "", nil)

	// Bob's cookies and a body naming another device decide nothing.
	req := withCookies(newContentRequest("POST", path, `{"id":"`+other.ID+`","deviceId":"`+bob.ID+`"}`, nil), bob.browser)
	if res := f.send(p.nativeCreds.sign(req)); res.Code != 204 || res.Body.Len() != 0 {
		t.Fatalf("signing out: %d %s", res.Code, res.Body)
	}
	for _, c := range [][2]string{{"GET", "/api/v1/containers"}, {"PUT", "/api/v1/objects/" + n.page}, {"POST", path}} {
		if res := p.want(t, 401, c[0], c[1], "", saveHeaders(2, 2)); authErrorCode(t, res) != "device_revoked" {
			t.Errorf("%s %s after signing out: %s", c[0], c[1], res.Body)
		}
	}
	if got := audits(p.ID); !slices.Equal(got, []string{"self"}) || len(audits(other.ID))+len(audits(bob.ID)) != 0 {
		t.Errorf("audited %q", got)
	}
	other.want(t, 200, "PUT", "/api/v1/objects/"+n.page, "third", saveHeaders(2, 2))
	bob.want(t, 200, "GET", "/api/v1/containers", "", nil)
	for path, want := range map[string]string{"/api/v1/objects/" + n.page: "third", "/api/v1/containers/" + n.id + "/envelopes": p.identity} {
		if res := p.inBrowser("GET", path, "", nil); res.Code != 200 || !strings.Contains(res.Body.String(), want) {
			t.Errorf("the browser's %s: %d %s", path, res.Code, res.Body)
		}
	}
	if res := bob.inBrowser("GET", "/api/v1/containers", "", nil); res.Code != 200 {
		t.Errorf("bob's browser: %d %s", res.Code, res.Body)
	}

	// Twice at once: signed out once.
	codes := make(chan int, 2)
	for range 2 {
		go func() { codes <- other.call("POST", path, "", nil).Code }()
	}
	if got := []int{<-codes, <-codes}; !slices.Contains(got, 204) || (got[0] != 204 && got[0] != 401) || (got[1] != 204 && got[1] != 401) {
		t.Errorf("twice at once: %v", got)
	}
	if got := audits(other.ID); !slices.Equal(got, []string{"self"}) {
		t.Errorf("twice at once audited %q", got)
	}
}

// Signing out works while the person or the organisation is paused and while KyIdentity's answer is
// too old, and it holds once they are back. An ended sign-in needs none.
func TestAPhoneSignsItselfOutWhilePaused(t *testing.T) {
	feedRead := func(moved string) string {
		return `UPDATE server_settings SET value=CAST(CAST(value AS bigint)` + moved + ` AS text) WHERE key='` + storage.OrgFeedReadKey + `'`
	}
	f := nativeApp(t, nil)
	_, path, _ := strings.Cut(selfRevoke, " ")
	for name, c := range map[string]struct{ stop, undo, code string }{
		"organisation suspended": {`UPDATE orgs SET status='suspended' WHERE id='org_a'`, `UPDATE orgs SET status='active' WHERE id='org_a'`, "org_not_active"},
		"person paused":          {`UPDATE users SET status='paused' WHERE sso_subject='alice'`, `UPDATE users SET status='active' WHERE sso_subject='alice'`, "org_not_active"},
		"answer too old":         {feedRead(`-90000`), feedRead(`+90000`), "unavailable"},
	} {
		phone := f.nativeLogin(t, "alice", delivered(true))
		if _, err := f.db.Exec(c.stop); err != nil {
			t.Fatal(err)
		}
		if res := f.asDevice(phone, "GET", "/api/v1/containers", ""); authErrorCode(t, res) != c.code {
			t.Errorf("%s: reading %d %s, want %s", name, res.Code, res.Body, c.code)
		}
		if res := f.asDevice(phone, "POST", path, ""); res.Code != 204 {
			t.Errorf("%s: signing out %d %s", name, res.Code, res.Body)
		}
		if _, err := f.db.Exec(c.undo); err != nil {
			t.Fatal(err)
		}
		if res := f.asDevice(phone, "GET", "/api/v1/containers", ""); res.Code != 401 || authErrorCode(t, res) != "device_revoked" {
			t.Errorf("%s, afterwards: %d %s", name, res.Code, res.Body)
		}
	}
	expired := f.nativeLogin(t, "alice", delivered(true))
	if _, err := f.db.Exec(`UPDATE devices SET expires_at='2020-01-01T00:00:00Z' WHERE id=?`, expired.ID); err != nil {
		t.Fatal(err)
	}
	if res := f.asDevice(expired, "POST", path, ""); res.Code != 401 || authErrorCode(t, res) != "session_expired" {
		t.Errorf("expired: %d %s", res.Code, res.Body)
	}
}

// Every served route but the allowed ones refuses a phone, and none of the allowed ones but the
// reads of selected notebooks takes a device paired by QR code.
func TestAPhoneReachesOnlyItsOwnRoutes(t *testing.T) {
	f := nativeApp(t, func(c *config.Config) { c.RateLimit.LoginPerMinute, c.RateLimit.PairingPerHour = 1000, 1000 })
	p := f.phone(t, "alice")
	qr := newPairClient(t, strings.Repeat("p", 32))
	var code int
	if qr.deviceID, qr.deviceSecret, code = qr.register(t, qr.mintToken(t), []byte(strings.Repeat("k", 32))); code != 200 {
		t.Fatalf("register: %d", code)
	}
	selecting := []string{"GET /api/v1/containers", "GET /api/v1/containers/{id}/changes", "GET /api/v1/containers/{id}/envelopes", "GET /api/v1/objects/{id}", "GET /api/v1/objects/{id}/conflicts", "GET /api/v1/conflicts/{id}", "GET /api/v1/sync/pending"}
	served := servedRoutes(t)
	for route := range auth.NativeDeviceRoutes {
		if !slices.Contains(served, route) && route != "GET /device-protected" {
			t.Errorf("%s is allowed but not served", route)
		}
	}
	for _, route := range served {
		if catchAllRoutes[route] || publicRoutes[route] || route == selfRevoke { // that one ends p: TestAPhoneSignsItselfOut
			continue
		}
		method, path, _ := strings.Cut(route, " ")
		path = pathParam.ReplaceAllString(path, "x")
		res := p.call(method, path, "", nil)
		refused := res.Code == 401 && (method == "HEAD" || authErrorCode(t, res) == "unauthenticated")
		switch {
		case strings.Contains(route, " /api/v1/admin/") || strings.Contains(route, " /api/admin/"):
			if res.Code < 400 {
				t.Errorf("%s: %d %s", route, res.Code, res.Body)
			}
		case passwordRoutes[route]:
			if res.Code != 404 {
				t.Errorf("%s: %d %s", route, res.Code, res.Body)
			}
		case refused == auth.NativeDeviceRoutes[route]:
			t.Errorf("%s from a phone: %d %s, allowed %v", route, res.Code, res.Body, auth.NativeDeviceRoutes[route])
		}
		if auth.NativeDeviceRoutes[route] && !slices.Contains(selecting, route) {
			if code, body := status(t, qr.doDeviceOnly(t, method, path, nil)); code != 401 {
				t.Errorf("%s from a QR-paired device: %d %s", route, code, body)
			}
		}
	}
}

// A device paired by QR code still sees only what its person selected for it.
func TestAQRPairedDeviceStillReadsOnlyItsSelection(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	cid := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	page, code := p.save(t, cid, "", keyForTest(t, p.db, cid, pairUser))
	if code != 200 {
		t.Fatalf("save: %d", code)
	}
	if p.deviceID, p.deviceSecret, code = p.register(t, p.mintToken(t), []byte(strings.Repeat("k", 32))); code != 200 {
		t.Fatalf("register: %d", code)
	}
	for path, want := range map[string]int{"/api/v1/containers/" + cid + "/changes": 404, "/api/v1/containers/" + cid + "/envelopes": 404, "/api/v1/objects/" + page: 404, "/api/v1/objects/" + page + "/conflicts": 404} {
		if code, body := status(t, p.doDeviceOnly(t, "GET", path, nil)); code != want {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	for _, path := range []string{"/api/v1/containers", "/api/v1/sync/pending"} {
		if code, body := status(t, p.doDeviceOnly(t, "GET", path, nil)); code != 200 || strings.Contains(body, cid) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	// It makes no keys, so there is no room for a large notebook's either.
	req := nativeCreds{p.deviceID, p.deviceSecret, ""}.sign(newContentRequest("POST", "/api/v1/containers/"+cid+"/key-rotations", "", nil))
	if _, verified, large, _, _ := checkAdmissionCaller(p.db, req, false); !verified || large {
		t.Errorf("admitted %v, with room for keys %v", verified, large)
	}
}

// With a phone's credential the cookie sent along decides nothing: neither whose notebook it is, nor
// whether the request needs a CSRF token, nor what a dead device answers.
func TestAPhoneRequestIsThePhonesAlsoWithACookie(t *testing.T) {
	f := nativeApp(t, nil)
	alice, bob := f.phone(t, "alice"), f.phone(t, "bob")
	both := func() *httptest.ResponseRecorder {
		req := newContentRequest("POST", "/api/v1/containers", `{"kind":"workbook"}`, nil)
		for _, c := range bob.browser {
			req.AddCookie(c)
		}
		return f.send(alice.nativeCreds.sign(req))
	}
	res := both()
	var made struct{ ID string }
	var owner string
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &made) != nil {
		t.Fatalf("both credentials: %d %s", res.Code, res.Body)
	}
	if err := f.db.QueryRow(`SELECT owner_user_id FROM containers WHERE id=?`, made.ID).Scan(&owner); err != nil || owner != alice.UserID {
		t.Fatalf("the notebook belongs to %s (%v), want the phone's person", owner, err)
	}
	// Admission charges the same person, and a cookie request with a dead credential stays its session's.
	admitted := func(secret string) string {
		req := withCookies(newContentRequest("POST", "/api/v1/containers", "", nil), bob.browser)
		uid, _, _, _, _ := checkAdmissionCaller(f.db, nativeCreds{alice.ID, secret, ""}.sign(req), false)
		return uid
	}
	if live, dead := admitted(alice.Secret), admitted("wrong"); live != alice.UserID || dead != bob.UserID {
		t.Fatalf("admitted as %s and %s, want %s and %s", live, dead, alice.UserID, bob.UserID)
	}
	// It may send the keys of a large notebook, the only route of its own with room for them.
	large := func(path string) bool {
		_, _, large, _, _ := checkAdmissionCaller(f.db, nativeCreds{alice.ID, alice.Secret, ""}.sign(newContentRequest("POST", path, "", nil)), false)
		return large
	}
	rotations := "/api/v1/containers/" + made.ID + "/key-rotations"
	if !large(rotations) || large("/api/v1/containers/"+made.ID+"/envelopes") || large("/api/v1/share-links") {
		t.Fatal("a phone has room for large bodies elsewhere, or none for its keys")
	}
	if _, err := f.db.Exec(`UPDATE devices SET revoked_at=? WHERE id=?`, time.Now().UTC().Format(time.RFC3339), alice.ID); err != nil {
		t.Fatal(err)
	}
	if res := both(); res.Code != 401 || authErrorCode(t, res) != "device_revoked" {
		t.Fatalf("a revoked phone with a good cookie: %d %s", res.Code, res.Body)
	}
	// Without device headers the cookie still needs its token.
	req := newContentRequest("POST", "/api/v1/containers", `{"kind":"workbook"}`, nil)
	for _, c := range bob.browser {
		req.AddCookie(c)
	}
	if res := f.send(req); res.Code != 403 || authErrorCode(t, res) != "csrf_failed" {
		t.Fatalf("a cookie without its token: %d %s", res.Code, res.Body)
	}
}

// A phone makes a notebook's first key, for its own person alone. Every later key, and any notebook
// somebody else is in, needs the browser's confirmation.
func TestAPhoneMakesOnlyAFirstKey(t *testing.T) {
	f := nativeApp(t, nil)
	alice, bob := f.phone(t, "alice"), f.phone(t, "bob")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	keys := func(cid string) (n int) {
		t.Helper()
		if err := f.db.QueryRow(`SELECT COUNT(*) FROM key_envelopes WHERE container_id=?`, cid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	rotate := func(cid string, expected int64, items ...string) (int, string) {
		t.Helper()
		res := alice.call("POST", "/api/v1/containers/"+cid+"/key-rotations", string(rotationBody(expected, items...)), nil)
		return res.Code, authErrorCode(t, res)
	}
	own := envJSON(alice.identity, 2, 1)
	for name, c := range map[string]struct {
		change string // to the notebook, by ID
		items  []string
		code   int
	}{
		"another member":           {`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('mem_other',?,'` + bob.UserID + `','viewer','now')`, []string{own}, 403},
		"a team":                   {`UPDATE containers SET kind='team' WHERE id=?`, []string{own}, 403},
		"a team's notebook":        {`UPDATE containers SET team_id=(SELECT MIN(id) FROM containers WHERE owner_user_id='` + bob.UserID + `') WHERE id=?`, []string{own}, 403},
		"a notebook shared before": {`UPDATE containers SET shared_generation=1 WHERE id=?`, []string{own}, 403},
		"someone else's notebook":  {`UPDATE containers SET owner_user_id='` + bob.UserID + `' WHERE id=?`, []string{own}, 403},
		"a notebook with a key":    {`INSERT INTO key_envelopes(id,container_id,device_id,key_generation,alg,envelope,created_at) VALUES('env_old',?,'` + alice.identity + `',1,'x',x'01','now')`, []string{own}, 403},
		"a copy for its own phone": {"", []string{own, envJSON(alice.ID, 2, 1)}, 400},
		"no copy for its person":   {"", []string{envJSON(alice.ID, 2, 1)}, 400},
		"a copy for another":       {"", []string{envJSON(bob.identity, 2, 1)}, 400},
	} {
		if strings.Contains(c.change, "team_id") {
			bob.create(t)
		}
		cid := alice.create(t)
		if c.change != "" {
			exec(c.change, cid)
		}
		before := keys(cid)
		if code, _ := rotate(cid, 1, c.items...); code != c.code || keys(cid) != before {
			t.Errorf("%s: %d with %d keys, want %d with %d", name, code, keys(cid), c.code, before)
		}
	}
	n := alice.create(t)
	if code, _ := rotate(n, 1, own); code != 200 {
		t.Fatalf("first key: %d", code)
	}
	if code, body := rotate(n, 2, envJSON(alice.identity, 3, 1)); code != 403 || body != "forbidden" {
		t.Errorf("a second key: %d %s", code, body)
	}
	if code, body := rotate(n, 1, own); code != 409 || body != "already_exists" {
		t.Errorf("a repeated first key: %d %s", code, body)
	}
	if res := bob.call("POST", "/api/v1/containers/"+n+"/key-rotations", string(rotationBody(1, own)), nil); res.Code != 404 {
		t.Errorf("a stranger's phone: %d %s", res.Code, res.Body)
	}
	team := alice.create(t)
	exec(`UPDATE containers SET kind='team' WHERE id=?`, team) // her own, which the browser may add to
	for _, body := range []string{`{"kind":"team"}`, `{"kind":"workbook","teamId":"` + team + `"}`} {
		if res := alice.call("POST", "/api/v1/containers", body, nil); res.Code != 403 || authErrorCode(t, res) != "forbidden" {
			t.Errorf("creating %s: %d %s", body, res.Code, res.Body)
		}
	}

	// The team's own name, and the team itself while it is still empty: the browser's to change.
	exec(`UPDATE containers SET shared_generation=1,key_generation=1 WHERE id=?`, team)
	rename := `{"metaCiphertext":"bmFtZQ==","baseVersion":0,"keyGeneration":1}`
	state := func() (version int64, deleted string) {
		t.Helper()
		if err := f.db.QueryRow(`SELECT meta_version,deleted_at FROM containers WHERE id=?`, team).Scan(&version, &deleted); err != nil {
			t.Fatal(err)
		}
		return
	}
	if res := alice.call("PATCH", "/api/v1/containers/"+team, rename, nil); res.Code != 403 || authErrorCode(t, res) != "forbidden" {
		t.Errorf("naming a team: %d %s", res.Code, res.Body)
	}
	empty := alice.create(t)
	exec(`UPDATE containers SET kind='team' WHERE id=?`, empty)
	if res := alice.call("DELETE", "/api/v1/containers/"+empty, "", nil); res.Code != 403 || authErrorCode(t, res) != "forbidden" {
		t.Errorf("deleting a team: %d %s", res.Code, res.Body)
	}
	if version, deleted := state(); version != 0 || deleted != "" {
		t.Errorf("the team changed: version %d, deleted %q", version, deleted)
	}
	if res := alice.inBrowser("PATCH", "/api/v1/containers/"+team, rename, nil); res.Code != 200 {
		t.Errorf("naming a team in the browser: %d %s", res.Code, res.Body)
	}
	if res := alice.inBrowser("DELETE", "/api/v1/containers/"+empty, "", nil); res.Code != 204 {
		t.Errorf("deleting an empty team in the browser: %d %s", res.Code, res.Body)
	}

	// The phone and the browser, or two phones, at once: one key is made, the other is told it moved.
	race := alice.create(t)
	codes := make(chan int, 2)
	for range 2 {
		go func() {
			codes <- alice.call("POST", "/api/v1/containers/"+race+"/key-rotations", string(rotationBody(1, own)), nil).Code
		}()
	}
	if got := []int{<-codes, <-codes}; !slices.Contains(got, 200) || !slices.Contains(got, 409) || keys(race) != 1 {
		t.Errorf("two first keys at once: %v, %d keys", got, keys(race))
	}
}

// A phone gets the keys wrapped to itself and to its person's identity, never another member's.
func TestAPhoneReadsOnlyItsPersonsKeys(t *testing.T) {
	f := nativeApp(t, nil)
	alice, bob := f.phone(t, "alice"), f.phone(t, "bob")
	other := f.nativeLogin(t, "alice", nil) // a second phone of the same person
	n := alice.notebook(t)
	for _, q := range []string{
		`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES('mem_bob','` + n.id + `','` + bob.UserID + `','editor','now')`,
		`INSERT INTO key_envelopes(id,container_id,device_id,key_generation,alg,envelope,created_at) VALUES('env_phone','` + n.id + `','` + alice.ID + `',2,'x',x'01','now'),('env_other','` + n.id + `','` + other.ID + `',2,'x',x'01','now'),('env_bob','` + n.id + `','` + bob.identity + `',2,'x',x'01','now')`,
	} {
		if _, err := f.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	devices := func(p *phone) (out []string) {
		t.Helper()
		var list []struct{ DeviceID string }
		p.json(t, &list, "GET", "/api/v1/containers/"+n.id+"/envelopes", "", nil)
		for _, e := range list {
			out = append(out, e.DeviceID)
		}
		slices.Sort(out)
		return
	}
	want := []string{alice.ID, alice.identity}
	slices.Sort(want)
	if got := devices(alice); !slices.Equal(got, want) {
		t.Errorf("alice's phone got keys for %v, want %v", got, want)
	}
	if got := devices(bob); !slices.Equal(got, []string{bob.identity}) {
		t.Errorf("bob's phone got keys for %v", got)
	}
	pending := func() bool {
		return strings.Contains(bob.want(t, 200, "GET", "/api/v1/sync/pending", "", nil).Body.String(), n.id)
	}
	if !pending() {
		t.Error("bob's phone doesn't hear of the notebook")
	}
	// A member the notebook lost reads and writes nothing, on the phone too.
	if _, err := f.db.Exec(`UPDATE memberships SET revoked_at='now' WHERE id='mem_bob'`); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{{"GET", "/api/v1/objects/" + n.page}, {"GET", "/api/v1/attachments/" + n.attachment}, {"PUT", "/api/v1/objects/" + n.page}, {"DELETE", "/api/v1/objects/" + n.page}, {"DELETE", "/api/v1/objects/" + n.page + "/attachments/" + n.attachment}} {
		bob.want(t, 404, r[0], r[1], "x", saveHeaders(2, 2))
	}
	if pending() {
		t.Error("bob's phone still hears of the notebook")
	}
}

// The upload and comment limits are the person's, shared by phone and browser. A credential that
// does not verify spends nobody's.
func TestAPhoneSharesItsPersonsRateLimit(t *testing.T) {
	f := nativeApp(t, func(c *config.Config) { c.RateLimit.UploadPerMinute = 3 })
	p := f.phone(t, "alice")
	path := "/api/v1/uploads/" + mint(t, "ups")
	for i := range 4 {
		forged := newContentRequest("GET", path, "", nil)
		forged.Header.Set("X-Kynotes-Device-Id", p.ID)
		forged.Header.Set("X-Kynotes-Device-Secret", "wrong")
		forged.RemoteAddr = fmt.Sprintf("203.0.113.%d:1", i+1)
		if res := f.send(forged); res.Code != 401 {
			t.Fatalf("a wrong secret: %d %s", res.Code, res.Body)
		}
	}
	p.want(t, 404, "GET", path, "", nil)
	p.want(t, 404, "GET", path, "", nil)
	if res := p.inBrowser("GET", path, "", nil); res.Code != 404 {
		t.Fatalf("browser: %d %s", res.Code, res.Body)
	}
	if res := p.want(t, 429, "GET", path, "", nil); res.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	if res := p.inBrowser("GET", path, "", nil); res.Code != 429 {
		t.Errorf("browser after the phone spent it: %d", res.Code)
	}
}

// writes is one request for every route on which a phone changes something, each valid for n.
func (p *phone) writes(t *testing.T, n notebook) map[string][3]string {
	t.Helper()
	fresh := p.create(t)
	return map[string][3]string{
		"POST /api/v1/containers":                                {"/api/v1/containers", `{"kind":"workbook"}`},
		"PATCH /api/v1/containers/{id}":                          {"/api/v1/containers/" + n.id, `{"metaCiphertext":"bmFtZQ==","baseVersion":1,"keyGeneration":2}`},
		"DELETE /api/v1/containers/{id}":                         {"/api/v1/containers/" + p.create(t), ""},
		"POST /api/v1/containers/{id}/key-rotations":             {"/api/v1/containers/" + fresh + "/key-rotations", string(rotationBody(1, envJSON(p.identity, 2, 1)))},
		"POST /api/v1/containers/{id}/objects":                   {"/api/v1/containers/" + n.id + "/objects", `{"kind":"note"}`},
		"PUT /api/v1/objects/{id}":                               {"/api/v1/objects/" + n.page, "third"},
		"DELETE /api/v1/objects/{id}":                            {"/api/v1/objects/" + n.page, ""},
		"POST /api/v1/conflicts/{id}/resolve":                    {"/api/v1/conflicts/" + n.conflict + "/resolve", ""},
		"POST /api/v1/objects/{id}/comments":                     {"/api/v1/objects/" + n.page + "/comments", `{"bodyCiphertext":"Y29tbWVudA==","keyGeneration":2}`},
		"DELETE /api/v1/comments/{id}":                           {"/api/v1/comments/" + n.comment, ""},
		"POST /api/v1/containers/{id}/uploads":                   {"/api/v1/containers/" + n.id + "/uploads", `{"declaredBytes":4,"kind":"attachment"}`},
		"PATCH /api/v1/uploads/{id}":                             {"/api/v1/uploads/" + n.upload, "ef", "1"},
		"DELETE /api/v1/uploads/{id}":                            {"/api/v1/uploads/" + n.upload, ""},
		"POST /api/v1/objects/{id}/attachments":                  {"/api/v1/objects/" + n.page + "/attachments", `{"attachmentId":"` + n.attachment + `","objectVersion":1}`},
		"DELETE /api/v1/objects/{id}/attachments/{attachmentId}": {"/api/v1/objects/" + n.page + "/attachments/" + n.attachment, ""},
	}
}

// A phone whose person may only read a notebook changes neither its pages nor what is attached to them.
func TestAPhoneOfAViewerOnlyReads(t *testing.T) {
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	writes := p.writes(t, n)
	if _, err := f.db.Exec(`UPDATE memberships SET role='viewer' WHERE container_id=? AND user_id=?`, n.id, p.UserID); err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"PUT /api/v1/objects/{id}", "POST /api/v1/objects/{id}/attachments", "DELETE /api/v1/objects/{id}/attachments/{attachmentId}"} {
		method, _, _ := strings.Cut(route, " ")
		if res := p.want(t, 403, method, writes[route][0], writes[route][1], saveHeaders(2, 2)); authErrorCode(t, res) != "forbidden" {
			t.Errorf("%s: %s", route, res.Body)
		}
	}
	if res := p.want(t, 200, "GET", "/api/v1/objects/"+n.page, "", nil); res.Body.String() != "second" {
		t.Errorf("the page: %s", res.Body)
	}
	if res := p.want(t, 200, "GET", "/api/v1/objects/"+n.page+"/attachments", "", nil); !strings.Contains(res.Body.String(), n.attachment) {
		t.Errorf("its attachments: %s", res.Body)
	}
}

// racing is racingWriter for a request to f in org_a.
func (f *logoutFixture) racing(t *testing.T, req *http.Request, change string) *httptest.ResponseRecorder {
	t.Helper()
	return racingWriter(t, f.db, "org_a", func() *httptest.ResponseRecorder { return f.send(req) }, change)
}

// racingWriter holds org's writer lock until what send sends, already admitted, waits for it; then it applies
// change and lets go. It holds nothing else: with the gate every writer shares, a phone's request would wait at
// its device check already, and find the change there.
func racingWriter[T any](t *testing.T, db *sql.DB, org string, send func() T, change string) T {
	t.Helper()
	writer, err := db.BeginTx(storage.OrgWrite(t.Context(), org), nil)
	if err != nil {
		t.Fatal(err)
	}
	var hi, lo int64
	err = writer.QueryRow(`SELECT classid,objid FROM pg_locks WHERE pid=pg_backend_pid() AND locktype='advisory' AND objsubid=2`).Scan(&hi, &lo)
	_ = writer.Rollback()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true}) // takes no lock of its own
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SET TRANSACTION READ WRITE`); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := tx.QueryRow(`SELECT pg_backend_pid() FROM (SELECT pg_advisory_xact_lock(CAST(CAST(CAST(? AS bigint) AS bit(32)) AS int),CAST(CAST(CAST(? AS bigint) AS bit(32)) AS int))) l`, hi, lo).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan T, 1)
	go func() { done <- send() }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		var waiting bool
		err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND CAST(? AS int)=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
		if err != nil || time.Now().After(deadline) || len(done) > 0 {
			t.Fatalf("the request did not wait for the writer lock (%v)", err)
		}
		if waiting {
			break
		}
	}
	if _, err := tx.Exec(change); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return <-done
}

// Someone removed from a notebook, or made a reader of it, after their request was admitted but before
// it commits changes nothing in it, from the browser as from the phone.
func TestAMemberRemovedOrDemotedBeforeTheCommitWritesNothing(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs the org's writer lock: set KYNOTES_TEST_DATABASE_URL")
	}
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	writes := p.writes(t, n)
	for _, other := range []string{"POST /api/v1/containers", "DELETE /api/v1/containers/{id}", "POST /api/v1/containers/{id}/key-rotations"} {
		delete(writes, other) // another notebook
	}
	delete(writes, "DELETE /api/v1/uploads/{id}") // whoever began an upload may give it up
	finalizes := []string{"POST /api/v1/uploads/{id}/finalize", "POST the same for a preview"}
	for i, kind := range []string{"attachment", "preview"} {
		var up struct{ UploadID string }
		p.json(t, &up, "POST", "/api/v1/containers/"+n.id+"/uploads", `{"declaredBytes":4,"kind":"`+kind+`"}`, nil)
		p.want(t, 200, "PATCH", "/api/v1/uploads/"+up.UploadID, "wxyz", map[string]string{"X-Kynotes-Chunk-Index": "0"})
		writes[finalizes[i]] = [3]string{"/api/v1/uploads/" + up.UploadID + "/finalize", `{"metadataCiphertext":"","keyGeneration":2}`}
	}
	state := func() (out string) {
		t.Helper()
		if err := f.db.QueryRow(`SELECT (SELECT string_agg(id||':'||change_seq||':'||meta_version,',' ORDER BY id) FROM containers)||' '||(SELECT COUNT(*) FROM objects WHERE deleted_at='')||' '||(SELECT COUNT(*) FROM object_versions)||' '||(SELECT COUNT(*) FROM comments WHERE deleted_at='')||' '||(SELECT COUNT(*) FROM attachments)||' '||(SELECT string_agg(attachment_id||object_version,',' ORDER BY object_version) FROM attachment_refs)||' '||(SELECT string_agg(id||status||received_bytes,',' ORDER BY id) FROM upload_sessions)||' '||(SELECT COUNT(*) FROM conflicts WHERE resolved_at='')`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return
	}
	before := state()
	member := ` WHERE container_id='` + n.id + `' AND user_id='` + p.UserID + `'`
	for route, w := range writes {
		method, _, _ := strings.Cut(route, " ")
		for _, c := range []struct {
			change, undo string
			code         int
		}{
			{`UPDATE memberships SET role='viewer'` + member, `UPDATE memberships SET role='owner'` + member, 403},
			{`UPDATE memberships SET revoked_at='2026-01-02T03:04:05Z'` + member, `UPDATE memberships SET revoked_at=''` + member, 404},
			// The notebook is left below a team that is gone.
			{`UPDATE containers SET team_id='gone' WHERE id='` + n.id + `'`, `UPDATE containers SET team_id='' WHERE id='` + n.id + `'`, 404},
		} {
			if c.code == 403 && route == "DELETE /api/v1/comments/{id}" {
				continue // their own comment stays theirs to delete
			}
			for by, sign := range map[string]func(*http.Request) *http.Request{
				"phone":   p.nativeCreds.sign,
				"browser": func(r *http.Request) *http.Request { return withCookies(r, p.browser) },
			} {
				headers := saveHeaders(2, 2)
				headers["X-Kynotes-Chunk-Index"] = w[2]
				res := f.racing(t, sign(newContentRequest(method, w[0], w[1], headers)), c.change)
				if res.Code != c.code {
					t.Errorf("%s, %s, %s: %d %s, want %d", route, by, c.change, res.Code, res.Body, c.code)
				}
				if after := state(); after != before {
					t.Fatalf("%s, %s, %s changed something:\n%s\n%s", route, by, c.change, before, after)
				}
				if _, err := f.db.Exec(c.undo); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	// An upload that ended meanwhile, as by a cancel on another replica, takes no chunk and makes no attachment.
	for _, route := range append(finalizes, "PATCH /api/v1/uploads/{id}") {
		w := writes[route]
		method, _, _ := strings.Cut(route, " ")
		id := strings.Split(w[0], "/")[4]
		res := f.racing(t, p.nativeCreds.sign(newContentRequest(method, w[0], w[1], map[string]string{"X-Kynotes-Chunk-Index": w[2]})), `UPDATE upload_sessions SET status='failed' WHERE id='`+id+`'`)
		if res.Code != 410 {
			t.Errorf("%s of an ended upload: %d %s", route, res.Code, res.Body)
		}
		if after := state(); after != strings.Replace(before, id+"pending", id+"failed", 1) {
			t.Errorf("%s of an ended upload changed something:\n%s\n%s", route, before, after)
		}
		if _, err := f.db.Exec(`UPDATE upload_sessions SET status='pending' WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
	}
	// None of the refusals was about the request.
	for _, route := range []string{"PATCH /api/v1/containers/{id}", "PUT /api/v1/objects/{id}", "POST /api/v1/objects/{id}/comments", "DELETE /api/v1/objects/{id}"} {
		method, _, _ := strings.Cut(route, " ")
		if res := p.inBrowser(method, writes[route][0], writes[route][1], saveHeaders(2, 2)); res.Code >= 300 {
			t.Errorf("%s afterwards: %d %s", route, res.Code, res.Body)
		}
	}
}

// A deleted page's attachments, and a deleted notebook's, are gone for everyone at once, not only after
// the clean-up; one that another page also holds stays.
func TestADeletedAttachmentIsNoLongerServed(t *testing.T) {
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	var made struct{ ID, UploadID, AttachmentID, Digest string }
	attach := func(content, page string) string {
		t.Helper()
		var preview string
		for _, kind := range []string{"preview", "attachment"} {
			p.json(t, &made, "POST", "/api/v1/containers/"+n.id+"/uploads", `{"declaredBytes":4,"kind":"`+kind+`"}`, nil)
			p.want(t, 200, "PATCH", "/api/v1/uploads/"+made.UploadID, kind[:1]+content, map[string]string{"X-Kynotes-Chunk-Index": "0"})
			p.json(t, &made, "POST", "/api/v1/uploads/"+made.UploadID+"/finalize", `{"metadataCiphertext":"","keyGeneration":2,"previewUploadId":"`+preview+`"}`, nil)
			preview = made.UploadID
		}
		p.want(t, 204, "POST", "/api/v1/objects/"+page+"/attachments", `{"attachmentId":"`+made.AttachmentID+`","objectVersion":1}`, nil)
		return made.AttachmentID
	}
	p.json(t, &made, "POST", "/api/v1/containers/"+n.id+"/objects", `{"kind":"note"}`, nil)
	other := made.ID
	lone, shared := attach("one", n.page), attach("two", n.page)
	digest := made.Digest
	p.want(t, 204, "POST", "/api/v1/objects/"+other+"/attachments", `{"attachmentId":"`+shared+`","objectVersion":1}`, nil)
	served := func(when, id string, code int) {
		t.Helper()
		for _, path := range []string{"/api/v1/attachments/" + id, "/api/v1/attachments/" + id + "/preview"} {
			if res := p.call("GET", path, "", nil); res.Code != code {
				t.Errorf("%s, phone, %s: %d %s, want %d", when, path, res.Code, res.Body, code)
			}
			if res := p.inBrowser("GET", path, "", nil); res.Code != code {
				t.Errorf("%s, browser, %s: %d %s, want %d", when, path, res.Code, res.Body, code)
			}
		}
	}
	served("before", lone, 200)
	served("before", shared, 200)
	p.want(t, 204, "DELETE", "/api/v1/objects/"+n.page, "", nil)
	served("page deleted", lone, 404)
	served("page deleted", shared, 200)
	byDigest := "/api/v1/containers/" + n.id + "/attachments/by-digest/" + digest
	p.want(t, 200, "HEAD", byDigest, "", nil)
	if _, err := f.db.Exec(`UPDATE containers SET deleted_at='2026-01-02T03:04:05Z' WHERE id=?`, n.id); err != nil {
		t.Fatal(err) // as an older release left it: the notebook gone, its attachments still marked live
	}
	served("notebook deleted", shared, 404)
	p.want(t, 404, "HEAD", byDigest, "", nil)
}

// A phone that is signed out, whose account is disabled or whose org stops after its request was
// admitted but before the write commits changes nothing, on every route, and hears the same answer as
// at the door: only a revocation or a disabled account is device_revoked.
func TestAPhoneStoppedBeforeTheCommitWritesNothing(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs the org's writer lock: set KYNOTES_TEST_DATABASE_URL")
	}
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	writes := p.writes(t, n)
	for route := range auth.NativeDeviceRoutes {
		method, _, _ := strings.Cut(route, " ")
		_, covered := writes[route]
		elsewhere := []string{"PUT /api/v1/me/identity", "POST /api/v1/auth/sso/keyring-binding", "POST /api/auth/sso/keyring-binding", "POST /api/v1/uploads/{id}/finalize", // below
			selfRevoke} // below; a pause doesn't refuse it: TestAPhoneSignsItselfOutWhilePaused
		if method != "GET" && method != "HEAD" && !covered && !slices.Contains(elsewhere, route) {
			t.Errorf("%s has no case here", route)
		}
	}
	state := func() (out string) {
		t.Helper()
		if err := f.db.QueryRow(`SELECT (SELECT string_agg(id||':'||change_seq||':'||meta_version||':'||key_generation||':'||deleted_at,',' ORDER BY id) FROM containers)||' '||(SELECT COUNT(*) FROM objects WHERE deleted_at='')||' '||(SELECT COUNT(*) FROM object_versions)||' '||(SELECT COUNT(*) FROM comments WHERE deleted_at='')||' '||(SELECT COUNT(*) FROM attachment_refs)||' '||(SELECT string_agg(id||status||received_bytes,',' ORDER BY id) FROM upload_sessions)||' '||(SELECT COUNT(*) FROM conflicts WHERE resolved_at='')||' '||(SELECT COUNT(*) FROM key_envelopes)`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return
	}
	before := state()
	racing := func(c nativeCreds, req *http.Request, change string) *httptest.ResponseRecorder {
		t.Helper()
		return f.racing(t, c.sign(req), change)
	}
	feedRead := func(moved string) string {
		return `UPDATE server_settings SET value=CAST(CAST(value AS bigint)` + moved + ` AS text) WHERE key='` + storage.OrgFeedReadKey + `'`
	}
	stops := []struct{ stop, undo, code string }{
		{`UPDATE devices SET revoked_at='` + time.Now().UTC().Format(time.RFC3339) + `' WHERE id='` + p.ID + `'`, `UPDATE devices SET revoked_at='' WHERE id='` + p.ID + `'`, "device_revoked"},
		{`UPDATE users SET status='disabled' WHERE id='` + p.UserID + `'`, `UPDATE users SET status='active' WHERE id='` + p.UserID + `'`, "device_revoked"},
		{`UPDATE orgs SET status='suspended' WHERE id='org_a'`, `UPDATE orgs SET status='active' WHERE id='org_a'`, "org_not_active"},
		{feedRead(`-90000`), feedRead(`+90000`), "unavailable"}, // KyIdentity's answer is too old
	}
	for route, w := range writes {
		method, _, _ := strings.Cut(route, " ")
		for i, s := range stops {
			if i > 0 && route != "PUT /api/v1/objects/{id}" && route != "PATCH /api/v1/uploads/{id}" && route != "DELETE /api/v1/comments/{id}" {
				continue // one check (admitTx) decides them all
			}
			headers := saveHeaders(2, 2)
			headers["X-Kynotes-Chunk-Index"] = w[2]
			res := racing(p.nativeCreds, newContentRequest(method, w[0], w[1], headers), s.stop)
			if authErrorCode(t, res) != s.code || (res.Code == 401) != (s.code == "device_revoked") {
				t.Errorf("%s, %s: %d %s, want %s", route, s.stop, res.Code, res.Body, s.code)
			}
			if after := state(); after != before {
				t.Fatalf("%s, %s changed something:\n%s\n%s", route, s.stop, before, after)
			}
			if _, err := f.db.Exec(s.undo); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A role taken away while a chunk is on its way.
	role := func(name string) string {
		return `UPDATE memberships SET role='` + name + `' WHERE container_id='` + n.id + `' AND user_id='` + p.UserID + `'`
	}
	chunk := writes["PATCH /api/v1/uploads/{id}"]
	if res := racing(p.nativeCreds, newContentRequest("PATCH", chunk[0], chunk[1], map[string]string{"X-Kynotes-Chunk-Index": chunk[2]}), role("viewer")); res.Code != 403 || authErrorCode(t, res) != "forbidden" || state() != before {
		t.Errorf("a chunk of someone who may only read now: %d %s\n%s\n%s", res.Code, res.Body, before, state())
	}
	if _, err := f.db.Exec(role("owner")); err != nil {
		t.Fatal(err)
	}
	// The key steps of a first sign-in, which the content above came after.
	first := f.nativeLogin(t, "carol", delivered(true))
	suspend := stops[2]
	for _, step := range [][3]string{{"POST", deviceBindingPath, ""}, {"PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), "")}} {
		if res := racing(first, newContentRequest(step[0], step[1], step[2], nil), suspend.stop); res.Code != 403 || authErrorCode(t, res) != suspend.code {
			t.Errorf("%s %s: %d %s, want %s", step[0], step[1], res.Code, res.Body, suspend.code)
		}
		if _, err := f.db.Exec(suspend.undo); err != nil {
			t.Fatal(err)
		}
		if res := f.send(first.sign(newContentRequest(step[0], step[1], step[2], nil))); res.Code != 200 {
			t.Fatalf("%s %s afterwards: %d %s", step[0], step[1], res.Code, res.Body)
		}
	}
	// A sign-out whose device was removed meanwhile is done: the removal stays as it was, and is not audited again.
	signOut, path, _ := strings.Cut(selfRevoke, " ")
	const removed = "2026-01-02T03:04:05Z"
	res := racing(first, newContentRequest(signOut, path, "", nil), `UPDATE devices SET revoked_at='`+removed+`' WHERE id='`+first.ID+`'`)
	var revokedAt string
	var audits int
	if err := f.db.QueryRow(`SELECT revoked_at,(SELECT COUNT(*) FROM audit_events WHERE event='device.revoke' AND actor_device_id=devices.id) FROM devices WHERE id=?`, first.ID).Scan(&revokedAt, &audits); err != nil || res.Code != 204 || revokedAt != removed || audits != 0 {
		t.Errorf("signing out a removed device: %d %s, revoked at %s, %d audits (%v)", res.Code, res.Body, revokedAt, audits, err)
	}
	// Admitted again, each request does what it was for: none of the refusals above was about the request.
	for _, route := range []string{"PUT /api/v1/objects/{id}", "PATCH /api/v1/uploads/{id}", "POST /api/v1/containers/{id}/key-rotations", "DELETE /api/v1/comments/{id}", "DELETE /api/v1/objects/{id}/attachments/{attachmentId}"} {
		method, _, _ := strings.Cut(route, " ")
		headers := saveHeaders(2, 2)
		headers["X-Kynotes-Chunk-Index"] = writes[route][2]
		if res := p.call(method, writes[route][0], writes[route][1], headers); res.Code >= 300 {
			t.Errorf("%s afterwards: %d %s", route, res.Code, res.Body)
		}
	}
	res = racing(p.nativeCreds, newContentRequest("POST", "/api/v1/uploads/"+n.upload+"/finalize", `{"metadataCiphertext":"","keyGeneration":2}`, nil), stops[0].stop)
	var attachments int
	if err := f.db.QueryRow(`SELECT COUNT(*) FROM attachments`).Scan(&attachments); err != nil || attachments != 1 || authErrorCode(t, res) != "device_revoked" {
		t.Errorf("finalize: %d %s, %d attachments (%v)", res.Code, res.Body, attachments, err)
	}
}

// KyIdentity disables an account: the phone hears device_revoked and erases its copy, while every key
// and all content stay here. Enabled again, one that was offline keeps its copy, and a new sign-in on the phone brings everything back.
func TestADisabledAccountsPhoneGetsEverythingBack(t *testing.T) {
	f := nativeApp(t, nil)
	p := f.phone(t, "alice")
	n := p.notebook(t)
	event := func(id string, version int64, active bool) {
		t.Helper()
		payload := directoryPayload("alice", "alice", version, active)
		payload["org_id"] = "org_a"
		if res := sendDirectory(t, f.router, "/api/v1/sync/events", strings.Repeat("s", 32), id, "user.updated", payload); res.Code != 200 {
			t.Fatalf("%s: %d %s", id, res.Code, res.Body)
		}
	}
	event("evt-off", 1, false)
	if res := p.want(t, 401, "PUT", "/api/v1/objects/"+n.page, "x", saveHeaders(2, 2)); authErrorCode(t, res) != "device_revoked" {
		t.Fatalf("disabled: %s", res.Body)
	}
	event("evt-on", 2, true)
	if res := p.want(t, 401, "GET", "/api/v1/containers", "", nil); authErrorCode(t, res) != "session_expired" {
		t.Fatalf("the old credential after enabling: %s", res.Body)
	}
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(1100 * time.Millisecond))) // a sign-in started in the second of the disabling is refused
	p.nativeCreds = f.nativeLogin(t, "alice", delivered(true))
	for path, want := range map[string]string{
		"/api/v1/me/identity": base64.StdEncoding.EncodeToString(keyringEnvelope()), "/api/v1/containers": n.id,
		"/api/v1/containers/" + n.id + "/envelopes": p.identity, "/api/v1/objects/" + n.page: "second", "/api/v1/objects/" + n.page + "?version=1": "first",
		"/api/v1/objects/" + n.page + "/comments": n.comment, "/api/v1/attachments/" + n.attachment: "abcdef", "/api/v1/conflicts/" + n.conflict: "stale",
	} {
		if res := p.want(t, 200, "GET", path, "", nil); !strings.Contains(res.Body.String(), want) {
			t.Errorf("%s after signing in again: %s", path, res.Body)
		}
	}
	p.want(t, 200, "PUT", "/api/v1/objects/"+n.page, "third", saveHeaders(2, 2))
}
