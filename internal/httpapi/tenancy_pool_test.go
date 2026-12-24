package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// grant gives org a pool grant of ceiling bytes until expires.
func grant(t *testing.T, p *pairClient, org string, ceiling int64, expires time.Time) {
	t.Helper()
	if _, err := p.db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at) VALUES(?,?,?) ON CONFLICT(org_id) DO UPDATE SET ceiling_bytes=excluded.ceiling_bytes,expires_at=excluded.expires_at`, org, ceiling, expires.UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
}

// orgBWriter is a member of org_b in a multi-mode install, signed in, with a keyed notebook.
func orgBWriter(t *testing.T) (p *pairClient, b member, cid string, generation int64) {
	t.Helper()
	p = newPairClient(t, strings.Repeat("p", 32))
	b = p.addUserInOrg(t, "b-writer", "org_b") // signs in by password before multi mode refuses it (N5)
	toMultiMode(t, p.db, "org_staff")
	code, body := status(t, b.do(t, http.MethodPost, "/api/v1/containers", []byte(`{"kind":"workbook","metaCiphertext":""}`), true, false))
	var c struct{ ID string }
	if code != http.StatusOK || json.Unmarshal([]byte(body), &c) != nil {
		t.Fatalf("org_b member's notebook: %d %s", code, body)
	}
	return p, b, c.ID, keyForTest(t, p.db, c.ID, b.id)
}

// Every org-owned row a member of a non-default org writes through the API names that org: the
// parent's org, in the insert itself (spec, Isolation).
func TestOrgMemberWritesLandInItsOrg(t *testing.T) {
	p, b, cid, generation := orgBWriter(t)
	grant(t, p, "org_b", 1<<30, time.Now().Add(time.Hour))
	oid, code := b.save(t, cid, "", generation)
	if code != http.StatusOK {
		t.Fatalf("save=%d", code)
	}
	data := []byte("attachment-ciphertext")
	sum := sha256.Sum256(data)
	_, body := status(t, b.do(t, http.MethodPost, "/api/v1/containers/"+cid+"/uploads", []byte(`{"declaredBytes":`+strconv.Itoa(len(data))+`,"expectedDigest":"`+hex.EncodeToString(sum[:])+`","kind":"attachment"}`), true, false))
	var up struct{ UploadID string }
	if json.Unmarshal([]byte(body), &up) != nil || up.UploadID == "" {
		t.Fatalf("upload: %s", body)
	}
	req, _ := http.NewRequest(http.MethodPatch, b.url+"/api/v1/uploads/"+up.UploadID, bytes.NewReader(data))
	req.Header.Set("X-Kynotes-Chunk-Index", "0")
	req.Header.Set(keySchemeHeader, keySchemeShared)
	for _, c := range b.hc.Jar.Cookies(req.URL) {
		if c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	res, err := b.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	statusCode := res.StatusCode
	res.Body.Close()
	if statusCode != http.StatusOK {
		t.Fatalf("chunk: %d", statusCode)
	}
	if code, body := status(t, b.do(t, http.MethodPost, "/api/v1/uploads/"+up.UploadID+"/finalize", []byte(`{"metadataCiphertext":"","keyGeneration":`+strconv.FormatInt(generation, 10)+`}`), true, false)); code != http.StatusOK {
		t.Fatalf("finalize: %d %s", code, body)
	}
	if code, body := status(t, b.do(t, http.MethodPost, "/api/v1/share-links", []byte(`{"ciphertext":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`","expiresAt":"`+time.Now().UTC().Add(time.Hour).Format(time.RFC3339)+`"}`), true, false)); code != http.StatusOK {
		t.Fatalf("sealed link: %d %s", code, body)
	}
	for table, q := range map[string]string{
		"containers":         `SELECT count(*) FROM containers WHERE id='` + cid + `' AND org_id='org_b'`,
		"object_versions":    `SELECT count(*) FROM object_versions WHERE object_id='` + oid + `' AND org_id='org_b'`,
		"blobs":              `SELECT count(*) FROM blobs WHERE org_id='org_b'`,
		"blob_containers":    `SELECT count(*) FROM blob_containers WHERE container_id='` + cid + `' AND org_id='org_b'`,
		"attachments":        `SELECT count(*) FROM attachments WHERE container_id='` + cid + `' AND org_id='org_b'`,
		"upload_sessions":    `SELECT count(*) FROM upload_sessions WHERE id='` + up.UploadID + `' AND org_id='org_b'`,
		"sealed_share_links": `SELECT count(*) FROM sealed_share_links WHERE owner_user_id='` + b.id + `' AND org_id='org_b'`,
	} {
		if n := count(t, p.db, q); n == 0 {
			t.Errorf("%s: no org_b row", table)
		}
	}
}

// lastGrant gives org_b the last answered ceiling, from a report sent ago; out: a later report was sent
// just now and may grow to its reservation only.
func lastGrant(t *testing.T, p *pairClient, ceiling int64, ago time.Duration, out bool) {
	t.Helper()
	seq, reserved := 1, ceiling
	if out {
		seq, reserved = 2, 0
	}
	if _, err := p.db.Exec(`INSERT INTO org_pool(org_id,seq,answered_seq,granted_seq,ceiling_bytes,granted_bytes,granted_at,sent_at) VALUES('org_b',?1,1,1,?2,?3,unixepoch()-?4,unixepoch())
 ON CONFLICT(org_id) DO UPDATE SET seq=excluded.seq,answered_seq=1,granted_seq=1,ceiling_bytes=excluded.ceiling_bytes,granted_bytes=excluded.granted_bytes,granted_at=excluded.granted_at,sent_at=excluded.sent_at`, seq, reserved, ceiling, int64(ago/time.Second)); err != nil {
		t.Fatal(err)
	}
}

// Where the org's room can't be told now, every growing write answers 503 with Retry-After, which the
// client waits out, never 413; the last answered ceiling serves an outage for 24 hours, up to itself.
func TestPoolWaitsAnswer503(t *testing.T) {
	p, b, cid, generation := orgBWriter(t)
	lastGrant(t, p, 1<<30, 23*time.Hour, false)
	oid, code := b.save(t, cid, "", generation)
	if code != http.StatusOK {
		t.Fatalf("a save 23 hours into an outage: %d", code)
	}
	gen := strconv.FormatInt(generation, 10)
	writes := func() map[string]*http.Response {
		req, _ := http.NewRequest(http.MethodPut, b.url+"/api/v1/objects/"+oid, strings.NewReader("ciphertext of a page"))
		req.Header.Set("X-Kynotes-Key-Generation", gen)
		req.Header.Set("X-Kynotes-Base-Version", "1")
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, c := range b.hc.Jar.Cookies(req.URL) {
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		saved, err := b.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]*http.Response{
			"save":    saved,
			"comment": b.do(t, http.MethodPost, "/api/v1/objects/"+oid+"/comments", []byte(`{"bodyCiphertext":"Y3Q=","keyGeneration":`+gen+`}`), true, false),
			"link":    b.do(t, http.MethodPost, "/api/v1/share-links", []byte(`{"ciphertext":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`","expiresAt":"`+time.Now().UTC().Add(time.Hour).Format(time.RFC3339)+`"}`), true, false),
			"upload":  b.do(t, http.MethodPost, "/api/v1/containers/"+cid+"/uploads", []byte(`{"declaredBytes":64,"kind":"attachment"}`), true, false),
		}
	}
	for _, c := range []struct {
		name  string
		set   func()
		retry string
	}{
		{"a day without an answer", func() { lastGrant(t, p, 1<<30, 24*time.Hour, false) }, "300"},
		{"a report on its way", func() { lastGrant(t, p, 1<<30, time.Minute, true) }, "5"},
		{"no answer yet", func() {
			if _, err := p.db.Exec(`DELETE FROM org_pool`); err != nil {
				t.Fatal(err)
			}
		}, "5"},
	} {
		c.set()
		for name, res := range writes() {
			after := res.Header.Get("Retry-After")
			if code, body := status(t, res); code != http.StatusServiceUnavailable || errorCode(t, body) != "unavailable" || after != c.retry {
				t.Errorf("%s: %s answers %d %s, Retry-After %q, want 503 and %s", c.name, name, code, body, after, c.retry)
			}
		}
	}
	lastGrant(t, p, 1, time.Minute, true) // past even the last ceiling
	for name, res := range writes() {
		if code, body := status(t, res); code != http.StatusRequestEntityTooLarge || errorCode(t, body) != "quota_exceeded" {
			t.Errorf("full: %s answers %d %s", name, code, body)
		}
	}
	// The same save again, once the answer is here.
	lastGrant(t, p, 1<<30, 0, false)
	if _, code := b.save(t, cid, oid, generation); code != http.StatusOK {
		t.Fatalf("after the answer: %d", code)
	}
}

// The pool (owner decision 14): a write that adds bytes needs a grant with room for it; past the
// ceiling it answers 413 quota_exceeded, without a usable answer 503, while deletes still pass.
func TestPoolGrantGatesGrowthOnly(t *testing.T) {
	p, b, cid, generation := orgBWriter(t)
	oid, code := b.save(t, cid, "", generation) // no grant yet
	if code != http.StatusServiceUnavailable {
		t.Fatalf("a save with no grant: %d", code)
	}
	grant(t, p, "org_b", 1<<30, time.Now().Add(-time.Second))
	if _, code = b.save(t, cid, oid, generation); code != http.StatusServiceUnavailable {
		t.Fatalf("a save on an expired grant: %d", code)
	}
	grant(t, p, "org_b", 1, time.Now().Add(time.Hour)) // less than any write below: nothing is stored yet
	if _, code = b.save(t, cid, oid, generation); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a save past the ceiling: %d", code)
	}
	if code, body := status(t, b.do(t, http.MethodPost, "/api/v1/objects/"+oid+"/comments", []byte(`{"bodyCiphertext":"Y3Q=","keyGeneration":`+strconv.FormatInt(generation, 10)+`}`), true, false)); code != http.StatusRequestEntityTooLarge || errorCode(t, body) != "quota_exceeded" {
		t.Fatalf("a comment past the ceiling: %d %s", code, body)
	}
	if code, body := status(t, b.do(t, http.MethodPost, "/api/v1/share-links", []byte(`{"ciphertext":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+`","expiresAt":"`+time.Now().UTC().Add(time.Hour).Format(time.RFC3339)+`"}`), true, false)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a sealed link past the ceiling: %d %s", code, body)
	}
	if code, body := status(t, b.do(t, http.MethodPost, "/api/v1/containers/"+cid+"/uploads", []byte(`{"declaredBytes":64,"kind":"attachment"}`), true, false)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("an upload past the ceiling: %d %s", code, body)
	}
	if code, _ := status(t, b.do(t, http.MethodDelete, "/api/v1/objects/"+oid, nil, true, false)); code != http.StatusNoContent {
		t.Fatalf("a delete over the pool: %d", code)
	}
	grant(t, p, "org_b", 1<<30, time.Now().Add(time.Hour))
	if _, code = b.save(t, cid, "", generation); code != http.StatusOK {
		t.Fatalf("a save within the grant: %d", code)
	}
}

// Both requests may pass their optimistic read, but the reservation is checked again under N3.
func TestPoolSerializesLastUploadReservation(t *testing.T) {
	p, b, cid, _ := orgBWriter(t)
	grant(t, p, "org_b", 64, time.Now().Add(time.Hour))
	start := make(chan struct{})
	codes := make(chan int, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, _ := status(t, b.do(t, http.MethodPost, "/api/v1/containers/"+cid+"/uploads", []byte(`{"declaredBytes":64,"kind":"attachment"}`), true, false))
			codes <- code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)
	passed, refused := 0, 0
	for code := range codes {
		switch code {
		case http.StatusOK:
			passed++
		case http.StatusRequestEntityTooLarge:
			refused++
		default:
			t.Errorf("unexpected status %d", code)
		}
	}
	if passed != 1 || refused != 1 {
		t.Fatalf("passed=%d refused=%d", passed, refused)
	}
	used, err := storage.OrgChargedBytes(p.db, p.db, "org_b", "")
	if err != nil || used != 64 {
		t.Fatalf("reservation=%d: %v", used, err)
	}
}

func TestPoolHistoryCountsAndDeleteFreesIt(t *testing.T) {
	p, b, cid, generation := orgBWriter(t)
	grant(t, p, "org_b", 1<<30, time.Now().Add(time.Hour))
	oid, code := b.save(t, cid, "", generation)
	if code != http.StatusOK {
		t.Fatalf("first save=%d", code)
	}
	used, err := storage.OrgChargedBytes(p.db, p.db, "org_b", "")
	if err != nil || used == 0 {
		t.Fatalf("usage=%d: %v", used, err)
	}
	grant(t, p, "org_b", used, time.Now().Add(time.Hour))
	if _, code := b.save(t, cid, oid, generation); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("history over ceiling=%d", code)
	}
	if code, _ := status(t, b.do(t, http.MethodDelete, "/api/v1/objects/"+oid, nil, true, false)); code != http.StatusNoContent {
		t.Fatalf("delete=%d", code)
	}
	if _, code := b.save(t, cid, "", generation); code != http.StatusOK {
		t.Fatalf("save after freeing history=%d", code)
	}
}

// Run 6a: a save that lands while the org's grant renews passes when it fits the old grant, and the
// bytes it adds stay within what the report told KyIdentity, so even a renewal granting no new
// headroom leaves the org within its ceiling.
func TestSaveDuringGrantRenewal(t *testing.T) {
	p, b, cid, generation := orgBWriter(t)
	var inFlight func(used int64)
	var answers []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Reports []map[string]any }
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var out []map[string]any
		for _, rep := range in.Reports {
			used, headroom := int64(rep["used_bytes"].(float64)), int64(1<<20)
			if rep["org_id"] == "org_b" {
				answers = append(answers, "org_b")
				if inFlight != nil {
					inFlight(used)
					headroom = 0
				}
			}
			out = append(out, map[string]any{"org_id": rep["org_id"], "result": "ok", "seq": rep["seq"], "ceiling_bytes": used + headroom, "ttl_seconds": 900, "pool_bytes": 20 << 30, "org_used_bytes": used, "over_since": nil})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": out})
	}))
	defer srv.Close()
	rep := &orgsync.Reporter{DB: p.db, Dir: suitedir.Client{Issuer: srv.URL, ClientID: "kynotes", ClientSecret: "suite-secret"}}
	if err := rep.Report(context.Background()); err != nil || len(answers) != 1 {
		t.Fatalf("first grant: %v %v", answers, err)
	}
	oid, code := b.save(t, cid, "", generation)
	if code != http.StatusOK {
		t.Fatalf("a save under the grant: %d", code)
	}
	if _, err := p.db.Exec(`UPDATE org_pool SET attempted_at='' WHERE org_id='org_b'`); err != nil { // renewal due now
		t.Fatal(err)
	}
	inFlight = func(used int64) {
		if _, code := b.save(t, cid, oid, generation); code != http.StatusOK {
			t.Errorf("a save during renewal: %d", code)
		}
		if charged, err := storage.OrgChargedBytes(p.db, p.db, "org_b", ""); err != nil || charged > used {
			t.Errorf("in flight charged=%d past the reported %d: %v", charged, used, err)
		}
	}
	if err := rep.Report(context.Background()); err != nil || len(answers) != 2 {
		t.Fatalf("renewal: %v %v", answers, err)
	}
	var ceiling int64
	if err := p.db.QueryRow(`SELECT ceiling_bytes FROM org_pool WHERE org_id='org_b'`).Scan(&ceiling); err != nil {
		t.Fatal(err)
	}
	if charged, err := storage.OrgChargedBytes(p.db, p.db, "org_b", ""); err != nil || charged > ceiling {
		t.Fatalf("after renewal charged=%d ceiling=%d: %v", charged, ceiling, err)
	}
}
