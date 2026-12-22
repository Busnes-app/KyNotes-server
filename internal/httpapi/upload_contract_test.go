package httpapi

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type uploadClient struct {
	blobs          blobstore.Backend
	hc             *http.Client
	db             *sql.DB
	url, container string
	csrf           string
	generation     int64
}

func newUploadClient(t *testing.T, opts ...func(*config.Config)) *uploadClient {
	t.Helper()
	root := t.TempDir()
	s, err := storage.Open(filepath.Join(root, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := blobstore.New(root)
	secret := strings.Repeat("a", 64)
	hash := testAuthSecretHash(t, secret)
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	_, err = s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, "usr_upload_test", "upload", hash, salt, 100000, "now", "now")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.Server.Bind = "127.0.0.1:0"
	cfg.Limits.ChunkBytes = 4
	cfg.Limits.AttachmentMaxBytes = 100
	cfg.Limits.UserQuotaBytes = 1000000
	for _, opt := range opts {
		opt(&cfg)
	}
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), b, cfg)
	srv := httptest.NewServer(h)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	u := &uploadClient{hc: client, db: s.DB(), url: srv.URL, blobs: b}
	t.Cleanup(func() { srv.Close(); s.Close() })
	res := u.do(t, http.MethodPost, "/api/v1/auth/login", []byte(`{"username":"upload","authSecret":"`+secret+`"}`), false)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("login status %d", res.StatusCode)
	}
	res.Body.Close()
	res = u.do(t, http.MethodPost, "/api/v1/containers", []byte(`{"kind":"workbook","metaCiphertext":""}`), true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("container status %d", res.StatusCode)
	}
	var c struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(res.Body).Decode(&c)
	res.Body.Close()
	u.container = c.ID
	u.generation = keyForTest(t, s.DB(), c.ID, "usr_upload_test")
	return u
}

func (u *uploadClient) do(t *testing.T, method, path string, body []byte, csrf bool) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, u.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(keySchemeHeader, keySchemeShared) // a current web client
	if csrf {
		for _, c := range u.hc.Jar.Cookies(req.URL) {
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
	}
	res, err := u.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (u *uploadClient) upload(t *testing.T, declared int, data []byte) string {
	t.Helper()
	sum := sha256.Sum256(data)
	body := []byte(`{"declaredBytes":` + strconv.Itoa(declared) + `,"expectedDigest":"` + hex.EncodeToString(sum[:]) + `","kind":"attachment"}`)
	res := u.do(t, http.MethodPost, "/api/v1/containers/"+u.container+"/uploads", body, true)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("upload create status %d", res.StatusCode)
	}
	var v struct {
		ID string `json:"uploadId"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	res.Body.Close()
	return v.ID
}

func (u *uploadClient) chunk(t *testing.T, id string, index int, data string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPatch, u.url+"/api/v1/uploads/"+id, strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Kynotes-Chunk-Index", strconv.Itoa(index))
	req.Header.Set(keySchemeHeader, keySchemeShared)
	for _, c := range u.hc.Jar.Cookies(req.URL) {
		req.AddCookie(c)
		if c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	res, err := u.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestUploadSessionRejectsOversizeDeclaration(t *testing.T) {
	u := newUploadClient(t)
	res := u.do(t, http.MethodPost, "/api/v1/containers/"+u.container+"/uploads", []byte(`{"declaredBytes":101,"kind":"attachment"}`), true)
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d", res.StatusCode)
	}
	res.Body.Close()
}

func TestChunkOutOfOrderIsRejectedWithExpectedNext(t *testing.T) {
	u := newUploadClient(t)
	id := u.upload(t, 8, nil)
	req, _ := http.NewRequest(http.MethodPatch, u.url+"/api/v1/uploads/"+id, strings.NewReader("abcd"))
	req.Header.Set("X-Kynotes-Chunk-Index", "1")
	req.Header.Set(keySchemeHeader, keySchemeShared)
	for _, c := range u.hc.Jar.Cookies(req.URL) {
		req.AddCookie(c)
		if c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	res, err := u.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var v struct {
		Next int64 `json:"nextChunk"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	if res.StatusCode != http.StatusConflict || v.Next != 0 {
		t.Fatalf("status=%d next=%d", res.StatusCode, v.Next)
	}
}

func TestIdenticalChunkRetryIsAcceptedAsNoOp(t *testing.T) {
	u := newUploadClient(t)
	id := u.upload(t, 8, nil)
	for _, index := range []int{0, 0} {
		req, _ := http.NewRequest(http.MethodPatch, u.url+"/api/v1/uploads/"+id, strings.NewReader("abcd"))
		req.Header.Set("X-Kynotes-Chunk-Index", strconv.Itoa(index))
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, c := range u.hc.Jar.Cookies(req.URL) {
			req.AddCookie(c)
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		res, err := u.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("retry status=%d", res.StatusCode)
		}
		res.Body.Close()
	}
}

func TestDifferentBytesForSameChunkIndexIsRejected(t *testing.T) {
	u := newUploadClient(t)
	id := u.upload(t, 8, nil)
	for index, data := range []string{"abcd", "wxyz"} {
		req, _ := http.NewRequest(http.MethodPatch, u.url+"/api/v1/uploads/"+id, strings.NewReader(data))
		req.Header.Set("X-Kynotes-Chunk-Index", strconv.Itoa(index))
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, c := range u.hc.Jar.Cookies(req.URL) {
			req.AddCookie(c)
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		res, err := u.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK {
			t.Fatalf("chunk status=%d", res.StatusCode)
		}
		res.Body.Close()
	}
	req, _ := http.NewRequest(http.MethodPatch, u.url+"/api/v1/uploads/"+id, strings.NewReader("bad!"))
	req.Header.Set("X-Kynotes-Chunk-Index", "1")
	req.Header.Set(keySchemeHeader, keySchemeShared)
	for _, c := range u.hc.Jar.Cookies(req.URL) {
		req.AddCookie(c)
		if c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	res, err := u.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("different retry status=%d", res.StatusCode)
	}
	res.Body.Close()
}

func TestWrongSizedMiddleChunkIsRejected(t *testing.T) {
	u := newUploadClient(t)
	id := u.upload(t, 8, nil)
	if res := u.chunk(t, id, 0, "abcd"); res.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	if res := u.chunk(t, id, 1, "abc"); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("middle status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
}

func TestExceedingDeclaredBytesFailsSession(t *testing.T) {
	u := newUploadClient(t)
	id := u.upload(t, 5, nil)
	if res := u.chunk(t, id, 0, "abcd"); res.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	if res := u.chunk(t, id, 1, "ef"); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("excess status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	res := u.do(t, http.MethodGet, "/api/v1/uploads/"+id, nil, false)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status lookup=%d", res.StatusCode)
	}
	var v struct {
		Status string `json:"status"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	res.Body.Close()
	if v.Status != "failed" {
		t.Fatalf("status=%q", v.Status)
	}
}

func TestInterruptedUploadResumesFromNextChunk(t *testing.T) {
	u := newUploadClient(t)
	id := u.upload(t, 8, nil)
	if res := u.chunk(t, id, 0, "abcd"); res.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	res := u.do(t, http.MethodGet, "/api/v1/uploads/"+id, nil, false)
	var v struct {
		Next int `json:"nextChunk"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	res.Body.Close()
	if v.Next != 1 {
		t.Fatalf("next=%d", v.Next)
	}
	if res = u.chunk(t, id, 1, "efgh"); res.StatusCode != http.StatusOK {
		t.Fatalf("resume status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
}

func TestCorruptedChunkChangesDigestAndFailsFinalize(t *testing.T) {
	u := newUploadClient(t)
	data := []byte("abcdefgh")
	correct := sha256.Sum256(data)
	body := []byte(`{"declaredBytes":8,"expectedDigest":"` + hex.EncodeToString(correct[:]) + `","kind":"attachment"}`)
	res := u.do(t, http.MethodPost, "/api/v1/containers/"+u.container+"/uploads", body, true)
	var v struct {
		ID string `json:"uploadId"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	res.Body.Close()
	if res = u.chunk(t, v.ID, 0, "abcd"); res.StatusCode != http.StatusOK {
		t.Fatalf("first status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	if res = u.chunk(t, v.ID, 1, "wxyz"); res.StatusCode != http.StatusOK {
		t.Fatalf("second status=%d", res.StatusCode)
	} else {
		res.Body.Close()
	}
	res = u.do(t, http.MethodPost, "/api/v1/uploads/"+v.ID+"/finalize", []byte(`{"metadataCiphertext":"","keyGeneration":`+strconv.FormatInt(u.generation, 10)+`}`), true)
	if res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("finalize status=%d", res.StatusCode)
	}
	res.Body.Close()
}

func TestAttachmentHasNoUpdateRoute(t *testing.T) {
	u := newUploadClient(t)
	res := u.do(t, http.MethodPut, "/api/v1/attachments/att_missing", []byte("x"), true)
	if res.StatusCode != http.StatusMethodNotAllowed && res.StatusCode != http.StatusNotFound {
		t.Fatalf("status=%d", res.StatusCode)
	}
	res.Body.Close()
}

func (u *uploadClient) finalize(t *testing.T, id string) int {
	t.Helper()
	code, _ := status(t, u.do(t, http.MethodPost, "/api/v1/uploads/"+id+"/finalize", []byte(`{"metadataCiphertext":"","keyGeneration":`+strconv.FormatInt(u.generation, 10)+`}`), true))
	return code
}

// stallReader signals its first Read, then holds the body until release closes.
type stallReader struct {
	started, release chan struct{}
	once             sync.Once
	body             io.Reader
}

func (s *stallReader) Read(b []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	<-s.release
	return s.body.Read(b)
}

func TestStalledChunkDoesNotBlockAnotherUpload(t *testing.T) {
	u := newUploadClient(t)
	a, b := u.upload(t, 4, nil), u.upload(t, 4, nil)
	stall := &stallReader{started: make(chan struct{}), release: make(chan struct{}), body: strings.NewReader("abcd")}
	release := sync.OnceFunc(func() { close(stall.release) })
	defer release()
	req, _ := http.NewRequest(http.MethodPatch, u.url+"/api/v1/uploads/"+a, stall)
	req.ContentLength = 4
	req.Header.Set("Expect", "100-continue") // the body is read only once the handler asks for it
	req.Header.Set("X-Kynotes-Chunk-Index", "0")
	req.Header.Set(keySchemeHeader, keySchemeShared)
	for _, c := range u.hc.Jar.Cookies(req.URL) {
		req.AddCookie(c)
		if c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	done := make(chan int, 1)
	go func() {
		res, err := (&http.Client{Transport: &http.Transport{ExpectContinueTimeout: time.Minute}}).Do(req)
		if err != nil {
			done <- 0
			return
		}
		res.Body.Close()
		done <- res.StatusCode
	}()
	<-stall.started
	u.hc.Timeout = 5 * time.Second
	if code, body := status(t, u.chunk(t, b, 0, "wxyz")); code != http.StatusOK {
		t.Fatalf("chunk to another upload=%d %s", code, body)
	}
	release()
	if code := <-done; code != http.StatusOK {
		t.Fatalf("stalled chunk=%d", code)
	}
}

func TestUploadSessionHasAnAbsoluteLifetime(t *testing.T) {
	u := newUploadClient(t)
	fresh, complete := u.upload(t, 4, []byte("abcd")), u.upload(t, 4, []byte("abcd"))
	if code, body := status(t, u.chunk(t, complete, 0, "abcd")); code != http.StatusOK {
		t.Fatalf("chunk=%d %s", code, body)
	}
	// Activity kept expires_at ahead; only the creation time is past the cap.
	old := time.Now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := u.db.Exec(`UPDATE upload_sessions SET created_at=? WHERE id IN (?,?)`, old, fresh, complete); err != nil {
		t.Fatal(err)
	}
	if code, body := status(t, u.chunk(t, fresh, 0, "abcd")); code != http.StatusGone {
		t.Fatalf("chunk past lifetime=%d %s", code, body)
	}
	if code := u.finalize(t, complete); code != http.StatusGone {
		t.Fatalf("finalize past lifetime=%d", code)
	}
}

func TestPendingUploadsCountTowardQuota(t *testing.T) {
	u := newUploadClient(t, func(c *config.Config) { c.Limits.UserQuotaBytes = 6 })
	u.upload(t, 4, nil)
	code, body := status(t, u.do(t, http.MethodPost, "/api/v1/containers/"+u.container+"/uploads", []byte(`{"declaredBytes":4,"kind":"attachment"}`), true))
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(body, "quota_exceeded") {
		t.Fatalf("second pending upload=%d %s", code, body)
	}
}

func TestTeamQuotaIsEnforced(t *testing.T) {
	u := newUploadClient(t, func(c *config.Config) { c.Limits.UserQuotaBytes = 0; c.Limits.TeamQuotaBytes = 6 })
	code, body := status(t, u.do(t, http.MethodPost, "/api/v1/containers", []byte(`{"kind":"team","metaCiphertext":""}`), true))
	var team struct{ ID string }
	if code != http.StatusOK || json.Unmarshal([]byte(body), &team) != nil {
		t.Fatalf("team=%d %s", code, body)
	}
	keyForTest(t, u.db, team.ID, "usr_upload_test")
	if _, err := u.db.Exec(`UPDATE containers SET team_id=? WHERE id=?`, team.ID, u.container); err != nil {
		t.Fatal(err)
	}
	id := u.upload(t, 4, []byte("abcd"))
	if code, body := status(t, u.chunk(t, id, 0, "abcd")); code != http.StatusOK {
		t.Fatalf("chunk=%d %s", code, body)
	}
	if code := u.finalize(t, id); code != http.StatusOK {
		t.Fatalf("finalize=%d", code)
	}
	code, body = status(t, u.do(t, http.MethodPost, "/api/v1/containers/"+team.ID+"/uploads", []byte(`{"declaredBytes":4,"kind":"attachment"}`), true))
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(body, "quota_exceeded") {
		t.Fatalf("upload past team quota=%d %s", code, body)
	}
}

// An upload whose temporary file can't be made is not recorded: the client got no ID to finish or
// cancel it, so its declared bytes would hold quota until it expired.
func TestAnUploadThatCannotStartHoldsNoQuota(t *testing.T) {
	const size = 100
	u := newUploadClient(t)
	root := t.TempDir()
	blobs, err := blobstore.New(root)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.DataDir = root
	cfg.Limits.AttachmentMaxBytes = size
	cfg.Limits.UserQuotaBytes = size + size/2 // room for one
	srv := httptest.NewServer(NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, u.db, blobs, cfg))
	defer srv.Close()
	u.url = srv.URL
	start := func() int {
		res := u.do(t, http.MethodPost, "/api/v1/containers/"+u.container+"/uploads", []byte(`{"declaredBytes":100,"kind":"attachment"}`), true)
		res.Body.Close()
		return res.StatusCode
	}
	tmp := filepath.Join(root, "tmp")
	if err := os.Rename(tmp, tmp+"-away"); err != nil {
		t.Fatal(err)
	}
	if code := start(); code != http.StatusInternalServerError {
		t.Fatalf("upload without a temporary folder: %d, want 500", code)
	}
	if err := os.Rename(tmp+"-away", tmp); err != nil {
		t.Fatal(err)
	}
	if code := start(); code != http.StatusOK {
		t.Fatalf("the same upload again: %d, want 200", code)
	}
	if code := start(); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("a second upload: %d, want 413", code)
	}
}
