package httpapi

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// A team too large for the usual body limit still gets its next key, and the routes around it keep the limit.
func TestLargeTeamsRotateAndOnlyTheirRoutesTakeLargeBodies(t *testing.T) {
	for name, slots := range map[string]int{"one server": 0, "with admission": 2} {
		t.Run(name, func(t *testing.T) {
			tm := newTeam(t)
			p := tm.owner
			if slots > 0 {
				cfg := config.Defaults()
				cfg.Server.DevInsecureCookies = true
				blobs, err := blobstore.New(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				srv := httptest.NewServer(NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, p.db, blobs, cfg, DatabaseRequestSlots(slots)))
				t.Cleanup(srv.Close)
				p.url = srv.URL
			}
			rows := []string{envJSON(tm.ownerID, 2, 1), envJSON(tm.adminID, 2, 1), envJSON(tm.editorID, 2, 1)}
			tx, err := p.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback() //nolint:errcheck
			for range 200 {
				user, device := mint(t, "usr"), mint(t, "dev")
				for _, q := range []struct {
					sql  string
					args []any
				}{
					{`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, []any{user, user}},
					{`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES(?,?,?,'editor','now')`, []any{mint(t, "mem"), tm.id, user}},
					{`INSERT INTO devices(id,user_id,platform,public_key,fingerprint,secret_hash,created_at) SELECT ?,?,platform,public_key,fingerprint,secret_hash,created_at FROM devices WHERE id=?`, []any{device, user, tm.ownerID}},
				} {
					if _, err := tx.Exec(q.sql, q.args...); err != nil {
						t.Fatal(err)
					}
				}
				rows = append(rows, envJSON(device, 2, 1))
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			body := rotationBody(1, rows...)
			if len(body) <= 1<<20 {
				t.Fatalf("the team fits the usual limit: %d bytes", len(body))
			}
			rotations := "/api/v1/containers/" + tm.id + "/key-rotations"
			if code, out := status(t, p.do(t, http.MethodPost, rotations, body, true, false)); code != http.StatusOK || countEnvelopes(t, p, tm.id, 2) != len(rows) {
				t.Fatalf("rotation of a team of %d: %d %s", len(rows), code, out)
			}
			// Backfill is refused as each row is there already, and never for its size.
			if code, out := status(t, p.do(t, http.MethodPut, "/api/v1/containers/"+tm.id+"/envelopes", envelopesBody(rows...), true, false)); code == http.StatusRequestEntityTooLarge || strings.Contains(out, "payload_too_large") {
				t.Fatalf("envelopes: %d %s", code, out)
			}
			link := func(size int) []byte {
				return []byte(`{"expiresAt":"2020-01-01T00:00:00Z","ciphertext":"` + strings.Repeat("A", size) + `"}`)
			}
			for _, c := range []struct {
				path string
				body []byte
				want int
			}{
				{rotations, bytes.Repeat([]byte(" "), 8<<20+1), http.StatusRequestEntityTooLarge},
				{"/api/v1/share-links", link(2 << 20), http.StatusBadRequest},
				{"/api/v1/share-links", link(maxShareLinkBody), http.StatusRequestEntityTooLarge},
				{"/api/v1/containers", bytes.Repeat([]byte(" "), 1<<20+1), http.StatusRequestEntityTooLarge},
				{"/api/v1/containers/" + tm.id + "/objects", bytes.Repeat([]byte(" "), 1<<20+1), http.StatusRequestEntityTooLarge},
			} {
				if code, out := status(t, p.do(t, http.MethodPost, c.path, c.body, true, false)); code != c.want {
					t.Errorf("%s with %d bytes: %d %s, want %d", c.path, len(c.body), code, out, c.want)
				}
			}
			if slots > 0 { // nobody signed in: held in memory, so never more than the usual limit
				res, err := http.Post(p.url+rotations, "application/json", bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				defer res.Body.Close()
				if res.StatusCode != http.StatusRequestEntityTooLarge {
					t.Errorf("signed out, %d bytes: %d", len(body), res.StatusCode)
				}
			}
		})
	}
}

// A large body is in memory until its request ends, so an account has one at a time; its other requests and
// other accounts' go on.
func TestAnAccountHoldsOneLargeBodyAtATime(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	blobs, err := blobstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cookie, csrf := mintAdmissionUser(t, s, "usr_large", "large")
	other, otherCSRF := mintAdmissionUser(t, s, "usr_other", "other")
	cfg := config.Defaults()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), blobs, cfg, DatabaseRequestSlots(8))
	link := func(cookie, csrf string, size int) *http.Request { // expired: answered 400 once its body was read
		return newAuthedWriteRequest("/api/v1/share-links", cookie, csrf, `{"expiresAt":"2020-01-01T00:00:00Z","ciphertext":"`+strings.Repeat("A", size)+`"}`)
	}
	held := &blockingAdmissionWriter{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(held, link(cookie, csrf, 2<<20))
	}()
	<-held.started
	answer := func(r *http.Request) int {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		return out.Code
	}
	second, small, others := answer(link(cookie, csrf, 2<<20)), answer(link(cookie, csrf, 10)), answer(link(other, otherCSRF, 2<<20))
	close(held.resume)
	<-done
	if second != http.StatusServiceUnavailable || small != http.StatusBadRequest || others != http.StatusBadRequest {
		t.Fatalf("a second large body %d, a small one %d, another account's %d", second, small, others)
	}
	if code := answer(link(cookie, csrf, 2<<20)); code != http.StatusBadRequest {
		t.Fatalf("after the first ended: %d", code)
	}
}

// The largest content a share link may have fits its request, and one byte more is refused for its size.
func TestTheLargestShareLinkFits(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	send := func(size int) (int, string) {
		body := `{"expiresAt":` + quote(time.Now().Add(time.Hour).UTC().Format(time.RFC3339)) + `,"ciphertext":` + quote(base64.RawURLEncoding.EncodeToString(make([]byte, size))) + `}`
		return status(t, p.do(t, http.MethodPost, "/api/v1/share-links", []byte(body), true, false))
	}
	if code, out := send(maxShareLinkContent); code != http.StatusOK {
		t.Fatalf("the largest link: %d %s", code, out)
	}
	if code, out := send(maxShareLinkContent + 1); code != http.StatusBadRequest {
		t.Fatalf("a larger link: %d %s", code, out)
	}
}

// The room for a large body is there only for somebody its route lets in: anybody else is refused at the
// usual limit, before more of it is read.
func TestLargeBodiesOnlyForCallersTheRouteLetsIn(t *testing.T) {
	s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	blobs, err := blobstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), blobs, cfg, DatabaseRequestSlots(8))
	const container = "/api/v1/containers/ctr_01J00000000000000000000000"
	routes := []struct{ method, path string }{
		{http.MethodPost, container + "/key-rotations"}, {http.MethodPut, container + "/envelopes"}, {http.MethodPost, "/api/v1/share-links"},
	}
	for i, c := range []struct {
		name, change, kind string // of the person's account or session
		header             [2]string
		large              bool
	}{
		{name: "somebody signed in", large: true},
		{name: "a session that ended", change: `UPDATE sessions SET revoked_at='2020-01-01T00:00:00Z' WHERE user_id=?`},
		{name: "an export sign-in", change: `UPDATE sessions SET export_only=1 WHERE user_id=?`},
		{name: "an administrator's account", kind: auth.KindAdmin},
		{name: "a password somebody else set", change: `UPDATE users SET password_admin_known=1 WHERE id=?`},
		{name: "a request without its token", header: [2]string{"X-CSRF-Token", ""}},
		{name: "a page of another sign-in", header: [2]string{auth.HeaderSessionMark, "another"}},
	} {
		id := fmt.Sprintf("usr_large_%d", i)
		if c.kind == "" {
			c.kind = auth.KindEveryday
		}
		if _, err := s.DB().Exec(`INSERT INTO users(id,username,account_kind,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,?,'h','s',1,'now','now')`, id, id, c.kind); err != nil {
			t.Fatal(err)
		}
		cookie, csrf := mintAdmissionSession(t, s, id)
		if c.change != "" {
			if _, err := s.DB().Exec(c.change, id); err != nil {
				t.Fatal(err)
			}
		}
		for _, route := range routes {
			for _, sized := range []bool{true, false} { // with Content-Length, and chunked
				r := newAuthedWriteRequest(route.path, cookie, csrf, strings.Repeat(" ", int(cfg.Server.MaxRequestBytes)+1))
				r.Method = route.method
				if c.header[0] != "" {
					r.Header.Set(c.header[0], c.header[1])
				}
				if !sized {
					r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
				}
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				if (out.Code != http.StatusRequestEntityTooLarge) != c.large {
					t.Errorf("%s, %s %s, sized %v: %d %s", c.name, route.method, route.path, sized, out.Code, out.Body)
				}
			}
		}
	}
}

// slowBody is a request body of size bytes that waits, once somebody reads it.
type slowBody struct {
	reading, resume chan struct{}
	once            sync.Once
	left            int
}

func (b *slowBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.reading) })
	<-b.resume
	if b.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), b.left)
	for i := range p[:n] {
		p[i] = ' '
	}
	b.left -= n
	return n, nil
}

// At most four large bodies are in memory, with and without a length named beforehand, and they never take
// every place for bodies: small requests go on.
func TestLargeBodiesLeaveRoomForSmallOnes(t *testing.T) {
	for slots, most := range map[int]int{2: 2, 8: 4} {
		t.Run(fmt.Sprint(slots), func(t *testing.T) {
			s, err := storage.Open(filepath.Join(t.TempDir(), "db.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			blobs, err := blobstore.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Defaults()
			h := NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), blobs, cfg, DatabaseRequestSlots(slots))
			resume, done := make(chan struct{}), make(chan int, most)
			defer func() {
				close(resume)
				for range most {
					if code := <-done; code != http.StatusBadRequest {
						t.Errorf("a large body afterwards: %d", code)
					}
				}
			}()
			large := func(i int) (*slowBody, *http.Request) {
				id := fmt.Sprintf("usr_slow_%d", i)
				cookie, csrf := mintAdmissionUser(t, s, id, id)
				body := &slowBody{reading: make(chan struct{}), resume: resume, left: 2 << 20}
				r := newAuthedWriteRequest("/api/v1/share-links", cookie, csrf, "")
				r.Body, r.ContentLength = io.NopCloser(body), int64(body.left)
				if i%2 == 1 {
					r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
				}
				return body, r
			}
			for i := range most {
				body, r := large(i)
				go func() {
					out := httptest.NewRecorder()
					h.ServeHTTP(out, r)
					done <- out.Code
				}()
				<-body.reading
			}
			body, r := large(most)
			refused := make(chan int, 1)
			go func() {
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				refused <- out.Code
			}()
			select {
			case <-body.reading:
				t.Fatalf("large body %d was read", most+1)
			case code := <-refused:
				if code != http.StatusServiceUnavailable {
					t.Errorf("large body %d: %d", most+1, code)
				}
			}
			cookie, csrf := mintAdmissionUser(t, s, "usr_small", "small")
			out := httptest.NewRecorder()
			h.ServeHTTP(out, newAuthedWriteRequest("/api/v1/share-links", cookie, csrf, `{}`))
			if out.Code != http.StatusBadRequest {
				t.Errorf("a small request meanwhile: %d %s", out.Code, out.Body)
			}
		})
	}
}
