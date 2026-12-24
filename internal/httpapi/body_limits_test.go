package httpapi

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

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
				{"/api/v1/share-links", link(16 << 20), http.StatusRequestEntityTooLarge},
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
