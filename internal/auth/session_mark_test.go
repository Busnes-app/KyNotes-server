package auth

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Every cookie wrapper refuses a write whose page names another session, before its handler
// runs; the page's own mark and a request without the header pass. RequireEither is driven here
// because every route that uses it today is a read, so the route walk in httpapi cannot reach it.
func TestEveryWrapperRefusesAWriteFromAnotherSessionsPage(t *testing.T) {
	wrappers := map[string]func(*sql.DB, http.Handler) http.Handler{
		"RequireAccount":          RequireAccount,
		"RequireSession":          RequireSession,
		"RequireEveryday":         RequireEveryday,
		"RequireEither":           RequireEither,
		"RequireAdmin":            RequireAdmin,
		"RequireStepUp":           RequireStepUp,
		"RequireUserActionStepUp": RequireUserActionStepUp,
	}
	for name, wrap := range wrappers {
		t.Run(name, func(t *testing.T) {
			f := newSessionFixture(t)
			defer f.close()
			_, r := mintFixtureSession(t, &f, time.Now().UTC(), true)
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
				ran := false
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(method, "/", nil)
				req.Header = r.Header.Clone()
				req.Header.Set(HeaderSessionMark, SessionMark("ses_other"))
				wrap(f.db, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { ran = true })).ServeHTTP(rec, req)
				if ran || rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"session_changed"`) {
					t.Fatalf("%s: ran=%v status=%d body=%s", method, ran, rec.Code, rec.Body.String())
				}
			}
		})
	}
	for name, wrap := range map[string]func(*sql.DB, http.Handler) http.Handler{"RequireAccount": RequireAccount, "RequireEither": RequireEither} {
		t.Run(name+"/own mark, no mark, or a read", func(t *testing.T) {
			f := newSessionFixture(t)
			defer f.close()
			_, r := mintFixtureSession(t, &f, time.Now().UTC(), true)
			for _, c := range []struct{ method, mark string }{
				{http.MethodPost, SessionMark(f.session.ID)},
				{http.MethodPost, ""},
				{http.MethodGet, SessionMark("ses_other")},
			} {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(c.method, "/", nil)
				req.Header = r.Header.Clone()
				if c.mark != "" {
					req.Header.Set(HeaderSessionMark, c.mark)
				}
				wrap(f.db, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
				if rec.Code != http.StatusNoContent {
					t.Fatalf("%s mark=%q: %d %s", c.method, c.mark, rec.Code, rec.Body.String())
				}
			}
		})
	}
}
