package httpapi

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

const suiteAppsTTL = 60 * time.Second

// SuiteRoutes serves the app rail, the suite apps KyIdentity lets the signed-in SSO user open, and the
// search for a person to invite. For the rail, password sessions, unconfigured SSO and any KyIdentity failure answer an empty list.
func SuiteRoutes(mux RouteMux, db *sql.DB, settings *sso.Store) {
	cache := &suiteCache{entries: map[string]suiteEntry{}}
	mux.Handle("GET /api/v1/suite/apps", auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		s, _ := auth.SessionFromContext(r)
		cfg := settings.Load()
		apps := []suitedir.App{}
		if cfg.Enabled && cfg.ClientSecret != "" && s.SSOSubject != "" && s.SSOIssuer == cfg.IssuerURL {
			// Keyed by account and everything that shapes the answer: never shared across users.
			key := s.UserID + "\x00" + cfg.IssuerURL + "\x00" + cfg.ClientID + "\x00" + s.SSOSubject
			if cached, ok := cache.get(key); ok {
				apps = cached
			} else if got, err := (&suitedir.Client{Issuer: cfg.IssuerURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret}).Apps(r.Context(), s.SSOSubject); err != nil {
				// suitedir errors carry neither the query (sub) nor the credentials.
				errorLog.Warn("suite apps unavailable", "request_id", RequestID(r), "event", "suite.apps", "error_kind", err.Error())
			} else {
				apps = got
				cache.put(key, got)
			}
		}
		writeJSON(w, map[string]any{"apps": apps})
	})))
	mux.Handle("GET /api/v1/suite/people", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		s, _ := auth.SessionFromContext(r)
		q := strings.TrimSpace(r.URL.Query().Get("q"))
		if n := utf8.RuneCountInString(q); n < 2 || n > 64 || !utf8.ValidString(q) {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		cfg := settings.Load()
		if !cfg.Enabled || cfg.ClientSecret == "" || s.SSOSubject == "" || s.SSOIssuer != cfg.IssuerURL {
			WriteError(w, r, 404, "not_found", "not found") // nobody to ask: a password session, or no KyIdentity
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		found, err := (&suitedir.Client{Issuer: cfg.IssuerURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret}).People(ctx, s.SSOSubject, q, 0)
		if err != nil {
			// suitedir errors carry neither the query nor the credentials.
			errorLog.Warn("suite people unavailable", "request_id", RequestID(r), "event", "suite.people", "error_kind", err.Error())
			WriteError(w, r, 503, "unavailable", "names can't be looked up right now")
			return
		}
		people, err := peopleHere(ctx, db, s, found)
		if err != nil {
			writeUnavailable(w, r, "suite.people", err)
			return
		}
		writeJSON(w, map[string]any{"people": people})
	})))
}

// invitee is somebody KyIdentity lets the caller find. UserID and Username are their account here, both ""
// while they have none: they open KyNotes once first.
type invitee struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	UserID   string `json:"userId"`
	Username string `json:"username"`
}

// peopleHere names the accounts of the people KyIdentity found for s. An administrator's account or one of
// another organization is left out: nobody could invite it.
func peopleHere(ctx context.Context, db *sql.DB, s auth.Session, found []suitedir.Person) ([]invitee, error) {
	people := []invitee{}
	for _, p := range found {
		var id, username, status, kind, org string
		err := db.QueryRowContext(ctx, `SELECT id,username,status,account_kind,org_id FROM users WHERE sso_issuer=? AND sso_subject=?`, s.SSOIssuer, p.Sub).Scan(&id, &username, &status, &kind, &org)
		switch {
		case err == sql.ErrNoRows || err == nil && org == s.OrgID && kind == auth.KindEveryday && status != "active":
			people = append(people, invitee{Name: p.Name, Email: p.Email})
		case err != nil:
			return nil, err
		case org == s.OrgID && kind == auth.KindEveryday:
			people = append(people, invitee{p.Name, p.Email, id, username})
		}
	}
	return people, nil
}

type suiteEntry struct {
	apps  []suitedir.App
	until time.Time
}

type suiteCache struct {
	mu      sync.Mutex
	entries map[string]suiteEntry
}

func (c *suiteCache) get(key string) ([]suitedir.App, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e.apps, ok && time.Now().Before(e.until)
}

func (c *suiteCache) put(key string, apps []suitedir.App) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for k, e := range c.entries {
		if !now.Before(e.until) {
			delete(c.entries, k)
		}
	}
	c.entries[key] = suiteEntry{apps: apps, until: now.Add(suiteAppsTTL)}
}
