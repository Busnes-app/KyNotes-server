package httpapi

import (
	"context"
	"database/sql"
	"net/http"
	"sync"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/sso"
)

const (
	suiteAppsTTL     = 60 * time.Second
	suiteAppsRetry   = 10 * time.Second // how long a failure is remembered
	suiteAppsTimeout = 3 * time.Second
)

// SuiteRoutes serves the app rail: the suite apps KyIdentity lets the signed-in SSO user open.
// Password sessions, unconfigured SSO and any KyIdentity failure answer an empty list.
func SuiteRoutes(mux RouteMux, db *sql.DB, settings *sso.Store) {
	cache := &suiteCache{entries: map[string]*suiteEntry{}}
	mux.Handle("GET /api/v1/suite/apps", auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		s, _ := auth.SessionFromContext(r)
		cfg := settings.Load()
		apps := []suitedir.App{}
		if cfg.Enabled && cfg.ClientSecret != "" && s.SSOSubject != "" && s.SSOIssuer == cfg.IssuerURL {
			// Keyed by account and everything that shapes the answer: never shared across users.
			key := s.UserID + "\x00" + cfg.IssuerURL + "\x00" + cfg.ClientID + "\x00" + s.SSOSubject
			apps = cache.get(key, func() { yieldAdmission(r.Context()) }, func() ([]suitedir.App, error) {
				// Whoever waits for this answer gets it even if this browser has gone.
				ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), suiteAppsTimeout)
				defer cancel()
				got, err := (&suitedir.Client{Issuer: cfg.IssuerURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret}).Apps(ctx, s.SSOSubject)
				if err != nil {
					// suitedir errors carry neither the query (sub) nor the credentials.
					errorLog.Warn("suite apps unavailable", "request_id", RequestID(r), "event", "suite.apps", "error_kind", err.Error())
				}
				return got, err
			})
		}
		writeJSON(w, map[string]any{"apps": apps})
	})))
}

// suiteEntry is one person's list. done is closed once apps and until are set.
type suiteEntry struct {
	done  chan struct{}
	apps  []suitedir.App
	until time.Time
}

type suiteCache struct {
	mu      sync.Mutex
	entries map[string]*suiteEntry
}

func (e *suiteEntry) stale(now time.Time) bool {
	select {
	case <-e.done:
		return !now.Before(e.until)
	default:
		return false
	}
}

// get answers from memory, or asks once for everybody who wants the same key. Nobody holds a database
// slot while asking or waiting: yield gives it back, and the answer needs no database.
func (c *suiteCache) get(key string, yield func(), ask func() ([]suitedir.App, error)) []suitedir.App {
	now := time.Now()
	c.mu.Lock()
	e := c.entries[key]
	mine := e == nil || e.stale(now)
	if mine {
		for k, old := range c.entries {
			if old.stale(now) {
				delete(c.entries, k)
			}
		}
		e = &suiteEntry{done: make(chan struct{}), apps: []suitedir.App{}}
		c.entries[key] = e
	}
	c.mu.Unlock()
	if mine {
		yield()
		ttl := suiteAppsRetry
		defer func() { // also after a panic: nobody waits for ever
			e.until = time.Now().Add(ttl)
			close(e.done)
		}()
		if apps, err := ask(); err == nil {
			e.apps, ttl = apps, suiteAppsTTL
		}
		return e.apps
	}
	select {
	case <-e.done:
	default:
		yield()
		<-e.done
	}
	return e.apps
}
