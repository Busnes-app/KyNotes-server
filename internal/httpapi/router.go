package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Busnes-app/kynotes-server/internal/backup"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/health"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/web"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

// RouteMux is what route functions register on. *http.ServeMux satisfies it; NewRouter passes a
// recordingMux so the route inventory test reads what is actually served.
type RouteMux interface {
	Handle(pattern string, handler http.Handler)
	HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request))
}

type recordingMux struct {
	*http.ServeMux
	patterns []string
}

func (m *recordingMux) Handle(pattern string, handler http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, handler)
}

func (m *recordingMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(handler))
}

func NewRouter(log *logging.Logger, max int64, ready func() bool, extras ...any) http.Handler {
	var cfg config.Config
	var db *sql.DB
	var slots DatabaseRequestSlots
	for _, extra := range extras {
		switch v := extra.(type) {
		case config.Config:
			cfg = v
		case *sql.DB:
			db = v
		case DatabaseRequestSlots:
			slots = v
		}
	}
	exempt := loadExemptNetworks(cfg, db, log)
	mux, _, _ := buildRoutes(ready, append(extras, exempt)...)
	proxies := parseTrustedProxies(cfg.Server.TrustedProxies)
	next := withBlobTransferLimiter(newBlobTransferLimiter(slots), rateLimitMiddlewareWith(cfg, db, exempt, mux.ServeMux))
	if slots > 0 {
		next = limitDatabaseRequests(log, slots, max, cfg.Server, db, next)
	}
	next = refuseSingleModeRoutes(mux.ServeMux, limitBody(max, directoryDeadline(next)))
	return SecurityHeaders(MiddlewareWithProxies(log, 0, proxies)(AccessLog(log, next)))
}

// orgFeedGrace is how long a server that just started, new or restored, waits before /readyz may call
// the org list late. A rollout or a restart delays that word by at most this much, which costs nothing:
// people can work for storage.OrgFeedMaxAge, and a server that keeps restarting has an alert of its own.
// A variable for tests.
var orgFeedGrace = storage.OrgFeedLateAfter

// buildRoutes registers every network route; the returned mux lists each pattern registered.
func buildRoutes(ready func() bool, extras ...any) (*recordingMux, config.Config, *sql.DB) {
	mux := &recordingMux{ServeMux: http.NewServeMux()}
	var db *sql.DB
	var blobs blobstore.Backend
	var cfg config.Config
	var backups *backup.Service
	var ssoStore *sso.Store
	var push *webpush.Sender
	var exempt *exemptNetworks
	var orgPoll *orgsync.Poller
	var objects storage.ObjectStores
	for _, extra := range extras {
		switch v := extra.(type) {
		case *sql.DB:
			db = v
		case blobstore.Backend:
			blobs = v
		case *backup.Service:
			backups = v
		case config.Config:
			cfg = v
		case *sso.Store:
			ssoStore = v
		case *webpush.Sender:
			push = v
		case *exemptNetworks:
			exempt = v
		case *orgsync.Poller:
			orgPoll = v
		case storage.ObjectStores:
			objects = v
		}
	}
	if db != nil {
		if objects != nil {
			blobs = &replicaBlobs{db: db, stores: objects}
		}
		if ssoStore == nil {
			ssoStore = sso.NewStore(db, cfg.Secrets.ServerSaltKey)
		}
		AuthRoutes(mux, db, cfg)
		SSORoutes(mux, db, cfg, ssoStore, orgPoll)
		SuiteRoutes(mux, db, ssoStore)
		AdminRoutes(mux, db, ssoStore, cfg)
		if exempt == nil {
			exempt = loadExemptNetworks(cfg, db, nil)
		}
		ExemptNetworkRoutes(mux, db, exempt)
		if backups != nil {
			BackupRoutes(mux, db, backups)
		} else { // multi mode: the server is backed up with its database, and has no capsules
			mux.Handle("/api/v1/admin/backup/", singleModeOnly(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { WriteError(w, r, 404, "not_found", "not found") })))
		}
		ContainerRoutes(mux, db)
		SyncRoutes(mux, db)
		CollabRoutes(mux, db, cfg.Limits)
		PushRoutes(mux, db)
		ReminderRoutes(mux, db, push)
		DeviceRoutes(mux, db, cfg)
		IdentityRoutes(mux, db)
		LinkRoutes(mux, db)
		TeamKeyRoutes(mux, db)
		if blobs != nil {
			ObjectRoutes(mux, db, blobs, cfg.Limits)
			ShareLinkRoutes(mux, db, blobs, cfg.Limits)
			UploadRoutes(mux, db, blobs, cfg)
		}
	}
	mux.HandleFunc("GET /api/v1/installer/network", networkHandler(cfg.Server.BehindProxy, parseTrustedProxies(cfg.Server.TrustedProxies)))
	mux.Handle("GET /healthz", healthHandler(ready, db))
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})
	replicaReady := func() (bool, bool) { return ready(), false }
	if db != nil && storage.IsPostgres(db) {
		var late func(context.Context, *sql.DB) (bool, error)
		if orgPoll != nil {
			late = storage.OrgFeedLate
		}
		replicaReady = health.DatabaseReady(db, ready, late, orgFeedGrace)
	}
	// A hosted server whose org list is not kept in step any more stays ready, since everybody can
	// still work until storage.OrgFeedMaxAge runs out, and says so for whoever watches it.
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ok, late := replicaReady()
		if !ok {
			WriteError(w, r, 503, "unavailable", "service is not ready")
			return
		}
		body := map[string]string{"status": "ready"}
		if late {
			body["tenancy_sync"] = "failing"
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(body)
	})
	mux.HandleFunc("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, http.StatusNotFound, "not_found", "not found")
	})
	static := web.Handler()
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/manifest.webmanifest" && r.URL.Path != "/favicon.ico" && r.URL.Path != "/sw.js" && r.URL.Path != "/favicon.svg" && r.URL.Path != "/favicon.png" && r.URL.Path != "/app-icon.png" && r.URL.Path != "/app-icon-192.png" && r.URL.Path != "/app-icon-512.png" && !strings.HasPrefix(r.URL.Path, "/share/") && !strings.HasPrefix(r.URL.Path, "/assets/") && !strings.HasPrefix(r.URL.Path, "/fonts/") && !strings.HasPrefix(r.URL.Path, "/auth/") {
			WriteError(w, r, http.StatusNotFound, "not_found", "not found")
			return
		}
		static.ServeHTTP(w, r)
	}))
	return mux, cfg, db
}
