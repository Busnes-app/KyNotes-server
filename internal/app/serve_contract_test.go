package app

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func TestServeRefusesToStartOnInvalidConfig(t *testing.T) {
	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "not-a-bind"
	err := Serve(context.Background(), c, logging.New(io.Discard, "info", "json"), "test")
	if err == nil || !strings.Contains(err.Error(), "server.bind") {
		t.Fatalf("got %v", err)
	}
}

func TestShutdownWaitsForRunningGC(t *testing.T) {
	started, finished := make(chan struct{}), make(chan struct{})
	var once sync.Once
	gcPass = func(db *sql.DB, _ blobstore.Backend, _ time.Time, _ time.Duration, _ bool) (storage.GCStats, error) {
		once.Do(func() {
			close(started)
			time.Sleep(200 * time.Millisecond)
			if err := db.Ping(); err != nil {
				t.Error("GC ran against a closed store:", err)
			}
			close(finished)
		})
		return storage.GCStats{}, nil
	}
	t.Cleanup(func() { gcPass = storage.RunGC })
	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true
	c.GC.Interval = "1ms"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, logging.New(io.Discard, "info", "json"), "test") }()
	<-started
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	default:
		t.Fatal("Serve returned while GC was still running")
	}
}

func TestGracefulShutdownDrainsInFlightRequest(t *testing.T) {
	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, logging.New(io.Discard, "info", "json"), "test") }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Serve drains HTTP, reminder pushes, GC and the admin socket one after the other, each for up
// to shutdown_grace, then gives an interrupted backup backupDrain to record its outcome. The
// compose file must grant more than that worst case, or Docker's SIGKILL lands mid-drain.
func TestComposeGraceCoversShutdown(t *testing.T) {
	budget := 4*parse(config.Defaults().Server.ShutdownGrace) + backupDrain
	raw, err := os.ReadFile(filepath.Join("..", "..", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*stop_grace_period:\s*(\S+)\s*$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("docker-compose.yml sets no stop_grace_period; Docker's default 10s is shorter than the shutdown budget")
	}
	if grace := parse(string(m[1])); grace <= budget {
		t.Errorf("stop_grace_period %s does not cover the worst-case shutdown (%s)", m[1], budget)
	}
}

func TestServeAbortsWhenSSOMigrationFails(t *testing.T) {
	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true

	st, err := storage.Open(filepath.Join(c.DataDir, "kynotes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('sso_client_secret','legacy-plain','x'),('sso_hmac_secret','legacy-hmac','x')`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Empty server_salt_key makes sealing fail; Serve must abort before listening.
	err = Serve(context.Background(), c, logging.New(io.Discard, "info", "json"), "test")
	if err == nil || !strings.Contains(err.Error(), "sso settings") {
		t.Fatalf("expected sso settings startup error, got %v", err)
	}
}

func TestServePurgesLegacySSOSecretsBeforeServing(t *testing.T) {
	storage.SkipOnPostgres(t, "Serve single-tenant uses SQLite on disk")

	const (
		clientMarker = "SERVE-LEGACY-CLIENT-MARKER-778899aabbcc"
		hmacMarker   = "SERVE-LEGACY-HMAC-MARKER-ddeeff001122"
	)

	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true
	c.Secrets.ServerSaltKey = strings.Repeat("s", 32)
	c.GC.Interval = "1ms"

	dbPath := filepath.Join(c.DataDir, "kynotes.sqlite")
	st, err := storage.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('sso_client_secret',?,'x'),('sso_hmac_secret',?,'x')`, clientMarker, hmacMarker); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	checked := make(chan struct{})
	var once sync.Once
	gcPass = func(_ *sql.DB, _ blobstore.Backend, _ time.Time, _ time.Duration, _ bool) (storage.GCStats, error) {
		once.Do(func() {
			defer close(checked)
			for _, p := range []string{dbPath, dbPath + "-wal"} {
				data, err := os.ReadFile(p)
				if os.IsNotExist(err) {
					continue
				}
				if err != nil {
					t.Errorf("read %s: %v", p, err)
					return
				}
				for _, m := range []string{clientMarker, hmacMarker} {
					if bytes.Contains(data, []byte(m)) {
						t.Errorf("marker %q still present in %s while Serve is running", m, filepath.Base(p))
					}
				}
			}
		})
		return storage.GCStats{}, nil
	}
	t.Cleanup(func() { gcPass = storage.RunGC })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, logging.New(io.Discard, "info", "json"), "test") }()
	<-checked
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
