package app

import (
	"bytes"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/httpapi"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()
	outc := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		_ = r.Close()
		outc <- buf.String()
	}()
	fn()
	_ = w.Close()
	return <-outc
}

func TestServeSetupTokenLogDoesNotLeakToken(t *testing.T) {
	storage.SkipOnPostgres(t, "Serve single-tenant uses SQLite on disk")

	started := make(chan struct{})
	var once sync.Once
	gcPass = func(_ *sql.DB, _ blobstore.Backend, _ time.Time, _ time.Duration, _ bool) (storage.GCStats, error) {
		once.Do(func() { close(started) })
		return storage.GCStats{}, nil
	}
	t.Cleanup(func() { gcPass = storage.RunGC })

	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true
	c.GC.Interval = "1ms"

	t.Setenv("BOOTSTRAP_ADMIN_PASS", "")
	t.Setenv("BOOTSTRAP_EVERYDAY_USER", "")
	t.Setenv("BOOTSTRAP_EVERYDAY_PASS", "")

	var logs lockedBuffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, logging.New(&logs, "info", "json"), "test") }()

	select {
	case <-started:
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	case err := <-done:
		t.Fatalf("Serve exited before GC started: %v (logs: %s)", err, logs.String())
	}

	raw, err := os.ReadFile(httpapi.SetupTokenPath(c.DataDir))
	if err != nil {
		t.Fatalf("read setup.token: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) != 32 {
		t.Fatalf("unexpected setup token length %d", len(token))
	}

	got := logs.String()
	if !strings.Contains(got, `"event":"setup_token"`) || !strings.Contains(got, "secrets/setup.token") {
		t.Fatalf("expected setup_token notice pointing to secrets/setup.token, got: %s", got)
	}
	if strings.Contains(got, token) {
		t.Fatalf("plaintext setup token leaked into runtime logs: %s", got)
	}
}

func TestBootstrapStdoutOmitsUsernames(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "kynotes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	cfg := config.Defaults()
	cfg.DataDir = dir
	cfg.Secrets.ServerSaltKey = "test-salt-key-32-bytes-long-1234"

	const (
		adminUser    = "canary-admin-user-99"
		everydayUser = "canary-everyday-user-99"
	)
	t.Setenv("BOOTSTRAP_ADMIN_USER", adminUser)
	t.Setenv("BOOTSTRAP_ADMIN_PASS", "BootstrapAdminPass123!")
	t.Setenv("BOOTSTRAP_EVERYDAY_USER", everydayUser)
	t.Setenv("BOOTSTRAP_EVERYDAY_PASS", "BootstrapEverydayPass123!")

	out := captureStdout(t, func() {
		if err := EnsureBootstrapAdmin(store.DB(), cfg); err != nil {
			t.Fatalf("bootstrap failed: %v", err)
		}
	})

	if !strings.Contains(out, "Initial administrator account created") || !strings.Contains(out, "Initial everyday account created") {
		t.Fatalf("expected bootstrap confirmation lines, got: %q", out)
	}
	for _, forbidden := range []string{adminUser, everydayUser} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("bootstrap stdout leaked username %q: %q", forbidden, out)
		}
	}
}

func TestStaffBootstrapStdoutOmitsUsername(t *testing.T) {
	st, _ := replicaMaintenanceTarget(t)
	const staffUser = "canary-staff-admin-99"
	t.Setenv("BOOTSTRAP_ADMIN_USER", staffUser)
	t.Setenv("BOOTSTRAP_ADMIN_PASS", "staff bootstrap actual password")
	t.Setenv("BOOTSTRAP_EVERYDAY_USER", "")
	t.Setenv("BOOTSTRAP_EVERYDAY_PASS", "")

	c := config.Defaults()
	c.Secrets.ServerSaltKey = strings.Repeat("s", 32)

	out := captureStdout(t, func() {
		if err := EnsureBootstrapAdmin(st.DB(), c); err != nil {
			t.Fatalf("staff bootstrap failed: %v", err)
		}
	})

	if !strings.Contains(out, "Initial staff administrator account created") {
		t.Fatalf("expected staff bootstrap confirmation, got: %q", out)
	}
	if strings.Contains(out, staffUser) {
		t.Fatalf("staff bootstrap stdout leaked username %q: %q", staffUser, out)
	}
}
