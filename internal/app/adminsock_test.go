package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const adminSocketStartupTimeout = 30 * time.Second

var (
	pgTestWarmupOnce sync.Once
	pgTestWarmupErr  error
)

// Under KYNOTES_TEST_DATABASE_URL, the first storage.Open in this test binary runs a
// one-time sweep dropping stale schemas from earlier packages. Run that sweep before
// starting Serve's startup clock so adminSocketStartupTimeout measures Serve itself.
func warmupPostgresTestHarness(t *testing.T) {
	t.Helper()
	if !storage.OnPostgresTest() {
		return
	}
	pgTestWarmupOnce.Do(func() {
		st, err := storage.Open(filepath.Join(t.TempDir(), "warmup.sqlite"))
		if err != nil {
			pgTestWarmupErr = err
			return
		}
		pgTestWarmupErr = st.Close()
	})
	if pgTestWarmupErr != nil {
		t.Fatalf("warmup postgres test harness: %v", pgTestWarmupErr)
	}
}

// waitForAdminSocket waits until sock accepts connections, done reports that Serve exited,
// or timeout elapses. It reports whether a result was already consumed from done.
func waitForAdminSocket(sock string, done <-chan error, timeout time.Duration) (exited bool, err error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var lastDialErr error
	for {
		select {
		case serveErr := <-done:
			if serveErr != nil {
				return true, fmt.Errorf("Serve exited before admin socket came up: %w", serveErr)
			}
			return true, errors.New("Serve exited without error before admin socket came up")
		default:
		}
		if conn, dialErr := net.Dial("unix", sock); dialErr == nil {
			conn.Close()
			return false, nil
		} else {
			lastDialErr = dialErr
		}
		select {
		case serveErr := <-done:
			if serveErr != nil {
				return true, fmt.Errorf("Serve exited before admin socket came up: %w", serveErr)
			}
			return true, errors.New("Serve exited without error before admin socket came up")
		case <-timer.C:
			return false, fmt.Errorf("admin socket never came up within %s (last dial error: %w)", timeout, lastDialErr)
		case <-ticker.C:
		}
	}
}

func requireAdminSocketUp(t *testing.T, sock string, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	exited, err := waitForAdminSocket(sock, done, adminSocketStartupTimeout)
	if err == nil {
		return
	}
	cancel()
	if !exited {
		select {
		case serveErr := <-done:
			t.Fatalf("%v (after cancel, Serve returned: %v)", err, serveErr)
		case <-time.After(5 * time.Second):
		}
	}
	t.Fatal(err)
}

func TestAdminSocketIsPrivateAndReplacesOnlyStaleSockets(t *testing.T) {
	dir := t.TempDir()
	l, err := listenAdminSocket(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Lstat(AdminSocketPath(dir))
	if err != nil || st.Mode().Type() != fs.ModeSocket || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", st.Mode(), err)
	}
	if l.Addr().Network() != "unix" {
		t.Fatal(l.Addr().Network())
	}
	// A crash leaves the socket file behind.
	l.(peerListener).Listener.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	l2, err := listenAdminSocket(dir)
	if err != nil {
		t.Fatal("stale socket not replaced:", err)
	}
	l2.Close()
	if _, err := os.Lstat(AdminSocketPath(dir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("socket left after close")
	}
	if err := os.WriteFile(AdminSocketPath(dir), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenAdminSocket(dir); err == nil {
		t.Fatal("replaced a regular file")
	}
	if b, _ := os.ReadFile(AdminSocketPath(dir)); string(b) != "keep" {
		t.Fatal("regular file changed")
	}
}

func TestServeOwnsAdminSocketLifecycle(t *testing.T) {
	warmupPostgresTestHarness(t)
	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, logging.New(io.Discard, "info", "json"), "test") }()
	sock := AdminSocketPath(c.DataDir)
	requireAdminSocketUp(t, sock, cancel, done)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("socket left after shutdown")
	}
}

func TestWaitForAdminSocketReportsEarlyServeExit(t *testing.T) {
	sock := AdminSocketPath(t.TempDir())

	t.Run("immediate error", func(t *testing.T) {
		boom := errors.New("db open failed")
		done := make(chan error, 1)
		done <- boom
		start := time.Now()
		exited, err := waitForAdminSocket(sock, done, 30*time.Second)
		if !exited || !errors.Is(err, boom) {
			t.Fatalf("got exited=%v err=%v, want exited=true wrapping %v", exited, err, boom)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("waited %s instead of returning early error", elapsed)
		}
	})

	t.Run("async error while polling", func(t *testing.T) {
		boom := errors.New("listener bind failed")
		done := make(chan error, 1)
		go func() {
			time.Sleep(25 * time.Millisecond)
			done <- boom
		}()
		start := time.Now()
		exited, err := waitForAdminSocket(sock, done, 30*time.Second)
		if !exited || !errors.Is(err, boom) {
			t.Fatalf("got exited=%v err=%v, want exited=true wrapping %v", exited, err, boom)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("waited %s instead of returning early error", elapsed)
		}
	})

	t.Run("unexpected nil exit", func(t *testing.T) {
		done := make(chan error, 1)
		done <- nil
		exited, err := waitForAdminSocket(sock, done, 30*time.Second)
		if !exited || err == nil {
			t.Fatalf("got exited=%v err=%v, want exited=true and non-nil error", exited, err)
		}
	})

	t.Run("timeout includes dial error", func(t *testing.T) {
		done := make(chan error, 1)
		exited, err := waitForAdminSocket(sock, done, 40*time.Millisecond)
		if exited || err == nil || !strings.Contains(err.Error(), "last dial error") {
			t.Fatalf("got exited=%v err=%v, want timeout with last dial error", exited, err)
		}
	})

	t.Run("real Serve startup error", func(t *testing.T) {
		c := config.Defaults()
		c.DataDir = t.TempDir()
		c.Server.Bind = "not-a-bind"
		done := make(chan error, 1)
		go func() { done <- Serve(context.Background(), c, logging.New(io.Discard, "info", "json"), "test") }()
		start := time.Now()
		exited, err := waitForAdminSocket(AdminSocketPath(c.DataDir), done, 30*time.Second)
		if !exited || err == nil || !strings.Contains(err.Error(), "server.bind") {
			t.Fatalf("got exited=%v err=%v, want Serve server.bind error", exited, err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("waited %s instead of reporting Serve error immediately", elapsed)
		}
	})
}

// Serving a database whose administrators all became everyday accounts logs the CLI remedy.
func TestServeWarnsWithoutAdmin(t *testing.T) {
	c := config.Defaults()
	c.DataDir = t.TempDir()
	c.Server.Bind = "127.0.0.1:0"
	c.Server.DevInsecureCookies = true
	st, err := storage.Open(filepath.Join(c.DataDir, "kynotes.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_plain','plain','h','s',1,'now','now')`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	var logged bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, c, logging.New(&logged, "info", "json"), "test") }()
	requireAdminSocketUp(t, AdminSocketPath(c.DataDir), cancel, done)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "no_active_admin") || !strings.Contains(logged.String(), "user add --admin") {
		t.Fatalf("no warning logged: %s", logged.String())
	}
}
