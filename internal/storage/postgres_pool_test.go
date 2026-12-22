package storage

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	maxOpenEnv  = "KYNOTES_DB_MAX_OPEN_CONNS"
	maxIdleEnv  = "KYNOTES_DB_MAX_IDLE_CONNS"
	lifetimeEnv = "KYNOTES_DB_CONN_MAX_LIFETIME"
	idleTimeEnv = "KYNOTES_DB_CONN_MAX_IDLE_TIME"
)

func TestPostgresPoolEnvironment(t *testing.T) {
	for _, name := range []string{maxOpenEnv, maxIdleEnv, lifetimeEnv, idleTimeEnv} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	want := postgresPool{maxOpen: runtime.NumCPU() + 4, maxIdle: runtime.NumCPU() + 4, lifetime: 5 * time.Minute}
	if got, err := postgresPoolFromEnv(); err != nil || got != want {
		t.Fatalf("legacy defaults: %+v, want %+v (%v)", got, want, err)
	}
	if OnPostgresTest() {
		s, err := Open(filepath.Join(t.TempDir(), "legacy"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if s.DB().Stats().MaxOpenConnections != want.maxOpen || s.RequestSlots() != 0 {
			t.Fatal("the unconfigured store did not keep legacy pool size and admission")
		}
	}
	// Idle follows the open limit unless set.
	t.Setenv(maxOpenEnv, "7")
	if got, err := postgresPoolFromEnv(); err != nil || got.maxOpen != 7 || got.maxIdle != 7 {
		t.Fatalf("idle without its own setting: %+v (%v)", got, err)
	}
	t.Setenv(maxOpenEnv, "5")
	t.Setenv(maxIdleEnv, "2")
	for _, tc := range []struct{ name, value string }{
		{maxOpenEnv, "4"}, {maxOpenEnv, "3"}, {maxOpenEnv, "0"}, {maxOpenEnv, "99999999999999999999"},
		{maxIdleEnv, "6"}, {maxIdleEnv, "-1"}, {maxIdleEnv, ""},
		{lifetimeEnv, "-1s"}, {lifetimeEnv, "300"}, {idleTimeEnv, "-1s"}, {idleTimeEnv, "bad"},
	} {
		t.Run(tc.name+"="+tc.value, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			if _, err := postgresPoolFromEnv(); !errors.Is(err, ErrPostgresPoolConfig) || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("invalid setting not refused: %v", err)
			}
		})
	}
	t.Setenv(maxIdleEnv, "0")
	t.Setenv(lifetimeEnv, "0")
	t.Setenv(idleTimeEnv, "10s")
	want = postgresPool{maxOpen: 5, idleTime: 10 * time.Second, configured: true}
	if got, err := postgresPoolFromEnv(); err != nil || got != want {
		t.Fatalf("overrides: %+v, want %+v (%v)", got, want, err)
	}
	if OnPostgresTest() {
		s, err := Open(filepath.Join(t.TempDir(), "budget"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		stats := s.DB().Stats()
		if stats.MaxOpenConnections != 5 || stats.Idle != 0 || s.RequestSlots() != 2 {
			t.Fatalf("budget not applied to real pool: %+v, slots %d", stats, s.RequestSlots())
		}
	}
}

func TestPostgresPoolRecyclesConnections(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	for _, tc := range []struct {
		name   string
		closed func(sql.DBStats) int64
	}{
		{lifetimeEnv, func(s sql.DBStats) int64 { return s.MaxLifetimeClosed }},
		{idleTimeEnv, func(s sql.DBStats) int64 { return s.MaxIdleTimeClosed }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(maxOpenEnv, "5")
			t.Setenv(maxIdleEnv, "2")
			t.Setenv(lifetimeEnv, "0")
			t.Setenv(idleTimeEnv, "0")
			t.Setenv(tc.name, "50ms")
			s, err := Open(filepath.Join(t.TempDir(), "expiry"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			timer := time.NewTimer(4 * time.Second)
			defer timer.Stop()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for tc.closed(s.DB().Stats()) == 0 {
				select {
				case <-timer.C:
					t.Fatalf("no connections expired under %s: %+v", tc.name, s.DB().Stats())
				case <-tick.C:
				}
			}
		})
	}
}
