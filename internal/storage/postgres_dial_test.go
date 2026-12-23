package storage

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
)

var errRefused = &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}

func TestPingUntilReachableRetriesRefusedDials(t *testing.T) {
	calls := 0
	err := pingUntilReachable(context.Background(), func(context.Context) error {
		if calls++; calls < 3 {
			return errRefused
		}
		return nil
	}, time.Second, time.Millisecond)
	if err != nil || calls != 3 {
		t.Fatalf("err=%v calls=%d, want nil after 3", err, calls)
	}
}

func TestPingUntilReachableReturnsOtherErrorsAtOnce(t *testing.T) {
	login := errors.New("password authentication failed")
	calls := 0
	err := pingUntilReachable(context.Background(), func(context.Context) error { calls++; return login }, time.Second, time.Millisecond)
	if !errors.Is(err, login) || calls != 1 {
		t.Fatalf("err=%v calls=%d, want the login error after 1", err, calls)
	}
}

func TestPingUntilReachableGivesUpAfterWait(t *testing.T) {
	start := time.Now()
	err := pingUntilReachable(context.Background(), func(context.Context) error { return errRefused }, 50*time.Millisecond, 5*time.Millisecond)
	if !errors.Is(err, syscall.ECONNREFUSED) || time.Since(start) > time.Second {
		t.Fatalf("err=%v after %v, want the refused dial within the wait", err, time.Since(start))
	}
}

// The real driver's refused connection must be recognized, or the retry never runs.
func TestRefusedPostgresDialIsRetried(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	c, err := pgdialect.NewConnector("postgres://u:p@"+addr+"/db?sslmode=disable&connect_timeout=2", false)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(c)
	defer db.Close()
	calls := 0
	err = pingUntilReachable(context.Background(), func(ctx context.Context) error {
		if calls++; calls == 2 { // retried: the driver's refusal was recognized
			return nil
		}
		return db.PingContext(ctx)
	}, time.Minute, time.Millisecond)
	if err != nil || calls != 2 {
		t.Fatalf("err=%v calls=%d, want a refused dial retried", err, calls)
	}
}
