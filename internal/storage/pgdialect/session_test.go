package pgdialect

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"testing"
	"time"
)

func sessionURL(t *testing.T, params ...string) *url.URL {
	t.Helper()
	raw := os.Getenv("KYNOTES_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("KYNOTES_TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for i := 0; i < len(params); i += 2 {
		q.Set(params[i], params[i+1])
	}
	u.RawQuery = q.Encode()
	return u
}

func openSession(t *testing.T, u *url.URL, readOnly bool) *sql.DB {
	t.Helper()
	c, err := NewConnector(u.String(), readOnly)
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(c)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Every session holds its limits, and by a statement of its own: PostgreSQL names "client" as the source
// of what came with the connection's start, which PgBouncer drops.
func TestSessionsHoldTheirSettings(t *testing.T) {
	ctx := t.Context()
	for _, c := range []struct {
		params   []string
		readOnly bool
		want     string
	}{
		{nil, false, "5s 30s 0 off"},
		{nil, true, "5s 30s 0 on"},
		{[]string{"lock_timeout", "300ms", "idle_in_transaction_session_timeout", "7s", "statement_timeout", "1min"}, false, "300ms 7s 1min off"},
	} {
		db := openSession(t, sessionURL(t, c.params...), c.readOnly)
		for range 2 { // one connection each
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var got string
			var started int
			if err := conn.QueryRowContext(ctx, `SELECT current_setting('lock_timeout')||' '||current_setting('idle_in_transaction_session_timeout')||' '||current_setting('statement_timeout')||' '||current_setting('default_transaction_read_only'),
				(SELECT count(*) FROM pg_settings WHERE source='client' AND name NOT IN ('application_name','client_encoding','search_path'))`).Scan(&got, &started); err != nil || got != c.want || started != 0 {
				t.Fatalf("%v: %q, want %q; %d startup parameters; %v", c.params, got, c.want, started, err)
			}
		}
	}
	if _, err := openSession(t, sessionURL(t), true).ExecContext(ctx, `CREATE TABLE read_only_pool_wrote(x int)`); err == nil {
		t.Fatal("a read-only pool wrote")
	}
	if _, err := openSession(t, sessionURL(t, "statement_timeout", "200ms"), false).ExecContext(ctx, `SELECT pg_sleep(20)`); !Busy(err) {
		t.Fatalf("a statement over its limit: %v", err)
	}
	if err := openSession(t, sessionURL(t, "lock_timeout", "soon"), false).PingContext(ctx); !errors.Is(err, ErrSession) {
		t.Fatalf("a connection that did not take its limit was used: %v", err)
	}
}

// A session that takes the settings and doesn't have them afterwards, as behind a pooler that shares
// sessions between transactions, isn't used. A schema before pg_catalog plays the other session.
func TestSessionThatForgetsIsNotUsed(t *testing.T) {
	schema := fmt.Sprintf("forgets_%d", time.Now().UnixNano())
	admin := openSession(t, sessionURL(t), false)
	if _, err := admin.ExecContext(t.Context(), `CREATE SCHEMA `+schema+`; CREATE FUNCTION `+schema+`.current_setting(text) RETURNS text LANGUAGE sql AS 'SELECT ''0'''`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`) })
	if err := openSession(t, sessionURL(t, "search_path", schema+",pg_catalog"), false).PingContext(t.Context()); !errors.Is(err, ErrSession) {
		t.Fatalf("used: %v", err)
	}
}

// A server that takes the connection and then goes silent holds nobody longer than the dial may take.
func TestSettingTheSessionIsBounded(t *testing.T) {
	u := sessionURL(t, "connect_timeout", "1")
	server, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		go func() { _, _ = io.Copy(client, server) }()
		for b := make([]byte, 64<<10); ; {
			n, err := client.Read(b)
			if err != nil {
				return
			}
			if bytes.Contains(b[:n], []byte("set_config")) {
				_, _ = io.Copy(io.Discard, client)
				return
			}
			_, _ = server.Write(b[:n])
		}
	}()
	u.Host = ln.Addr().String()
	start := time.Now()
	if err := openSession(t, u, false).PingContext(t.Context()); !errors.Is(err, ErrSession) || time.Since(start) > 5*time.Second {
		t.Fatalf("after %s: %v", time.Since(start), err)
	}
}
