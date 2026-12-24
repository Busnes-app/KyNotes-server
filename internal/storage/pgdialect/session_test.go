package pgdialect

import (
	"bytes"
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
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

// pooler is a PgBouncer of its own: a client's transactions go to the given sessions in turn.
func pooler(t *testing.T, u *url.URL, sessions int) string {
	t.Helper()
	servers := make([]net.Conn, sessions)
	for i := range servers {
		c, err := pgconn.Connect(t.Context(), u.String())
		if err != nil {
			t.Fatal(err)
		}
		h, err := c.Hijack()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Conn.Close() })
		servers[i] = h.Conn
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	// pass hands one message on and says of which type it was.
	pass := func(from io.Reader, to io.Writer) (byte, error) {
		head := make([]byte, 5)
		if _, err := io.ReadFull(from, head); err != nil {
			return 0, err
		}
		if _, err := to.Write(head); err != nil {
			return 0, err
		}
		_, err := io.CopyN(to, from, int64(binary.BigEndian.Uint32(head[1:]))-4)
		return head[0], err
	}
	go func() {
		client, err := ln.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		b := pgproto3.NewBackend(client, client)
		if _, err := b.ReceiveStartupMessage(); err != nil {
			return
		}
		b.Send(&pgproto3.AuthenticationOk{})
		b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if b.Flush() != nil {
			return
		}
		for turn := 0; ; turn++ {
			server := servers[turn%len(servers)]
			for kind := byte(0); kind != 'Q' && kind != 'S'; {
				if kind, err = pass(client, server); err != nil || kind == 'X' {
					return
				}
			}
			for kind := byte(0); kind != 'Z'; {
				if kind, err = pass(server, client); err != nil {
					return
				}
			}
		}
	}()
	return ln.Addr().String()
}

// Behind a pooler that shares sessions between transactions the settings reach one session and the next
// statement another: such a connection isn't used. With a session of its own it is.
func TestATransactionPoolerIsNotUsed(t *testing.T) {
	for sessions, want := range map[int]error{1: nil, 2: ErrSession} {
		u := sessionURL(t, "sslmode", "disable", "default_query_exec_mode", "exec")
		direct := *sessionURL(t)
		u.Host = pooler(t, &direct, sessions)
		err := openSession(t, u, false).PingContext(t.Context())
		if pg := (*pgconn.PgError)(nil); !errors.Is(err, want) || errors.As(err, &pg) {
			t.Fatalf("%d sessions: %v, want %v", sessions, err, want)
		}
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
