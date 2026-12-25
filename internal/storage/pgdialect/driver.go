// Ported from KyIdentity-server internal/store/pgdialect at 886c9d7; keep the two in step.
package pgdialect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/stdlib"
)

// writerLockKey is shared by org writes and exclusive for global writes. The key must
// stay compatible with older replicas, which acquire it exclusively for all writes.
// LockKeys derives a separate gate for each test schema.
const writerLockKey int64 = 0x4b79_4e6f_0001 // "KyNo", 1

func init() { sql.Register("kynotespg", Driver{}) }

// Driver is the kynotespg database/sql driver: pgx's stdlib driver with Translate applied to
// every statement, and the writer lock.
type Driver struct{}

func (Driver) Open(name string) (driver.Conn, error) {
	c, err := Driver{}.OpenConnector(name)
	if err != nil {
		return nil, err
	}
	return c.Connect(context.Background())
}

func (Driver) OpenConnector(name string) (driver.Connector, error) {
	return NewConnector(name, false)
}

// ErrBadURL is returned for a database URL pgx cannot parse. It never repeats the URL,
// which carries a password.
var ErrBadURL = errors.New("the database URL cannot be parsed (check KYNOTES_DB_DSN)")

// Config parses a postgres:// URL and applies the store's connection rules: a 5 s connect
// timeout and a writable primary (target_session_attrs=read-write unless the URL sets it).
// NewConnector adds the session's settings.
func Config(rawURL string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(rawURL)
	if err != nil {
		return nil, ErrBadURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, ErrBadURL
	}
	q := u.Query()
	if !q.Has("connect_timeout") {
		cfg.ConnectTimeout = 5 * time.Second
	}
	if !q.Has("target_session_attrs") {
		cfg.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	}
	return cfg, nil
}

// ErrSession is a new connection that was closed because it did not keep the session's settings.
var ErrSession = errors.New("the database or its pooler does not keep the session's settings (PgBouncer must use session pooling)")

// sessionSettings takes the settings every session must hold out of the startup parameters, which
// PgBouncer drops, and returns them for setSession: lock_timeout 5 s (SQLite's busy timeout) and
// idle_in_transaction_session_timeout 30 s unless the URL sets them, statement_timeout if it does,
// and default_transaction_read_only for a readOnly pool.
func sessionSettings(cfg *pgx.ConnConfig, readOnly bool) map[string]string {
	settings := map[string]string{"lock_timeout": "5s", "idle_in_transaction_session_timeout": "30s"}
	for _, k := range []string{"lock_timeout", "idle_in_transaction_session_timeout", "statement_timeout"} {
		if v, ok := cfg.RuntimeParams[k]; ok {
			settings[k] = v
			delete(cfg.RuntimeParams, k)
		}
	}
	if readOnly {
		settings["default_transaction_read_only"] = "on"
	}
	return settings
}

// setSession sets the settings on a new connection and reads them back with a second statement, which
// a pooler that doesn't keep a session together may send elsewhere.
func setSession(ctx context.Context, c *pgx.Conn, settings map[string]string) error {
	names, values := make([]string, 0, len(settings)), make([]string, 0, len(settings))
	for k, v := range settings {
		names, values = append(names, k), append(values, v)
	}
	var set, held []string
	if err := c.QueryRow(ctx, `SELECT array_agg(set_config(k,v,false) ORDER BY k) FROM unnest($1::text[],$2::text[]) AS s(k,v)`, names, values).Scan(&set); err != nil {
		return fmt.Errorf("%w: %w", ErrSession, err)
	}
	if err := c.QueryRow(ctx, `SELECT array_agg(current_setting(k) ORDER BY k) FROM unnest($1::text[]) AS s(k)`, names).Scan(&held); err != nil {
		return fmt.Errorf("%w: %w", ErrSession, err)
	}
	if !slices.Equal(set, held) {
		return ErrSession
	}
	return nil
}

// Describe names the server and database of a URL for logs: host and database only.
func Describe(rawURL string) string {
	cfg, err := pgx.ParseConfig(rawURL)
	if err != nil {
		return "(unparsable database URL)"
	}
	return cfg.Host + "/" + cfg.Database
}

// NewConnector opens connections for one pool. A readOnly pool (Store.rdb) runs its
// transactions READ ONLY at REPEATABLE READ, a snapshot as a SQLite read transaction is,
// and never takes the writer lock.
func NewConnector(rawURL string, readOnly bool) (driver.Connector, error) {
	cfg, err := Config(rawURL)
	if err != nil {
		return nil, err
	}
	settings := sessionSettings(cfg, readOnly)
	if readOnly {
		// Its own sessions are read-only by sessionSettings; what matters is that it reads
		// the primary the writes go to, never a lagging standby.
		if cfg.ValidateConnect != nil {
			cfg.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsPrimary
		}
	}
	writer, _ := LockKeys(cfg.RuntimeParams["search_path"])
	base := stdlib.GetConnector(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		c.TypeMap().RegisterType(&pgtype.Type{Name: "timestamptz", OID: pgtype.TimestamptzOID, Codec: &pgtype.TimestamptzCodec{ScanLocation: time.UTC}})
		if cfg.ConnectTimeout > 0 { // it bounds only the dial itself
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, cfg.ConnectTimeout)
			defer cancel()
		}
		return setSession(ctx, c, settings) // pgx closes a connection that fails here
	}))
	return &connector{base: base, readOnly: readOnly, lockKey: writer}, nil
}

// LockKeys returns the writer lock key and the migration lock key for a schema: the
// fixed production keys for the default schema, keys derived from the name otherwise.
func LockKeys(schema string) (writer, migration int64) {
	if schema == "" {
		return writerLockKey, writerLockKey + 1
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(schema))
	k := int64(h.Sum64() &^ 1)
	return k, k + 1
}

type connector struct {
	base     driver.Connector
	readOnly bool
	lockKey  int64
}

func (c *connector) Connect(ctx context.Context) (driver.Conn, error) {
	inner, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	std := inner.(*stdlib.Conn)
	return &conn{inner: std, readOnly: c.readOnly, lockKey: c.lockKey, txTimeout: hasTxTimeout(std.Conn().PgConn().ParameterStatus("server_version"))}, nil
}

// hasTxTimeout reports a server with transaction_timeout: PostgreSQL 17 or later. version is what
// the server sends as a connection starts ("18.1 (Debian ...)", "17beta1"), so it costs no query;
// one that cannot be read counts as older.
func hasTxTimeout(version string) bool {
	end := strings.IndexFunc(version, func(r rune) bool { return r < '0' || r > '9' })
	if end < 0 {
		end = len(version)
	}
	major, err := strconv.Atoi(version[:end])
	return err == nil && major >= 17
}

func (c *connector) Driver() driver.Driver { return Driver{} }

type conn struct {
	inner     *stdlib.Conn
	readOnly  bool
	lockKey   int64
	inTx      bool
	txCtx     context.Context // of a transaction begun with a deadline, else nil (within)
	txTimeout bool            // the server has transaction_timeout (setLockTimeout)
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return &stmt{c: c, query: query}, nil
}

func (c *conn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	return &stmt{c: c, query: query}, nil
}

func (c *conn) Close() error { return c.inner.Close() }

func (c *conn) Begin() (driver.Tx, error) { return c.BeginTx(context.Background(), driver.TxOptions{}) }

func (c *conn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if c.readOnly {
		opts.ReadOnly = true
		if sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
			opts.Isolation = driver.IsolationLevel(sql.LevelRepeatableRead)
		}
	} else if sql.IsolationLevel(opts.Isolation) == sql.LevelDefault {
		// The writer lock is taken after BEGIN, so each statement must see what the
		// previous holder committed: READ COMMITTED, whatever the server's default is.
		opts.Isolation = driver.IsolationLevel(sql.LevelReadCommitted)
	}
	tx, err := c.inner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	if !opts.ReadOnly {
		if err := c.lock(ctx); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
	}
	c.inTx = true
	c.txCtx = nil
	if _, ok := ctx.Deadline(); ok {
		c.txCtx = ctx
	}
	return &txn{tx: tx, c: c}, nil
}

type txn struct {
	tx driver.Tx
	c  *conn
}

func (t *txn) Commit() error {
	t.c.inTx = false
	return t.tx.Commit()
}

func (t *txn) Rollback() error {
	t.c.inTx = false
	return t.tx.Rollback()
}

// within gives a statement sent without a context (tx.Exec, tx.QueryRow) the deadline its transaction
// was begun with: database/sql waits for a running statement before it rolls back, so one that hangs
// would otherwise outlast the deadline (KyNotes).
func (c *conn) within(ctx context.Context) context.Context {
	if c.inTx && c.txCtx != nil && ctx.Done() == nil {
		return c.txCtx
	}
	return ctx
}

// autoWrap reports whether a statement must run in its own locked transaction: a write
// outside a transaction on a read-write pool.
func (c *conn) autoWrap(ctx context.Context, query string) bool {
	return !c.inTx && !c.readOnly && ctx.Value(atomicWriteKey{}) != true && !IsRead(query)
}

func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	ctx = c.within(ctx)
	run := func() (driver.Result, error) {
		q, a := bind(query, args)
		return c.inner.ExecContext(ctx, q, a)
	}
	if len(args) > 0 && strings.ContainsRune(query, ';') {
		if stmts, params := Split(query); len(stmts) > 1 {
			run = func() (driver.Result, error) {
				var res driver.Result
				for i, q := range stmts {
					part := args[:params[i]]
					args = args[params[i]:]
					for j := range part {
						part[j].Ordinal = j + 1
					}
					var err error
					tq, ta := bind(q, part)
					if res, err = c.inner.ExecContext(ctx, tq, ta); err != nil {
						return nil, err
					}
				}
				return res, nil
			}
		}
	}
	if !c.autoWrap(ctx, query) {
		return run()
	}
	tx, err := c.BeginTx(ctx, driver.TxOptions{})
	if err != nil {
		return nil, err
	}
	res, err := run()
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return res, tx.Commit()
}

func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	ctx = c.within(ctx)
	query, args = bind(query, args)
	if !c.autoWrap(ctx, query) {
		return c.inner.QueryContext(ctx, query, args)
	}
	tx, err := c.BeginTx(ctx, driver.TxOptions{})
	if err != nil {
		return nil, err
	}
	r, err := c.inner.QueryContext(ctx, query, args)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return &wrappedRows{Rows: r, tx: tx}, nil
}

// wrappedRows ends the transaction of an auto-wrapped write that returns rows (UPDATE ...
// RETURNING): commit when the rows run out, or at Close if the caller stopped early with
// no error; roll back on any error. A failed commit is reported by Next, so rows.Err and
// QueryRow's Scan see it.
type wrappedRows struct {
	driver.Rows
	tx   driver.Tx
	done bool
}

func (r *wrappedRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	switch {
	case err == nil || r.done:
	case err == io.EOF:
		r.done = true
		if cerr := r.tx.Commit(); cerr != nil {
			return cerr
		}
	default:
		r.done = true
		_ = r.tx.Rollback()
	}
	return err
}

func (r *wrappedRows) Close() error {
	err := r.Rows.Close()
	if !r.done {
		r.done = true
		if err != nil {
			_ = r.tx.Rollback()
			return err
		}
		return r.tx.Commit()
	}
	return err
}

// Ping fails on a server that cannot take writes, so readiness fails while the database
// is a read-only standby and the pool reconnects to the new primary afterwards.
func (c *conn) Ping(ctx context.Context) error {
	if err := c.inner.Ping(ctx); err != nil {
		return err
	}
	if c.readOnly {
		return nil
	}
	var ro string
	if err := c.inner.Conn().QueryRow(ctx, "SHOW transaction_read_only").Scan(&ro); err != nil {
		return driver.ErrBadConn
	}
	if ro == "on" {
		return driver.ErrBadConn
	}
	return nil
}

func (c *conn) ResetSession(ctx context.Context) error { return c.inner.ResetSession(ctx) }

func (c *conn) IsValid() bool { return !c.inner.Conn().IsClosed() }

// CheckNamedValue passes every argument to pgx as pgx's own driver does, except that a Go
// bool becomes 0 or 1: SQLite stores bools as integers, and KyNotes' schema has no boolean
// column (KyNotes).
func (c *conn) CheckNamedValue(nv *driver.NamedValue) error {
	if b, ok := nv.Value.(bool); ok {
		nv.Value = int64(0)
		if b {
			nv.Value = int64(1)
		}
		return nil
	}
	return c.inner.CheckNamedValue(nv)
}

// bind translates a statement and passes only the arguments it uses (TranslateArgs).
func bind(query string, args []driver.NamedValue) (string, []driver.NamedValue) {
	e := translateArgsCached(query, true)
	if e.identity && len(e.keep) == len(args) {
		return e.out, args
	}
	out := make([]driver.NamedValue, 0, len(e.keep))
	for i, k := range e.keep {
		if k >= len(args) {
			return e.out, args // a placeholder without an argument: pgx reports the mismatch
		}
		out = append(out, driver.NamedValue{Ordinal: i + 1, Value: args[k].Value})
	}
	return e.out, out
}

type stmt struct {
	c     *conn
	query string
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return -1 }

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), named(args))
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), named(args))
}

func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.c.ExecContext(ctx, s.query, args)
}

func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.c.QueryContext(ctx, s.query, args)
}

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, v := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: v}
	}
	return out
}

// PgxConn returns the pgx connection under a driver connection from sql.Conn.Raw, for the
// COPY protocol, or nil for any other driver.
func PgxConn(driverConn any) *pgx.Conn {
	if c, ok := driverConn.(*conn); ok {
		return c.inner.Conn()
	}
	return nil
}
