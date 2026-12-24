package httpapi

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
)

// faults is a second handle on a test database that fails where a test says. Driver() stays the real
// one, so storage.IsPostgres still answers for the backend.
type faults struct {
	inner     driver.Connector
	statement atomic.Pointer[func(query string) error]                  // before each statement
	begin     atomic.Pointer[func(context.Context)]                     // before each BEGIN
	commit    atomic.Pointer[func(commit, rollback func() error) error] // in place of COMMIT
}

func (f *faults) Driver() driver.Driver { return f.inner.Driver() }
func (f *faults) Connect(ctx context.Context) (driver.Conn, error) {
	c, err := f.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return faultConn{c, f}, nil
}

type faultConn struct {
	driver.Conn
	f *faults
}

func (c faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if fn := c.f.begin.Load(); fn != nil {
		(*fn)(ctx)
	}
	if err := c.fail("BEGIN"); err != nil {
		return nil, err
	}
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return faultTx{tx, c.f}, nil
}

func (c faultConn) fail(q string) error {
	if fn := c.f.statement.Load(); fn != nil {
		return (*fn)(q)
	}
	return nil
}

func (c faultConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	if err := c.fail(q); err != nil {
		return nil, err
	}
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
}

func (c faultConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if err := c.fail(q); err != nil {
		return nil, err
	}
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
}

func (c faultConn) CheckNamedValue(nv *driver.NamedValue) error {
	if v, ok := c.Conn.(driver.NamedValueChecker); ok {
		return v.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

type faultTx struct {
	driver.Tx
	f *faults
}

func (t faultTx) Commit() error {
	if fn := t.f.commit.Load(); fn != nil {
		return (*fn)(t.Tx.Commit, t.Tx.Rollback)
	}
	return t.Tx.Commit()
}

type dsnConnector struct {
	d   driver.Driver
	dsn string
}

func (c dsnConnector) Connect(context.Context) (driver.Conn, error) { return c.d.Open(c.dsn) }
func (c dsnConnector) Driver() driver.Driver                        { return c.d }

func openFaults(t *testing.T, db *sql.DB) (*sql.DB, *faults) {
	t.Helper()
	f := &faults{}
	if storage.IsPostgres(db) {
		var schema string
		if err := db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		if f.inner, err = pgdialect.NewConnector(u.String(), false); err != nil {
			t.Fatal(err)
		}
	} else {
		var file string
		if err := db.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&file); err != nil {
			t.Fatal(err)
		}
		f.inner = dsnConnector{db.Driver(), "file:" + file + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"}
	}
	out := sql.OpenDB(f)
	t.Cleanup(func() { out.Close() })
	return out, f
}

// directoryFixture is the whole router over a database that can fail, with alice signed in.
type directoryFixture struct {
	t      *testing.T
	db     *sql.DB // the tests' own handle: it never fails
	faults *faults
	router http.Handler
	secret string
}

const directoryIssuer = "https://issuer.example"

func newDirectoryFixture(t *testing.T, extras ...any) *directoryFixture {
	t.Helper()
	db, cfg := setupTestDB(t)
	f := &directoryFixture{t: t, db: db, secret: strings.Repeat("s", 32)}
	if err := sso.NewStore(db, testSSOKey).Save(sso.SSOSettings{IssuerURL: directoryIssuer, HMACSecret: f.secret}); err != nil {
		t.Fatal(err)
	}
	faulty, faults := openFaults(t, db)
	f.faults = faults
	f.router = NewRouter(logging.New(io.Discard, "info", "json"), 1<<20, func() bool { return true }, append([]any{cfg, faulty, sso.NewStore(faulty, testSSOKey)}, extras...)...)
	f.applied(f.send("setup", "user.created", directoryPayload("alice", "alice", 1, true)), "applied")
	if _, err := db.Exec(`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at) SELECT 'ses_a',id,'h','c','t','2099-01-01T00:00:00Z','2099-01-01T00:00:00Z' FROM users`); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *directoryFixture) send(id, kind string, payload any) *httptest.ResponseRecorder {
	f.t.Helper()
	path := "/api/v1/sync/events"
	if kind == "user.readback" {
		path = "/api/v1/sync/readback"
	}
	started := time.Now()
	res := sendDirectory(f.t, f.router, path, f.secret, id, kind, payload)
	if took := time.Since(started); took > 4500*time.Millisecond { // KyIdentity gives up after 5 s
		f.t.Fatalf("%s: answered after %v", id, took)
	}
	return res
}

func (f *directoryFixture) applied(res *httptest.ResponseRecorder, want string) {
	f.t.Helper()
	var out struct{ Status string }
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || out.Status != want {
		f.t.Fatalf("got %d %s, want %s", res.Code, res.Body, want)
	}
}

// undone checks a 503: it asks for a repeat, and nothing of the event or the removal was stored.
func (f *directoryFixture) undone(res *httptest.ResponseRecorder, revision int) {
	f.t.Helper()
	if res.Code != 503 || res.Header().Get("Retry-After") == "" || errorCode(f.t, res.Body.String()) != "unavailable" {
		f.t.Fatalf("got %d %v %s, want 503 with Retry-After", res.Code, res.Header(), res.Body)
	}
	if got := f.state(); got != fmt.Sprintf("revision=%d active live=1", revision) {
		f.t.Fatalf("after a 503: %s", got)
	}
}

func (f *directoryFixture) state() string {
	f.t.Helper()
	var revision, live int
	var status string
	if err := f.db.QueryRow(`SELECT (SELECT revision FROM sso_directory_state WHERE subject='alice'),u.status,(SELECT count(*) FROM sessions s WHERE s.user_id=u.id AND s.revoked_at='') FROM users u WHERE u.sso_subject='alice'`).Scan(&revision, &status, &live); err != nil {
		f.t.Fatal(err)
	}
	return fmt.Sprintf("revision=%d %s live=%d", revision, status, live)
}

func (f *directoryFixture) audits() (n int) {
	f.t.Helper()
	if err := f.db.QueryRow(`SELECT count(*) FROM audit_events WHERE event LIKE 'directory.%'`).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

var removeAlice = directoryPayload("alice", "alice", 2, false)

// Whichever statement of the event the database fails, the answer is 503 and nothing is stored, and
// the same event sent again applies.
func TestDirectoryEventIsUndoneWhicheverStatementFails(t *testing.T) {
	f := newDirectoryFixture(t)
	var failed []string
	for n := 0; ; n++ {
		if n > 60 {
			t.Fatal("the event never applies")
		}
		left, broken := n, ""
		hook := func(q string) error {
			if left--; left == -1 {
				broken = q
				return errors.New("database gone")
			}
			return nil
		}
		f.faults.statement.Store(&hook)
		res := f.send("remove", "user.updated", removeAlice)
		if broken == "" {
			f.applied(res, "applied")
			break
		}
		failed = append(failed, broken)
		f.undone(res, 1)
	}
	f.faults.statement.Store(nil)
	// The tenancy, BEGIN, the settings, the state, the replay record and every change.
	for _, want := range []string{"tenancy_mode", "BEGIN", "sso_hmac_secret", "SELECT revision", "DELETE FROM sso_sync_events", "SELECT issuer,digest", "INSERT INTO sso_sync_events", "INSERT INTO sso_directory_state", "UPDATE users", "UPDATE sessions", "devices", "web_push_subscriptions", "INSERT INTO audit_events"} {
		found := false
		for _, q := range failed {
			found = found || strings.Contains(q, want)
		}
		if !found {
			t.Errorf("no failure tried at %q", want)
		}
	}
	if got := f.state(); got != "revision=2 disabled live=0" {
		t.Fatalf("after the repeat: %s", got)
	}
	f.applied(f.send("remove", "user.updated", removeAlice), "already_applied")
}

// The same for a readback: no observation is answered unless its audit is stored.
func TestDirectoryReadbackIsUnavailableWhicheverStatementFails(t *testing.T) {
	f := newDirectoryFixture(t)
	before := f.audits()
	for n := 0; ; n++ {
		if n > 20 {
			t.Fatal("the readback never answers")
		}
		left, broken := n, false
		hook := func(string) error {
			if left--; left == -1 {
				broken = true
				return errors.New("database gone")
			}
			return nil
		}
		f.faults.statement.Store(&hook)
		res := f.send("read", "user.readback", map[string]string{"subject": "alice"})
		if !broken {
			if res.Code != 200 || f.audits() != before+1 || n < 5 {
				t.Fatalf("after %d failures: %d %s, %d audits", n, res.Code, res.Body, f.audits()-before)
			}
			return
		}
		f.undone(res, 1)
		if f.audits() != before {
			t.Fatal("a refused readback was audited")
		}
	}
}

// Another writer holds the database for longer than KyIdentity waits.
func TestDirectoryEventBehindAHeldLockIsAnsweredInTime(t *testing.T) {
	f := newDirectoryFixture(t)
	hold, err := f.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback()
	res := f.send("remove", "user.updated", removeAlice)
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.undone(res, 1)
	f.applied(f.send("remove", "user.updated", removeAlice), "applied")
}

// Statements that hang, one after the other: the time counts for all of them together.
func TestDirectoryEventStopsAStatementThatHangs(t *testing.T) {
	f := newDirectoryFixture(t)
	if !storage.IsPostgres(f.db) {
		t.Skip("SQLite has no statement that waits")
	}
	afterInsertRun(t, f.db, "slow_state", "sso_sync_events", "", `PERFORM pg_sleep(2)`)
	afterInsertRun(t, f.db, "slow_audit", "audit_events", "NEW.event='directory.apply'", `PERFORM pg_sleep(20)`)
	f.undone(f.send("remove", "user.updated", removeAlice), 1)
	dropTrigger(t, f.db, "slow_state", "sso_sync_events")
	dropTrigger(t, f.db, "slow_audit", "audit_events")
	f.applied(f.send("remove", "user.updated", removeAlice), "applied")
}

// Too little time is left for the commit: it isn't begun, so the 503 is true.
func TestDirectoryEventIsNotCommittedAtTheLastMoment(t *testing.T) {
	f := newDirectoryFixture(t)
	var last time.Time
	hook := func(q string) error {
		if strings.Contains(q, "INSERT INTO audit_events") {
			time.Sleep(time.Until(last))
		}
		return nil
	}
	f.faults.statement.Store(&hook)
	commits := 0
	count := func(commit, _ func() error) error { commits++; return commit() }
	f.faults.commit.Store(&count)
	last = time.Now().Add(directoryTime - directoryCommitTime/2)
	res := f.send("remove", "user.updated", removeAlice)
	f.faults.statement.Store(nil)
	if commits != 0 {
		t.Fatal("the commit was begun")
	}
	f.undone(res, 1)
	f.applied(f.send("remove", "user.updated", removeAlice), "applied")
}

// The time counts from the request's arrival: what it waited for a place is not added to it.
func TestDirectoryTimeIncludesTheWaitForAPlace(t *testing.T) {
	f := newDirectoryFixture(t, DatabaseRequestSlots(2))
	entered, release := make(chan struct{}, 2), make(chan struct{})
	block := func(context.Context) { entered <- struct{}{}; <-release }
	f.faults.begin.Store(&block)
	send := func(id, ip string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"subject": "alice"})
		req := httptest.NewRequest("POST", directoryReadbackPath, strings.NewReader(string(body)))
		req.RemoteAddr = ip + ":1"
		signSync(t, req, f.secret, id, "user.readback", body)
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, req)
		return res
	}
	done := make(chan int, 3)
	for i := range 2 {
		go func() { done <- send(fmt.Sprintf("first-%d", i), fmt.Sprintf("192.0.2.%d", i+1)).Code }()
		<-entered
	}
	waiting := make(chan time.Time, 1)
	onWait := func() { waiting <- time.Now() }
	onAdmissionWait.Store(&onWait)
	defer onAdmissionWait.Store(nil)
	var deadline atomic.Pointer[time.Time]
	go func() { done <- send("third", "192.0.2.9").Code }()
	waited := <-waiting
	note := func(ctx context.Context) {
		if at, ok := ctx.Deadline(); ok {
			deadline.CompareAndSwap(nil, &at)
		}
	}
	f.faults.begin.Store(&note)
	close(release)
	for range 3 {
		if code := <-done; code != 200 {
			t.Fatalf("got %d", code)
		}
	}
	at := deadline.Load()
	if at == nil || at.After(waited.Add(directoryTime)) { // set before the wait began, not after it
		t.Fatalf("deadline %v, waiting since %v", at, waited)
	}
}

// The database refuses the commit itself: nothing was stored, so 503.
func TestDirectoryEventWhoseCommitIsRefusedIsUndone(t *testing.T) {
	f := newDirectoryFixture(t)
	for _, q := range []string{
		`CREATE TABLE fail_parent(id INTEGER PRIMARY KEY)`,
		`CREATE TABLE fail_child(p INTEGER REFERENCES fail_parent(id) DEFERRABLE INITIALLY DEFERRED)`,
	} {
		if _, err := f.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	afterInsertRun(t, f.db, "fail_commit", "audit_events", "NEW.event LIKE 'directory.%'", `INSERT INTO fail_child VALUES(1)`)
	f.undone(f.send("remove", "user.updated", removeAlice), 1)
	f.undone(f.send("read", "user.readback", map[string]string{"subject": "alice"}), 1)
	dropTrigger(t, f.db, "fail_commit", "audit_events")
	f.applied(f.send("remove", "user.updated", removeAlice), "applied")
}

// The connection is lost during the commit: only this answers 500. Whether the commit took effect or
// not, a repeat leaves the event applied once.
func TestDirectoryEventWithAnUnknownCommitIsHarmlessToRepeat(t *testing.T) {
	for name, c := range map[string]struct {
		took          bool
		stored, again string
	}{
		"it took effect": {true, "revision=2 disabled live=0", "already_applied"},
		"it did not":     {false, "revision=1 active live=1", "applied"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDirectoryFixture(t)
			lost := func(commit, rollback func() error) error {
				end := rollback
				if c.took {
					end = commit
				}
				if err := end(); err != nil {
					t.Error(err)
				}
				return io.ErrUnexpectedEOF
			}
			f.faults.commit.Store(&lost)
			res := f.send("remove", "user.updated", removeAlice)
			f.faults.commit.Store(nil)
			if res.Code != 500 || errorCode(t, res.Body.String()) != "sync_failed" {
				t.Fatalf("unknown commit: %d %s", res.Code, res.Body)
			}
			if got := f.state(); got != c.stored {
				t.Fatalf("stored %s", got)
			}
			f.applied(f.send("remove", "user.updated", removeAlice), c.again)
			f.applied(f.send("again", "user.updated", removeAlice), "already_applied")
			if got := f.state(); got != "revision=2 disabled live=0" || f.audits() != 2 {
				t.Fatalf("after the repeats: %s, %d audits", got, f.audits())
			}
		})
	}
}

// A commit that hangs is given up in time too; its result is unknown.
func TestDirectoryEventWhoseCommitHangsIsAnsweredInTime(t *testing.T) {
	f := newDirectoryFixture(t)
	if !storage.IsPostgres(f.db) {
		t.Skip("SQLite has no commit that waits")
	}
	for _, q := range []string{
		`CREATE FUNCTION slow_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(20); RETURN NULL; END $$`,
		`CREATE CONSTRAINT TRIGGER slow_commit AFTER INSERT ON sso_sync_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION slow_commit()`,
	} {
		if _, err := f.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if res := f.send("remove", "user.updated", removeAlice); res.Code != 500 {
		t.Fatalf("got %d %s", res.Code, res.Body)
	}
	dropTrigger(t, f.db, "slow_commit", "sso_sync_events")
	f.applied(f.send("remove", "user.updated", removeAlice), "applied")
}

// Someone without an account here is removed while their username belongs to another person: the
// removal is recorded, or KyIdentity would repeat it for ever, and that person keeps their account.
// Adding them stays refused, and works once that person has another name: 503 until then.
func TestDirectoryRemovalOfAStrangerWithATakenUsername(t *testing.T) {
	f := newDirectoryFixture(t)
	add := directoryPayload("bob", "alice", 1, true)
	taken := func(status int, retry bool) {
		t.Helper()
		res := f.send("add", "user.created", add)
		if res.Code != status || errorCode(t, res.Body.String()) != "username_conflict" || (res.Header().Get("Retry-After") != "") != retry {
			t.Fatalf("got %d %v %s, want %d username_conflict", res.Code, res.Header(), res.Body, status)
		}
	}
	taken(503, true)
	f.applied(f.send("end", "user.deleted", directoryPayload("eve", "alice", 2, false)), "applied")
	if got := f.state(); got != "revision=1 active live=1" {
		t.Fatalf("alice: %s", got)
	}
	// Another provider's account keeps its name whatever this one sends: refused for good.
	if _, err := f.db.Exec(`UPDATE users SET sso_issuer='https://former.example' WHERE sso_subject='alice'`); err != nil {
		t.Fatal(err)
	}
	taken(422, false)
	if _, err := f.db.Exec(`UPDATE users SET sso_issuer=? WHERE sso_subject='alice'`, directoryIssuer); err != nil {
		t.Fatal(err)
	}
	f.applied(f.send("rename", "user.updated", directoryPayload("alice", "alicia", 2, true)), "applied")
	f.applied(f.send("add", "user.created", add), "applied")
}

// A known person's update names a username that somebody else has here. Their removal is applied all
// the same: access ends, a disabling keeps their old name (a deletion frees it) and the other account is untouched. A new name for an
// active person is refused with its reason, and changes nothing.
func TestDirectoryUpdateOfAKnownPersonWithATakenUsername(t *testing.T) {
	f := newLogoutFixture(t)
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("s", 32)
	if err := f.settings.Save(settings); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	toMultiMode(t, f.db, "org_staff")
	exec(`UPDATE server_settings SET value='eu' WHERE key='region'`)
	exec(`INSERT INTO server_settings(key,value,updated_at) VALUES('cell:eu','','')`)
	exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','eu')`)
	row := func(username string) (s string) {
		t.Helper()
		if err := f.db.QueryRow(`SELECT username||'|'||role||'|'||status||'|'||coalesce(sso_subject,'')||'|'||sso_issuer||'|'||updated_at FROM users WHERE username=?`, username).Scan(&s); err != nil {
			t.Fatalf("%s: %v", username, err)
		}
		return s
	}
	n := 0
	for _, holder := range []struct {
		who, kind, org, subject, issuer string
		code                            int
	}{
		{"a local administrator", "admin", "org_staff", "", "", 422},
		{"another issuer's account", "user", "org_a", "other", "https://former.example", 422},
		{"a person of this issuer", "user", "org_a", "other", settings.IssuerURL, 503},
	} {
		name := "taken" + strconv.Itoa(holder.code) + holder.kind
		exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,sso_subject,sso_issuer,created_at,updated_at,org_id) VALUES(?,?,'h','s',1,?,?,'active',?,?,'t','t',?)`, "usr_"+name, name, holder.kind, holder.kind, holder.subject, holder.issuer, holder.org)
		before := row(name)
		for _, event := range []struct{ kind, name string }{
			{"user.updated", name},
			{"user.deleted", name},
			{"user.erased", name},
			{"user.updated", "a name\u200b"},
			{"user.updated", strings.Repeat("n", 257)},
		} {
			t.Run(holder.who+"/"+event.kind+"/"+event.name[:5], func(t *testing.T) {
				n++
				subject := "alice" + strconv.Itoa(n)
				if res := f.signInWith(subject, map[string]any{"org_id": "org_a"}); res.Code != 302 {
					t.Fatalf("sign-in: %d %s", res.Code, res.Body)
				}
				exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,created_at) SELECT ?,id,'k','f','h','t' FROM users WHERE sso_subject=?`, "dev_"+subject, subject)
				state := func() (s string) {
					t.Helper()
					if err := f.db.QueryRow(`SELECT u.status||' '||(SELECT count(*) FROM sessions s WHERE s.user_id=u.id AND s.revoked_at='')||' '||(SELECT count(*) FROM devices d WHERE d.user_id=u.id AND d.revoked_at='')||' '||(SELECT count(*) FROM erased_subjects e WHERE e.subject=u.sso_subject) ||CASE WHEN u.username='removed:'||u.id THEN ' free' WHEN u.username=u.sso_subject THEN '' ELSE ' '||u.username END FROM users u WHERE u.sso_subject=?`, subject).Scan(&s); err != nil {
						t.Fatal(err)
					}
					return s
				}
				send := func(kind, username string, version int64, active bool) *httptest.ResponseRecorder {
					t.Helper()
					p := directoryPayload(subject, username, version, active)
					p["org_id"] = "org_a"
					return sendDirectory(t, f.router, "/api/v1/sync/events", settings.HMACSecret, subject+strconv.FormatInt(version, 10), kind, p)
				}
				if event.name == name {
					res := send("user.updated", name, 1, true)
					if res.Code != holder.code || errorCode(t, res.Body.String()) != "username_conflict" || (res.Header().Get("Retry-After") != "") != (holder.code == 503) {
						t.Fatalf("new name: %d %v %s, want %d username_conflict", res.Code, res.Header(), res.Body, holder.code)
					}
					if got := state(); got != "active 1 1 0" {
						t.Fatalf("a refused new name: %s", got)
					}
				}
				if res := send(event.kind, event.name, 2, false); res.Code != 200 || !strings.Contains(res.Body.String(), `"applied"`) {
					t.Fatalf("removal: %d %s", res.Code, res.Body)
				}
				want := map[string]string{"user.updated": "disabled 0 0 0", "user.deleted": "disabled 0 0 0 free", "user.erased": "erased 0 0 1 free"}[event.kind]
				if got := state(); got != want {
					t.Fatalf("after the removal: %s, want %s", got, want)
				}
				if after := row(name); after != before {
					t.Fatalf("the name's holder changed from %s to %s", before, after)
				}
			})
		}
	}
	// A free name is still taken over, by a removal too.
	if res := f.signInWith("zoe", map[string]any{"org_id": "org_a"}); res.Code != 302 {
		t.Fatalf("sign-in: %d %s", res.Code, res.Body)
	}
	for version, name := range []string{"Zoe-New", "zoe-gone"} {
		p := directoryPayload("zoe", name, int64(version+1), version == 0)
		p["org_id"] = "org_a"
		if res := sendDirectory(t, f.router, "/api/v1/sync/events", settings.HMACSecret, name, "user.updated", p); res.Code != 200 {
			t.Fatalf("free name: %d %s", res.Code, res.Body)
		}
		row(strings.ToLower(name))
	}
}

// Somebody takes the name between the look and the change. The event is undone and answered 503; its
// repeat sees the name taken, so a removal is applied and a new name refused with its reason.
func TestDirectoryUpdateWhoseUsernameIsTakenMeanwhile(t *testing.T) {
	f := newDirectoryFixture(t)
	if !storage.IsPostgres(f.db) {
		t.Skip("SQLite has one writer at a time")
	}
	conn, err := f.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, active := range []bool{true, false} {
		name := fmt.Sprintf("late-%t", active)
		hook := func(q string) error {
			if !strings.HasPrefix(q, "UPDATE users SET username=") {
				return nil
			}
			f.faults.statement.Store(nil)
			return conn.Raw(func(c any) error { // past the driver's writer locks, which would wait for the event
				_, err := pgdialect.PgxConn(c).Exec(t.Context(), `INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,sso_subject,sso_issuer,created_at,updated_at) VALUES($1,$1,'h','s',1,$1,$2,'t','t')`, name, directoryIssuer)
				return err
			})
		}
		f.faults.statement.Store(&hook)
		update := directoryPayload("alice", name, 2, active)
		f.undone(f.send(name, "user.updated", update), 1)
		if f.faults.statement.Load() != nil {
			t.Fatal("the change was never reached")
		}
		res := f.send(name, "user.updated", update)
		if !active {
			f.applied(res, "applied")
			if got := f.state(); got != "revision=2 disabled live=0" {
				t.Fatal(got)
			}
		} else if res.Code != 503 || errorCode(t, res.Body.String()) != "username_conflict" {
			t.Fatalf("repeat: %d %s", res.Code, res.Body)
		}
	}
}
