package orgsync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// One broken org (usage past the wire limit) between healthy ones is left out and logged by its
// opaque ID only; its neighbours still report. When a later chunk fails, the reports already
// prepared are still sent, and the next pass reports the rest. Both backends.
func TestReportLeavesOutABrokenOrgAndKeepsFinishedChunks(t *testing.T) {
	r := poolStore(t)
	ctx := context.Background()
	// Sorted: org_0000..org_0247, org_a (poolStore) and org_b (broken) fill the first chunk; org_c (fails once) starts the second.
	for i := range reportBatch - 2 {
		if _, err := r.DB.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','eu')`, fmt.Sprintf("org_%04d", i)); err != nil {
			t.Fatal(err)
		}
	}
	for _, q := range []string{
		`INSERT INTO orgs(id,status,home_region) VALUES('org_b','active','eu'),('org_c','active','eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_b','b','x','x',1,'t','t','org_b')`,
		`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at,org_id) VALUES('cnt_b','workbook','usr_b','t','t','org_b')`,
		`INSERT INTO upload_sessions(id,user_id,container_id,declared_bytes,chunk_bytes,created_at,updated_at,expires_at,org_id) VALUES('upl_b','usr_b','cnt_b',9007199254740993,1,'t','t','2099-01-01T00:00:00Z','org_b')`,
	} {
		if _, err := r.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// org_c's chunk fails to commit, once.
	failC := []string{`CREATE TRIGGER fail_c BEFORE INSERT ON org_pool WHEN NEW.org_id='org_c' BEGIN SELECT RAISE(ABORT,'chunk failed'); END`}
	unfailC := `DROP TRIGGER fail_c`
	if storage.IsPostgres(r.DB) {
		failC = []string{
			`CREATE FUNCTION fail_c() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.org_id='org_c' THEN RAISE EXCEPTION 'chunk failed'; END IF; RETURN NEW; END $$`,
			`CREATE TRIGGER fail_c BEFORE INSERT ON org_pool FOR EACH ROW EXECUTE FUNCTION fail_c()`,
		}
		unfailC = `DROP TRIGGER fail_c ON org_pool`
	}
	for _, q := range failC {
		if _, err := r.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	pool := &fakePool{answer: okAnswer}
	r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
	var logs bytes.Buffer
	r.Log = logging.New(&logs, "info", "json")
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	granted := func(org string) bool {
		var expires string
		err := r.DB.QueryRow(`SELECT expires_at FROM org_pool WHERE org_id=?`, org).Scan(&expires)
		return err == nil && expires != ""
	}

	if err := r.Report(ctx); err == nil || !strings.Contains(err.Error(), "chunk failed") {
		t.Fatalf("a failed chunk is still an error: %v", err)
	}
	if len(pool.requests) != 1 || len(pool.requests[0]) != reportBatch-1 {
		t.Fatalf("the first chunk's reports were not sent: %d requests", len(pool.requests))
	}
	for _, rep := range pool.requests[0] {
		if rep["org_id"] == "org_b" || rep["org_id"] == "org_c" {
			t.Fatalf("%s was reported", rep["org_id"])
		}
	}
	if !granted("org_0000") || !granted("org_a") || granted("org_b") || granted("org_c") {
		t.Fatal("only the healthy orgs of the finished chunk hold a grant")
	}
	// The log names the broken org by its ID and a reason, nothing else.
	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("want one log line: %q", logs.String())
	}
	if line["msg"] != "storage_report_skipped" || line["org_id"] != "org_b" || line["reason_code"] != "usage_outside_wire_limit" || len(line) != 5 {
		t.Fatalf("log line %v", line)
	}

	if _, err := r.DB.Exec(unfailC); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	r.reconcileAt = time.Time{}
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if !granted("org_c") || granted("org_b") {
		t.Fatal("the next pass reports the rest and still leaves out the broken org")
	}
}

// Two reservations whose sum passes int64 (5×10^18 bytes each) leave only their org out, as past
// the wire limit; the read of the batch's charges does not fail. Both backends.
func TestReportLeavesOutAnOrgWhoseChargeOverflows(t *testing.T) {
	r := poolStore(t)
	for _, q := range []string{
		`INSERT INTO orgs(id,status,home_region) VALUES('org_huge','active','eu'),('org_z','active','eu')`,
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at,org_id) VALUES('usr_h','h','x','x',1,'t','t','org_huge')`,
		`INSERT INTO containers(id,kind,owner_user_id,created_at,updated_at,org_id) VALUES('cnt_h','workbook','usr_h','t','t','org_huge')`,
		`INSERT INTO upload_sessions(id,user_id,container_id,declared_bytes,chunk_bytes,created_at,updated_at,expires_at,org_id) VALUES('upl_h1','usr_h','cnt_h',5000000000000000000,1,'t','t','2099-01-01T00:00:00Z','org_huge'),('upl_h2','usr_h','cnt_h',5000000000000000000,1,'t','t','2099-01-01T00:00:00Z','org_huge')`,
	} {
		if _, err := r.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	pool := &fakePool{answer: okAnswer}
	r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
	var logs bytes.Buffer
	r.Log = logging.New(&logs, "info", "json")
	r.now = func() time.Time { return time.Unix(1_800_000_000, 0) }
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pool.requests) != 1 || len(pool.requests[0]) != 2 || pool.requests[0][0]["org_id"] != "org_a" || pool.requests[0][1]["org_id"] != "org_z" {
		t.Fatalf("reported %v", pool.requests)
	}
	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil || line["org_id"] != "org_huge" || line["reason_code"] != "usage_outside_wire_limit" {
		t.Fatalf("log %q", logs.String())
	}
}

// A report whose process stopped before the answer was installed: prepare committed (a new seq and
// the lowered cap) and nothing else. The same process holds the org for its retry minute, but a new
// process reports it at once rather than a minute later.
func TestAReportLostWithItsProcessIsSentAgainAtOnceAfterARestart(t *testing.T) {
	r := poolStore(t)
	pool := &fakePool{answer: func(rep map[string]any) map[string]any {
		return map[string]any{"org_id": rep["org_id"], "result": "lost"}
	}}
	r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	ctx := context.Background()
	if err := r.Report(ctx); err == nil {
		t.Fatal("an answer that cannot be read fails the round")
	}
	pool.answer = okAnswer
	now = now.Add(time.Second)
	if err := r.Report(ctx); err != nil || len(pool.requests) != 1 {
		t.Fatalf("the same process waits out its retry minute: %d requests, %v", len(pool.requests), err)
	}
	restarted := &Reporter{DB: r.DB, Dir: r.Dir, now: r.now}
	if err := restarted.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if len(pool.requests) != 2 || pool.requests[1][0]["org_id"] != "org_a" {
		t.Fatalf("after a restart org_a is reported at once: %v", pool.requests)
	}
	if _, _, expires := storedGrant(t, r, "org_a"); expires == "" {
		t.Fatal("and granted")
	}
}

// Whether the last prepared report was answered is stored (org_pool.answered_seq), so a process
// that dies between prepare and its answer leaves the org due although its grant is still valid
// and its usage reads as reported. A new process sends it in its first round; the same process
// after its retry minute. An answered report is never repeated by a restart.
func TestAnUnansweredReportOutlivesItsProcess(t *testing.T) {
	for _, tc := range []struct {
		name string
		// lose leaves org_a a valid grant and a change to report; undo makes its usage read as
		// last answered again once the report is prepared.
		lose func(t *testing.T, r *Reporter)
		undo func(t *testing.T, r *Reporter)
		want float64 // want_bytes of the report sent again
	}{
		{"usage back at the reported figure", func(t *testing.T, r *Reporter) { reserve(t, r, "ups_gone", 64) }, func(t *testing.T, r *Reporter) {
			if _, err := r.DB.Exec(`DELETE FROM upload_sessions WHERE id='ups_gone'`); err != nil {
				t.Fatal(err)
			}
		}, 2 << 30},
		{"a stopped org's release", func(t *testing.T, r *Reporter) {
			if _, err := r.DB.Exec(`UPDATE orgs SET status='suspended' WHERE id='org_a'`); err != nil {
				t.Fatal(err)
			}
		}, func(*testing.T, *Reporter) {}, 0},
	} {
		for _, restart := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/restart=%v", tc.name, restart), func(t *testing.T) {
				r := poolStore(t)
				pool := &fakePool{answer: okAnswer}
				r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
				now := time.Unix(1_800_000_000, 0)
				r.now = func() time.Time { return now }
				ctx := context.Background()
				round := func(r *Reporter, want int, what string) {
					t.Helper()
					if err := r.Report(ctx); err != nil {
						t.Fatal(err)
					}
					if len(pool.requests) != want {
						t.Fatalf("%s: %d requests, want %d", what, len(pool.requests), want)
					}
				}
				round(r, 1, "first grant")
				tc.lose(t, r)
				now = now.Add(61 * time.Second)
				if due, busy, err := r.prepare(ctx, []string{"org_a"}, 0); err != nil || len(due) != 1 || len(busy) != 0 {
					t.Fatalf("prepared %v, busy %v, %v", due, busy, err)
				}
				tc.undo(t, r)
				if until := now.Add(450 * time.Second); !grantedAfter(t, r, "org_a", until) {
					t.Fatal("the grant should still be valid, and not yet up for renewal")
				}
				now = now.Add(time.Second) // and the process is gone, or its answer is
				next := &Reporter{DB: r.DB, Dir: r.Dir, now: r.now}
				if !restart {
					next = r
					round(r, 1, "inside the retry minute")
					now = now.Add(time.Minute)
				}
				round(next, 2, "the unanswered report again")
				if rep := pool.requests[1][0]; rep["org_id"] != "org_a" || rep["want_bytes"] != tc.want {
					t.Fatalf("sent %v", rep)
				}
				if tc.want == 0 {
					return
				}
				now = now.Add(time.Second)
				reserve(t, r, "ups_new", 64) // growth that waits out the minute since the answered report
				round(&Reporter{DB: r.DB, Dir: r.Dir, now: r.now}, 2, "an answered report after a restart")
			})
		}
	}
}

// readThenGone hands over a whole answer and ends the process's work before any of it is stored.
type readThenGone struct{ gone context.CancelFunc }

func (g readThenGone) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	g.gone()
	res.Body = io.NopCloser(bytes.NewReader(body))
	return res, nil
}

// A lower answer that is lost with its server leaves the last ceiling, until the next server's first
// round: that sends the unanswered report again without a wait.
func TestALowerAnswerLostWithItsServerCountsAfterOneRound(t *testing.T) {
	r := poolStore(t)
	ceiling := int64(1 << 30)
	pool := &fakePool{answer: func(rep map[string]any) map[string]any {
		a := okAnswer(rep)
		a["ceiling_bytes"] = ceiling
		return a
	}}
	r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
	now := time.Now()
	r.now = func() time.Time { return now }
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(451 * time.Second)
	ceiling = 2 * flightBytes
	ctx, gone := context.WithCancel(context.Background())
	defer gone()
	r.Dir.HTTP = &http.Client{Transport: readThenGone{gone}}
	if err := r.Report(ctx); err == nil || ctx.Err() == nil || len(pool.requests) != 2 {
		t.Fatalf("the answer was stored: %v, %d requests", err, len(pool.requests))
	}
	if _, err := r.DB.Exec(`UPDATE org_pool SET sent_at=sent_at-30 WHERE org_id='org_a'`); err != nil {
		t.Fatal(err)
	}
	if got := poolVerdict(t, r, 2*flightBytes+1); got != "fits" {
		t.Fatalf("lost with its server: %s", got)
	}
	now = now.Add(time.Second)
	next := &Reporter{DB: r.DB, Dir: r.Dir, now: r.now}
	next.Dir.HTTP = nil
	if err := next.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[int64]string{2 * flightBytes: "fits", 2*flightBytes + 1: "full"} {
		if got := poolVerdict(t, r, n); got != want {
			t.Errorf("after the next server's first round, %d more bytes: %s, want %s", n, got, want)
		}
	}
}
