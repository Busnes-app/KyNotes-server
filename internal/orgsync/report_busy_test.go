package orgsync

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
)

// busyStore is poolStore on PostgreSQL only (SQLite has no per-org keys), with a log and a clock.
func busyStore(t *testing.T, orgs ...string) (*Reporter, *bytes.Buffer, *fakePool, *time.Time) {
	t.Helper()
	r := poolStore(t)
	if !storage.IsPostgres(r.DB) {
		t.Skip("per-org writer keys exist on PostgreSQL only")
	}
	for _, org := range orgs {
		if _, err := r.DB.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','eu')`, org); err != nil {
			t.Fatal(err)
		}
	}
	var logs bytes.Buffer
	r.Log = logging.New(&logs, "info", "json")
	pool := &fakePool{answer: okAnswer}
	r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	return r, &logs, pool, &now
}

// holdOrgs opens a writer transaction on orgs, as a save would, and keeps it until release. A round
// that gave up on the key may still be queued for it at the server, and gets it for a moment when the
// save lets go: release waits until that is over (gateFreed).
func holdOrgs(t *testing.T, db *sql.DB, orgs ...string) (release func()) {
	t.Helper()
	tx, err := db.BeginTx(storage.OrgWrite(context.Background(), orgs...), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return func() {
		t.Helper()
		_ = tx.Rollback()
		gateFreed(t, db, 0)
	}
}

func skipped(t *testing.T, logs *bytes.Buffer) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m["msg"] == "storage_report_skipped" {
			out[m["org_id"].(string)] = m["reason_code"].(string)
		}
	}
	return out
}

func hasGrant(t *testing.T, r *Reporter, org string) bool {
	t.Helper()
	var expires string
	err := r.DB.QueryRow(`SELECT expires_at FROM org_pool WHERE org_id=?`, org).Scan(&expires)
	if err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	return expires != ""
}

// lapsedGrants gives orgs a grant that has just expired: they are due, and a busy round tries them
// alone after an org with no grant (earliestExpiry).
func lapsedGrants(t *testing.T, r *Reporter, now time.Time, orgs ...string) {
	t.Helper()
	for _, org := range orgs {
		if _, err := r.DB.Exec(`INSERT INTO org_pool(org_id,expires_at) VALUES(?,?)`, org, now.Add(-time.Second).UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatal(err)
		}
	}
}

func reported(pool *fakePool) []string {
	pool.mu.Lock()
	defer pool.mu.Unlock()
	var out []string
	for _, req := range pool.requests {
		for _, rep := range req {
			out = append(out, rep["org_id"].(string))
		}
	}
	return out
}

// A save holding org_b's writer key while the round prepares: the batch takes org_a and org_c
// without waiting, tries org_b alone for at most busyWait, leaves it out as org_busy with nothing
// written, and org_b stays due, so the next call (no reconcile) reports it.
func TestReportNeverWaitsForAnOrgBusyInPrepare(t *testing.T) {
	r, logs, pool, now := busyStore(t, "org_b", "org_c")
	release := holdOrgs(t, r.DB, "org_b")
	started := time.Now()
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	t.Logf("round with one busy org took %v", took)
	if took > busyWait+time.Second {
		t.Fatalf("the round waited %v for a busy org", took)
	}
	if got := reported(pool); !slices.Equal(got, []string{"org_a", "org_c"}) {
		t.Fatalf("reported %v", got)
	}
	if !hasGrant(t, r, "org_a") || !hasGrant(t, r, "org_c") || hasGrant(t, r, "org_b") {
		t.Fatal("the free orgs hold grants and the busy one none")
	}
	var rows int
	if err := r.DB.QueryRow(`SELECT count(*) FROM org_pool WHERE org_id='org_b'`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("the busy org was written: %d rows, %v", rows, err)
	}
	if got := skipped(t, logs); len(got) != 1 || got["org_b"] != "org_busy" {
		t.Fatalf("skipped %v", got)
	}
	release()
	*now = now.Add(time.Second)
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !hasGrant(t, r, "org_b") {
		t.Fatal("org_b stayed due and is reported once free")
	}
}

// A save takes org_b's key while KyIdentity is answering: org_a and org_c's answers are installed,
// org_b's is tried alone, then left out as grant_busy. org_b keeps the cap its report reserved and
// reports again after its retry minute with a higher seq, which KyIdentity accepts.
func TestReportInstallsTheFreeAnswersWhenAnOrgIsBusyInSend(t *testing.T) {
	r, logs, pool, now := busyStore(t, "org_b", "org_c")
	var release func()
	pool.answer = func(rep map[string]any) map[string]any {
		if rep["org_id"] == "org_b" && release == nil {
			release = holdOrgs(t, r.DB, "org_b")
		}
		return okAnswer(rep)
	}
	started := time.Now()
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	t.Logf("round with one org busy at install took %v", took)
	if took > busyWait+time.Second {
		t.Fatalf("the round waited %v for a busy org", took)
	}
	if !hasGrant(t, r, "org_a") || !hasGrant(t, r, "org_c") || hasGrant(t, r, "org_b") {
		t.Fatal("the free answers are installed and the busy one is not")
	}
	firstSeq, ceiling, _ := storedGrant(t, r, "org_b")
	if firstSeq == 0 || ceiling != 0 {
		t.Fatalf("org_b keeps its prepared report: seq %d, cap %d", firstSeq, ceiling)
	}
	if got := skipped(t, logs); len(got) != 1 || got["org_b"] != "grant_busy" {
		t.Fatalf("skipped %v", got)
	}
	release()
	*now = now.Add(61 * time.Second)
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	seq, _, _ := storedGrant(t, r, "org_b")
	if !hasGrant(t, r, "org_b") || seq <= firstSeq {
		t.Fatalf("org_b reports again with a higher seq and is granted: seq %d after %d", seq, firstSeq)
	}
}

// Many busy orgs never hold a round past its budget: each is tried alone until busyBudget is
// spent, the rest are left out at once, all stay due, and the free orgs still report.
func TestReportKeepsBusyOrgsWithinTheRoundBudget(t *testing.T) {
	var busy []string
	for i := range 20 {
		busy = append(busy, fmt.Sprintf("org_b%02d", i))
	}
	r, logs, pool, _ := busyStore(t, append([]string{"org_c"}, busy...)...)
	holdOrgs(t, r.DB, busy...)
	started := time.Now()
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	t.Logf("round with %d busy orgs took %v", len(busy), took)
	if took > busyBudget+time.Second {
		t.Fatalf("the round took %v, past its %v budget", took, busyBudget)
	}
	if got := reported(pool); !slices.Equal(got, []string{"org_a", "org_c"}) {
		t.Fatalf("reported %v", got)
	}
	got := skipped(t, logs)
	for _, org := range busy {
		if got[org] != "org_busy" {
			t.Fatalf("%s: %q", org, got[org])
		}
	}
	var due int
	if err := r.DB.QueryRow(`SELECT count(*) FROM org_usage WHERE org_id LIKE 'org_b%' AND report_after<=?`, time.Unix(1_800_000_000, 0).UnixMicro()).Scan(&due); err != nil || due != len(busy) {
		t.Fatalf("%d of %d busy orgs still due: %v", due, len(busy), err)
	}
}

// A short budget goes to the grants closest to running out: no grant first, then by expiry.
func TestBusyOrgsAreTriedEarliestExpiryFirst(t *testing.T) {
	r := poolStore(t)
	for _, q := range []string{
		`INSERT INTO orgs(id,status,home_region) VALUES('org_late','active','eu'),('org_soon','active','eu'),('org_none','active','eu'),('org_mid','active','eu')`,
		`INSERT INTO org_pool(org_id,seq,expires_at) VALUES('org_late',1,'2026-12-22T10:15:00Z'),('org_soon',2,'2026-12-22T10:01:00.5Z'),('org_mid',3,'2026-12-22T10:01:01Z')`,
	} {
		if _, err := r.DB.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	got := r.earliestExpiry(context.Background(), []string{"org_late", "org_mid", "org_none", "org_soon"})
	if want := []string{"org_none", "org_soon", "org_mid", "org_late"}; !slices.Equal(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// How long one batch of reportBatch orgs holds their writer keys, to prepare and to install.
func TestBatchLockHold(t *testing.T) {
	var orgs []string
	for i := range reportBatch - 1 {
		orgs = append(orgs, fmt.Sprintf("org_%04d", i))
	}
	r, _, _, _ := busyStore(t, orgs...)
	orgs = append([]string{"org_a"}, orgs...)
	slices.Sort(orgs)
	ctx := context.Background()
	started := time.Now()
	due, busy, err := r.prepare(ctx, orgs, 0)
	prepared := time.Since(started)
	if err != nil || len(busy) != 0 || len(due) != reportBatch {
		t.Fatalf("prepare: %d due, %d busy, %v", len(due), len(busy), err)
	}
	byOrg, answers := map[string]storageReport{}, map[string]storageResult{}
	for _, rep := range due {
		byOrg[rep.OrgID] = rep
		seq, ceiling, ttl, pool, used := rep.Seq, int64(5000), int64(900), int64(20<<30), int64(0)
		answers[rep.OrgID] = storageResult{OrgID: rep.OrgID, Result: "ok", Seq: &seq, CeilingBytes: &ceiling, TTLSeconds: &ttl, PoolBytes: &pool, OrgUsedBytes: &used}
	}
	started = time.Now()
	busy, err = r.install(ctx, orgs, byOrg, answers, r.clock(), 0)
	installed := time.Since(started)
	if err != nil || len(busy) != 0 {
		t.Fatalf("install: %d busy, %v", len(busy), err)
	}
	t.Logf("%d orgs: keys held %v to prepare, %v to install", reportBatch, prepared, installed)
	if prepared > time.Second || installed > time.Second {
		t.Fatalf("a batch held its keys %v and %v", prepared, installed)
	}
}

// A writer outside the protocol (the staff org's key, not org_b's) holding org_b's org_pool row: the batch's row lock
// gives up within tryRowWait instead of waiting, the batch is retried org by org, and only org_b
// is left out.
func TestReportGivesUpOnARowHeldOutsideTheProtocol(t *testing.T) {
	r, logs, pool, _ := busyStore(t, "org_b", "org_c")
	if _, err := r.DB.Exec(`INSERT INTO org_pool(org_id,seq) VALUES('org_b',1)`); err != nil {
		t.Fatal(err)
	}
	tx, err := r.DB.BeginTx(storage.OrgWrite(context.Background(), "org_staff"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT org_id FROM org_pool WHERE org_id='org_b' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)
	t.Logf("round with a row held outside the protocol took %v", took)
	if took > busyWait+time.Second {
		t.Fatalf("the round waited %v on a row", took)
	}
	if got := reported(pool); !slices.Equal(got, []string{"org_a", "org_c"}) {
		t.Fatalf("reported %v", got)
	}
	if got := skipped(t, logs); len(got) != 1 || got["org_b"] != "org_busy" {
		t.Fatalf("skipped %v", got)
	}
}

// The same at install: a row held outside the protocol while KyIdentity answers. The batch install
// gives up within tryRowWait, each answer is installed alone, and only org_b's is left out.
func TestReportInstallsAroundARowHeldOutsideTheProtocol(t *testing.T) {
	r, logs, pool, _ := busyStore(t, "org_b", "org_c")
	var tx *sql.Tx
	pool.answer = func(rep map[string]any) map[string]any {
		if rep["org_id"] == "org_b" && tx == nil {
			var err error
			if tx, err = r.DB.BeginTx(storage.OrgWrite(context.Background(), "org_staff"), nil); err != nil {
				panic(err)
			}
			if _, err := tx.Exec(`SELECT org_id FROM org_pool WHERE org_id='org_b' FOR UPDATE`); err != nil {
				panic(err)
			}
		}
		return okAnswer(rep)
	}
	t.Cleanup(func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	})
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !hasGrant(t, r, "org_a") || !hasGrant(t, r, "org_c") || hasGrant(t, r, "org_b") {
		t.Fatal("the free answers are installed and the held one is not")
	}
	if got := skipped(t, logs); len(got) != 1 || got["org_b"] != "grant_busy" {
		t.Fatalf("skipped %v", got)
	}
}

// KyIdentity takes org_b's grant away (unknown_org) while a save holds org_b's key. The answer is
// not dropped like one that gives headroom: it is kept, and the next round (a second later, not
// after the retry minute) installs it, so growth is refused from then on. Until then org_b can grow
// only within the cap its report reserved, inside the old grant.
func TestAnAnswerThatTakesAGrantAwayIsInstalledAtTheNextRound(t *testing.T) {
	unhurriedBatch(t)
	r, logs, pool, now := busyStore(t, "org_b")
	ctx := context.Background()
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	refuses := func() bool {
		t.Helper()
		refused, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", 100)
		if err != nil {
			t.Fatal(err)
		}
		return refused
	}
	if !hasGrant(t, r, "org_b") || refuses() {
		t.Fatal("org_b holds a grant with headroom")
	}
	// The grant is due for renewal; KyIdentity no longer knows org_b, and a save holds its key.
	*now = now.Add(451 * time.Second)
	var release func()
	pool.answer = func(rep map[string]any) map[string]any {
		if rep["org_id"] != "org_b" {
			return okAnswer(rep)
		}
		if release == nil {
			release = holdOrgs(t, r.DB, "org_b")
		}
		return map[string]any{"org_id": "org_b", "result": "unknown_org"}
	}
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if got := skipped(t, logs); got["org_b"] != "revocation_busy" {
		t.Fatalf("skipped %v", got)
	}
	release()
	*now = now.Add(time.Second)
	requests := len(reported(pool))
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if len(reported(pool)) != requests {
		t.Fatal("the kept answer is installed without a new report")
	}
	if hasGrant(t, r, "org_b") || !refuses() {
		t.Fatal("one round after the key is free, org_b's growth is refused")
	}
}

// An answer that takes headroom away counts at once, although a save holds the org's writer key:
// growth past what is left is refused while the key is held, after it is free and after a restart,
// all before the next round. What the lower ceiling leaves can still be used. The save has changed
// the org's usage, whose row a storage report must then not wait for.
func TestAReducedGrantStopsGrowthBeforeTheNextRound(t *testing.T) {
	unhurriedBatch(t)
	for _, c := range []struct {
		name   string
		answer func(rep map[string]any) map[string]any
		left   int64
	}{
		{"no grant", func(rep map[string]any) map[string]any {
			return map[string]any{"org_id": rep["org_id"], "result": "unknown_org"}
		}, 0},
		{"resync", func(rep map[string]any) map[string]any {
			a := okAnswer(rep)
			a["result"], a["seq"] = "stale", rep["seq"].(float64)+7
			return a
		}, 0},
		{"lower ceiling", func(rep map[string]any) map[string]any {
			a := okAnswer(rep)
			a["ceiling_bytes"] = 1000
			return a
		}, 1000},
		{"no room at all", func(rep map[string]any) map[string]any {
			a := okAnswer(rep)
			a["ceiling_bytes"] = 0
			return a
		}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, logs, pool, now := busyStore(t, "org_b")
			ctx := context.Background()
			// The quota check reads the real clock.
			*now = time.Now()
			if err := r.Report(ctx); err != nil {
				t.Fatal(err)
			}
			check := func(when string) {
				t.Helper()
				for n, want := range map[int64]bool{c.left: false, c.left + 1: true} {
					got, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", n)
					if c.name == "resync" && want { // refused until the next report, not for good
						if !errors.As(err, new(storage.PoolWait)) {
							t.Errorf("%s: refused for good (%v), want a wait", when, err)
						}
						err = nil
					}
					if err != nil || got != want {
						t.Errorf("%s: %d more bytes refused %v (%v), want %v", when, n, got, err, want)
					}
				}
			}
			if refused, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", 5000); err != nil || refused {
				t.Fatalf("org_b holds a grant of 5000 bytes: refused %v, %v", refused, err)
			}
			*now = now.Add(451 * time.Second)
			var save *sql.Tx
			pool.answer = func(rep map[string]any) map[string]any {
				if rep["org_id"] != "org_b" {
					return okAnswer(rep)
				}
				if save == nil {
					var err error
					if save, err = r.DB.BeginTx(storage.OrgWrite(ctx, "org_b"), nil); err != nil {
						t.Error(err)
						return nil
					}
					if _, err := save.Exec(`UPDATE org_usage SET bytes=bytes+1 WHERE org_id='org_b'`); err != nil {
						t.Error(err)
					}
				}
				return c.answer(rep)
			}
			if err := r.Report(ctx); err != nil {
				t.Fatal(err)
			}
			if got := skipped(t, logs); got["org_b"] != "revocation_busy" {
				t.Fatalf("skipped %v", got)
			}
			check("while the key is held")
			if err := save.Rollback(); err != nil {
				t.Fatal(err)
			}
			gateFreed(t, r.DB, 0)
			check("once the key is free")
			// The next process has nothing in memory: the lower cap is in the database, and its first
			// round reports again rather than wait for the retry minute.
			*now = now.Add(time.Second)
			next := &Reporter{DB: r.DB, Dir: r.Dir, now: r.now}
			requests := len(reported(pool))
			if err := next.Report(ctx); err != nil {
				t.Fatal(err)
			}
			if len(reported(pool)) == requests {
				t.Error("the next process does not report again")
			}
			check("after a restart")
		})
	}
}

// A cap that cannot be lowered for another reason than a busy row is an error, but the answer is
// kept: the next round tries again instead of a new report a minute later. Neither round lets the
// one org's error keep another from its cap or its report.
func TestACapThatFailsToLowerIsTriedAgainNextRound(t *testing.T) {
	unhurriedBatch(t)
	r, _, pool, now := busyStore(t, "org_b", "org_c")
	ctx := context.Background()
	*now = time.Now() // the quota check reads the real clock
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	// Only lowerCap updates a row and leaves both numbers alone.
	for _, q := range []string{
		`CREATE FUNCTION fail_lower_cap() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$`,
		`CREATE TRIGGER fail_lower_cap BEFORE UPDATE ON org_pool FOR EACH ROW WHEN (NEW.org_id='org_b' AND NEW.seq=OLD.seq AND NEW.answered_seq=OLD.answered_seq) EXECUTE FUNCTION fail_lower_cap()`,
	} {
		if _, err := r.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	*now = now.Add(451 * time.Second)
	var release func()
	pool.answer = func(rep map[string]any) map[string]any {
		if rep["org_id"] != "org_b" && rep["org_id"] != "org_c" {
			return okAnswer(rep)
		}
		if release == nil {
			release = holdOrgs(t, r.DB, "org_b", "org_c")
		}
		return map[string]any{"org_id": rep["org_id"], "result": "unknown_org"}
	}
	round := func(when string, failed bool, owed int, caps map[string]int64) {
		t.Helper()
		if err := r.Report(ctx); (err != nil) != failed || (failed && !strings.Contains(err.Error(), "injected failure")) {
			t.Errorf("%s: %v, want the injected failure %v", when, err, failed)
		}
		if len(r.owed) != owed {
			t.Errorf("%s: %d answers owed, want %d", when, len(r.owed), owed)
		}
		for org, want := range caps {
			if _, got, _ := storedGrant(t, r, org); got != want {
				t.Errorf("%s: %s may hold %d, want %d", when, org, got, want)
			}
		}
	}
	round("the answers arrive", true, 2, map[string]int64{"org_b": 5000, "org_c": 0})
	// Atomic: the save holds the gate that an install-wide write waits for.
	if _, err := r.DB.ExecContext(storage.AtomicWrite(ctx), `INSERT INTO orgs(id,status,home_region) VALUES('org_d','active','eu')`); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	round("a second later", true, 2, map[string]int64{"org_b": 5000, "org_d": 5000})
	if _, err := r.DB.ExecContext(storage.AtomicWrite(ctx), `DROP TRIGGER fail_lower_cap ON org_pool`); err != nil {
		t.Fatal(err)
	}
	requests := len(reported(pool))
	*now = now.Add(time.Second)
	round("without the failure", false, 2, map[string]int64{"org_b": 0, "org_c": 0})
	release()
	*now = now.Add(time.Second)
	round("once the key is free", false, 0, map[string]int64{"org_b": 0, "org_c": 0})
	if len(reported(pool)) != requests {
		t.Error("the kept answers needed another report")
	}
	refuses := func(want bool) {
		t.Helper()
		if got, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", 5000); err != nil || got != want {
			t.Errorf("5000 bytes refused %v (%v), want %v", got, err, want)
		}
	}
	refuses(true)
	// A later answer gives the headroom back.
	pool.answer = okAnswer
	*now = now.Add(time.Minute)
	round("a later grant", false, 0, map[string]int64{"org_b": 5000, "org_c": 5000})
	refuses(false)
}

// An answer that covers what the report reserved, but is lower than the last ceiling, takes headroom
// away too: that ceiling would count again soon (storage.PoolGrant). It ends at once, key held or not.
func TestALowerAnswerEndsTheLastCeilingAtOnce(t *testing.T) {
	r, logs, pool, now := busyStore(t, "org_b")
	ctx := context.Background()
	*now = time.Now()
	ceiling := int64(1 << 30)
	pool.answer = func(rep map[string]any) map[string]any {
		a := okAnswer(rep)
		a["ceiling_bytes"] = ceiling
		return a
	}
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(451 * time.Second)
	grant := pool.answer
	var release func()
	pool.answer = func(rep map[string]any) map[string]any {
		if release == nil {
			ceiling = 2 * flightBytes
			release = holdOrgs(t, r.DB, "org_b")
		}
		return grant(rep)
	}
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if got := skipped(t, logs); got["org_b"] != "revocation_busy" {
		t.Fatalf("skipped %v", got)
	}
	check := func(when string) {
		t.Helper()
		for n, want := range map[int64]bool{2 * flightBytes: false, 2*flightBytes + 1: true} {
			if got, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", n); err != nil || got != want {
				t.Errorf("%s: %d more bytes refused %v (%v), want %v", when, n, got, err, want)
			}
		}
	}
	if refused, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", 2*flightBytes+1); err != nil || !refused {
		t.Errorf("while the key is held the old ceiling still counts: %v %v", refused, err)
	}
	if _, err := r.DB.ExecContext(storage.AtomicWrite(ctx), `UPDATE org_pool SET sent_at=sent_at-30 WHERE org_id='org_b'`); err != nil {
		t.Fatal(err)
	}
	check("once no answer is awaited")
	release()
	*now = now.Add(time.Second)
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	check("installed")
}

// A lower cap belongs to one report: once a later one is prepared, or when the cap is lower already,
// it changes nothing. A row held outside the protocol is not waited for.
func TestLowerCapOnlyLowersTheAnsweredReport(t *testing.T) {
	r, _, _, _ := busyStore(t, "org_b")
	ctx := context.Background()
	if _, err := r.DB.Exec(`INSERT INTO org_pool(org_id,seq,ceiling_bytes) VALUES('org_b',5,900)`); err != nil {
		t.Fatal(err)
	}
	lower := func(seq, ceiling int64) int64 {
		t.Helper()
		if err := r.lowerCap(ctx, storageReport{OrgID: "org_b", Seq: seq}, storageResult{OrgID: "org_b", Result: "ok", CeilingBytes: &ceiling}); err != nil {
			t.Fatal(err)
		}
		_, got, _ := storedGrant(t, r, "org_b")
		return got
	}
	if got := lower(4, 100); got != 900 {
		t.Errorf("an answer to an older report left %d, want 900", got)
	}
	if got := lower(5, 1000); got != 900 {
		t.Errorf("a higher ceiling left %d, want 900", got)
	}
	tx, err := r.DB.BeginTx(storage.OrgWrite(ctx, "org_a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM org_pool WHERE org_id='org_b' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if got := lower(5, 100); got != 900 || time.Since(start) > 2*time.Second {
		t.Errorf("with the row held: %d after %v, want 900 without a wait", got, time.Since(start))
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := lower(5, 100); got != 100 {
		t.Errorf("the answered report left %d, want 100", got)
	}
	// One that could not be lowered then is at the next round, if a save still holds the key.
	release := holdOrgs(t, r.DB, "org_b")
	ceiling := int64(50)
	r.owe(storageReport{OrgID: "org_b", Seq: 5}, storageResult{OrgID: "org_b", Result: "ok", CeilingBytes: &ceiling}, time.Now())
	if err := r.payOwed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, got, _ := storedGrant(t, r, "org_b"); got != 50 || len(r.owed) != 1 {
		t.Errorf("the next round left %d with %d answers owed, want 50 and 1", got, len(r.owed))
	}
	release()
	// A resync ends the last answer also where no ceiling is left to lower.
	if _, err := r.DB.Exec(`UPDATE org_pool SET answered_seq=5,granted_seq=5,ceiling_bytes=0,granted_bytes=0,granted_at=unixepoch() WHERE org_id='org_b'`); err != nil {
		t.Fatal(err)
	}
	if err := r.lowerCap(ctx, storageReport{OrgID: "org_b", Seq: 5}, storageResult{OrgID: "org_b", Result: "stale"}); err != nil {
		t.Fatal(err)
	}
	if refused, err := storage.PoolRefuses(r.DB, r.DB, "org_b", "", 1); !refused || !errors.As(err, new(storage.PoolWait)) {
		t.Errorf("after a resync: refused %v, %v, want a wait", refused, err)
	}
}

// gateHolders counts the backends other than skip holding this schema's writer gate (pg_locks).
// Every writer transaction takes it before any org key and keeps it to its end, so none left means
// no org key is held either.
func gateHolders(t *testing.T, db *sql.DB, skip int) int {
	t.Helper()
	var schema string
	if err := db.QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	key, _ := pgdialect.LockKeys(schema)
	var n int
	if err := db.QueryRow(`SELECT count(DISTINCT pid) FROM pg_locks WHERE locktype='advisory' AND objsubid=1 AND granted AND classid::bigint=? AND objid::bigint=? AND pid<>?`,
		int64(uint32(uint64(key)>>32)), int64(uint32(key)), skip).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// gateFreed waits, within a bound, until no backend but skip holds the writer gate. A backend
// whose client gave up at its deadline lets go when its statement ends, a moment later.
func gateFreed(t *testing.T, db *sql.DB, skip int) {
	t.Helper()
	for range 100 {
		if gateHolders(t, db, skip) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%d backends still hold the writer gate", gateHolders(t, db, skip))
}

// A writer outside the protocol holds org_pool in EXCLUSIVE mode (reads still pass) and org_b's
// org_usage row. Every org is busy: the round gives up on each within its limits, and once it
// returns no transaction of the round holds a key (pg_locks); the holder's is the only one. When
// it lets go, the same pool reports every org.
func TestReportLetsGoOfEveryKeyWhenTheTableIsHeld(t *testing.T) {
	r, logs, pool, now := busyStore(t, "org_b", "org_c")
	ctx := context.Background()
	holder, err := r.DB.BeginTx(storage.OrgWrite(ctx, "org_staff"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	var pid int
	for _, q := range []string{`LOCK TABLE org_pool IN EXCLUSIVE MODE`, `SELECT org_id FROM org_usage WHERE org_id='org_b' FOR UPDATE`} {
		if _, err := holder.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := holder.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if gateHolders(t, r.DB, 0) != 1 {
		t.Fatal("the holder's own transaction holds the gate")
	}
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if got := reported(pool); len(got) != 0 {
		t.Fatalf("reported %v while org_pool was held", got)
	}
	for _, org := range []string{"org_a", "org_b", "org_c"} {
		if got := skipped(t, logs)[org]; got != "org_busy" {
			t.Fatalf("%s: %q", org, got)
		}
	}
	gateFreed(t, r.DB, pid)
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(time.Second)
	if err := r.Report(ctx); err != nil {
		t.Fatal(err)
	}
	if got := reported(pool); !slices.Equal(got, []string{"org_a", "org_b", "org_c"}) {
		t.Fatalf("reported %v once free", got)
	}
}

// slowOrgB makes every org_pool write for org_b sleep 10 s on the server (a trigger), a statement
// slow without waiting for any lock, which lock_timeout cannot end.
func slowOrgB(r *Reporter, on string) {
	for _, q := range []string{
		`CREATE FUNCTION slow_org_pool() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.org_id='org_b' THEN PERFORM pg_sleep(10); END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER slow_org_pool BEFORE ` + on + ` ON org_pool FOR EACH ROW EXECUTE FUNCTION slow_org_pool()`,
	} {
		if _, err := r.DB.ExecContext(storage.AtomicWrite(context.Background()), q); err != nil {
			panic(err) // also called from the fake directory's handler
		}
	}
}

// slowRound runs a round with org_b slow and checks it ends at its transactions' deadlines, not
// org_b's 10 s, with org_b left out for reason. org_b has no grant, so it is tried alone first
// (earliestExpiry); org_a and org_c are then normally free. But the batch's keys go only when the
// server takes pgx's cancel, which is asynchronous, so an org tried before that is left out busy
// for reason too and reports when next due. It returns the orgs left out besides org_b.
func slowRound(t *testing.T, r *Reporter, logs *bytes.Buffer, reason string) (late []string) {
	t.Helper()
	started := time.Now()
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("round took %v: a slow statement outlived its transaction's deadline", took)
	}
	left := skipped(t, logs)
	if left["org_b"] != reason || len(left) > 3 {
		t.Fatalf("left out %v", left)
	}
	for _, org := range []string{"org_a", "org_c"} {
		switch left[org] {
		case "":
		case reason:
			t.Logf("%s was tried before the server took the cancelled batch's keys", org)
			late = append(late, org)
		default:
			t.Fatalf("left out %v", left)
		}
	}
	gateFreed(t, r.DB, 0)
	if _, err := r.DB.ExecContext(storage.AtomicWrite(context.Background()), `DROP TRIGGER slow_org_pool ON org_pool`); err != nil {
		t.Fatal(err)
	}
	return late
}

// grantedAfter reports whether org holds a grant that expires after at.
func grantedAfter(t *testing.T, r *Reporter, org string, at time.Time) bool {
	t.Helper()
	var expires string
	if err := r.DB.QueryRow(`SELECT COALESCE(expires_at,'') FROM org_pool WHERE org_id=?`, org).Scan(&expires); err != nil && err != sql.ErrNoRows {
		t.Fatal(err)
	}
	until, _ := time.Parse(time.RFC3339Nano, expires)
	return until.After(at)
}

// A slow statement while preparing: the batch gives up after batchTxLimit and org_b alone after its
// wait; org_a and org_c report (slowRound). Once the round returns no transaction of it holds a
// key, its pooled connections still work, and org_b reports once the slowness is gone.
func TestReportEndsASlowStatementAtItsTransactionsDeadline(t *testing.T) {
	r, logs, pool, now := busyStore(t, "org_b", "org_c")
	lapsedGrants(t, r, *now, "org_a", "org_c")
	slowOrgB(r, "INSERT OR UPDATE")
	late := slowRound(t, r, logs, "org_busy")
	var want []string
	for _, org := range []string{"org_a", "org_c"} {
		if !slices.Contains(late, org) {
			want = append(want, org)
		}
	}
	if got := reported(pool); !slices.Equal(got, want) {
		t.Fatalf("reported %v, want %v", got, want)
	}
	*now = now.Add(time.Second) // a busy org is still due
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"org_a", "org_b", "org_c"} {
		if !grantedAfter(t, r, org, *now) {
			t.Fatalf("%s has no grant once its writes are quick again", org)
		}
	}
}

// The same at install: the slowness starts while KyIdentity answers. The batch install gives up at
// batchTxLimit, org_b's answer alone after its wait, and org_a and org_c's answers are installed.
func TestReportEndsASlowInstallAtItsTransactionsDeadline(t *testing.T) {
	r, logs, pool, now := busyStore(t, "org_b", "org_c")
	lapsedGrants(t, r, *now, "org_a", "org_c")
	slow := sync.OnceFunc(func() { slowOrgB(r, "UPDATE") })
	pool.answer = func(rep map[string]any) map[string]any {
		slow()
		return okAnswer(rep)
	}
	late := slowRound(t, r, logs, "grant_busy")
	for _, org := range []string{"org_a", "org_b", "org_c"} {
		if got, want := grantedAfter(t, r, org, *now), org != "org_b" && !slices.Contains(late, org); got != want {
			t.Fatalf("%s granted %v, want %v", org, got, want)
		}
	}
	*now = now.Add(time.Minute + time.Second) // an answer left out gives headroom: it waits for the retry minute
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"org_a", "org_b", "org_c"} {
		if !grantedAfter(t, r, org, *now) {
			t.Fatalf("%s has no grant once its writes are quick again", org)
		}
	}
}
