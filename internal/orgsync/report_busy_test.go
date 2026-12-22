package orgsync

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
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

// holdOrgs opens a writer transaction on orgs, as a save would, and keeps it until release.
func holdOrgs(t *testing.T, db *sql.DB, orgs ...string) (release func()) {
	t.Helper()
	tx, err := db.BeginTx(storage.OrgWrite(context.Background(), orgs...), nil)
	if err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { _ = tx.Rollback() }) }
	t.Cleanup(release)
	return release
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
