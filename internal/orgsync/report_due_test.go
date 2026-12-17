package orgsync

import (
	"context"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func timedPostgresPool(t *testing.T) (*Reporter, *fakePool, *time.Time) {
	t.Helper()
	if !storage.OnPostgresTest() {
		t.Skip("PostgreSQL reporter scheduling")
	}
	r := poolStore(t)
	pool := &fakePool{answer: okAnswer}
	r.Dir = suitedir.Client{Issuer: pool.serve(t).URL, ClientID: "kynotes", ClientSecret: "suite-secret"}
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	return r, pool, &now
}

func TestReportDueOnChargeWritesAndClockExpiry(t *testing.T) {
	r, pool, now := timedPostgresPool(t)
	start := *now
	check := func(elapsed time.Duration, requests int, charge int64) {
		t.Helper()
		*now = start.Add(elapsed)
		if err := r.Report(context.Background()); err != nil {
			t.Fatal(err)
		}
		var reported int64
		if err := r.DB.QueryRow(`SELECT reported_bytes FROM org_pool WHERE org_id='org_a'`).Scan(&reported); err != nil {
			t.Fatal(err)
		}
		if len(pool.requests) != requests || reported != charge {
			t.Fatalf("at %s: got %d requests and reported %d bytes, want %d and %d", elapsed, len(pool.requests), reported, requests, charge)
		}
	}
	check(0, 1, 0)
	check(time.Second, 1, 0)
	reserve(t, r, "ups_due", 64)
	if _, err := r.DB.Exec(`UPDATE upload_sessions SET expires_at=? WHERE id='ups_due'`, start.Add(70*time.Second).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	check(2*time.Second, 1, 0)
	check(time.Minute, 2, 64)
	check(61*time.Second, 2, 64)
	check(70*time.Second, 3, 0)
	check(71*time.Second, 3, 0)

	if _, err := r.DB.Exec(`INSERT INTO sealed_share_links(id,token_hash,ciphertext,expires_at,created_at,owner_user_id,org_id) VALUES('shl_due','h',X'010203',?,'t','usr_r','org_a')`, start.Add(140*time.Second).UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	check(72*time.Second, 3, 0)
	check(130*time.Second, 4, 3)
	check(131*time.Second, 4, 3)
	check(140*time.Second, 5, 0)
	check(141*time.Second, 5, 0)

	if _, err := r.DB.Exec(`UPDATE org_usage SET bytes=2500 WHERE org_id='org_a'`); err != nil {
		t.Fatal(err)
	}
	check(142*time.Second, 6, 2500)

	if _, err := r.DB.Exec(`INSERT INTO blobs(digest,size_bytes,created_at,org_id) VALUES('preview',200,'t','org_a');
	 UPDATE upload_sessions SET kind='preview',status='finalized',finalized_digest='preview' WHERE id='ups_due'`); err != nil {
		t.Fatal(err)
	}
	check(202*time.Second, 7, 2700)
	check(203*time.Second, 7, 2700)
	if _, err := r.DB.Exec(`UPDATE blobs SET size_bytes=100 WHERE org_id='org_a' AND digest='preview'`); err != nil {
		t.Fatal(err)
	}
	check(204*time.Second, 8, 2600)
	check(205*time.Second, 8, 2600)
	if _, err := r.DB.Exec(`UPDATE containers SET deleted_at='t' WHERE id='cnt_r'`); err != nil {
		t.Fatal(err)
	}
	check(206*time.Second, 9, 2500)
}

func TestReportDueReconcilesWithoutBypassingCellOrGrantRules(t *testing.T) {
	r, pool, now := timedPostgresPool(t)
	ctx := context.Background()
	start := *now
	pool.answer = func(rep map[string]any) map[string]any {
		answer := okAnswer(rep)
		if rep["want_bytes"] == float64(0) {
			answer["ceiling_bytes"] = int64(0)
		}
		return answer
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := r.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	check := func(elapsed time.Duration, count int, release bool) {
		t.Helper()
		*now = start.Add(elapsed)
		if err := r.Report(ctx); err != nil {
			t.Fatal(err)
		}
		if len(pool.requests) != count || len(pool.requests[count-1]) != 1 {
			t.Fatalf("at %s: got %v, want %d requests for org_a only", elapsed, pool.requests, count)
		}
		report := pool.requests[count-1][0]
		if report["org_id"] != "org_a" || (report["want_bytes"] == float64(0)) != release {
			t.Fatalf("at %s: wrong report: %v", elapsed, report)
		}
	}
	exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_remote','active','us')`)
	check(0, 1, false)
	check(time.Second, 1, false)
	check(450*time.Second, 2, false)
	check(451*time.Second, 2, false)
	exec(`UPDATE orgs SET enabled=0 WHERE id='org_a'`)
	check(510*time.Second, 3, true)
	check(511*time.Second, 3, true)
	exec(`UPDATE orgs SET enabled=1 WHERE id='org_a'`)
	check(570*time.Second, 4, false)

	// A lost hint must not hide a renewal forever, even with the same reporter still elected.
	exec(`UPDATE org_usage SET report_after=? WHERE org_id='org_a'`, start.Add(time.Hour).UnixMicro())
	check(599*time.Second, 4, false)
	var next int64
	if err := r.DB.QueryRow(`SELECT report_after FROM org_usage WHERE org_id='org_a'`).Scan(&next); err != nil || next != start.Add(time.Hour).UnixMicro() {
		t.Fatalf("an ordinary tick checked a future org: %d %v", next, err)
	}
	check(600*time.Second, 4, false)
	if err := r.DB.QueryRow(`SELECT report_after FROM org_usage WHERE org_id='org_a'`).Scan(&next); err != nil || next != start.Add(1020*time.Second).UnixMicro() {
		t.Fatalf("reconciliation did not restore the renewal deadline: %d %v", next, err)
	}
	check(1020*time.Second, 5, false)
}

func TestReportSendSetsNextReportAfterWithoutLoop(t *testing.T) {
	r, pool, now := timedPostgresPool(t)
	start := *now
	if err := r.Report(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pool.requests) != 1 {
		t.Fatalf("requests=%d, want 1", len(pool.requests))
	}
	// Immediately after Reporter.send commits an accepted grant, report_after must already be
	// scheduled for renewAt (450s), not reset to 0 by org_pool_report_dirty.
	var reportAfter int64
	if err := r.DB.QueryRow(`SELECT report_after FROM org_usage WHERE org_id='org_a'`).Scan(&reportAfter); err != nil {
		t.Fatal(err)
	}
	wantRenew := start.Add(450 * time.Second).UnixMicro()
	if reportAfter != wantRenew {
		t.Fatalf("after send: report_after=%d, want renewAt=%d (must not loop at 0)", reportAfter, wantRenew)
	}

	// A small upward edit well below half-spent headroom (5000/2 = 2500) must clamp report_after
	// to attempted_at+60s rather than resetting it to 0 on every edit.
	if _, err := r.DB.Exec(`UPDATE org_usage SET bytes=100 WHERE org_id='org_a'`); err != nil {
		t.Fatal(err)
	}
	if err := r.DB.QueryRow(`SELECT report_after FROM org_usage WHERE org_id='org_a'`).Scan(&reportAfter); err != nil {
		t.Fatal(err)
	}
	wantRetry := start.Add(60 * time.Second).UnixMicro()
	if reportAfter != wantRetry {
		t.Fatalf("after small upward edit: report_after=%d, want retryAt=%d", reportAfter, wantRetry)
	}
	// Another small upward edit keeps report_after at retryAt (still > now).
	if _, err := r.DB.Exec(`UPDATE org_usage SET bytes=200 WHERE org_id='org_a'`); err != nil {
		t.Fatal(err)
	}
	if err := r.DB.QueryRow(`SELECT report_after FROM org_usage WHERE org_id='org_a'`).Scan(&reportAfter); err != nil {
		t.Fatal(err)
	}
	if reportAfter != wantRetry {
		t.Fatalf("after second small edit: report_after=%d, want retryAt=%d", reportAfter, wantRetry)
	}

	// A downward edit immediately resets report_after to 0 so freed headroom reports right away.
	if _, err := r.DB.Exec(`UPDATE org_usage SET bytes=150 WHERE org_id='org_a'`); err != nil {
		t.Fatal(err)
	}
	if err := r.DB.QueryRow(`SELECT report_after FROM org_usage WHERE org_id='org_a'`).Scan(&reportAfter); err != nil {
		t.Fatal(err)
	}
	if reportAfter != 0 {
		t.Fatalf("after downward edit: report_after=%d, want 0", reportAfter)
	}
}
