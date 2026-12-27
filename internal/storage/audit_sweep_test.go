package storage

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

func TestSweepAuditDeletesByAgeAndKeepsTheNewestBackupRun(t *testing.T) {
	st := openContract(t)
	db, ctx := st.DB(), context.Background()
	now := time.Now().UTC()
	add := func(event, object string, age time.Duration) {
		t.Helper()
		if err := RecordAuditOutcome(db, "system", event, "", object, "success", "", ""); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE audit_events SET at=? WHERE object_id=?`, now.Add(-age).Format(time.RFC3339), object); err != nil {
			t.Fatal(err)
		}
	}
	add("admin.backup_run", "older-run", 72*time.Hour)
	add("admin.backup_run", "newest-run", 48*time.Hour)
	add("auth.login", "old", 25*time.Hour)
	add("auth.login", "recent", 23*time.Hour)
	// Written before at existed.
	add("auth.login", "early-old", 25*time.Hour)
	add("auth.login", "early-recent", 23*time.Hour)
	if _, err := db.Exec(`UPDATE audit_events SET created_at=at,at='' WHERE object_id IN ('early-old','early-recent')`); err != nil {
		t.Fatal(err)
	}
	// More than one call may delete.
	const extra = auditSweepBatch * auditSweepBatches
	if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
 INSERT INTO audit_events(id,user_id,event,object_id,created_at,at,org_id) SELECT 'bulk'||i,'','auth.login','bulk',a.at,a.at,a.org_id FROM n,audit_events a WHERE a.object_id='old'`, extra); err != nil {
		t.Fatal(err)
	}
	total := func() (n int) {
		t.Helper()
		if err := db.QueryRow(`SELECT count(*) FROM audit_events WHERE object_id IN ('older-run','newest-run','old','recent','early-old','early-recent','bulk')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := total(); got != extra+6 {
		t.Fatalf("rows=%d", got)
	}
	more, err := SweepAudit(ctx, db, now.Add(-24*time.Hour))
	if err != nil || !more || total() < 3 {
		t.Fatalf("first call: more=%v left=%d err=%v, want a bounded part", more, total(), err)
	}
	for i := 0; more; i++ {
		if i == 100 {
			t.Fatal("the sweep never finishes")
		}
		if more, err = SweepAudit(ctx, db, now.Add(-24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	kept, want := "", "early-recent,newest-run,recent"
	if IsPostgres(db) {
		want = "early-recent,recent" // nothing shows a backup run there
	}
	if err := db.QueryRow(`SELECT string_agg(object_id,',' ORDER BY object_id) FROM audit_events WHERE object_id IN ('older-run','newest-run','old','recent','early-old','early-recent','bulk')`).Scan(&kept); err != nil || kept != want {
		t.Fatalf("kept %q %v", kept, err)
	}
	// Without the index every call reads the whole table where no backup run is recorded.
	if !IsPostgres(db) {
		var id, parent, unused int
		var plan string
		if err := db.QueryRow(`EXPLAIN QUERY PLAN `+newestBackupRun).Scan(&id, &parent, &unused, &plan); err != nil || !strings.Contains(plan, "idx_audit_backup_run") {
			t.Fatalf("plan %q %v", plan, err)
		}
	}
}

func TestSweepAuditTakesFinishedCleanupSlots(t *testing.T) {
	SkipOnPostgres(t, "cleanup slots exist only on SQLite")
	st := openContract(t)
	ctx, now := context.Background(), time.Now().UTC()
	fill := map[string]time.Duration{"cmt_00000000000000000000000001": 25 * time.Hour, "cmt_00000000000000000000000002": 23 * time.Hour, "cmt_00000000000000000000000003": 0}
	for source, age := range fill {
		if err := st.WithTx(ctx, func(tx *sql.Tx) error {
			if err := ReserveCleanupAuditTx(tx, "comment", source, "cnt_00000000000000000000000000"); err != nil || age == 0 {
				return err // the third stays pending: its comment is live
			}
			return FillCleanupAuditTx(tx, "comment", source, "usr_00000000000000000000000000", "req", now.Add(-age).Format(time.RFC3339))
		}); err != nil {
			t.Fatal(err)
		}
	}
	if more, err := SweepAudit(ctx, st.DB(), now.Add(-24*time.Hour)); err != nil || more {
		t.Fatal(more, err)
	}
	var left string
	if err := st.DB().QueryRow(`SELECT group_concat(substr(source_id,-1),'' ORDER BY source_id) FROM cleanup_audit_slots`).Scan(&left); err != nil || left != "23" {
		t.Fatalf("left %q %v", left, err)
	}
}
