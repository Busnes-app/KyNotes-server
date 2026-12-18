package storage

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestScaleMigrationIndexesExist(t *testing.T) {
	s := openFresh(t)
	want := []string{
		"idx_comments_container_seq",
		"idx_conflicts_container_seq",
		"idx_upload_sessions_container_status",
		"idx_object_versions_org_digest",
		"idx_containers_org",
	}
	for _, name := range want {
		var count int
		var err error
		if IsPostgres(s.DB()) {
			err = s.DB().QueryRow(`SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND indexname=?`, name).Scan(&count)
		} else {
			err = s.DB().QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&count)
		}
		if err != nil || count != 1 {
			t.Fatalf("expected index %s to exist (count=%d, err=%v)", name, count, err)
		}
	}
}

func TestReplicaTenancyIsCached(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		st.Close()
		t.Fatal(err)
	}
	st.Close()

	// Create a fresh empty schema for OpenPostgresReplica.
	base, err := OpenPostgres(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	fresh := schema + "_cache"
	if _, err := base.DB().Exec(`DROP SCHEMA IF EXISTS "` + fresh + `" CASCADE; CREATE SCHEMA "` + fresh + `"`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = base.DB().Exec(`DROP SCHEMA IF EXISTS "` + fresh + `" CASCADE`) })

	u, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", fresh)
	u.RawQuery = q.Encode()

	want := Tenancy{Mode: "multi", StaffOrg: "org_staff_cache", Region: "eu"}
	replica, err := OpenPostgresReplica(t.Context(), u.String(), want, []string{"eu"})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()

	// Even with an already-canceled context, cached tenancy lookups succeed without hitting the DB.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := TenancyOfContext(canceled, replica.DB())
	if err != nil || got != want {
		t.Fatalf("TenancyOfContext cached = %+v (%v), want %+v", got, err, want)
	}
	got, err = TenancyOf(replica.DB())
	if err != nil || got != want {
		t.Fatalf("TenancyOf cached = %+v (%v), want %+v", got, err, want)
	}
	shared, err := SharedMode(replica.DB())
	if err != nil || !shared {
		t.Fatalf("SharedMode cached = %v (%v), want true", shared, err)
	}
}

func TestSweepSharedStateIgnoresGlobalWriterGate(t *testing.T) {
	a, b := sharedReplicas(t)
	if _, err := a.Exec(`INSERT INTO replica_logins(state_hash,payload,expires_at) VALUES(?,X'01',1)`, StateHash("expired-state")); err != nil {
		t.Fatal(err)
	}
	tx, err := a.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := SweepSharedState(ctx, b); err != nil {
		t.Fatalf("SweepSharedState blocked on global writer gate: %v", err)
	}
	var left int
	if err := b.QueryRowContext(ctx, `SELECT count(*) FROM replica_logins WHERE state_hash=?`, StateHash("expired-state")).Scan(&left); err != nil || left != 0 {
		t.Fatalf("expired login not swept: left=%d err=%v", left, err)
	}
}

func TestRunObjectMaintenanceExpiryIgnoresGlobalWriterGate(t *testing.T) {
	a, b := sharedReplicas(t)
	if _, err := a.Exec(`INSERT INTO idempotency_keys(key,response_id,status_code,created_at,object_version) VALUES('old-key','obj_1',200,'2000-01-01T00:00:00Z',1)`); err != nil {
		t.Fatal(err)
	}
	tx, err := a.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := RunObjectMaintenance(ctx, b, nil, time.Now().UTC()); err != nil {
		t.Fatalf("RunObjectMaintenance blocked on global writer gate: %v", err)
	}
	var left int
	if err := b.QueryRowContext(ctx, `SELECT count(*) FROM idempotency_keys WHERE key='old-key'`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("expired idempotency key not swept: left=%d err=%v", left, err)
	}
}
