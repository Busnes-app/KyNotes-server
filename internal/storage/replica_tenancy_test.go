package storage

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestReplicaOpenVerifiesImmutableTenancy(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	want := Tenancy{Mode: "multi", StaffOrg: "org_staff", Region: "local"}
	if s, err := OpenPostgresReplica(context.Background(), u.String(), want, []string{"local"}); err == nil {
		s.Close()
		t.Fatal("single database adopted as multi")
	}
	// Simulate the empty just-migrated target, before either mode has claimed it.
	if _, err := st.DB().Exec(`DELETE FROM server_settings WHERE key='tenancy_mode'; DELETE FROM org_usage; DELETE FROM orgs`); err != nil {
		t.Fatal(err)
	}
	replica, err := OpenPostgresReplica(context.Background(), u.String(), want, []string{"local", "eu"})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	got, err := TenancyOf(replica.DB())
	if err != nil || got != want {
		t.Fatalf("binding: %v %v", got, err)
	}
	// A serving replica's statements have a limit, no other store's.
	for s, want := range map[*Store]string{replica: "1min", st: "0"} {
		var limit string
		if err := s.DB().QueryRow(`SELECT current_setting('statement_timeout')`).Scan(&limit); err != nil || limit != want {
			t.Fatalf("statement_timeout %q, want %q: %v", limit, want, err)
		}
	}
	// Cells may be added or reordered; the staff org's recorded cell must stay listed.
	if s, err := OpenPostgresReplica(context.Background(), u.String(), want, []string{"eu", "us-east-2", "local"}); err != nil {
		t.Fatalf("added cell refused: %v", err)
	} else {
		s.Close()
	}
	// A staff org an earlier release's poll turned off serves again after a start; a customer org's
	// switch, and a stop by status, stay.
	if _, err := st.DB().Exec(`UPDATE orgs SET enabled=0,status='suspended'; INSERT INTO orgs(id,status,enabled,home_region) VALUES('org_a','active',0,'local')`); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenPostgresReplica(context.Background(), u.String(), want, []string{"local"}); err != nil {
		t.Fatal(err)
	} else {
		s.Close()
	}
	var orgs string
	if err := st.DB().QueryRow(`SELECT string_agg(id||' '||status||' '||enabled,',' ORDER BY id) FROM orgs`).Scan(&orgs); err != nil || orgs != "org_a active 0,org_staff suspended 1" {
		t.Fatalf("orgs after a start: %q %v", orgs, err)
	}
	for _, changed := range []struct {
		t     Tenancy
		cells []string
	}{{Tenancy{Mode: "multi", StaffOrg: "org_other"}, []string{"local"}}, {want, []string{"eu"}}} {
		if s, err := OpenPostgresReplica(context.Background(), u.String(), changed.t, changed.cells); err == nil {
			s.Close()
			t.Fatal("immutable binding changed")
		}
	}
	if s, err := OpenPostgres(u.String()); err == nil {
		s.Close()
		t.Fatal("single mode opened recorded multi database")
	}
}

func TestReplicaOpenRejectsInvalidBindingBeforeConnecting(t *testing.T) {
	for _, want := range []Tenancy{{"single", "org_staff", "local"}, {"multi", "", "local"}, {"multi", DefaultOrgID, "local"}, {"multi", "org_staff", ""}} {
		cells := []string{want.Region}
		if want.Region == "" {
			cells = nil
		}
		if st, err := OpenPostgresReplica(context.Background(), "not-a-dsn", want, cells); err == nil {
			st.Close()
			t.Fatal("invalid binding accepted")
		}
	}
}

func TestReplicaOpenRefusesMismatchedTargetBeforePendingMigration(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("set KYNOTES_TEST_DATABASE_URL")
	}
	st, err := Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var schema string
	if err := st.DB().QueryRow(`SELECT current_schema()`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	// Leave the existing target behind: 0037+ pending.
	if _, err := st.DB().Exec(`
		DROP FUNCTION dirty_org_usage() CASCADE;
		DROP FUNCTION dirty_org_report() CASCADE;
		DROP FUNCTION dirty_org_status_report() CASCADE;
		ALTER TABLE org_usage DROP COLUMN report_after;
		DROP TABLE sso_key_setup, sso_keyring_bindings, ended_sessions, replica_hash_keys;
		DROP INDEX replica_lockouts_generation, idx_audit_backup_run;
		ALTER TABLE replica_lockouts DROP COLUMN key_day;
		ALTER TABLE users DROP COLUMN key_resets;
		DROP TABLE sso_device_key_setup, sso_device_keyring_bindings, sso_native_flows;
		DROP INDEX devices_sso_scope;
		DROP INDEX IF EXISTS idx_comments_container_seq, idx_conflicts_container_seq, idx_upload_sessions_container_status, idx_object_versions_org_digest, idx_containers_org, idx_sessions_hard_expiry;
		ALTER TABLE devices DROP COLUMN sso_issuer, DROP COLUMN sso_client_id, DROP COLUMN sso_subject, DROP COLUMN sso_sid, DROP COLUMN sso_issued_at, DROP COLUMN expires_at, DROP COLUMN hard_expires_at;
		DELETE FROM schema_migrations WHERE version >= 37;
	`); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("KYNOTES_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()

	assertUntouched := func(label string) {
		t.Helper()
		var ver int
		if err := st.DB().QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&ver); err != nil {
			t.Fatal(err)
		}
		var hasDueIndex bool
		if err := st.DB().QueryRow(`SELECT to_regclass('org_usage_report_due') IS NOT NULL`).Scan(&hasDueIndex); err != nil {
			t.Fatal(err)
		}
		if ver != 36 || hasDueIndex {
			t.Fatalf("%s mutated schema before refusal: version=%d hasDueIndex=%v", label, ver, hasDueIndex)
		}
	}

	want := Tenancy{Mode: "multi", StaffOrg: "org_staff", Region: "local"}
	// Case 1: existing single-mode database with pending migration 0037.
	if s, err := OpenPostgresReplica(context.Background(), u.String(), want, []string{"local"}); err == nil {
		s.Close()
		t.Fatal("single-mode database accepted by replica open")
	}
	assertUntouched("single-mode target")

	// Case 2: existing multi-mode database with a different staff org/region and pending 0036.
	if _, err := st.DB().Exec(`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"staff_org_id": "org_other", "region": "eu"} {
		if _, err := st.DB().Exec(`INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,'') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, k, v); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := OpenPostgresReplica(context.Background(), u.String(), want, []string{"local"}); err == nil {
		s.Close()
		t.Fatal("mismatched multi-mode database accepted by replica open")
	}
	assertUntouched("mismatched multi-mode target")

	// Case 3: matching multi-mode binding succeeds and applies pending migration 0037.
	matched := Tenancy{Mode: "multi", StaffOrg: "org_other", Region: "eu"}
	replica, err := OpenPostgresReplica(context.Background(), u.String(), matched, []string{"eu"})
	if err != nil {
		t.Fatalf("matching multi-mode target refused: %v", err)
	}
	defer replica.Close()
	var ver int
	if err := replica.DB().QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&ver); err != nil || ver < 37 {
		t.Fatalf("matching target did not migrate: ver=%d err=%v", ver, err)
	}
}
