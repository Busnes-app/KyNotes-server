package storage

import (
	"context"
	"testing"
	"time"
)

// Migration 0052 takes the newest three resets of each user from the audit records, and nothing else.
func TestKeyResetsAreFilledFromTheAuditRecords(t *testing.T) {
	s := openContract(t)
	db := s.DB()
	for _, id := range []string{"usr_many", "usr_one", "usr_none", "usr_erased"} {
		if _, err := db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,'h','s',1,'now','now')`, id, id); err != nil {
			t.Fatal(err)
		}
	}
	for i, r := range []struct{ user, event, outcome, reason, at string }{
		{"usr_many", "identity.create", "success", "wrap=none,proof=password,reset", "2026-01-04T00:00:00Z"},
		{"usr_many", "identity.create", "success", "wrap=none,proof=password,reset", "2026-01-01T00:00:00Z"},
		{"usr_many", "identity.create", "success", "wrap=none,proof=password,reset,sessions_revoked=1", "2026-01-03T00:00:00Z"},
		{"usr_many", "identity.create", "success", "wrap=none,proof=password,reset", "2026-01-02T00:00:00Z"},
		{"usr_one", "identity.create", "success", "wrap=none,proof=password,reset", "2026-02-01T00:00:00Z"},
		{"usr_one", "identity.create", "denied", "wrap=none,proof=password,reset", "2026-02-02T00:00:00Z"},
		{"usr_erased", "identity.create", "success", "wrap=none,proof=password,reset", "2026-02-01T00:00:00Z"},
		{"usr_none", "identity.create", "success", "wrap=none,proof=password", "2026-03-01T00:00:00Z"},
		{"usr_none", "identity.reset", "success", "sessions_revoked=1,reset", "2026-03-01T00:00:00Z"},
	} {
		if _, err := db.Exec(`INSERT INTO audit_events(id,user_id,actor_user_id,event,outcome,reason_code,created_at,at,org_id) VALUES(?,?,?,?,?,?,?,?,?)`, "aud_"+string(rune('a'+i)), r.user, r.user, r.event, r.outcome, r.reason, r.at, r.at, DefaultOrgID); err != nil {
			t.Fatal(err)
		}
	}
	file, err := migrationFS.ReadFile("migrations/0052_key_resets.sql")
	if IsPostgres(db) {
		file, err = postgresFS.ReadFile("postgres/0052_key_resets.sql")
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`UPDATE users SET status='erased' WHERE id='usr_erased'`, `ALTER TABLE users DROP COLUMN key_resets`, string(file)} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for user, want := range map[string]string{
		"usr_many": "2026-01-02T00:00:00Z 2026-01-03T00:00:00Z 2026-01-04T00:00:00Z",
		"usr_one":  "2026-02-01T00:00:00Z",
		"usr_none": "", "usr_erased": "",
	} {
		var got string
		if err := db.QueryRow(`SELECT key_resets FROM users WHERE id=?`, user).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %q, want %q (%v)", user, got, want, err)
		}
	}
}

// The audit records are read while another connection holds the writer gate, and the migration uses that result.
func TestKeyResetsAreReadWithoutTheWriterGate(t *testing.T) {
	if !OnPostgresTest() {
		t.Skip("PostgreSQL only: SQLite migrates before it serves")
	}
	db := openContract(t).DB()
	for _, q := range []string{
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_a','a','h','s',1,'now','now')`,
		`INSERT INTO audit_events(id,user_id,actor_user_id,event,outcome,reason_code,created_at,at,org_id) VALUES('aud_a','usr_a','usr_a','identity.create','success','wrap=none,reset','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','` + DefaultOrgID + `')`,
		`ALTER TABLE users DROP COLUMN key_resets`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	if err = readKeyResets(ctx, conn); err != nil {
		t.Fatalf("waited for the writer gate: %v", err)
	}
	if err = gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	file, err := postgresFS.ReadFile("postgres/0052_key_resets.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.ExecContext(ctx, string(file)); err != nil {
		t.Fatal(err)
	}
	var got string
	if err = db.QueryRow(`SELECT key_resets FROM users WHERE id='usr_a'`).Scan(&got); err != nil || got != "2026-01-01T00:00:00Z" {
		t.Fatalf("%q (%v)", got, err)
	}
}
