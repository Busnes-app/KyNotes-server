package storage

import (
	"testing"
	"time"
)

// Migration 0045 on PostgreSQL gives the browser push subscriptions that exist 30 days. One that an old
// server adds afterwards, which should have been stopped before, names no sign-in and has ended already.
func TestPostgresPushOfAnOlderReplicaHasEnded(t *testing.T) {
	db := requirePostgres(t).DB()
	migration, err := postgresFS.ReadFile("postgres/0045_push_sign_in.sql")
	if err != nil {
		t.Fatal(err)
	}
	const add = `INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at) VALUES`
	for _, q := range []string{
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_a','a','h','s',100000,'now','now')`,
		`ALTER TABLE web_push_subscriptions DROP COLUMN session_id,DROP COLUMN sso_issuer,DROP COLUMN sso_client_id,DROP COLUMN sso_subject,DROP COLUMN sso_sid,DROP COLUMN sso_issued_at,DROP COLUMN ends_at`,
		add + `('wps_before','usr_a','before','t')`,
		string(migration),
		add + `('wps_after','usr_a','after','t')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[string]time.Duration{"wps_before": 30 * 24 * time.Hour, "wps_after": 0} {
		var at string
		if err := db.QueryRow(`SELECT ends_at FROM web_push_subscriptions WHERE id=?`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		ends, err := time.Parse(time.RFC3339, at)
		if left := time.Until(ends); err != nil || want == 0 && left > 0 || want > 0 && (left < want-time.Hour || left > want+time.Hour) {
			t.Errorf("%s ends at %q (%v), want in %s", id, at, err, want)
		}
	}
}
