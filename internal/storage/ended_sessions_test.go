package storage

import (
	"fmt"
	"strings"
	"testing"
)

// An organization's sessions are many: every one is recorded, over several batches, and noting them twice is harmless.
func TestEverySessionThatEndsIsNoted(t *testing.T) {
	s := openFresh(t)
	const n = 1001
	q := []string{
		`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_a','a','h','s',1,'t','t')`,
	}
	var rows strings.Builder
	for i := range n + 1 {
		fmt.Fprintf(&rows, `,('ses_%d','usr_a','hash-%d','c','t','2099','2099','%s')`, i, i, map[bool]string{true: "t"}[i == n])
	}
	q = append(q, `INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,revoked_at) VALUES`+rows.String()[1:])
	for _, q := range q {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	note := func() (noted, right int) {
		t.Helper()
		tx, err := s.DB().Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := NoteEndedSessionsTx(tx, `user_id=?`, "usr_a"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := s.DB().QueryRow(`SELECT count(*) FROM ended_sessions`).Scan(&noted); err != nil {
			t.Fatal(err)
		}
		if err := s.DB().QueryRow(`SELECT count(*) FROM ended_sessions WHERE token_hash='hash-7' AND mark=?`, SessionMark("ses_7")).Scan(&right); err != nil {
			t.Fatal(err)
		}
		return noted, right
	}
	if noted, _ := note(); noted != 0 {
		t.Errorf("a single-tenant server noted %d", noted)
	}
	if _, err := s.DB().Exec(`UPDATE server_settings SET value='multi' WHERE key='tenancy_mode'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if noted, right := note(); noted != n || right != 1 { // not the one that was over before
			t.Errorf("%d noted, want %d; the named one: %d", noted, n, right)
		}
	}
}
