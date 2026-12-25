package storage

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"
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
		if noted, right := note(); noted != n+1 || right != 1 { // also the one that was over before
			t.Errorf("%d noted, want %d; the named one: %d", noted, n+1, right)
		}
	}
}

// Many old rows go in small deletes, so none of them runs into the statement limit, and what is still needed stays.
func TestOldSessionsGoInBatches(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339) }
	const day, n = 24 * time.Hour, 2*endedSessionsBatch + 1
	for _, c := range []struct {
		mode     string
		sessions string // left, by what they are
	}{
		{"multi", "live,over,over-revoked,revoked"},
		{"single", "live"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			s := openFresh(t)
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := s.DB().Exec(q, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`UPDATE server_settings SET value=? WHERE key='tenancy_mode'`, c.mode)
			exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES('usr_a','a','h','s',1,'t','t')`)
			var sessions, ended strings.Builder
			session := func(id, hard, revoked string) {
				fmt.Fprintf(&sessions, `,('%s','usr_a','hash-%s','c','t','%s','%s','%s')`, id, id, hard, hard, revoked)
			}
			for i := range n {
				revoked := ""
				if i%2 == 0 {
					revoked = at(31 * day)
				}
				session(fmt.Sprintf("old-%d", i), at(31*day), revoked)
				fmt.Fprintf(&ended, `,('old-%d','m','%s')`, i, at(31*day))
			}
			session("live", at(-day), "")
			session("over", at(3*day), "")
			session("over-revoked", at(3*day), at(3*day))
			session("revoked", at(-day), at(3*day))
			exec(`INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,revoked_at) VALUES` + sessions.String()[1:])
			exec(`INSERT INTO ended_sessions(token_hash,mark,ended_at) VALUES` + ended.String()[1:] + `,('new','m','` + at(29*day) + `')`)
			most := int64(0)
			err := deleteOldSessions(now, func(q string, args ...any) (sql.Result, error) {
				res, err := s.DB().Exec(q, args...)
				if err == nil {
					gone, _ := res.RowsAffected()
					most = max(most, gone)
				}
				return res, err
			})
			if err != nil {
				t.Fatal(err)
			}
			if most != endedSessionsBatch {
				t.Errorf("one delete took %d rows, want %d", most, endedSessionsBatch)
			}
			rows, err := s.DB().Query(`SELECT id FROM sessions ORDER BY id`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var left []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				left = append(left, id)
			}
			if got := strings.Join(left, ","); got != c.sessions {
				t.Errorf("sessions left: %.200s, want %s", got, c.sessions)
			}
			var kept int
			if err := s.DB().QueryRow(`SELECT count(*) FROM ended_sessions`).Scan(&kept); err != nil || kept != 1 {
				t.Errorf("%d ended sessions left, want 1 (%v)", kept, err)
			}
		})
	}
}
