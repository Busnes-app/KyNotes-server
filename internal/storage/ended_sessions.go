package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"slices"
	"strings"
	"time"
)

// EndedSessionsKept is how long a browser that was closed is still told that its session was ended on purpose.
// A multi-tenant server keeps the row of a session that ran out or was revoked as long, or it couldn't note a later
// end: after a restore, which revokes every session, somebody's erasure is replayed.
const EndedSessionsKept = 30 * 24 * time.Hour

// SessionMark names a session to its own web page without being a credential or needing a secret:
// SHA-256 over a fixed prefix and the session row's random ID (never the token). It is the same for
// the session's whole life (renewal keeps the row), differs for every sign-in, survives a change
// of the pairing secret, and cannot be turned back into anything that signs in. Never logged.
func SessionMark(sessionID string) string {
	sum := sha256.Sum256([]byte("kynotes/session-mark/v1\x00" + sessionID))
	return hex.EncodeToString(sum[:16])
}

// NoteEndedSessionsTx records the browser sessions where names as ended on purpose: signed out by KyIdentity, or
// their person disabled, removed or erased. Call it before the statement that ends them, in its transaction, and
// never for an expiry, a restore or a stopped organization. One that ran out or was revoked before counts too: its
// browser may still hold the key. A single-tenant server records nothing. Only hashes are kept, so a record names no
// person and no row of theirs.
func NoteEndedSessionsTx(tx *sql.Tx, where string, args ...any) error {
	rows, err := tx.Query(`SELECT token_hash,id FROM sessions WHERE `+multiTenant+` AND (`+where+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	now := time.Now().UTC().Format(time.RFC3339)
	var ended []any
	for rows.Next() {
		var hash, id string
		if err := rows.Scan(&hash, &id); err != nil {
			return err
		}
		ended = append(ended, hash, SessionMark(id), now)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for batch := range slices.Chunk(ended, 3*500) {
		if _, err := tx.Exec(`INSERT INTO ended_sessions(token_hash,mark,ended_at) VALUES`+strings.Repeat(`,(?,?,?)`, len(batch)/3)[1:]+` ON CONFLICT(token_hash) DO NOTHING`, batch...); err != nil {
			return err
		}
	}
	return nil
}

// LiveSessionsTx counts the sessions where names that still give access, for an audit record of ending them: the
// rows of those that ran out stay for a while and are nobody's sign-in.
func LiveSessionsTx(tx *sql.Tx, where string, args ...any) (n int64, err error) {
	now := time.Now().UTC().Format(time.RFC3339)
	err = tx.QueryRow(`SELECT count(*) FROM sessions WHERE revoked_at='' AND expires_at>? AND hard_expires_at>? AND (`+where+`)`, append([]any{now, now}, args...)...).Scan(&n)
	return n, err
}

const multiTenant = `EXISTS(SELECT 1 FROM server_settings WHERE key='tenancy_mode' AND value='multi')`

// endedSessionsBatch bounds the rows one of deleteOldSessions' statements removes: a day of an install's sign-ins in
// one would run into the statement limit, on every pass again.
const endedSessionsBatch = 500

// deleteOldSessions removes the sessions nothing asks about any more, and what NoteEndedSessionsTx wrote longer than
// EndedSessionsKept ago. A single-tenant server notes nothing, so there a session goes once it ran out, and a day
// after it was revoked. exec runs one statement; each is complete in itself.
func deleteOldSessions(now time.Time, exec func(q string, args ...any) (sql.Result, error)) error {
	at := func(ago time.Duration) string { return now.Add(-ago).UTC().Format(time.RFC3339) }
	for _, old := range []struct {
		q    string
		args []any
	}{
		{`DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE hard_expires_at<CASE WHEN ` + multiTenant + ` THEN ? ELSE ? END LIMIT ?)`, []any{at(EndedSessionsKept), at(0), endedSessionsBatch}},
		{`DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE revoked_at!='' AND revoked_at<? AND NOT ` + multiTenant + ` LIMIT ?)`, []any{at(24 * time.Hour), endedSessionsBatch}},
		{`DELETE FROM ended_sessions WHERE token_hash IN (SELECT token_hash FROM ended_sessions WHERE ended_at<? LIMIT ?)`, []any{at(EndedSessionsKept), endedSessionsBatch}},
	} {
		for {
			res, err := exec(old.q, old.args...)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n < endedSessionsBatch {
				break
			}
		}
	}
	return nil
}
