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
// A multi-tenant server keeps the row of a session that ran out as long, or it couldn't note a later end.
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
// never for an expiry or a stopped organization. One that ran out counts too. A single-tenant server records nothing. Only hashes are kept, so
// a record names no person and no row of theirs.
func NoteEndedSessionsTx(tx *sql.Tx, where string, args ...any) error {
	rows, err := tx.Query(`SELECT token_hash,id FROM sessions WHERE revoked_at='' AND `+multiTenant+` AND (`+where+`)`, args...)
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

// Garbage collection, with a day ago, now and EndedSessionsKept ago, and with the last alone.
const (
	deleteOldSessions      = `DELETE FROM sessions WHERE (revoked_at!='' AND revoked_at<?) OR (hard_expires_at<? AND (hard_expires_at<? OR NOT ` + multiTenant + `))`
	deleteOldEndedSessions = `DELETE FROM ended_sessions WHERE ended_at<?`
)
