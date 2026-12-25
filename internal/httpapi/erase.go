package httpapi

import (
	"database/sql"
	"errors"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// shownNameSQL is the name people see for the account u. A deleted person's row has
// storage.RemovedPrefix and its ID as its username, so that their name is free (syncSingleUser,
// eraseMemberTx); one erased by an earlier version has the bare ID.
const shownNameSQL = `CASE WHEN u.username IN ('removed:'||u.id,u.id) THEN 'Former member' ELSE u.username END`

// shownOrderSQL sorts a list by that name.
const shownOrderSQL = `lower(` + shownNameSQL + `),u.id`

// eraseMemberTx is steps 1 to 3 of a member's Delete everything (tenancy spec, Lifecycle, "A
// member erases"), in the user.erased event's transaction, after deactivation ended its access:
// the account is marked erased, its share links expire, its pending invitations (sent or received) go, every notebook it
// owns that still has another approved member passes to the successor of open question 4 (a),
// and it leaves every other notebook through removeMemberTx, so the keys it held open nothing new.
// The notebooks it still owns alone, its comments and the account itself are deleted later, in
// batches (storage.EraseMembers).
func eraseMemberTx(tx *sql.Tx, user string) error {
	if _, err := tx.Exec(`UPDATE users SET status='erased',username='removed:'||id WHERE id=?`, user); err != nil {
		return err
	}
	if err := storage.EndPushTx(tx, user, ""); err != nil {
		return err
	}
	if err := endShareLinksTx(tx, user); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM invitations WHERE (inviter_id=? OR invitee_id=?) AND status='pending'`, user, user); err != nil {
		return err
	}
	owned, err := idsOf(tx, `SELECT id FROM containers WHERE owner_user_id=? AND deleted_at=''`, user)
	if err != nil {
		return err
	}
	for _, cid := range owned {
		// The longest-standing approved owner (a notebook inside a team can have the team's already), else admin,
		// else editor, else any approved member. Somebody who can sign in goes first, then somebody who waits for a
		// paused organization; somebody disabled or deleted only if nobody else is left.
		var successor string
		err := tx.QueryRow(`SELECT m.user_id FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.container_id=? AND m.user_id<>? AND m.revoked_at='' AND m.approved=1 ORDER BY CASE u.status WHEN 'active' THEN 0 WHEN '`+storage.AccountPaused+`' THEN 1 ELSE 2 END, CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'editor' THEN 2 ELSE 3 END, m.created_at, m.id LIMIT 1`, cid, user).Scan(&successor)
		if errors.Is(err, sql.ErrNoRows) {
			continue // a notebook it alone holds: deleted with its data
		}
		if err != nil {
			return err
		}
		for _, q := range []string{
			`UPDATE containers SET owner_user_id=?2 WHERE id=?1`,
			`UPDATE memberships SET role='owner' WHERE container_id=?1 AND user_id=?2`,
			`UPDATE memberships SET role='viewer' WHERE container_id=?1 AND user_id=?3`, // no longer an owner, so it can leave
		} {
			if _, err := tx.Exec(q, cid, successor, user); err != nil {
				return err
			}
		}
	}
	member, err := idsOf(tx, `SELECT m.container_id FROM memberships m JOIN containers c ON c.id=m.container_id WHERE m.user_id=? AND m.revoked_at='' AND m.role<>'owner' AND c.team_id=''`, user)
	if err != nil {
		return err
	}
	for _, cid := range member {
		if err := removeMemberTx(tx, cid, user); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

// endShareLinksTx expires the share links of a person who is deleted or erased: nobody is left who could take
// them back. An hour ago is past on every replica's clock.
func endShareLinksTx(tx *sql.Tx, user string) error {
	at := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	_, err := tx.Exec(`UPDATE sealed_share_links SET expires_at=? WHERE owner_user_id=? AND expires_at>?`, at, user, at)
	return err
}

func idsOf(tx *sql.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
