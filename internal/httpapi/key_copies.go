package httpapi

import (
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// deviceSet selects device IDs in SQL: q is a subquery or placeholder list, args its arguments.
type deviceSet struct {
	q    string
	args []any
}

func oneDevice(id string) deviceSet { return deviceSet{`?`, []any{id}} }

// pairedDevices are a user's devices other than the identity's.
func pairedDevices(userID string) deviceSet {
	return deviceSet{`SELECT id FROM devices WHERE user_id=? AND platform<>'identity'`, []any{userID}}
}

// allDevices are a user's devices, the identity's included.
func allDevices(userID string) deviceSet {
	return deviceSet{`SELECT id FROM devices WHERE user_id=?`, []any{userID}}
}

// otherCopySQL is whether the key_envelopes row in scope has a twin (same container and generation)
// that someone can open now: on a device not revoked, of an active account that is a current,
// approved member of the container (or its owner, should the owner have no membership row), and
// still signed in: a native device within its limits (auth.nativeDeviceState), one paired from a
// single sign-on session while that session lives. In doubt a copy does not count, which only keeps
// more. ponytail: a native device from before the 14 d idle limit counts by its stored, longer one.
const otherCopySQL = `EXISTS (SELECT 1 FROM key_envelopes o JOIN devices d ON d.id=o.device_id AND d.revoked_at='' JOIN users u ON u.id=d.user_id AND u.status='active' JOIN containers c ON c.id=o.container_id LEFT JOIN memberships m ON m.container_id=o.container_id AND m.user_id=d.user_id WHERE o.container_id=key_envelopes.container_id AND o.key_generation=key_envelopes.key_generation AND ((m.revoked_at='' AND m.approved=1) OR (m.id IS NULL AND c.owner_user_id=d.user_id)) AND (d.sso_issuer='' OR (d.expires_at>? AND d.hard_expires_at>?)) AND (d.sso_session_id='' OR EXISTS (SELECT 1 FROM sessions s WHERE s.id=d.sso_session_id AND s.user_id=d.user_id AND s.revoked_at='' AND s.expires_at>? AND s.hard_expires_at>?)) AND o.device_id NOT IN (`

// deleteEnvelopesKeepingLastTx deletes the key envelopes of the devices in deleting, except the
// last copy of a notebook key: an envelope whose container and key generation keep no other
// envelope that a member can open now (otherCopySQL) outside going (the devices this change takes
// away, deleting and any it removes next). Those rows stay, so no change of access ever destroys the only copy of a key;
// only erasing the account, or a rotation that replaces the key, removes it. Call it after the
// change has revoked the devices it takes away. It returns how many notebooks kept a copy: some
// content of each (that key generation's) can only be opened with the kept key, while a newer
// generation may still open on another device.
func deleteEnvelopesKeepingLastTx(tx *sql.Tx, deleting, going deviceSet) (int, error) {
	return deleteRowsKeepingLastTx(tx, `device_id IN (`+deleting.q+`)`, deleting.args, going)
}

// deleteDeselectedKeepingLastTx is deleteEnvelopesKeepingLastTx for the notebooks a device has just
// deselected (device_containers). A kept copy stays out of that device's reach until its owner
// selects the notebook again.
func deleteDeselectedKeepingLastTx(tx *sql.Tx, device string) (int, error) {
	return deleteRowsKeepingLastTx(tx, `device_id=? AND NOT EXISTS (SELECT 1 FROM device_containers dc WHERE dc.device_id=key_envelopes.device_id AND dc.container_id=key_envelopes.container_id)`, []any{device}, oneDevice(device))
}

// deleteRowsKeepingLastTx is deleteEnvelopesKeepingLastTx for the key_envelopes rows that match where.
func deleteRowsKeepingLastTx(tx *sql.Tx, where string, whereArgs []any, going deviceSet) (int, error) {
	other := otherCopySQL + going.q + `))`
	now := time.Now().UTC().Format(time.RFC3339)
	args := slices.Concat(whereArgs, []any{now, now, now, now}, going.args)
	var kept int
	if err := tx.QueryRow(`SELECT COUNT(DISTINCT container_id) FROM key_envelopes WHERE `+where+` AND NOT `+other, args...).Scan(&kept); err != nil {
		return 0, err
	}
	_, err := tx.Exec(`DELETE FROM key_envelopes WHERE `+where+` AND `+other, args...)
	return kept, err
}

// sayKeptKeys adds to a 204 how many notebooks kept a copy (above). The change itself was made, and
// installed clients expect the 204 with no body.
func sayKeptKeys(w http.ResponseWriter, kept int) {
	if kept > 0 {
		w.Header().Set("X-Kynotes-Kept-Keys", strconv.Itoa(kept))
	}
}
