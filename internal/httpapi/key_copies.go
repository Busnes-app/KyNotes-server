package httpapi

import (
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/storage"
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
// that someone can fetch and open now: on a device not revoked, of an active account that is a
// current, approved member of the container, and
//   - an identity: while a copy of its private key can be recovered (under the password, the recovery
//     code or the suite keyring). A browser may still hold the key of one without; the server can't know.
//   - any other device: while it has selected the container, without which the server hands it no key.
//   - a native device: within its stored limits, signed in within auth.NativeDeviceHard and used within
//     auth.NativeDeviceIdle. Limits stored before those were shortened end later than a sign-in now
//     could; auth cuts them at the device's next use (effectiveNativeLimits), until then it does not count.
//   - a device paired from a single sign-on session: while that session lives.
//
// In doubt a copy does not count, which only keeps more.
const otherCopySQL = `EXISTS (SELECT 1 FROM key_envelopes o JOIN devices d ON d.id=o.device_id AND d.revoked_at='' JOIN users u ON u.id=d.user_id AND u.status='active' JOIN memberships m ON m.container_id=o.container_id AND m.user_id=d.user_id AND m.revoked_at='' AND m.approved=1 WHERE o.container_id=key_envelopes.container_id AND o.key_generation=key_envelopes.key_generation AND (d.platform<>'identity' OR EXISTS (SELECT 1 FROM user_identities i WHERE i.device_id=d.id AND (length(i.wrapped_private_key)>0 OR (i.recovery_id<>'' AND length(i.recovery_wrapped_key)>0)))) AND (d.platform='identity' OR EXISTS (SELECT 1 FROM device_containers dc WHERE dc.device_id=d.id AND dc.container_id=o.container_id)) AND (d.sso_issuer='' OR (d.expires_at>? AND d.hard_expires_at>? AND d.hard_expires_at<=? AND d.sso_issued_at>? AND d.last_seen_at>?)) AND (d.sso_session_id='' OR EXISTS (SELECT 1 FROM sessions s WHERE s.id=d.sso_session_id AND s.user_id=d.user_id AND s.revoked_at='' AND s.expires_at>? AND s.hard_expires_at>?`

// otherCopyMultiSQL adds what a multi-tenant server demands of that session, more strictly than
// auth.sessionBounds, so it only ever counts fewer: begun within the 24 h hard limit, not export-only,
// and stored with today's limits (an older one ends later than 24 h from now). A paired device that
// is not native counts only with such a session (auth.lookupDevice); an identity needs none.
const otherCopyMultiSQL = ` AND s.created_at>? AND s.export_only=0 AND s.hard_expires_at<=?)) AND (d.platform='identity' OR d.sso_issuer<>'' OR d.sso_session_id<>''`

// otherCopy is the condition for tx's tenancy mode and its arguments, leaving out the devices in going.
func otherCopy(tx *sql.Tx, going deviceSet) (string, []any, error) {
	recorded, err := storage.TenancyOf(tx)
	if err != nil {
		return "", nil, err
	}
	at := time.Now().UTC()
	now := at.Format(time.RFC3339)
	q, args := otherCopySQL, []any{now, now, at.Add(auth.NativeDeviceHard).Format(time.RFC3339), at.Add(-auth.NativeDeviceHard).Unix(), at.Add(-auth.NativeDeviceIdle).Format(time.RFC3339), now, now}
	if hostedClient(recorded) {
		q += otherCopyMultiSQL
		args = append(args, at.Add(-auth.MultiSessionHard).Format(time.RFC3339), at.Add(auth.MultiSessionHard).Format(time.RFC3339))
	} else {
		q += `)`
	}
	return q + `) AND o.device_id NOT IN (` + going.q + `))`, append(args, going.args...), nil
}

// deleteEnvelopesKeepingLastTx deletes the key envelopes of the devices in deleting, except the
// last copy of a notebook key: an envelope whose container and key generation keep no other
// envelope that a member can open now (otherCopySQL) outside going (the devices this change takes
// away, deleting and any it removes next). Those rows stay, so none of these changes destroys the
// only copy of a key. Call it after the change has revoked the devices, and removed the wrapped
// identity keys, that it takes away. It returns how many notebooks kept a copy, also ones without
// content: what was written under that key generation can only be opened with the kept key, while a
// newer generation may still open on another device.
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
	other, otherArgs, err := otherCopy(tx, going)
	if err != nil {
		return 0, err
	}
	args := slices.Concat(whereArgs, otherArgs)
	var kept int
	if err := tx.QueryRow(`SELECT COUNT(DISTINCT container_id) FROM key_envelopes WHERE `+where+` AND NOT `+other, args...).Scan(&kept); err != nil {
		return 0, err
	}
	_, err = tx.Exec(`DELETE FROM key_envelopes WHERE `+where+` AND `+other, args...)
	return kept, err
}

// sayKeptKeys adds to a 204 how many notebooks kept a copy (above). The change itself was made, and
// installed clients expect the 204 with no body.
func sayKeptKeys(w http.ResponseWriter, kept int) {
	if kept > 0 {
		w.Header().Set("X-Kynotes-Kept-Keys", strconv.Itoa(kept))
	}
}
