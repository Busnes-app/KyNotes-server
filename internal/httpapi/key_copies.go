package httpapi

import (
	"database/sql"
	"slices"
	"strconv"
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

// deleteEnvelopesKeepingLastTx deletes the key envelopes of the devices in deleting, except the
// last copy of a notebook key: an envelope whose container and key generation keep no other
// envelope on a live device outside going (the devices this change takes away, deleting and any
// it removes next). Those rows stay, so no change of access ever destroys the only copy of a key;
// only erasing the account, or a rotation that replaces the key, removes it. Call it after the
// change has revoked the devices it takes away. It returns how many notebooks kept a copy.
func deleteEnvelopesKeepingLastTx(tx *sql.Tx, deleting, going deviceSet) (int, error) {
	other := `EXISTS (SELECT 1 FROM key_envelopes o JOIN devices d ON d.id=o.device_id WHERE o.container_id=key_envelopes.container_id AND o.key_generation=key_envelopes.key_generation AND d.revoked_at='' AND o.device_id NOT IN (` + going.q + `))`
	args := slices.Concat(deleting.args, going.args)
	var kept int
	if err := tx.QueryRow(`SELECT COUNT(DISTINCT container_id) FROM key_envelopes WHERE device_id IN (`+deleting.q+`) AND NOT `+other, args...).Scan(&kept); err != nil {
		return 0, err
	}
	_, err := tx.Exec(`DELETE FROM key_envelopes WHERE device_id IN (`+deleting.q+`) AND `+other, args...)
	return kept, err
}

// keptKeysNotice is what removing a device answers when it held the only copy of the keys to
// n notebooks: the device is signed out and its copy kept, but no other device can open them.
func keptKeysNotice(n int) string {
	notebooks := "1 notebook"
	if n != 1 {
		notebooks = strconv.Itoa(n) + " notebooks"
	}
	return "Device removed. It held the only copy of the keys to " + notebooks + ". That copy is kept, not deleted, but no other device can open those notebooks now. Before removing a device, open your notebooks on another device or in the web app."
}
