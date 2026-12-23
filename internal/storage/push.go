package storage

import "database/sql"

// EndPushTx deletes the account's browser push subscriptions, except those of the sign-in keep (its
// session ID; "" for none). Whatever ends an account's sign-ins calls it: a subscription outlives its
// session, which expires sooner, so ending the sessions alone would leave it.
func EndPushTx(tx *sql.Tx, user, keep string) error {
	_, err := tx.Exec(`DELETE FROM web_push_subscriptions WHERE user_id=? AND (session_id='' OR session_id<>?)`, user, keep)
	return err
}
