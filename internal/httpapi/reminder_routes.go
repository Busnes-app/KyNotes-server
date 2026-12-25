package httpapi

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

// Reminder push (opt-in, IMPLEMENTATION_PLAN.md "Reminder push extension"): the server learns that an
// account has a reminder at a UTC minute under an opaque id, and where to send an empty push.
// Reminders are not audited (volume); subscription changes are, naming only the push service host.
const (
	maxReminders     = 500
	maxSubscriptions = 10
	reminderHorizon  = 400 * 24 * time.Hour
	// reminderGrace admits a reminder that just passed (clock skew); it fires at the next tick.
	reminderGrace = time.Hour
	// pushLifetime ends a subscription this long after the sign-in it belongs to.
	pushLifetime = 30 * 24 * time.Hour
)

var errTooMany = errors.New("too many")

// errOtherSubscription refuses an endpoint another account registered, by a browser that can't show the
// same keys. The page then makes itself a new subscription.
var errOtherSubscription = errors.New("another account's subscription")

// reminderHandler: an everyday session, CSRF on mutations, no-store.
func reminderHandler(db *sql.DB, h func(w http.ResponseWriter, r *http.Request, s auth.Session)) http.Handler {
	return auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		h(w, r, s)
	}))
}

// writeTx runs fn in one transaction and answers its error.
func writeTx(w http.ResponseWriter, r *http.Request, db *sql.DB, org, event string, fn func(tx *sql.Tx) error) bool {
	tx, err := db.BeginTx(storage.OrgWrite(r.Context(), org), nil)
	if err == nil {
		if err = fn(tx); err == nil {
			err = tx.Commit()
		} else {
			_ = tx.Rollback()
		}
	}
	switch {
	case err == nil:
		return true
	case errors.Is(err, sql.ErrNoRows):
		WriteError(w, r, 404, "not_found", "not found")
	case errors.Is(err, auth.ErrSessionInvalid):
		auth.WriteAuthError(w, "unauthenticated", "authentication required")
	case errors.Is(err, errTooMany):
		WriteError(w, r, 409, "already_exists", "too many "+event+"s")
	case errors.Is(err, errOtherSubscription):
		WriteError(w, r, 409, "subscription_in_use", "this browser needs a new push subscription")
	default:
		writeInternal(w, r, event, err)
	}
	return false
}

// readSubscription reads an endpoint and the hash of its keys, "" without any (webpush.KeysHash).
func readSubscription(w http.ResponseWriter, r *http.Request) (endpoint, keys string, ok bool) {
	var in struct {
		Endpoint string `json:"endpoint"`
		Keys     struct{ P256DH, Auth string }
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in) != nil || in.Endpoint == "" || len(in.Endpoint) > webpush.MaxEndpoint {
		WriteError(w, r, 400, "invalid_request", "invalid request")
		return "", "", false
	}
	keys, err := webpush.KeysHash(in.Keys.P256DH, in.Keys.Auth)
	if err != nil {
		WriteError(w, r, 400, "invalid_request", "invalid subscription keys")
		return "", "", false
	}
	return in.Endpoint, keys, true
}

func ReminderRoutes(mux RouteMux, db *sql.DB, sender *webpush.Sender) {
	mux.Handle("GET /api/v1/push/web/key", reminderHandler(db, func(w http.ResponseWriter, r *http.Request, _ auth.Session) {
		if sender == nil {
			WriteError(w, r, 503, "unavailable", "web push is unavailable")
			return
		}
		writeJSON(w, map[string]string{"publicKey": sender.PublicKey()})
	}))
	// We send no payload, so the subscription's p256dh/auth keys are not kept, only a hash of them: whoever
	// shows the same keys is the browser that holds the subscription, and an endpoint alone proves nothing.
	mux.Handle("PUT /api/v1/push/web/subscriptions", reminderHandler(db, func(w http.ResponseWriter, r *http.Request, s auth.Session) {
		endpoint, keys, ok := readSubscription(w, r)
		if !ok {
			return
		}
		u, err := webpush.ParseEndpoint(endpoint)
		if err != nil {
			WriteError(w, r, 400, "invalid_request", "endpoint is not a browser push service")
			return
		}
		id, err := ids.Mint("wps")
		if err != nil {
			writeInternal(w, r, "push.subscription.add", err)
			return
		}
		if !writeTx(w, r, db, "", "subscription", func(tx *sql.Tx) error {
			now := time.Now().UTC()
			// A sign-out can commit after the session was checked; its subscription must not come after it.
			if _, err := auth.RecheckSessionTx(tx, s, now); err != nil {
				return err
			}
			endsAt := s.CreatedAt.UTC().Add(pushLifetime).Format(time.RFC3339)
			const signIn = `sso_issuer,sso_client_id,sso_subject,sso_sid,sso_issued_at`
			var owner, session, held string
			switch err := tx.QueryRow(`SELECT user_id,session_id,keys_hash FROM web_push_subscriptions WHERE endpoint=?`, endpoint).Scan(&owner, &session, &held); {
			case err == nil && owner == s.UserID && session == s.ID && (keys == "" || keys == held):
				return nil // idempotent
			case err == nil && owner == s.UserID: // every visit registers again: it belongs to this sign-in now
				_, err := tx.Exec(`UPDATE web_push_subscriptions SET session_id=?,ends_at=?,keys_hash=?,(`+signIn+`)=(SELECT `+signIn+` FROM sessions WHERE id=?) WHERE endpoint=?`, s.ID, endsAt, cmp.Or(keys, held), s.ID, endpoint)
				return err
			case err == nil && (keys == "" || keys != held):
				return errOtherSubscription
			case err == nil:
				// The same browser, now signed in to this account: the subscription moves here.
				if _, err := tx.Exec(`DELETE FROM web_push_subscriptions WHERE endpoint=?`, endpoint); err != nil {
					return err
				}
			case !errors.Is(err, sql.ErrNoRows):
				return err
			}
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM web_push_subscriptions WHERE user_id=? AND ends_at>?`, s.UserID, now.Format(time.RFC3339)).Scan(&n); err != nil {
				return err
			}
			if n >= maxSubscriptions {
				return errTooMany
			}
			if _, err := tx.Exec(`INSERT INTO web_push_subscriptions(id,user_id,endpoint,created_at,session_id,ends_at,keys_hash,`+signIn+`) SELECT ?,?,?,?,?,?,?,`+signIn+` FROM sessions WHERE id=?`, id, s.UserID, endpoint, now.Format(time.RFC3339), s.ID, endsAt, keys, s.ID); err != nil {
				return err
			}
			return audit(tx, r, s, "push.subscription.add", id, "success", "host="+u.Hostname())
		}) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.Handle("DELETE /api/v1/push/web/subscriptions", reminderHandler(db, func(w http.ResponseWriter, r *http.Request, s auth.Session) {
		endpoint, _, ok := readSubscription(w, r)
		if !ok {
			return
		}
		if !writeTx(w, r, db, "", "subscription", func(tx *sql.Tx) error {
			var id string
			switch err := tx.QueryRow(`DELETE FROM web_push_subscriptions WHERE endpoint=? AND user_id=? RETURNING id`, endpoint, s.UserID).Scan(&id); {
			case errors.Is(err, sql.ErrNoRows):
				return nil // idempotent
			case err != nil:
				return err
			}
			host := ""
			if u, err := webpush.ParseEndpoint(endpoint); err == nil {
				host = u.Hostname()
			}
			return audit(tx, r, s, "push.subscription.remove", id, "success", "host="+host)
		}) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.Handle("GET /api/v1/reminders", reminderHandler(db, func(w http.ResponseWriter, r *http.Request, s auth.Session) {
		rows, err := db.QueryContext(r.Context(), `SELECT id,at FROM reminders WHERE user_id=? ORDER BY at,id`, s.UserID)
		if err != nil {
			writeInternal(w, r, "reminders.list", err)
			return
		}
		defer rows.Close()
		out := []map[string]string{}
		for rows.Next() {
			var id, at string
			if err := rows.Scan(&id, &at); err != nil {
				writeInternal(w, r, "reminders.list", err)
				return
			}
			out = append(out, map[string]string{"id": id, "at": at})
		}
		if err := rows.Err(); err != nil {
			writeInternal(w, r, "reminders.list", err)
			return
		}
		writeJSON(w, out)
	}))
	mux.Handle("PUT /api/v1/reminders/{id}", reminderHandler(db, func(w http.ResponseWriter, r *http.Request, s auth.Session) {
		id := r.PathValue("id")
		var in struct {
			At string `json:"at"`
		}
		now := time.Now().UTC()
		if !validReminderID(id) || json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		at, err := time.Parse(time.RFC3339, in.At)
		// Exactly a UTC minute, recent or ahead, within the horizon.
		if err != nil || at.UTC().Format("2006-01-02T15:04:00Z") != in.At || at.Before(now.Add(-reminderGrace)) || at.After(now.Add(reminderHorizon)) {
			WriteError(w, r, 400, "invalid_request", "at must be a UTC minute within 400 days")
			return
		}
		if !writeTx(w, r, db, s.OrgID, "reminder", func(tx *sql.Tx) error {
			var owner string
			switch err := tx.QueryRow(`SELECT user_id FROM reminders WHERE id=?`, id).Scan(&owner); {
			case err == nil && owner != s.UserID:
				return sql.ErrNoRows // someone else's id: not this caller's to know
			case err == nil:
				_, err = tx.Exec(`UPDATE reminders SET at=? WHERE id=?`, in.At, id)
				return err
			case !errors.Is(err, sql.ErrNoRows):
				return err
			}
			var n int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM reminders WHERE user_id=?`, s.UserID).Scan(&n); err != nil {
				return err
			}
			if n >= maxReminders {
				return errTooMany
			}
			res, err := tx.Exec(`INSERT INTO reminders(id,user_id,at,created_at) VALUES(?,?,?,?) ON CONFLICT(id) DO NOTHING`, id, s.UserID, in.At, now.Format(time.RFC3339))
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n == 1 {
				return err
			}
			return sql.ErrNoRows
		}) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.Handle("DELETE /api/v1/reminders/{id}", reminderHandler(db, func(w http.ResponseWriter, r *http.Request, s auth.Session) {
		id := r.PathValue("id")
		if !validReminderID(id) {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if _, err := db.ExecContext(storage.OrgWrite(r.Context(), s.OrgID), `DELETE FROM reminders WHERE id=? AND user_id=?`, id, s.UserID); err != nil {
			writeInternal(w, r, "reminders.delete", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
}

// validReminderID: 26 lowercase Crockford base32 characters, the ids alphabet without a prefix.
func validReminderID(id string) bool { return ids.Validate("rmd", "rmd_"+id) == nil }
