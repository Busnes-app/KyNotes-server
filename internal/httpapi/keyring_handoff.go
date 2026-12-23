package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/ky-primitives/ssoroute"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/keyprotocol"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// Hosted only (keyring spec 1.1-1.3). The browser's X-Wing seed never reaches this server; it
// records a 60 s single-use binding of server-verified coordinates after a keyring_pk sign-in,
// and grants the one insert-only first-key write only when KyIdentity said the key was delivered.
// Never log a binding, keyring_pk, code, nonce or fragment.

// keyringWrapAlg is the wrapAlg of an identity wrapped under the KyIdentity app subkey:
// 0x01 | key_version[4] | nonce[12] | AES-256-GCM(private key[3378]) | tag[16].
const (
	keyringWrapAlg      = "keyring/1"
	keyringWrappedBytes = 1 + 4 + 12 + keyprotocol.PQPrivateBytes + 16
)

var errKeyringAllowance = errors.New("first-key allowance missing or spent")

func decodeKeyringIdentity(value string) ([]byte, bool) {
	wrapped, err := base64.StdEncoding.DecodeString(value)
	return wrapped, err == nil && len(wrapped) == keyringWrappedBytes && wrapped[0] == 1
}

// keyringReturnTo accepts only a same-origin relative path without a fragment: #kh= follows any
// fragment-free Location, so nothing that can leave the origin is allowed.
func keyringReturnTo(raw string) (string, bool) {
	path, ok := ssoroute.SafeReturnPath(raw)
	if !ok || strings.Contains(path, "#") || strings.Contains(path, "\\") {
		return "/", false
	}
	if u, err := url.Parse(path); err != nil || u.Host != "" || u.Scheme != "" {
		return "/", false
	}
	return path, true
}

// recordKeyringBinding stores the binding for session and replaces any earlier one.
func recordKeyringBinding(ctx context.Context, db *sql.DB, org, sessionID string, b keyringhandoff.Binding, delivered bool, now time.Time) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return dbTxContext(storage.OrgWrite(ctx, org), db, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM sso_keyring_bindings WHERE session_id=?`, sessionID); err != nil {
			return err
		}
		flag := 0
		if delivered {
			flag = 1
		}
		_, err := tx.Exec(`INSERT INTO sso_keyring_bindings(session_id,binding,delivered,expires_at) VALUES(?,?,?,?)`, sessionID, string(raw), flag, now.Add(keyringhandoff.BindingTTL).Unix())
		return err
	})
}

// claimKeyringBindingTx spends the one binding stored in table under id (a session or a native device)
// and, when KyIdentity delivered the key and the account has none, opens the 60 s first-key allowance
// in setup. raw is "" for a missing, replayed, raced or over-60 s binding; the delete still commits.
func claimKeyringBindingTx(tx *sql.Tx, table, setup, column, id, userID string, now time.Time) (raw string, err error) {
	var delivered int
	var expires int64
	if err := tx.QueryRow(`SELECT binding,delivered,expires_at FROM `+table+` WHERE `+column+`=?`, id).Scan(&raw, &delivered, &expires); err != nil {
		return "", err
	}
	res, err := tx.Exec(`DELETE FROM `+table+` WHERE `+column+`=?`, id)
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n != 1 || expires <= now.Unix() {
		return "", nil
	}
	if delivered != 1 {
		return raw, nil
	}
	// The allowance is for a first key only; an account that has one gets none.
	var have int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id=?`, userID).Scan(&have); err != nil || have != 0 {
		return raw, err
	}
	_, err = tx.Exec(`INSERT INTO `+setup+`(`+column+`,expires_at) VALUES(?,?) ON CONFLICT(`+column+`) DO UPDATE SET expires_at=excluded.expires_at`, id, now.Add(keyringhandoff.BindingTTL).Unix())
	return raw, err
}

// registerKeyringBinding adds POST .../keyring-binding: the browser, or a native device, claims its binding once.
func registerKeyringBinding(mux RouteMux, db *sql.DB, cfg config.Config) {
	perDevice := newLimiter()
	perDevice.db, perDevice.namespace = db, "keyring-binding-device"
	reply := func(w http.ResponseWriter, r *http.Request, raw string, err error) {
		if errors.Is(err, sql.ErrNoRows) || (err == nil && raw == "") {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if err != nil {
			writeInternal(w, r, "sso.keyring_binding", err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(raw))
	}
	claim := auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var raw string
		err := requestOrgTx(db, r, func(tx *sql.Tx) (err error) {
			raw, err = claimKeyringBindingTx(tx, "sso_keyring_bindings", "sso_key_setup", "session_id", s.ID, s.UserID, time.Now().UTC())
			return err
		})
		reply(w, r, raw, err)
	}))
	// A native app holds no cookie: its device credential is the proof, and sends no CSRF token.
	claimDevice := requireNativeDevice(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		d, _ := auth.DeviceFromContext(r)
		limit := cfg.RateLimit.LoginPerMinute
		if ok, err := perDevice.allow("account\x00"+d.UserID, float64(limit)/60, limit, time.Now().UTC()); err != nil {
			writeUnavailable(w, r, "rate_limit", err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(60/float64(limit)))))
			WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
			return
		}
		var raw string
		err := requestOrgTx(db, r, func(tx *sql.Tx) (err error) {
			raw, err = claimKeyringBindingTx(tx, "sso_device_keyring_bindings", "sso_device_key_setup", "device_id", d.ID, d.UserID, time.Now().UTC())
			return err
		})
		reply(w, r, raw, err)
	}))
	dispatch := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.HasDeviceHeaders(r) {
			claimDevice.ServeHTTP(w, r)
			return
		}
		claim.ServeHTTP(w, r)
	})
	mux.Handle("POST /api/v1/auth/sso/keyring-binding", dispatch)
	mux.Handle("POST /api/auth/sso/keyring-binding", dispatch)
}

// requireNativeDevice admits only a device a native SSO sign-in minted; a paired device of a
// single-mode install gets the generic 401 like any other caller.
func requireNativeDevice(db *sql.DB, next http.Handler) http.Handler {
	return auth.RequireDevice(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d, _ := auth.DeviceFromContext(r); !d.Native {
			auth.WriteAuthError(w, "unauthenticated", "authentication required")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

type keyringSetupKey struct{}

// keyringFirstWrite lets the insert-only first keyring/1 identity write skip the step-up when the
// session (or native device) holds a live allowance; every other request, and every other write,
// keeps next's step-up. A native device has no step-up to fall back to: without the allowance it is refused.
func keyringFirstWrite(db *sql.DB, stepUp, write http.Handler) http.Handler {
	session := auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		if s.SSOIssuer != "" {
			allowed, ok := keyringAllowed(w, r, db, `SELECT COUNT(*) FROM sso_key_setup WHERE session_id=? AND expires_at>?`, s.ID)
			if !ok {
				return
			}
			if allowed {
				write.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyringSetupKey{}, true)))
				return
			}
		}
		stepUp.ServeHTTP(w, r)
	}))
	device := requireNativeDevice(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, _ := auth.DeviceFromContext(r)
		allowed, ok := keyringAllowed(w, r, db, `SELECT COUNT(*) FROM sso_device_key_setup WHERE device_id=? AND expires_at>?`, d.ID)
		if !ok {
			return
		}
		if allowed {
			write.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyringSetupKey{}, true)))
			return
		}
		auth.WriteAuthError(w, "step_up_required", "sign in again to set up your key")
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.HasDeviceHeaders(r) {
			device.ServeHTTP(w, r)
			return
		}
		session.ServeHTTP(w, r)
	})
}

// keyringAllowed reports whether the request is the insert-only first keyring/1 write and the
// credential's allowance (count query, one id then now) is live. It leaves the body readable;
// ok is false when the body was too large and the 413 is already written.
func keyringAllowed(w http.ResponseWriter, r *http.Request, db *sql.DB, count, id string) (allowed, ok bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		WriteError(w, r, 413, "invalid_request", "request too large")
		return false, false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var peek struct {
		WrapAlg string `json:"wrapAlg"`
		Replace bool   `json:"replace"`
	}
	var live int
	return json.Unmarshal(body, &peek) == nil && peek.WrapAlg == keyringWrapAlg && !peek.Replace &&
		db.QueryRow(count, id, time.Now().Unix()).Scan(&live) == nil && live == 1, true
}

// consumeKeyringSetupTx spends the session's (or, for a native device, the device's) allowance inside
// the identity write's transaction. setup: the request skipped the step-up on the allowance's
// strength, so it must still be live.
func consumeKeyringSetupTx(tx *sql.Tx, credential string, device, setup bool, now time.Time) error {
	table, column := "sso_key_setup", "session_id"
	if device {
		table, column = "sso_device_key_setup", "device_id"
	}
	res, err := tx.Exec(`DELETE FROM `+table+` WHERE `+column+`=? AND expires_at>?`, credential, now.Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); setup && n != 1 {
		return errKeyringAllowance
	}
	return nil
}
