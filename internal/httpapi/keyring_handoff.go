package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/ky-primitives/ssoroute"
	"github.com/Busnes-app/kynotes-server/internal/auth"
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

// registerKeyringBinding adds POST .../keyring-binding: the browser claims its binding once.
func registerKeyringBinding(mux RouteMux, db *sql.DB) {
	claim := auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var raw string
		var delivered int
		err := requestOrgTx(db, r, func(tx *sql.Tx) error {
			now := time.Now().UTC()
			var expires int64
			if err := tx.QueryRow(`SELECT binding,delivered,expires_at FROM sso_keyring_bindings WHERE session_id=?`, s.ID).Scan(&raw, &delivered, &expires); err != nil {
				return err
			}
			res, err := tx.Exec(`DELETE FROM sso_keyring_bindings WHERE session_id=?`, s.ID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 || expires <= now.Unix() {
				raw = "" // replayed, raced or over 60 s; the delete still commits
				return nil
			}
			if delivered != 1 {
				return nil
			}
			// The allowance is for a first key only; an account that has one gets none.
			var have int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id=?`, s.UserID).Scan(&have); err != nil || have != 0 {
				return err
			}
			_, err = tx.Exec(`INSERT INTO sso_key_setup(session_id,expires_at) VALUES(?,?) ON CONFLICT(session_id) DO UPDATE SET expires_at=excluded.expires_at`, s.ID, now.Add(keyringhandoff.BindingTTL).Unix())
			return err
		})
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
	}))
	mux.Handle("POST /api/v1/auth/sso/keyring-binding", claim)
	mux.Handle("POST /api/auth/sso/keyring-binding", claim)
}

type keyringSetupKey struct{}

// keyringFirstWrite lets the insert-only first keyring/1 identity write skip the step-up when the
// session holds a live allowance; every other request, and every other write, keeps next's step-up.
func keyringFirstWrite(db *sql.DB, stepUp, write http.Handler) http.Handler {
	return auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		if s.SSOIssuer != "" {
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			if err != nil {
				WriteError(w, r, 413, "invalid_request", "request too large")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var peek struct {
				WrapAlg string `json:"wrapAlg"`
				Replace bool   `json:"replace"`
			}
			var live int
			if json.Unmarshal(body, &peek) == nil && peek.WrapAlg == keyringWrapAlg && !peek.Replace &&
				db.QueryRow(`SELECT COUNT(*) FROM sso_key_setup WHERE session_id=? AND expires_at>?`, s.ID, time.Now().Unix()).Scan(&live) == nil && live == 1 {
				write.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyringSetupKey{}, true)))
				return
			}
		}
		stepUp.ServeHTTP(w, r)
	}))
}

// consumeKeyringSetupTx spends the session's allowance inside the identity write's transaction.
// setup: the request skipped the step-up on the allowance's strength, so it must still be live.
func consumeKeyringSetupTx(tx *sql.Tx, sessionID string, setup bool, now time.Time) error {
	res, err := tx.Exec(`DELETE FROM sso_key_setup WHERE session_id=? AND expires_at>?`, sessionID, now.Unix())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); setup && n != 1 {
		return errKeyringAllowance
	}
	return nil
}
