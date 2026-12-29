package httpapi

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/keyprotocol"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// The wrapped identity is nonce(12) | AES-256-GCM(userKEK, privateKey(32)) | tag(16).
// The server stores it opaque; only its length and algorithm label are checked.
const (
	identityWrapAlg      = "aes-256-gcm"
	wrappedIdentityBytes = 60
)

const deviceOnlyWrapAlg = "none" // created by an SSO session, or stripped by a reset: no password copy

// The recovery-code copy: salt(16) | nonce(12) | AES-256-GCM(KEK, privateKey(32)) | tag(16), KEK =
// PBKDF2-SHA256(code secret, salt, 600000). The server checks only the label and length.
const (
	recoveryWrapAlg   = "pbkdf2-sha256-600000/aes-256-gcm"
	recoveryWrapBytes = 76
)

func decodeRecoveryCopy(alg, value string) ([]byte, bool) {
	wrapped, err := base64.StdEncoding.DecodeString(value)
	return wrapped, alg == recoveryWrapAlg && err == nil && (len(wrapped) == recoveryWrapBytes || len(wrapped) == keyprotocol.PQRecoveryBytes)
}

var (
	errIdentityExists  = errors.New("identity exists")
	errIdentityRewrap  = errors.New("identity rewrap mismatch")
	errPasswordChanged = errors.New("password changed concurrently")
	errUpgraded        = errors.New("login already upgraded")
	errIdentityMissing = errors.New("no identity")
	errRecoveryMoved   = errors.New("recovery copy changed")
	errCopyMoved       = errors.New("keyring copy changed")
	errKeyNotHeld      = errors.New("not signed by the identity's key")
)

// errResetWrap: a local reset's copy kind does not match the account. linked: a KySignOn-linked
// account sent a password copy; else a password account sent none.
type errResetWrap struct{ linked bool }

func (errResetWrap) Error() string { return "reset wrap does not match the account" }

// identityResetsPerDay bounds the self-service reset per account and rolling day. Each reset
// retires every keyed notebook the user belongs to until a steward mints, so one member must not
// be able to hold a team in waiting. Counted on the user's row (key_resets) in the reset's own
// transaction, so it survives restarts and concurrent requests.
// ponytail: a constant; upgrade to a ratelimit key if operators need to tune it.
const identityResetsPerDay = 3

// errResetLimit: the account used its resets for the day; until is when the oldest one ages out.
type errResetLimit struct{ until time.Time }

func (errResetLimit) Error() string { return "identity reset limit reached" }

// spendResetTx records a reset by userID, or refuses it when identityResetsPerDay of them are
// younger than 24 hours. It keeps the times of that many, oldest first.
func spendResetTx(tx *sql.Tx, userID string, now time.Time) error {
	var stored string
	if err := tx.QueryRow(`SELECT key_resets FROM users WHERE id=?`, userID).Scan(&stored); err != nil {
		return err
	}
	times := strings.Fields(stored)
	if len(times) >= identityResetsPerDay {
		times = times[len(times)-identityResetsPerDay:]
		first, err := time.Parse(time.RFC3339, times[0])
		if err != nil {
			return err
		}
		if until := first.Add(24 * time.Hour); now.Before(until) {
			return errResetLimit{until: until}
		}
		times = times[1:]
	}
	times = append(times, now.Format(time.RFC3339))
	slices.Sort(times) // another replica's clock may be ahead
	_, err := tx.Exec(`UPDATE users SET key_resets=? WHERE id=?`, strings.Join(times, " "), userID)
	return err
}

// lastReset is the newest of a user's key_resets, "" for none.
func lastReset(stored string) string { return stored[strings.LastIndexByte(stored, ' ')+1:] }

func decodeWrappedIdentity(value string) ([]byte, bool) {
	wrapped, err := base64.StdEncoding.DecodeString(value)
	return wrapped, err == nil && (len(wrapped) == wrappedIdentityBytes || len(wrapped) == keyprotocol.PQWrappedIdentityBytes)
}

// passwordCopyAddableSQL (over user_identities i) is true when the user's own password change may
// re-add a password copy: a reset stripped it. An account with a KySignOn subject never qualifies,
// since its device-only identity may never have had one.
const passwordCopyAddableSQL = `(i.wrap_alg='none' AND NOT EXISTS(SELECT 1 FROM users u WHERE u.id=i.user_id AND u.sso_subject<>''))`

// loadIdentity returns nil when the user has none. The wrapped private key is an
// offline password-guessing target, so only responses that just verified the
// password (local login and step-up) may ask for it; a session cookie never can.
func loadIdentity(db interface {
	QueryRow(string, ...any) *sql.Row
}, userID string, withWrapped bool) (map[string]string, error) {
	var deviceID, publicKey, fingerprint, alg, created, updated, recoveryID, recoveryAt, orgID string
	var wrapped []byte
	var addable bool
	// The recovery-code copy is never selected here: only the fetch route returns it.
	err := db.QueryRow(`SELECT (SELECT org_id FROM users WHERE id=i.user_id),i.device_id,d.public_key,d.fingerprint,i.wrap_alg,i.wrapped_private_key,i.created_at,i.updated_at,i.recovery_id,i.recovery_updated_at,`+passwordCopyAddableSQL+` FROM user_identities i JOIN devices d ON d.id=i.device_id WHERE i.user_id=?`, userID).Scan(&orgID, &deviceID, &publicKey, &fingerprint, &alg, &wrapped, &created, &updated, &recoveryID, &recoveryAt, &addable)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]string{"orgId": orgID, "deviceId": deviceID, "publicKey": publicKey, "fingerprint": fingerprint, "wrapAlg": alg, "createdAt": created, "updatedAt": updated, "recoveryId": recoveryID, "recoverySetAt": recoveryAt}
	if addable {
		out["passwordCopy"] = "addable"
	}
	// A keyring/1 copy sits under a 256-bit key no one can guess offline, so a session may read it.
	if withWrapped || alg == keyringWrapAlg {
		out["wrappedPrivateKey"] = base64.StdEncoding.EncodeToString(wrapped)
	}
	return out, nil
}

func IdentityRoutes(mux RouteMux, db *sql.DB) {
	pqUpgradeRoutes(mux, db)
	// A native device reads only a keyring/1 identity: its key sits under a 256-bit subkey no one can
	// guess offline. Any other copy (a password one) is never sent to a device credential.
	deviceIdentity := auth.RequireNativeDevice(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, _ := auth.DeviceFromContext(r)
		identity, err := loadIdentity(db, d.UserID, false)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if identity == nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if identity["wrapAlg"] != keyringWrapAlg {
			WriteError(w, r, 403, "legacy_key", "this key is not under your Krotri account")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, identity)
	}))
	getIdentity := auth.RequireEveryday(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		identity, err := loadIdentity(db, s.UserID, false)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if identity == nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, identity)
	}))
	mux.HandleFunc("GET /api/v1/me/identity", func(w http.ResponseWriter, r *http.Request) {
		if auth.HasDeviceHeaders(r) {
			deviceIdentity.ServeHTTP(w, r)
			return
		}
		getIdentity.ServeHTTP(w, r)
	})
	putIdentity := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A native device (keyringFirstWrite admitted it only on its live allowance) sends no CSRF token and
		// acts as an SSO credential: it can make only the insert-only keyring/1 first write.
		device, isDevice := auth.DeviceFromContext(r)
		var s auth.Session
		if isDevice {
			s = auth.Session{UserID: device.UserID, OrgID: device.OrgID, SSOIssuer: "device"}
		} else {
			if auth.CheckCSRF(r) != nil {
				WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
				return
			}
			s, _ = auth.SessionFromContext(r)
		}
		setup := r.Context().Value(keyringSetupKey{}) != nil
		var in struct {
			PublicKey         string `json:"publicKey"`
			WrapAlg           string `json:"wrapAlg"`
			WrappedPrivateKey string `json:"wrappedPrivateKey"`
			// Replace is the self-service reset: the old identity and every key it held go in this commit.
			Replace bool `json:"replace"`
			// The identity the browser saw listed ("" for none); a different current one is refused.
			ExpectedDeviceID *string `json:"expectedDeviceId"`
			Recovery         *struct {
				WrapAlg    string `json:"wrapAlg"`
				WrappedKey string `json:"wrappedKey"`
			} `json:"recovery"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		sso := s.SSOIssuer != ""
		pub, err := base64.StdEncoding.DecodeString(in.PublicKey)
		var wrapped, recovery []byte
		ok := err == nil && keyprotocol.ValidatePublicIdentity(pub) == nil
		hosted := false
		if in.WrapAlg == keyringWrapAlg {
			tenancy, err := storage.TenancyOfContext(r.Context(), db)
			if err != nil {
				WriteError(w, r, 503, "unavailable", "temporarily unavailable")
				return
			}
			hosted = hostedClient(tenancy)
		}
		switch {
		case sso && hosted && !in.Replace && in.WrapAlg == keyringWrapAlg:
			// Insert-only first write under the KyIdentity app subkey (keyring spec 1.3).
			var good bool
			wrapped, good = decodeKeyringIdentity(in.WrappedPrivateKey)
			ok = ok && good
		case !sso && in.WrapAlg == identityWrapAlg:
			var good bool
			wrapped, good = decodeWrappedIdentity(in.WrappedPrivateKey)
			ok = ok && good
		case (sso || in.Replace) && in.WrapAlg == deviceOnlyWrapAlg && in.WrappedPrivateKey == "":
			// Nothing an SSO session proves could wrap a key: the identity lives only in browsers. A local
			// session sends this only for a KySignOn-linked account's reset (checked in the transaction).
			wrapped = []byte{}
		default:
			ok = false
		}
		recoveryID, recoveryAlg, recoveryAt := "", "", ""
		if in.Replace {
			// A reset carries its recovery-code copy, so the new identity never exists without a way back.
			// Password accounts keep their password copy (spec §8); KySignOn-linked accounts never get one.
			good := false
			if in.Recovery != nil {
				recovery, good = decodeRecoveryCopy(in.Recovery.WrapAlg, in.Recovery.WrappedKey)
				recoveryAlg, recoveryAt = recoveryWrapAlg, time.Now().UTC().Format(time.RFC3339)
			}
			ok = ok && good && in.ExpectedDeviceID != nil
		} else {
			// A copy for an existing identity goes through PUT /me/identity/recovery.
			ok = ok && in.Recovery == nil && in.ExpectedDeviceID == nil
			recovery = []byte{}
		}
		if !ok {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if in.Replace {
			if recoveryID, err = ids.Mint("rcv"); err != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
		}
		fp := sha256.Sum256(pub)
		fingerprint := hex.EncodeToString(fp[:])
		deviceID, err := ids.Mint("dev")
		unusable := make([]byte, 32)
		if err == nil {
			_, err = rand.Read(unusable)
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		resetReason := ""
		var orgID string
		err = requestOrgTx(db, r, func(tx *sql.Tx) error {
			// Recovery or a password change may have committed since the middleware ran.
			if !isDevice { // requestOrgTx rechecked the device
				if err := auth.RecheckUserActionTx(tx, s, time.Now().UTC()); err != nil {
					return err
				}
			}
			if err := tx.QueryRow(`SELECT org_id FROM users WHERE id=?`, s.UserID).Scan(&orgID); err != nil {
				return err
			}
			if in.WrapAlg == keyringWrapAlg {
				credential := s.ID
				if isDevice {
					credential = device.ID
				}
				if err := consumeKeyringSetupTx(tx, credential, isDevice, setup, time.Now().UTC()); err != nil {
					return err
				}
			}
			if in.Replace && !sso {
				var linked bool
				if err := tx.QueryRow(`SELECT sso_subject<>'' FROM users WHERE id=?`, s.UserID).Scan(&linked); err != nil {
					return err
				}
				if linked != (in.WrapAlg == deviceOnlyWrapAlg) {
					return errResetWrap{linked}
				}
			}
			if in.Replace {
				if err := spendResetTx(tx, s.UserID, time.Now().UTC()); err != nil {
					return err
				}
				// Compare-and-swap: only the identity this browser saw listed is replaced.
				var current string
				if err := tx.QueryRow(`SELECT device_id FROM user_identities WHERE user_id=?`, s.UserID).Scan(&current); err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				if current != *in.ExpectedDeviceID {
					return errRecoveryMoved
				}
				// Whoever held the old identity keeps nothing: other sessions and device credentials end here,
				// as on a password change.
				ns, err := storage.LiveSessionsTx(tx, `user_id=? AND id<>?`, s.UserID, s.ID)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at=''`, now, s.UserID, s.ID); err != nil {
					return err
				}
				if err := storage.EndPushTx(tx, s.UserID, s.ID); err != nil {
					return err
				}
				devices, err := tx.Exec(`UPDATE devices SET revoked_at=? WHERE user_id=? AND platform<>'identity' AND revoked_at=''`, now, s.UserID)
				if err != nil {
					return err
				}
				// Their envelopes go, except the last copy of a notebook key. The old identity's own
				// envelopes go with it below (deleteIdentityTx), so they count as no copy.
				if _, err := deleteEnvelopesKeepingLastTx(tx, pairedDevices(s.UserID), allDevices(s.UserID)); err != nil {
					return err
				}
				retired, err := retireKeysTx(tx, s.UserID, now)
				if err != nil {
					return err
				}
				nd, _ := devices.RowsAffected()
				revoked := fmt.Sprintf("sessions_revoked=%d,devices_revoked=%d,containers_retired=%d", ns, nd, retired)
				oldFingerprint, err := deleteIdentityTx(tx, s.UserID, s.UserID, RequestID(r), revoked)
				if err != nil {
					return err
				}
				// The old key may sit in a stolen browser: resetting to it cuts nothing off.
				if oldFingerprint == fingerprint {
					return errIdentityExists
				}
				if oldFingerprint == "" {
					resetReason = "," + revoked // no identity.reset row carries the counts
				}
			}
			var taken int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE user_id=? AND (platform='identity' OR fingerprint=?)`, s.UserID, fingerprint).Scan(&taken); err != nil {
				return err
			}
			if taken > 0 {
				return errIdentityExists
			}
			// secret_hash never carries the "sha256:" prefix device auth compares against.
			if _, err := tx.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,platform,created_at) VALUES(?,?,?,?,?,'identity',?)`, deviceID, s.UserID, base64.StdEncoding.EncodeToString(pub), fingerprint, "identity:"+hex.EncodeToString(unusable), now); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO user_identities(user_id,device_id,wrapped_private_key,wrap_alg,created_at,updated_at,recovery_id,recovery_alg,recovery_wrapped_key,recovery_updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, s.UserID, deviceID, wrapped, in.WrapAlg, now, now, recoveryID, recoveryAlg, recovery, recoveryAt); err != nil {
				return err
			}
			// Which proof created it: the password, or the KySignOn grant (decision 4's trace). No key material.
			proof := "proof=password"
			if setup {
				proof = "proof=keyring-allowance" // the header was never checked on this path: server state only
			} else if sso {
				proof = "proof=sso:" + r.Header.Get("X-Kynotes-Step-Up")
			}
			if in.Replace {
				proof += ",reset" + resetReason
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.create", "", deviceID, "success", "wrap="+in.WrapAlg+","+proof, RequestID(r))
		})
		if errors.Is(err, auth.ErrSessionInvalid) || errors.Is(err, auth.ErrOrgStopped) || errors.Is(err, auth.ErrOrgUnknown) {
			writeIdentityError(w, r, err)
			return
		}
		if errors.Is(err, auth.ErrStepUpInvalid) || errors.Is(err, errKeyringAllowance) {
			auth.WriteAuthError(w, "step_up_required", "re-enter your password to continue")
			return
		}
		if errors.Is(err, auth.ErrPasswordAdminKnown) {
			WriteError(w, r, 409, "password_change_required", "change the password an administrator set before creating an identity")
			return
		}
		if errors.Is(err, errRecoveryMoved) {
			WriteError(w, r, 409, "already_exists", "your encryption key changed meanwhile; reload and try again")
			return
		}
		if errors.Is(err, errIdentityExists) {
			WriteError(w, r, 409, "identity_exists", "an identity already exists for this account")
			return
		}
		var limit errResetLimit
		if errors.As(err, &limit) {
			wait := time.Until(limit.until)
			if wait < time.Second {
				wait = time.Second
			}
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
			WriteError(w, r, 429, "rate_limited", fmt.Sprintf("You reset your encryption key %d times in the last day, and each reset makes your teams wait for new keys. Try again after %s.", identityResetsPerDay, limit.until.UTC().Format("2006-01-02 15:04 UTC")))
			return
		}
		var wrapErr errResetWrap
		if errors.As(err, &wrapErr) {
			if wrapErr.linked {
				WriteError(w, r, 409, "device_only_required", "an account linked to "+identityBrandName(isHostedRequest(r.Context(), db))+" keeps no password copy of its key")
			} else {
				WriteError(w, r, 400, "invalid_request", "invalid request")
			}
			return
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, map[string]string{"orgId": orgID, "deviceId": deviceID, "fingerprint": fingerprint})
	})
	mux.Handle("PUT /api/v1/me/identity", keyringFirstWrite(db, auth.RequireUserActionStepUp(db, putIdentity), putIdentity))
	mux.Handle("PUT /api/v1/me/identity/keyring", auth.RequireUserActionStepUp(db, replaceKeyringCopy(db)))
	// The recovery-code copy is set and fetched only behind a user-action step-up (a local password
	// re-proof, or KySignOn for this exact request); the server never sees the code.
	mux.Handle("PUT /api/v1/me/identity/recovery", auth.RequireUserActionStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var in struct {
			DeviceID           string `json:"deviceId"`
			ExpectedRecoveryID string `json:"expectedRecoveryId"`
			WrapAlg            string `json:"wrapAlg"`
			WrappedKey         string `json:"wrappedKey"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || ids.Validate("dev", in.DeviceID) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		wrapped, ok := decodeRecoveryCopy(in.WrapAlg, in.WrappedKey)
		if !ok {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		next, err := ids.Mint("rcv")
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		err = requestOrgTx(db, r, func(tx *sql.Tx) error {
			if err := auth.RecheckUserActionTx(tx, s, time.Now().UTC()); err != nil {
				return err
			}
			var device, current string
			var stored []byte
			err := tx.QueryRow(`SELECT device_id,recovery_id,recovery_wrapped_key FROM user_identities WHERE user_id=?`, s.UserID).Scan(&device, &current, &stored)
			if errors.Is(err, sql.ErrNoRows) {
				return errIdentityMissing
			}
			if err != nil {
				return err
			}
			// A re-send after a lost response: every seal has a fresh salt and nonce, so identical bytes are this upload.
			if device == in.DeviceID && current != "" && bytes.Equal(stored, wrapped) {
				next = current
				return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.recovery.set", "", device, "success", "replayed", RequestID(r))
			}
			// Compare-and-swap: only the copy this browser last saw, of the identity it holds, is replaced.
			if device != in.DeviceID || current != in.ExpectedRecoveryID {
				return errRecoveryMoved
			}
			now := time.Now().UTC().Format(time.RFC3339)
			res, err := tx.Exec(`UPDATE user_identities SET recovery_id=?,recovery_alg=?,recovery_wrapped_key=?,recovery_updated_at=?,updated_at=? WHERE user_id=? AND recovery_id=?`, next, in.WrapAlg, wrapped, now, now, s.UserID, current)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errRecoveryMoved
			}
			reason := "created"
			if current != "" {
				reason = "replaced"
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.recovery.set", "", device, "success", reason, RequestID(r))
		})
		if writeIdentityError(w, r, err) {
			return
		}
		writeJSON(w, map[string]string{"recoveryId": next})
	})))
	// POST and CSRF like link collect (SecurityHeaders sends no-store): a cross-site navigation can neither read nor spend it.
	// No identity and no copy are the same audited 404.
	mux.Handle("POST /api/v1/me/identity/recovery/fetch", auth.RequireUserActionStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var out map[string]string
		err := requestOrgTx(db, r, func(tx *sql.Tx) error {
			if err := auth.RecheckUserActionTx(tx, s, time.Now().UTC()); err != nil {
				return err
			}
			var device, public, id, alg string
			var wrapped []byte
			err := tx.QueryRow(`SELECT i.device_id,d.public_key,i.recovery_id,i.recovery_alg,i.recovery_wrapped_key FROM user_identities i JOIN devices d ON d.id=i.device_id WHERE i.user_id=? AND i.recovery_id<>''`, s.UserID).Scan(&device, &public, &id, &alg, &wrapped)
			if errors.Is(err, sql.ErrNoRows) {
				return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.recovery.fetch", "", "", "denied", "none", RequestID(r))
			}
			if err != nil {
				return err
			}
			out = map[string]string{"deviceId": device, "publicKey": public, "recoveryId": id, "wrapAlg": alg, "wrappedKey": base64.StdEncoding.EncodeToString(wrapped)}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.recovery.fetch", "", device, "success", "recovery="+id, RequestID(r))
		})
		if err == nil && out == nil {
			err = errIdentityMissing
		}
		if writeIdentityError(w, r, err) {
			return
		}
		writeJSON(w, out)
	})))
}

// replaceKeyringCopy stores a hosted person's key again, sealed under the subkey KyIdentity hands out now, in the
// place of a copy that one doesn't open. The identity stays the one it is: its key signs the replacement of
// exactly the copy the browser read, for this session only, so nobody else can swap the copy, and of two browsers one wins. Sessions,
// devices, envelopes and notes are not touched. Browser only; an export-only session never gets here.
func replaceKeyringCopy(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		if s.SSOIssuer == "" { // a password is no confirmation at KyIdentity
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		var in struct {
			Replaces          string `json:"replaces"` // SHA-256 of the copy the browser read
			WrappedPrivateKey string `json:"wrappedPrivateKey"`
			Signature         string `json:"signature"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		replaces, err := base64.StdEncoding.DecodeString(in.Replaces)
		signature, sigErr := base64.StdEncoding.DecodeString(in.Signature)
		wrapped, ok := decodeKeyringIdentity(in.WrappedPrivateKey)
		if !ok || err != nil || sigErr != nil || len(replaces) != sha256.Size {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		err = requestOrgTx(db, r, func(tx *sql.Tx) error {
			now := time.Now().UTC()
			if err := auth.RecheckUserActionTx(tx, s, now); err != nil {
				return err
			}
			var device, public string
			var current []byte
			err := tx.QueryRow(`SELECT i.device_id,d.public_key,i.wrapped_private_key FROM user_identities i JOIN devices d ON d.id=i.device_id WHERE i.user_id=? AND i.wrap_alg=?`, s.UserID, keyringWrapAlg).Scan(&device, &public, &current)
			if errors.Is(err, sql.ErrNoRows) {
				return errIdentityMissing
			}
			if err != nil {
				return err
			}
			if sum := sha256.Sum256(current); !bytes.Equal(sum[:], replaces) {
				return errCopyMoved
			}
			key, err := base64.StdEncoding.DecodeString(public)
			if err != nil {
				return err
			}
			if keyprotocol.VerifyKeyringCopy(auth.SessionMark(s.ID), device, current, wrapped, key, signature) != nil {
				return errKeyNotHeld
			}
			res, err := tx.Exec(`UPDATE user_identities SET wrapped_private_key=?,updated_at=? WHERE user_id=? AND device_id=? AND wrap_alg=? AND wrapped_private_key=?`, wrapped, now.Format(time.RFC3339), s.UserID, device, keyringWrapAlg, current)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errCopyMoved
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.keyring.replace", "", device, "success", "proof=sso:"+r.Header.Get("X-Kynotes-Step-Up"), RequestID(r))
		})
		if writeIdentityError(w, r, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// writeIdentityError answers an identity route's transaction error; false when err is nil.
func writeIdentityError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, auth.ErrDeviceRevoked), errors.Is(err, auth.ErrDeviceExpired), errors.Is(err, auth.ErrOrgStopped), errors.Is(err, auth.ErrOrgUnknown):
		return writeTeamKeyError(w, r, err)
	case errors.Is(err, auth.ErrSessionInvalid):
		auth.WriteAuthError(w, "unauthenticated", "authentication required")
	case errors.Is(err, auth.ErrStepUpInvalid):
		auth.WriteAuthError(w, "step_up_required", "re-enter your password to continue")
	case errors.Is(err, auth.ErrPasswordAdminKnown):
		WriteError(w, r, 409, "password_change_required", "change the password an administrator set first")
	case errors.Is(err, errIdentityMissing):
		WriteError(w, r, 404, "not_found", "not found")
	case errors.Is(err, errRecoveryMoved):
		WriteError(w, r, 409, "already_exists", "the recovery code changed meanwhile; reload and try again")
	case errors.Is(err, errCopyMoved):
		WriteError(w, r, 409, "already_exists", "your encryption key was stored again meanwhile; reload")
	case errors.Is(err, errKeyNotHeld):
		WriteError(w, r, 400, "invalid_request", "invalid request")
	default:
		WriteError(w, r, 500, "internal", "internal server error")
	}
	return true
}

// deleteIdentityTx is the self-service reset: it deletes the user's identity, which cascades to its
// envelopes and both copies, and its link requests, and audits identity.reset with reason. It returns
// the deleted identity's fingerprint, "" when there was none.
func deleteIdentityTx(tx *sql.Tx, userID, actor, requestID, reason string) (string, error) {
	if _, err := tx.Exec(`DELETE FROM link_requests WHERE user_id=?`, userID); err != nil {
		return "", err
	}
	var deviceID, fingerprint string
	err := tx.QueryRow(`DELETE FROM devices WHERE user_id=? AND platform='identity' RETURNING id,fingerprint`, userID).Scan(&deviceID, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return fingerprint, storage.RecordAuditOutcomeTx(tx, actor, "identity.reset", "", deviceID, "success", reason, requestID)
}

// stripPasswordWrapTx serves account recovery and an administrator password reset: whoever sets the
// new password cannot re-wrap the identity, so only its password copy goes. The identity, its envelopes
// and its recovery-code copy stay; another browser or the recovery code still holds it. Link requests
// go too: they belong to sessions the reset revokes.
func stripPasswordWrapTx(tx *sql.Tx, userID, actor, requestID string) error {
	if _, err := tx.Exec(`DELETE FROM link_requests WHERE user_id=?`, userID); err != nil {
		return err
	}
	var deviceID string
	err := tx.QueryRow(`UPDATE user_identities SET wrap_alg=?,wrapped_private_key=X'',updated_at=? WHERE user_id=? AND wrap_alg=? RETURNING device_id`, deviceOnlyWrapAlg, time.Now().UTC().Format(time.RFC3339), userID, identityWrapAlg).Scan(&deviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return storage.RecordAuditOutcomeTx(tx, actor, "identity.password_wrap.delete", "", deviceID, "success", "", requestID)
}

// afterPasswordVerified lets tests commit a concurrent change between a password
// verification and the transaction that acts on it. Always nil in production.
var afterPasswordVerified func()

// beforeSecretVerify lets tests count the sign-in and recovery attempts that reach secret
// verification. Always nil in production.
var beforeSecretVerify func()
