package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

type sessionKey struct{}
type deviceKey struct{}
type Device struct {
	ID, UserID, OrgID string
	Native            bool // minted by a native SSO sign-in (devices.sso_issuer<>'')
}

var deviceLockout = NewLockout(10, 15*time.Minute, 50000)

const (
	KindEveryday = "user"
	KindAdmin    = "admin"
)

// RequireAccount admits a live session of either kind, also one whose password must still change.
// Only the account's own routes use it: session, logout, password change and step-up.
func RequireAccount(db *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ctx, err := ResolveSessionCached(db, r, time.Now().UTC())
		if err != nil {
			SessionFailure(w, err)
			return
		}
		if refuseExportOnly(w, r, s) || refuseChangedSession(w, r, s) {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, sessionKey{}, s)))
	})
}

// refuseChangedSession answers 409 session_changed, before any handler runs, for a write whose
// page names another session than the one its cookie presents: a tab that signed out, or whose
// account another tab replaced, can then never act under the new sign-in. A request without the
// header (other clients, older pages) is checked as before. Reads are not refused.
func refuseChangedSession(w http.ResponseWriter, r *http.Request, s Session) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions || !namesOtherSession(r, s) {
		return false
	}
	WriteAuthError(w, "session_changed", "this page belongs to another sign-in; nothing was changed")
	return true
}

func namesOtherSession(r *http.Request, s Session) bool {
	mark := r.Header.Get(HeaderSessionMark)
	return mark != "" && subtle.ConstantTimeCompare([]byte(mark), []byte(SessionMark(s.ID))) != 1
}

// MayWriteContent reports, before a write's body is read, what RequireSession and CheckCSRF decide about
// a live session: they refuse the request again themselves.
func MayWriteContent(r *http.Request, s Session) bool {
	return s.AccountKind == KindEveryday && !s.PasswordChangeRequired && !s.ExportOnly && !namesOtherSession(r, s) && CheckCSRF(r) == nil
}

// RequireSession admits an everyday session on its own password: every content route.
func RequireSession(db *sql.DB, next http.Handler) http.Handler {
	return RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, _ := SessionFromContext(r); refuseSession(w, s, KindEveryday) {
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// RequireEveryday admits an everyday session even while its password must change. Only
// GET /api/v1/me/identity uses it: the change screen reads the live identity before the change.
func RequireEveryday(db *sql.DB, next http.Handler) http.Handler {
	return RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s, _ := SessionFromContext(r); refuseSession(w, Session{AccountKind: s.AccountKind}, KindEveryday) {
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// ExportRoutes are the routes an export_only session reaches (tenancy N11): its own session and
// sign-out, its identity, KyIdentity's key handoff, the recovery-code fetch and the browser-linking
// steps (so a fresh browser can open its key; it can never make or change one), the KySignOn
// confirmation those steps ask an SSO session for, and the reads the browser export makes.
// Everything else answers 403.
var ExportRoutes = map[string]bool{
	"GET /api/v1/auth/session": true, "GET /api/auth/session": true, "POST /api/v1/auth/logout": true, "POST /api/auth/logout": true,
	"POST /api/v1/auth/oidc/step-up": true, "GET /api/v1/auth/oidc/step-up/{id}": true, "DELETE /api/v1/auth/oidc/step-up/{id}": true,
	"POST /api/v1/auth/sso/keyring-binding": true, "POST /api/auth/sso/keyring-binding": true,
	"GET /api/v1/me/identity": true, "POST /api/v1/me/identity/recovery/fetch": true,
	"POST /api/v1/me/link-requests": true, "GET /api/v1/me/link-requests": true, "DELETE /api/v1/me/link-requests/{id}": true,
	"POST /api/v1/me/link-requests/{id}/claim": true, "POST /api/v1/me/link-requests/{id}/reveal": true,
	"POST /api/v1/me/link-requests/{id}/approve": true, "POST /api/v1/me/link-requests/{id}/collect": true,
	"GET /api/v1/containers": true, "GET /api/v1/containers/{id}/changes": true, "GET /api/v1/containers/{id}/envelopes": true,
	// The key pass reads these before it opens a shared notebook's key (Daybreak DB-H6).
	"GET /api/v1/containers/{id}/members": true, "GET /api/v1/users/{id}/identity": true,
	"GET /api/v1/objects/{id}": true, "GET /api/v1/objects/{id}/comments": true, "GET /api/v1/objects/{id}/attachments": true, "GET /api/v1/attachments/{id}": true,
}

func refuseExportOnly(w http.ResponseWriter, r *http.Request, s Session) bool {
	if !s.ExportOnly || ExportRoutes[r.Pattern] {
		return false
	}
	WriteAuthError(w, "export_only", "this sign-in can only export your notes")
	return true
}

// refuseSession answers for a session of the wrong kind, or one whose password someone else set.
func refuseSession(w http.ResponseWriter, s Session, kind string) bool {
	switch {
	case s.AccountKind != kind && kind == KindEveryday:
		WriteAuthError(w, "admin_account", "administrator accounts cannot open notes; sign in with your everyday account")
	case s.AccountKind != kind:
		WriteAuthError(w, "forbidden", "administrator access required")
	case s.PasswordChangeRequired:
		WriteAuthError(w, "password_change_required", "change the password an administrator set first")
	default:
		return false
	}
	return true
}

func RequireAdmin(db *sql.DB, next http.Handler) http.Handler {
	checked := RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := SessionFromContext(r)
		if refuseSession(w, s, KindAdmin) {
			return
		}
		role, err := SessionRole(db, s)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			SessionUnavailable(w)
			return
		}
		if role != "admin" {
			WriteAuthError(w, "forbidden", "administrator access required")
			return
		}
		next.ServeHTTP(w, r)
	}))
	// The body is read before the session is checked, so a request is authorized as of its last
	// byte: an administrator disabled while their request body was still arriving is refused,
	// instead of finishing it (re-enabling themselves). Admin bodies are small JSON, already capped.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxAdminBody+1))
			if err != nil || len(body) > maxAdminBody {
				WriteAuthError(w, "payload_too_large", "payload too large")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		// Always re-query the session after reading the request body so an administrator
		// disabled while their body was arriving is refused as of the last byte.
		checked.ServeHTTP(w, r.WithContext(WithoutCachedSession(r.Context())))
	})
}

const maxAdminBody = 1 << 20

// SessionRole applies the verified OIDC role ceiling to every SSO admin request.
// A local role edit or another login cannot turn a user-scoped SSO token into admin.
// db may be a transaction, so a mutation can recheck its caller where it writes.
func SessionRole(db interface {
	QueryRow(string, ...any) *sql.Row
}, s Session) (string, error) {
	var role string
	// N6 (tenancy): in multi mode an administrator account counts only in the staff org.
	err := db.QueryRow(`SELECT CASE WHEN u.role='admin' AND u.account_kind='admin' AND (s.sso_issuer='' OR s.sso_app_admin=1)
 AND (COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')<>'multi' OR u.org_id=(SELECT value FROM server_settings WHERE key='staff_org_id')) THEN 'admin' ELSE 'user' END
 FROM users u JOIN sessions s ON s.user_id=u.id WHERE s.id=? AND u.id=? AND s.revoked_at='' AND u.status='active'`, s.ID, s.UserID).Scan(&role)
	return role, err
}

// StepUpWindow is how long a re-proof of the login secret grants access to
// destructive admin routes.
const StepUpWindow = 10 * time.Minute

// RequireStepUp is RequireAdmin plus a recent re-proof of the login secret.
// One-way doors (pairing, key pinning, exporting recovery material) sit behind
// it, so a stolen admin cookie alone cannot open them.
func RequireStepUp(db *sql.DB, next http.Handler) http.Handler {
	return RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := SessionFromContext(r)
		if s.SSOIssuer != "" {
			requireSSOStepUp(db, s, stepUpAdmin, next, w, r)
			return
		}
		if !freshLocalProof(s) {
			WriteAuthError(w, "step_up_required", "re-enter your password to continue")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func freshLocalProof(s Session) bool {
	return !s.StepUpAt.IsZero() && time.Since(s.StepUpAt) <= StepUpWindow
}

// HasUserStepUp: a local session re-proved its login secret within StepUpWindow. SSO sessions
// fail; their proof is the IdP, not the password. Invitations need it only when they carry envelopes.
func HasUserStepUp(s Session) bool {
	return s.SSOIssuer == "" && freshLocalProof(s)
}

// RequireUserActionStepUp gates one-way doors on the caller's own account for every kind of
// session: a local session re-proves its password within StepUpWindow; an SSO session confirms this
// exact request with a fresh KySignOn proof (user scope: no administrator role involved).
func RequireUserActionStepUp(db *sql.DB, next http.Handler) http.Handler {
	return RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := SessionFromContext(r)
		if s.SSOIssuer != "" {
			requireSSOStepUp(db, s, stepUpUser, next, w, r)
			return
		}
		if !freshLocalProof(s) {
			WriteAuthError(w, "step_up_required", "re-enter your password to continue")
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// RequireSSOUserStepUp runs next only after a user-scope KySignOn confirmation of this exact request,
// for routes that need it only in some account states. s must be an SSO session.
func RequireSSOUserStepUp(db *sql.DB, s Session, next http.Handler, w http.ResponseWriter, r *http.Request) {
	requireSSOStepUp(db, s, stepUpUser, next, w, r)
}

// RecheckUserActionTx repeats, inside the write transaction, what RequireUserActionStepUp admitted.
// An SSO grant was consumed in its own transaction just before; the session must still be live.
func RecheckUserActionTx(tx *sql.Tx, s Session, now time.Time) error {
	if s.SSOIssuer == "" {
		return RecheckUserStepUpTx(tx, s, now)
	}
	_, _, err := liveSessionTx(tx, s, now)
	return err
}

func SessionFromContext(r *http.Request) (Session, bool) {
	s, ok := r.Context().Value(sessionKey{}).(Session)
	return s, ok
}
func RequireDevice(db *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, code := resolveDevice(db, r)
		if code == "" && d.Native && !NativeDeviceRoutes[r.Pattern] {
			code = codeUnauthenticated // as every browser route answers a device
		}
		if code != "" {
			writeDeviceFailure(w, code)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), deviceKey{}, d)))
	})
}

// RequireDeviceSignOut admits a live device of either kind, also while its org or its person is paused
// or the org's state is unknown: signing out is always possible. next only ever ends that device.
func RequireDeviceSignOut(db *sql.DB, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, code := resolveDevice(db, r)
		if d.ID == "" {
			writeDeviceFailure(w, code)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), deviceKey{}, d)))
	})
}

// RequireEither admits a device or an everyday session. A request with device headers is the
// device's alone: one that fails is refused, also when a cookie came with it.
func RequireEither(db *sql.DB, next http.Handler) http.Handler {
	device, session := RequireDevice(db, next), RequireSession(db, next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if HasDeviceHeaders(r) {
			device.ServeHTTP(w, r)
			return
		}
		session.ServeHTTP(w, r)
	})
}

// NativeDeviceRoutes are the routes a native device reaches: its own key and the content of every
// notebook its person is a member of, and its own sign-out. Sharing, members, devices, account and administration are the
// browser's. RequireDevice refuses a native device on any other route.
var NativeDeviceRoutes = map[string]bool{
	"POST /api/v1/auth/sso/keyring-binding": true, "POST /api/auth/sso/keyring-binding": true,
	"GET /api/v1/me/identity": true, "PUT /api/v1/me/identity": true,
	"GET /api/v1/sync/pending": true, "GET /api/v1/containers": true, "GET /api/v1/containers/{id}/changes": true,
	"GET /api/v1/containers/{id}/envelopes": true, "GET /api/v1/containers/{id}/members": true, "GET /api/v1/users/{id}/identity": true,
	"GET /api/v1/objects/{id}": true, "GET /api/v1/objects/{id}/conflicts": true, "GET /api/v1/conflicts/{id}": true,
	"GET /api/v1/objects/{id}/comments": true, "GET /api/v1/objects/{id}/attachments": true,
	"GET /api/v1/attachments/{id}": true, "GET /api/v1/attachments/{id}/preview": true,
	"HEAD /api/v1/containers/{id}/attachments/by-digest/{digest}": true, "GET /api/v1/uploads/{id}": true,

	"POST /api/v1/containers": true, "PATCH /api/v1/containers/{id}": true, "DELETE /api/v1/containers/{id}": true,
	"POST /api/v1/containers/{id}/key-rotations": true, // the first key of a notebook only its person is in
	"POST /api/v1/containers/{id}/objects":       true, "PUT /api/v1/objects/{id}": true, "DELETE /api/v1/objects/{id}": true,
	"POST /api/v1/conflicts/{id}/resolve": true, "POST /api/v1/objects/{id}/comments": true, "DELETE /api/v1/comments/{id}": true,
	"POST /api/v1/containers/{id}/uploads": true, "PATCH /api/v1/uploads/{id}": true, "POST /api/v1/uploads/{id}/finalize": true,
	"DELETE /api/v1/uploads/{id}": true, "POST /api/v1/objects/{id}/attachments": true, "DELETE /api/v1/objects/{id}/attachments/{attachmentId}": true,

	"POST /api/v1/devices/self/revoke": true, // RequireDeviceSignOut: its own sign-out
}

// RequireSessionOrNative admits an everyday session or a native device. A device paired by QR code
// reads only its selected notebooks, on the RequireEither routes, and is refused here.
func RequireSessionOrNative(db *sql.DB, next http.Handler) http.Handler {
	session := RequireSession(db, next)
	device := RequireNativeDevice(db, next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if HasDeviceHeaders(r) {
			device.ServeHTTP(w, r)
			return
		}
		session.ServeHTTP(w, r)
	})
}

// RequireNativeDevice admits only a device a native SSO sign-in minted; a paired one gets the
// generic 401 like any other caller.
func RequireNativeDevice(db *sql.DB, next http.Handler) http.Handler {
	return RequireDevice(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d, _ := DeviceFromContext(r); !d.Native {
			unauthenticated(w)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

// Device failure codes. Only a caller with the device's secret gets a code other than
// codeUnauthenticated, or codeUnavailable when the store failed: nothing else tells which device IDs
// exist. CodeDeviceRevoked and CodeSessionExpired answer a native SSO device (devices.sso_issuer<>”)
// alone, but every phone of a disabled or erased account, or of an org gone for good, hears
// CodeDeviceRevoked. Only CodeDeviceRevoked makes an app wipe its key: a stopped org, a paused account,
// an outage, an expired sign-in and a phone that was only unpaired never answer it.
const (
	codeUnauthenticated = "unauthenticated"
	CodeDeviceRevoked   = "device_revoked"
	CodeSessionExpired  = "session_expired"
	CodeOrgNotActive    = "org_not_active" // the org is stopped: 403, the device stays
	codeUnavailable     = "unavailable"    // the org is pending or the store failed: 503, the device stays
)

func writeDeviceFailure(w http.ResponseWriter, code string) {
	switch code {
	case codeUnavailable:
		SessionUnavailable(w)
	case CodeDeviceRevoked:
		WriteAuthError(w, code, "this device was signed out")
	case CodeSessionExpired:
		WriteAuthError(w, code, "sign in again")
	case CodeOrgNotActive:
		WriteAuthError(w, code, "this organisation is not active here")
	default:
		unauthenticated(w)
	}
}

// SessionFailure answers a failed session lookup: 401 only when signed out, 403 while the org is
// stopped or the account paused, 503 when the store failed.
func SessionFailure(w http.ResponseWriter, err error) {
	switch {
	case SignedOut(err):
		unauthenticated(w)
	case errors.Is(err, ErrOrgStopped):
		writeDeviceFailure(w, CodeOrgNotActive)
	default:
		SessionUnavailable(w)
	}
}

// SessionUnavailable answers a session or role lookup the store could not complete: 503, so a
// client keeps its key and its unsent edits and retries, instead of treating the outage as a sign-out.
func SessionUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	WriteAuthError(w, "unavailable", "temporarily unavailable, try again shortly")
}

func unauthenticated(w http.ResponseWriter) {
	WriteAuthError(w, "unauthenticated", "authentication required")
}

func WriteAuthError(w http.ResponseWriter, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	status := http.StatusUnauthorized
	switch code {
	case "forbidden", "step_up_required", "admin_account", "export_only", CodeOrgNotActive:
		status = http.StatusForbidden
	case "password_change_required", "session_changed":
		status = http.StatusConflict
	case "rate_limited":
		status = http.StatusTooManyRequests
	case "payload_too_large":
		status = http.StatusRequestEntityTooLarge
	case "unavailable":
		status = http.StatusServiceUnavailable
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message, "requestId": w.Header().Get("X-Request-Id")}})
}

// HasDeviceHeaders reports whether the request carries a device credential, or half of one.
func HasDeviceHeaders(r *http.Request) bool {
	return r.Header.Get("X-Kynotes-Device-Id") != "" || r.Header.Get("X-Kynotes-Device-Secret") != ""
}

// CheckDevice validates a paired-device credential for intake priority without updating lockouts or last_seen_at.
func CheckDevice(db *sql.DB, r *http.Request, now time.Time) (Device, bool) {
	d, code := lookupDevice(db, r, now, false)
	return d, code == ""
}

func resolveDevice(db *sql.DB, r *http.Request) (Device, string) {
	return lookupDevice(db, r, time.Now().UTC(), true)
}

const (
	// NativeDeviceIdle renews on use, at most every NativeDeviceRenewEvery, and never past NativeDeviceHard.
	NativeDeviceIdle       = 14 * 24 * time.Hour
	NativeDeviceHard       = 30 * 24 * time.Hour
	NativeDeviceRenewEvery = 5 * time.Minute
	// NativeDeviceTombstone outlives NativeDeviceHard: a revoked native device keeps answering
	// device_revoked this long after its revocation.
	NativeDeviceTombstone = storage.EndedDeviceKeep
)

// lookupDevice answers the live device, or a code. With a code the device is set only when nothing but
// its org's state or its person's pause stands in the way, for RequireDeviceSignOut.
func lookupDevice(db *sql.DB, r *http.Request, now time.Time, mutate bool) (Device, string) {
	id := r.Header.Get("X-Kynotes-Device-Id")
	secret := r.Header.Get("X-Kynotes-Device-Secret")
	if len(id) == 0 || len(id) > 128 || len(secret) > 512 {
		return Device{}, codeUnauthenticated
	}
	var d Device
	var stored, status, revoked, issuer, expires, hard, ssoSessionID, mode string
	var sID, sCreated, sExpires, sHard string
	var ssoIssuedAt int64
	var sExportOnly, orgState int
	// The org's state is judged once the secret checks out: a device of a pending or stopped org is
	// kept, and told so rather than answered as signed out.
	e := db.QueryRow(`SELECT d.id,d.user_id,d.secret_hash,u.status,d.revoked_at,u.org_id,d.sso_issuer,d.sso_issued_at,d.expires_at,d.hard_expires_at,d.sso_session_id,COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single'),COALESCE(s.id,''),COALESCE(s.created_at,''),COALESCE(s.expires_at,''),COALESCE(s.hard_expires_at,''),COALESCE(s.export_only,0),`+storage.OrgState("u.org_id")+` FROM devices d JOIN users u ON u.id=d.user_id AND u.account_kind='user' LEFT JOIN sessions s ON s.id=d.sso_session_id AND s.user_id=d.user_id AND s.revoked_at='' WHERE d.id=? AND d.platform<>'identity'`, id).Scan(&d.ID, &d.UserID, &stored, &status, &revoked, &d.OrgID, &issuer, &ssoIssuedAt, &expires, &hard, &ssoSessionID, &mode, &sID, &sCreated, &sExpires, &sHard, &sExportOnly, &orgState)
	sum := sha256.Sum256([]byte(secret))
	hash := "sha256:" + hex.EncodeToString(sum[:])
	if errors.Is(e, sql.ErrNoRows) { // its account or org may be gone for good: only its secret's holder learns it
		ended, err := storage.DeviceEnded(r.Context(), db, hash)
		switch {
		case err != nil:
			return Device{}, codeUnavailable
		case ended:
			return Device{}, CodeDeviceRevoked
		}
		return Device{}, codeUnauthenticated
	}
	if e != nil {
		return Device{}, codeUnavailable
	}
	native := issuer != ""
	d.Native = native
	multi := mode == "multi" || os.Getenv("KYNOTES_TENANCY") == "multi"
	// Whatever its state, a device that exists is judged only after the lockout and its secret: nobody else
	// learns that state, from the answer or from its time. An unknown ID takes no lockout entry, or
	// anybody could fill that table.
	lockout, key := deviceLockout.ForDevice(db, d.OrgID, id, ClientIP(r))
	right := subtle.ConstantTimeCompare([]byte(hash), []byte(stored)) == 1
	if mutate {
		right = lockout.Attempt(key, right, now)
		if lockout.Err() != nil { // the database could not answer: not a lock
			return Device{}, codeUnavailable
		}
	} else {
		right = right && !lockout.Locked(key, now)
	}
	if !right {
		return Device{}, codeUnauthenticated
	}
	if native {
		if code := nativeDeviceState(status, revoked, orgState, expires, hard, ssoIssuedAt, now); code != "" {
			return Device{}, code
		}
	} else {
		switch {
		case accountEnded(status) || orgState == storage.OrgStateDeleted:
			return Device{}, CodeDeviceRevoked
		case !standing(status) || revoked != "":
			return Device{}, codeUnauthenticated
		case ssoSessionID != "" && (sID == "" || !SessionLive(sCreated, sExpires, sHard, sExportOnly == 1, multi, now)):
			return Device{}, codeUnauthenticated
		case ssoSessionID == "" && multi:
			// In multi-tenant mode every device must be a native SSO device or bound to a live SSO session.
			return Device{}, codeUnauthenticated
		}
	}
	switch orgVerdict(status, orgState) {
	case nil:
	case ErrOrgUnknown:
		return d, codeUnavailable
	default:
		return d, CodeOrgNotActive
	}
	if mutate {
		_, _ = db.ExecContext(storage.AtomicWrite(context.Background()), `UPDATE devices SET last_seen_at=? WHERE id=?`, now.Format(time.RFC3339), d.ID)
		if native {
			renewNativeDevice(db, d.ID, expires, hard, ssoIssuedAt, now)
		}
	}
	return d, ""
}

const legacyNativeDeviceIdle = 30 * 24 * time.Hour

// effectiveNativeLimits parses stored RFC3339 native device limits and enforces the hosted 14 d
// idle / 30 d hard ceiling even on devices minted under the prior 30 d / 90 d limits.
func effectiveNativeLimits(expiresRaw, hardRaw string, issuedAt int64) (expires, hard time.Time, ok bool) {
	e, err1 := time.Parse(time.RFC3339, expiresRaw)
	h, err2 := time.Parse(time.RFC3339, hardRaw)
	if err1 != nil || err2 != nil {
		return time.Time{}, time.Time{}, false
	}
	if issuedAt > 0 {
		issued := time.Unix(issuedAt, 0).UTC()
		if h.After(issued.Add(NativeDeviceHard + SSOMaxPendingLoginLifetime)) {
			// Legacy 30 d / 90 d device: re-derive idle expiry from the implied last-activity time
			// under the old 30 d idle window before authenticating.
			if legacyIdle := e.Add(-legacyNativeDeviceIdle).Add(NativeDeviceIdle); legacyIdle.Before(e) {
				e = legacyIdle
			}
			h = issued.Add(NativeDeviceHard)
		}
	}
	if e.After(h) {
		e = h
	}
	return e, h, true
}

// nativeDeviceState is the verified-secret verdict on a native device: "" live, CodeDeviceRevoked
// within the tombstone window of its revocation (or as long as its account is disabled or erased, or once
// its org's purge has begun), CodeSessionExpired past its idle or hard limit, and codeUnauthenticated once
// the tombstone has lapsed or for an account status this version doesn't know.
func nativeDeviceState(status, revoked string, orgState int, expires, hard string, issuedAt int64, now time.Time) string {
	if accountEnded(status) || orgState == storage.OrgStateDeleted {
		return CodeDeviceRevoked
	}
	if !standing(status) {
		return codeUnauthenticated
	}
	if revoked != "" {
		at, err := time.Parse(time.RFC3339, revoked)
		if err != nil || now.Sub(at) > NativeDeviceTombstone {
			return codeUnauthenticated
		}
		return CodeDeviceRevoked
	}
	e, h, ok := effectiveNativeLimits(expires, hard, issuedAt)
	if !ok || !now.Before(e) || !now.Before(h) {
		return CodeSessionExpired
	}
	return ""
}

// renewNativeDevice pushes the idle limit out, capped by the hard one, when it moves at least
// NativeDeviceRenewEvery (or tightens pre-upgrade limits). A failed renewal only means the next use tries again.
func renewNativeDevice(db *sql.DB, id, expires, hard string, issuedAt int64, now time.Time) {
	storedE, err1 := time.Parse(time.RFC3339, expires)
	storedH, err2 := time.Parse(time.RFC3339, hard)
	e, h, ok := effectiveNativeLimits(expires, hard, issuedAt)
	if err1 != nil || err2 != nil || !ok {
		return
	}
	next := now.Add(NativeDeviceIdle)
	if next.After(h) {
		next = h
	}
	tightenHard := storedH.After(h)
	if tightenHard || storedE.Sub(next) >= NativeDeviceRenewEvery || next.Sub(e) >= NativeDeviceRenewEvery {
		if tightenHard {
			_, _ = db.ExecContext(storage.AtomicWrite(context.Background()), `UPDATE devices SET expires_at=?,hard_expires_at=? WHERE id=? AND revoked_at='' AND expires_at=? AND hard_expires_at=?`, next.UTC().Format(time.RFC3339), h.UTC().Format(time.RFC3339), id, expires, hard)
			return
		}
		_, _ = db.ExecContext(storage.AtomicWrite(context.Background()), `UPDATE devices SET expires_at=? WHERE id=? AND revoked_at='' AND expires_at=? AND hard_expires_at=?`, next.UTC().Format(time.RFC3339), id, expires, hard)
	}
}

type clientIPKey struct{}

// WithClientIP records the client address the HTTP layer resolved through trusted proxies.
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// ClientIP is the address lockouts key on: the one WithClientIP recorded, else the socket peer.
func ClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPKey{}).(string); ok {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return NormalizeIP(ip)
	}
	return host
}

// NormalizeIP folds an IPv6 address to its /64 so one host cannot rotate through its prefix.
func NormalizeIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	ip = ip.To16()
	for i := 8; i < len(ip); i++ {
		ip[i] = 0
	}
	return ip.String()
}
func CredentialUserID(r *http.Request) (string, bool) {
	c, ok := CallerFromContext(r)
	return c.UserID, ok
}

// Caller is who a RequireEither or RequireSessionOrNative request acts for.
type Caller struct {
	UserID, OrgID string
	DeviceID      string    // "" for a session
	CreatedAt     time.Time // of the session; zero for a device, so nothing that needs a fresh sign-in passes
}

func CallerFromContext(r *http.Request) (Caller, bool) {
	if d, ok := DeviceFromContext(r); ok {
		return Caller{UserID: d.UserID, OrgID: d.OrgID, DeviceID: d.ID}, true
	}
	s, ok := SessionFromContext(r)
	return Caller{UserID: s.UserID, OrgID: s.OrgID, CreatedAt: s.CreatedAt}, ok
}

// SelectingDevice returns the request's QR-paired device, which reads only the notebooks its person
// selected for it. A native device reads all of its person's, as their browser does.
func SelectingDevice(r *http.Request) (Device, bool) {
	d, ok := DeviceFromContext(r)
	return d, ok && !d.Native
}
func DeviceFromContext(r *http.Request) (Device, bool) {
	d, ok := r.Context().Value(deviceKey{}).(Device)
	return d, ok
}

var (
	ErrSessionInvalid = errors.New("session no longer valid")
	ErrStepUpInvalid  = errors.New("step-up no longer valid")
	// ErrPasswordAdminKnown: an administrator set the password, so proving it proves nothing about the user.
	ErrPasswordAdminKnown = errors.New("password known to an administrator")
)

// RecheckSessionTx repeats the session check inside the writing transaction: a
// revocation or password change can commit between the middleware and the write.
// It returns the user's current password verifier for the caller to compare.
func RecheckSessionTx(tx *sql.Tx, s Session, now time.Time) (passwordHash string, err error) {
	_, passwordHash, err = liveSessionTx(tx, s, now)
	return passwordHash, err
}

// RecheckUserStepUpTx re-proves, inside the writing transaction, what HasUserStepUp or the
// local path of RequireUserActionStepUp authorized: the session is live, its step-up is the one
// the middleware read and still in window, the password it proved is current, and nobody else
// knows it.
func RecheckUserStepUpTx(tx *sql.Tx, s Session, now time.Time) error {
	stepUp, passwordHash, err := liveSessionTx(tx, s, now)
	if err != nil {
		return err
	}
	if s.passwordHash == "" || passwordHash != s.passwordHash || stepUp != s.stepUpRaw || s.StepUpAt.IsZero() || now.Sub(s.StepUpAt) > StepUpWindow {
		return ErrStepUpInvalid
	}
	var adminKnown int
	if err := tx.QueryRow(`SELECT password_admin_known FROM users WHERE id=?`, s.UserID).Scan(&adminKnown); err != nil {
		return err
	}
	if adminKnown != 0 {
		return ErrPasswordAdminKnown
	}
	return nil
}

func liveSessionTx(tx *sql.Tx, s Session, now time.Time) (stepUp, passwordHash string, err error) {
	var created, expires, hard, mode string
	var exportOnly int
	err = tx.QueryRow(`SELECT s.stepup_at,s.created_at,s.expires_at,s.hard_expires_at,s.export_only,u.auth_secret_hash,COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single') FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=? AND s.user_id=? AND s.revoked_at='' AND u.status='active'`, s.ID, s.UserID).Scan(&stepUp, &created, &expires, &hard, &exportOnly, &passwordHash, &mode)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrSessionInvalid
	}
	if err != nil {
		return "", "", err
	}
	multi := mode == "multi" || os.Getenv("KYNOTES_TENANCY") == "multi"
	_, effectiveExpires, effectiveHard, ok := sessionBounds(created, expires, hard, exportOnly == 1, multi)
	if !ok || sessionExpired(now, effectiveExpires, effectiveHard, multi) {
		return "", "", ErrSessionInvalid
	}
	return stepUp, passwordHash, nil
}
