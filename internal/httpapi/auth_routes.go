package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/appversion"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

var errSetupDone = errors.New("setup already completed")

var dummyMu sync.Mutex
var dummyHash string
var loginLockout = auth.NewLockout(3, 15*time.Minute, 50000)
var recoveryLockout = auth.NewLockout(3, 60*time.Minute, 50000)
var hashDummySecret = auth.HashAuthSecret

func authBusy(w http.ResponseWriter, r *http.Request, message string) {
	w.Header().Set("Retry-After", "60")
	WriteError(w, r, http.StatusServiceUnavailable, "temporarily_unavailable", message)
}

func dummyVerifier() (string, error) {
	dummyMu.Lock()
	defer dummyMu.Unlock()
	if dummyHash != "" {
		return dummyHash, nil
	}
	h, err := hashDummySecret(strings.Repeat("0", 64))
	if err != nil {
		return "", err
	}
	dummyHash = h
	return dummyHash, nil
}

// singleModeOnly answers 404 in multi mode (tenancy N5), before the body is read, for a route that sets
// up or configures a single-tenant install (first-run setup, the admin SSO writes, apply-setup) or that
// takes a password or a recovery code. A hosted install takes its identity provider from the
// environment, and everybody, staff administrators included, signs in and confirms with KyIdentity.
// refuseSingleModeRoutes answers first for a process in multi mode; this also covers the recorded mode.
func singleModeOnly(db *sql.DB, next http.Handler) http.Handler { return singleModeRoute{db, next} }

type singleModeRoute struct {
	db   *sql.DB
	next http.Handler
}

func (s singleModeRoute) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tenancy, err := storage.TenancyOf(s.db)
	switch {
	case err != nil:
		WriteError(w, r, 500, "internal", "internal server error")
	case hostedClient(tenancy):
		WriteError(w, r, 404, "not_found", "not found")
	default:
		s.next.ServeHTTP(w, r)
	}
}

// refuseSingleModeRoutes gives everybody the 404 of mux's singleModeOnly routes in multi mode ahead of
// next: before a size check, admission, a rate limit, a sign-in or the database.
func refuseSingleModeRoutes(mux *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostedClient(storage.Tenancy{}) {
			if h, pattern := mux.Handler(r); pattern != "" {
				if _, single := h.(singleModeRoute); single {
					r.Pattern = pattern // for the access log
					WriteError(w, r, 404, "not_found", "not found")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// hostedClient: the browser runs its hosted key rules (owner D8: verified recipients, no unpinned
// steward). The process's own KYNOTES_TENANCY counts as well as the recorded mode, so a database
// writer can add the rules but never remove them; startup refuses a recorded mode that differs.
func hostedClient(recorded storage.Tenancy) bool {
	return recorded.Multi() || os.Getenv("KYNOTES_TENANCY") == "multi"
}

func AuthRoutes(mux RouteMux, db *sql.DB, cfg config.Config) {
	mux.HandleFunc("GET /api/v1/theme", func(w http.ResponseWriter, r *http.Request) {
		var theme string
		if db.QueryRow(`SELECT value FROM server_settings WHERE key='default_theme'`).Scan(&theme) != nil {
			theme = "Patina Ky"
		}
		writeJSON(w, map[string]string{"defaultTheme": theme})
	})
	mux.HandleFunc("GET /api/theme", func(w http.ResponseWriter, r *http.Request) {
		var theme string
		if db.QueryRow(`SELECT value FROM server_settings WHERE key='default_theme'`).Scan(&theme) != nil {
			theme = "Patina Ky"
		}
		writeJSON(w, map[string]string{"defaultTheme": theme})
	})

	handleSetupCheck := func(w http.ResponseWriter, r *http.Request) {
		var count int
		_ = db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count)
		writeJSON(w, map[string]any{"setupRequired": count == 0})
	}
	mux.Handle("GET /api/v1/setup", singleModeOnly(db, http.HandlerFunc(handleSetupCheck)))
	mux.Handle("GET /api/setup", singleModeOnly(db, http.HandlerFunc(handleSetupCheck)))

	type setupAccount struct {
		Username   string `json:"username"`
		AuthSecret string `json:"authSecret"`
		LoginSalt  string `json:"loginSalt"`
		Iterations int    `json:"iterations"`
	}
	valid := func(a *setupAccount) bool {
		a.Username = strings.ToLower(strings.TrimSpace(a.Username))
		return a.Username != "" && !storage.ReservedUsername(a.Username) && len(a.AuthSecret) == 64 && a.LoginSalt != "" && a.Iterations >= auth.LoginIterations && a.Iterations <= 1000000
	}
	// First-run setup creates the administrator account and the everyday account that writes notes,
	// both with passwords the person at setup chose, and signs this browser in as the administrator.
	handleSetupInit := func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Admin, Everyday *setupAccount
			SetupToken      string `json:"setupToken"`
		}
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || in.Admin == nil || in.Everyday == nil || !valid(in.Admin) || !valid(in.Everyday) || in.Admin.Username == in.Everyday.Username {
			WriteError(w, r, 400, "invalid_request", "an administrator and an everyday account with different usernames are required")
			return
		}
		if !setupTokenMatches(cfg.DataDir, in.SetupToken) {
			var count int
			if db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count) == nil && count > 0 {
				WriteError(w, r, http.StatusForbidden, "setup_completed", "setup has already been completed")
				return
			}
			WriteError(w, r, http.StatusForbidden, "setup_token_invalid", "the setup token is missing or wrong; read it from secrets/setup.token in the data directory")
			return
		}
		accountIDs := [2]string{}
		for i := range accountIDs {
			id, err := ids.Mint("usr")
			if err != nil {
				WriteError(w, r, 500, "internal", "failed to mint user id")
				return
			}
			accountIDs[i] = id
		}
		now := time.Now().UTC().Format(time.RFC3339)
		err := dbTx(db, func(tx *sql.Tx) error {
			var count int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return errSetupDone
			}
			for i, a := range []*setupAccount{in.Admin, in.Everyday} {
				kind := []string{"admin", "user"}[i]
				hash, err := auth.HashAuthSecret(a.AuthSecret)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'active',?,?)`, accountIDs[i], a.Username, hash, a.LoginSalt, a.Iterations, kind, kind, now, now); err != nil {
					return err
				}
			}
			if err := storage.RecordAuditOutcomeTx(tx, accountIDs[0], "setup.initialized", "", accountIDs[1], "success", "", RequestID(r)); err != nil {
				return err
			}
			// One use: a failed commit leaves no token, and the next start mints a new one.
			if err := os.Remove(SetupTokenPath(cfg.DataDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			return nil
		})
		if errors.Is(err, errSetupDone) {
			WriteError(w, r, http.StatusForbidden, "setup_completed", "setup has already been completed")
			return
		}
		if errors.Is(err, auth.ErrBusy) {
			authBusy(w, r, "setup temporarily unavailable")
			return
		}
		if err != nil {
			writeInternal(w, r, "setup.create", err)
			return
		}
		s, err := auth.MintSession(db, w, accountIDs[0], cfg.Server.DevInsecureCookies, time.Now().UTC())
		if err != nil {
			WriteError(w, r, 500, "internal", "failed to create session")
			return
		}
		writeJSON(w, map[string]any{
			"ok":            true,
			"user":          map[string]string{"id": accountIDs[0], "role": "admin", "accountKind": "admin", "username": in.Admin.Username},
			"everyday":      map[string]string{"id": accountIDs[1], "username": in.Everyday.Username},
			"expiresAt":     s.ExpiresAt.UTC().Format(time.RFC3339),
			"hardExpiresAt": s.HardExpiresAt.UTC().Format(time.RFC3339),
			"sessionMark":   auth.SessionMark(s.ID),
		})
	}
	mux.Handle("POST /api/v1/setup", singleModeOnly(db, http.HandlerFunc(handleSetupInit)))
	mux.Handle("POST /api/setup", singleModeOnly(db, http.HandlerFunc(handleSetupInit)))

	handleLoginParams := func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username string `json:"username"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || strings.TrimSpace(in.Username) == "" {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var salt string
		var iterations int
		if err := db.QueryRow(`SELECT login_salt,login_iterations FROM users WHERE username=?`, strings.ToLower(in.Username)).Scan(&salt, &iterations); err != nil {
			if !errors.Is(err, sql.ErrNoRows) {
				writeUnavailable(w, r, "auth.login_params", err)
				return
			}
			salt = auth.SyntheticLoginSalt(cfg.Secrets.ServerSaltKey, in.Username)
			iterations = 600000
		}
		writeJSON(w, map[string]any{"loginSalt": salt, "iterations": iterations})
	}
	mux.Handle("POST /api/v1/auth/login-params", singleModeOnly(db, http.HandlerFunc(handleLoginParams)))
	mux.Handle("POST /api/auth/login-params", singleModeOnly(db, http.HandlerFunc(handleLoginParams)))

	handleLogin := func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username   string `json:"username"`
			AuthSecret string `json:"authSecret"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Username == "" || len(in.AuthSecret) != 64 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		key := strings.ToLower(in.Username) + "\x00" + auth.ClientIP(r)
		// Reserved before the lookup and verification, so concurrent guesses (an office network
		// skips the per-IP bucket that used to space them) cannot all pass the lockout at once.
		loginLockout := loginLockout.For(db, "login")
		if !loginLockout.Reserve(key, time.Now().UTC()) {
			if err := loginLockout.Err(); err != nil {
				writeUnavailable(w, r, "auth.login", err)
				return
			}
			WriteError(w, r, 429, "rate_limited", "login temporarily unavailable")
			return
		}
		var id, stored, status, role, kind string
		var known int
		err := db.QueryRow(`SELECT id,auth_secret_hash,status,role,account_kind,password_admin_known FROM users WHERE username=?`, strings.ToLower(in.Username)).Scan(&id, &stored, &status, &role, &kind, &known)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			loginLockout.Release(key)
			writeUnavailable(w, r, "auth.login", err)
			return
		}
		if err != nil {
			stored, err = dummyVerifier()
			if err != nil {
				auth.DummyVerify()
				loginLockout.Release(key)
				if errors.Is(err, auth.ErrBusy) {
					authBusy(w, r, "login temporarily unavailable")
					return
				}
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
		}
		if beforeSecretVerify != nil {
			beforeSecretVerify()
		}
		verifyErr := auth.VerifyAuthSecret(in.AuthSecret, stored)
		if errors.Is(verifyErr, auth.ErrBusy) {
			loginLockout.Release(key)
			authBusy(w, r, "login temporarily unavailable")
			return
		}
		if err != nil || verifyErr != nil || status != "active" {
			// The reservation stands as the failure.
			WriteError(w, r, 401, "unauthenticated", "invalid credentials")
			return
		}
		loginLockout.Success(key)
		if afterPasswordVerified != nil {
			afterPasswordVerified()
		}
		tenancy, err := storage.TenancyOfContext(r.Context(), db)
		if err != nil {
			writeUnavailable(w, r, "auth.login", err)
			return
		}
		// Bound to the verified hash: a password changed since then mints nothing and returns no identity.
		var identity map[string]string
		s, err := auth.MintPasswordSession(db, w, id, stored, cfg.Server.DevInsecureCookies, time.Now().UTC(), func(tx *sql.Tx) (err error) {
			if kind != auth.KindEveryday {
				return nil // an administrator account holds no identity
			}
			identity, err = loadIdentity(tx, id, true)
			return err
		})
		if errors.Is(err, auth.ErrSessionInvalid) {
			WriteError(w, r, 401, "unauthenticated", "invalid credentials")
			return
		}
		if err != nil {
			writeUnavailable(w, r, "auth.login", err)
			return
		}
		recordAudit(db, id, "auth.login", "", "", RequestID(r))
		user := map[string]string{"id": id, "role": role, "accountKind": kind}
		if hostedClient(tenancy) {
			user["tenancy"] = "multi"
		}
		out := map[string]any{"user": user, "passwordChangeRequired": known != 0, "expiresAt": s.ExpiresAt.UTC().Format(time.RFC3339), "hardExpiresAt": s.HardExpiresAt.UTC().Format(time.RFC3339), "sessionMark": auth.SessionMark(s.ID)}
		if identity != nil {
			out["identity"] = identity
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, out)
	}
	mux.Handle("POST /api/v1/auth/login", singleModeOnly(db, http.HandlerFunc(handleLogin)))
	mux.Handle("POST /api/auth/login", singleModeOnly(db, http.HandlerFunc(handleLogin)))

	handleSession := auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		var username string
		if err := db.QueryRow(`SELECT username FROM users WHERE id=?`, s.UserID).Scan(&username); err != nil && !errors.Is(err, sql.ErrNoRows) {
			auth.SessionUnavailable(w)
			return
		}
		role, err := auth.SessionRole(db, s)
		if errors.Is(err, sql.ErrNoRows) {
			WriteError(w, r, 401, "unauthenticated", "session no longer active")
			return
		}
		if err != nil {
			auth.SessionUnavailable(w)
			return
		}
		tenancy, err := storage.TenancyOfContext(r.Context(), db)
		if err != nil {
			WriteError(w, r, 500, "internal", "session metadata unavailable")
			return
		}
		multi := hostedClient(tenancy)
		user := map[string]string{"id": s.UserID, "role": role, "username": username, "accountKind": s.AccountKind}
		if multi {
			user["tenancy"] = "multi"
		}
		auth.RefreshSessionCookies(w, r, s, cfg.Server.DevInsecureCookies, multi, time.Now().UTC())
		// The About window's version badge: signed-in callers only.
		out := map[string]any{"version": appversion.String(), "sso": s.SSOIssuer != "", "user": user, "passwordChangeRequired": s.PasswordChangeRequired, "expiresAt": s.ExpiresAt.UTC().Format(time.RFC3339), "hardExpiresAt": s.HardExpiresAt.UTC().Format(time.RFC3339), "sessionMark": auth.SessionMark(s.ID)}
		// Hosted member: the coordinates a cached app key is scoped to. A wrong answer only drops the cache.
		var org string
		if s.ExportOnly {
			out["exportOnly"] = true
			// Why, for the page's words: "suspended" is a paused plan, "active" one that was paid since.
			var status string
			if err := db.QueryRow(`SELECT o.status FROM users u JOIN orgs o ON o.id=u.org_id WHERE u.id=?`, s.UserID).Scan(&status); err != nil {
				auth.SessionUnavailable(w)
				return
			}
			out["organizationStatus"] = status
		}
		if hostedClient(tenancy) && s.SSOIssuer != "" && s.AccountKind == auth.KindEveryday && db.QueryRow(`SELECT org_id FROM users WHERE id=?`, s.UserID).Scan(&org) == nil {
			out["keyringScope"] = []string{s.SSOIssuer, org, s.SSOSubject, s.SSOClientID}
		}
		writeJSON(w, out)
	}))
	sessionCheck := auth.SayEnded(db, cfg.Server.DevInsecureCookies, handleSession)
	mux.Handle("GET /api/v1/auth/session", sessionCheck)
	mux.Handle("GET /api/auth/session", sessionCheck)

	handleLogout := auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		// A device credential presented with the cookie would outlive this sign-out: refuse rather
		// than report success. Devices end through DELETE /devices/{id} or their own sign-in's logout.
		if auth.HasDeviceHeaders(r) {
			WriteError(w, r, 400, "invalid_request", "a device credential cannot be signed out here; nothing was signed out")
			return
		}
		s, _ := auth.SessionFromContext(r)
		if err := auth.RevokeSession(db, s); err != nil {
			// The session is still live: keep the cookies so a retry really ends it.
			signOutUnfinished(w, r)
			return
		}
		secure := !cfg.Server.DevInsecureCookies
		clearCookie(w, "kynotes_session", true, secure)
		clearCookie(w, "csrf_token", false, secure)
		auth.ForgetLastSession(w, r, secure)
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.Handle("POST /api/v1/auth/logout", handleLogout)
	mux.Handle("POST /api/auth/logout", handleLogout)
	var changePassword http.HandlerFunc
	changePassword = func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		// An administrator who set an SSO account's password could otherwise clear the fence by
		// changing it; only the identity provider's user can confirm with KySignOn.
		confirmed, _ := r.Context().Value(ssoConfirmedKey{}).(bool)
		if !confirmed {
			fenced, err := adminKnownSSOAccount(db, s.UserID)
			if err != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			if fenced && s.SSOIssuer == "" {
				WriteError(w, r, 409, "sso_sign_in_required", "sign in with "+identityBrandName(isHostedRequest(r.Context(), db))+" to change a password an administrator set")
				return
			}
			if fenced {
				auth.RequireSSOUserStepUp(db, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					changePassword(w, r.WithContext(context.WithValue(r.Context(), ssoConfirmedKey{}, true)))
				}), w, r)
				return
			}
		}
		var in struct {
			CurrentAuthSecret, NewAuthSecret, NewLoginSalt string
			WrappedIdentityKey                             string `json:"wrappedIdentityKey"`
			IdentityDeviceID                               string `json:"identityDeviceId"`
			Iterations                                     int    `json:"iterations"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.CurrentAuthSecret) != 64 || len(in.NewAuthSecret) != 64 || in.NewLoginSalt == "" || in.Iterations < auth.LoginIterations || in.Iterations > 1000000 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var wrapped []byte
		if (in.WrappedIdentityKey == "") != (in.IdentityDeviceID == "") {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if in.WrappedIdentityKey != "" {
			var ok bool
			if wrapped, ok = decodeWrappedIdentity(in.WrappedIdentityKey); !ok {
				WriteError(w, r, 400, "invalid_request", "invalid request")
				return
			}
		}
		// Shares the step-up budget: both verify the current password for a live session.
		key := s.UserID + "\x00" + auth.ClientIP(r)
		loginLockout := loginLockout.For(db, "login")
		if !loginLockout.Try(key, time.Now().UTC()) {
			if err := loginLockout.Err(); err != nil {
				writeUnavailable(w, r, "auth.password_check", err)
				return
			}
			WriteError(w, r, 429, "rate_limited", "try again later")
			return
		}
		var stored string
		err := db.QueryRow(`SELECT auth_secret_hash FROM users WHERE id=? AND status='active'`, s.UserID).Scan(&stored)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			loginLockout.ReleasePending(key)
			writeUnavailable(w, r, "auth.password_check", err)
			return
		}
		verifyErr := auth.VerifyAuthSecret(in.CurrentAuthSecret, stored)
		if errors.Is(verifyErr, auth.ErrBusy) {
			loginLockout.ReleasePending(key)
			authBusy(w, r, "password change temporarily unavailable")
			return
		}
		if err != nil || verifyErr != nil {
			if err != nil {
				loginLockout.ReleasePending(key)
			}
			loginLockout.Fail(key, time.Now().UTC())
			WriteError(w, r, 401, "unauthenticated", "current password is incorrect")
			return
		}
		loginLockout.Success(key)
		if afterPasswordVerified != nil {
			afterPasswordVerified()
		}
		hash, err := auth.HashAuthSecret(in.NewAuthSecret)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		// The identity is re-wrapped under the new userKEK in the same commit, or the change is refused.
		now := time.Now().UTC().Format(time.RFC3339)
		err = requestOrgTx(db, r, func(tx *sql.Tx) error {
			// Recovery or another password change may have committed since the verify.
			current, err := auth.RecheckSessionTx(tx, s, time.Now().UTC())
			if err != nil {
				return err
			}
			if current != stored {
				return errPasswordChanged
			}
			if fenced, err := adminKnownSSOAccount(tx, s.UserID); err != nil {
				return err
			} else if fenced && !confirmed {
				return errSSOConfirmationRequired
			}
			var identities int
			// Only a password-wrapped identity moves with the password; a device-only one is not touched.
			if err := tx.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id=? AND wrap_alg=?`, s.UserID, identityWrapAlg).Scan(&identities); err != nil {
				return err
			}
			// An old client must not orphan a password copy; a new one may only re-add a stripped one (below).
			if identities == 1 && wrapped == nil {
				return errIdentityRewrap
			}
			if _, err := tx.Exec(`UPDATE users SET auth_secret_hash=?,login_salt=?,login_iterations=?,password_admin_known=0,updated_at=? WHERE id=?`, hash, in.NewLoginSalt, in.Iterations, now, s.UserID); err != nil {
				return err
			}
			// A step-up proved the old password; it must not authorize an identity wrapped under it.
			if _, err := tx.Exec(`UPDATE sessions SET stepup_at='' WHERE user_id=?`, s.UserID); err != nil {
				return err
			}
			// Whoever knew the old password keeps nothing: other sessions and device credentials end
			// here, as on deactivation. The identity is not a credential.
			sessions, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at=''`, now, s.UserID, s.ID)
			if err != nil {
				return err
			}
			if err := storage.EndPushTx(tx, s.UserID, s.ID); err != nil {
				return err
			}
			devices, err := tx.Exec(`UPDATE devices SET revoked_at=? WHERE user_id=? AND platform<>'identity' AND revoked_at=''`, now, s.UserID)
			if err != nil {
				return err
			}
			ns, _ := sessions.RowsAffected()
			nd, _ := devices.RowsAffected()
			if err := storage.RecordAuditOutcomeTx(tx, s.UserID, "account.password_change", "", "", "success", fmt.Sprintf("sessions_revoked=%d,devices_revoked=%d", ns, nd), RequestID(r)); err != nil {
				return err
			}
			if wrapped == nil {
				return nil
			}
			// Bound to the identity the client unwrapped, so a concurrent re-create is not overwritten.
			// Re-wrap the password copy, or re-add the one a reset stripped.
			guard := `i.wrap_alg='` + identityWrapAlg + `'`
			if identities == 0 {
				guard = passwordCopyAddableSQL
			}
			res, err := tx.Exec(`UPDATE user_identities AS i SET wrapped_private_key=?,wrap_alg=?,updated_at=? WHERE i.user_id=? AND i.device_id=? AND `+guard, wrapped, identityWrapAlg, now, s.UserID, in.IdentityDeviceID)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return errIdentityRewrap
			}
			if identities == 0 {
				return storage.RecordAuditOutcomeTx(tx, s.UserID, "identity.password_wrap.create", "", in.IdentityDeviceID, "success", "password_change", RequestID(r))
			}
			return nil
		})
		if errors.Is(err, auth.ErrSessionInvalid) {
			auth.WriteAuthError(w, "unauthenticated", "authentication required")
			return
		}
		if errors.Is(err, errPasswordChanged) {
			WriteError(w, r, 401, "unauthenticated", "current password is incorrect")
			return
		}
		if errors.Is(err, errIdentityRewrap) {
			WriteError(w, r, 409, "identity_rewrap_required", "reload "+appBrandName(isHostedRequest(r.Context(), db))+" and change the password again")
			return
		}
		if errors.Is(err, errSSOConfirmationRequired) {
			WriteError(w, r, 409, "sso_sign_in_required", "sign in with "+identityBrandName(isHostedRequest(r.Context(), db))+" to change a password an administrator set")
			return
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	mux.Handle("POST /api/v1/auth/password", singleModeOnly(db, auth.RequireAccount(db, changePassword)))
	// Replaces a verifier stretched with fewer than auth.LoginIterations, once, from the browser that
	// just proved the password. It revokes nothing and keeps password_admin_known: no new party
	// learns anything, and a password change through here gains nothing POST /auth/password lacks.
	mux.Handle("POST /api/v1/auth/login-upgrade", singleModeOnly(db, auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var in struct {
			CurrentAuthSecret, NewAuthSecret, NewLoginSalt string
			WrappedIdentityKey                             string `json:"wrappedIdentityKey"`
			IdentityDeviceID                               string `json:"identityDeviceId"`
			Iterations                                     int    `json:"iterations"`
		}
		var wrapped []byte
		ok := json.NewDecoder(r.Body).Decode(&in) == nil && len(in.CurrentAuthSecret) == 64 && len(in.NewAuthSecret) == 64 && in.NewLoginSalt != "" &&
			in.Iterations >= auth.LoginIterations && in.Iterations <= 1000000 && (in.WrappedIdentityKey == "") == (in.IdentityDeviceID == "")
		if ok && in.WrappedIdentityKey != "" {
			wrapped, ok = decodeWrappedIdentity(in.WrappedIdentityKey)
		}
		if !ok {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		key := s.UserID + "\x00" + auth.ClientIP(r)
		loginLockout := loginLockout.For(db, "login")
		if !loginLockout.Try(key, time.Now().UTC()) {
			if err := loginLockout.Err(); err != nil {
				writeUnavailable(w, r, "auth.password_check", err)
				return
			}
			WriteError(w, r, 429, "rate_limited", "try again later")
			return
		}
		var stored string
		err := db.QueryRow(`SELECT auth_secret_hash FROM users WHERE id=? AND status='active'`, s.UserID).Scan(&stored)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			loginLockout.ReleasePending(key)
			writeUnavailable(w, r, "auth.password_check", err)
			return
		}
		verifyErr := auth.VerifyAuthSecret(in.CurrentAuthSecret, stored)
		if errors.Is(verifyErr, auth.ErrBusy) {
			loginLockout.ReleasePending(key)
			authBusy(w, r, "upgrade temporarily unavailable")
			return
		}
		if err != nil || verifyErr != nil {
			if err != nil {
				loginLockout.ReleasePending(key)
			}
			loginLockout.Fail(key, time.Now().UTC())
			WriteError(w, r, 401, "unauthenticated", "current password is incorrect")
			return
		}
		loginLockout.Success(key)
		hash, err := auth.HashAuthSecret(in.NewAuthSecret)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		var from int
		err = requestOrgTx(db, r, func(tx *sql.Tx) error {
			current, err := auth.RecheckSessionTx(tx, s, time.Now().UTC())
			if err != nil {
				return err
			}
			if current != stored {
				return errPasswordChanged
			}
			if err := tx.QueryRow(`SELECT login_iterations FROM users WHERE id=?`, s.UserID).Scan(&from); err != nil {
				return err
			}
			// Already upgraded (another tab, or a retry after a lost response): nothing to do.
			if from >= auth.LoginIterations {
				return errUpgraded
			}
			var identities int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM user_identities WHERE user_id=? AND wrap_alg=?`, s.UserID, identityWrapAlg).Scan(&identities); err != nil {
				return err
			}
			// A password copy moves with the verifier or the upgrade is refused; none is added here.
			if (identities == 1) != (wrapped != nil) {
				return errIdentityRewrap
			}
			if _, err := tx.Exec(`UPDATE users SET auth_secret_hash=?,login_salt=?,login_iterations=?,updated_at=? WHERE id=?`, hash, in.NewLoginSalt, in.Iterations, now, s.UserID); err != nil {
				return err
			}
			if wrapped != nil {
				res, err := tx.Exec(`UPDATE user_identities SET wrapped_private_key=?,updated_at=? WHERE user_id=? AND device_id=? AND wrap_alg=?`, wrapped, now, s.UserID, in.IdentityDeviceID, identityWrapAlg)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n != 1 {
					return errIdentityRewrap
				}
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "account.login_upgrade", "", "", "success", fmt.Sprintf("iterations=%d,to=%d", from, in.Iterations), RequestID(r))
		})
		switch {
		case errors.Is(err, auth.ErrSessionInvalid):
			auth.WriteAuthError(w, "unauthenticated", "authentication required")
		case errors.Is(err, errPasswordChanged):
			WriteError(w, r, 401, "unauthenticated", "current password is incorrect")
		case errors.Is(err, errUpgraded):
			WriteError(w, r, 409, "already_exists", "the password is already stretched enough")
		case errors.Is(err, errIdentityRewrap):
			WriteError(w, r, 409, "identity_rewrap_required", "reload "+appBrandName(isHostedRequest(r.Context(), db))+" and sign in again")
		case err != nil:
			WriteError(w, r, 500, "internal", "internal server error")
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))))
	mux.Handle("POST /api/v1/auth/logout-all", auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		if time.Since(s.CreatedAt) >= 5*time.Minute {
			WriteError(w, r, 403, "forbidden", "re-authentication required")
			return
		}
		if e := dbTxContext(storage.OrgWrite(context.Background(), s.OrgID), db, func(tx *sql.Tx) error {
			if e := storage.NoteEndedSessionsTx(tx, `user_id=?`, s.UserID); e != nil {
				return e
			}
			if _, e := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=?`, time.Now().UTC().Format(time.RFC3339), s.UserID); e != nil {
				return e
			}
			return storage.EndPushTx(tx, s.UserID, "")
		}); e != nil {
			signOutUnfinished(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	// Step-up re-proves the login secret for this session. The browser derives
	// it from the typed password exactly as at login; the server never sees
	// the password.
	mux.Handle("POST /api/v1/auth/step-up", singleModeOnly(db, auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		var in struct {
			AuthSecret string `json:"authSecret"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.AuthSecret) != 64 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		s, _ := auth.SessionFromContext(r)
		key := s.UserID + "\x00" + auth.ClientIP(r)
		loginLockout := loginLockout.For(db, "login")
		if !loginLockout.Try(key, time.Now().UTC()) {
			if err := loginLockout.Err(); err != nil {
				writeUnavailable(w, r, "auth.step_up", err)
				return
			}
			recordAuditOutcome(db, s.UserID, "auth.step_up", "", "", "failure", "rate_limited", RequestID(r))
			WriteError(w, r, 429, "rate_limited", "try again later")
			return
		}
		var stored string
		err := db.QueryRow(`SELECT auth_secret_hash FROM users WHERE id=?`, s.UserID).Scan(&stored)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			loginLockout.ReleasePending(key)
			writeUnavailable(w, r, "auth.step_up", err)
			return
		}
		verifyErr := auth.VerifyAuthSecret(in.AuthSecret, stored)
		if errors.Is(verifyErr, auth.ErrBusy) {
			loginLockout.ReleasePending(key)
			authBusy(w, r, "step-up temporarily unavailable")
			return
		}
		if err != nil || verifyErr != nil {
			if err != nil {
				loginLockout.ReleasePending(key)
			}
			loginLockout.Fail(key, time.Now().UTC())
			recordAuditOutcome(db, s.UserID, "auth.step_up", "", "", "failure", "invalid_secret", RequestID(r))
			WriteError(w, r, 401, "unauthenticated", "invalid credentials")
			return
		}
		loginLockout.Success(key)
		if afterPasswordVerified != nil {
			afterPasswordVerified()
		}
		// Step-up and the identity it returns are bound to the hash just verified.
		var identity map[string]string
		err = requestOrgTx(db, r, func(tx *sql.Tx) error {
			now := time.Now().UTC()
			current, err := auth.RecheckSessionTx(tx, s, now)
			if err != nil {
				return err
			}
			if current != stored {
				return errPasswordChanged
			}
			if _, err := tx.Exec(`UPDATE sessions SET stepup_at=? WHERE id=?`, now.Format(time.RFC3339), s.ID); err != nil {
				return err
			}
			// SSO sessions never receive the wrapped identity (none exists for them in P1).
			if s.SSOIssuer == "" {
				identity, err = loadIdentity(tx, s.UserID, true)
			}
			return err
		})
		if errors.Is(err, auth.ErrSessionInvalid) || errors.Is(err, errPasswordChanged) {
			WriteError(w, r, 401, "unauthenticated", "invalid credentials")
			return
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		recordAudit(db, s.UserID, "auth.step_up", "", "", RequestID(r))
		if identity == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, map[string]any{"identity": identity})
	}))))

	mux.Handle("POST /api/v1/auth/recover", singleModeOnly(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username, RecoveryCode, NewAuthSecret, NewLoginSalt string
			Iterations                                          int `json:"iterations"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Username == "" || len(in.NewAuthSecret) != 64 || in.Iterations < auth.LoginIterations || in.Iterations > 1000000 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if _, e := auth.DeriveAuthSecret("", in.NewLoginSalt, in.Iterations); errors.Is(e, auth.ErrBusy) {
			authBusy(w, r, "recovery temporarily unavailable")
			return
		} else if e != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		key := strings.ToLower(in.Username) + "\x00" + auth.ClientIP(r)
		// Reserved before the lookup and verification, like login; a failure keeps it.
		recoveryLockout := recoveryLockout.For(db, "recovery")
		if !recoveryLockout.Reserve(key, time.Now().UTC()) {
			if err := recoveryLockout.Err(); err != nil {
				writeUnavailable(w, r, "account.recovery", err)
				return
			}
			WriteError(w, r, 429, "rate_limited", "recovery temporarily unavailable")
			return
		}
		var uid, stored string
		e := db.QueryRow(`SELECT id,recovery_hash FROM users WHERE username=?`, strings.ToLower(in.Username)).Scan(&uid, &stored)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			recoveryLockout.Release(key)
			writeUnavailable(w, r, "account.recovery", e)
			return
		}
		if e != nil || stored == "" {
			auth.DummyVerify()
			WriteError(w, r, 401, "unauthenticated", "invalid recovery credentials")
			return
		}
		if beforeSecretVerify != nil {
			beforeSecretVerify()
		}
		if e := auth.VerifyRecoveryCode(in.RecoveryCode, stored); errors.Is(e, auth.ErrBusy) {
			recoveryLockout.Release(key)
			authBusy(w, r, "recovery temporarily unavailable")
			return
		} else if e != nil {
			WriteError(w, r, 401, "unauthenticated", "invalid recovery credentials")
			return
		}
		if afterPasswordVerified != nil {
			afterPasswordVerified()
		}
		newHash, e := auth.HashAuthSecret(in.NewAuthSecret)
		if e != nil {
			recoveryLockout.Release(key)
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		// The used code is replaced by a fresh one the server mints; it is
		// returned once in the response and never stored in the clear.
		nextCode, recoveryHash, e := auth.NewRecoveryCode()
		if e != nil {
			recoveryLockout.Release(key)
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		auditID, _ := ids.Mint("aud")
		e = dbTx(db, func(tx *sql.Tx) error {
			var status string
			// Only the request that still sees the verified code spends it.
			if e := tx.QueryRow(`UPDATE users SET auth_secret_hash=?,login_salt=?,login_iterations=?,recovery_hash=?,password_admin_known=0,updated_at=? WHERE id=? AND recovery_hash=? RETURNING id,status`, newHash, in.NewLoginSalt, in.Iterations, recoveryHash, now, uid, stored).Scan(&uid, &status); e != nil {
				return e
			}
			if status == storage.AccountPaused {
				return auth.ErrOrgStopped // rolled back: the code, the sign-ins and the keys wait for the return
			}
			if _, e := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=?`, now, uid); e != nil {
				return e
			}
			if e := storage.EndPushTx(tx, uid, ""); e != nil {
				return e
			}
			// The new password cannot re-wrap the identity: only its password copy goes (stripPasswordWrapTx),
			// before the copies are counted below.
			if e := stripPasswordWrapTx(tx, uid, uid, RequestID(r)); e != nil {
				return e
			}
			if _, e := tx.Exec(`UPDATE devices SET revoked_at=? WHERE user_id=? AND platform<>'identity'`, now, uid); e != nil {
				return e
			}
			// Their envelopes go with them, except the last copy of a notebook key.
			if _, e := deleteEnvelopesKeepingLastTx(tx, pairedDevices(uid), pairedDevices(uid)); e != nil {
				return e
			}
			_, e = tx.Exec(`INSERT INTO audit_events(id,user_id,event,container_id,object_id,created_at,at,outcome,actor_user_id,request_id,reason_code,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,`+storage.AuditOrgSQL+`)`, auditID, uid, "account.recovery", "", "", now, now, "success", uid, RequestID(r), "", uid)
			return e
		})
		if errors.Is(e, sql.ErrNoRows) {
			WriteError(w, r, 401, "unauthenticated", "invalid recovery credentials")
			return
		}
		if errors.Is(e, auth.ErrOrgStopped) { // told only to the holder of the right code
			recoveryLockout.Release(key)
			auth.SessionFailure(w, e)
			return
		}
		if e != nil {
			recoveryLockout.Release(key)
			writeUnavailable(w, r, "account.recovery", e)
			return
		}
		recoveryLockout.Success(key)
		writeJSON(w, map[string]string{"recoveryCode": nextCode})
	})))
}

// signOutUnfinished answers a sign-out whose revocation did not commit: every session it was to end
// still works, so it is not reported done and no cookie is cleared; trying again finishes it.
func signOutUnfinished(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "5")
	WriteError(w, r, http.StatusServiceUnavailable, "unavailable", "not signed out yet; try again")
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func clearCookie(w http.ResponseWriter, name string, httpOnly, secure bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: httpOnly, Secure: secure, SameSite: http.SameSiteLaxMode})
}

type ssoConfirmedKey struct{}

var errSSOConfirmationRequired = errors.New("KySignOn confirmation required")

// adminKnownSSOAccount: an administrator set the password of an account that signs in through
// KySignOn. Only a KySignOn confirmation may change it (a local-only account has no such proof).
func adminKnownSSOAccount(q interface {
	QueryRow(string, ...any) *sql.Row
}, userID string) (bool, error) {
	var n int
	err := q.QueryRow(`SELECT COUNT(*) FROM users WHERE id=? AND sso_subject<>'' AND password_admin_known=1`, userID).Scan(&n)
	return n > 0, err
}
