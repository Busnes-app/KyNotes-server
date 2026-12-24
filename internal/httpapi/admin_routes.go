package httpapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

var supportedThemes = map[string]bool{"Dark Matter": true, "Light Matter": true, "Tropics": true, "Tropic Night": true, "Ocean": true, "Coffee": true, "White Cliffs": true, "Cyber Punk": true, "Neon Purple": true, "Space": true, "Sky": true, "Forest": true, "Sun": true, "Patina Ky": true, "Polished Ky": true}

func recordAudit(db *sql.DB, actor, event, container, object, requestID string) {
	recordAuditOutcome(db, actor, event, container, object, "success", "", requestID)
}

// recordAuditOutcome writes one flat audit row. outcome is "success",
// "failure" or "denied"; reason is operator-facing text already bounded by the caller and
// never a secret.
func recordAuditOutcome(db *sql.DB, actor, event, container, object, outcome, reason, requestID string) {
	_ = storage.RecordAuditOutcome(db, actor, event, container, object, outcome, reason, requestID)
}

// AdminRoutes exposes metadata-only administration. It never returns secrets,
// ciphertext, request bodies, or raw process logs.
func AdminRoutes(mux RouteMux, db *sql.DB, ssoStore *sso.Store, cfg config.Config) {
	viaProxy := forwardedFromProxy(cfg)
	registerStaffOrgs(mux, db, cfg)
	mux.Handle("POST /api/v1/admin/teams", singleModeOnly(db, auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var in struct {
			OwnerUserID string `json:"ownerUserId"`
		}
		// The team has no name and no key until its owner's browser opens it.
		if json.NewDecoder(r.Body).Decode(&in) != nil || ids.Validate("usr", in.OwnerUserID) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		teamID, _ := ids.Mint("cnt")
		membershipID, _ := ids.Mint("mem")
		now := time.Now().UTC().Format(time.RFC3339)
		err := dbTx(db, func(tx *sql.Tx) error {
			var ok bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND status='active' AND account_kind='user')`, in.OwnerUserID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return sql.ErrNoRows
			}
			if _, e := tx.Exec(`INSERT INTO containers(id,kind,owner_user_id,change_seq,meta_ciphertext,meta_version,created_at,updated_at,org_id) VALUES(?,?,?,?,?,?,?,?,(SELECT org_id FROM users WHERE id=?))`, teamID, "team", in.OwnerUserID, 1, []byte{}, 0, now, now, in.OwnerUserID); e != nil {
				return e
			}
			if _, e := tx.Exec(`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES(?,?,?,?,?)`, membershipID, teamID, in.OwnerUserID, "owner", now); e != nil {
				return e
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "admin.team.create", teamID, in.OwnerUserID, "success", "", RequestID(r))
		})
		if errors.Is(err, sql.ErrNoRows) {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, map[string]any{"id": teamID, "ownerUserId": in.OwnerUserID})
	}))))
	mux.Handle("GET /api/v1/admin/teams", singleModeOnly(db, auth.RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Administrator pages hold no team keys, so they get no name ciphertext either.
		rows, err := db.Query(`SELECT c.id,c.owner_user_id,` + shownNameSQL + `,(SELECT COUNT(*) FROM memberships m WHERE m.container_id=c.id AND m.revoked_at=''),c.shared_generation>0,c.meta_version>0
 FROM containers c JOIN users u ON u.id=c.owner_user_id WHERE c.kind='team' AND c.deleted_at='' ORDER BY c.id`)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, owner, username string
			var members int64
			var keyed, named bool
			if rows.Scan(&id, &owner, &username, &members, &keyed, &named) != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			out = append(out, map[string]any{"id": id, "ownerUserId": owner, "ownerUsername": username, "memberCount": members, "keyed": keyed, "named": named})
		}
		if rows.Err() != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, out)
	}))))
	mux.Handle("POST /api/v1/admin/teams/{id}/members", singleModeOnly(db, auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		// No steward role: an administrator-added team admin could approve itself, invite, remove members or
		// rotate in a key it generated. Only a steward's invitation makes a team admin.
		var in struct{ UserID, Role string }
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.UserID == "" || (in.Role != "editor" && in.Role != "commenter" && in.Role != "viewer") {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		cid := r.PathValue("id")
		if ids.Validate("cnt", cid) != nil || ids.Validate("usr", in.UserID) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		s, _ := auth.SessionFromContext(r)
		now := time.Now().UTC().Format(time.RFC3339)
		err := dbTx(db, func(tx *sql.Tx) error {
			var ok bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM containers WHERE id=? AND kind='team' AND deleted_at='') AND EXISTS(SELECT 1 FROM users WHERE id=? AND status='active' AND account_kind='user')`, cid, in.UserID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return sql.ErrNoRows
			}
			if _, err := admitMemberTx(tx, cid, in.UserID, in.Role, "", false, now); err != nil {
				return err
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "admin.team.member_add", cid, in.UserID, "success", "", RequestID(r))
		})
		if err != nil {
			auditRefusal(db, r, s.UserID, "admin.team.member_add", cid, in.UserID, err)
		}
		if errors.Is(err, errMembershipExists) {
			WriteError(w, r, 409, "already_exists", "unable to add member")
			return
		} else if writeTeamKeyError(w, r, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))))
	mux.Handle("DELETE /api/v1/admin/teams/{id}/members/{userID}", singleModeOnly(db, auth.RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		cid, target := r.PathValue("id"), r.PathValue("userID")
		if ids.Validate("cnt", cid) != nil || ids.Validate("usr", target) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		s, _ := auth.SessionFromContext(r)
		err := dbTx(db, func(tx *sql.Tx) error {
			if err := removeMemberTx(tx, cid, target); err != nil {
				return err
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "admin.team.member_remove", cid, target, "success", "", RequestID(r))
		})
		if writeTeamKeyError(w, r, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))))
	mux.Handle("POST /api/v1/admin/users", singleModeOnly(db, auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		var in struct {
			Username, AuthSecret, LoginSalt string
			Iterations                      int
			AccountKind                     string `json:"accountKind"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Username == "" || storage.ReservedUsername(in.Username) || len(in.AuthSecret) != 64 || in.LoginSalt == "" || in.Iterations < auth.LoginIterations || in.Iterations > 1000000 || (in.AccountKind != auth.KindEveryday && in.AccountKind != auth.KindAdmin) {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		hash, err := auth.HashAuthSecret(in.AuthSecret)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		id, _ := ids.Mint("usr")
		now := time.Now().UTC().Format(time.RFC3339)
		if _, err = db.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,password_admin_known,created_at,updated_at) VALUES(?,?,?,?,?,?,?,1,?,?)`, id, strings.ToLower(strings.TrimSpace(in.Username)), hash, in.LoginSalt, in.Iterations, in.AccountKind, in.AccountKind, now, now); err != nil {
			WriteError(w, r, 409, "already_exists", "username already exists")
			return
		}
		s, _ := auth.SessionFromContext(r)
		recordAuditOutcome(db, s.UserID, "admin.user.create", "", id, "success", "kind="+in.AccountKind, RequestID(r))
		writeJSON(w, map[string]string{"id": id})
	}))))
	mux.Handle("GET /api/v1/admin/settings", auth.RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var theme string
		if db.QueryRow(`SELECT value FROM server_settings WHERE key='default_theme'`).Scan(&theme) != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, map[string]string{"defaultTheme": theme})
	})))
	mux.Handle("PATCH /api/v1/admin/settings", auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		var in struct {
			DefaultTheme string `json:"defaultTheme"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || !supportedThemes[in.DefaultTheme] {
			WriteError(w, r, 400, "invalid_request", "invalid theme")
			return
		}
		if _, err := db.Exec(`UPDATE server_settings SET value=?,updated_at=? WHERE key='default_theme'`, in.DefaultTheme, time.Now().UTC().Format(time.RFC3339)); err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("GET /api/v1/admin/users", auth.RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveStaffUsers(w, r, db) {
			return
		}
		rows, err := db.Query(`SELECT id,` + shownNameSQL + `,role,account_kind,status,quota_bytes,created_at FROM users u ORDER BY ` + shownOrderSQL)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, username, role, kind, status, created string
			var quota int64
			if rows.Scan(&id, &username, &role, &kind, &status, &quota, &created) != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			out = append(out, map[string]any{"id": id, "username": username, "role": role, "accountKind": kind, "status": status, "quotaBytes": quota, "createdAt": created})
		}
		writeJSON(w, out)
	})))
	// errActorRevoked: the acting administrator lost access after the request was authorized.
	errActorRevoked := errors.New("acting administrator revoked")
	// errPauseByDirectory: only the directory pauses an account. errAccountPaused: and only it lifts
	// the pause. Until then an administrator changes neither the account's access nor its password.
	errPauseByDirectory := errors.New("only the directory pauses an account")
	errAccountPaused := errors.New("the account is paused")
	writePaused := func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, 409, "account_paused", "KyNotes is turned off for this account in KyIdentity. Turn it on there first; then you can change its role, status or password here.")
	}
	mux.Handle("PATCH /api/v1/admin/users/{id}", singleModeOnly(db, auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		id := r.PathValue("id")
		var in struct {
			Role, Status string
			QuotaBytes   *int64
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if in.Role != "admin" && in.Role != "user" {
			WriteError(w, r, 400, "invalid_request", "invalid role")
			return
		}
		if in.Status != "active" && in.Status != "disabled" && in.Status != storage.AccountPaused {
			WriteError(w, r, 400, "invalid_request", "invalid status")
			return
		}
		if in.QuotaBytes == nil || *in.QuotaBytes < 0 {
			WriteError(w, r, 400, "invalid_request", "invalid quota")
			return
		}
		var kind string
		if err := db.QueryRow(`SELECT account_kind FROM users WHERE id=?`, id).Scan(&kind); errors.Is(err, sql.ErrNoRows) {
			WriteError(w, r, 404, "not_found", "not found")
			return
		} else if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if in.Role == "admin" && kind != auth.KindAdmin {
			WriteError(w, r, 409, "account_kind_mismatch", "everyday accounts cannot hold administrator access; create a separate administrator account")
			return
		}
		s, _ := auth.SessionFromContext(r)
		if id == s.UserID && (in.Role != "admin" || in.Status != "active") {
			WriteError(w, r, 400, "invalid_request", "cannot disable or demote the current administrator")
			return
		}
		if err := dbTx(db, func(tx *sql.Tx) error {
			// Rechecked where it writes: another administrator may have disabled this one since the
			// request was authorized, and a self-update must not undo that.
			if role, err := auth.SessionRole(tx, s); err != nil || role != "admin" {
				return errActorRevoked
			}
			now := time.Now().UTC().Format(time.RFC3339)
			var role, status, issuer, subject string
			if err := tx.QueryRow(`SELECT role,status,sso_issuer,sso_subject FROM users WHERE id=?`, id).Scan(&role, &status, &issuer, &subject); err != nil {
				return err
			}
			if in.Status == storage.AccountPaused && status != in.Status {
				return errPauseByDirectory
			}
			if status == storage.AccountPaused && (in.Status != status || in.Role != role) {
				return errAccountPaused
			}
			if _, err := tx.Exec(`UPDATE users SET role=?,status=?,quota_bytes=?,updated_at=? WHERE id=?`, in.Role, in.Status, *in.QuotaBytes, now, id); err != nil {
				return err
			}
			// The change and its audit row commit together, or neither does.
			if err := storage.RecordAuditOutcomeTx(tx, s.UserID, "admin.user.update", "", id, "success", "", RequestID(r)); err != nil {
				return err
			}
			// A role granted or withdrawn needs fresh sessions, as a directory or setup grant does
			// (revokeForRoleChange): a session that outlived a demotion must not regain the grant
			// when it is restored. Disabling ends the account's sessions and paired device
			// credentials the same way, so re-enabling it revives none of them. Both also write the
			// sign-in cutoff of an SSO account, so a single sign-on proof from before cannot open a
			// session afterwards, even when the account is re-enabled with the same role. Neither
			// deletes a key envelope: they take away access, not keys. The revoked devices can no
			// longer fetch their envelopes, and the envelopes stay, so no notebook key is lost.
			// Its own session is never this one: an administrator cannot change their own role or
			// status (checked above).
			if role != in.Role || in.Status == "disabled" {
				if err := revokeForRoleChange(tx, issuer, subject, id, now); err != nil {
					return err
				}
			}
			return nil
		}); errors.Is(err, errActorRevoked) {
			WriteError(w, r, 403, "forbidden", "administrator access required")
			return
		} else if errors.Is(err, errPauseByDirectory) {
			WriteError(w, r, 400, "invalid_request", "invalid status")
			return
		} else if errors.Is(err, errAccountPaused) {
			writePaused(w, r)
			return
		} else if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))))
	mux.Handle("POST /api/v1/admin/users/{id}/password", singleModeOnly(db, auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		var in struct {
			NewAuthSecret, NewLoginSalt string
			Iterations                  int
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.NewAuthSecret) != 64 || in.NewLoginSalt == "" || in.Iterations < auth.LoginIterations || in.Iterations > 1000000 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		hash, err := auth.HashAuthSecret(in.NewAuthSecret)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		s, _ := auth.SessionFromContext(r)
		// An admin cannot re-wrap the user's identity: the reset removes only its password copy (stripPasswordWrapTx).
		if err = dbTx(db, func(tx *sql.Tx) error {
			// A reset revokes and removes a copy of the key, which a pause must not do.
			var paused bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND status=?)`, r.PathValue("id"), storage.AccountPaused).Scan(&paused); err != nil {
				return err
			} else if paused {
				return errAccountPaused
			}
			if _, err := tx.Exec(`UPDATE users SET auth_secret_hash=?,login_salt=?,login_iterations=?,password_admin_known=1,updated_at=? WHERE id=?`, hash, in.NewLoginSalt, in.Iterations, time.Now().UTC().Format(time.RFC3339), r.PathValue("id")); err != nil {
				return err
			}
			// The old password's sessions and paired device credentials end with the reset, or it does not commit.
			now := time.Now().UTC().Format(time.RFC3339)
			if _, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=?`, now, r.PathValue("id")); err != nil {
				return err
			}
			if err := storage.EndPushTx(tx, r.PathValue("id"), ""); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE devices SET revoked_at=? WHERE user_id=? AND platform<>'identity' AND revoked_at=''`, now, r.PathValue("id")); err != nil {
				return err
			}
			// Before the copies are counted: an identity with no other wrap opens nothing any more.
			if err := stripPasswordWrapTx(tx, r.PathValue("id"), s.UserID, RequestID(r)); err != nil {
				return err
			}
			// Their envelopes go with them, except the last copy of a notebook key.
			_, err := deleteEnvelopesKeepingLastTx(tx, pairedDevices(r.PathValue("id")), pairedDevices(r.PathValue("id")))
			return err
		}); errors.Is(err, errAccountPaused) {
			writePaused(w, r)
			return
		} else if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		recordAudit(db, s.UserID, "admin.user.password_reset", "", r.PathValue("id"), RequestID(r))
		w.WriteHeader(http.StatusNoContent)
	}))))
	mux.Handle("GET /api/v1/admin/audit", auth.RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveStaffAudit(w, r, db) {
			return
		}
		limit := 100
		if value, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && value > 0 && value < 501 {
			limit = value
		}
		rows, err := db.Query(`SELECT event,outcome,actor_user_id,container_id,object_id,reason_code,at FROM audit_history ORDER BY at DESC,id DESC LIMIT ?`, limit)
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]string{}
		for rows.Next() {
			var event, outcome, actor, container, object, reason, at string
			if rows.Scan(&event, &outcome, &actor, &container, &object, &reason, &at) != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			out = append(out, map[string]string{"event": event, "outcome": outcome, "actorUserId": actor, "containerId": container, "objectId": object, "reasonCode": reason, "at": at})
		}
		if rows.Err() != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, out)
	})))
	if ssoStore != nil {
		handleGetSSO := auth.RequireAdmin(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, ssoView(ssoStore.Load()))
		}))
		mux.Handle("GET /api/v1/admin/sso", handleGetSSO)
		mux.Handle("GET /api/admin/sso", handleGetSSO)

		// Changing who may sign in as whom is a one-way door: admin step-up (decision 5 interim).
		handlePostSSO := auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth.CheckCSRF(r) != nil {
				WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
				return
			}
			var body struct {
				sso.SSOSettings
				ClearClientSecret bool `json:"clearClientSecret"`
				ClearHMACSecret   bool `json:"clearHmacSecret"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				WriteError(w, r, 400, "invalid_request", "invalid request")
				return
			}
			in, problem := mergeSSOSecrets(body.SSOSettings, ssoStore.Load(), body.ClearClientSecret, body.ClearHMACSecret)
			if problem != "" {
				WriteError(w, r, 400, "invalid_request", problem)
				return
			}
			if err := ssoStore.Save(in); errors.Is(err, sso.ErrShortDirectorySecret) {
				WriteError(w, r, 400, "invalid_request", "directory secret must be at least 16 bytes")
				return
			} else if errors.Is(err, sso.ErrSecretControlChar) {
				WriteError(w, r, 400, "invalid_request", "SSO secrets must not contain control characters")
				return
			} else if err != nil {
				WriteError(w, r, 500, "internal", "failed to save SSO settings")
				return
			}
			s, _ := auth.SessionFromContext(r)
			recordAudit(db, s.UserID, "admin.sso_update", "", "", RequestID(r))
			writeJSON(w, ssoView(in))
		}))
		mux.Handle("POST /api/v1/admin/sso", singleModeOnly(db, handlePostSSO))
		mux.Handle("POST /api/admin/sso", singleModeOnly(db, handlePostSSO))

		handlePairSSO := auth.RequireStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if auth.CheckCSRF(r) != nil {
				WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
				return
			}
			var in struct {
				IssuerURL    string `json:"issuerUrl"`
				PairingToken string `json:"pairingToken"`
				CallbackURL  string `json:"callbackUrl,omitempty"`
			}
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.IssuerURL == "" || in.PairingToken == "" {
				WriteError(w, r, 400, "invalid_request", "issuerUrl and pairingToken are required")
				return
			}

			callbackURL := in.CallbackURL
			if callbackURL == "" {
				proxied := viaProxy(r)
				callbackURL = fmt.Sprintf("%s://%s/api/v1/sync/events", requestScheme(r, proxied), requestHost(r, proxied))
			}

			resp, err := sso.PairWithKySignOn(r.Context(), in.IssuerURL, in.PairingToken, callbackURL)
			if err != nil {
				message := "KySignOn pairing failed"
				var refused sso.PairingRefusedError
				if errors.As(err, &refused) {
					message = fmt.Sprintf("KySignOn refused the pairing (status %d)", refused.Status)
				}
				writeLogged(w, r, http.StatusBadRequest, "pairing_failed", message, "admin.sso_pair", err)
				return
			}

			newSettings := sso.SSOSettings{
				Enabled:       true,
				IssuerURL:     strings.TrimRight(in.IssuerURL, "/"),
				ClientID:      "kynotes",
				ClientSecret:  "",
				RedirectURI:   "",
				AutoProvision: true,
				HMACSecret:    resp.HMACSecret,
			}

			if sso.HasControlChar(resp.HMACSecret) {
				WriteError(w, r, 400, "pairing_failed", "KySignOn sent a directory secret containing control characters")
				return
			}
			if err := ssoStore.Save(newSettings); errors.Is(err, sso.ErrShortDirectorySecret) {
				WriteError(w, r, 400, "pairing_failed", "KySignOn sent a directory secret shorter than 16 bytes")
				return
			} else if errors.Is(err, sso.ErrSecretControlChar) {
				WriteError(w, r, 400, "pairing_failed", "KySignOn sent a directory secret containing control characters")
				return
			} else if err != nil {
				WriteError(w, r, 500, "internal", "failed to save paired SSO settings")
				return
			}

			s, _ := auth.SessionFromContext(r)
			recordAudit(db, s.UserID, "admin.sso_pair", "", resp.SystemID, RequestID(r))
			writeJSON(w, map[string]any{
				"success":  true,
				"systemId": resp.SystemID,
				"settings": ssoView(newSettings),
			})
		}))
		mux.Handle("POST /api/v1/admin/sso/pair", singleModeOnly(db, handlePairSSO))
		mux.Handle("POST /api/admin/sso/pair", singleModeOnly(db, handlePairSSO))
	}
}

// ssoView is what an administrator page sees of the SSO settings: the client and directory
// secrets are write-only, reported only as set or not.
func ssoView(s sso.SSOSettings) map[string]any {
	return map[string]any{"enabled": s.Enabled, "issuerUrl": s.IssuerURL, "clientId": s.ClientID, "redirectUri": s.RedirectURI,
		"autoProvision": s.AutoProvision, "clientSecretSet": s.ClientSecret != "", "hmacSecretSet": s.HMACSecret != ""}
}

// mergeSSOSecrets applies the write-only rule to a save. An empty secret field keeps the stored secret
// only while it still goes to the same place: the client secret to the same issuer and client, the
// directory HMAC secret to the same issuer. Otherwise the admin sends a new one or clears it explicitly.
// A non-empty problem is the 400 message.
func mergeSSOSecrets(in, current sso.SSOSettings, clearClient, clearHMAC bool) (sso.SSOSettings, string) {
	if sso.HasControlChar(in.ClientSecret) {
		return in, "client secret must not contain control characters"
	}
	if sso.HasControlChar(in.HMACSecret) {
		return in, "directory secret must not contain control characters"
	}
	sameIssuer := strings.TrimRight(in.IssuerURL, "/") == strings.TrimRight(current.IssuerURL, "/")
	keep := func(secret *string, stored string, clear, sameTarget bool, name string) string {
		switch {
		case clear && *secret != "":
			return "send a new " + name + " or clear it, not both"
		case clear:
			return ""
		case *secret != "" || stored == "":
			return ""
		case !sameTarget:
			return "the identity provider changed: send a new " + name + " or clear it"
		}
		*secret = stored
		return ""
	}
	if p := keep(&in.ClientSecret, current.ClientSecret, clearClient, sameIssuer && in.ClientID == current.ClientID, "client secret"); p != "" {
		return in, p
	}
	return in, keep(&in.HMACSecret, current.HMACSecret, clearHMAC, sameIssuer, "directory secret")
}
