package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/kynotes-server/internal/applysetup"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type syncSettingsKey struct{}

type directoryUser struct {
	Schemas    []string        `json:"schemas"`
	Roles      json.RawMessage `json:"roles"`
	ID         string          `json:"id"`
	ExternalID string          `json:"externalId"`
	UserName   string          `json:"userName"`
	Active     *bool           `json:"active"`
	OrgID      string          `json:"org_id"`    // multi mode: the account's org, inside the signed body
	Reason     string          `json:"ky_reason"` // why active is false; see pauses
	Meta       struct {
		Version string `json:"version"`
	} `json:"meta"`
}

// eventMFAReset says that an administrator reset the person's second factor. KyIdentity ends their
// sign-ins with ordinary back-channel logouts; the event itself changes neither account nor sign-ins.
// It must be answered 200 whatever its version: KyIdentity holds everything behind one that was refused.
const eventMFAReset = "user.mfa_reset"

func directoryIdentifier(s string) bool { return applysetup.Identifier(s) }

func (u directoryUser) revision(kind string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(u.Meta.Version, `W/"`), `"`), 10, 64)
	if err != nil || n <= 0 || u.Meta.Version != fmt.Sprintf(`W/"%d"`, n) || !directoryIdentifier(u.ID) || u.ExternalID != u.ID || u.Active == nil || (u.UserName != "" && !directoryIdentifier(u.UserName)) || (u.Active != nil && *u.Active && u.UserName == "") || len(u.Schemas) != 1 || u.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:User" {
		return 0, errors.New("invalid versioned user")
	}
	switch kind {
	case "user.created", "user.updated", eventMFAReset:
	case "user.deleted":
		if *u.Active {
			return 0, errors.New("active deletion")
		}
	default:
		return 0, errors.New("unsupported event")
	}
	return n, nil
}

// pauses reports an update that ends the person's access only because their organisation, or everyone,
// lost this app. They are refused as org_not_active and keep every session and device for the update
// that lifts it. Any other reason, or none, ends access; so does a deletion.
func (u directoryUser) pauses(kind string) bool {
	return u.Active != nil && !*u.Active && u.Reason == reasonOrgNotActive && (kind == "user.updated" || kind == "user.created")
}

func (u directoryUser) localRole() string {
	if u.Active != nil && *u.Active && sso.HasAdminRole(u.Roles) {
		return "admin"
	}
	return "user"
}

// KyIdentity waits 5 s for an answer. directoryTime counts from the request's arrival, waiting for
// admission included; directoryCommitTime of it is kept for the commit.
const (
	directoryTime       = 3500 * time.Millisecond
	directoryCommitTime = 500 * time.Millisecond
)

var directoryPaths = []string{"/api/v1/sync/events", "/api/sync/events", "/sync/events"}

const directoryReadbackPath = "/api/v1/sync/readback"

// directoryDeadline ends a directory request's database work at directoryTime (NewRouter).
func directoryDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(directoryPaths, r.URL.Path) || r.URL.Path == directoryReadbackPath {
			ctx, cancel := context.WithTimeout(r.Context(), directoryTime)
			defer cancel()
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

func registerDirectorySync(mux RouteMux, db *sql.DB, cfg config.Config, settings *sso.Store) {
	verify := syncauth.Middleware(func(r *http.Request) ([]byte, error) {
		return []byte(r.Context().Value(syncSettingsKey{}).(sso.SSOSettings).HMACSecret), nil
	}, syncauth.Options{}, cfg.Server.MaxRequestBytes, nil)
	wrap := func(handler http.HandlerFunc) http.Handler {
		verified := verify(handler)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			r = r.WithContext(context.WithValue(r.Context(), syncSettingsKey{}, settings.Load()))
			verified.ServeHTTP(&syncAuthWriter{ResponseWriter: w, request: r}, r)
		})
	}
	apply := wrap(func(w http.ResponseWriter, r *http.Request) { directoryRequest(w, r, db, cfg, settings, false) })
	for _, path := range directoryPaths {
		mux.Handle("POST "+path, apply)
	}
	mux.Handle("POST "+directoryReadbackPath, wrap(func(w http.ResponseWriter, r *http.Request) { directoryRequest(w, r, db, cfg, settings, true) }))
}

func directoryRequest(w http.ResponseWriter, r *http.Request, db *sql.DB, cfg config.Config, store *sso.Store, readback bool) {
	fixedSettings := store.Fixed()
	settings := r.Context().Value(syncSettingsKey{}).(sso.SSOSettings)
	event, ok := syncauth.EventFromContext(r)
	if !ok {
		WriteError(w, r, 401, "invalid_signature", "unverified event")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		WriteError(w, r, 400, "invalid_request", "failed to read event")
		return
	}
	// KyIdentity repeats after a 503. A 500, or no answer within 5 s, holds every later message about
	// this person until an operator looks, so it is left for a commit whose result is unknown.
	unavailable := func(err error) { writeUnavailable(w, r, "directory.sync", err) }
	commit := func(tx *sql.Tx) bool {
		if at, ok := r.Context().Deadline(); ok && time.Until(at) < directoryCommitTime {
			unavailable(errors.New("no time left to commit")) // the deferred Rollback undoes it
			return false
		}
		switch err := tx.Commit(); {
		case err == nil:
			return true
		case storage.CommitRefused(err):
			unavailable(err)
		default: // a repeat is harmless: the revision and the digest were stored with the change, or nothing was
			writeLogged(w, r, http.StatusInternalServerError, "sync_failed", "the event may not have been applied", "directory.sync", err)
		}
		return false
	}
	tenancy, err := storage.TenancyOfContext(r.Context(), db)
	if err != nil {
		unavailable(err)
		return
	}
	var u directoryUser
	var revision int64
	if readback {
		// The signature does not bind method/path: both purpose and subject must be signed.
		var query struct {
			Subject string `json:"subject"`
		}
		if json.Unmarshal(body, &query) != nil || event.Type != "user.readback" || !directoryIdentifier(query.Subject) {
			WriteError(w, r, 400, "invalid_event", "invalid readback request")
			return
		}
		u.ID = query.Subject
	} else {
		if json.Unmarshal(body, &u) != nil {
			WriteError(w, r, 400, "invalid_json", "invalid user resource")
			return
		}
		kind := event.Type
		if kind == "user.erased" && tenancy.Multi() {
			kind = "user.deleted" // its body is the bare inactive user; single mode still refuses it
		}
		if u.Active != nil && !*u.Active && (!directoryIdentifier(u.UserName) || storage.ReservedUsername(u.UserName)) {
			u.UserName = "" // a removal needs the subject only: a name this server refuses must not stop it
		}
		revision, err = u.revision(kind)
		if err != nil {
			WriteError(w, r, 400, "invalid_event", "expected a versioned SCIM User")
			return
		}
	}
	if settings.IssuerURL == "" || !directoryIdentifier(event.ID) {
		WriteError(w, r, 400, "invalid_event", "directory issuer and event ID required")
		return
	}
	tx, err := db.BeginTx(storage.OrgWriteWithin(r.Context(), directoryTime), nil) // no org: the install lock
	if err != nil {
		unavailable(err)
		return
	}
	defer tx.Rollback()
	var current int
	var storedHMAC string
	var shared int
	if err = tx.QueryRow(`SELECT CASE WHEN COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')='multi' AND ?=1 THEN 1 ELSE (SELECT count(*) FROM server_settings WHERE key='sso_issuer_url' AND value=?) END, COALESCE((SELECT value FROM server_settings WHERE key='sso_hmac_secret'),''), CASE WHEN COALESCE((SELECT value FROM server_settings WHERE key='tenancy_mode'),'single')='multi' AND ?=1 THEN 1 ELSE 0 END`, fixedSettings, settings.IssuerURL, fixedSettings).Scan(&current, &storedHMAC, &shared); err != nil {
		unavailable(err)
		return
	}
	if current == 1 && shared == 0 && !store.HMACMatches(storedHMAC, settings.HMACSecret) {
		current = 0
	}
	if current != 1 {
		WriteError(w, r, 422, "sync_configuration_changed", "directory configuration changed")
		return
	}
	var prior int64
	var digest string
	err = tx.QueryRow(`SELECT revision,digest FROM sso_directory_state WHERE issuer=? AND subject=?`, settings.IssuerURL, u.ID).Scan(&prior, &digest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		unavailable(err)
		return
	}
	if readback {
		var status, role, kind string
		err = tx.QueryRow(`SELECT status,role,account_kind FROM users WHERE sso_issuer=? AND sso_subject=?`, settings.IssuerURL, u.ID).Scan(&status, &role, &kind)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			unavailable(err)
			return
		}
		observed := map[string]any{"subject": u.ID, "present": err == nil, "active": status == "active", "role": role, "accountKind": kind, "version": ""}
		if prior > 0 {
			observed["version"] = fmt.Sprintf(`W/"%d"`, prior)
		}
		if err = storage.RecordAuditOutcomeTx(tx, "", "directory.readback", "", u.ID, "success", event.ID, RequestID(r)); err != nil {
			unavailable(err)
			return
		}
		if commit(tx) {
			writeJSON(w, observed)
		}
		return
	}
	sum := sha256.Sum256(append([]byte(event.Type+"\n"), body...))
	incoming := hex.EncodeToString(sum[:])
	// 409 on user.created is treated as success by the sender; use 422 for conflicts.
	reset := event.Type == eventMFAReset
	if revision < prior || (revision == prior && incoming != digest) {
		if reset {
			writeJSON(w, map[string]any{"status": "ignored", "eventId": event.ID, "version": u.Meta.Version})
			return
		}
		WriteError(w, r, 422, "directory_version_conflict", "stale or conflicting resource version")
		return
	}
	if _, err = tx.Exec(`DELETE FROM sso_sync_events WHERE expires_at < ?`, time.Now().Unix()); err != nil {
		unavailable(err)
		return
	}
	var oldIssuer, oldDigest string
	err = tx.QueryRow(`SELECT issuer,digest FROM sso_sync_events WHERE event_id=?`, event.ID).Scan(&oldIssuer, &oldDigest)
	// KyIdentity sends a reset whose outcome it doesn't know again with the same ID and a new version.
	if err == nil && !reset && (oldIssuer != settings.IssuerURL || oldDigest != incoming) {
		WriteError(w, r, 422, "event_conflict", "event ID already used")
		return
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		unavailable(err)
		return
	}
	if _, err = tx.Exec(`INSERT INTO sso_sync_events(event_id,expires_at,issuer,digest) VALUES(?,?,?,?) ON CONFLICT(event_id) DO NOTHING`, event.ID, event.At.Add(syncauth.DefaultWindow).Unix(), settings.IssuerURL, incoming); err != nil {
		unavailable(err)
		return
	}
	status := "already_applied"
	var role, note string
	// Multi mode (tenancy spec, Directory webhook): a body whose org is missing or not the
	// account's applies removals only, and an unknown subject is never created here (sign-in
	// provisions accounts). user.erased for the account's own org, or for somebody without an account,
	// also records the subject, so it can never sign in or be created again; PR 4 deletes its data.
	var accountOrg string
	if err == nil && tenancy.Multi() && revision > prior {
		if e := tx.QueryRow(`SELECT org_id FROM users WHERE sso_issuer=? AND sso_subject=?`, settings.IssuerURL, u.ID).Scan(&accountOrg); e != nil && !errors.Is(e, sql.ErrNoRows) {
			err = e
		}
	}
	mismatch := tenancy.Multi() && (u.OrgID == "" || accountOrg != "" && u.OrgID != accountOrg)
	if err == nil && revision > prior && reset {
		switch {
		case mismatch:
			status = "ignored"
			err = storage.RecordAuditOutcomeTx(tx, "", "sso.webhook_org_mismatch", "", u.ID, "denied", "event="+event.ID, RequestID(r))
		case prior == 0: // nobody the directory has named here
			status = "ignored"
		default: // active, revoked_before and the account stay as they are
			status = "applied"
			if _, err = tx.Exec(`UPDATE sso_directory_state SET revision=?,digest=?,event_id=? WHERE issuer=? AND subject=?`, revision, incoming, event.ID, settings.IssuerURL, u.ID); err == nil {
				err = storage.RecordAuditOutcomeTx(tx, "", "directory.apply", "", u.ID, "success", fmt.Sprintf("revision=%d,mfa_reset,event=%s", revision, event.ID), RequestID(r))
			}
		}
	} else if err == nil && revision > prior && tenancy.Multi() && *u.Active && (mismatch || accountOrg == "") {
		status = "ignored"
		if mismatch {
			err = storage.RecordAuditOutcomeTx(tx, "", "sso.webhook_org_mismatch", "", u.ID, "denied", "event="+event.ID, RequestID(r))
		} else if prior > 0 {
			// Ended before their first sign-in and enabled again: nothing else would let them in.
			status = "applied"
			if _, err = tx.Exec(`UPDATE sso_directory_state SET revision=?,digest=?,active=1,event_id=? WHERE issuer=? AND subject=?`, revision, incoming, event.ID, settings.IssuerURL, u.ID); err == nil {
				err = storage.RecordAuditOutcomeTx(tx, "", "directory.apply", "", u.ID, "success", fmt.Sprintf("revision=%d,active=true,no_account,event=%s", revision, event.ID), RequestID(r))
			}
		}
	} else if err == nil && revision > prior {
		status = "applied"
		if mismatch {
			err = storage.RecordAuditOutcomeTx(tx, "", "sso.webhook_org_mismatch", "", u.ID, "success", "removal_applied,event="+event.ID, RequestID(r))
		}
		paused := u.pauses(event.Type) && !mismatch // another org's stop is not this account's: a plain removal
		var cutoff int64
		if !*u.Active && !paused {
			cutoff = time.Now().Unix()
		}
		_, err = tx.Exec(`INSERT INTO sso_directory_state(issuer,subject,revision,digest,active,event_id,revoked_before) VALUES(?,?,?,?,?,?,?) ON CONFLICT(issuer,subject) DO UPDATE SET revision=excluded.revision,digest=excluded.digest,active=excluded.active,event_id=excluded.event_id,revoked_before=CASE WHEN sso_directory_state.revoked_before>excluded.revoked_before THEN sso_directory_state.revoked_before ELSE excluded.revoked_before END`, settings.IssuerURL, u.ID, revision, incoming, *u.Active, event.ID, cutoff)
		if err == nil && paused {
			// Role, name and an account already disabled stay as they are; one not linked to this
			// subject is not its business.
			role, note = "kept", ",paused"
			_, err = tx.Exec(`UPDATE users SET status=?,updated_at=? WHERE sso_issuer=? AND sso_subject=? AND status='active'`, storage.AccountPaused, time.Now().UTC().Format(time.RFC3339), settings.IssuerURL, u.ID)
		} else if err == nil {
			role, note, err = syncSingleUser(tx, cfg, settings.IssuerURL, &u, event.Type == "user.deleted" || event.Type == "user.erased")
		}
		if err == nil && !*u.Active && !paused {
			now := time.Now().UTC().Format(time.RFC3339)
			// While the account is disabled its status tells its phones to erase; once enabled again,
			// one that was offline keeps its copy (EndDevicesTx).
			const theirs = `user_id IN (SELECT id FROM users WHERE sso_issuer=? AND sso_subject=?)`
			_, err = tx.Exec(`UPDATE sessions SET revoked_at=? WHERE revoked_at='' AND `+theirs, now, settings.IssuerURL, u.ID)
			if err == nil {
				err = storage.EndDevicesTx(r.Context(), tx, theirs, settings.IssuerURL, u.ID)
			}
			if err == nil {
				_, err = tx.Exec(`DELETE FROM web_push_subscriptions WHERE `+theirs, settings.IssuerURL, u.ID)
			}
		}
		if err == nil && tenancy.Multi() && event.Type == "user.erased" && !mismatch { // single mode refuses user.erased above; the org is the account's, if there is one
			err = eraseSubjectTx(r.Context(), tx, settings.IssuerURL, u.ID, u.OrgID, revision)
		}
		if err == nil {
			err = storage.RecordAuditOutcomeTx(tx, "", "directory.apply", "", u.ID, "success", fmt.Sprintf("revision=%d,active=%t,role=%s,event=%s", revision, *u.Active, role, event.ID)+note, RequestID(r))
		}
	}
	switch {
	case errors.Is(err, errUsernameRefused):
		writeLogged(w, r, http.StatusUnprocessableEntity, "username_conflict", err.Error(), "directory.sync", err)
		return
	case errors.Is(err, errUsernameInUse):
		w.Header().Set("Retry-After", "5")
		writeLogged(w, r, http.StatusServiceUnavailable, "username_conflict", err.Error(), "directory.sync", err)
		return
	case err != nil:
		unavailable(err)
		return
	}
	if !commit(tx) {
		return
	}
	writeJSON(w, map[string]any{"status": status, "eventId": event.ID, "version": u.Meta.Version})
}

// Why an active update is not applied: its username is taken here. No event can free the name of a local
// account or of another issuer's, so that is refused for good (422). One of this issuer's may be
// about to change its name: the sender repeats (503).
var (
	errUsernameRefused = errors.New("the username is reserved or belongs to a local account here, or to an account of another identity provider")
	errUsernameInUse   = errors.New("the username belongs to another person here")
)

// syncSingleUser applies u and returns the role it stored, with an audit note when that differs
// from the directory's. gone: the person was deleted, not only disabled. A deletion is final and the
// directory gives their username to the next one at once, so the row's own becomes storage.RemovedPrefix and its ID
// (shownNameSQL), also through later removals. A disabling keeps the name. An erased account stays as it
// is whatever comes later: storage.EraseMembers finds it by its status.
func syncSingleUser(db *sql.Tx, cfg config.Config, issuer string, u *directoryUser, gone bool) (role, note string, err error) {
	if *u.Active && storage.ReservedUsername(u.UserName) {
		return "", "", errUsernameRefused
	}
	var existingID, existingUsername, existingRole, existingKind, existingStatus, existingSubject, existingIssuer string
	err = db.QueryRow(`SELECT id, username, role, account_kind, status, coalesce(sso_subject,''),sso_issuer FROM users WHERE sso_subject=? AND sso_issuer=?`, u.ID, issuer).Scan(&existingID, &existingUsername, &existingRole, &existingKind, &existingStatus, &existingSubject, &existingIssuer)
	if errors.Is(err, sql.ErrNoRows) && u.UserName != "" {
		err = db.QueryRow(`SELECT id, username, role, account_kind, status, coalesce(sso_subject,''),sso_issuer FROM users WHERE username=?`, strings.ToLower(u.UserName)).Scan(&existingID, &existingUsername, &existingRole, &existingKind, &existingStatus, &existingSubject, &existingIssuer)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	if err == nil && existingStatus == "erased" {
		return "kept", ",erased", nil
	}
	if err == nil && existingSubject != "" && (existingSubject != u.ID || existingIssuer != issuer) {
		if !*u.Active {
			return u.localRole(), "", nil // the username is another person's: the one removed has no account here
		}
		if existingIssuer != issuer {
			return "", "", errUsernameRefused
		}
		return "", "", errUsernameInUse
	}
	// A local administrator account (the break-glass one) is never taken over by a username match:
	// linking, demoting or disabling it is for the operator, not a directory user who shares its name.
	if err == nil && existingSubject == "" && existingKind == auth.KindAdmin {
		if !*u.Active {
			return u.localRole(), "", nil
		}
		return "", "", errUsernameRefused
	}
	now := time.Now().UTC().Format(time.RFC3339)

	username, former := strings.ToLower(u.UserName), storage.RemovedPrefix+existingID
	switch {
	case existingID != "" && (gone || !*u.Active && existingUsername == former):
		username = former
	case username == "":
		username = existingUsername
	}
	if err == nil && username != existingUsername && username != former {
		// Looked up, not learned from the UPDATE: on PostgreSQL its failure ends the transaction. Two
		// changes at once can still both find the name free; the later one fails and its repeat sees it taken.
		var holder string
		switch e := db.QueryRow(`SELECT CASE WHEN coalesce(sso_subject,'')='' THEN '' ELSE sso_issuer END FROM users WHERE username=?`, username).Scan(&holder); {
		case errors.Is(e, sql.ErrNoRows):
		case e != nil:
			return "", "", e
		case !*u.Active:
			username = existingUsername // a removal never fails over a name
		case holder != issuer:
			return "", "", errUsernameRefused
		default:
			return "", "", errUsernameInUse
		}
	}
	role = u.localRole()
	status := "disabled"
	if *u.Active {
		status = "active"
	}

	if errors.Is(err, sql.ErrNoRows) && !*u.Active {
		// An absent inactive account needs only its durable fence, never a placeholder.
		return role, "", nil
	}
	if err != nil {
		// Insert new user
		if username == "" {
			username = u.ID
		}
		newID, mintErr := ids.Mint("usr")
		if mintErr != nil {
			return "", "", mintErr
		}
		dummyBytes := make([]byte, 32)
		_, _ = rand.Read(dummyBytes)
		dummySecret := hex.EncodeToString(dummyBytes)
		dummyHash, hashErr := auth.HashAuthSecret(dummySecret)
		if hashErr != nil {
			return "", "", hashErr
		}
		loginSalt := auth.SyntheticLoginSalt(cfg.Secrets.ServerSaltKey, username)

		_, err = db.Exec(`INSERT INTO users(id, username, auth_secret_hash, login_salt, login_iterations, role, account_kind, status, sso_subject, sso_issuer, created_at, updated_at) VALUES(?, ?, ?, ?, 600000, ?, ?, ?, ?, ?, ?, ?)`,
			newID, username, dummyHash, loginSalt, role, role, status, u.ID, issuer, now, now)
		return role, "", err
	}

	// An everyday account never takes the grant; the subject's sign-in is refused instead (ssoKindRefusal).
	if role == "admin" && existingKind != auth.KindAdmin {
		role, note = "user", ",role_refused=everyday_account"
	}
	if existingRole == "admin" && role != "admin" && existingStatus == "active" && *u.Active {
		var others int
		if err := db.QueryRow(`SELECT count(*) FROM users WHERE id<>? AND status='active' AND role='admin'`, existingID).Scan(&others); err != nil {
			return "", "", err
		}
		if others == 0 {
			role, note = "admin", ",admin_retained=true"
		}
	}
	// A retained recovery grant still invalidates earlier proofs and credentials. Only an
	// administrator account's grant moves; a refused one changes nothing.
	if existingKind == auth.KindAdmin && u.localRole() != existingRole {
		if err := revokeForRoleChange(db, issuer, u.ID, existingID, now); err != nil {
			return "", "", err
		}
	}
	if gone {
		// Nobody is left who could take the person's share links back, so they expire now. An hour ago is
		// past on every replica's clock.
		at := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
		if _, err := db.Exec(`UPDATE sealed_share_links SET expires_at=? WHERE owner_user_id=? AND expires_at>?`, at, existingID, at); err != nil {
			return "", "", err
		}
	}
	// Update existing user
	_, err = db.Exec(`UPDATE users SET username=?, role=?, status=?, sso_subject=?, sso_issuer=?, updated_at=? WHERE id=?`,
		username, role, status, u.ID, issuer, now, existingID)
	return role, note, err
}

// revokeForRoleChange: promotion and demotion both require fresh sessions, device pairing
// and login proofs. An account with no single sign-on subject (a local password account) has
// no login proof to cut off.
func revokeForRoleChange(tx *sql.Tx, issuer, subject, userID, now string) error {
	if issuer == "" || subject == "" {
		return revokeCredentials(tx, userID, now)
	}
	if _, err := tx.Exec(`INSERT INTO sso_login_cutoffs(issuer,subject,revoked_before) VALUES(?,?,?) ON CONFLICT(issuer,subject) DO UPDATE SET revoked_before=CASE WHEN sso_login_cutoffs.revoked_before>excluded.revoked_before THEN sso_login_cutoffs.revoked_before ELSE excluded.revoked_before END`, issuer, subject, time.Now().Unix()); err != nil {
		return err
	}
	return revokeCredentials(tx, userID, now)
}

func revokeCredentials(tx *sql.Tx, userID, now string) error {
	if _, err := tx.Exec(`UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at=''`, now, userID); err != nil {
		return err
	}
	if err := storage.EndDevicesTx(context.Background(), tx, `user_id=?`, userID); err != nil {
		return err
	}
	return storage.EndPushTx(tx, userID, "")
}
