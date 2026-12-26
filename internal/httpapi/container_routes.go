package httpapi

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"net/http"
	"strings"
	"time"
)

var errDeleteReauth = errors.New("re-authentication required")
var errNotBlank = errors.New("the notebook is no longer blank")

func ContainerRoutes(mux RouteMux, db *sql.DB) {
	mux.Handle("GET /api/v1/containers", auth.RequireEither(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := auth.CredentialUserID(r)
		device, isDevice := auth.SelectingDevice(r)
		query := `SELECT c.id,c.kind,c.team_id,c.meta_ciphertext,c.meta_version,c.change_seq,c.key_generation,c.shared_generation FROM containers c JOIN memberships m ON m.container_id=c.id WHERE m.user_id=? AND m.revoked_at='' AND c.deleted_at=''`
		args := []any{uid}
		if isDevice {
			query = `SELECT c.id,c.kind,c.team_id,c.meta_ciphertext,c.meta_version,c.change_seq,c.key_generation,c.shared_generation FROM containers c JOIN memberships m ON m.container_id=c.id JOIN device_containers dc ON dc.container_id=c.id AND dc.device_id=? WHERE m.user_id=? AND m.revoked_at='' AND c.deleted_at=''`
			args = []any{device.ID, uid}
		}
		// Clients open the first one when nothing else is asked for, so the order is the same every time: oldest first.
		rows, e := db.Query(query+` ORDER BY c.created_at,c.id`, args...)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, kind, teamID string
			var meta []byte
			var version, seq, generation, shared int64
			if e := rows.Scan(&id, &kind, &teamID, &meta, &version, &seq, &generation, &shared); e != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			out = append(out, map[string]any{"id": id, "kind": kind, "teamId": teamID, "metaCiphertext": base64.StdEncoding.EncodeToString(meta), "metaVersion": version, "changeSeq": seq, "keyGeneration": generation, "sharedGeneration": shared})
		}
		// A 200 is the complete list: clients treat a notebook missing from it as lost.
		if rows.Err() != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, out)
	})))
	mux.Handle("POST /api/v1/containers", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		var in struct {
			Kind   string `json:"kind"`
			Meta   string `json:"metaCiphertext"`
			TeamID string `json:"teamId"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || (in.Kind != "workbook" && in.Kind != "project" && in.Kind != "team") {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		// A notebook has no name until its first key exists: the owner's browser seals it then.
		if in.Meta != "" {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if s.DeviceID != "" && (in.Kind == "team" || in.TeamID != "") {
			writeTeamKeyError(w, r, errNeedsBrowser) // a team's members and keys are managed in the browser
			return
		}
		if in.TeamID != "" {
			var role, teamKind string
			if db.QueryRow(`SELECT m.role,c.kind FROM memberships m JOIN containers c ON c.id=m.container_id WHERE m.container_id=? AND m.user_id=? AND m.revoked_at='' AND c.deleted_at=''`, in.TeamID, s.UserID).Scan(&role, &teamKind) != nil || teamKind != "team" || (role != "owner" && role != "admin") {
				WriteError(w, r, 403, "forbidden", "team workspace creation requires team administration")
				return
			}
			if in.Kind == "team" {
				WriteError(w, r, 400, "invalid_request", "team workspaces cannot be nested")
				return
			}
		}
		id, _ := ids.Mint("cnt")
		mem, _ := ids.Mint("mem")
		now := time.Now().UTC().Format(time.RFC3339)
		e := requestOrgTx(db, r, func(tx *sql.Tx) error {
			// The outer check precedes ID minting; deletion or steward removal
			// may have committed since then. Admission and membership copying
			// must observe the parent under the same writer lock.
			if in.TeamID != "" {
				role, _, err := memberTx(tx, in.TeamID, s.UserID)
				if err != nil {
					return err
				}
				if !isSteward(role) {
					return errInsufficientRole
				}
			}
			if _, e := tx.Exec(`INSERT INTO containers(id,kind,owner_user_id,team_id,change_seq,meta_ciphertext,meta_version,created_at,updated_at,org_id) VALUES(?,?,?,?,?,?,?,?,?,(SELECT org_id FROM users WHERE id=?))`, id, in.Kind, s.UserID, in.TeamID, 1, []byte{}, 0, now, now, s.UserID); e != nil {
				return e
			}
			if in.TeamID != "" {
				if _, e := tx.Exec(`INSERT INTO memberships(id,container_id,user_id,role,created_at,invited_by,approved,pending_role) SELECT ?,?,?,role,?,invited_by,approved,pending_role FROM memberships WHERE container_id=? AND user_id=? AND revoked_at=''`, mem, id, s.UserID, now, in.TeamID, s.UserID); e != nil {
					return e
				}
				_, err := tx.Exec(`INSERT INTO memberships(id,container_id,user_id,role,created_at,invited_by,approved,pending_role) SELECT 'mem_' || lower(hex(randomblob(12))),?,user_id,role,?,invited_by,approved,pending_role FROM memberships WHERE container_id=? AND user_id<>? AND revoked_at=''`, id, now, in.TeamID, s.UserID)
				return err
			}
			_, err := tx.Exec(`INSERT INTO memberships(id,container_id,user_id,role,created_at) VALUES(?,?,?,?,?)`, mem, id, s.UserID, "owner", now)
			return err
		})
		if writeTeamKeyError(w, r, e) {
			return
		}
		_ = storage.RecordAuditOutcomeContext(storage.OrgWrite(context.Background(), s.OrgID), db, s.UserID, "container.create", id, "", "success", auditReason(r, ""), RequestID(r))
		writeJSON(w, map[string]any{"id": id, "kind": in.Kind, "teamId": in.TeamID, "metaCiphertext": "", "metaVersion": 0, "changeSeq": 1, "keyGeneration": 1, "sharedGeneration": 0})
	})))
	mux.Handle("PATCH /api/v1/containers/{id}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		cid := r.PathValue("id")
		if ids.Validate("cnt", cid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var in struct {
			Meta        string `json:"metaCiphertext"`
			BaseVersion int64  `json:"baseVersion"`
			// The generation the name was sealed with; required.
			KeyGeneration *int64 `json:"keyGeneration"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		meta, e := base64.StdEncoding.DecodeString(in.Meta)
		if e != nil || len(meta) > 4096 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		current := r.Header.Get(keySchemeHeader) == keySchemeShared
		now := time.Now().UTC().Format(time.RFC3339)
		var seq int64
		// Every check runs in the write transaction: a rename, rotation or removal
		// committed after the request arrived must refuse this write, not be overwritten.
		if e = requestOrgTx(db, r, func(tx *sql.Tx) error {
			if e := checkRole(tx, cid, s.UserID, canEdit); e != nil {
				return e
			}
			var generation, shared int64
			var kind string
			if e := tx.QueryRow(`SELECT key_generation,shared_generation,kind FROM containers WHERE id=?`, cid).Scan(&generation, &shared, &kind); e != nil {
				return e
			}
			if s.DeviceID != "" && kind == "team" {
				return errNeedsBrowser // a team itself, unlike its notebooks, is managed in the browser
			}
			if !current {
				return errStaleClient
			}
			// A name is sealed with the current generation only, so readers never need an older key;
			// a container without a key has no name to seal.
			if shared == 0 || in.KeyGeneration == nil || *in.KeyGeneration != generation {
				return errKeyRotationIncomplete
			}
			e := tx.QueryRow(`UPDATE containers SET change_seq=change_seq+1,meta_ciphertext=?,meta_version=meta_version+1,updated_at=? WHERE id=? AND meta_version=? RETURNING change_seq`, meta, now, cid, in.BaseVersion).Scan(&seq)
			if errors.Is(e, sql.ErrNoRows) {
				return errVersionConflict
			}
			return e
		}); e != nil {
			writeTeamKeyError(w, r, e)
			return
		}
		writeJSON(w, map[string]any{"metaVersion": in.BaseVersion + 1, "changeSeq": seq})
	})))
	// onlyBlank: the clean-up after a creation that failed halfway, which must never take content along.
	remove := func(w http.ResponseWriter, r *http.Request, onlyBlank bool) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		cid := r.PathValue("id")
		if ids.Validate("cnt", cid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		e := requestOrgTx(db, r, func(tx *sql.Tx) error {
			// blank: this user created it, still stewards it, and it was never keyed or named and holds
			// nothing (no rows of any kind, no invitations, no child notebooks; a team has no other active
			// member). Its creator may undo a failed creation at any time: there is nothing to lose.
			var role, kind string
			var blank bool
			if e := tx.QueryRow(`SELECT m.role,c.kind,c.owner_user_id=m.user_id AND m.role IN ('owner','admin') AND c.shared_generation=0 AND c.meta_version=0`+
				` AND NOT EXISTS(SELECT 1 FROM objects WHERE container_id=c.id) AND NOT EXISTS(SELECT 1 FROM comments WHERE container_id=c.id)`+
				` AND NOT EXISTS(SELECT 1 FROM attachments WHERE container_id=c.id) AND NOT EXISTS(SELECT 1 FROM upload_sessions WHERE container_id=c.id)`+
				` AND NOT EXISTS(SELECT 1 FROM key_envelopes WHERE container_id=c.id) AND NOT EXISTS(SELECT 1 FROM invitations WHERE container_id=c.id)`+
				` AND NOT EXISTS(SELECT 1 FROM containers t WHERE t.team_id=c.id AND t.deleted_at='')`+
				` AND (c.kind<>'team' OR NOT EXISTS(SELECT 1 FROM memberships o WHERE o.container_id=c.id AND o.user_id<>m.user_id AND o.revoked_at=''))`+
				` FROM memberships m JOIN containers c ON c.id=m.container_id AND c.deleted_at='' WHERE m.container_id=? AND m.user_id=? AND m.revoked_at=''`, cid, s.UserID).Scan(&role, &kind, &blank); e != nil {
				return e
			}
			if s.DeviceID != "" && kind == "team" {
				return errNeedsBrowser
			}
			if onlyBlank && !blank {
				return errNotBlank
			}
			if !blank && role != "owner" {
				return errInsufficientRole
			}
			if !blank && time.Since(s.CreatedAt) >= 5*time.Minute {
				return errDeleteReauth
			}
			now := time.Now().UTC().Format(time.RFC3339)
			reason := ""
			if blank {
				reason = "blank"
			}
			// The notebook and its child notebooks go together, and their stored data goes as a page
			// delete's does (pages tombstoned, versions, conflicts, attachment links and pending uploads
			// dropped), so GC reclaims the blobs and the quota frees.
			if _, e := tx.Exec(`UPDATE containers SET deleted_at=?2,change_seq=change_seq+1,updated_at=?2 WHERE deleted_at='' AND (id=?1 OR team_id=?1)`, cid, now); e != nil {
				return e
			}
			scope := `(SELECT id FROM containers WHERE id=?1 OR team_id=?1)`
			for _, q := range []string{
				`DELETE FROM object_versions WHERE object_id IN (SELECT id FROM objects WHERE container_id IN ` + scope + `)`,
				`DELETE FROM attachment_refs WHERE object_id IN (SELECT id FROM objects WHERE container_id IN ` + scope + `)`,
				`DELETE FROM conflicts WHERE container_id IN ` + scope,
				`DELETE FROM comments WHERE container_id IN ` + scope,
				`UPDATE objects SET deleted_at=?2 WHERE deleted_at='' AND container_id IN ` + scope,
				`UPDATE attachments SET deleted_at=?2 WHERE deleted_at='' AND container_id IN ` + scope,
				`UPDATE upload_sessions SET status='failed',updated_at=?2 WHERE status='pending' AND container_id IN ` + scope,
			} {
				if _, e := tx.Exec(q, cid, now); e != nil {
					return e
				}
			}
			return storage.RecordAuditOutcomeTx(tx, s.UserID, "container.delete", cid, "", "success", auditReason(r, reason), RequestID(r))
		})
		if errors.Is(e, errDeleteReauth) {
			WriteError(w, r, 403, "forbidden", "re-authentication required")
			return
		}
		if errors.Is(e, errNotBlank) {
			WriteError(w, r, 409, "not_blank", "this notebook is in use")
			return
		}
		if writeTeamKeyError(w, r, e) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
	mux.Handle("DELETE /api/v1/containers/{id}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { remove(w, r, false) })))
	// A route of its own, not a parameter: a server without it answers 404 and deletes nothing.
	mux.Handle("DELETE /api/v1/containers/{id}/blank", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { remove(w, r, true) })))
	mux.Handle("POST /api/v1/containers/{id}/objects", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		cid := r.PathValue("id")
		if ids.Validate("cnt", cid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var role string
		if db.QueryRow(`SELECT m.role FROM memberships m WHERE m.container_id=? AND m.user_id=? AND m.revoked_at=''`, cid, s.UserID).Scan(&role) != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if !canEdit(role) {
			WriteError(w, r, 403, "forbidden", "insufficient role")
			return
		}
		var in struct {
			Kind string `json:"kind"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || (in.Kind != "note" && in.Kind != "folder") {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		id, _ := ids.Mint("obj")
		now := time.Now().UTC().Format(time.RFC3339)
		var seq int64
		err := requestOrgTx(db, r, func(tx *sql.Tx) error {
			role, _, err := memberTx(tx, cid, s.UserID)
			if err != nil {
				return err
			}
			if !canEdit(role) {
				return errInsufficientRole
			}
			if e := tx.QueryRow(`UPDATE containers SET change_seq=change_seq+1,updated_at=? WHERE id=? AND deleted_at='' RETURNING change_seq`, now, cid).Scan(&seq); e != nil {
				return e
			}
			_, e := tx.Exec(`INSERT INTO objects(id,container_id,kind,change_seq,created_at,updated_at) VALUES(?,?,?,?,?,?)`, id, cid, in.Kind, seq, now, now)
			return e
		})
		if writeTeamKeyError(w, r, err) {
			return
		}
		writeJSON(w, map[string]any{"id": id, "version": 0, "changeSeq": seq})
	})))
}
func credentialOrg(r *http.Request) string {
	if d, ok := auth.DeviceFromContext(r); ok {
		return d.OrgID
	}
	s, _ := auth.SessionFromContext(r)
	return s.OrgID
}

func requestOrgTx(db *sql.DB, r *http.Request, fn func(*sql.Tx) error) error {
	admitted := func(tx *sql.Tx) error {
		if err := admitTx(r, tx); err != nil {
			return err
		}
		return fn(tx)
	}
	if !storage.IsPostgres(db) {
		return dbTx(db, admitted)
	}
	return dbTxContext(storage.OrgWrite(r.Context(), credentialOrg(r)), db, admitted)
}

// admitTx repeats a native device's admission first thing in a write transaction: a sign-out, a
// disabled account or a stopped org can commit after its middleware ran.
func admitTx(r *http.Request, tx *sql.Tx) error {
	if d, ok := auth.DeviceFromContext(r); ok && d.Native {
		return auth.RecheckNativeDeviceTx(tx, d, time.Now().UTC())
	}
	return nil
}

// auditReason adds the native device that acted to an audit reason; a session's is unchanged.
func auditReason(r *http.Request, reason string) string {
	c, _ := auth.CallerFromContext(r)
	if c.DeviceID == "" {
		return reason
	}
	if reason != "" {
		reason += ","
	}
	return reason + "device=" + c.DeviceID
}

func dbTx(db *sql.DB, fn func(*sql.Tx) error) error {
	return dbTxContext(context.Background(), db, fn)
}

func dbTxContext(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	if e = fn(tx); e != nil {
		_ = tx.Rollback()
		return e
	}
	return tx.Commit()
}

var _ = strings.TrimSpace
