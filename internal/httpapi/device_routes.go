package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/keyprotocol"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func DeviceRoutes(mux RouteMux, db *sql.DB, cfg config.Config) {
	mux.Handle("GET /api/v1/devices/{id}/containers", auth.RequireEither(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := auth.CredentialUserID(r)
		id := r.PathValue("id")
		if ids.Validate("dev", id) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if d, ok := auth.DeviceFromContext(r); ok && d.ID != id {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		var owner string
		if db.QueryRow(`SELECT user_id FROM devices WHERE id=? AND platform<>'identity'`, id).Scan(&owner) != nil || owner != uid {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		rows, e := db.Query(`SELECT container_id FROM device_containers WHERE device_id=?`, id)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []string{}
		for rows.Next() {
			var cid string
			_ = rows.Scan(&cid)
			out = append(out, cid)
		}
		writeJSON(w, out)
	})))
	mux.Handle("PUT /api/v1/devices/{id}/containers", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		id := r.PathValue("id")
		if ids.Validate("dev", id) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var owner string
		if db.QueryRow(`SELECT user_id FROM devices WHERE id=? AND platform<>'identity'`, id).Scan(&owner) != nil || owner != s.UserID {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		var idsIn []string
		if json.NewDecoder(r.Body).Decode(&idsIn) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var kept int
		// The org's writer lock makes this take turns with every other change that counts key copies,
		// as for DELETE below.
		e := requestOrgTx(db, r, func(tx *sql.Tx) error {
			if _, e := tx.Exec(`DELETE FROM device_containers WHERE device_id=?`, id); e != nil {
				return e
			}
			for _, cid := range idsIn {
				if ids.Validate("cnt", cid) != nil {
					return errors.New("invalid container")
				}
				var member int
				if e := tx.QueryRow(`SELECT COUNT(*) FROM memberships m JOIN devices d ON d.user_id=m.user_id WHERE m.container_id=? AND m.user_id=? AND m.revoked_at='' AND d.id=? AND d.revoked_at=''`, cid, s.UserID, id).Scan(&member); e != nil || member == 0 {
					return errors.New("not a member")
				}
				if _, e := tx.Exec(`INSERT INTO device_containers(device_id,container_id,selected_at) VALUES(?,?,?)`, id, cid, time.Now().UTC().Format(time.RFC3339)); e != nil {
					return e
				}
			}
			// The deselected notebooks' envelopes go, except the last copy of a notebook key.
			var e error
			kept, e = deleteDeselectedKeepingLastTx(tx, id)
			return e
		})
		if e != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		sayKeptKeys(w, kept)
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("GET /api/v1/containers/{id}/envelopes", auth.RequireEither(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := auth.CredentialUserID(r)
		device, isDevice := auth.DeviceFromContext(r)
		cid := r.PathValue("id")
		if ids.Validate("cnt", cid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var member int
		if db.QueryRow(`SELECT COUNT(*) FROM memberships WHERE container_id=? AND user_id=? AND revoked_at=''`, cid, uid).Scan(&member) != nil || member == 0 {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		// A sender note is for the person it was written by: the others get the envelope alone.
		query := `SELECT k.id,k.device_id,k.key_generation,k.alg,k.envelope,k.created_at,CASE WHEN d.user_id=? AND d.platform='identity' THEN k.sender_note END FROM key_envelopes k JOIN devices d ON d.id=k.device_id WHERE k.container_id=?`
		args := []any{uid, cid}
		if isDevice && device.Native {
			// Its own copies and those of the person's identity, never another device's.
			query = `SELECT k.id,k.device_id,k.key_generation,k.alg,k.envelope,k.created_at,k.sender_note FROM key_envelopes k JOIN devices d ON d.id=k.device_id AND d.user_id=? AND (d.id=? OR d.platform='identity') WHERE k.container_id=?`
			args = []any{uid, device.ID, cid}
		} else if isDevice {
			var selected int
			if db.QueryRow(`SELECT COUNT(*) FROM device_containers WHERE device_id=? AND container_id=?`, device.ID, cid).Scan(&selected) != nil || selected == 0 {
				WriteError(w, r, 404, "not_found", "not found")
				return
			}
			query = `SELECT k.id,k.device_id,k.key_generation,k.alg,k.envelope,k.created_at,NULL FROM key_envelopes k JOIN device_containers dc ON dc.container_id=k.container_id AND dc.device_id=k.device_id WHERE k.container_id=? AND k.device_id=?`
			args = []any{cid, device.ID}
		}
		rows, e := db.Query(query, args...)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, did, alg, created string
			var gen int
			var env, note []byte
			_ = rows.Scan(&id, &did, &gen, &alg, &env, &created, &note)
			row := map[string]any{"id": id, "deviceId": did, "keyGeneration": gen, "alg": alg, "envelope": base64.StdEncoding.EncodeToString(env), "createdAt": created}
			if len(note) > 0 {
				row["senderNote"] = base64.StdEncoding.EncodeToString(note)
			}
			out = append(out, row)
		}
		writeJSON(w, out)
	})))
	mux.Handle("PUT /api/v1/containers/{id}/envelopes", auth.RequireUserActionStepUp(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		cid := r.PathValue("id")
		var in struct {
			Envelopes []envelopeIn `json:"envelopes"`
		}
		if ids.Validate("cnt", cid) != nil || json.NewDecoder(r.Body).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		err := requestOrgTx(db, r, func(tx *sql.Tx) error {
			now := time.Now().UTC()
			if err := auth.RecheckUserActionTx(tx, s, now); err != nil {
				return err
			}
			role, generation, err := memberTx(tx, cid, s.UserID)
			if err != nil {
				return err
			}
			for _, v := range in.Envelopes {
				target, err := putGenerationTx(tx, cid, generation, v.KeyGeneration)
				if err != nil {
					return err
				}
				if err := insertEnvelopeTx(tx, cid, target, s.UserID, role, v, now.Format(time.RFC3339)); err != nil {
					return err
				}
			}
			return nil
		})
		if writeTeamKeyError(w, r, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("PUT /api/v1/containers/{id}/sender-notes", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { putSenderNotes(w, r, db) })))
	mux.Handle("GET /api/v1/devices", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		rows, e := db.Query(`SELECT id,fingerprint,platform,created_at,last_seen_at,revoked_at FROM devices WHERE user_id=? AND platform<>'identity'`, s.UserID)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, fp, p, created, last, rev string
			_ = rows.Scan(&id, &fp, &p, &created, &last, &rev)
			out = append(out, map[string]any{"id": id, "fingerprint": fp, "platform": p, "createdAt": created, "lastSeenAt": last, "revoked": rev != ""})
		}
		writeJSON(w, out)
	})))
	mux.Handle("DELETE /api/v1/devices/{id}", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		if s, _ := auth.SessionFromContext(r); time.Since(s.CreatedAt) >= 5*time.Minute {
			WriteError(w, r, 403, "forbidden", "re-authentication required")
			return
		}
		s, _ := auth.SessionFromContext(r)
		id := r.PathValue("id")
		if ids.Validate("dev", id) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var kept int
		// The org's writer lock makes every removal that could count the same copies take turns, two
		// members of one shared notebook included: a notebook, its members and every device its keys
		// are wrapped to belong to one org (the *_org_match triggers of migration 0033).
		e := requestOrgTx(db, r, func(tx *sql.Tx) error {
			var n int
			if e := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE id=? AND user_id=? AND platform<>'identity'`, id, s.UserID).Scan(&n); e != nil || n == 0 {
				return sql.ErrNoRows
			}
			var e error
			kept, e = revokeDeviceTx(tx, r, s.UserID, id, "")
			return e
		})
		if e == sql.ErrNoRows {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		sayKeptKeys(w, kept)
		w.WriteHeader(http.StatusNoContent)
	})))
	// A device's own sign-out. It takes no recheck in the transaction: whatever committed in between,
	// the device ends, and one that ended already is left as it is.
	mux.Handle("POST /api/v1/devices/self/revoke", auth.RequireDeviceSignOut(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d, _ := auth.DeviceFromContext(r)
		e := dbTxContext(storage.OrgWrite(context.WithoutCancel(r.Context()), d.OrgID), db, func(tx *sql.Tx) error {
			var live int
			if e := tx.QueryRow(`SELECT COUNT(*) FROM devices WHERE id=? AND revoked_at=''`, d.ID).Scan(&live); e != nil || live == 0 {
				return e
			}
			_, e := revokeDeviceTx(tx, r, d.UserID, d.ID, "self")
			return e
		})
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("POST /api/v1/devices/pairing-token", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		if s, _ := auth.SessionFromContext(r); time.Since(s.CreatedAt) >= 5*time.Minute {
			WriteError(w, r, 403, "forbidden", "re-authentication required")
			return
		}
		s, _ := auth.SessionFromContext(r)
		tok, c, e := auth.MintSessionPairingToken(cfg.Secrets.PairingSecret, s.UserID, s.ID, time.Now().UTC())
		if e != nil {
			WriteError(w, r, 503, "unavailable", "pairing is unavailable")
			return
		}
		scheme := "https"
		if cfg.Server.DevInsecureCookies && !cfg.Server.BehindProxy {
			scheme = "http"
		}
		deepLink := "kynotes://pair?host=" + url.QueryEscape(scheme+"://"+r.Host) + "&token=" + url.QueryEscape(tok)
		writeJSON(w, map[string]any{"token": tok, "expiresAt": time.Unix(c.Exp, 0).UTC().Format(time.RFC3339), "deepLink": deepLink})
	})))
	mux.Handle("POST /api/v1/devices/register", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(cfg.Secrets.PairingSecret) < 32 {
			WriteError(w, r, 503, "unavailable", "pairing is unavailable")
			return
		}
		var in struct {
			PairingToken, PublicKey, Platform string
			LabelCiphertext                   string `json:"labelCiphertext"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.Platform == "identity" {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var raw []byte
		var e error
		if raw, e = base64.StdEncoding.DecodeString(in.PublicKey); e != nil || keyprotocol.ValidatePublicIdentity(raw) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var userID string
		parts := strings.Split(in.PairingToken, ".")
		if len(parts) != 2 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		p, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var claim auth.PairingClaims
		if json.Unmarshal(p, &claim) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if _, e = auth.ParsePairingToken(cfg.Secrets.PairingSecret, in.PairingToken, claim.Sub, time.Now().UTC()); e != nil {
			WriteError(w, r, 401, "unauthenticated", "invalid pairing token")
			return
		}
		userID = claim.Sub
		var org string
		if db.QueryRow(`SELECT org_id FROM users WHERE id=? AND account_kind='user' AND status='active'`, userID).Scan(&org) != nil {
			WriteError(w, r, 401, "unauthenticated", "invalid pairing token")
			return
		}
		fp := sha256.Sum256(raw)
		deviceID, _ := ids.Mint("dev")
		secretBytes := make([]byte, 24)
		if _, e = rand.Read(secretBytes); e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		secret := hex.EncodeToString(secretBytes)
		sh := sha256.Sum256([]byte(secret))
		nonceHash := sha256.Sum256([]byte(claim.Nonce))
		label, _ := base64.StdEncoding.DecodeString(in.LabelCiphertext)
		if len(label) > 4096 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		e = dbTxContext(storage.OrgWrite(context.Background(), org), db, func(tx *sql.Tx) error {
			// Recheck expiry after acquiring the writer lock.
			currentTime := time.Now().UTC()
			if !currentTime.Before(time.Unix(claim.Exp, 0)) {
				return errors.New("expired pairing token")
			}
			now = currentTime.Format(time.RFC3339)
			tenancy, err := storage.TenancyOf(tx)
			if err != nil {
				return err
			}
			multi := hostedClient(tenancy)
			var subject string
			if err := tx.QueryRow(`SELECT sso_subject FROM users WHERE id=? AND status='active'`, userID).Scan(&subject); err != nil {
				return err
			}
			originSession := ""
			if claim.SessionID != "" {
				var issuer, sCreated, sExpires, sHard string
				var sExportOnly int
				if err := tx.QueryRow(`SELECT sso_issuer,created_at,expires_at,hard_expires_at,export_only FROM sessions WHERE id=? AND user_id=? AND revoked_at=''`, claim.SessionID, userID).Scan(&issuer, &sCreated, &sExpires, &sHard, &sExportOnly); err != nil {
					return err
				}
				if !auth.SessionLive(sCreated, sExpires, sHard, sExportOnly == 1, multi, currentTime) {
					return errors.New("expired authorizing session")
				}
				if issuer != "" {
					originSession = claim.SessionID
				}
			} else if subject != "" {
				// Pre-upgrade tokens cannot prove whether their authorizing SSO login ended.
				return errors.New("unbound SSO pairing token")
			}
			if multi && originSession == "" {
				return errors.New("unbound device pairing is refused in multi-tenant mode")
			}
			if _, e := tx.Exec(`INSERT INTO pairing_nonces(nonce,purpose,user_id,used_at,expires_at) VALUES(?,?,?,?,?)`, hex.EncodeToString(nonceHash[:]), claim.Purpose, userID, now, time.Unix(claim.Exp, 0).UTC().Format(time.RFC3339)); e != nil {
				return e
			}
			var existing string
			if scanErr := tx.QueryRow(`SELECT id FROM devices WHERE user_id=? AND fingerprint=? AND platform<>'identity'`, userID, hex.EncodeToString(fp[:])).Scan(&existing); scanErr == nil {
				deviceID = existing
				_, e = tx.Exec(`UPDATE devices SET public_key=?,secret_hash=?,label_ciphertext=?,platform=?,revoked_at='',sso_session_id=?,sso_issuer='',sso_client_id='',sso_subject='',sso_sid='',sso_issued_at=0,expires_at='',hard_expires_at='' WHERE id=?`, in.PublicKey, "sha256:"+hex.EncodeToString(sh[:]), label, in.Platform, originSession, existing)
				return e
			}
			_, e = tx.Exec(`INSERT INTO devices(id,user_id,public_key,fingerprint,secret_hash,label_ciphertext,platform,created_at,sso_session_id) VALUES(?,?,?,?,?,?,?,?,?)`, deviceID, userID, in.PublicKey, hex.EncodeToString(fp[:]), "sha256:"+hex.EncodeToString(sh[:]), label, in.Platform, now, originSession)
			return e
		})
		if e != nil {
			WriteError(w, r, 409, "pairing_token_used", "pairing token already used")
			return
		}
		writeJSON(w, map[string]string{"deviceId": deviceID, "deviceSecret": secret, "fingerprint": hex.EncodeToString(fp[:])})
	}))
}

// revokeDeviceTx ends one of userID's devices and audits it. Its envelopes go, except the last copy of
// a notebook key: a removed only device keeps it. It returns how many notebooks kept a copy.
func revokeDeviceTx(tx *sql.Tx, r *http.Request, userID, id, reason string) (kept int, err error) {
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err = tx.Exec(`UPDATE devices SET revoked_at=? WHERE id=?`, now, id); err != nil {
		return 0, err
	}
	if kept, err = deleteEnvelopesKeepingLastTx(tx, oneDevice(id), oneDevice(id)); err != nil {
		return 0, err
	}
	if _, err = tx.Exec(`DELETE FROM device_containers WHERE device_id=?`, id); err != nil {
		return 0, err
	}
	if kept > 0 {
		if reason != "" {
			reason += ","
		}
		reason += "keys_kept=" + strconv.Itoa(kept)
	}
	auditID, err := ids.Mint("aud")
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(`INSERT INTO audit_events(id,user_id,event,container_id,object_id,created_at,at,outcome,actor_user_id,actor_device_id,request_id,reason_code,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,`+storage.AuditOrgSQL+`)`, auditID, userID, "device.revoke", "", "", now, now, "success", userID, id, RequestID(r), reason, userID)
	return kept, err
}
