package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

var errQuota = errors.New("quota exceeded")

// writeQuota answers a write its owner's, team's or org's storage refuses, and reports whether it
// did. A storage.PoolWait is 503: the client keeps the write and sends it again after Retry-After.
func writeQuota(w http.ResponseWriter, r *http.Request, over bool, err error) bool {
	var wait storage.PoolWait
	switch {
	case errors.As(err, &wait):
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.RetryAfter/time.Second)))
		w.Header().Set("Cache-Control", "no-store")
		WriteError(w, r, http.StatusServiceUnavailable, "unavailable", "Your organization's storage limit can't be checked right now. Try again shortly.")
	case errors.Is(err, errQuota), err == nil && over:
		WriteError(w, r, http.StatusRequestEntityTooLarge, "quota_exceeded", "quota exceeded")
	default:
		return false
	}
	return true
}

// MaxShareLinkLifetime caps a sealed share link's expiry; GC deletes a link once it expires.
const MaxShareLinkLifetime = 30 * 24 * time.Hour

func ShareLinkRoutes(mux RouteMux, db *sql.DB, limits config.Limits) {
	mux.Handle("POST /api/v1/share-links", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		var in struct {
			Ciphertext string `json:"ciphertext"`
			ExpiresAt  string `json:"expiresAt"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, maxShareLinkBody)).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		expires, err := time.Parse(time.RFC3339, in.ExpiresAt)
		if err != nil || !expires.After(time.Now().UTC()) || expires.After(time.Now().UTC().Add(MaxShareLinkLifetime)) {
			WriteError(w, r, 400, "invalid_request", "invalid expiry: a share link lasts at most 30 days")
			return
		}
		sealed, err := base64.RawURLEncoding.DecodeString(in.Ciphertext)
		if err != nil || len(sealed) < 16 || len(sealed) > maxShareLinkContent {
			WriteError(w, r, 400, "invalid_request", "invalid ciphertext")
			return
		}
		id, _ := ids.Mint("shl")
		var tokenBytes [32]byte
		if _, err = rand.Read(tokenBytes[:]); err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		token := base64.RawURLEncoding.EncodeToString(tokenBytes[:])
		sum := sha256.Sum256([]byte(token))
		now := time.Now().UTC().Format(time.RFC3339)
		err = blobTransaction(r, db, func(tx *sql.Tx) error {
			var quota int64
			var org, status string
			e := tx.QueryRow(`SELECT quota_bytes,org_id,status FROM users WHERE id=?`, s.UserID).Scan(&quota, &org, &status)
			// The account may have been paused, disabled or deleted since the request began: no link after that.
			switch {
			case errors.Is(e, sql.ErrNoRows) || e == nil && status != "active" && status != storage.AccountPaused:
				return auth.ErrSignedOut
			case e != nil:
				return e
			case status == storage.AccountPaused:
				return auth.ErrOrgStopped
			}
			if e := storage.PublicLinks(tx, org); e != nil {
				return e
			}
			over, e := userQuotaExceeded(tx, limits, s.UserID, quota, "", int64(len(sealed)))
			if e == nil && !over {
				over, e = storage.PoolRefuses(db, tx, org, "", int64(len(sealed))) // the org's pool (N10)
			}
			if e != nil || over {
				if e == nil {
					e = errQuota
				}
				return e
			}
			if _, e := tx.Exec(`INSERT INTO sealed_share_links(id,token_hash,ciphertext,expires_at,created_at,owner_user_id,org_id) VALUES(?,?,?,?,?,?,(SELECT org_id FROM users WHERE id=?))`, id, hex.EncodeToString(sum[:]), sealed, expires.UTC().Format(time.RFC3339), now, s.UserID, s.UserID); e != nil {
				return e
			}
			if e := storage.CleanupFor(db).Reserve(tx, "sealed_share_link", id, ""); e != nil {
				return e
			}
			if e := storage.RecordAuditOutcomeTx(tx, s.UserID, "share_link.create", "", id, "success", "", RequestID(r)); e != nil {
				return e
			}
			return checkDatabaseBudget(db, tx)
		})
		var off storage.PublicLinksOff
		if errors.As(err, &off) {
			WriteError(w, r, http.StatusForbidden, "public_links_off", off.Error())
			return
		}
		if writeStorageFull(w, r, err) {
			return
		}
		if writeQuota(w, r, false, err) {
			return
		}
		if auth.SignedOut(err) || errors.Is(err, auth.ErrOrgStopped) {
			auth.SessionFailure(w, err)
			return
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, map[string]any{"id": id, "token": token, "expiresAt": expires.UTC().Format(time.RFC3339)})
	})))

	// The caller's own live sealed links, newest first, so they can revoke one they regret.
	mux.Handle("GET /api/v1/share-links", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		rows, err := db.Query(`SELECT id,created_at,expires_at,length(ciphertext) FROM sealed_share_links WHERE owner_user_id=? AND revoked_at='' AND expires_at>? ORDER BY created_at DESC,id`, s.UserID, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		type link struct {
			ID        string `json:"id"`
			CreatedAt string `json:"createdAt"`
			ExpiresAt string `json:"expiresAt"`
			Bytes     int64  `json:"bytes"`
		}
		out := []link{}
		for rows.Next() {
			var l link
			if rows.Scan(&l.ID, &l.CreatedAt, &l.ExpiresAt, &l.Bytes) == nil {
				out = append(out, l)
			}
		}
		if rows.Err() != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, out)
	})))

	// Whether links of the caller's org work now, and if not, why: the page says it before anybody tries.
	mux.Handle("GET /api/v1/share-links/status", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.SessionFromContext(r)
		var org string
		err := db.QueryRow(`SELECT org_id FROM users WHERE id=?`, s.UserID).Scan(&org)
		if err == nil {
			err = storage.PublicLinks(db, org)
		}
		var off storage.PublicLinksOff
		if err != nil && !errors.As(err, &off) {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, map[string]any{"allowed": off == "", "message": string(off)})
	})))

	mux.Handle("DELETE /api/v1/share-links/{id}", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		id := r.PathValue("id")
		if ids.Validate("shl", id) != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		err := blobTransaction(r, db, func(tx *sql.Tx) error {
			now := time.Now().UTC().Format(time.RFC3339)
			cleanup := storage.CleanupFor(db)
			changed, e := cleanup.RevokeSealedLink(tx, id, s.UserID, now)
			if e != nil {
				return e
			}
			if !changed {
				return sql.ErrNoRows
			}
			return cleanup.Fill(tx, "sealed_share_link", id, "", s.UserID, RequestID(r), "", now)
		})
		if errors.Is(err, sql.ErrNoRows) {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))

	mux.HandleFunc("GET /api/v1/share-links/{token}", func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("token")
		if len(token) != 43 {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		sum := sha256.Sum256([]byte(token))
		var sealedExpires, org string
		var sealed []byte
		var pending int
		if err := db.QueryRow(`SELECT ciphertext,expires_at,org_id,CASE WHEN `+storage.OrgServes("org_id")+` THEN 0 ELSE 1 END FROM sealed_share_links WHERE token_hash=? AND revoked_at='' AND (`+storage.OrgServes("org_id")+` OR `+storage.OrgPending("org_id")+`)`, hex.EncodeToString(sum[:])).Scan(&sealed, &sealedExpires, &org, &pending); err != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if pending == 1 { // the org's state is unknown: the link waits, it is not gone
			writeOrgUnknown(w, r)
			return
		}
		expiresAt, err := time.Parse(time.RFC3339, sealedExpires)
		if err != nil || !expiresAt.After(time.Now().UTC()) {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if err := storage.PublicLinks(db, org); err != nil {
			var off storage.PublicLinksOff
			if !errors.As(err, &off) {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			// A stranger may read this one, so it says nothing about payments. The link is kept.
			w.Header().Set("Cache-Control", "no-store")
			WriteError(w, r, http.StatusForbidden, "public_links_off", "The organization this link comes from can't use public links yet. Ask the person who sent it to you.")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(sealed)))
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(sealed)
	})
}
