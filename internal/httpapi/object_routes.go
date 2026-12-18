package httpapi

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// onAfterObjectFinalize is an optional test hook invoked right after tmp.Finalize succeeds
// and before blobBegin/claimBlob commits the blobs row.
var onAfterObjectFinalize atomic.Pointer[func()]

func commitReceipt(objectID, digest string, version, bytes, generation, baseVersion, changeSeq int64) string {
	h := sha256.New()
	_, _ = h.Write([]byte("kynotes-commit-receipt-v1\x00"))
	writeReceiptString := func(v string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(v)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(v))
	}
	writeReceiptInt := func(v int64) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(v))
		_, _ = h.Write(n[:])
	}
	writeReceiptString(objectID)
	writeReceiptInt(version)
	writeReceiptString(digest)
	writeReceiptInt(bytes)
	writeReceiptInt(generation)
	writeReceiptInt(baseVersion)
	writeReceiptInt(changeSeq)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func currentCommitReceipt(db rowQuerier, objectID string, version int64) string {
	var digest string
	var bytes, generation, baseVersion, changeSeq int64
	if db.QueryRow(`SELECT v.blob_digest,v.ciphertext_bytes,v.key_generation,v.base_version,v.change_seq FROM object_versions v WHERE v.object_id=? AND v.version=?`, objectID, version).Scan(&digest, &bytes, &generation, &baseVersion, &changeSeq) != nil {
		return ""
	}
	return commitReceipt(objectID, digest, version, bytes, generation, baseVersion, changeSeq)
}

func ObjectRoutes(mux RouteMux, db *sql.DB, blobs blobstore.Backend, limits config.Limits) {
	max := limits.ObjectMaxBytes
	mux.Handle("GET /api/v1/objects/{id}/conflicts", auth.RequireEither(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, _ := auth.CredentialUserID(r)
		oid := r.PathValue("id")
		if ids.Validate("obj", oid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		query := `SELECT c.id,c.base_version,c.current_version,c.ciphertext_bytes,c.key_generation,c.created_at,c.resolved_at FROM conflicts c JOIN memberships m ON m.container_id=c.container_id AND m.user_id=? WHERE c.object_id=? AND m.revoked_at='' ORDER BY c.created_at`
		args := []any{uid, oid}
		if d, ok := auth.DeviceFromContext(r); ok {
			var selected int
			if db.QueryRow(`SELECT COUNT(*) FROM objects o JOIN memberships m ON m.container_id=o.container_id AND m.user_id=? JOIN device_containers dc ON dc.container_id=o.container_id AND dc.device_id=? WHERE o.id=? AND m.revoked_at=''`, uid, d.ID, oid).Scan(&selected) != nil || selected == 0 {
				WriteError(w, r, 404, "not_found", "not found")
				return
			}
			query = `SELECT c.id,c.base_version,c.current_version,c.ciphertext_bytes,c.key_generation,c.created_at,c.resolved_at FROM conflicts c JOIN memberships m ON m.container_id=c.container_id AND m.user_id=? JOIN device_containers dc ON dc.container_id=c.container_id AND dc.device_id=? WHERE c.object_id=? AND m.revoked_at='' ORDER BY c.created_at`
			args = []any{uid, d.ID, oid}
		}
		rows, e := db.Query(query, args...)
		if e != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id, created, res string
			var base, cur, size, generation int64
			if rows.Scan(&id, &base, &cur, &size, &generation, &created, &res) != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			out = append(out, map[string]any{"id": id, "baseVersion": base, "currentVersion": cur, "bytes": size, "keyGeneration": generation, "createdAt": created, "resolved": res != ""})
		}
		if rows.Err() != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		writeJSON(w, out)
	})))
	mux.Handle("GET /api/v1/conflicts/{id}", auth.RequireEither(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		uid, _ := auth.CredentialUserID(r)
		if ids.Validate("cfl", r.PathValue("id")) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		query := `SELECT c.blob_digest,c.ciphertext_bytes FROM conflicts c JOIN memberships m ON m.container_id=c.container_id AND m.user_id=? WHERE c.id=? AND m.revoked_at=''`
		args := []any{uid, r.PathValue("id")}
		if d, ok := auth.DeviceFromContext(r); ok {
			query = `SELECT c.blob_digest,c.ciphertext_bytes FROM conflicts c JOIN memberships m ON m.container_id=c.container_id AND m.user_id=? JOIN device_containers dc ON dc.container_id=c.container_id AND dc.device_id=? WHERE c.id=? AND m.revoked_at=''`
			args = []any{uid, d.ID, r.PathValue("id")}
		}
		var digest string
		var size int64
		if e := db.QueryRow(query, args...).Scan(&digest, &size); e != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if e := prepareBlobOpen(blobs); e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		releaseTransfer, ok := acquireBlobTransfer(w, r, blobs, uid)
		if !ok {
			return
		}
		defer releaseTransfer()
		f, _, e := blobs.Open(digest)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, "", time.Time{}, f)
	})))
	mux.Handle("POST /api/v1/conflicts/{id}/resolve", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		if ids.Validate("cfl", r.PathValue("id")) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		e := blobTransaction(r, db, blobs, func(tx *sql.Tx) error {
			var cid, role string
			if e := tx.QueryRow(`SELECT c.container_id,m.role FROM conflicts c JOIN memberships m ON m.container_id=c.container_id AND m.user_id=? WHERE c.id=? AND m.revoked_at=''`, s.UserID, r.PathValue("id")).Scan(&cid, &role); e != nil {
				return e
			}
			if role != "owner" && role != "admin" && role != "editor" {
				return errInsufficientRole
			}
			var seq int64
			if e := tx.QueryRow(`UPDATE containers SET change_seq=change_seq+1,updated_at=? WHERE id=? RETURNING change_seq`, now, cid).Scan(&seq); e != nil {
				return e
			}
			_, e := tx.Exec(`UPDATE conflicts SET resolved_at=?,change_seq=? WHERE id=?`, now, seq, r.PathValue("id"))
			return e
		})
		if writeTeamKeyError(w, r, e) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("DELETE /api/v1/objects/{id}", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		oid := r.PathValue("id")
		var cid, role string
		if ids.Validate("obj", oid) != nil || db.QueryRow(`SELECT o.container_id,m.role FROM objects o JOIN memberships m ON m.container_id=o.container_id AND m.user_id=? WHERE o.id=? AND m.revoked_at=''`, s.UserID, oid).Scan(&cid, &role) != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if role != "owner" && role != "admin" && role != "editor" {
			WriteError(w, r, 403, "forbidden", "insufficient role")
			return
		}
		now := time.Now().UTC().Format(time.RFC3339)
		if e := blobTransaction(r, db, blobs, func(tx *sql.Tx) error {
			var seq int64
			if e := tx.QueryRow(`UPDATE containers SET change_seq=change_seq+1,updated_at=? WHERE id=? RETURNING change_seq`, now, cid).Scan(&seq); e != nil {
				return e
			}
			if _, e := tx.Exec(`UPDATE objects SET deleted_at=?,change_seq=?,updated_at=? WHERE id=?`, now, seq, now, oid); e != nil {
				return e
			}
			// Only this object's attachments: an upload not yet linked to its note is not orphaned.
			// ponytail: a never-linked attachment stays live; upgrade path is an age-gated GC tombstone.
			if _, e := tx.Exec(`UPDATE attachments SET deleted_at=? WHERE deleted_at='' AND id IN (SELECT attachment_id FROM attachment_refs WHERE object_id=?) AND NOT EXISTS(SELECT 1 FROM attachment_refs r WHERE r.attachment_id=attachments.id AND r.object_id!=?)`, now, oid, oid); e != nil {
				return e
			}
			if _, e := tx.Exec(`DELETE FROM attachment_refs WHERE object_id=?`, oid); e != nil {
				return e
			}
			// A gone page's comments and conflicts go with its versions, so their bytes leave the quota and the disk.
			if _, e := tx.Exec(`DELETE FROM comments WHERE object_id=?`, oid); e != nil {
				return e
			}
			if _, e := tx.Exec(`DELETE FROM conflicts WHERE object_id=?`, oid); e != nil {
				return e
			}
			_, e := tx.Exec(`DELETE FROM object_versions WHERE object_id=?`, oid)
			return e
		}); e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("GET /api/v1/objects/{id}", auth.RequireEither(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		uid, _ := auth.CredentialUserID(r)
		oid := r.PathValue("id")
		if ids.Validate("obj", oid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var cid, digest, savedAt string
		var version, gen, containerSeq int64
		selected, ok := versionSelector(r.URL.Query().Get("version"))
		if !ok {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if e := db.QueryRow(`SELECT o.container_id,v.blob_digest,v.version,v.key_generation,c.change_seq,v.created_at FROM objects o JOIN containers c ON c.id=o.container_id JOIN memberships m ON m.container_id=o.container_id AND m.user_id=? JOIN object_versions v ON v.object_id=o.id AND v.version=COALESCE(?,o.current_version) WHERE o.id=? AND m.revoked_at=''`, uid, selected, oid).Scan(&cid, &digest, &version, &gen, &containerSeq, &savedAt); e != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if d, ok := auth.DeviceFromContext(r); ok {
			var selected int
			if db.QueryRow(`SELECT COUNT(*) FROM device_containers WHERE device_id=? AND container_id=?`, d.ID, cid).Scan(&selected) != nil || selected == 0 {
				WriteError(w, r, 404, "not_found", "not found")
				return
			}
		}
		if e := prepareBlobOpen(blobs); e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		releaseTransfer, ok := acquireBlobTransfer(w, r, blobs, uid)
		if !ok {
			return
		}
		defer releaseTransfer()
		f, size, e := blobs.Open(digest)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer f.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("X-Kynotes-Version", strconv.FormatInt(version, 10))
		w.Header().Set("X-Kynotes-Key-Generation", strconv.FormatInt(gen, 10))
		w.Header().Set("X-Kynotes-Digest", digest)
		w.Header().Set("X-Kynotes-Change-Seq", strconv.FormatInt(containerSeq, 10))
		// When this version was saved (server clock, RFC 3339): the page list's date.
		w.Header().Set("X-Kynotes-Saved-At", savedAt)
		_, _ = io.Copy(w, f)
	})))
	mux.Handle("PUT /api/v1/objects/{id}", auth.RequireSession(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.SessionFromContext(r)
		oid := r.PathValue("id")
		if ids.Validate("obj", oid) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var cid, role string
		var current int64
		if e := db.QueryRow(`SELECT o.container_id,o.current_version,m.role FROM objects o JOIN memberships m ON m.container_id=o.container_id AND m.user_id=? WHERE o.id=? AND o.deleted_at='' AND m.revoked_at=''`, s.UserID, oid).Scan(&cid, &current, &role); e != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if role != "owner" && role != "admin" && role != "editor" {
			WriteError(w, r, 403, "forbidden", "insufficient role")
			return
		}
		generation, _ := strconv.ParseInt(r.Header.Get("X-Kynotes-Key-Generation"), 10, 64)
		if writeTeamKeyError(w, r, checkWriteGate(db, cid, s.UserID, generation, r.Header.Get(keySchemeHeader))) {
			return
		}
		routing := []byte{}
		if encoded := r.Header.Get("X-Kynotes-Routing-Ciphertext"); encoded != "" {
			var decodeErr error
			routing, decodeErr = base64.StdEncoding.DecodeString(encoded)
			if decodeErr != nil || len(routing) > 1024 {
				WriteError(w, r, 400, "invalid_request", "invalid request")
				return
			}
		}
		idemKey := r.Header.Get("Idempotency-Key")
		idemHash := ""
		if idemKey != "" {
			sum := sha256.Sum256([]byte(s.UserID + "\x00" + "PUT /api/v1/objects/{id}" + "\x00" + idemKey))
			idemHash = hex.EncodeToString(sum[:])
			if replayObjectSave(w, r, db, oid, idemHash) {
				return
			}
		}
		base, e := strconv.ParseInt(r.Header.Get("X-Kynotes-Base-Version"), 10, 64)
		if e != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if max > 0 && r.ContentLength > max {
			WriteError(w, r, 413, "payload_too_large", "payload too large")
			return
		}
		tmp, e := blobs.NewTemp(oid + "-" + strconv.FormatInt(time.Now().UnixNano(), 10))
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		e, admitted := readStreamedBody(w, r, func(raw io.Reader) error {
			body := raw
			if max > 0 {
				body = io.LimitReader(raw, max+1)
			}
			_, err := io.Copy(tmp, body)
			return err
		})
		if !admitted {
			_ = tmp.Abort()
			return
		}
		if e != nil {
			_ = tmp.Abort()
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if max > 0 && tmp.Size() > max {
			_ = tmp.Abort()
			WriteError(w, r, 413, "payload_too_large", "payload too large")
			return
		}
		// A body refused for quota, or for a page deleted while it streamed, never becomes a blob file:
		// checked before Finalize, outside the write lock, and again inside the transaction below.
		var stillLive int
		if e = db.QueryRow(`SELECT COUNT(*) FROM objects WHERE id=? AND deleted_at=''`, oid).Scan(&stillLive); e != nil || stillLive == 0 {
			_ = tmp.Abort()
			if e != nil {
				WriteError(w, r, 500, "internal", "internal server error")
			} else {
				WriteError(w, r, 404, "not_found", "not found")
			}
			return
		}
		if over, err := quotaExceeded(db, db, limits, cid, "", tmp.Size()); err != nil || over {
			_ = tmp.Abort()
			if err != nil {
				WriteError(w, r, 500, "internal", "internal server error")
			} else {
				WriteError(w, r, 413, "quota_exceeded", "quota exceeded")
			}
			return
		}
		digest, size, e := tmp.Finalize("")
		if e != nil {
			_ = tmp.Abort()
			if errors.Is(e, errAdmissionBusy) {
				writeAdmissionBusy(w, r)
				return
			}
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if hook := onAfterObjectFinalize.Load(); hook != nil {
			(*hook)()
		}
		now := time.Now().UTC().Format(time.RFC3339)
		tx, e := blobBegin(r, db, blobs)
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		// A save refused here (a change committed between the check above and this transaction, or a
		// parallel save took the last quota) drops its file unless a blobs row already claims the digest.
		// A removal, demotion or rotation may have committed while the body streamed.
		refuse := func() {
			dropUnclaimed(tx, blobs, digest)
			_ = tx.Rollback()
		}
		if e = checkWriteGate(tx, cid, s.UserID, generation, r.Header.Get(keySchemeHeader)); e != nil {
			refuse()
			writeTeamKeyError(w, r, e)
			return
		}
		if e = tx.QueryRow(`SELECT role FROM memberships WHERE container_id=? AND user_id=? AND revoked_at=''`, cid, s.UserID).Scan(&role); e == nil && role != "owner" && role != "admin" && role != "editor" {
			e = errInsufficientRole
		}
		if e != nil {
			refuse()
			writeTeamKeyError(w, r, e)
			return
		}
		// Another tab may have committed this exact edit while both bodies streamed.
		// Replay before charging quota or making another version/conflict.
		if idemHash != "" && replayObjectSave(w, r, tx, oid, idemHash) {
			refuse()
			return
		}
		if over, err := quotaExceeded(db, tx, limits, cid, "", size); err != nil || over {
			refuse()
			if err != nil {
				WriteError(w, r, 500, "internal", "internal server error")
			} else {
				WriteError(w, r, 413, "quota_exceeded", "quota exceeded")
			}
			return
		}
		var live int64
		if e = tx.QueryRow(`SELECT current_version FROM objects WHERE id=? AND deleted_at=''`, oid).Scan(&live); e != nil {
			refuse()
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		var changeSeq int64
		if e = tx.QueryRow(`UPDATE containers SET change_seq=change_seq+1 WHERE id=? RETURNING change_seq`, cid).Scan(&changeSeq); e != nil {
			_ = tx.Rollback()
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if base != live {
			cidID, _ := ids.Mint("cfl")
			e = claimBlob(tx, blobs, digest, cid, size, now)
			if e == nil {
				_, e = tx.Exec(`INSERT INTO conflicts(id,object_id,container_id,base_version,current_version,blob_digest,ciphertext_bytes,key_generation,change_seq,created_at,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,(SELECT org_id FROM containers WHERE id=?))`, cidID, oid, cid, base, live, digest, size, generation, changeSeq, now, cid)
			}
			if e == nil && idemHash != "" {
				_, e = tx.Exec(`INSERT INTO idempotency_keys(key,response_id,status_code,created_at,object_version) VALUES(?,?,?,?,?)`, idemHash, cidID, 409, now, live)
			}
			if e != nil {
				_ = tx.Rollback()
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			if e = tx.Commit(); e != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			blobsCommitted(blobs)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(409)
			writeJSON(w, map[string]any{"error": map[string]any{"code": "version_conflict", "message": "base version is stale", "requestId": RequestID(r)}, "currentVersion": live, "conflictId": cidID})
			return
		}
		next := live + 1
		e = claimBlob(tx, blobs, digest, cid, size, now)
		if e == nil {
			_, e = tx.Exec(`INSERT INTO object_versions(object_id,version,blob_digest,ciphertext_bytes,key_generation,base_version,change_seq,created_at,author_user_id,org_id) VALUES(?,?,?,?,?,?,?,?,?,(SELECT c.org_id FROM objects o JOIN containers c ON c.id=o.container_id WHERE o.id=?))`, oid, next, digest, size, generation, base, changeSeq, now, s.UserID, oid)
		}
		if e == nil {
			_, e = tx.Exec(`UPDATE objects SET current_version=?,change_seq=?,routing_ciphertext=?,updated_at=? WHERE id=?`, next, changeSeq, routing, now, oid)
		}
		if e == nil && idemHash != "" {
			_, e = tx.Exec(`INSERT INTO idempotency_keys(key,response_id,status_code,created_at,object_version) VALUES(?,?,?,?,?)`, idemHash, oid, 200, now, next)
		}
		if e != nil {
			_ = tx.Rollback()
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		if e = tx.Commit(); e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		blobsCommitted(blobs)
		writeJSON(w, map[string]any{"version": next, "digest": digest, "bytes": size, "commitReceipt": commitReceipt(oid, digest, next, size, generation, base, changeSeq)})
	})))
}

// dropUnclaimed deletes digest's file when no blobs row claims it, inside tx (which holds the write
// lock): a refused save's file then never outlives the refusal. A parallel save of the same bytes that
// finalized but has not claimed yet finds the file gone in claimBlob and fails; its client retries.
func dropUnclaimed(tx *sql.Tx, blobs blobstore.Backend, digest string) {
	if _, object := blobs.(*requestObjects); object {
		return
	} // Orphan sweep owns refused remote writes outside N3.
	var claimed int
	if tx.QueryRow(`SELECT COUNT(*) FROM blobs WHERE digest=?`, digest).Scan(&claimed) == nil && claimed == 0 {
		_ = blobs.Delete(digest)
	}
}

// claimBlob records a finalized blob for cid and clears its GC mark. GC deletes files only
// inside its own write transaction (storage.sweepBlob), so a file present here outlives tx.
func claimBlob(tx *sql.Tx, blobs blobstore.Backend, digest, cid string, size int64, now string) error {
	if b, ok := blobs.(*requestObjects); ok {
		if e := b.checkServes(tx, cid); e != nil {
			return e
		}
		if e := b.consumePublishLease(tx, digest); e != nil {
			return e
		}
	}
	if _, e := tx.Exec(`INSERT INTO blobs(digest,size_bytes,created_at,org_id) VALUES(?,?,?,(SELECT org_id FROM containers WHERE id=?)) ON CONFLICT(org_id,digest) DO UPDATE SET unreferenced_since=''`, digest, size, now, cid); e != nil {
		return e
	}
	if _, e := tx.Exec(`INSERT INTO blob_containers(digest,container_id,first_seen_at,org_id) VALUES(?,?,?,(SELECT org_id FROM containers WHERE id=?)) ON CONFLICT DO NOTHING`, digest, cid, now, cid); e != nil {
		return e
	}
	_, ok, e := blobs.Stat(digest)
	if e == nil && !ok {
		e = os.ErrNotExist
	}
	return e
}

// replayObjectSave returns whether a response was sent (including an unreadable-key error).
// Call it under the write transaction too: two drains can pass the initial lookup together.
func replayObjectSave(w http.ResponseWriter, r *http.Request, q rowQuerier, oid, key string) bool {
	var status int
	var resource string
	var version int64
	err := q.QueryRow(`SELECT status_code,response_id,object_version FROM idempotency_keys WHERE key=?`, key).Scan(&status, &resource, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		WriteError(w, r, 500, "internal", "internal server error")
		return true
	}
	if status == 409 {
		w.WriteHeader(409)
		writeJSON(w, map[string]any{"error": map[string]any{"code": "version_conflict", "message": "base version is stale", "requestId": RequestID(r)}, "conflictId": resource, "currentVersion": version})
		return true
	}
	// Legacy keys predate stored response versions. Do not invent historical provenance.
	if version == 0 {
		if err := q.QueryRow(`SELECT current_version FROM objects WHERE id=?`, oid).Scan(&version); err != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return true
		}
	}
	writeJSON(w, map[string]any{"version": version, "resourceId": resource, "commitReceipt": currentCommitReceipt(q, oid, version)})
	return true
}

// sqliteNumber is the text SQLite's numeric affinity reads as a number.
var sqliteNumber = regexp.MustCompile(`^\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?\s*$`)

// versionSelector reads ?version= as the page read always compared it, on SQLite, with the
// INTEGER column: "" is the current version (nil); text SQLite reads as a number equal to an
// integer selects that version; anything else matches no version (ok false). Deciding here
// and binding an integer gives PostgreSQL the same answers.
func versionSelector(raw string) (any, bool) {
	if raw == "" {
		return nil, true
	}
	if !sqliteNumber.MatchString(raw) {
		return nil, false
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
		return nil, false
	}
	return int64(f), true
}
