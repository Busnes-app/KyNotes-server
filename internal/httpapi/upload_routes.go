package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"io"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// uploadMaxLifetime caps a session that keeps refreshing its inactivity expiry.
const uploadMaxLifetime = 24 * time.Hour

var (
	uploadLocksMu sync.Mutex
	uploadLocks   = map[string]*uploadLock{}
)

type uploadLock struct {
	sync.Mutex
	users int
}

// lockUpload is an upload's turn (takeUploadTurn) on a server of its own; its entry goes once unused.
func lockUpload(id string) (unlock func()) {
	uploadLocksMu.Lock()
	l := uploadLocks[id]
	if l == nil {
		l = &uploadLock{}
		uploadLocks[id] = l
	}
	l.users++
	uploadLocksMu.Unlock()
	l.Lock()
	return func() {
		l.Unlock()
		uploadLocksMu.Lock()
		if l.users--; l.users == 0 {
			delete(uploadLocks, id)
		}
		uploadLocksMu.Unlock()
	}
}

// writeNoUpload answers an upload, or a membership, that wasn't read: 404 when there is none (err nil:
// somebody else's), and 503 when the database couldn't say. The browser takes a 404 for the upload's end.
func writeNoUpload(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		auth.SessionUnavailable(w)
		return
	}
	WriteError(w, r, 404, "not_found", "not found")
}

func UploadRoutes(mux RouteMux, db *sql.DB, blobs blobstore.Backend, cfg config.Config) {
	mux.Handle("GET /api/v1/uploads/{id}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.CallerFromContext(r)
		if ids.Validate("ups", r.PathValue("id")) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var uid, status, expires string
		var received, next int64
		if e := db.QueryRow(`SELECT user_id,status,received_bytes,next_chunk,expires_at FROM upload_sessions WHERE id=?`, r.PathValue("id")).Scan(&uid, &status, &received, &next, &expires); e != nil || uid != s.UserID {
			writeNoUpload(w, r, e)
			return
		}
		writeJSON(w, map[string]any{"uploadId": r.PathValue("id"), "status": status, "receivedBytes": received, "nextChunk": next, "expiresAt": expires})
	})))
	mux.Handle("DELETE /api/v1/uploads/{id}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		id := r.PathValue("id")
		if ids.Validate("ups", id) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var uid string
		if e := db.QueryRowContext(r.Context(), `SELECT user_id FROM upload_sessions WHERE id=?`, id).Scan(&uid); e != nil || uid != s.UserID {
			writeNoUpload(w, r, e)
			return
		}
		// Whoever began an upload may always give it up; that only frees its space. A chunk under way is
		// counted before the file goes, or not at all. An upload that is over stays as it is: a finished
		// one still answers its finalize again, and the clean-up owns a failed one's file.
		// With several replicas nobody waits for a slow chunk here: it finds the upload cancelled and
		// drops the parts.
		turn, e := takeUploadTurn(r, db, blobs, id, false)
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		if turn != nil {
			defer turn.release()
		}
		var cancelled int64
		if e := blobTransaction(r, db, func(tx *sql.Tx) error {
			res, e := tx.Exec(`UPDATE upload_sessions SET status='failed',updated_at=? WHERE id=? AND status='pending'`, time.Now().UTC().Format(time.RFC3339), id)
			if e == nil {
				cancelled, e = res.RowsAffected()
			}
			return e
		}); e != nil {
			if status, _, _ := teamKeyError(e); status == 500 {
				WriteError(w, r, 503, "unavailable", "upload unavailable")
			} else {
				writeTeamKeyError(w, r, e)
			}
			return
		}
		if turn != nil && cancelled == 1 {
			dropUpload(blobs, id)
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("HEAD /api/v1/containers/{id}/attachments/by-digest/{digest}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.CallerFromContext(r)
		if ids.Validate("cnt", r.PathValue("id")) != nil || len(r.PathValue("digest")) != 64 || !isHex(r.PathValue("digest")) {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var n int
		if e := db.QueryRow(`SELECT COUNT(*) FROM blob_containers bc JOIN containers c ON c.id=bc.container_id AND c.deleted_at='' JOIN memberships m ON m.container_id=bc.container_id AND m.user_id=? WHERE bc.container_id=? AND bc.digest=? AND m.revoked_at=''`, s.UserID, r.PathValue("id"), r.PathValue("digest")).Scan(&n); e != nil || n == 0 {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		w.WriteHeader(http.StatusOK)
	})))
	mux.Handle("POST /api/v1/containers/{id}/uploads", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		cid := r.PathValue("id")
		var role string
		if ids.Validate("cnt", cid) != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if e := db.QueryRow(`SELECT role FROM memberships WHERE container_id=? AND user_id=? AND revoked_at=''`, cid, s.UserID).Scan(&role); e != nil {
			writeNoUpload(w, r, e)
			return
		}
		if !canEdit(role) {
			WriteError(w, r, 403, "forbidden", "insufficient role")
			return
		}
		if _, err := checkContainerKeyed(db, cid, s.UserID, r.Header.Get(keySchemeHeader)); writeTeamKeyError(w, r, err) {
			return
		}
		var in struct {
			DeclaredBytes  int64  `json:"declaredBytes"`
			ExpectedDigest string `json:"expectedDigest"`
			Kind           string `json:"kind"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || (in.Kind != "attachment" && in.Kind != "preview") || in.DeclaredBytes < 0 || in.DeclaredBytes > cfg.Limits.AttachmentMaxBytes || (in.ExpectedDigest != "" && (len(in.ExpectedDigest) != 64 || !isHex(in.ExpectedDigest))) {
			WriteError(w, r, 413, "payload_too_large", "payload too large")
			return
		}
		if over, err := quotaExceeded(db, db, cfg.Limits, cid, "", in.DeclaredBytes); err != nil || over {
			if !writeQuota(w, r, over, err) {
				WriteError(w, r, 500, "internal", "internal server error")
			}
			return
		}
		var fs syscall.Statfs_t
		if syscall.Statfs(cfg.DataDir, &fs) == nil && uint64(fs.Bavail)*uint64(fs.Bsize) < uint64(2*cfg.Limits.AttachmentMaxBytes) {
			WriteError(w, r, 503, "unavailable", "storage unavailable")
			return
		}
		id, _ := ids.Mint("ups")
		now := time.Now().UTC()
		ttl := uploadTTL(cfg)
		e := blobTransaction(r, db, func(tx *sql.Tx) error {
			if e := checkUploader(tx, cid, s.UserID, r.Header.Get(keySchemeHeader)); e != nil {
				return e
			}
			if e := checkUploadPool(db, tx, cid, "", in.DeclaredBytes); e != nil {
				return e
			}
			_, e := tx.Exec(`INSERT INTO upload_sessions(id,user_id,container_id,kind,declared_bytes,chunk_bytes,expected_digest,created_at,updated_at,expires_at,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,(SELECT org_id FROM containers WHERE id=?))`, id, s.UserID, cid, in.Kind, in.DeclaredBytes, cfg.Limits.ChunkBytes, in.ExpectedDigest, now.Format(time.RFC3339), now.Format(time.RFC3339), now.Add(ttl).Format(time.RFC3339), cid)
			return e
		})
		if writeQuota(w, r, false, e) {
			return
		}
		if writeTeamKeyError(w, r, e) {
			return
		}
		tmp, e := blobs.NewTemp(id)
		if e != nil {
			dropUnannouncedUpload(r, db, id)
			writeBlobError(w, r, e)
			return
		}
		_ = tmp.Close()
		writeJSON(w, map[string]any{"uploadId": id, "chunkBytes": cfg.Limits.ChunkBytes, "expiresAt": now.Add(ttl).UTC().Format(time.RFC3339), "nextChunk": 0})
	})))
	mux.Handle("PATCH /api/v1/uploads/{id}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		id := r.PathValue("id")
		if ids.Validate("ups", id) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var uid, cid string
		var received, next, declared, chunk int64
		var created, expires, status string
		const sessionSQL = `SELECT user_id,container_id,received_bytes,next_chunk,declared_bytes,chunk_bytes,created_at,expires_at,status FROM upload_sessions WHERE id=?`
		if e := db.QueryRow(sessionSQL, id).Scan(&uid, &cid, &received, &next, &declared, &chunk, &created, &expires, &status); e != nil || uid != s.UserID {
			writeNoUpload(w, r, e)
			return
		}
		if writeTeamKeyError(w, r, checkUploader(db, cid, s.UserID, r.Header.Get(keySchemeHeader))) {
			return
		}
		idx, e := strconv.ParseInt(r.Header.Get("X-Kynotes-Chunk-Index"), 10, 64)
		if e != nil || idx < 0 {
			WriteError(w, r, 400, "invalid_request", "invalid chunk index")
			return
		}
		// Read before locking: a slow body must not stall other chunks.
		var body []byte
		e, admitted := readStreamedBody(w, r, func(raw io.Reader) error {
			var err error
			body, err = io.ReadAll(io.LimitReader(raw, chunk+1))
			return err
		})
		if !admitted {
			return
		}
		if e != nil || int64(len(body)) > chunk {
			WriteError(w, r, 413, "payload_too_large", "payload too large")
			return
		}
		releaseTransfer, ok := acquireUploadTransfer(w, r, blobs, s.UserID)
		if !ok {
			return
		}
		defer releaseTransfer()
		turn, e := takeUploadTurn(r, db, blobs, id, true)
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		defer turn.release()
		if e := db.QueryRow(sessionSQL, id).Scan(&uid, &cid, &received, &next, &declared, &chunk, &created, &expires, &status); e != nil {
			writeNoUpload(w, r, e)
			return
		}
		// A removal or demotion may have committed while the body streamed.
		if writeTeamKeyError(w, r, checkUploader(db, cid, s.UserID, r.Header.Get(keySchemeHeader))) {
			return
		}
		if !uploadLive(status, created, expires) {
			WriteError(w, r, 410, "gone", "upload session expired")
			return
		}
		// A chunk that can't belong to the upload ends it. Its file goes only once that is recorded, or
		// the upload would stay live without its earlier chunks.
		tooLarge := func() {
			if _, e := failUpload(r, db, turn, id); e != nil {
				writeUploadFault(w, r, e)
				return
			}
			dropUpload(blobs, id)
			WriteError(w, r, 413, "payload_too_large", "payload too large")
		}
		if idx < next {
			if idx != next-1 {
				writeUploadConflict(w, r, next)
				return
			}
			expected := declared - idx*chunk
			if expected > chunk {
				expected = chunk
			}
			tmp, openErr := blobs.Reopen(id)
			if openErr != nil {
				writeUploadFault(w, r, openErr)
				return
			}
			previous := make([]byte, expected)
			readN, readErr := tmp.ReadAt(previous, idx*chunk)
			_ = tmp.Close()
			if errors.Is(readErr, blobstore.ErrPartMissing) {
				endLostUpload(w, r, db, turn, id)
				return
			}
			// Only a stored chunk of another size or content is a conflict (io.EOF: a shorter file).
			if readErr != nil && readN != len(previous) && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, blobstore.ErrDigestMismatch) {
				writeUploadFault(w, r, readErr)
				return
			}
			if readN != len(previous) || !bytes.Equal(body, previous) {
				writeUploadConflict(w, r, next)
				return
			}
			writeJSON(w, map[string]any{"receivedBytes": received, "nextChunk": next})
			return
		}
		if idx != next {
			writeUploadConflict(w, r, next)
			return
		}
		if int64(len(body)) == 0 || received+int64(len(body)) > declared || (received+int64(len(body)) < declared && int64(len(body)) != chunk) {
			tooLarge()
			return
		}
		tmp, e := blobs.Reopen(id)
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		// A chunk written before a counter update that never committed is still in the file: drop it,
		// so the retry is written once.
		if tmp.Size() > received {
			e = tmp.Truncate(received)
		}
		if e != nil {
			_ = tmp.Close()
			writeUploadFault(w, r, e)
			return
		}
		if tmp.Size() != received {
			_ = tmp.Close()
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		n, e := io.Copy(tmp, bytes.NewReader(body))
		_ = tmp.Close()
		if uploadLost(e) {
			endLostUpload(w, r, db, turn, id)
			return
		}
		if e != nil { // it isn't counted: the same chunk may be sent again
			writeUploadFault(w, r, e)
			return
		}
		// The chunk counts only for a caller still admitted; otherwise its bytes stay an uncounted tail.
		now := time.Now().UTC()
		e = blobTransaction(r, db, func(tx *sql.Tx) error {
			if e := turn.hold(tx); e != nil {
				return e
			}
			if e := checkUploader(tx, cid, s.UserID, r.Header.Get(keySchemeHeader)); e != nil {
				return e
			}
			if e := checkPending(tx, id); e != nil {
				return e
			}
			res, e := tx.Exec(`UPDATE upload_sessions SET received_bytes=received_bytes+?,next_chunk=next_chunk+1,updated_at=?,expires_at=? WHERE id=? AND next_chunk=?`, n, now.Format(time.RFC3339), now.Add(uploadTTL(cfg)).Format(time.RFC3339), id, next)
			if e != nil {
				return e
			}
			if counted, e := res.RowsAffected(); e != nil || counted == 1 {
				return e
			}
			return storage.ErrUploadTurnLost // counted meanwhile by a replica of an earlier version
		})
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		writeJSON(w, map[string]any{"receivedBytes": received + n, "nextChunk": next + 1})
	})))
	mux.Handle("POST /api/v1/uploads/{id}/finalize", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		id := r.PathValue("id")
		if ids.Validate("ups", id) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var uid, cid, kind, expected, status, created, expires, finalized string
		var received, declared int64
		if e := db.QueryRow(`SELECT user_id,container_id,kind,expected_digest,received_bytes,declared_bytes,status,created_at,expires_at,finalized_digest FROM upload_sessions WHERE id=?`, id).Scan(&uid, &cid, &kind, &expected, &received, &declared, &status, &created, &expires, &finalized); e != nil || uid != s.UserID {
			writeNoUpload(w, r, e)
			return
		}
		if writeTeamKeyError(w, r, checkUploader(db, cid, s.UserID, r.Header.Get(keySchemeHeader))) {
			return
		}
		// A retry after a lost response: a finalized session answers as its finalize did.
		replay := func() bool {
			if status != "finalized" || finalized == "" {
				return false
			}
			if kind == "preview" {
				writeJSON(w, map[string]any{"previewDigest": finalized, "bytes": received})
				return true
			}
			var att string
			if db.QueryRow(`SELECT id FROM attachments WHERE container_id=? AND blob_digest=? AND deleted_at=''`, cid, finalized).Scan(&att) == nil {
				writeJSON(w, map[string]any{"attachmentId": att, "digest": finalized, "bytes": received})
				return true
			}
			return false
		}
		// A cancel or another finalize may have ended the upload while this request waited for its lock.
		ended := func() bool {
			if err := db.QueryRow(`SELECT status,finalized_digest FROM upload_sessions WHERE id=?`, id).Scan(&status, &finalized); err != nil {
				writeUploadFault(w, r, err)
				return true
			}
			if replay() {
				return true
			}
			if status != "pending" {
				writeTeamKeyError(w, r, errUploadGone)
				return true
			}
			return false
		}
		if replay() {
			return
		}
		if !uploadLive(status, created, expires) {
			WriteError(w, r, 410, "gone", "upload session expired")
			return
		}
		if received != declared {
			WriteError(w, r, 422, "digest_mismatch", "ciphertext size mismatch")
			return
		}
		over, err := quotaExceeded(db, db, cfg.Limits, cid, id, received)
		if err != nil {
			if !writeQuota(w, r, false, err) { // 503 leaves the upload live
				WriteError(w, r, 500, "internal", "internal server error")
			}
			return
		}
		if over {
			turn, err := takeUploadTurn(r, db, blobs, id, true)
			if err != nil {
				writeUploadFault(w, r, err)
				return
			}
			defer turn.release()
			// Only the request that ends the upload drops its file: another finalize may have finished it.
			failed, e := failUpload(r, db, turn, id)
			if e != nil {
				writeUploadFault(w, r, e)
				return
			}
			if failed == 0 {
				if !ended() {
					WriteError(w, r, 503, "unavailable", "upload unavailable")
				}
				return
			}
			dropUpload(blobs, id)
			WriteError(w, r, 413, "quota_exceeded", "quota exceeded")
			return
		}
		var in struct {
			MetadataCiphertext string `json:"metadataCiphertext"`
			KeyGeneration      int64  `json:"keyGeneration"`
			PreviewUploadID    string `json:"previewUploadId"`
		}
		if kind != "preview" {
			if json.NewDecoder(r.Body).Decode(&in) != nil {
				WriteError(w, r, 400, "invalid_request", "invalid request")
				return
			}
			if writeTeamKeyError(w, r, checkWriteGate(db, cid, s.UserID, in.KeyGeneration, r.Header.Get(keySchemeHeader))) {
				return
			}
			meta, decodeErr := base64.StdEncoding.DecodeString(in.MetadataCiphertext)
			if decodeErr != nil || len(meta) > 4096 {
				WriteError(w, r, 400, "invalid_request", "invalid request")
				return
			}
			if in.PreviewUploadID != "" {
				var previewDigest string
				if db.QueryRow(`SELECT finalized_digest FROM upload_sessions WHERE id=? AND user_id=? AND container_id=? AND kind='preview' AND status='finalized'`, in.PreviewUploadID, s.UserID, cid).Scan(&previewDigest) != nil || previewDigest == "" {
					WriteError(w, r, 404, "not_found", "not found")
					return
				}
			}
		}
		releaseTransfer, ok := acquireUploadTransfer(w, r, blobs, s.UserID)
		if !ok {
			return
		}
		defer releaseTransfer()
		turn, e := takeUploadTurn(r, db, blobs, id, true)
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		defer turn.release()
		if ended() {
			return
		}
		tmp, e := blobs.Reopen(id)
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		mismatch := func(message string) {
			if _, e := failUpload(r, db, turn, id); e != nil {
				writeUploadFault(w, r, e)
				return
			}
			WriteError(w, r, 422, "digest_mismatch", message)
		}
		if tmp.Size() != declared {
			_ = tmp.Close()
			mismatch("ciphertext size mismatch")
			return
		}
		digest, size, e := tmp.Finalize(expected)
		if e != nil {
			_ = tmp.Close()
		}
		if errors.Is(e, blobstore.ErrDigestMismatch) {
			mismatch("ciphertext digest mismatch")
			return
		}
		if errors.Is(e, blobstore.ErrPartMissing) {
			endLostUpload(w, r, db, turn, id)
			return
		}
		if e != nil { // the upload stays live: finalize may be sent again
			writeUploadFault(w, r, e)
			return
		}
		if kind == "preview" {
			now := time.Now().UTC().Format(time.RFC3339)
			e = blobTransaction(r, db, func(tx *sql.Tx) error {
				if e := turn.hold(tx); e != nil {
					return e
				}
				if e := checkUploader(tx, cid, s.UserID, r.Header.Get(keySchemeHeader)); e != nil {
					dropUnclaimed(tx, blobs, digest)
					return e
				}
				if e := checkPending(tx, id); e != nil {
					dropUnclaimed(tx, blobs, digest)
					return e
				}
				if e := checkUploadPool(db, tx, cid, id, size); e != nil {
					dropUnclaimed(tx, blobs, digest)
					return e
				}
				if e := claimBlob(tx, blobs, digest, cid, size, now); e != nil {
					return e
				}
				_, e := tx.Exec(`UPDATE upload_sessions SET status='finalized',finalized_at=?,finalized_digest=?,updated_at=? WHERE id=?`, now, digest, now, id)
				return e
			})
			if writeQuota(w, r, false, e) {
				return
			}
			if e != nil {
				writeUploadFault(w, r, e)
				return
			}
			blobsCommitted(blobs)
			writeJSON(w, map[string]any{"previewDigest": digest, "bytes": size})
			return
		}
		meta, decodeErr := base64.StdEncoding.DecodeString(in.MetadataCiphertext)
		if decodeErr != nil || len(meta) > 4096 {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		att, _ := ids.Mint("att")
		now := time.Now().UTC().Format(time.RFC3339)
		previewDigest := ""
		if in.PreviewUploadID != "" {
			_ = db.QueryRow(`SELECT finalized_digest FROM upload_sessions WHERE id=? AND user_id=? AND container_id=? AND kind='preview' AND status='finalized'`, in.PreviewUploadID, s.UserID, cid).Scan(&previewDigest)
		}
		e = blobTransaction(r, db, func(tx *sql.Tx) error {
			if e := turn.hold(tx); e != nil {
				return e
			}
			if e := checkWriteGate(tx, cid, s.UserID, in.KeyGeneration, r.Header.Get(keySchemeHeader)); e != nil {
				dropUnclaimed(tx, blobs, digest)
				return e
			}
			if e := checkUploader(tx, cid, s.UserID, r.Header.Get(keySchemeHeader)); e != nil {
				dropUnclaimed(tx, blobs, digest)
				return e
			}
			if e := checkPending(tx, id); e != nil {
				dropUnclaimed(tx, blobs, digest)
				return e
			}
			if e := checkUploadPool(db, tx, cid, id, size); e != nil {
				dropUnclaimed(tx, blobs, digest)
				return e
			}
			if e := claimBlob(tx, blobs, digest, cid, size, now); e != nil {
				return e
			}
			var changeSeq int64
			if e := tx.QueryRow(`UPDATE containers SET change_seq=change_seq+1,updated_at=? WHERE id=? RETURNING change_seq`, now, cid).Scan(&changeSeq); e != nil {
				return e
			}
			// The pair is unique; on a conflict (no error, so no aborted transaction on
			// PostgreSQL) the existing row is found below.
			res, e := tx.Exec(`INSERT INTO attachments(id,container_id,blob_digest,preview_digest,ciphertext_bytes,metadata_ciphertext,key_generation,change_seq,created_at,org_id) VALUES(?,?,?,?,?,?,?,?,?,(SELECT org_id FROM containers WHERE id=?)) ON CONFLICT(container_id,blob_digest) DO NOTHING`, att, cid, digest, previewDigest, size, meta, in.KeyGeneration, changeSeq, now, cid)
			if e != nil {
				return e
			}
			if n, _ := res.RowsAffected(); n == 0 {
				if e := tx.QueryRow(`SELECT id FROM attachments WHERE container_id=? AND blob_digest=?`, cid, digest).Scan(&att); e != nil {
					return e
				}
				// Re-uploading the bytes of a deleted attachment revives it; linking refuses tombstones.
				if _, e := tx.Exec(`UPDATE attachments SET deleted_at='' WHERE id=?`, att); e != nil {
					return e
				}
			}
			_, e = tx.Exec(`UPDATE upload_sessions SET status='finalized',finalized_at=?,finalized_digest=?,updated_at=? WHERE id=?`, now, digest, now, id)
			return e
		})
		if writeQuota(w, r, false, e) {
			return
		}
		if e != nil {
			writeUploadFault(w, r, e)
			return
		}
		blobsCommitted(blobs)
		writeJSON(w, map[string]any{"attachmentId": att, "digest": digest, "bytes": size})
	})))
	mux.Handle("GET /api/v1/attachments/{id}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		s, _ := auth.CallerFromContext(r)
		if ids.Validate("att", r.PathValue("id")) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var digest string
		if e := db.QueryRow(`SELECT a.blob_digest FROM attachments a JOIN containers c ON c.id=a.container_id AND c.deleted_at='' JOIN memberships m ON m.container_id=a.container_id AND m.user_id=? WHERE a.id=? AND a.deleted_at='' AND m.revoked_at=''`, s.UserID, r.PathValue("id")).Scan(&digest); e != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if e := prepareBlobOpen(blobs); e != nil {
			writeBlobError(w, r, e)
			return
		}
		releaseTransfer, ok := acquireBlobTransfer(w, r, blobs, s.UserID)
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
	mux.Handle("GET /api/v1/attachments/{id}/preview", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobs, releaseBlobs := requestBlobs(r, blobs)
		defer releaseBlobs()
		s, _ := auth.CallerFromContext(r)
		if ids.Validate("att", r.PathValue("id")) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		var digest string
		if e := db.QueryRow(`SELECT a.preview_digest FROM attachments a JOIN containers c ON c.id=a.container_id AND c.deleted_at='' JOIN memberships m ON m.container_id=a.container_id AND m.user_id=? WHERE a.id=? AND a.deleted_at='' AND a.preview_digest!='' AND m.revoked_at=''`, s.UserID, r.PathValue("id")).Scan(&digest); e != nil {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		if e := prepareBlobOpen(blobs); e != nil {
			writeBlobError(w, r, e)
			return
		}
		releaseTransfer, ok := acquireBlobTransfer(w, r, blobs, s.UserID)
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
	mux.Handle("GET /api/v1/objects/{id}/attachments", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := auth.CallerFromContext(r)
		rows, e := db.Query(`SELECT a.id,a.ciphertext_bytes,a.metadata_ciphertext,a.key_generation FROM attachments a JOIN attachment_refs ar ON ar.attachment_id=a.id JOIN objects o ON o.id=ar.object_id JOIN memberships m ON m.container_id=o.container_id AND m.user_id=? WHERE o.id=? AND m.revoked_at='' AND a.deleted_at='' ORDER BY ar.created_at`, s.UserID, r.PathValue("id"))
		if e != nil {
			WriteError(w, r, 500, "internal", "internal server error")
			return
		}
		defer rows.Close()
		out := []map[string]any{}
		for rows.Next() {
			var id string
			var bytes, generation int64
			var meta []byte
			if rows.Scan(&id, &bytes, &meta, &generation) != nil {
				WriteError(w, r, 500, "internal", "internal server error")
				return
			}
			out = append(out, map[string]any{"id": id, "bytes": bytes, "metadataCiphertext": base64.StdEncoding.EncodeToString(meta), "keyGeneration": generation})
		}
		if e := rows.Err(); e != nil {
			writeInternal(w, r, "attachments.list", e)
			return
		}
		if len(out) == 0 {
			_ = rows.Close()
			if !objectListed(w, r, db, s.UserID, r.PathValue("id")) {
				return
			}
		}
		writeJSON(w, out)
	})))
	mux.Handle("POST /api/v1/objects/{id}/attachments", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		var in struct {
			AttachmentID  string `json:"attachmentId"`
			ObjectVersion int64  `json:"objectVersion"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if ids.Validate("obj", r.PathValue("id")) != nil || ids.Validate("att", in.AttachmentID) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		err := requestOrgTx(db, r, func(tx *sql.Tx) error {
			cid, e := checkPage(tx, r.PathValue("id"), s.UserID, canEdit)
			if e != nil {
				return e
			}
			if e := reviveAttachment(db, tx, blobs, cfg.Limits, in.AttachmentID, cid); e != nil {
				return e
			}
			result, e := tx.Exec(`INSERT INTO attachment_refs(attachment_id,object_id,object_version,created_at) SELECT a.id,o.id,?,? FROM attachments a JOIN objects o ON o.id=? AND o.container_id=a.container_id AND o.deleted_at='' WHERE a.id=? AND a.container_id=? AND a.deleted_at=''
 ON CONFLICT(attachment_id,object_id,object_version) DO UPDATE SET object_version=excluded.object_version`, in.ObjectVersion, time.Now().UTC().Format(time.RFC3339), r.PathValue("id"), in.AttachmentID, cid)
			if e != nil {
				return e
			}
			if n, _ := result.RowsAffected(); n != 1 {
				return sql.ErrNoRows
			}
			return nil
		})
		if writeQuota(w, r, false, err) || writeTeamKeyError(w, r, err) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	// With ?objectVersion=N the page's version N is the save that removed the attachment, and gone from its last
	// page the attachment goes too, until its file does (blob retention) if it is linked again. A page that is no
	// longer at N or has an open conflict still shows it, perhaps: 409, nothing changed. Apps that name no version
	// only end the link.
	mux.Handle("DELETE /api/v1/objects/{id}/attachments/{attachmentId}", auth.RequireSessionOrNative(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "csrf validation failed")
			return
		}
		s, _ := auth.CallerFromContext(r)
		version := int64(0)
		var badVersion error
		if r.URL.Query().Has("objectVersion") {
			if version, badVersion = strconv.ParseInt(r.URL.Query().Get("objectVersion"), 10, 64); version < 1 {
				badVersion = strconv.ErrRange
			}
		}
		if badVersion != nil || ids.Validate("obj", r.PathValue("id")) != nil || ids.Validate("att", r.PathValue("attachmentId")) != nil {
			WriteError(w, r, 400, "invalid_request", "invalid request")
			return
		}
		if writeTeamKeyError(w, r, requestOrgTx(db, r, func(tx *sql.Tx) error {
			if _, e := checkPage(tx, r.PathValue("id"), s.UserID, canEdit); e != nil {
				return e
			}
			att := r.PathValue("attachmentId")
			result, e := tx.Exec(`DELETE FROM attachment_refs WHERE object_id=? AND attachment_id=?`, r.PathValue("id"), att)
			if e != nil {
				return e
			}
			if n, _ := result.RowsAffected(); n == 0 || version == 0 { // not on this page: perhaps an upload about to be linked
				return nil
			}
			var stale bool
			if e := tx.QueryRow(`SELECT current_version<>? OR EXISTS(SELECT 1 FROM conflicts c WHERE c.object_id=objects.id AND c.resolved_at='') FROM objects WHERE id=?`, version, r.PathValue("id")).Scan(&stale); e != nil {
				return e
			}
			if stale {
				return errVersionConflict // rolls the removal above back
			}
			// Gone from its last page, it goes as with a deleted page: out of the quota now, its file with GC.
			_, e = tx.Exec(`UPDATE attachments SET deleted_at=? WHERE id=? AND deleted_at='' AND NOT EXISTS(SELECT 1 FROM attachment_refs r WHERE r.attachment_id=attachments.id)`, time.Now().UTC().Format(time.RFC3339), att)
			return e
		})) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})))
}

// reviveAttachment takes back the removal of an attachment of cid whose file GC has not deleted yet; one that is
// not removed, or not there, stays as it is. It counts towards the quota again.
func reviveAttachment(db *sql.DB, tx *sql.Tx, blobs blobstore.Backend, limits config.Limits, att, cid string) error {
	var digest string
	var size int64
	err := tx.QueryRow(`SELECT blob_digest,ciphertext_bytes FROM attachments WHERE id=? AND container_id=? AND deleted_at<>''`, att, cid).Scan(&digest, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// GC deletes the row together with the file; only a crash in a server's own folder can leave a row without one.
	if store, local := blobs.(*blobstore.Store); local {
		if _, ok, err := store.Stat(digest); err != nil {
			return err
		} else if !ok {
			return sql.ErrNoRows
		}
	}
	if over, err := quotaExceeded(db, tx, limits, cid, "", size); err != nil {
		return err
	} else if over {
		return errQuota
	}
	if _, err := tx.Exec(`UPDATE attachments SET deleted_at='' WHERE id=?`, att); err != nil {
		return err
	}
	_, err = tx.Exec(`UPDATE blobs SET unreferenced_since='' WHERE digest=? AND org_id=(SELECT org_id FROM containers WHERE id=?)`, digest, cid)
	return err
}

func writeUploadConflict(w http.ResponseWriter, r *http.Request, next int64) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": "already_exists", "message": "unexpected chunk", "requestId": w.Header().Get("X-Request-Id")}, "nextChunk": next})
}
func parseTime(s string) time.Time { t, _ := time.Parse(time.RFC3339, s); return t }
func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// checkUploader admits userID to send bytes into cid: checkContainerKeyed plus an owner, admin or editor role.
func checkUploader(q rowQuerier, cid, userID, scheme string) error {
	if _, err := checkContainerKeyed(q, cid, userID, scheme); err != nil {
		return err
	}
	return checkRole(q, cid, userID, canEdit)
}

// errUploadGone: the upload was cancelled, failed or expired, or is already finished.
var errUploadGone = errors.New("upload is not pending")

// checkPending admits a change to upload id inside the transaction that stores it: cancelling, a
// notebook's deletion and the clean-up end an upload while one of its requests is under way.
func checkPending(tx *sql.Tx, id string) error {
	var status string
	if err := tx.QueryRow(`SELECT status FROM upload_sessions WHERE id=?`, id).Scan(&status); err != nil {
		return err
	}
	if status != "pending" {
		return errUploadGone
	}
	return nil
}

func uploadLive(status, created, expires string) bool {
	now := time.Now()
	return status == "pending" && !now.After(parseTime(expires)) && !now.After(parseTime(created).Add(uploadMaxLifetime))
}

// failUpload ends a pending upload in the request's turn, and says whether it was the one to end it.
func failUpload(r *http.Request, db *sql.DB, turn *uploadTurn, id string) (ended int64, err error) {
	err = blobTransaction(r, db, func(tx *sql.Tx) error {
		if err := turn.hold(tx); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE upload_sessions SET status='failed' WHERE id=? AND status='pending'`, id)
		if err == nil {
			ended, err = res.RowsAffected()
		}
		return err
	})
	return ended, err
}

// dropUpload removes the file of an upload the request just ended. With an object store the end of the
// turn deletes the parts (dropEndedParts).
func dropUpload(blobs blobstore.Backend, id string) {
	if _, object := blobs.(*requestObjects); object {
		return
	}
	if t, err := blobs.Reopen(id); err == nil {
		_ = t.Abort()
	}
}

// dropUnannouncedUpload deletes an upload whose ID the client never got, so its declared bytes don't
// hold quota that a retry needs. It outlives the request; if it fails, the upload expires as usual.
func dropUnannouncedUpload(r *http.Request, db *sql.DB, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	_, _ = db.ExecContext(storage.OrgWrite(ctx, credentialOrg(r)), `DELETE FROM upload_sessions WHERE id=? AND status='pending'`, id)
}

// quotaExceeded reports whether n more bytes in cid would exceed its owner's quota or, in a team,
// the team's (IMPLEMENTATION_PLAN.md 1.14), or the org's pool (a storage.PoolWait: not known now;
// writeQuota). Live pending uploads other than skip count at their declared size, and each
// finalized preview's blob (cancelled or not) for as long as it is kept.
func quotaExceeded(db *sql.DB, q rowQuerier, limits config.Limits, cid, skip string, n int64) (bool, error) {
	var owner, kind, team, org string
	var userQuota int64
	if err := q.QueryRow(`SELECT c.owner_user_id,c.kind,c.team_id,u.quota_bytes,c.org_id FROM containers c JOIN users u ON u.id=c.owner_user_id WHERE c.id=?`, cid).Scan(&owner, &kind, &team, &userQuota, &org); err != nil {
		return false, err
	}
	if kind == "team" {
		team = cid
	}
	effUserQuota := userQuota
	if effUserQuota == 0 {
		effUserQuota = limits.UserQuotaBytes
	}
	needUser := effUserQuota > 0
	needTeam := team != "" && limits.TeamQuotaBytes > 0
	// On PostgreSQL, the org's trigger-maintained total is an exact upper bound for any
	// member or team inside that org. Skip the 6-table per-user/team scans whenever the
	// entire org fits within the quota, and reuse the figure for the pool check.
	if storage.IsPostgres(db) && (needUser || needTeam) {
		orgUsed, err := storage.OrgChargedBytes(db, q, org, skip)
		if err != nil {
			return false, err
		}
		if needUser && (n > effUserQuota || orgUsed > effUserQuota-n) {
			if exceeded, err := userQuotaExceeded(q, limits, owner, userQuota, skip, n); exceeded || err != nil {
				return exceeded, err
			}
		}
		if needTeam && (n > limits.TeamQuotaBytes || orgUsed > limits.TeamQuotaBytes-n) {
			used, err := usedBytes(q, `SELECT id FROM containers WHERE id=?1 OR team_id=?1`, team, skip)
			if err != nil || n > limits.TeamQuotaBytes || used > limits.TeamQuotaBytes-n {
				return err == nil, err
			}
		}
		return storage.PoolRefusesWithUsage(db, q, org, skip, n, orgUsed)
	}
	if needUser {
		if exceeded, err := userQuotaExceeded(q, limits, owner, userQuota, skip, n); exceeded || err != nil {
			return exceeded, err
		}
	}
	if needTeam {
		used, err := usedBytes(q, `SELECT id FROM containers WHERE id=?1 OR team_id=?1`, team, skip)
		if err != nil || used+n > limits.TeamQuotaBytes {
			return err == nil, err
		}
	}
	return storage.PoolRefuses(db, q, org, skip, n) // the org's pool, after today's safety caps
}

// userQuotaExceeded charges n more bytes to one account: its notebooks plus its live sealed share
// links. userQuota is users.quota_bytes (0 means the configured default).
func userQuotaExceeded(q rowQuerier, limits config.Limits, owner string, userQuota int64, skip string, n int64) (bool, error) {
	if userQuota == 0 {
		userQuota = limits.UserQuotaBytes
	}
	if userQuota <= 0 {
		return false, nil
	}
	used, err := userChargedBytes(q, owner, skip)
	if err != nil {
		return false, err
	}
	return used+n > userQuota, nil
}

// userChargedBytes is shared by quota admission and the staff metadata read.
func userChargedBytes(q rowQuerier, owner, skip string) (int64, error) {
	used, err := usedBytes(q, `SELECT id FROM containers WHERE owner_user_id=?1`, owner, skip)
	if err != nil {
		return 0, err
	}
	var links int64
	err = q.QueryRow(`SELECT COALESCE(SUM(length(ciphertext)),0) FROM sealed_share_links WHERE owner_user_id=? AND revoked_at='' AND expires_at>?`, owner, time.Now().UTC().Format(time.RFC3339)).Scan(&links)
	return used + links, err
}

// usedBytes sums what the containers in scope (a query of ?1=key) hold or have reserved
// (storage.ChargedBytes).
func usedBytes(q rowQuerier, scope, key, skip string) (int64, error) {
	return storage.ChargedBytes(q, scope, key, skip)
}

func uploadTTL(cfg config.Config) time.Duration {
	ttl, err := time.ParseDuration(cfg.Limits.UploadSessionTTL)
	if err != nil || ttl <= 0 {
		return 15 * time.Minute
	}
	return ttl
}

// checkUploadPool runs inside the upload's commit transaction; streamed bytes stay outside it.
func checkUploadPool(db *sql.DB, q rowQuerier, cid, skip string, n int64) error {
	var org string
	if err := q.QueryRow(`SELECT org_id FROM containers WHERE id=?`, cid).Scan(&org); err != nil {
		return err
	}
	over, err := storage.PoolRefuses(db, q, org, skip, n)
	if err == nil && over {
		return errQuota
	}
	return err
}
