package storage

import (
	"context"
	"database/sql"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"time"
)

type GCStats struct{ ExpiredUploads, DeletedBlobs int }

// UnlinkedAttachmentStats reports live attachments that have never been linked to any note
// object (deleted_at='' and no attachment_refs row). Read-only measurement; never deletes rows.
type UnlinkedAttachmentStats struct {
	Count           int64
	TotalBytes      int64
	OldestCreatedAt string
	OldestAge       time.Duration
}

// NeverLinkedAttachmentStats measures live attachments with no row in attachment_refs so
// operators can size age-gated cleanup without disturbing in-flight or offline uploads.
func NeverLinkedAttachmentStats(ctx context.Context, db *sql.DB, now time.Time) (UnlinkedAttachmentStats, error) {
	var st UnlinkedAttachmentStats
	var oldest sql.NullString
	err := db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(SUM(ciphertext_bytes), 0), MIN(created_at)
		FROM attachments a
		WHERE a.deleted_at=''
		  AND NOT EXISTS(SELECT 1 FROM attachment_refs r WHERE r.attachment_id=a.id)
	`).Scan(&st.Count, &st.TotalBytes, &oldest)
	if err != nil {
		return st, err
	}
	if oldest.Valid && oldest.String != "" {
		st.OldestCreatedAt = oldest.String
		if parsed, perr := time.Parse(time.RFC3339, oldest.String); perr == nil && now.After(parsed) {
			st.OldestAge = now.Sub(parsed)
		}
	}
	return st, nil
}

func RunGC(db *sql.DB, blobs blobstore.Backend, now time.Time, retention time.Duration, blobsEnabled bool) (GCStats, error) {
	var st GCStats
	// Older releases could finalize an attachment after notebook deletion. Finish that
	// deletion before reclaiming blobs, so its live row cannot pin the file and quota forever.
	tx, e := db.Begin()
	if e != nil {
		return st, e
	}
	for _, q := range []string{
		`DELETE FROM attachment_refs WHERE attachment_id IN (SELECT id FROM attachments WHERE container_id IN (SELECT id FROM containers WHERE deleted_at<>''))`,
		`UPDATE attachments SET deleted_at=(SELECT deleted_at FROM containers WHERE id=attachments.container_id) WHERE deleted_at='' AND container_id IN (SELECT id FROM containers WHERE deleted_at<>'')`,
	} {
		if _, e = tx.Exec(q); e != nil {
			_ = tx.Rollback()
			return st, e
		}
	}
	if e = tx.Commit(); e != nil {
		return st, e
	}
	// Failed sessions that never finalized too (a refused finalize, a deleted notebook): their partial
	// file is never resumed. A cancelled finalized preview keeps its row, which charges its kept blob.
	rows, e := db.Query(`SELECT id FROM upload_sessions WHERE (status='pending' AND expires_at<?) OR (status='failed' AND finalized_digest='')`, now.UTC().Format(time.RFC3339))
	if e != nil {
		return st, e
	}
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			if t, e := blobs.Reopen(id); e == nil {
				_ = t.Abort()
			}
			_, _ = db.Exec(`UPDATE upload_sessions SET status='expired',updated_at=? WHERE id=?`, now.UTC().Format(time.RFC3339), id)
			st.ExpiredUploads++
		}
	}
	rows.Close()
	_, _ = db.Exec(`DELETE FROM upload_sessions WHERE status='expired' AND updated_at<?`, now.Add(-24*time.Hour).UTC().Format(time.RFC3339))
	_ = deleteOldSessions(now, db.Exec)
	_, _ = db.Exec(`DELETE FROM idempotency_keys WHERE created_at<?`, now.Add(-24*time.Hour).UTC().Format(time.RFC3339))
	// An expired invitation can never be accepted; its envelopes are dead weight.
	_, _ = db.Exec(`DELETE FROM invitation_envelopes WHERE invitation_id IN (SELECT id FROM invitations WHERE status='pending' AND expires_at<=?)`, now.UTC().Format(time.RFC3339))
	_, _ = db.Exec(`DELETE FROM web_push_subscriptions WHERE ends_at<=?`, now.UTC().Format(time.RFC3339))
	// An expired link request can never complete.
	_, _ = db.Exec(`DELETE FROM link_requests WHERE expires_at<=?`, now.UTC().Format(time.RFC3339))
	// An expired or revoked sealed share link is never served again; its ciphertext is dead weight.
	_, _ = db.Exec(`DELETE FROM sealed_share_links WHERE expires_at<=? OR revoked_at<>''`, now.UTC().Format(time.RFC3339))
	if !blobsEnabled {
		return st, nil
	}
	cut := now.Add(-retention).UTC().Format(time.RFC3339)
	rows, e = db.Query(`SELECT digest FROM blobs b WHERE unreferenced_since!='' AND unreferenced_since<? AND `+OrgServes("b.org_id")+` AND `+unreferenced, cut)
	if e != nil {
		return st, e
	}
	var digests []string
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			digests = append(digests, d)
		}
	}
	rows.Close()
	var sweepErr error
	for _, d := range digests {
		deleted, e := sweepBlob(db, blobs, d, cut)
		if deleted {
			st.DeletedBlobs++
		}
		if sweepErr == nil {
			sweepErr = e
		}
	}
	if _, e = db.Exec(`UPDATE blobs AS b SET unreferenced_since='' WHERE unreferenced_since!='' AND NOT (` + unreferenced + `)`); e != nil {
		return st, e
	}
	if _, e = db.Exec(`UPDATE blobs AS b SET unreferenced_since=? WHERE unreferenced_since='' AND `+unreferenced, now.UTC().Format(time.RFC3339)); e != nil {
		return st, e
	}
	return st, sweepErr
}

// unreferenced holds for blob b with no version, open conflict, or live or linked attachment.
const unreferenced = `NOT EXISTS(SELECT 1 FROM object_versions v WHERE v.blob_digest=b.digest) AND NOT EXISTS(SELECT 1 FROM conflicts c WHERE c.blob_digest=b.digest AND c.resolved_at='') AND NOT EXISTS(SELECT 1 FROM attachments a WHERE (a.blob_digest=b.digest OR a.preview_digest=b.digest) AND (a.deleted_at='' OR EXISTS(SELECT 1 FROM attachment_refs r WHERE r.attachment_id=a.id)))`

// sweepBlob re-checks d and deletes its file inside the write transaction that drops its row.
// Writers check the file inside theirs (claimBlob), so a save either commits first and keeps
// the blob, or finds the file gone and fails. A crash before commit leaves an unreferenced row
// without a file, which the next sweep removes.
func sweepBlob(db *sql.DB, blobs blobstore.Backend, d, cut string) (bool, error) {
	tx, e := db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	var n int
	if e = tx.QueryRow(`SELECT COUNT(*) FROM blobs b WHERE digest=? AND unreferenced_since!='' AND unreferenced_since<? AND `+OrgServes("b.org_id")+` AND `+unreferenced, d, cut).Scan(&n); e != nil || n == 0 {
		return false, e
	}
	// Tombstones older than the mark still hold the blob's foreign key.
	for _, q := range []string{
		`DELETE FROM attachments WHERE blob_digest=? AND deleted_at!=''`,
		`DELETE FROM conflicts WHERE blob_digest=? AND resolved_at!=''`,
		`DELETE FROM blob_containers WHERE digest=?`,
		`DELETE FROM blobs WHERE digest=?`,
	} {
		if _, e = tx.Exec(q, d); e != nil {
			return false, e
		}
	}
	if e = blobs.Delete(d); e != nil {
		return false, e
	}
	if e = tx.Commit(); e != nil {
		return false, e
	}
	return true, nil
}
