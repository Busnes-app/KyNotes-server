package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// replicaBlobs is a route-owned resolver. Each handler gets its own requestObjects; no
// request identity, lock or temporary stream is shared between handlers or replicas.
type replicaBlobs struct {
	unavailableBlobs
	db     *sql.DB
	stores storage.ObjectStores
}

var errAdmissionBusy = errors.New("database admission busy")

// onAfterBlobPublishReserve is a test-only synchronization hook invoked right after
// storage.ReserveBlobPublish commits a durable publish lease and before PutVerified.
var onAfterBlobPublishReserve atomic.Pointer[func()]

type requestObjects struct {
	unavailableBlobs
	db               *sql.DB
	stores           storage.ObjectStores
	r                *http.Request
	objects          *blobstore.Objects
	org              string
	upload, blob     *storage.SessionLease
	inherited        bool
	verified         bool
	publishLeaseID   string
	publishDigest    string
	blobUnlock       func()
	uploadID, digest string
	size             int64
}

// prepareBlobOpen runs the database lookups needed to bind a replica blob reader before the
// handler yields its database admission slot across S3 GET and WAN response streaming.
func prepareBlobOpen(backend blobstore.Backend) error {
	if b, ok := backend.(*requestObjects); ok {
		return b.resolve()
	}
	return nil
}

// orgAdmits reads one row of a storage.OrgState and then dest. A pending org is auth.ErrOrgUnknown, which
// writeBlobError answers 503; a deleted one is errAccountEnded; a stopped one is auth.ErrOrgStopped; no
// row, which says nothing about the org, is missing.
func orgAdmits(row *sql.Row, missing error, dest ...any) error {
	var state int
	err := row.Scan(append([]any{&state}, dest...)...)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return missing
	case err != nil:
		return err
	case state == storage.OrgStatePending:
		return auth.ErrOrgUnknown
	case state == storage.OrgStateDeleted:
		return errAccountEnded
	case state != storage.OrgStateServes:
		return auth.ErrOrgStopped
	}
	return nil
}

// errAccountEnded: since the credential was checked the org was deleted, or its purge took the account.
// Either ends every credential.
var errAccountEnded = errors.New("account ended")

// writeBlobError answers a failed blob step: 503 with Retry-After while the org is pending, as the
// session check answers it, so nothing is lost and the request can be repeated; 403 once it is
// stopped; the credential's own 401 once it is deleted or the account is gone; otherwise 500.
func writeBlobError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, auth.ErrOrgUnknown) {
		auth.SessionUnavailable(w)
		return
	}
	if errors.Is(err, auth.ErrOrgStopped) {
		auth.WriteAuthError(w, auth.CodeOrgNotActive, "this organisation is not active here")
		return
	}
	if errors.Is(err, errAccountEnded) {
		if d, ok := auth.DeviceFromContext(r); ok && d.Native {
			auth.WriteAuthError(w, auth.CodeDeviceRevoked, "this device was signed out")
		} else {
			auth.SessionFailure(w, auth.ErrSignedOut)
		}
		return
	}
	WriteError(w, r, 500, "internal", "internal server error")
}

// writeOrgRefusal answers a step refused for the org's state and reports whether it did. Nothing was
// stored, and the caller leaves the upload as it is, so it goes on once the org is served again.
func writeOrgRefusal(w http.ResponseWriter, r *http.Request, err error) bool {
	if !errors.Is(err, auth.ErrOrgUnknown) && !errors.Is(err, auth.ErrOrgStopped) && !errors.Is(err, errAccountEnded) {
		return false
	}
	writeBlobError(w, r, err)
	return true
}

func requestBlobs(r *http.Request, backend blobstore.Backend) (blobstore.Backend, func()) {
	resolver, ok := backend.(*replicaBlobs)
	if !ok {
		return backend, func() {}
	}
	b := &requestObjects{db: resolver.db, stores: resolver.stores, r: r}
	return b, b.close
}
func (b *requestObjects) close() {
	// A finalized/failed upload has no live parts. Failed cleanup is retried by the orphan
	// sweep after its session expires; never remove parts while a claim transaction runs.
	if b.uploadID != "" && b.objects != nil && b.upload != nil && !b.inherited {
		var status string
		if b.upload.QueryRow(`SELECT status FROM upload_sessions WHERE id=? AND org_id=?`, b.uploadID, b.org).Scan(&status) == nil && status != "pending" {
			_ = b.objects.DeleteParts(b.upload.Context, b.uploadID)
		}
	}
	if b.blobUnlock != nil {
		b.blobUnlock()
		b.blob = nil
	}
	if b.blob != nil {
		b.blob.Release()
	}
	if b.upload != nil && !b.inherited {
		b.upload.Release()
	}
	if b.publishLeaseID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = storage.ReleaseBlobPublish(ctx, b.db, b.org, b.publishDigest, b.publishLeaseID)
		cancel()
		b.publishLeaseID = ""
		b.publishDigest = ""
	}
}
func (b *requestObjects) resolve() error {
	if b.objects != nil {
		return nil
	}
	uid, ok := auth.CredentialUserID(b.r)
	if !ok {
		return auth.ErrSessionInvalid
	}
	state := storage.OrgState("u.org_id")
	// An export_only session reaches only the export reads (auth.ExportRoutes), and its
	// deletion_scheduled org still serves them (spec N11).
	if s, ok := auth.SessionFromContext(b.r); ok && s.ExportOnly {
		state = `CASE WHEN ` + storage.OrgExports("u.org_id") + ` THEN 1 WHEN ` + storage.OrgExportPending("u.org_id") + ` THEN 2 ELSE ` + state + ` END`
	}
	if err := orgAdmits(b.db.QueryRowContext(b.r.Context(), `SELECT `+state+`,u.org_id FROM users u WHERE u.id=?`, uid), errAccountEnded, &b.org); err != nil {
		return err
	}
	var err error
	b.objects, err = b.stores(b.r.Context(), b.org)
	return err
}
func (b *requestObjects) Open(digest string) (io.ReadSeekCloser, int64, error) {
	if err := b.resolve(); err != nil {
		return nil, 0, err
	}
	return b.objects.Open(b.r.Context(), digest)
}
func (b *requestObjects) Stat(digest string) (int64, bool, error) {
	// claimBlob may only ask about bytes this request successfully PUT.
	// It runs inside N3: no network call is permitted here.
	if (b.blob == nil && (!b.verified || b.publishLeaseID == "")) || digest != b.digest {
		return 0, false, errors.New("object claim has no verified write")
	}
	return b.size, true, nil
}

func (b *requestObjects) consumePublishLease(tx *sql.Tx, digest string) error {
	if b.blob == nil {
		if !b.verified || digest != b.digest || b.publishLeaseID == "" {
			return errors.New("object claim has no verified write")
		}
		return storage.ConsumeBlobPublish(b.r.Context(), tx, b.org, digest, b.publishLeaseID, true)
	}
	if b.publishLeaseID != "" {
		return storage.ConsumeBlobPublish(b.r.Context(), tx, b.org, b.publishDigest, b.publishLeaseID, false)
	}
	return nil
}

func blobsCommitted(backend blobstore.Backend) {
	if b, ok := backend.(*requestObjects); ok {
		b.publishLeaseID = ""
		b.publishDigest = ""
	}
}
func (b *requestObjects) Delete(string) error { return errors.ErrUnsupported }
func (b *requestObjects) NewTemp(id string) (blobstore.Temporary, error) {
	if ids.Validate("ups", id) == nil {
		return b.Reopen(id)
	}
	if err := b.resolve(); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", ".kynotes-request-")
	if err != nil {
		return nil, err
	}
	return &objectTemp{b: b, file: f, hash: sha256.New()}, nil
}
func (b *requestObjects) Reopen(id string) (blobstore.Temporary, error) {
	if err := b.resolve(); err != nil {
		return nil, err
	}
	if ids.Validate("ups", id) != nil {
		return nil, os.ErrInvalid
	}
	if b.upload == nil {
		lease, _, err := storage.SessionLock(b.r.Context(), b.db, storage.UploadLockName(b.org, id), true)
		if err != nil {
			return nil, err
		}
		b.upload = lease
	}
	b.uploadID = id
	var received, chunk, declared int64
	var status string
	if err := b.upload.QueryRow(`SELECT received_bytes,chunk_bytes,declared_bytes,status FROM upload_sessions WHERE id=? AND org_id=?`, id, b.org).Scan(&received, &chunk, &declared, &status); err != nil {
		return nil, err
	}
	if chunk <= 0 || received < 0 || received > declared {
		return nil, os.ErrInvalid
	}
	return &objectTemp{b: b, id: id, size: received, chunk: chunk, declared: declared}, nil
}
func (b *requestObjects) begin() (*sql.Tx, error) {
	if b.blob != nil {
		return b.blob.Begin(b.org)
	}
	if b.upload != nil {
		return b.upload.Begin(b.org)
	}
	return b.db.BeginTx(storage.OrgWrite(b.r.Context(), credentialOrg(b.r)), nil)
}

// errOrgMissing cannot happen: the row of a purged org stays.
var errOrgMissing = errors.New("org row missing")

// serves rechecks the bound org outside a transaction.
func (b *requestObjects) serves(q rowQuerier) error {
	return orgAdmits(q.QueryRow(`SELECT `+storage.OrgState("o.id")+` FROM orgs o WHERE o.id=?`, b.org), errOrgMissing)
}
func (b *requestObjects) checkServes(tx *sql.Tx, cid string) error {
	var found bool
	if err := orgAdmits(tx.QueryRow(`SELECT `+storage.OrgState("o.id")+`,c.id IS NOT NULL FROM orgs o LEFT JOIN containers c ON c.org_id=o.id AND c.id=? WHERE o.id=?`, cid, b.org), errOrgMissing, &found); err != nil {
		return err
	}
	if !found {
		return errors.New("notebook is gone")
	}
	return nil
}
func (b *requestObjects) exec(q string, args ...any) (sql.Result, error) {
	if b.blob != nil {
		return b.blob.ExecOrg(b.org, q, args...)
	}
	if b.upload != nil {
		return b.upload.ExecOrg(b.org, q, args...)
	}
	return b.db.ExecContext(storage.OrgWrite(b.r.Context(), credentialOrg(b.r)), q, args...)
}
func blobExec(r *http.Request, db *sql.DB, backend blobstore.Backend, q string, args ...any) (sql.Result, error) {
	if b, ok := backend.(*requestObjects); ok {
		return b.exec(q, args...)
	}
	return db.ExecContext(storage.OrgWrite(r.Context(), credentialOrg(r)), q, args...)
}
func blobBegin(r *http.Request, db *sql.DB, backend blobstore.Backend) (tx *sql.Tx, err error) {
	if b, ok := backend.(*requestObjects); ok {
		tx, err = b.begin()
	} else if !storage.IsPostgres(db) {
		tx, err = db.Begin()
	} else {
		tx, err = db.BeginTx(storage.OrgWrite(r.Context(), credentialOrg(r)), nil)
	}
	if err != nil {
		return nil, err
	}
	if err = admitTx(r, tx); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return tx, nil
}
func blobTransaction(r *http.Request, db *sql.DB, backend blobstore.Backend, fn func(*sql.Tx) error) error {
	tx, err := blobBegin(r, db, backend)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// objectTemp is either one request's private body or a shared upload's numbered parts.
// Only body bytes are local, never a persistent blob or upload fallback.
type objectTemp struct {
	b                     *requestObjects
	file                  *os.File
	hash                  hash.Hash
	id                    string
	size, chunk, declared int64
	digest                string
}

func (t *objectTemp) Size() int64    { return t.size }
func (t *objectTemp) Digest() string { return t.digest }
func (t *objectTemp) Write(raw []byte) (int, error) {
	if t.file != nil {
		n, err := t.file.Write(raw)
		if n > 0 && t.hash != nil {
			_, _ = t.hash.Write(raw[:n])
		}
		t.size += int64(n)
		return n, err
	}
	if len(raw) == 0 || int64(len(raw)) > t.chunk || t.size+int64(len(raw)) > t.declared || t.size%t.chunk != 0 {
		return 0, os.ErrInvalid
	}
	// A part may outlive a rolled-back DB counter; replace only that uncommitted tail.
	if err := t.admit(); err != nil {
		return 0, err
	}
	index := t.size / t.chunk
	if err := t.b.objects.DeletePartsFrom(t.b.upload.Context, t.id, index); err != nil {
		return 0, err
	}
	if err := t.b.objects.PutPart(t.b.upload.Context, t.id, index, bytes.NewReader(raw), int64(len(raw))); err != nil {
		return 0, err
	}
	t.size += int64(len(raw))
	return len(raw), nil
}
func (t *objectTemp) admit() error {
	return orgAdmits(t.b.upload.QueryRow(`SELECT `+storage.OrgState("us.org_id")+` FROM upload_sessions us WHERE us.id=? AND us.org_id=? AND us.status='pending'`, t.id, t.b.org), errors.New("upload no longer admitted"))
}
func (t *objectTemp) ReadAt(raw []byte, offset int64) (int, error) {
	if t.file != nil {
		return t.file.ReadAt(raw, offset)
	}
	if offset < 0 || offset%t.chunk != 0 {
		return 0, os.ErrInvalid
	}
	body, size, err := t.b.objects.OpenPart(t.b.upload.Context, t.id, offset/t.chunk)
	if err != nil {
		return 0, err
	}
	defer body.Close()
	if int64(len(raw)) != size {
		return 0, io.ErrUnexpectedEOF
	}
	return io.ReadFull(body, raw)
}
func (t *objectTemp) Truncate(size int64) error {
	if t.file != nil {
		if err := t.file.Truncate(size); err != nil {
			return err
		}
		t.hash = nil
		t.size = size
		_, err := t.file.Seek(size, io.SeekStart)
		return err
	}
	if size < 0 || size > t.size || size%t.chunk != 0 {
		return os.ErrInvalid
	}
	if err := t.b.objects.DeletePartsFrom(t.b.upload.Context, t.id, size/t.chunk); err != nil {
		return err
	}
	t.size = size
	return nil
}
func (t *objectTemp) Finalize(expected string) (string, int64, error) {
	var body io.ReadSeekCloser
	if t.file != nil {
		if t.hash != nil {
			t.digest = hex.EncodeToString(t.hash.Sum(nil))
		} else {
			if _, err := t.file.Seek(0, io.SeekStart); err != nil {
				return "", 0, err
			}
			h := sha256.New()
			if _, err := io.Copy(h, t.file); err != nil {
				return "", 0, err
			}
			t.digest = hex.EncodeToString(h.Sum(nil))
		}
		if expected != "" && expected != t.digest {
			return "", 0, blobstore.ErrDigestMismatch
		}
		if _, err := t.file.Seek(0, io.SeekStart); err != nil {
			return "", 0, err
		}
		body = t.file
	} else {
		if t.size != t.declared {
			return "", 0, io.ErrUnexpectedEOF
		}
		if err := t.admit(); err != nil {
			return "", 0, err
		}
		var err error
		if t.size == 0 {
			sum := sha256.Sum256(nil)
			t.digest = hex.EncodeToString(sum[:])
			if expected != "" && expected != t.digest {
				return "", 0, blobstore.ErrDigestMismatch
			}
			body = emptyObject{bytes.NewReader(nil)}
		} else {
			body, t.digest, err = t.b.objects.AssembleParts(t.b.upload.Context, t.id, t.size, t.chunk, expected)
		}
		if err != nil {
			return "", 0, err
		}
		defer body.Close()
	}
	// Fast path for brand-new immutable note ciphertext (no upload session lock): atomically
	// verify org serving, no blobs row, and no active digest session lock while recording a
	// durable replica_blob_publishes lease under pg_try_advisory_xact_lock. That fences
	// concurrent orphan/GC deletion on (org, digest) from before PutIfAbsent through claimBlob
	// commit without pinning a PostgreSQL connection or admission slot across S3 network I/O.
	if t.b.upload == nil {
		leaseID, serves, _, _, err := storage.ReserveBlobPublish(t.b.r.Context(), t.b.db, t.b.org, t.digest, storage.BlobPublishLeaseTTL)
		if err != nil {
			return "", 0, err
		}
		if !serves {
			// Served again since, it is still a refused reservation: the client repeats the save.
			if err := t.b.serves(t.b.db); err != nil {
				return "", 0, err
			}
			return "", 0, auth.ErrOrgUnknown
		}
		if leaseID != "" {
			t.b.publishLeaseID, t.b.publishDigest = leaseID, t.digest
			if hook := onAfterBlobPublishReserve.Load(); hook != nil {
				(*hook)()
			}
			retake := yieldAdmission(t.b.r.Context())
			existed, putErr := t.b.objects.PutVerified(t.b.r.Context(), t.digest, body, t.size, true)
			if !retake() {
				return "", 0, errAdmissionBusy
			}
			if putErr != nil {
				return "", 0, putErr
			}
			if !existed {
				t.b.digest, t.b.size, t.b.verified = t.digest, t.size, true
				if t.file != nil {
					_ = t.Close()
				}
				return t.digest, t.size, nil
			}
		}
	}
	var lease *storage.SessionLease
	var err error
	if t.b.upload != nil {
		lease = t.b.upload
		t.b.blobUnlock, err = lease.Lock(storage.BlobLockName(t.b.org, t.digest))
	} else {
		lease, _, err = storage.SessionLock(t.b.r.Context(), t.b.db, storage.BlobLockName(t.b.org, t.digest), true)
	}
	if err != nil {
		return "", 0, err
	}
	t.b.blob = lease
	if err := t.b.serves(lease); err != nil {
		return "", 0, err
	}
	if _, err := t.b.objects.PutVerified(lease.Context, t.digest, body, t.size, false); err != nil {
		return "", 0, err
	}
	t.b.digest, t.b.size, t.b.verified = t.digest, t.size, true
	if t.file != nil {
		_ = t.Close()
	}
	return t.digest, t.size, nil
}
func (t *objectTemp) Close() error {
	if t.file == nil {
		return nil
	}
	f := t.file
	t.file = nil
	return errors.Join(f.Close(), os.Remove(f.Name()))
}
func (t *objectTemp) Abort() error {
	if t.file != nil {
		return t.Close()
	}
	return t.b.objects.DeleteParts(t.b.upload.Context, t.id)
}

var _ blobstore.Backend = (*requestObjects)(nil)
var _ blobstore.Temporary = (*objectTemp)(nil)

func uploadLockName(backend blobstore.Backend, id string) string {
	if b, ok := backend.(*requestObjects); ok {
		if err := b.resolve(); err != nil {
			return "refused-upload/" + id
		}
		return storage.UploadLockName(b.org, id)
	}
	return "upload/" + id
}

// An unresolved route backend fails closed if a new caller forgets request binding.
type unavailableBlobs struct{}

func (unavailableBlobs) NewTemp(string) (blobstore.Temporary, error) {
	return nil, errors.ErrUnsupported
}
func (unavailableBlobs) Reopen(string) (blobstore.Temporary, error) {
	return nil, errors.ErrUnsupported
}
func (unavailableBlobs) Open(string) (io.ReadSeekCloser, int64, error) {
	return nil, 0, errors.ErrUnsupported
}
func (unavailableBlobs) Stat(string) (int64, bool, error) { return 0, false, errors.ErrUnsupported }
func (unavailableBlobs) Delete(string) error              { return errors.ErrUnsupported }
func (unavailableBlobs) ListDigests() ([]string, error)   { return nil, errors.ErrUnsupported }
func (unavailableBlobs) DeletePrefix(string) error        { return errors.ErrUnsupported }

type emptyObject struct{ *bytes.Reader }

func (emptyObject) Close() error { return nil }
