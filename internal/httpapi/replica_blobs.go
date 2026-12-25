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
	"sync"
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
	db             *sql.DB
	stores         storage.ObjectStores
	r              *http.Request
	objects        *blobstore.Objects
	org            string
	turn           *uploadTurn // set once the request has its upload for itself
	verified       bool
	publishLeaseID string
	publishDigest  string
	digest         string
	size           int64
}

// errNoTurn: a request works on an upload's parts only in its turn.
var errNoTurn = errors.New("upload parts used outside the upload's turn")

// remote runs a call to storage. The request has no database slot meanwhile, and no connection.
func (b *requestObjects) remote(call func(context.Context) error) error {
	ctx := b.r.Context()
	if b.turn != nil {
		ctx = b.turn.ctx
	}
	retake := yieldAdmission(b.r.Context())
	err := call(ctx)
	if !retake() {
		return errAdmissionBusy
	}
	return err
}

// turnWait is how long a request waits for another one's turn before it answers busy.
var turnWait = 10 * time.Second

// awaitTurn asks try until it succeeds, without a database slot in between.
func awaitTurn(ctx context.Context, try func() (bool, error)) error {
	until := time.Now().Add(turnWait)
	for pause := 50 * time.Millisecond; ; pause = min(2*pause, time.Second) {
		if ok, err := try(); ok || err != nil {
			return err
		}
		if time.Now().Add(pause).After(until) {
			return errAdmissionBusy
		}
		retake := yieldAdmission(ctx)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pause):
		}
		if !retake() {
			return errAdmissionBusy
		}
	}
}

// uploadTurn is one request's turn with an upload: its chunks, finalize and cancel change the upload's file
// one after the other. ctx bounds the storage calls made in it.
type uploadTurn struct {
	ctx     context.Context
	shared  *storage.UploadTurn // nil in single mode, where the turn is a lock in memory
	release func()
}

// hold keeps the turn until tx ends, or refuses tx if the turn ran out.
func (t *uploadTurn) hold(tx *sql.Tx) error {
	if t.shared == nil {
		return nil
	}
	return t.shared.Hold(t.ctx, tx)
}

// takeUploadTurn waits for the request's turn; without wait it answers nil when it isn't free.
func takeUploadTurn(r *http.Request, db *sql.DB, backend blobstore.Backend, id string, wait bool) (*uploadTurn, error) {
	shared, err := storage.SharedMode(db)
	if err != nil {
		return nil, err
	}
	b, object := backend.(*requestObjects)
	if object {
		if err := b.resolve(); err != nil {
			return nil, err
		}
	}
	turn := &uploadTurn{ctx: r.Context()}
	if shared {
		var began time.Time // before the turn is asked for: the holder stops first, whatever the asking takes
		take := func() (bool, error) {
			began = time.Now()
			turn.shared, err = storage.TakeUploadTurn(r.Context(), db, credentialOrg(r), id)
			return turn.shared != nil, err
		}
		if wait {
			err = awaitTurn(r.Context(), take)
		} else {
			_, err = take()
		}
		if err != nil || turn.shared == nil {
			return nil, err
		}
		var cancel context.CancelFunc
		turn.ctx, cancel = context.WithDeadline(r.Context(), began.Add(storage.UploadTurnWork))
		turn.release = sync.OnceFunc(func() {
			ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
			defer stop()
			_ = turn.shared.Release(ctx, db) // else it runs out by itself
			cancel()
		})
	} else {
		turn.release = sync.OnceFunc(lockUpload(id))
	}
	if object {
		b.turn = turn
		end := turn.release
		turn.release = sync.OnceFunc(func() {
			defer end()
			b.dropEndedParts(id)
		})
	}
	return turn, nil
}

// dropEndedParts deletes the parts of an upload that is over, still in its turn. What fails is left to the
// orphan sweep.
func (b *requestObjects) dropEndedParts(id string) {
	var status string
	if b.db.QueryRowContext(b.turn.ctx, `SELECT status FROM upload_sessions WHERE id=? AND org_id=?`, id, b.org).Scan(&status) != nil || status == "pending" {
		return
	}
	yieldAdmission(b.r.Context())
	_ = b.objects.DeleteParts(b.turn.ctx, id)
}

// uploadLost is a step that finds a part gone, or other bytes where it was about to write one: sending
// the request again can't help.
func uploadLost(err error) bool {
	return errors.Is(err, blobstore.ErrPartMissing) || errors.Is(err, blobstore.ErrDigestMismatch)
}

// endLostUpload ends such an upload as if it had expired: its space is free at once, and the client sends
// the file as a new upload. Its turn drops the parts.
func endLostUpload(w http.ResponseWriter, r *http.Request, db *sql.DB, turn *uploadTurn, id string) {
	if _, err := failUpload(r, db, turn, id); err != nil {
		writeUploadFault(w, r, err)
		return
	}
	WriteError(w, r, 410, "gone", "upload session expired")
}

// writeUploadFault answers a step of an upload that failed though its bytes are not at fault: nothing of it
// changed. Unless the caller or the upload is refused for good, that is 503, and the client sends the
// same request again.
func writeUploadFault(w http.ResponseWriter, r *http.Request, err error) {
	status, _, _ := teamKeyError(err)
	switch {
	case writeOrgRefusal(w, r, err):
	case errors.Is(err, errAdmissionBusy):
		writeAdmissionBusy(w, r)
	case status != http.StatusInternalServerError:
		writeTeamKeyError(w, r, err)
	default:
		writeUnavailable(w, r, "upload.storage", err)
	}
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
// writeBlobError answers 503; one gone for good is errAccountEnded; a stopped one is auth.ErrOrgStopped; no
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

// errAccountEnded: since the credential was checked the org's purge began, or took the account.
// Either ends every credential.
var errAccountEnded = errors.New("account ended")

// writeBlobError answers a failed blob step: 503 with Retry-After while the org is pending, as the
// session check answers it, so nothing is lost and the request can be repeated; 403 once it is
// stopped; the credential's own 401 once its purge began or the account is gone; otherwise 500.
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
		if _, ok := auth.DeviceFromContext(r); ok {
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
	if !b.verified || b.publishLeaseID == "" || digest != b.digest {
		return 0, false, errors.New("object claim has no verified write")
	}
	return b.size, true, nil
}

func (b *requestObjects) consumePublishLease(tx *sql.Tx, digest string) error {
	if !b.verified || digest != b.digest || b.publishLeaseID == "" {
		return errors.New("object claim has no verified write")
	}
	return storage.ConsumeBlobPublish(b.r.Context(), tx, b.org, digest, b.publishLeaseID, true)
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
	var received, chunk, declared int64
	var status string
	if err := b.db.QueryRowContext(b.r.Context(), `SELECT received_bytes,chunk_bytes,declared_bytes,status FROM upload_sessions WHERE id=? AND org_id=?`, id, b.org).Scan(&received, &chunk, &declared, &status); err != nil {
		return nil, err
	}
	if chunk <= 0 || received < 0 || received > declared {
		return nil, os.ErrInvalid
	}
	return &objectTemp{b: b, id: id, size: received, chunk: chunk, declared: declared}, nil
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
func blobBegin(r *http.Request, db *sql.DB) (tx *sql.Tx, err error) {
	if !storage.IsPostgres(db) {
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
func blobTransaction(r *http.Request, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := blobBegin(r, db)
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
	if err := t.admit(); err != nil {
		return 0, err
	}
	// The part may be there already, uncounted: its bytes sent again are the same, others are refused.
	if err := t.b.remote(func(ctx context.Context) error {
		return t.b.objects.PutPart(ctx, t.id, t.size/t.chunk, bytes.NewReader(raw), int64(len(raw)))
	}); err != nil {
		return 0, err
	}
	t.size += int64(len(raw))
	return len(raw), nil
}

// admit rechecks the org and the upload right before its parts change.
func (t *objectTemp) admit() error {
	if t.b.turn == nil {
		return errNoTurn
	}
	return orgAdmits(t.b.db.QueryRowContext(t.b.turn.ctx, `SELECT `+storage.OrgState("us.org_id")+` FROM upload_sessions us WHERE us.id=? AND us.org_id=? AND us.status='pending'`, t.id, t.b.org), errUploadGone)
}
func (t *objectTemp) ReadAt(raw []byte, offset int64) (int, error) {
	if t.file != nil {
		return t.file.ReadAt(raw, offset)
	}
	if offset < 0 || offset%t.chunk != 0 {
		return 0, os.ErrInvalid
	}
	if t.b.turn == nil {
		return 0, errNoTurn
	}
	n := 0
	err := t.b.remote(func(ctx context.Context) error {
		body, size, err := t.b.objects.OpenPart(ctx, t.id, offset/t.chunk)
		if err != nil {
			return err
		}
		defer body.Close()
		if int64(len(raw)) != size {
			return blobstore.ErrDigestMismatch // another chunk than the one asked about
		}
		n, err = io.ReadFull(body, raw)
		return err
	})
	return n, err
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
	t.size = size // a part goes only with its upload (Objects.PutPart)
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
			err = t.b.remote(func(ctx context.Context) error {
				body, t.digest, err = t.b.objects.AssembleParts(ctx, t.id, t.size, t.chunk, expected)
				return err
			})
			if errors.Is(err, blobstore.ErrCorruptBlob) { // a part of another size than was counted
				err = blobstore.ErrDigestMismatch
			}
			if err != nil && body != nil {
				_ = body.Close()
			}
		}
		if err != nil {
			return "", 0, err
		}
		defer body.Close()
	}
	// A durable replica_blob_publishes lease, taken while no sweep holds the digest's session lock,
	// fences concurrent orphan/GC deletion on (org, digest) from before the storage calls through
	// claimBlob's commit without pinning a PostgreSQL connection or an admission slot.
	known := false
	if err := awaitTurn(t.b.r.Context(), func() (bool, error) {
		leaseID, serves, exists, _, err := storage.ReserveBlobPublish(t.b.r.Context(), t.b.db, t.b.org, t.digest, storage.BlobPublishLeaseTTL)
		if err != nil {
			return false, err
		}
		if !serves {
			// Served again since, it is still a refused reservation: the client repeats the save.
			if err := t.b.serves(t.b.db); err != nil {
				return false, err
			}
			return false, auth.ErrOrgUnknown
		}
		known = exists
		t.b.publishLeaseID, t.b.publishDigest = leaseID, t.digest
		return leaseID != "", nil
	}); err != nil {
		return "", 0, err
	}
	if hook := onAfterBlobPublishReserve.Load(); hook != nil {
		(*hook)()
	}
	if err := t.b.remote(func(ctx context.Context) (err error) {
		if !known {
			known, err = t.b.objects.PutVerified(ctx, t.digest, body, t.size, true)
		}
		if known && err == nil { // stored before: check it, or store it again if it has gone
			_, err = t.b.objects.PutVerified(ctx, t.digest, body, t.size, false)
		}
		return err
	}); err != nil {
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
	if t.b.turn == nil {
		return errNoTurn
	}
	return t.b.remote(func(ctx context.Context) error { return t.b.objects.DeleteParts(ctx, t.id) })
}

var _ blobstore.Backend = (*requestObjects)(nil)
var _ blobstore.Temporary = (*objectTemp)(nil)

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
