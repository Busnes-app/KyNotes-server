package blobstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
)

var ErrStoreIdentity = errors.New("KYNOTES_BLOB_BACKEND: blob store identity differs or storage is not shared")

// ErrForeignLineage: the store's control/lineage names another database history, so this database
// is a restored or cloned copy (KyNotes H2). It serves nothing and deletes nothing until an
// operator runs `kynotes-server blob-identity adopt --confirm-cutover` (docs/RESTORE.md).
var ErrForeignLineage = errors.New("the object store serves another database lineage: this database is a restored or cloned copy; see blob-identity in docs/RESTORE.md")

// ErrStoreEmptied: the store has no store-id although this database recorded one and references
// blobs: the bucket or prefix changed or was emptied (KyNotes H3). See blob-identity status.
var ErrStoreEmptied = errors.New("the object store has no store-id but this database references blobs: the bucket or prefix changed or was emptied; see blob-identity in docs/RESTORE.md")

// identityError keeps ErrStoreIdentity and names the operation, the control object and its cause.
func identityError(op, name string, cause error) error {
	if cause == nil {
		return fmt.Errorf("%w: %s control/%s", ErrStoreIdentity, op, name)
	}
	return fmt.Errorf("%w: %s control/%s: %w", ErrStoreIdentity, op, name, cause)
}

// LineageKey is the server_settings row naming this database's history. A restore deletes it, so
// the restored copy mints a new one and differs from the store's control/lineage.
const LineageKey = "blob_lineage"

// CheckLineage is nil only while the store's control/lineage names this database's lineage. The
// destructive paths (orphan sweep, GC, purge, archive deposits) call it before each run, so an
// install that lost a cutover stops deleting.
func CheckLineage(ctx context.Context, db *sql.DB, read func(context.Context, string) ([]byte, error)) error {
	var lineage string
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(value),'') FROM server_settings WHERE key=?`, LineageKey).Scan(&lineage); err != nil {
		return err
	}
	actual, err := read(ctx, "lineage")
	if err != nil {
		return identityError("read", "lineage", err)
	}
	if lineage == "" || !bytes.Equal(actual, []byte(lineage)) {
		return fmt.Errorf("%w: %w", ErrStoreIdentity, ErrForeignLineage)
	}
	return nil
}

// VerifySharedIdentity implements N15's control-file protocol. The primary backend binds read
// and create-exclusive to its control objects; these callbacks are not an S3 client contract.
// No backend is selected here, and the volume store never becomes a hosted fallback.
func VerifySharedIdentity(ctx context.Context, db *sql.DB, read func(context.Context, string) ([]byte, error), create func(context.Context, string, []byte) error) error {
	var mode string
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(value),'single') FROM server_settings WHERE key='tenancy_mode'`).Scan(&mode); err != nil {
		return err
	}
	if mode != "multi" {
		return nil
	}
	if _, ok := db.Driver().(pgdialect.Driver); !ok {
		return fmt.Errorf("%w: a shared store needs PostgreSQL", ErrStoreIdentity)
	}
	nonce := func() (string, error) {
		var b [32]byte
		_, err := rand.Read(b[:])
		return base64.RawURLEncoding.EncodeToString(b[:]), err
	}
	valid := func(value string) bool {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
		return err == nil && len(raw) == 32
	}
	candidate, err := nonce()
	if err != nil {
		return err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	lineage, err := nonce()
	if err != nil {
		return err
	}
	var minted int64
	res, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('blob_store_id',?,'') ON CONFLICT(key) DO NOTHING`, candidate)
	if err == nil {
		minted, err = res.RowsAffected()
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,'') ON CONFLICT(key) DO NOTHING`, LineageKey, lineage); err != nil {
		return err
	}
	// blob_store_pending: a minted store-id whose marker is not written yet, so a failed or
	// interrupted first start is retried instead of read as an emptied store.
	if minted == 1 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('blob_store_pending','','') ON CONFLICT(key) DO NOTHING`); err != nil {
			return err
		}
	}
	var pending bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM server_settings WHERE key='blob_store_pending')`).Scan(&pending); err != nil {
		return err
	}
	var referenced bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM blobs)`).Scan(&referenced); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, LineageKey).Scan(&lineage); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('blob_probe','','') ON CONFLICT(key) DO NOTHING`); err != nil {
		return err
	}
	var id string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key='blob_store_id'`).Scan(&id); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if !valid(id) || !valid(lineage) {
		return identityError("validate", "store-id", nil)
	}
	// marker reads or creates one control object holding value; a different value is refused.
	marker := func(name, value string) error {
		actual, err := read(ctx, name)
		if errors.Is(err, fs.ErrNotExist) {
			if err = create(ctx, name, []byte(value)); errors.Is(err, fs.ErrExist) {
				actual, err = read(ctx, name)
			} else if err != nil {
				return identityError("create", name, err)
			} else {
				return nil
			}
		}
		if err != nil {
			return identityError("read", name, err)
		}
		if !bytes.Equal(actual, []byte(value)) {
			if name == "lineage" {
				return fmt.Errorf("%w: %w", ErrStoreIdentity, ErrForeignLineage)
			}
			return identityError("match", name, nil)
		}
		return nil
	}
	// A recorded store whose marker is gone while blobs are referenced: the bucket or prefix
	// changed or was emptied. Recreating the marker there would serve a store missing every blob.
	if _, err := read(ctx, "store-id"); errors.Is(err, fs.ErrNotExist) && !pending && referenced {
		return fmt.Errorf("%w: %w", ErrStoreIdentity, ErrStoreEmptied)
	}
	if err := marker("store-id", id); err != nil {
		return err
	}
	if pending {
		if _, err := db.ExecContext(ctx, `DELETE FROM server_settings WHERE key='blob_store_pending'`); err != nil {
			return err
		}
	}
	if err := marker("lineage", lineage); err != nil {
		return err
	}
	current := func() (string, error) {
		var name string
		err := db.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key='blob_probe'`).Scan(&name)
		return name, err
	}
	// A failed read may race a successful start. Re-read the pointer, at most three times;
	// never excuse a missing probe when the database still names it.
	check := func(name string) (string, error) {
		for range 3 {
			if name == "" {
				return name, nil
			}
			if !valid(name) {
				return "", identityError("validate", "probes/"+name, nil)
			}
			value, readErr := read(ctx, "probes/"+name)
			if readErr == nil && bytes.Equal(value, []byte(id)) {
				return name, nil
			}
			newer, err := current()
			if err != nil {
				return "", err
			}
			if newer == name || newer == "" {
				if readErr == nil {
					return "", identityError("match", "probes/"+name, nil)
				}
				return "", identityError("read", "probes/"+name, readErr)
			}
			name = newer
		}
		return "", identityError("read", "probes/"+name, errors.New("the probe pointer kept changing"))
	}
	old, err := current()
	if err != nil {
		return err
	}
	old, err = check(old)
	if err != nil {
		return err
	}
	probe, err := nonce()
	if err != nil {
		return err
	}
	if err := create(ctx, "probes/"+probe, []byte(id)); err != nil {
		return identityError("create", "probes/"+probe, err)
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var retiredAt time.Time
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&retiredAt); err != nil {
		return err
	}
	res, err = tx.ExecContext(ctx, `UPDATE server_settings SET value=?,updated_at=? WHERE key='blob_probe' AND value=?`, probe, retiredAt.UTC().Format(time.RFC3339Nano), old)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 && old != "" {
		retired, _ := json.Marshal(struct {
			Name string    `json:"name"`
			At   time.Time `json:"at"`
		}{old, retiredAt.UTC()})
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('blob_probe_prev',?,'') ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(retired)); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	latest, err := current()
	if err != nil {
		return err
	}
	_, err = check(latest) // the other fresh starter must be visible before this replica serves
	return err
}
