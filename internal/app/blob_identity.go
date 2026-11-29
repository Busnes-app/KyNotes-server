package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// BlobIdentity is host-only maintenance of the shared store identity (KyNotes H2, H3; docs/RESTORE.md).
//   - status: the database's store rows and which control objects exist, with each read's error.
//   - cutover: after a restore, with the old install stopped, the store's control/lineage is
//     replaced (conditionally) by this database's lineage, so this database serves and the old one
//     stops deleting.
//   - empty: the bucket or prefix lost every object and nothing is expected in it; the store rows
//     are cleared so the next start records a new store, and the unreadable blob count is printed.
func BlobIdentity(ctx context.Context, path, action string, out io.Writer) error {
	c, err := config.LoadReplicaMaintenance(path)
	if err != nil {
		return errors.New("blob-identity: configuration unavailable; check the deployment file and environment")
	}
	_, in, err := readReplicaInputs(c)
	if err != nil {
		return err
	}
	client, err := newReplicaObjectClient(in)
	if err != nil {
		return err
	}
	store, err := storage.OpenPostgresCurrent(ctx, in.DSN)
	if err != nil {
		return errors.New("blob-identity: cannot open the exact existing PostgreSQL schema")
	}
	defer store.Close()
	db := store.DB()
	tenancy, err := storage.TenancyOfContext(ctx, db)
	if err != nil {
		return err
	}
	control, err := blobstore.ControlPrefix(in.BlobPrefix, tenancy.Region)
	if err != nil {
		return errors.New("blob-identity: the store identity needs the recorded cell")
	}
	row := func(key string) (value string) {
		_ = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(value),'') FROM server_settings WHERE key=?`, key).Scan(&value)
		return value
	}
	var blobs int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs`).Scan(&blobs); err != nil {
		return err
	}
	read := controlReader(client, control)
	describe := func(name, want string) string {
		got, err := read(ctx, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return "absent"
		case err != nil:
			return "unreadable: " + err.Error()
		case want == "":
			return "present"
		case bytes.Equal(got, []byte(want)):
			return "present, matches the database"
		}
		return "present, names another store or lineage"
	}
	id, lineage, probe := row("blob_store_id"), row(blobstore.LineageKey), row("blob_probe")
	switch action {
	case "status":
		fmt.Fprintf(out, "database: blob_store_id %q, %s %q, blob_probe %q, %d blobs referenced\n", id, blobstore.LineageKey, lineage, probe, blobs)
		fmt.Fprintf(out, "store %s: store-id %s; lineage %s", control, describe("store-id", id), describe("lineage", lineage))
		if probe != "" {
			fmt.Fprintf(out, "; probes/%s %s", probe, describe("probes/"+probe, id))
		}
		_, err := fmt.Fprintln(out)
		return err
	case "cutover":
		return blobCutover(ctx, db, client, control, id, out)
	case "empty":
		if _, err := read(ctx, "store-id"); !errors.Is(err, fs.ErrNotExist) {
			return errors.New("blob-identity: the store still has a store-id; this is not an emptied bucket or prefix")
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM server_settings WHERE key IN ('blob_store_id','blob_probe','blob_probe_prev',?)`, blobstore.LineageKey); err != nil {
			return err
		}
		_, err := fmt.Fprintf(out, "Store rows cleared; the next start records a new store here. %d referenced blobs are not in this store and their pages and attachments will not open.\n", blobs)
		return err
	}
	return errors.New("blob-identity: unknown action")
}

// blobCutover makes this database's lineage the store's. A restore deleted the lineage row, so
// the first lineage is minted here, but only once the store-id proves this is that install's restore.
func blobCutover(ctx context.Context, db *sql.DB, client *shareds3.Client, control, id string, out io.Writer) error {
	read := controlReader(client, control)
	if got, err := read(ctx, "store-id"); err != nil || !bytes.Equal(got, []byte(id)) {
		return errors.New("blob-identity: the store's store-id is not this database's; this is not a restore of the install that wrote this store")
	}
	var b [32]byte
	rand.Read(b[:]) // never fails (Go 1.24+)
	if _, err := db.ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES(?,?,'') ON CONFLICT(key) DO NOTHING`, blobstore.LineageKey, base64.RawURLEncoding.EncodeToString(b[:])); err != nil {
		return err
	}
	var lineage string
	if err := db.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, blobstore.LineageKey).Scan(&lineage); err != nil {
		return err
	}
	head, err := client.Head(ctx, control+"lineage", "")
	raw := bytes.NewReader([]byte(lineage))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		_, err = client.PutIfAbsent(ctx, control+"lineage", raw, raw.Size())
	case err == nil:
		_, err = client.PutIfMatch(ctx, control+"lineage", head.ETag, raw, raw.Size())
	}
	if err != nil {
		return fmt.Errorf("blob-identity: replace control/lineage: %w", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM server_settings WHERE key IN ('blob_probe','blob_probe_prev')`); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "This database now holds the store's lineage. The install it replaced stops its orphan sweep, GC, purge and archive deposits at their next run; keep it stopped.")
	return err
}
