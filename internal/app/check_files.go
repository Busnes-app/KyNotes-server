package app

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// CheckFiles is host-only and read-only: it compares the files this database expects with what the
// configured object store has, and returns an error if one is missing or has another size
// (docs/RESTORE.md). It names files by organization ID and digest only.
func CheckFiles(ctx context.Context, path string, out io.Writer) error {
	c, err := config.LoadReplicaMaintenance(path)
	if err != nil {
		return errors.New("check-files: configuration unavailable; check the deployment file and environment")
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
		return errors.New("check-files: cannot open the exact existing PostgreSQL schema")
	}
	defer store.Close()
	// Size limits may have been lowered since a file was stored, so none applies here.
	return checkFiles(ctx, store, storage.CellObjectStores(store.DB(), func(cell, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, in.BlobPrefix, cell, org, "", 1<<62)
	}), out)
}

func checkFiles(ctx context.Context, store *storage.Store, stores storage.ObjectStores, out io.Writer) error {
	missing, changed, unused := 0, 0, 0
	checked, err := storage.CheckObjects(ctx, store.DB(), stores, func(p storage.ObjectProblem) error {
		what := "missing"
		switch {
		case p.Unused:
			what = "unused"
			unused++
		case p.Missing:
			missing++
		default:
			what = "wrong-size"
			changed++
		}
		_, err := fmt.Fprintln(out, what, p.Org, p.Digest)
		return err
	})
	if err != nil {
		return fmt.Errorf("check-files: INCOMPLETE after %d files (%d missing, %d with another size so far): %w", checked, missing, changed, err)
	}
	if _, err := fmt.Fprintf(out, "checked %d files: %d missing, %d with another size, %d missing or changed that nothing uses any more\n", checked, missing, changed, unused); err != nil {
		return err
	}
	if missing+changed > 0 {
		return errors.New("check-files: the object store does not have every file this database expects")
	}
	return nil
}
