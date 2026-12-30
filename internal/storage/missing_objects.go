package storage

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"

	"github.com/Busnes-app/kynotes-server/internal/blobstore"
)

const (
	missingPage   = 1000 // rows held in memory at a time
	missingLookup = 16   // parallel lookups in the object store
	missingTries  = 3    // for a lookup the provider may answer on another try
)

// ObjectProblem is a blobs row whose object is not as the row says.
type ObjectProblem struct {
	Org, Digest string
	Size        int64 // the object's size; it differs from the row's. Only when not Missing.
	Missing     bool
	Unused      bool // no version, conflict or attachment refers to it: GC would delete it
}

// CheckObjects looks up the object of every blobs row, of every org whatever its state, and reports
// each one that is missing or has another size, in org and digest order. It writes nothing in the
// database or the store and never holds more than one page of rows. A row deleted while the check
// runs is not a problem. An error means that the check is incomplete.
func CheckObjects(ctx context.Context, db *sql.DB, stores ObjectStores, report func(ObjectProblem) error) (checked int, err error) {
	tenancy, err := TenancyOfContext(ctx, db)
	if err != nil {
		return 0, err
	}
	if !tenancy.Multi() || !IsPostgres(db) {
		return 0, errors.New("check files: multi mode on PostgreSQL only")
	}
	var after gcBlob
	var store *blobstore.Objects
	var storeOrg string
	for {
		page, err := blobPage(ctx, db, after)
		if err != nil || len(page) == 0 {
			return checked, err
		}
		problems, errs := make([]*ObjectProblem, len(page)), make([]error, len(page))
		slots := make(chan struct{}, missingLookup)
		var wait sync.WaitGroup
		for i, b := range page {
			if store == nil || storeOrg != b.Org {
				if store, err = stores(ctx, b.Org); err != nil {
					break
				}
				storeOrg = b.Org
			}
			of := store
			slots <- struct{}{}
			wait.Go(func() {
				defer func() { <-slots }()
				problems[i], errs[i] = checkObject(ctx, db, of, b)
			})
		}
		wait.Wait()
		if err != nil {
			return checked, err
		}
		for i := range page {
			if errs[i] != nil {
				return checked, errs[i]
			}
			checked++
			if problems[i] != nil {
				if err := report(*problems[i]); err != nil {
					return checked, err
				}
			}
		}
		after = page[len(page)-1].gcBlob
	}
}

type sizedBlob struct {
	gcBlob
	size int64
}

func blobPage(ctx context.Context, db *sql.DB, after gcBlob) (page []sizedBlob, err error) {
	err = readOnly(ctx, db, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT org_id,digest,size_bytes FROM blobs WHERE (org_id,digest)>(?,?) ORDER BY org_id,digest LIMIT ?`, after.Org, after.Digest, missingPage)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b sizedBlob
			if err := rows.Scan(&b.Org, &b.Digest, &b.size); err != nil {
				return err
			}
			page = append(page, b)
		}
		return rows.Err()
	})
	return page, err
}

func checkObject(ctx context.Context, db *sql.DB, store *blobstore.Objects, b sizedBlob) (*ObjectProblem, error) {
	size, found, err := store.Stat(ctx, b.Digest)
	for try := 1; try < missingTries && retryable(err); try++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(try) * time.Second):
		}
		size, found, err = store.Stat(ctx, b.Digest)
	}
	if err != nil || (found && size == b.size) {
		return nil, err
	}
	p := &ObjectProblem{Org: b.Org, Digest: b.Digest, Size: size, Missing: !found}
	// GC deletes the row before the object, so a row that is still here should have one.
	err = readOnly(ctx, db, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT `+orgUnreferenced+` FROM blobs b WHERE b.org_id=? AND b.digest=?`, b.Org, b.Digest).Scan(&p.Unused)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

func retryable(err error) bool {
	var e *shareds3.Error
	return errors.As(err, &e) && e.Retryable
}

// readOnly runs f in a transaction in which PostgreSQL refuses every write.
func readOnly(ctx context.Context, db *sql.DB, f func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	return f(tx)
}
