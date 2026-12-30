package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/backup"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/health"
	"github.com/Busnes-app/kynotes-server/internal/httpapi"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/storage/pgdialect"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

func serveReplica(ctx context.Context, c config.Config, log *logging.Logger) error {
	if err := refusePasswordBootstrap(); err != nil {
		return err
	}
	c, in, err := readReplicaInputs(c)
	if err != nil {
		return err
	}
	if c.Backup.BlobTarget.URL != "" || c.Backup.Dir != "" {
		return errors.New("replicas: single-mode offsite mirror and local capsule directory are not supported")
	}
	client, err := newReplicaObjectClient(in)
	if err != nil {
		return err
	}
	// Validate the native archive schedule and its own principal before changing any database binding.
	var archives *shareds3.Client
	if parse(c.Backup.DepositInterval) != 0 {
		if archives, err = newReplicaBackupClient(in); err != nil {
			return err
		}
	}
	backupRun, _, err := replicaBackup(c, archives, in.BlobPrefix)
	if err != nil {
		return err
	}
	store, err := storage.OpenPostgresReplica(ctx, in.DSN, in.Tenancy, in.Cells)
	if errors.Is(err, storage.ErrPostgresPoolConfig) {
		return err
	}
	if errors.Is(err, pgdialect.ErrSession) { // what the operator must change; the driver's own words stay out of the log
		return fmt.Errorf("replicas: %w", pgdialect.ErrSession)
	}
	if err != nil {
		return errors.New("replicas: PostgreSQL open or immutable tenancy binding failed")
	}
	defer store.Close()
	if in.Tenancy, err = storage.TenancyOfContext(ctx, store.DB()); err != nil {
		return err
	}
	fields := replicaFields(c, in)
	if err := storage.VerifyReplicaConfig(ctx, store.DB(), c.Secrets.ServerSaltKey, fields); err != nil {
		return err
	}
	// Only a start whose KY_CELLS every replica shares (the fingerprint) replaces the served cells.
	if err := storage.SetServedCells(ctx, store.DB(), in.Cells); err != nil {
		return err
	}
	// Identity I/O is deliberately after the fingerprint transaction has committed. The control
	// objects sit under the install's recorded cell (the staff org's, immutable; owner D13).
	control, err := blobstore.ControlPrefix(in.BlobPrefix, in.Tenancy.Region)
	if err != nil {
		return errors.New("replicas: the store identity needs the recorded cell")
	}
	readControl := controlReader(client, control)
	if err := blobstore.VerifySharedIdentity(ctx, store.DB(), readControl, func(ctx context.Context, name string, raw []byte) error {
		_, err := client.PutIfAbsent(ctx, control+name, bytes.NewReader(raw), int64(len(raw)))
		return err
	}); err != nil {
		return err
	}
	// Every destructive run first proves this database still holds the store's lineage (KyNotes H2).
	holds := func(ctx context.Context) error { return blobstore.CheckLineage(ctx, store.DB(), readControl) }
	auth.SetCSRFKey(c.Secrets.PairingSecret)
	fixed := sso.NewFixedStore(in.SSO)
	push, err := webpush.New(in.VAPID)
	if err != nil {
		return err
	}
	maxBytes := max(c.Limits.ObjectMaxBytes, c.Limits.AttachmentMaxBytes)
	var erasure []blobstore.Option
	if in.BlobMarkers {
		erasure = append(erasure, blobstore.MarkerErasure())
	}
	stores := storage.CellObjectStores(store.DB(), func(cell, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, in.BlobPrefix, cell, org, c.DataDir, maxBytes, erasure...)
	})
	directory := orgsync.Directory(suitedir.Client{Issuer: in.SSO.IssuerURL, ClientID: in.SSO.ClientID, ClientSecret: in.SSO.ClientSecret})
	orgs := orgsync.New(store.DB(), directory.Orgs)
	ready := &health.Checker{}
	srv := &http.Server{Addr: c.Server.Bind, Handler: httpapi.NewRouter(log, c.Server.MaxRequestBytes, ready.IsReady, store.DB(), c, fixed, push, orgs, stores, httpapi.DatabaseRequestSlots(store.RequestSlots())), ReadHeaderTimeout: parse(c.Server.ReadHeaderTimeout), ReadTimeout: parse(c.Server.ReadTimeout), WriteTimeout: parse(c.Server.WriteTimeout), IdleTimeout: parse(c.Server.IdleTimeout)}
	// Bind before starting any worker; a bind failure owns no background work.
	listener, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return err
	}
	workerCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	schedules := replicaSchedules{db: store.DB(), orgs: orgs, directory: directory, report: (&orgsync.Reporter{DB: store.DB(), Dir: directory, Log: log}).Report, push: push, gcInterval: parse(c.GC.Interval), auditKeep: parse(c.Audit.Retention), log: log,
		gc: func(ctx context.Context, now time.Time, start bool) (bool, error) {
			if err := holds(ctx); err != nil {
				return false, err
			}
			if start {
				if err := storage.RunObjectMaintenance(ctx, store.DB(), stores, now); err != nil {
					return false, err
				}
			}
			if !c.GC.Enabled {
				return false, nil
			}
			_, more, err := storage.RunObjectGCSlice(ctx, store.DB(), stores, now, parse(c.GC.Retention), time.Now().Add(gcSlice))
			return more, err
		}, purge: func(ctx context.Context, org string, may func(context.Context) error) error {
			if err := holds(ctx); err != nil {
				return err
			}
			objects, err := stores(ctx, org)
			if err != nil {
				return err
			}
			return objects.Purge(ctx, may)
		},
		backup: func(ctx context.Context, now time.Time) error {
			if err := holds(ctx); err != nil {
				return err
			}
			return backupRun(ctx, store, now)
		},
	}
	go func() { defer close(done); runReplicaSchedules(workerCtx, schedules) }()
	ready.SetReady(true)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(listener) }()
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
	}
	drainErr := drainReplica(ready, stop, done, srv)
	// Shutdown's timeout does not close active connections. Abort them before closing the DB.
	if drainErr != nil {
		_ = srv.Close()
	}
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	return errors.Join(serveErr, drainErr)
}

// controlReader reads one store-identity control object: 43 bytes (base64 of 32), or an error.
func controlReader(client *shareds3.Client, control string) func(context.Context, string) ([]byte, error) {
	return func(ctx context.Context, name string) ([]byte, error) {
		body, meta, err := client.Get(ctx, control+name, "")
		if err != nil {
			return nil, err
		}
		defer body.Close()
		if meta.Size != 43 {
			return nil, fmt.Errorf("control/%s holds %d bytes, not 43", name, meta.Size)
		}
		return io.ReadAll(io.LimitReader(body, 44))
	}
}

// replicaBackup writes native, sealed PG archives through the archive principal
// (newReplicaBackupClient), never the serving one. It only creates archives and deletes none:
// retention belongs to the backup bucket (Daybreak DB-H5). It never invokes the single-mode
// capsule/SQLite service. Attempts, including failures, count toward cadence.
func replicaBackup(c config.Config, client *shareds3.Client, app string) (func(context.Context, *storage.Store, time.Time) error, string, error) {
	interval := parse(c.Backup.DepositInterval)
	if interval == 0 {
		return func(context.Context, *storage.Store, time.Time) error { return nil }, "off", nil
	}
	key, err := replicaBackupKey()
	if err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(key)
	if os.Getenv("KYNOTES_PG_BACKUP_PREFIX") != "" {
		return nil, "", errors.New("replicas: KYNOTES_PG_BACKUP_PREFIX is gone; archives go under <KYNOTES_BLOB_S3_PREFIX>/cells/<staff org cell>/platform/backups/")
	}
	if parse(c.GC.Retention) < time.Hour {
		return nil, "", errors.New("replicas: native backup requires at least one hour of blob retention")
	}
	return func(ctx context.Context, store *storage.Store, now time.Time) (runErr error) {
		// The shared attempt timestamp survives elected-owner changes.
		var last string
		if err := store.DB().QueryRowContext(ctx, `SELECT COALESCE(MAX(value),'') FROM server_settings WHERE key='pg_backup_last_attempt'`).Scan(&last); err != nil {
			return err
		}
		if at, err := time.Parse(time.RFC3339Nano, last); err == nil && now.Before(at.Add(interval)) {
			return nil
		}
		if _, err := store.DB().ExecContext(ctx, `INSERT INTO server_settings(key,value,updated_at) VALUES('pg_backup_last_attempt',?,'') ON CONFLICT(key) DO UPDATE SET value=excluded.value`, now.UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		defer func() {
			outcome, reason := "success", "native_archive_stored"
			if runErr != nil {
				outcome, reason = "failure", "native_archive_failed"
			}
			runErr = errors.Join(runErr, storage.RecordAuditOutcome(store.DB(), "", "platform.pg_backup", "", "", outcome, reason, "replica-scheduler"))
		}()
		// Archives sit under the install's recorded cell (the staff org's, immutable), like objects.
		tenancy, err := storage.TenancyOfContext(ctx, store.DB())
		if err != nil {
			return err
		}
		if !blobstore.ValidCell(tenancy.Region) || !blobstore.ValidAppPrefix(app) {
			return errors.New("replicas: native backup needs the recorded cell")
		}
		prefix := app + "/cells/" + tenancy.Region + "/platform/backups/"
		file, err := os.CreateTemp(c.DataDir, ".kynotes-pg-backup-")
		if err != nil {
			return err
		}
		defer os.Remove(file.Name())
		defer file.Close()
		if _, err = backup.BackupPostgres(ctx, store.DB(), key, file); err != nil {
			return err
		}
		size, err := file.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		if _, err = file.Seek(0, io.SeekStart); err != nil {
			return err
		}
		name := prefix + now.UTC().Format("20060102T150405.000000000") + ".kypg"
		_, err = client.PutIfAbsent(ctx, name, file, size)
		return err
	}, hex.EncodeToString(digest[:]), nil
}

func replicaBackupKey() ([]byte, error) {
	bad := errors.New("replicas: native backup requires KYNOTES_PG_BACKUP_KEY_FILE with 64 hex characters, or an off schedule")
	path := os.Getenv("KYNOTES_PG_BACKUP_KEY_FILE")
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, bad
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 67))
	if err != nil {
		return nil, bad
	}
	key, err := hex.DecodeString(string(bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))))
	if err != nil || len(key) != backup.BackupKeyBytes {
		return nil, bad
	}
	return key, nil
}
