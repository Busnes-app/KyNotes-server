package app

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/backup"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/health"
	"github.com/Busnes-app/kynotes-server/internal/httpapi"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
)

func Serve(ctx context.Context, c config.Config, log *logging.Logger, version string) error {
	if err := config.ValidateTenancy(); err != nil {
		return err
	}
	if err := config.Validate(c); err != nil {
		return err
	}
	if os.Getenv("KYNOTES_TENANCY") == "multi" {
		return serveReplica(ctx, c, log)
	}
	auth.SetCSRFKey(c.Secrets.PairingSecret)
	unlock, err := storage.LockDirectory(c.DataDir)
	if err != nil {
		return err
	}
	defer unlock()
	// A backup killed mid-collect (out of memory, SIGKILL) left a database copy behind.
	backup.SweepSnapshots(c.DataDir)

	store, err := storage.Open(filepath.Join(c.DataDir, "kynotes.sqlite"))
	if err != nil {
		return err
	}
	defer store.Close()
	ssoStore, err := sso.OpenStore(context.Background(), store.DB(), c.Secrets.ServerSaltKey)
	if err != nil {
		return fmt.Errorf("sso settings: %w", err)
	}
	if err := EnsureBootstrapAdmin(store.DB(), c); err != nil {
		return fmt.Errorf("bootstrap admin failed: %w", err)
	}
	WarnWithoutAdmin(store.DB(), log)
	token, err := httpapi.EnsureSetupToken(store.DB(), c.DataDir)
	if err != nil {
		return fmt.Errorf("secrets/setup.token: %w", err)
	}
	if token != "" {
		log.Warn("setup_token: no account exists yet; open the web setup and enter the setup token from secrets/setup.token in the data directory", "event", "setup_token")
	}
	blobs, err := blobstore.New(c.DataDir)
	if err != nil {
		return err
	}
	backups := backup.New(c, store, version)
	defer backups.Close()
	workerCtx, stopWorker := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() { defer close(workerDone); runBackupLoop(workerCtx, backups, log) }()
	defer func() { stopWorker(); <-workerDone }()
	adminLn, err := listenAdminSocket(c.DataDir)
	if err != nil {
		return err
	}
	setup := httpapi.SetupHandler(httpapi.SetupDeps{DB: store.DB(), Config: c, SSO: ssoStore, Backups: backups, Version: version, Log: log})
	admin := &http.Server{Handler: setup, ReadHeaderTimeout: parse(c.Server.ReadHeaderTimeout)}
	go func() {
		if err := admin.Serve(adminLn); !errors.Is(err, http.ErrServerClosed) {
			log.Error("admin_socket_failed", "reason_code", "serve_error")
		}
	}()
	// Runs before the backup and store defers: SQLite must outlive a running apply.
	defer func() {
		sh, cancel := context.WithTimeout(context.Background(), parse(c.Server.ShutdownGrace))
		defer cancel()
		_ = admin.Shutdown(sh)
		// Stop has cancelled the apply's claim or deposit; this waits for it to record the outcome.
		backups.Stop()
		drain, cancelDrain := context.WithTimeout(context.Background(), backupDrain)
		defer cancelDrain()
		if !setup.Drain(drain) {
			log.Error("apply_setup_drain_cut_off", "reason_code", "timeout")
		}
		_ = os.Remove(AdminSocketPath(c.DataDir))
	}()
	if c.Backup.AllowPrivateRecovery {
		log.Info("backup_private_recovery_enabled", "outcome", "enabled")
	}
	gcCtx, stopGC := context.WithCancel(ctx)
	gcDone := make(chan struct{})
	go func() { defer close(gcDone); runGC(gcCtx, store.DB(), blobs, c, log) }()
	// A GC pass cannot be cancelled; give it the shutdown grace before SQLite closes.
	defer func() {
		stopGC()
		select {
		case <-gcDone:
		case <-time.After(parse(c.Server.ShutdownGrace)):
			log.Error("gc_drain_cut_off", "reason_code", "timeout")
		}
	}()
	vapid, err := webpush.LoadKey(c.DataDir)
	if err != nil {
		return fmt.Errorf("secrets/vapid.key: %w", err)
	}
	push, err := webpush.New(vapid)
	if err != nil {
		return err
	}
	pushCtx, stopPush := context.WithCancel(ctx)
	pushDone := make(chan struct{})
	go func() { defer close(pushDone); runReminderPush(pushCtx, store.DB(), push, log) }()
	// Cancelling aborts in-flight pushes (unsent reminders stay for the next start); SQLite outlives the pass.
	defer func() {
		stopPush()
		select {
		case <-pushDone:
		case <-time.After(parse(c.Server.ShutdownGrace)):
			log.Error("reminder_push_drain_cut_off", "reason_code", "timeout")
		}
	}()
	h := &health.Checker{}
	h.SetReady(true)
	srv := &http.Server{Addr: c.Server.Bind, Handler: httpapi.NewRouter(log, c.Server.MaxRequestBytes, h.IsReady, store.DB(), blobs, c, backups, ssoStore, push), ReadHeaderTimeout: parse(c.Server.ReadHeaderTimeout), ReadTimeout: parse(c.Server.ReadTimeout), WriteTimeout: parse(c.Server.WriteTimeout), IdleTimeout: parse(c.Server.IdleTimeout)}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		h.SetReady(false)
		// Before the HTTP drain, so an interrupted deposit request answers inside it.
		backups.Stop()
		sh, cancel := context.WithTimeout(context.Background(), parse(c.Server.ShutdownGrace))
		defer cancel()
		return srv.Shutdown(sh)
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// backupDrain bounds the wait for an interrupted admin-socket operation to record its outcome.
// backup.Service.Stop has already cancelled its snapshot, upload or claim; what may still run
// is the sealing and local copy of one capsule already collected.
const backupDrain = 10 * time.Second

var gcPass = storage.RunGC

func runGC(ctx context.Context, db *sql.DB, blobs blobstore.Backend, c config.Config, log *logging.Logger) {
	ticker := time.NewTicker(parse(c.GC.Interval))
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			_, _ = gcPass(db, blobs, now, time.Duration(parse(c.GC.Retention)), c.GC.Enabled)
			keep := parse(c.Audit.Retention)
			for more := keep > 0; more && ctx.Err() == nil; {
				var err error
				if more, err = storage.SweepAudit(ctx, db, now.Add(-keep)); err != nil && ctx.Err() == nil {
					log.Error("audit_sweep_failed", "reason_code", "sweep_error")
				}
			}
		}
	}
}

// runReminderPush fires due reminders once a minute.
func runReminderPush(ctx context.Context, db *sql.DB, push *webpush.Sender, log *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			if err := push.Fire(ctx, db, now); err != nil && ctx.Err() == nil {
				log.Error("reminder_push_failed", "reason_code", "fire_error")
			}
		}
	}
}

func parse(s string) time.Duration { d, _ := time.ParseDuration(s); return d }

func runBackupLoop(ctx context.Context, service *backup.Service, log *logging.Logger) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		due, err := service.Due(time.Now())
		if err != nil {
			log.Error("backup_schedule_failed", "reason_code", backup.ErrorCode(err))
		}
		if due {
			operation, cancel := context.WithTimeout(context.WithoutCancel(ctx), backup.OperationTimeout)
			_, err := service.Run(operation, "system", "scheduler")
			cancel()
			if err != nil {
				log.Error("backup_run_failed", "reason_code", backup.ErrorCode(err))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
