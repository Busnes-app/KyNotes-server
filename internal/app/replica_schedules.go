package app

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/health"
	"github.com/Busnes-app/kynotes-server/internal/httpapi"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/webpush"
	"github.com/Busnes-app/kynotes-server/internal/worker"
)

// replicaSchedules is the elected application adapter. The gated replica startup binds
// object GC/purge and native sealed PostgreSQL archives; single mode keeps its own loops.
type replicaSchedules struct {
	db           *sql.DB
	orgs         *orgsync.Poller
	directory    suitedir.Client
	report       func(context.Context) error // orgsync.Reporter.Report
	push         *webpush.Sender
	gcInterval   time.Duration
	gc           func(ctx context.Context, now time.Time, start bool) (more bool, err error) // one slice of a pass
	purge        storage.PurgeObjects
	backup       func(context.Context, time.Time) error
	auditKeep    time.Duration // audit.retention; 0 keeps the records
	log          *logging.Logger
	minute, gcAt time.Time
	gcMore       bool
}

// gcSlice bounds the GC work one tick does, so a long pass never holds up grant renewal.
// gcSliceLimit cancels a slice whose single lock wait or listing outlasts it (grants renew 450 s
// before expiry).
const gcSlice = 2 * time.Second

var gcSliceLimit = time.Minute

func runReplicaSchedules(ctx context.Context, s replicaSchedules) {
	worker.Run(ctx, s.db, time.Second, s.tick)
}

func (s *replicaSchedules) tick(owned context.Context, now time.Time) {
	run := func(label string, job func() error) {
		if owned.Err() != nil {
			return
		}
		if err := job(); err != nil && owned.Err() == nil {
			s.log.Error("replica_schedule_failed", "reason_code", label)
		}
	}
	// Grant renewal first: no scheduled job may delay it (Run 15: a 25-minute GC pass expired
	// every org's grant). Byte growth/lower usage can need an immediate report, even between minute jobs.
	run("pool_report", func() error { return s.report(owned) })
	if !now.Before(s.minute) {
		s.minute = now.Add(time.Minute) // count attempts, including failures
		run("org_poll", func() error { return s.orgs.Poll(owned) })
		run("org_payments", func() error { return s.orgs.Payments(owned) })
		run("erased_poll", func() error { return httpapi.PollErased(owned, s.db, s.directory) })
		run("restore_replay", func() error { return httpapi.FinishRestoreReplay(owned, s.db, s.directory) })
		run("org_purge", func() error { return storage.PurgeDeletedOrgs(owned, s.db, s.purge) })
		run("erase_resume", func() error { return httpapi.ResumeErasures(owned, s.db) })
		run("member_erase", func() error { return storage.EraseMembers(owned, s.db) })
		run("shared_state", func() error { return storage.SweepSharedState(owned, s.db) })
		run("reminders", func() error { return s.push.Fire(owned, s.db, now) })
		run("backup", func() error { return s.backup(owned, now) })
		if s.auditKeep > 0 {
			run("audit_sweep", func() error { _, err := storage.SweepAudit(owned, s.db, now.Add(-s.auditKeep)); return err })
		}
	}
	// A pass runs one bounded slice per tick until done; the interval counts from its start.
	if start := !s.gcMore && !now.Before(s.gcAt); start || s.gcMore {
		if start {
			s.gcAt = now.Add(s.gcInterval)
		}
		s.gcMore = false
		run("gc", func() (err error) {
			slice, cancel := context.WithTimeout(owned, gcSliceLimit)
			defer cancel()
			s.gcMore, err = s.gc(slice, now, start)
			return err
		})
	}
}

const replicaProxyDrain = 5 * time.Second
const replicaRequestDrain = 5 * time.Second
const replicaWorkerDrain = 10 * time.Second

// drainReplica implements the replica pattern. stop cancels scheduled work and interrupts
// backups before the proxy convergence delay. Single mode does not use this entry point.
func drainReplica(ready *health.Checker, stop func(), done <-chan struct{}, server *http.Server) error {
	ready.SetReady(false)
	stop()
	timer := time.NewTimer(replicaProxyDrain)
	defer timer.Stop()
	<-timer.C
	ctx, cancel := context.WithTimeout(context.Background(), replicaRequestDrain)
	defer cancel()
	err := server.Shutdown(ctx)
	drain := time.NewTimer(replicaWorkerDrain)
	defer drain.Stop()
	select {
	case <-done:
		return err
	case <-drain.C:
		return errors.Join(err, errors.New("replicas: scheduled work did not drain"))
	}
}
