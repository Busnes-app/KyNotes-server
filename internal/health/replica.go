package health

import (
	"context"
	"database/sql"
	"sync"
	"time"
)

// checkTimeout bounds the ping and the late question together: a probe waits no longer for its slot.
// lateTimeout bounds the question alone. It is short: the answer adds a word to the 200 and must not
// hold the 200 back until a load balancer gives up.
const (
	checkTimeout = time.Second
	lateTimeout  = 250 * time.Millisecond
)

// silentAfter is how long the late question may go without any answer before that is late itself: an
// outage of the question must not keep the last word for ever.
const silentAfter = 5 * time.Minute

// DatabaseReady adds the replica pattern's one-second, cached ping to startup/drain readiness.
// The caller uses it only on PostgreSQL; single-tenant readiness remains byte-identical.
//
// late, when not nil, is asked with the same cache once this server has run for grace, the time a
// poll may take after a start. A question that fails or takes too long says nothing about the polls,
// so the last answer stays, for silentAfter.
func DatabaseReady(db *sql.DB, ready func() bool, late func(context.Context, *sql.DB) (bool, error), grace time.Duration) func() (ready, late bool) {
	var mu sync.Mutex
	var checked, silentSince time.Time
	var healthy, isLate bool
	started := time.Now()
	return func() (bool, bool) {
		if !ready() {
			return false, false
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(checked) >= time.Second {
			check, cancel := context.WithTimeout(context.Background(), checkTimeout)
			healthy = db.PingContext(check) == nil
			if healthy && late != nil && time.Since(started) >= grace {
				ctx, cancel := context.WithTimeout(check, lateTimeout)
				if answer, err := late(ctx, db); err == nil {
					isLate, silentSince = answer, time.Time{}
				} else if silentSince.IsZero() {
					silentSince = time.Now()
				} else if time.Since(silentSince) >= silentAfter {
					isLate = true
				}
				cancel()
			}
			cancel()
			checked = time.Now()
		}
		return ready() && healthy, isLate
	}
}
