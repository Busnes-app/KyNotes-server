package health

import (
	"context"
	"database/sql"
	"sync"
	"time"
)

// lateTimeout bounds the late question after the ping. It is short: the answer adds a word to the
// 200 and must not hold the 200 back until a load balancer gives up.
const lateTimeout = 250 * time.Millisecond

// DatabaseReady adds the replica pattern's one-second, cached ping to startup/drain readiness.
// The caller uses it only on PostgreSQL; single-tenant readiness remains byte-identical.
//
// late, when not nil, is asked with the same cache once this server has run for grace, the time a
// poll may take after a start. Only its own answer changes the word: a question that fails or takes
// too long says nothing about the polls, so the last answer stays.
func DatabaseReady(db *sql.DB, ready func() bool, late func(context.Context, *sql.DB) (bool, error), grace time.Duration) func() (ready, late bool) {
	var mu sync.Mutex
	var checked time.Time
	var healthy, isLate bool
	started := time.Now()
	return func() (bool, bool) {
		if !ready() {
			return false, false
		}
		mu.Lock()
		defer mu.Unlock()
		if time.Since(checked) >= time.Second {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			healthy = db.PingContext(ctx) == nil
			cancel()
			if healthy && late != nil && time.Since(started) >= grace {
				ctx, cancel := context.WithTimeout(context.Background(), lateTimeout)
				if answer, err := late(ctx, db); err == nil {
					isLate = answer
				}
				cancel()
			}
			checked = time.Now()
		}
		return ready() && healthy, isLate
	}
}
