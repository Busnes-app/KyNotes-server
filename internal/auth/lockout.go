package auth

import (
	"context"
	"database/sql"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"sync"
	"time"
)

type lockEntry struct {
	Failures    int
	LockedUntil time.Time
}
type Lockout struct {
	db         *sql.DB
	device     storage.DeviceCount // of ForDevice
	namespace  string
	generation string
	err        error
	fallback   *Lockout
	mu         sync.Mutex
	items      map[string]lockEntry
	max, limit int
	cooldown   time.Duration
}

func NewLockout(limit int, cooldown time.Duration, max int) *Lockout {
	return &Lockout{items: make(map[string]lockEntry), limit: limit, cooldown: cooldown, max: max}
}

// Err is why the last Try, Reserve or Attempt of a lockout from For refused when the database could not
// answer: nothing was counted that the caller knows of, and it answers unavailable, not locked. Nil otherwise.
func (l *Lockout) Err() error { return l.err }

func (l *Lockout) Try(key string, now time.Time) bool {
	if l.fallback != nil {
		shared, err := l.shared()
		if err != nil {
			l.err = err
			return false
		}
		if shared {
			return l.reserveShared(key)
		}
		return l.fallback.Try(key, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.items[key]
	if now.Before(e.LockedUntil) {
		return false
	}
	if e.LockedUntil.IsZero() && e.Failures >= l.limit {
		e.LockedUntil = now.Add(l.cooldown)
		l.items[key] = e
		return false
	}
	if e.Failures >= l.limit {
		delete(l.items, key)
		return true
	}
	return l.room(key, now)
}

// One org's devices have deviceLocksPerOrg places in the shared table, one device deviceLocksPerDevice.
const deviceLocksPerOrg, deviceLocksPerDevice = 2000, 50

// ForDevice is For the secret of one device sent from one address, with the key Attempt and Locked take.
func (l *Lockout) ForDevice(db *sql.DB, org, device, address string) (bound *Lockout, key string) {
	bound = l.For(db, "")
	bound.device = storage.DeviceCount{Org: org, Device: device, Address: address, PerOrg: deviceLocksPerOrg, PerDevice: deviceLocksPerDevice}
	return bound, device + "\x00" + address
}

// Attempt judges, in one step, an attempt whose secret the caller has already compared: true when it is
// right and key isn't locked. A wrong one is counted, a right one clears the count. Attempts at the same
// moment take their turn, so together they get no more guesses than the limit (storage.CountAttempt).
func (l *Lockout) Attempt(key string, right bool, now time.Time) bool {
	if l.fallback != nil {
		shared, err := l.shared()
		if err == nil && shared {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var ok bool
			ok, err = storage.CountAttempt(ctx, l.db, l.device, l.limit, l.cooldown, right)
			l.err = err
			return err == nil && ok
		}
		if err != nil {
			l.err = err
			return false
		}
		return l.fallback.Attempt(key, right, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.items[key]
	if now.Before(e.LockedUntil) {
		return false
	}
	if right {
		delete(l.items, key)
		return true
	}
	if !e.LockedUntil.IsZero() { // that lock is over
		e = lockEntry{}
	}
	if !l.room(key, now) {
		return false
	}
	if e.Failures++; e.Failures >= l.limit {
		e.LockedUntil = now.Add(l.cooldown)
	}
	l.items[key] = e
	return false
}
func (l *Lockout) Fail(key string, now time.Time) {
	if l.fallback != nil {
		shared, err := l.shared()
		if err != nil || shared {
			return
		} // Try already reserved on PostgreSQL.
		l.fallback.Fail(key, now)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.room(key, now) {
		return
	}
	e := l.items[key]
	e.Failures++
	if e.Failures >= l.limit {
		e.LockedUntil = now.Add(l.cooldown)
	}
	l.items[key] = e
}

// Reserve is Try and Fail in one step: it counts this attempt as a failure before the caller
// verifies anything, so concurrent guesses cannot all pass a check none of them has recorded
// yet. The caller hands the reservation back with Success (verified) or Release (the attempt
// never reached a verdict, such as an internal error).
func (l *Lockout) Reserve(key string, now time.Time) bool {
	if l.fallback != nil {
		shared, err := l.shared()
		if err != nil {
			l.err = err
			return false
		}
		if shared {
			return l.reserveShared(key)
		}
		return l.fallback.Reserve(key, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.items[key]
	if now.Before(e.LockedUntil) {
		return false
	}
	if e.LockedUntil.IsZero() && e.Failures >= l.limit {
		e.LockedUntil = now.Add(l.cooldown)
		l.items[key] = e
		return false
	}
	if e.Failures >= l.limit {
		delete(l.items, key)
		e = lockEntry{}
	}
	if !l.room(key, now) {
		return false
	}
	e.Failures++
	if e.Failures >= l.limit {
		e.LockedUntil = now.Add(l.cooldown)
	}
	l.items[key] = e
	return true
}

// Release hands back one Reserve that reached no verdict, lifting the lock it may have set.
func (l *Lockout) Release(key string) {
	if l.fallback != nil {
		shared, err := l.shared()
		if err != nil {
			return
		}
		if shared {
			l.releaseShared(key, false)
		} else {
			l.fallback.Release(key)
		}
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.items[key]
	if !ok {
		return
	}
	if e.Failures--; e.Failures <= 0 {
		delete(l.items, key)
		return
	}
	if e.Failures < l.limit {
		e.LockedUntil = time.Time{}
	}
	l.items[key] = e
}

func (l *Lockout) Success(key string) {
	if l.fallback != nil {
		shared, err := l.shared()
		if err != nil {
			return
		}
		if shared {
			l.releaseShared(key, true)
		} else {
			l.fallback.Success(key)
		}
		return
	}
	l.mu.Lock()
	delete(l.items, key)
	l.mu.Unlock()
}

// room reports whether key fits. A full table first drops every entry that is not a live lock;
// live locks are never evicted (that would be a bypass), so only a table of live locks sheds the key.
func (l *Lockout) room(key string, now time.Time) bool {
	if _, ok := l.items[key]; ok || len(l.items) < l.max {
		return true
	}
	for k, e := range l.items {
		if !now.Before(e.LockedUntil) {
			delete(l.items, k)
		}
	}
	return len(l.items) < l.max
}

// For binds one request to an existing lockout to the shared database while retaining its single-mode state.
func (l *Lockout) For(db *sql.DB, namespace string) *Lockout {
	return &Lockout{db: db, namespace: namespace, fallback: l, limit: l.limit, max: l.max, cooldown: l.cooldown}
}
func (l *Lockout) shared() (bool, error) { return storage.SharedMode(l.db) }
func (l *Lockout) reserveShared(key string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	generation, ok, err := storage.ReserveLockout(ctx, l.db, l.namespace, key, l.limit, l.max, l.cooldown)
	l.generation, l.err = generation, err
	return err == nil && ok
}
func (l *Lockout) releaseShared(key string, success bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// A failed release leaves the strike in place; it can never grant another attempt.
	_ = storage.ReleaseLockout(ctx, l.db, l.namespace, key, l.generation, l.limit, success)
}

// Locked reports whether key is currently locked out without reserving a failure.
func (l *Lockout) Locked(key string, now time.Time) bool {
	if l.fallback != nil {
		shared, err := l.shared()
		if err != nil {
			return true
		}
		if shared {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			locked, err := storage.DeviceLocked(ctx, l.db, l.device)
			return err != nil || locked
		}
		return l.fallback.Locked(key, now)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.items[key]
	return now.Before(e.LockedUntil) || (e.LockedUntil.IsZero() && e.Failures >= l.limit)
}

// ReleasePending refunds Try only on PostgreSQL, where Try reserves before verification.
// The memory implementation's Try did not spend an attempt.
func (l *Lockout) ReleasePending(key string) {
	if l.generation != "" {
		l.releaseShared(key, false)
	}
}
