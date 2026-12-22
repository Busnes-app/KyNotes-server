package storage

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"
)

// Reserve one connection each for election, scheduled work, and a database probe.
const postgresReservedConnections = 3

// Keep at least two request slots so one slow caller cannot hold every slot (audit F-2-03).
const minPostgresRequestSlots = 2

var ErrPostgresPoolConfig = errors.New("PostgreSQL pool configuration")

type postgresPool struct {
	maxOpen, maxIdle   int
	lifetime, idleTime time.Duration
	configured         bool
}

func postgresPoolFromEnv() (postgresPool, error) {
	// Idle connections default to the open limit, so a burst reuses its connections instead of
	// reconnecting for the next one; the lifetime still recycles them.
	p := postgresPool{maxOpen: runtime.NumCPU() + 4, maxIdle: -1, lifetime: 5 * time.Minute}
	for _, setting := range []struct {
		name     string
		dst      *int
		minValue int
	}{
		{"KYNOTES_DB_MAX_OPEN_CONNS", &p.maxOpen, postgresReservedConnections + minPostgresRequestSlots},
		{"KYNOTES_DB_MAX_IDLE_CONNS", &p.maxIdle, 0},
	} {
		if raw, set := os.LookupEnv(setting.name); set {
			n, err := strconv.Atoi(raw)
			if err != nil || n < setting.minValue {
				return p, fmt.Errorf("%w: %s must be an integer >= %d", ErrPostgresPoolConfig, setting.name, setting.minValue)
			}
			*setting.dst, p.configured = n, true
		}
	}
	if p.maxIdle < 0 {
		p.maxIdle = p.maxOpen
	}
	if p.maxIdle > p.maxOpen {
		return p, fmt.Errorf("%w: KYNOTES_DB_MAX_IDLE_CONNS cannot exceed KYNOTES_DB_MAX_OPEN_CONNS", ErrPostgresPoolConfig)
	}
	for _, setting := range []struct {
		name string
		dst  *time.Duration
	}{
		{"KYNOTES_DB_CONN_MAX_LIFETIME", &p.lifetime},
		{"KYNOTES_DB_CONN_MAX_IDLE_TIME", &p.idleTime},
	} {
		if raw, set := os.LookupEnv(setting.name); set {
			d, err := time.ParseDuration(raw)
			if err != nil || d < 0 {
				return p, fmt.Errorf("%w: %s must be a nonnegative duration (e.g. 5m or 0)", ErrPostgresPoolConfig, setting.name)
			}
			*setting.dst, p.configured = d, true
		}
	}
	return p, nil
}

// RequestSlots is zero when the legacy, unconfigured admission policy applies.
func (s *Store) RequestSlots() int { return s.requestSlots }
