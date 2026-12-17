package storage

import (
	"context"
	"errors"
	"net"
	"time"
)

// postgresDialWait bounds how long a start waits for the network to admit its first
// PostgreSQL connection. A new pod's first connections can be refused until the cell's
// NetworkPolicy controller admits its address (kube-router rejects unmatched traffic with
// ICMP port unreachable, which reads as "connection refused"); its next sync lets them through.
const postgresDialWait = 30 * time.Second

// pingUntilReachable retries ping while it fails to reach the server at all, for up to wait.
// Any other error, such as a refused login, and the last dial error after wait, return at once.
func pingUntilReachable(ctx context.Context, ping func(context.Context) error, wait, step time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := ping(ctx)
		var dial *net.OpError
		if err == nil || !errors.As(err, &dial) || dial.Op != "dial" || time.Now().Add(step).After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(step):
		}
	}
}
