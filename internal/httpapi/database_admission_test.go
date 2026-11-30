package httpapi

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestDatabaseAdmissionQueuesAndBoundsWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newDatabaseAdmission(1)
		if !a.admit(t.Context()) {
			t.Fatal("free slot refused")
		}
		waiting := make(chan bool, 1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { waiting <- a.admit(ctx) }()
		synctest.Wait()
		start := time.Now()
		if a.admit(t.Context()) || time.Since(start) != 0 {
			t.Fatal("full queue did not reject immediately")
		}
		cancel()
		if <-waiting {
			t.Fatal("cancelled waiter was admitted")
		}
		if a.admit(t.Context()) || time.Since(start) != databaseAdmissionWait {
			t.Fatal("queue without a free slot did not time out")
		}
		go func() { waiting <- a.admit(t.Context()) }()
		synctest.Wait()
		<-a.active
		if !<-waiting {
			t.Fatal("queued request did not take the released slot")
		}
		<-a.active
	})
}
