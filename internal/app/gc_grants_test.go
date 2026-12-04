package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	shareds3 "github.com/Busnes-app/ky-primitives/s3"
	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// Exercise the real reporter, org_pool admission and object sweep together. An object listing
// outlasts a nearly expired grant; renewal must happen before the listing and keep writes open
// while GC is stuck, and the hard limit must return control to the scheduler.
func TestReplicaRenewsRealGrantDuringSlowObjectGC(t *testing.T) {
	db, _ := scheduleReplicas(t)
	if _, err := db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES('org_a','active','local')`); err != nil {
		t.Fatal(err)
	}
	var polls, gcs, backups, erasures atomic.Int32
	s := testSchedules(t, db, &polls, &gcs, &backups, &erasures)
	pool := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Reports []map[string]any }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var out []map[string]any
		for _, rep := range in.Reports {
			out = append(out, map[string]any{"org_id": rep["org_id"], "seq": rep["seq"], "result": "ok", "ceiling_bytes": int64(1 << 30), "ttl_seconds": 900, "pool_bytes": int64(1 << 30), "org_used_bytes": 0})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": out})
	}))
	defer pool.Close()
	s.report = (&orgsync.Reporter{DB: db, Dir: suitedir.Client{Issuer: pool.URL}}).Report
	var checked atomic.Int32
	objects := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond) // the old grant has expired, but GC is still inside listing
		if refused, err := storage.PoolRefuses(db, db, "org_a", "", 1); err != nil || refused {
			t.Errorf("growth refused during the sweep: refused=%v err=%v", refused, err)
		}
		checked.Add(1)
		<-r.Context().Done()
	}))
	defer objects.Close()
	client, err := shareds3.New(shareds3.Config{Endpoint: objects.URL, Bucket: "bucket", Region: "local", AccessKey: "test-access", SecretKey: "test-secret", HTTP: objects.Client()})
	if err != nil {
		t.Fatal(err)
	}
	st := storage.CellObjectStores(db, func(cell, org string) (*blobstore.Objects, error) {
		return blobstore.NewObjects(client, "kynotes", cell, org, t.TempDir(), 64)
	})
	defer func(old time.Duration) { gcSliceLimit = old }(gcSliceLimit)
	gcSliceLimit = 300 * time.Millisecond
	s.gc = func(ctx context.Context, now time.Time, _ bool) (bool, error) {
		_, more, err := storage.RunObjectGCSlice(ctx, db, st, now, time.Hour, now.Add(gcSlice))
		return more, err
	}
	if _, err := db.Exec(`INSERT INTO org_pool(org_id,ceiling_bytes,expires_at) VALUES('org_a',?,?)`, 1<<30, time.Now().Add(10*time.Millisecond).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	s.tick(t.Context(), time.Now())
	if checked.Load() == 0 {
		t.Fatal("the real sweep did not reach object storage")
	}
}
