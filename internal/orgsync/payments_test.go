package orgsync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/suitedir"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// paymentFeed is KyIdentity's org list over HTTP, so that the payment fields arrive the way they do in service.
type paymentFeed struct {
	orgs  []map[string]any
	reads int // of the whole list
}

func (f *paymentFeed) set(id string, revision int64, more map[string]any) {
	o := map[string]any{"id": id, "status": "active", "revision": revision, "home_region": "eu", "enabled": true, "quotas": map[string]any{}}
	for k, v := range more {
		o[k] = v
	}
	for i, old := range f.orgs {
		if old["id"] == id {
			f.orgs = append(f.orgs[:i:i], f.orgs[i+1:]...)
			break
		}
	}
	f.orgs = append(f.orgs, o)
}

func (f *paymentFeed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	if since == 0 {
		f.reads++
	}
	out := []map[string]any{}
	for _, o := range f.orgs {
		if o["revision"].(int64) > since {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b map[string]any) int { return int(a["revision"].(int64) - b["revision"].(int64)) })
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"orgs": out, "next": ""})
}

func paid(at int64) map[string]any {
	return map[string]any{"external_send": "ramp", "external_send_since": at}
}

func paymentPoller(t *testing.T) (*paymentFeed, *Poller, *storage.Store) {
	t.Helper()
	s := open(t)
	multiMode(t, s.DB())
	f := &paymentFeed{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	directory := Directory(suitedir.Client{Issuer: srv.URL, ClientID: "kynotes", ClientSecret: "s"})
	return f, New(s.DB(), directory.Orgs), s
}

func poll(t *testing.T, p *Poller) {
	t.Helper()
	if err := p.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func payments(t *testing.T, p *Poller) {
	t.Helper()
	if err := p.Payments(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func wantPaid(t *testing.T, s *storage.Store, when, org string, at int64) {
	t.Helper()
	var got int64
	if err := s.DB().QueryRow(`SELECT first_payment_at FROM orgs WHERE id=?`, org).Scan(&got); err != nil || got != at {
		t.Fatalf("%s: %s first paid at %d, want %d (%v)", when, org, got, at, err)
	}
}

// The first payment is KyIdentity's, taken once per org and never lost again. No state, "none", an unknown
// state and one without a date are no payment, and neither is one of the staff org.
func TestPollTakesTheFirstPayment(t *testing.T) {
	f, p, s := paymentPoller(t)
	old := time.Now().Add(-30 * 24 * time.Hour).Unix()
	f.set("org_a", 1, paid(old))
	f.set("org_b", 2, map[string]any{"external_send": "none"})
	f.set("org_c", 3, map[string]any{"external_send": "gift", "external_send_since": old})
	f.set("org_d", 4, map[string]any{"external_send": "plan"})
	f.set("org_staff", 5, paid(old))
	poll(t, p)
	wantPaid(t, s, "first poll", "org_a", old)
	for _, org := range []string{"org_b", "org_c", "org_d", "org_staff"} {
		wantPaid(t, s, "first poll", org, 0)
	}

	f.set("org_a", 6, map[string]any{"external_send": "none"})
	poll(t, p)
	wantPaid(t, s, "none after a payment", "org_a", old)
	f.set("org_a", 7, map[string]any{"external_send": "plan", "external_send_since": old + 5, "status": "suspended"})
	f.set("org_b", 8, map[string]any{"external_send": "plan", "external_send_since": time.Now().Add(1000 * time.Hour).Unix()})
	before := time.Now().Unix()
	poll(t, p)
	wantPaid(t, s, "a second date", "org_a", old)
	var b int64
	if err := s.DB().QueryRow(`SELECT first_payment_at FROM orgs WHERE id='org_b'`).Scan(&b); err != nil || b < before || b > time.Now().Unix() {
		t.Fatalf("a date still to come counts from when it was read: %d %v", b, err)
	}
}

// A payment that KyIdentity knew and this database did not take is found without a new revision: KyIdentity
// from before the field, a Notes server from before it, and an answer without a state. At most once an hour.
func TestPaymentsFindsWhatAPollCouldNotTake(t *testing.T) {
	f, p, s := paymentPoller(t)
	now := time.Now()
	p.now = func() time.Time { return now }
	old := now.Add(-30 * 24 * time.Hour).Unix()
	f.set("org_a", 1, nil) // KyIdentity from before the field
	f.set("org_b", 2, map[string]any{"external_send": "none"})
	poll(t, p)
	wantPaid(t, s, "no field", "org_a", 0)
	reads := f.reads
	payments(t, p)
	if f.reads != reads+1 {
		t.Fatalf("reads=%d, want one more than %d", f.reads, reads)
	}

	f.set("org_a", 1, paid(old)) // KyIdentity is updated: the same revision, now with the field
	payments(t, p)
	wantPaid(t, s, "inside the hour", "org_a", 0)
	now = now.Add(paymentsEvery)
	payments(t, p)
	wantPaid(t, s, "after the hour", "org_a", old)
	wantPaid(t, s, "after the hour", "org_b", 0)

	// Nothing is missing any more, an unpaid org included.
	reads, now = f.reads, now.Add(paymentsEvery)
	payments(t, p)
	if f.reads != reads {
		t.Fatal("read the whole list with nothing missing")
	}

	// A Notes server from before the columns takes the payment's revision in a rolling update.
	f.set("org_b", 3, paid(old))
	for _, q := range []string{`UPDATE orgs SET revision=3 WHERE id='org_b'`, `UPDATE server_settings SET value='3' WHERE key='` + cursorKey + `'`} {
		if _, err := s.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	poll(t, p)
	wantPaid(t, s, "taken by an older server", "org_b", 0)
	payments(t, p)
	wantPaid(t, s, "taken by an older server, then read again", "org_b", old)
}
