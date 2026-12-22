//go:build kye2e

package e2e

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/app"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func TestMultiServeConnectionBudget(t *testing.T) {
	f := runtimeSetup(t)
	const maxOpen = "KYNOTES_DB_MAX_OPEN_CONNS"
	t.Setenv("KYNOTES_DB_MAX_IDLE_CONNS", "2")
	for _, invalid := range []string{"3", "4"} {
		t.Setenv(maxOpen, invalid)
		startup, stopStartup := context.WithTimeout(t.Context(), time.Second)
		err := app.Serve(startup, f.c, logging.New(io.Discard, "info", "json"), "runtime-test")
		stopStartup()
		if err == nil || !strings.Contains(err.Error(), maxOpen) {
			t.Fatalf("startup accepted impossible budget %s=%s: %v", maxOpen, invalid, err)
		}
	}
	if f.identityCalls.Load() != 0 {
		t.Fatal("invalid configuration reached object storage")
	}
	t.Setenv(maxOpen, "5")
	u, err := url.Parse(os.Getenv("KYNOTES_DB_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	appName := q.Get("search_path")
	q.Set("application_name", appName)
	u.RawQuery = q.Encode()
	t.Setenv("KYNOTES_DB_DSN", u.String())
	f.start(t)

	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	await := func(ready func() bool) {
		t.Helper()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for PostgreSQL activity")
			case <-tick.C:
			}
		}
	}
	await(func() bool { return f.polls.Load() > 0 })

	// Login debits an atomic row, so hold the loopback client's bucket, not just the writer gate.
	tx, err := f.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	key := storage.StateHash("http\x00login\x00127.0.0.1")
	if _, err := tx.ExecContext(ctx, `INSERT INTO replica_rates(key_hash,tat_us) VALUES(?,0) ON CONFLICT(key_hash) DO UPDATE SET tat_us=0`, key); err != nil {
		t.Fatal(err)
	}
	var peak int
	activity := func() int {
		t.Helper()
		var sessions, blocked int
		err := f.db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE wait_event IN ('transactionid','tuple'))
			FROM pg_stat_activity WHERE backend_type='client backend' AND application_name=?`, appName).Scan(&sessions, &blocked)
		if err != nil {
			t.Fatal(err)
		}
		peak = max(peak, sessions)
		if sessions > 5 {
			t.Fatalf("replica opened %d PostgreSQL sessions; budget is 5", sessions)
		}
		return blocked
	}

	client := &http.Client{Timeout: 5 * time.Second}
	base := "http://" + f.c.Server.Bind
	type result struct {
		status      int
		retry, body string
		elapsed     time.Duration
		err         error
	}
	login := func(path string, body io.Reader, results chan<- result) {
		start := time.Now()
		resp, err := client.Post(base+path, "application/json", body)
		if err != nil {
			results <- result{err: err}
			return
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		results <- result{resp.StatusCode, resp.Header.Get("Retry-After"), string(raw), time.Since(start), err}
	}
	admitted := make(chan result, 2)
	const loginPath = "/api/v1/auth/login-params"
	for range cap(admitted) {
		go login(loginPath, nil, admitted)
	}
	await(func() bool { return activity() >= cap(admitted) })

	burst := make(chan result, 8)
	for range cap(burst) {
		go login("/api/auth/login-params", nil, burst)
	}
	for _, path := range []string{"/livez", "/readyz", "/healthz"} {
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s became unavailable under API saturation: %d", path, resp.StatusCode)
		}
	}
	// Admission waits at most 2 s in total (httpapi databaseAdmissionWait); allow scheduling slack.
	const maxAdmissionAnswer = 2500 * time.Millisecond
	var refused int
	var longestWait time.Duration
	await(func() bool {
		activity()
		select {
		case got := <-burst:
			if got.err != nil || got.status != http.StatusServiceUnavailable || got.retry != "1" || !strings.Contains(got.body, `"code":"temporarily_unavailable"`) || got.elapsed > maxAdmissionAnswer {
				t.Fatalf("overload did not receive bounded, retryable 503: %+v", got)
			}
			longestWait = max(longestWait, got.elapsed)
			refused++
		default:
		}
		return refused == cap(burst)
	})
	if longestWait < 200*time.Millisecond || peak < 4 {
		t.Fatalf("did not exercise real queuing and the probe reserve: longest wait %v, peak sessions %d", longestWait, peak)
	}
	t.Logf("PostgreSQL peak: %d/5 sessions; refused %d requests; longest admission wait: %v", peak, refused, longestWait)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	for range cap(admitted) {
		if got := <-admitted; got.err != nil || got.status != http.StatusBadRequest || !strings.Contains(got.body, `"code":"invalid_request"`) {
			t.Fatalf("admitted request did not finish after lock release: %+v", got)
		}
	}
	login(loginPath, strings.NewReader(`{"username":"fixture"}`), admitted)
	if got := <-admitted; got.err != nil || got.status != http.StatusOK {
		t.Fatalf("admission did not recover: %+v", got)
	}
}
