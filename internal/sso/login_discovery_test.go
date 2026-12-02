package sso

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginAuthorizationDiscovery(t *testing.T) {
	var requests atomic.Int32
	var broken atomic.Bool
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		issuer := "https://" + r.Host
		advertised := issuer
		if broken.Load() {
			advertised = "https://wrong.example"
		}
		_ = json.NewEncoder(w).Encode(DiscoveryDoc{
			Issuer: advertised, AuthorizationEndpoint: issuer + "/authorize",
			TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys",
		})
	}))
	defer idp.Close()
	original := http.DefaultTransport
	http.DefaultTransport = idp.Client().Transport
	defer func() { http.DefaultTransport = original }()

	settings := SSOSettings{IssuerURL: idp.URL}
	fixed := NewFixedStore(settings)
	get := func(store *Store) {
		t.Helper()
		if got, err := store.LoginAuthorizationEndpoint(t.Context(), idp.URL); got != idp.URL+"/authorize" || err != nil {
			t.Errorf("authorization endpoint: %q, %v", got, err)
		}
	}
	var starts sync.WaitGroup
	for range 8 {
		starts.Go(func() { get(fixed) })
	}
	starts.Wait()
	if got := requests.Load(); got != 1 {
		t.Fatalf("concurrent starts fetched discovery %d times, want 1", got)
	}

	broken.Store(true)
	fixed.startDiscoveryTill = time.Now().Add(-time.Second)
	if got, err := fixed.LoginAuthorizationEndpoint(t.Context(), idp.URL); got != "" || err == nil {
		t.Fatalf("expired discovery served %q with error %v", got, err)
	}
	broken.Store(false)
	get(fixed)
	if got := requests.Load(); got != 3 {
		t.Fatalf("failed discovery was not retried: %d fetches, want 3", got)
	}

	mutable := &Store{cached: settings}
	get(mutable)
	get(mutable)
	if got := requests.Load(); got != 5 {
		t.Fatalf("mutable single-mode store cached discovery: %d fetches, want 5", got)
	}
}
