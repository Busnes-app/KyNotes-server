package httpapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/sso"
)

// A real TLS issuer signs the ID token; no security path accepts fixture signatures.
func TestOIDCVerifiedLogin(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "forged", "unsigned", "issuer", "audience", "expired", "nonce", "missing_nonce", "kid", "collision", "disabled", "provision_off", "discovery_issuer", "changed_settings", "token_error", "callback_discovery"} {
		t.Run(mode, func(t *testing.T) {
			db, cfg := setupTestDB(t)
			settings := sso.NewStore(db, testSSOKey)
			var server *httptest.Server
			nonce := ""
			failDiscovery := false
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					if failDiscovery {
						http.Error(w, "remote-detail-discovery", http.StatusInternalServerError)
						return
					}
					issuer := server.URL
					if mode == "discovery_issuer" {
						issuer += "/wrong"
					}
					_ = json.NewEncoder(w).Encode(sso.DiscoveryDoc{Issuer: issuer, AuthorizationEndpoint: server.URL + "/authorize", TokenEndpoint: server.URL + "/token", JWKSURI: server.URL + "/keys"})
				case "/keys":
					_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "one", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
				case "/token":
					if mode == "token_error" {
						http.Error(w, "remote-detail-token", http.StatusInternalServerError)
						return
					}
					claims := map[string]any{"iss": server.URL, "aud": "kynotes", "sub": "subject-bob", "preferred_username": "bob", "role": "user", "nonce": nonce, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()}
					header := map[string]any{"alg": "RS256", "kid": "one"}
					switch mode {
					case "issuer":
						claims["iss"] = "https://wrong.example"
					case "audience":
						claims["aud"] = "another-client"
					case "expired":
						claims["exp"] = time.Now().Add(-time.Hour).Unix()
					case "nonce":
						claims["nonce"] = "wrong"
					case "missing_nonce":
						delete(claims, "nonce")
					case "kid":
						header["kid"] = "unknown"
					case "unsigned":
						header["alg"] = "none"
					}
					h, _ := json.Marshal(header)
					b, _ := json.Marshal(claims)
					input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
					digest := sha256.Sum256([]byte(input))
					sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
					if err != nil {
						t.Error(err)
						return
					}
					if mode == "forged" {
						sig[0] ^= 1
					}
					_ = json.NewEncoder(w).Encode(sso.TokenResponse{IDToken: input + "." + base64.RawURLEncoding.EncodeToString(sig)})
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			old := http.DefaultTransport
			http.DefaultTransport = server.Client().Transport
			defer func() { http.DefaultTransport = old }()
			config := sso.SSOSettings{Enabled: true, IssuerURL: server.URL, ClientID: "kynotes", AutoProvision: mode != "provision_off"}
			if err := settings.Save(config); err != nil {
				t.Fatal(err)
			}
			if mode == "collision" || mode == "disabled" {
				id, _ := createAdminUser(t, db)
				if _, err := db.Exec(`UPDATE users SET username='bob' WHERE id=?`, id); err != nil {
					t.Fatal(err)
				}
				if mode == "disabled" {
					if _, err := db.Exec(`UPDATE users SET sso_subject='subject-bob',status='disabled' WHERE id=?`, id); err != nil {
						t.Fatal(err)
					}
				}
			}
			mux := http.NewServeMux()
			SSORoutes(mux, db, cfg, settings)
			aliases := []string{"/api/v1/auth/oidc", "/api/auth/oidc", "/auth/oidc"}
			for _, alias := range aliases {
				login := httptest.NewRecorder()
				mux.ServeHTTP(login, httptest.NewRequest("GET", alias+"/login", nil))
				if mode == "discovery_issuer" {
					if login.Code != 502 {
						t.Fatalf("discovery mismatch: %d", login.Code)
					}
					continue
				}
				if login.Code != 302 {
					t.Fatalf("login: %d %s", login.Code, login.Body.String())
				}
				dest, err := url.Parse(login.Header().Get("Location"))
				if err != nil {
					t.Fatal(err)
				}
				nonce = dest.Query().Get("nonce")
				state := dest.Query().Get("state")
				if nonce == "" || nonce == state {
					t.Fatal("missing independent nonce")
				}
				failDiscovery = mode == "callback_discovery"
				if mode == "changed_settings" {
					config.ClientID = "changed"
					if err := settings.Save(config); err != nil {
						t.Fatal(err)
					}
				}
				req := httptest.NewRequest("GET", alias+"/callback?code=code&state="+url.QueryEscape(state), nil)
				for _, cookie := range login.Result().Cookies() {
					req.AddCookie(cookie)
				}
				result := httptest.NewRecorder()
				mux.ServeHTTP(result, req)
				if mode == "valid" {
					if result.Code != 302 {
						t.Fatalf("callback: %d %s", result.Code, result.Body.String())
					}
					found := false
					for _, cookie := range result.Result().Cookies() {
						if cookie.Name == "kynotes_session" {
							found = true
						}
					}
					if !found {
						t.Fatal("no session")
					}
				} else {
					if result.Code < 400 {
						t.Fatalf("invalid login accepted: %d", result.Code)
					}
					// Provider failures answer a fixed message: no remote body, host or transport detail.
					if want := map[string]string{"token_error": "identity provider refused the sign-in", "callback_discovery": "identity provider unreachable"}[mode]; want != "" {
						var e ErrorBody
						if result.Code != http.StatusBadGateway || json.Unmarshal(result.Body.Bytes(), &e) != nil || e.Error.Message != want || strings.Contains(result.Body.String(), "remote-detail") || strings.Contains(result.Body.String(), strings.TrimPrefix(server.URL, "https://")) {
							t.Fatalf("%s: %d %s", mode, result.Code, result.Body.String())
						}
					}
					for _, cookie := range result.Result().Cookies() {
						if cookie.Name == "kynotes_session" {
							t.Fatal("invalid login minted session")
						}
					}
				}
				failDiscovery = false
				again := httptest.NewRecorder()
				mux.ServeHTTP(again, req)
				if again.Code != 400 {
					t.Fatalf("consumed callback accepted: %d", again.Code)
				}
				if mode == "changed_settings" {
					config.ClientID = "kynotes"
					if err := settings.Save(config); err != nil {
						t.Fatal(err)
					}
				}
			}
			var sessions int
			if err := db.QueryRow(`SELECT count(*) FROM sessions`).Scan(&sessions); err != nil {
				t.Fatal(err)
			}
			if mode != "valid" && sessions != 0 {
				t.Fatal("invalid flow left session")
			}
		})
	}
}

func TestSSOTransactionExpiryAndCapacity(t *testing.T) {
	pending := newSSOTransactions(nil, config.Defaults())
	pending.perClient = 3
	if err := pending.add("expired", "192.0.2.1", ssoTransaction{Expires: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := pending.take("expired"); ok {
		t.Fatal("expired transaction")
	}
	// One address past its share is refused; nobody's pending sign-in is evicted.
	soon := time.Now().Add(time.Minute)
	for _, state := range []string{"office-1", "office-2", "office-3"} {
		if err := pending.add(state, "203.0.113.9", ssoTransaction{Expires: soon}); err != nil {
			t.Fatal(err)
		}
	}
	if err := pending.add("office-4", "203.0.113.9", ssoTransaction{Expires: soon}); !errors.Is(err, errSSOAddressBusy) {
		t.Fatalf("over-share address admitted: %v", err)
	}
	if _, ok, _ := pending.take("office-1"); !ok {
		t.Fatal("in-flight sign-in lost")
	}
	if err := pending.add("office-4", "203.0.113.9", ssoTransaction{Expires: soon}); err != nil {
		t.Fatalf("a finished sign-in did not free its address's share: %v", err)
	}
	if _, ok, _ := pending.take("office-4"); !ok {
		t.Fatal("consumed transaction missing")
	}
	if _, ok, _ := pending.take("office-4"); ok {
		t.Fatal("consumed transaction reused")
	}
	if len(pending.counts) != 1 || pending.counts[pending.hasher.HashBucket("203.0.113.9")] != 2 {
		t.Fatalf("per-address counts %v", pending.counts)
	}
}

// A distributed flood (many addresses, a few starts each) fills the replica: new starts are
// refused with errSSOPendingFull and the office's in-flight sign-ins all still complete.
func TestSSOPendingFullRefusesAndKeepsInFlight(t *testing.T) {
	pending := newSSOTransactions(nil, config.Defaults())
	soon := time.Now().Add(time.Minute)
	for i := 0; i < 200; i++ {
		if err := pending.add("office-"+strconv.Itoa(i), "203.0.113.9", ssoTransaction{Expires: soon}); err != nil {
			t.Fatalf("office user %d: %v", i, err)
		}
	}
	for i := 0; len(pending.pending) < ssoPendingMax; i++ {
		addr := fmt.Sprintf("10.%d.%d.%d", i/(256*256)%256, i/256%256, i%256)
		if err := pending.add("flood-"+strconv.Itoa(i), addr, ssoTransaction{Expires: soon}); err != nil {
			t.Fatalf("flood start %d: %v", i, err)
		}
	}
	if err := pending.add("late", "198.51.100.200", ssoTransaction{Expires: soon}); !errors.Is(err, errSSOPendingFull) {
		t.Fatalf("a start past the replica's cap: %v, want errSSOPendingFull", err)
	}
	for i := 0; i < 200; i++ {
		if _, ok, _ := pending.take("office-" + strconv.Itoa(i)); !ok {
			t.Fatalf("office sign-in %d was evicted by the flood", i)
		}
	}
	if err := pending.add("late", "198.51.100.200", ssoTransaction{Expires: soon}); err != nil {
		t.Fatalf("finished sign-ins did not free room: %v", err)
	}
}

// The pending payload never carries the client's address or a hash of it.
func TestSSOPendingPayloadHoldsNoAddress(t *testing.T) {
	raw, err := json.Marshal(ssoTransaction{Expires: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		t.Fatal(err)
	}
	for field := range top {
		if lower := strings.ToLower(field); lower == "client" || strings.Contains(lower, "ip") || strings.Contains(lower, "addr") {
			t.Fatalf("pending payload has an address field %q: %s", field, raw)
		}
	}
}

func TestSSOLoginSurvivesPendingFlood(t *testing.T) {
	db, cfg := setupTestDB(t)
	store := sso.NewStore(db, testSSOKey)
	var issuer *httptest.Server
	issuer = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(sso.DiscoveryDoc{Issuer: issuer.URL, AuthorizationEndpoint: issuer.URL + "/authorize", TokenEndpoint: issuer.URL + "/token", JWKSURI: issuer.URL + "/keys"})
	}))
	defer issuer.Close()
	original := http.DefaultTransport
	http.DefaultTransport = issuer.Client().Transport
	defer func() { http.DefaultTransport = original }()
	if err := store.Save(sso.SSOSettings{Enabled: true, IssuerURL: issuer.URL, ClientID: "fixture"}); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	SSORoutes(mux, db, cfg, store)
	aliases := []string{"/api/v1/auth/oidc/login", "/api/auth/oidc/login", "/auth/oidc/login"}
	call := func(h http.Handler, path, ip string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = ip + ":1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for i := 0; i < ssoPendingPerClient(cfg); i++ {
		if got := call(mux, aliases[i%len(aliases)], "192.0.2.1"); got.Code != 302 {
			t.Fatalf("start %d from one address: %d", i, got.Code)
		}
	}
	if got := call(mux, aliases[0], "192.0.2.1"); got.Code != 429 || got.Header().Get("Retry-After") == "" {
		t.Fatalf("a start past the address's pending share: %d", got.Code)
	}
	fresh := call(mux, aliases[0], "192.0.2.2")
	if fresh.Code != 302 || len(fresh.Result().Cookies()) == 0 {
		t.Fatalf("flood denied new client: %d", fresh.Code)
	}
	cfg.RateLimit.SSOStartPerMinute = 2
	limited := rateLimitMiddleware(cfg, db, mux)
	for i, path := range aliases {
		got := call(limited, path, "192.0.2.3")
		want := 302
		if i == 2 {
			want = 429
		}
		if got.Code != want {
			t.Fatalf("alias rate limit: %s got %d want %d", path, got.Code, want)
		}
	}
	if got := call(limited, aliases[2], "192.0.2.4"); got.Code != 302 {
		t.Fatal("one client limited another", got.Code)
	}
	cfg.Server.BehindProxy = true
	cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}
	proxied := rateLimitMiddleware(cfg, db, mux)
	for i, ip := range []string{"192.0.2.3", "192.0.2.3", "192.0.2.3", "192.0.2.4"} {
		r := httptest.NewRequest("GET", aliases[i%len(aliases)], nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Forwarded-For", ip)
		w := httptest.NewRecorder()
		proxied.ServeHTTP(w, r)
		want := 302
		if i == 2 {
			want = 429
		}
		if w.Code != want {
			t.Fatalf("trusted proxy client %s: got %d want %d", ip, w.Code, want)
		}
	}

}
