//go:build kye2e

package e2e

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/ky-primitives/syncauth"
	"github.com/Busnes-app/ky-primitives/xwing"
)

const (
	browserIssuer  = "https://id.runtime.test"
	keyringVersion = "0b0ad7a4-3c41-4f0e-9a39-0d2a9d4d6f01"
)

// browserOrgs are the customer organizations of the people the browsers sign in as. A subject is
// "<name>.<org>".
var browserOrgs = []string{"org_a", "org_b", "org_c", "org_d"}

// browserIdentity is KyIdentity as KyNotes and a browser see it: sign-in with the key handoff, the
// confirmation of one action, the organizations and their storage. It asks nobody for a password.
type browserIdentity struct {
	t       *testing.T
	key     *rsa.PrivateKey
	mu      sync.Mutex
	claims  map[string]map[string]any // by code, each spent once
	server  string                    // KyNotes, for the events KyIdentity sends it
	client  string                    // KyNotes' client ID, from the last sign-in
	stopped []map[string]any          // the listing of each organization whose people sign in only to export
	remade  map[string]bool           // by subject: KyIdentity lost this person's subkey and made another
	resumed map[string]int            // the revision of each organization that was stopped and is active again
	changes int
}

// remake gives the person in the "as" parameter another subkey, as after a restore of KyIdentity to a time before
// it had theirs; with "back" the first one again.
func (b *browserIdentity) remake(_ http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remade[r.URL.Query().Get("as")] = !r.URL.Query().Has("back")
}

// stop pauses the plan of the organization in the "org" parameter, or schedules its deletion.
func (b *browserIdentity) stop(status string) http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.stopped = append(b.stopped, map[string]any{"id": r.URL.Query().Get("org"), "status": status, "revision": b.revision(), "home_region": "test-region", "enabled": true, "export": true, "quotas": map[string]any{}})
	}
}

// revision is the next one of the list of organizations. b.mu is held.
func (b *browserIdentity) revision() int {
	b.changes++
	return len(browserOrgs) + 1 + b.changes
}

// resume makes the organization in the "org" parameter active again, as a paid plan does.
func (b *browserIdentity) resume(_ http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	org := r.URL.Query().Get("org")
	b.stopped = slices.DeleteFunc(b.stopped, func(o map[string]any) bool { return o["id"] == org })
	b.resumed[org] = b.revision()
}

// exporting: org is stopped. b.mu is held.
func (b *browserIdentity) exporting(org string) bool {
	return slices.ContainsFunc(b.stopped, func(o map[string]any) bool { return o["id"] == org })
}

// erase tells KyNotes that the person in the "as" parameter deleted everything of theirs.
func (b *browserIdentity) erase(w http.ResponseWriter, r *http.Request) {
	b.report(w, r, "user.erased", r.URL.Query().Get("as"), false)
}

// rename tells KyNotes that the person in the "as" parameter has the username in "to" now.
func (b *browserIdentity) rename(w http.ResponseWriter, r *http.Request) {
	b.report(w, r, "user.updated", r.URL.Query().Get("to"), true)
}

// report sends KyNotes what KyIdentity's directory says about the person in the "as" parameter.
func (b *browserIdentity) report(w http.ResponseWriter, r *http.Request, event, username string, active bool) {
	subject := r.URL.Query().Get("as")
	_, org, _ := strings.Cut(subject, ".")
	version := time.Now().UnixMilli()
	body, _ := json.Marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "id": subject, "externalId": subject, "userName": username, "active": active,
		"roles": []any{}, "org_id": org, "meta": map[string]string{"resourceType": "User", "version": fmt.Sprintf(`W/"%d"`, version)}})
	signed, err := syncauth.Sign([]byte(strings.Repeat("h", 32)), time.Now().UTC(), event, fmt.Sprintf("%s-%s-%d", event, subject, version), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, b.server+"/api/v1/sync/events", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/scim+json")
	signed.Apply(req)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

// end signs the person in the "as" parameter out of KyNotes, as when they sign out of KyIdentity.
func (b *browserIdentity) end(w http.ResponseWriter, r *http.Request) {
	subject := r.URL.Query().Get("as")
	_, org, _ := strings.Cut(subject, ".")
	b.mu.Lock()
	client := b.client
	b.mu.Unlock()
	now := time.Now().Unix()
	token := b.sign("logout+jwt", map[string]any{"iss": browserIssuer, "aud": client, "sub": subject, "org_id": org, "iat": now, "exp": now + 120, "jti": rand.Text(), "ky_reason": "sign_in_again",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}})
	res, err := http.PostForm(b.server+"/api/v1/auth/oidc/backchannel-logout", url.Values{"logout_token": {token}})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	time.Sleep(time.Until(time.Unix(now+1, 0))) // KyNotes refuses a sign-in of the logout's own second
	w.WriteHeader(res.StatusCode)
	_, _ = io.Copy(w, res.Body)
}

func (b *browserIdentity) sign(typ string, claims map[string]any) string {
	encode := base64.RawURLEncoding.EncodeToString
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "one", "typ": typ})
	body, _ := json.Marshal(claims)
	signed := encode(head) + "." + encode(body)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, b.key, crypto.SHA256, sum[:])
	if err != nil {
		b.t.Error(err)
	}
	return signed + "." + encode(sig)
}

func (b *browserIdentity) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	answer := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	encode := base64.RawURLEncoding.EncodeToString
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		answer(map[string]any{"issuer": browserIssuer, "authorization_endpoint": browserIssuer + "/authorize", "token_endpoint": browserIssuer + "/token", "jwks_uri": browserIssuer + "/keys", "backchannel_logout_session_supported": true})
	case "/keys":
		answer(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "one", "alg": "RS256", "use": "sig", "n": encode(b.key.N.Bytes()), "e": encode(big.NewInt(int64(b.key.E)).Bytes())}}})
	case "/token":
		b.mu.Lock()
		claims := b.claims[r.PostFormValue("code")]
		delete(b.claims, r.PostFormValue("code"))
		b.mu.Unlock()
		if claims == nil {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		answer(map[string]string{"id_token": b.sign("JWT", claims)})
	case "/api/suite/orgs":
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		orgs := []any{}
		b.mu.Lock()
		for i, id := range append([]string{"org_staff"}, browserOrgs...) {
			if revision := max(i+1, b.resumed[id]); revision > since && !b.exporting(id) {
				org := map[string]any{"id": id, "status": "active", "revision": revision, "home_region": "test-region", "enabled": true, "quotas": map[string]any{}, "external_send": "none"}
				if id == "org_a" { // the only one that has paid, long ago: its public links work
					org["external_send"], org["external_send_since"] = "plan", 1700000000
				}
				orgs = append(orgs, org)
			}
		}
		for _, org := range b.stopped {
			if org["revision"].(int) > since {
				orgs = append(orgs, org)
			}
		}
		b.mu.Unlock()
		answer(map[string]any{"orgs": orgs, "next": ""})
	case "/api/suite/storage":
		var in struct {
			Reports []struct {
				OrgID     string `json:"org_id"`
				UsedBytes int64  `json:"used_bytes"`
				Seq       int64  `json:"seq"`
				WantBytes int64  `json:"want_bytes"`
			} `json:"reports"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			b.t.Error(err)
		}
		results := []any{}
		for _, v := range in.Reports {
			results = append(results, map[string]any{"org_id": v.OrgID, "result": "ok", "seq": v.Seq, "ceiling_bytes": v.UsedBytes + v.WantBytes, "ttl_seconds": 900, "pool_bytes": 1 << 40, "org_used_bytes": v.UsedBytes})
		}
		answer(map[string]any{"results": results})
	case "/api/suite/people": // of the same organization; bea has never opened KyNotes
		q := strings.ToLower(r.URL.Query().Get("q"))
		if q == "outage" {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		people := []any{}
		_, org, _ := strings.Cut(r.URL.Query().Get("sub"), ".")
		for _, sub := range []string{"anna.org_a", "bea.org_a", "ben.org_a", "cleo.org_b", "dora.org_a", "eva.org_a", "finn.org_a", "gina.org_a"} {
			name, theirs, _ := strings.Cut(sub, ".")
			if theirs == org && (strings.HasPrefix(name, q) || strings.HasPrefix("example", q)) {
				people = append(people, map[string]string{"sub": sub, "name": strings.ToUpper(name[:1]) + name[1:] + " Example", "email": name + "@example.com"})
			}
		}
		answer(map[string]any{"people": people})
	case "/api/suite/apps":
		answer(map[string]any{"apps": []any{}})
	default:
		if strings.Contains(r.URL.Path, "erased") {
			answer(map[string]any{"subjects": []any{}, "next": ""})
			return
		}
		http.NotFound(w, r)
	}
}

// authorize signs the person in the "as" parameter in and answers where KyIdentity sends the browser: back
// to KyNotes, with the subkey sealed for the browser that asked for it. The browser itself never gets here;
// Playwright answers its request to the issuer with this (shared-notebook.hosted.ts).
func (b *browserIdentity) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	subject := q.Get("as")
	name, org, _ := strings.Cut(subject, ".")
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || !slices.Contains(browserOrgs, org) {
		http.Error(w, "unknown person or address", http.StatusBadRequest)
		return
	}
	fragment, secret := "", "e2e subkey of "+subject
	b.mu.Lock()
	if b.remade[subject] {
		secret = "another " + secret
	}
	b.mu.Unlock()
	code, now := rand.Text(), time.Now().Unix()
	claims := map[string]any{"iss": browserIssuer, "aud": q.Get("client_id"), "sub": subject, "sid": "sid-" + subject, "preferred_username": name, "org_id": org,
		"iat": now, "exp": now + 3600, "nonce": q.Get("nonce"), "auth_time": now, "acr": "urn:kysignon:acr:password", "amr": []string{"pwd"}}
	if pk := q.Get("keyring_pk"); pk != "" {
		claims["keyring_handoff"] = map[string]any{"org_id": org, "keyring_version": keyringVersion, "key_version": 1, "delivered": true}
		sealed, err := sealSubkey(keyringhandoff.Binding{Issuer: browserIssuer, OrgID: org, UserID: subject, ClientID: q.Get("client_id"), RedirectURI: q.Get("redirect_uri"), Code: code, Nonce: q.Get("nonce"), KeyringPK: pk}, secret)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fragment = "#" + url.Values{"kh": {sealed}, "kh_pk": {"xwing:1"}, "kh_kv": {"1"}, "kh_rv": {keyringVersion}}.Encode()
	}
	b.mu.Lock()
	b.client = q.Get("client_id")
	if b.exporting(org) {
		claims["export_only"] = true
	}
	b.claims[code] = claims
	b.mu.Unlock()
	back.RawQuery = url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
	_, _ = w.Write([]byte(back.String() + fragment))
}

// sealSubkey is the KyNotes subkey made from secret, always the same one, for the browser that holds binding's key.
func sealSubkey(binding keyringhandoff.Binding, secret string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(binding.KeyringPK)
	if err != nil {
		return "", err
	}
	pub, err := xwing.ParsePublicKey(raw)
	if err != nil {
		return "", err
	}
	info, aad, err := keyringhandoff.HandoffTranscript(binding, 1, keyringVersion)
	if err != nil {
		return "", err
	}
	subkey := sha256.Sum256([]byte(secret))
	sealed, err := xwing.Seal(pub, info, aad, subkey[:])
	return base64.RawURLEncoding.EncodeToString(sealed), err
}

// TestSharedNotebookInBrowsers runs web/e2e/shared-notebook.hosted.ts against a multi-tenant KyNotes, with
// members of two organizations who sign in through KyIdentity. It needs Chromium and web/node_modules.
func TestSharedNotebookInBrowsers(t *testing.T) {
	if os.Getenv("KYNOTES_BROWSER_E2E") == "" {
		t.Skip("set KYNOTES_BROWSER_E2E (e2e/check-browsers.sh)")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := runtimeSetup(t)
	identity := &browserIdentity{t: t, key: key, claims: map[string]map[string]any{}, resumed: map[string]int{}, remade: map[string]bool{}}
	f.identity = identity
	f.start(t)
	identity.server = "http://" + f.c.Server.Bind
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", identity.authorize)
	mux.HandleFunc("/erase", identity.erase)
	mux.HandleFunc("/rename", identity.rename)
	mux.HandleFunc("/end", identity.end)
	mux.HandleFunc("/remake", identity.remake)
	mux.HandleFunc("/leave", identity.stop("deletion_scheduled"))
	mux.HandleFunc("/pause", identity.stop("suspended"))
	mux.HandleFunc("/resume", identity.resume)
	mux.HandleFunc("/paid", func(w http.ResponseWriter, r *http.Request) { // the first payment KyNotes knows of, 0 for none
		if _, err := f.db.ExecContext(r.Context(), `UPDATE orgs SET first_payment_at=CAST(? AS BIGINT) WHERE id=?`, r.URL.Query().Get("at"), r.URL.Query().Get("org")); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	authorize := httptest.NewServer(mux)
	t.Cleanup(authorize.Close)

	cmd := exec.CommandContext(t.Context(), "npx", append([]string{"playwright", "test"}, strings.Fields(os.Getenv("KYNOTES_BROWSER_E2E_ARGS"))...)...)
	cmd.Dir = "../web"
	cmd.Env = append(os.Environ(), "KYNOTES_E2E_URL=http://"+f.c.Server.Bind, "KYNOTES_E2E_AUTHORIZE="+authorize.URL, "PLAYWRIGHT_HTML_OPEN=never")
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	} else if err != nil {
		t.Fatal("the browser checks failed")
	}
}
