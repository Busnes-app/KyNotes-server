package httpapi

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/blobstore"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/logging"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type pairClient struct {
	grant                                                         string // a confirmed step-up sent with each request (confirmed)
	hc                                                            *http.Client
	db                                                            *sql.DB
	url, csrf, container, deviceID, deviceSecret, root, sessionID string
}

// pairConfig, when set by a test (none run in parallel), adjusts the next routers' config.
var pairConfig func(*config.Config)

var (
	testHashMu    sync.Mutex
	testHashCache = map[string]string{}
)

// testAuthSecretHash caches real production Argon2id hashes per plaintext secret
// across tests in this package so fixture setup does not re-hash the same test
// secret hundreds of times while keeping production Argon2id parameters intact.
func testAuthSecretHash(t *testing.T, secret string) string {
	t.Helper()
	testHashMu.Lock()
	h, ok := testHashCache[secret]
	testHashMu.Unlock()
	if ok {
		return h
	}
	h, err := auth.HashAuthSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	testHashMu.Lock()
	testHashCache[secret] = h
	testHashMu.Unlock()
	return h
}

// mintClientSession mints a real session in db and stores its cookies on p.hc.Jar.
func mintClientSession(t *testing.T, p *pairClient, userID string) {
	t.Helper()
	w := httptest.NewRecorder()
	s, err := auth.MintSession(p.db, w, userID, true, time.Now().UTC())
	if err != nil {
		t.Fatalf("mint session %s: %v", userID, err)
	}
	p.sessionID = s.ID
	if tenancy, err := storage.TenancyOf(p.db); err != nil {
		t.Fatal(err)
	} else if tenancy.Multi() {
		ssoSessions(t, p.db)
	}
	u, err := url.Parse(p.url)
	if err != nil {
		t.Fatal(err)
	}
	p.hc.Jar.SetCookies(u, w.Result().Cookies())
}

// markSteppedUp marks the active session in p.hc.Jar as stepped up without running an extra
// Argon2id verify when setting up non-step-up test fixtures.
func (p *pairClient) markSteppedUp(t *testing.T) {
	t.Helper()
	u, err := url.Parse(p.url)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range p.hc.Jar.Cookies(u) {
		if c.Name != "kynotes_session" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(c.Value)
		if err != nil {
			break
		}
		sum := sha256.Sum256(raw)
		res, err := p.db.Exec(`UPDATE sessions SET stepup_at=? WHERE token_hash=?`, time.Now().UTC().Format(time.RFC3339), hex.EncodeToString(sum[:]))
		if err != nil {
			t.Fatalf("mark stepped up: %v", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatalf("mark stepped up: rows affected = %d, err = %v", n, err)
		}
		return
	}
	p.stepUp(t)
}

func newPairClient(t *testing.T, pairing string) *pairClient {
	t.Helper()
	return newPairClientIn(t, pairing, t.TempDir())
}

func newPairClientIn(t *testing.T, pairing, root string) *pairClient {
	t.Helper()
	s, err := storage.Open(filepath.Join(root, "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := blobstore.New(root)
	secret := strings.Repeat("a", 64)
	hash := testAuthSecretHash(t, secret)
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	_, err = s.DB().Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,created_at,updated_at) VALUES(?,?,?,?,?,?,?)`, "usr_pair_test", "pair", hash, salt, 100000, "now", "now")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Server.DevInsecureCookies = true
	cfg.Server.Bind = "127.0.0.1:0"
	cfg.Secrets.PairingSecret = pairing
	if pairConfig != nil {
		pairConfig(&cfg)
	}
	srv := httptest.NewServer(NewRouter(logging.New(io.Discard, "info", "json"), cfg.Server.MaxRequestBytes, func() bool { return true }, s.DB(), b, cfg))
	jar, _ := cookiejar.New(nil)
	p := &pairClient{hc: &http.Client{Jar: jar}, db: s.DB(), url: srv.URL, root: root}
	t.Cleanup(func() { srv.Close(); s.Close() })
	mintClientSession(t, p, "usr_pair_test")
	return p
}

func (p *pairClient) do(t *testing.T, method, path string, body []byte, csrf, device bool) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, p.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(keySchemeHeader, keySchemeShared) // a current web client
	if p.grant != "" {
		req.Header.Set("X-Kynotes-Step-Up", p.grant)
	}
	for _, c := range p.hc.Jar.Cookies(req.URL) {
		req.AddCookie(c)
		if csrf && c.Name == "csrf_token" {
			req.Header.Set("X-CSRF-Token", c.Value)
		}
	}
	if device {
		req.Header.Set("X-Kynotes-Device-Id", p.deviceID)
		req.Header.Set("X-Kynotes-Device-Secret", p.deviceSecret)
	}
	res, err := p.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if c := res.Header.Get("Set-Cookie"); c != "" {
		_ = c
	}
	for _, c := range res.Cookies() {
		if c.Name == "csrf_token" {
			p.csrf = c.Value
		}
	}
	return res
}

func (p *pairClient) doDeviceOnly(t *testing.T, method, path string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, p.url+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Kynotes-Device-Id", p.deviceID)
	req.Header.Set("X-Kynotes-Device-Secret", p.deviceSecret)
	res, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func (p *pairClient) mintToken(t *testing.T) string {
	res := p.do(t, http.MethodPost, "/api/v1/devices/pairing-token", nil, true, false)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("mint=%d", res.StatusCode)
	}
	var v struct {
		Token    string `json:"token"`
		DeepLink string `json:"deepLink"`
	}
	_ = json.NewDecoder(res.Body).Decode(&v)
	res.Body.Close()
	if v.Token == "" || !strings.HasPrefix(v.DeepLink, "kynotes://pair?") {
		t.Fatal("pairing response incomplete")
	}
	return v.Token
}

func (p *pairClient) register(t *testing.T, token string, key []byte) (string, string, int) {
	body := []byte(`{"pairingToken":` + quote(token) + `,"publicKey":` + quote(base64.StdEncoding.EncodeToString(key)) + `,"platform":"unknown","labelCiphertext":""}`)
	res := p.do(t, http.MethodPost, "/api/v1/devices/register", body, false, false)
	var v struct {
		ID          string `json:"deviceId"`
		Secret      string `json:"deviceSecret"`
		Fingerprint string `json:"fingerprint"`
	}
	data, _ := io.ReadAll(res.Body)
	res.Body.Close()
	_ = json.Unmarshal(data, &v)
	return v.ID, v.Secret, res.StatusCode
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

func TestPairingTokenIsSingleUse(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	token := p.mintToken(t)
	_, _, status := p.register(t, token, bytes.Repeat([]byte{1}, 32))
	if status != http.StatusOK {
		t.Fatalf("first=%d", status)
	}
	_, _, status = p.register(t, token, bytes.Repeat([]byte{2}, 32))
	if status != http.StatusConflict {
		t.Fatalf("replay=%d", status)
	}
}

func TestReplayedPairingTokenIsRejectedAfterNonceConsumed(t *testing.T) {
	TestPairingTokenIsSingleUse(t)
}

func TestPairingDisabledWhenSecretMissingReturns503(t *testing.T) {
	p := newPairClient(t, "")
	res := p.do(t, http.MethodPost, "/api/v1/devices/pairing-token", nil, true, false)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", res.StatusCode)
	}
	res.Body.Close()
}

func TestRegisterRejectsNon32BytePublicKey(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	token := p.mintToken(t)
	_, _, status := p.register(t, token, []byte("short"))
	if status != http.StatusBadRequest {
		t.Fatalf("status=%d", status)
	}
}

func TestFingerprintIsServerComputedNotClientSupplied(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	key := bytes.Repeat([]byte{3}, 32)
	id, _, status := p.register(t, p.mintToken(t), key)
	if status != http.StatusOK || id == "" {
		t.Fatalf("status=%d id=%q", status, id)
	}
	res := p.do(t, http.MethodGet, "/api/v1/devices", nil, false, false)
	defer res.Body.Close()
	var devices []struct {
		Fingerprint string `json:"fingerprint"`
	}
	_ = json.NewDecoder(res.Body).Decode(&devices)
	want := sha256.Sum256(key)
	if len(devices) != 1 || devices[0].Fingerprint != hex.EncodeToString(want[:]) {
		t.Fatal("fingerprint was not server-computed")
	}
}

func TestRePairingSamePublicKeyReusesDeviceRow(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	key := bytes.Repeat([]byte{4}, 32)
	id1, secret1, status := p.register(t, p.mintToken(t), key)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	id2, secret2, status := p.register(t, p.mintToken(t), key)
	if status != http.StatusOK || id1 != id2 || secret1 == secret2 {
		t.Fatalf("re-pair id=%q/%q status=%d", id1, id2, status)
	}
}

func TestDeviceSecretIsReturnedOnceAndNeverAgain(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	_, secret, status := p.register(t, p.mintToken(t), bytes.Repeat([]byte{5}, 32))
	if status != http.StatusOK || secret == "" {
		t.Fatal("registration omitted secret")
	}
	res := p.do(t, http.MethodGet, "/api/v1/devices", nil, false, false)
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if bytes.Contains(b, []byte(secret)) {
		t.Fatal("device secret returned again")
	}
}

func TestDeviceCannotMintPairingToken(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	p.deviceID, p.deviceSecret, _ = p.register(t, p.mintToken(t), bytes.Repeat([]byte{6}, 32))
	res := p.doDeviceOnly(t, http.MethodPost, "/api/v1/devices/pairing-token", nil)
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d", res.StatusCode)
	}
	res.Body.Close()
}

func TestDeviceCannotWriteEnvelopes(t *testing.T) {
	p := newPairClient(t, strings.Repeat("p", 32))
	p.deviceID, p.deviceSecret, _ = p.register(t, p.mintToken(t), bytes.Repeat([]byte{7}, 32))
	for _, route := range []string{"envelopes", "own-envelopes"} {
		res := p.doDeviceOnly(t, http.MethodPut, "/api/v1/containers/cnt_missing/"+route, []byte(`{"envelopes":[]}`))
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s status=%d", route, res.StatusCode)
		}
		res.Body.Close()
	}
}

func TestDeviceContainerSelectionIsEnforced(t *testing.T) {
	tm := newTeam(t)
	oid, code, conflictBody := staleConflict(t, tm)
	var conflictOut struct{ ConflictID string }
	if code != http.StatusConflict || json.Unmarshal([]byte(conflictBody), &conflictOut) != nil || conflictOut.ConflictID == "" {
		t.Fatalf("stale conflict=%d %s", code, conflictBody)
	}
	p := tm.owner
	p.markSteppedUp(t)
	otherID := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	if c, b := status(t, p.do(t, http.MethodPost, "/api/v1/containers/"+otherID+"/key-rotations",
		[]byte(`{"expectedGeneration":1,"envelopes":[`+envJSON(tm.ownerID, 2, 11)+`]}`), true, false)); c != http.StatusOK {
		t.Fatalf("rotate other=%d %s", c, b)
	}
	devID, secret, regCode := p.register(t, p.mintToken(t), bytes.Repeat([]byte{8}, 32))
	if regCode != http.StatusOK {
		t.Fatalf("register=%d", regCode)
	}
	p.deviceID, p.deviceSecret = devID, secret
	for _, item := range []struct {
		cid  string
		seed byte
	}{{tm.id, 9}, {otherID, 10}} {
		if c, b := status(t, p.do(t, http.MethodPut, "/api/v1/containers/"+item.cid+"/envelopes",
			envelopesBody(envJSON(devID, 2, item.seed)), true, false)); c != http.StatusNoContent {
			t.Fatalf("put envelope %s=%d %s", item.cid, c, b)
		}
	}

	// Before selection: device cannot read object, changes, envelopes, or conflicts, and cannot
	// select containers for itself.
	for _, path := range []string{
		"/api/v1/objects/" + oid,
		"/api/v1/containers/" + tm.id + "/changes",
		"/api/v1/containers/" + tm.id + "/envelopes",
		"/api/v1/objects/" + oid + "/conflicts",
		"/api/v1/conflicts/" + conflictOut.ConflictID,
	} {
		if c, b := status(t, p.doDeviceOnly(t, http.MethodGet, path, nil)); c != http.StatusNotFound {
			t.Fatalf("unselected device GET %s=%d %s, want 404", path, c, b)
		}
	}
	if c, b := status(t, p.doDeviceOnly(t, http.MethodPut, "/api/v1/devices/"+devID+"/containers", []byte(`[`+quote(tm.id)+`]`))); c != http.StatusUnauthorized {
		t.Fatalf("device self-select PUT=%d %s, want 401", c, b)
	}

	// User session selects both containers: device reads objects, envelopes, and conflicts.
	if c, b := status(t, p.do(t, http.MethodPut, "/api/v1/devices/"+devID+"/containers",
		[]byte(`[`+quote(tm.id)+`,`+quote(otherID)+`]`), true, false)); c != http.StatusNoContent {
		t.Fatalf("select both=%d %s", c, b)
	}
	for _, path := range []string{
		"/api/v1/objects/" + oid,
		"/api/v1/containers/" + tm.id + "/envelopes",
		"/api/v1/objects/" + oid + "/conflicts",
		"/api/v1/conflicts/" + conflictOut.ConflictID,
	} {
		if c, b := status(t, p.doDeviceOnly(t, http.MethodGet, path, nil)); c != http.StatusOK {
			t.Fatalf("selected device GET %s=%d %s, want 200", path, c, b)
		}
	}

	// User session deselects tm.id (keeping otherID): tm.id is hidden again, its envelope for
	// devID is deleted while otherID's envelope and the user's identity envelope remain intact,
	// and the device cannot widen its selection back.
	if c, b := status(t, p.do(t, http.MethodPut, "/api/v1/devices/"+devID+"/containers",
		[]byte(`[`+quote(otherID)+`]`), true, false)); c != http.StatusNoContent {
		t.Fatalf("deselect team=%d %s", c, b)
	}
	for _, path := range []string{
		"/api/v1/objects/" + oid,
		"/api/v1/containers/" + tm.id + "/changes",
		"/api/v1/containers/" + tm.id + "/envelopes",
		"/api/v1/objects/" + oid + "/conflicts",
		"/api/v1/conflicts/" + conflictOut.ConflictID,
	} {
		if c, b := status(t, p.doDeviceOnly(t, http.MethodGet, path, nil)); c != http.StatusNotFound {
			t.Fatalf("deselected device GET %s=%d %s, want 404", path, c, b)
		}
	}
	if c, b := status(t, p.doDeviceOnly(t, http.MethodPut, "/api/v1/devices/"+devID+"/containers",
		[]byte(`[`+quote(tm.id)+`,`+quote(otherID)+`]`))); c != http.StatusUnauthorized {
		t.Fatalf("device self-widen PUT=%d %s, want 401", c, b)
	}
	var teamEnvCount, otherEnvCount, idEnvCount int
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM key_envelopes WHERE device_id=? AND container_id=?`, devID, tm.id).Scan(&teamEnvCount); err != nil {
		t.Fatal(err)
	}
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM key_envelopes WHERE device_id=? AND container_id=?`, devID, otherID).Scan(&otherEnvCount); err != nil {
		t.Fatal(err)
	}
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM key_envelopes WHERE device_id=? AND container_id=?`, tm.ownerID, tm.id).Scan(&idEnvCount); err != nil {
		t.Fatal(err)
	}
	if teamEnvCount != 0 || otherEnvCount != 1 || idEnvCount != 1 {
		t.Fatalf("envelope counts after partial deselect: team=%d other=%d identity=%d, want 0/1/1", teamEnvCount, otherEnvCount, idEnvCount)
	}
	if c, b := status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/containers/"+otherID+"/envelopes", nil)); c != http.StatusOK || !strings.Contains(b, devID) {
		t.Fatalf("still-selected container envelopes=%d %s", c, b)
	}

	// Re-selecting tm.id via user session does not restore the deleted envelope.
	if c, b := status(t, p.do(t, http.MethodPut, "/api/v1/devices/"+devID+"/containers",
		[]byte(`[`+quote(tm.id)+`,`+quote(otherID)+`]`), true, false)); c != http.StatusNoContent {
		t.Fatalf("re-select=%d %s", c, b)
	}
	if c, b := status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/containers/"+tm.id+"/envelopes", nil)); c != http.StatusOK || strings.TrimSpace(b) != "[]" {
		t.Fatalf("re-selected envelopes=%d %s, want 200 []", c, b)
	}

	// User session still reads conflicts and envelopes normally.
	for _, path := range []string{
		"/api/v1/objects/" + oid + "/conflicts",
		"/api/v1/conflicts/" + conflictOut.ConflictID,
		"/api/v1/containers/" + tm.id + "/envelopes",
	} {
		if c, b := status(t, p.do(t, http.MethodGet, path, nil, false, false)); c != http.StatusOK {
			t.Fatalf("session GET %s=%d %s, want 200", path, c, b)
		}
	}
}
