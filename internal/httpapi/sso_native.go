package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/iphash"
	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/keyprotocol"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// Native Android keyring sign-in (hosted only; keyring wave 3 spec §2.3, §5). The app starts a flow
// with its X-Wing keyring_pk and a PKCE challenge, signs in at KyIdentity in a Custom Tab, comes back
// through the verified App Link, and exchanges the code here for a paired-device credential. The
// app's seed and #kh= never reach this server; it stores only SHA-256(keyring_pk).

const (
	nativeCallbackPath = "/auth/android/callback"
	nativeStartPath    = "/api/v1/auth/native/oidc/start"
	nativeExchangePath = "/api/v1/auth/native/oidc/exchange"
	assetLinksPath     = "/.well-known/assetlinks.json"
	// nativeExchangePerMinute is per leaf prefix: the exchange completes sign-in and registers a
	// paired device, so it keeps a tight per-address limit, plus login_per_minute per account.
	nativeExchangePerMinute = 20
)

const nativeFallbackScript = `history.replaceState(null,"",location.pathname);`

var nativeFallbackCSP = func() string {
	sum := sha256.Sum256([]byte(nativeFallbackScript))
	return fmt.Sprintf("default-src 'none'; script-src 'sha256-%s'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", base64.StdEncoding.EncodeToString(sum[:]))
}()

const nativeFallbackHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Return to Krotri Notes</title>
</head>
<body>
<main>
  <h1>Sign-in did not open the app</h1>
  <p>Return to Krotri Notes and try signing in again.</p>
</main>
<script>` + nativeFallbackScript + `</script>
</body>
</html>
`

func validPKCEChallenge(c string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c)
	return err == nil && len(raw) == sha256.Size
}

func validPKCEVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r)) {
			return false
		}
	}
	return true
}

func randomHex32() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Body limits. A start carries a keyring_pk (1,622 characters); an exchange also carries a post-quantum
// device identity and a label of up to 4,096 bytes (base64: about 4.4 KB and 5.5 KB), so it needs more.
const (
	nativeStartBodyLimit    = 8 << 10
	nativeExchangeBodyLimit = 24 << 10
)

// decodeNativeJSON reads one strict JSON object of at most limit bytes.
func decodeNativeJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		WriteError(w, r, http.StatusUnsupportedMediaType, "invalid_request", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil || dec.More() {
		WriteError(w, r, http.StatusBadRequest, "invalid_request", "invalid sign-in request")
		return false
	}
	return true
}

// nativeRedirectURI is this server's App Link: the configured redirect URI's origin, else the request's.
// It must be https: Android verifies App Links only over https.
func nativeRedirectURI(r *http.Request, settings sso.SSOSettings, viaProxy bool) (string, bool) {
	origin := requestScheme(r, viaProxy) + "://" + requestHost(r, viaProxy)
	if settings.RedirectURI != "" {
		u, err := url.Parse(settings.RedirectURI)
		if err != nil || u.Host == "" {
			return "", false
		}
		origin = u.Scheme + "://" + u.Host
	}
	if !strings.HasPrefix(origin, "https://") {
		return "", false
	}
	return origin + nativeCallbackPath, true
}

// nativeQuotaKeys is storage.NativePrefixHierarchy with each block replaced by its address family
// and an iphash token of the block, so a stored flow carries no address or prefix.
// ponytail: the token key is per process and rotates every 24 hours, so each replica counts its own
// tokens and a flow started before a rotation counts under the old one until it expires (18 min).
func nativeQuotaKeys(h *iphash.Hasher, ip string) (leaf, mid, agg string) {
	token := func(block string) string {
		family, cidr, _ := strings.Cut(block, ":")
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return block // "unknown:/0": no address in it
		}
		return family + ":" + h.Hash(p.Addr().String())
	}
	leaf, mid, agg = storage.NativePrefixHierarchy(ip)
	return token(leaf), token(mid), token(agg)
}

func registerNativeKeyring(mux RouteMux, db *sql.DB, cfg config.Config, ssoStore *sso.Store, poller *orgsync.Poller) {
	viaProxy := forwardedFromProxy(cfg)
	proxies := parseTrustedProxies(cfg.Server.TrustedProxies)
	attempts := newLimiter()
	attempts.db, attempts.namespace = db, "native-sso"
	// The start only redirects: sso_start_per_minute per leaf prefix, sized for an office behind
	// one NAT address. What a flood of starts can store is bounded by the per-prefix flow quotas
	// (600 per address) and the table cap, refused when full and never evicted.
	nativeAttempts := cfg.RateLimit.SSOStartPerMinute
	hasher := iphash.New()
	clientPrefix := func(r *http.Request) (leaf, mid, agg string) {
		ip := ""
		if addr := resolvedClientIP(r, cfg.Server.BehindProxy, proxies); addr != nil {
			ip = addr.String()
		}
		return nativeQuotaKeys(hasher, ip)
	}
	// hosted answers the shared preamble: 404 outside hosted mode, so self-hosted installs have no such route.
	hosted := func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Cache-Control", "no-store")
		tenancy, err := storage.TenancyOfContext(r.Context(), db)
		if err != nil {
			WriteError(w, r, 503, "unavailable", "sign-in temporarily unavailable")
			return false
		}
		if !hostedClient(tenancy) {
			WriteError(w, r, 404, "not_found", "not found")
			return false
		}
		return true
	}

	mux.HandleFunc("POST "+nativeStartPath, func(w http.ResponseWriter, r *http.Request) {
		if !hosted(w, r) {
			return
		}
		leaf, mid, agg := clientPrefix(r)
		if ok, err := attempts.allow("start\x00"+leaf, float64(nativeAttempts)/60, nativeAttempts, time.Now()); err != nil {
			writeSignInBusy(w, r, "rate_limit", err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			WriteError(w, r, 429, "rate_limited", "too many sign-in attempts")
			return
		}
		var in struct {
			KeyringPK           string `json:"keyring_pk"`
			CodeChallenge       string `json:"code_challenge"`
			CodeChallengeMethod string `json:"code_challenge_method"`
		}
		if !decodeNativeJSON(w, r, &in, nativeStartBodyLimit) {
			return
		}
		if keyringhandoff.ValidatePublicKey(in.KeyringPK) != nil || in.CodeChallengeMethod != "S256" || !validPKCEChallenge(in.CodeChallenge) {
			WriteError(w, r, 400, "invalid_request", "invalid sign-in request")
			return
		}
		settings := ssoStore.Load()
		if !settings.Enabled || settings.IssuerURL == "" {
			WriteError(w, r, 503, "sso_disabled", "Single Sign-On is not configured or disabled")
			return
		}
		redirectURI, ok := nativeRedirectURI(r, settings, viaProxy(r))
		if !ok {
			WriteError(w, r, 503, "unavailable", "native sign-in is unavailable")
			return
		}
		state, err1 := randomHex32()
		nonce, err2 := randomHex32()
		if err := errors.Join(err1, err2); err != nil {
			writeInternal(w, r, "sso.native_start", err)
			return
		}
		retake := yieldAdmission(r.Context())
		endpoint, err := ssoStore.LoginAuthorizationEndpoint(r.Context(), settings.IssuerURL)
		if err != nil {
			writeLogged(w, r, http.StatusBadGateway, "discovery_failed", "identity provider unreachable", "sso.discovery", err)
			return
		}
		if !retake() {
			writeAdmissionBusy(w, r)
			return
		}
		authURL, err := url.Parse(endpoint)
		if err != nil {
			WriteError(w, r, http.StatusInternalServerError, "invalid_endpoint", "invalid authorization endpoint")
			return
		}
		q := authURL.Query()
		q.Set("response_type", "code")
		q.Set("client_id", settings.ClientID)
		q.Set("redirect_uri", redirectURI)
		q.Set("scope", "openid profile email")
		q.Set("state", state)
		q.Set("nonce", nonce)
		q.Set("code_challenge", in.CodeChallenge)
		q.Set("code_challenge_method", "S256")
		authURL.RawQuery = q.Encode()
		target, err := keyringhandoff.WithKeyringPK(authURL.String(), in.KeyringPK)
		if err != nil {
			WriteError(w, r, http.StatusBadGateway, "invalid_endpoint", "invalid authorization endpoint")
			return
		}
		pkHash := sha256.Sum256([]byte(in.KeyringPK))
		now := time.Now().UTC()
		err = storage.CreateNativeFlow(r.Context(), db, storage.NativeFlow{
			State: state, Nonce: nonce, CodeChallenge: in.CodeChallenge, KeyringPKHash: hex.EncodeToString(pkHash[:]), RedirectURI: redirectURI,
			PrefixLeaf: leaf, PrefixMid: mid, PrefixAgg: agg, CreatedAt: now.Unix(), ExpiresAt: now.Add(storage.NativeFlowTTL).Unix(),
		}, now)
		if errors.Is(err, storage.ErrNativeFlowQuota) {
			w.Header().Set("Retry-After", "60")
			WriteError(w, r, 429, "rate_limited", "too many pending sign-in attempts")
			return
		}
		if errors.Is(err, storage.ErrNativeFlowsFull) {
			w.Header().Set("Retry-After", "30")
			WriteError(w, r, 503, "unavailable", "too many sign-ins in progress, try again shortly")
			return
		}
		if err != nil {
			writeSignInBusy(w, r, "sso.native_start", err)
			return
		}
		writeJSON(w, map[string]string{"authorize_url": target, "state": state})
	})

	mux.HandleFunc("POST "+nativeExchangePath, func(w http.ResponseWriter, r *http.Request) {
		if !hosted(w, r) {
			return
		}
		leaf, _, _ := clientPrefix(r)
		if ok, err := attempts.allow("exchange\x00"+leaf, nativeExchangePerMinute/60.0, nativeExchangePerMinute, time.Now()); err != nil {
			writeSignInBusy(w, r, "rate_limit", err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			WriteError(w, r, 429, "rate_limited", "too many sign-in attempts")
			return
		}
		var in struct {
			Code            string `json:"code"`
			State           string `json:"state"`
			CodeVerifier    string `json:"code_verifier"`
			KeyringPK       string `json:"keyring_pk"`
			DevicePublicKey string `json:"device_public_key"`
			LabelCiphertext string `json:"label_ciphertext"`
		}
		if !decodeNativeJSON(w, r, &in, nativeExchangeBodyLimit) {
			return
		}
		pub, pubErr := base64.StdEncoding.DecodeString(in.DevicePublicKey)
		label, labelErr := base64.StdEncoding.DecodeString(in.LabelCiphertext)
		if in.Code == "" || len(in.Code) > 512 || in.State == "" || len(in.State) > 128 || !validPKCEVerifier(in.CodeVerifier) ||
			keyringhandoff.ValidatePublicKey(in.KeyringPK) != nil || pubErr != nil || keyprotocol.ValidatePublicIdentity(pub) != nil || labelErr != nil || len(label) > 4096 {
			WriteError(w, r, 400, "invalid_request", "invalid sign-in exchange request")
			return
		}
		flow, err := storage.ConsumeNativeFlow(r.Context(), db, in.State, time.Now().UTC())
		if errors.Is(err, sql.ErrNoRows) {
			WriteError(w, r, 404, "not_found", "invalid or expired sign-in state")
			return
		}
		if err != nil {
			writeInternal(w, r, "sso.native_exchange", err)
			return
		}
		challenge := sha256.Sum256([]byte(in.CodeVerifier))
		pkHash := sha256.Sum256([]byte(in.KeyringPK))
		if subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(challenge[:])), []byte(flow.CodeChallenge)) != 1 ||
			subtle.ConstantTimeCompare([]byte(hex.EncodeToString(pkHash[:])), []byte(flow.KeyringPKHash)) != 1 {
			WriteError(w, r, 400, "invalid_request", "sign-in verification failed")
			return
		}
		settings := ssoStore.Load()
		if !settings.Enabled || settings.IssuerURL == "" {
			WriteError(w, r, 503, "sso_disabled", "Single Sign-On is not configured or disabled")
			return
		}
		// Discovery, token exchange and JWKS are calls to the identity provider: no slot while they run.
		retake := yieldAdmission(r.Context())
		disc, err := sso.DiscoverEndpoints(r.Context(), settings.IssuerURL)
		if err != nil {
			writeLogged(w, r, http.StatusBadGateway, "discovery_failed", "identity provider unreachable", "sso.discovery", err)
			return
		}
		tok, err := sso.ExchangeCode(r.Context(), disc.TokenEndpoint, settings.ClientID, settings.ClientSecret, in.Code, flow.RedirectURI, in.CodeVerifier)
		if errors.Is(err, sso.ErrCodeExpired) {
			WriteError(w, r, 400, "code_expired", "authorization code expired; try again")
			return
		}
		if err != nil {
			writeLogged(w, r, http.StatusBadGateway, "exchange_failed", "identity provider refused the sign-in", "sso.exchange", err)
			return
		}
		claims, err := ssoStore.VerifyClaims(r.Context(), settings, disc, tok.IDToken, flow.Nonce)
		if err != nil {
			WriteError(w, r, http.StatusBadGateway, "invalid_claims", "ID token verification failed")
			return
		}
		if !retake() {
			writeAdmissionBusy(w, r)
			return
		}
		tenancy, err := storage.TenancyOf(db)
		if err != nil {
			writeInternal(w, r, "auth.sso_tenancy", err)
			return
		}
		if claims.ExportOnly {
			// An export_only identity reaches only the browser's export routes; a paired device has none.
			recordAuditOutcome(db, "", "auth.sso_refused", "", claims.Subject, "denied", "reason=export_only_native", RequestID(r))
			WriteError(w, r, http.StatusForbidden, "export_only", "this sign-in can only export notes, in a browser")
			return
		}
		if code, reason, err := tenancyRefusal(r.Context(), db, tenancy, claims, poller); errors.Is(err, errOrgUnknown) {
			// The IdP code is spent (see below): the app starts sign-in again, so no Retry-After.
			WriteError(w, r, http.StatusServiceUnavailable, "restart_sign_in", "this organisation cannot be checked right now; start sign-in again shortly")
			return
		} else if err != nil {
			writeInternal(w, r, "auth.sso_tenancy", err)
			return
		} else if code != "" {
			recordAuditOutcome(db, "", "auth.sso_refused", "", claims.Subject, "denied", "reason="+reason, RequestID(r))
			WriteError(w, r, http.StatusForbidden, code, tenancyMessages[code])
			return
		}
		claims.AppAdmin = claims.AppAdmin && claims.OrgID == tenancy.StaffOrg
		// The account is known only from the redeemed ID token, so by now the IdP code is spent and
		// the pending flow taken: retrying this exchange cannot succeed. No Retry-After; the client
		// starts sign-in again from the start route.
		limit := cfg.RateLimit.LoginPerMinute
		if ok, err := attempts.allow("exchange-account\x00"+settings.IssuerURL+"\x00"+claims.Subject, float64(limit)/60, limit, time.Now()); err != nil {
			writeLogged(w, r, http.StatusServiceUnavailable, "restart_sign_in", "sign-in temporarily unavailable; start sign-in again shortly", "rate_limit", err)
			return
		} else if !ok {
			WriteError(w, r, 429, "restart_sign_in", "too many device sign-ins for this account; start sign-in again shortly")
			return
		}
		if claims.Keyring != nil && claims.Keyring.OrgID != claims.OrgID {
			WriteError(w, r, http.StatusBadGateway, "invalid_claims", "ID token verification failed")
			return
		}
		userID, kind, ok := provisionSSOUser(w, r, db, cfg, settings, tenancy, claims)
		if !ok {
			return
		}
		// An administrator identity holds no content, so it has no device to pair.
		if kind == auth.KindAdmin || claims.AppAdmin {
			recordAuditOutcome(db, userID, "auth.sso_refused", "", claims.Subject, "denied", "reason=admin_native", RequestID(r))
			WriteError(w, r, http.StatusForbidden, "admin_account", "administrator identities do not use the app")
			return
		}
		// Read before anything is minted: the app shows it as the account's name.
		var username string
		if err := db.QueryRow(`SELECT username FROM users WHERE id=?`, userID).Scan(&username); err != nil && !errors.Is(err, sql.ErrNoRows) { // gone meanwhile: the mint refuses it
			writeInternal(w, r, "auth.sso_native_login", err)
			return
		}
		deadline := time.Unix(flow.ExpiresAt, 0)
		if claims.ValidUntil.Before(deadline) {
			deadline = claims.ValidUntil
		}
		identity := auth.SSOIdentity{FixedConfiguration: ssoStore.Fixed(), Issuer: settings.IssuerURL, ClientID: settings.ClientID, Subject: claims.Subject, SessionID: claims.SessionID, IssuedAt: claims.IssuedAt, LoginExpires: deadline, Started: time.Unix(flow.CreatedAt, 0)}
		fp := sha256.Sum256(pub)
		device := auth.NativeDevice{PublicKey: in.DevicePublicKey, Fingerprint: hex.EncodeToString(fp[:]), Platform: "android", Label: label}
		// handoff_expected is this server's reading of the signed token, never the app's: only an
		// everyday member's authorization carries the claim. delivered is KyIdentity's own verdict.
		expected := claims.Keyring != nil
		now := time.Now().UTC()
		deviceID, secret, err := auth.MintNativeDevice(r.Context(), db, userID, identity, device, RequestID(r), func(tx *sql.Tx, deviceID string) error {
			binding := keyringhandoff.Binding{HandoffExpected: expected, Issuer: settings.IssuerURL, OrgID: claims.OrgID, UserID: claims.Subject, ClientID: settings.ClientID, RedirectURI: flow.RedirectURI, Code: in.Code, Nonce: flow.Nonce, KeyringPK: in.KeyringPK}
			return recordDeviceKeyringBindingTx(tx, deviceID, binding, expected && claims.Keyring.Delivered, now)
		})
		if errors.Is(err, auth.ErrSSOLoginRejected) {
			WriteError(w, r, 403, "sso_login_rejected", "restart Single Sign-On login")
			return
		}
		if err != nil {
			writeInternal(w, r, "auth.sso_native_login", err)
			return
		}
		writeJSON(w, map[string]any{"device_id": deviceID, "device_secret": secret, "user_id": userID, "username": username, "org_id": claims.OrgID, "handoff_expected": expected})
	})

	// The fail-closed page when Android did not take the App Link. It never reads the code, mints
	// nothing and clears #kh= at once. A failed tenancy lookup still serves the page: the fragment
	// must be scrubbed from the URL and history even during an outage.
	mux.HandleFunc("GET "+nativeCallbackPath, func(w http.ResponseWriter, r *http.Request) {
		if tenancy, err := storage.TenancyOfContext(r.Context(), db); err == nil && !hostedClient(tenancy) {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Pragma", "no-cache")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", nativeFallbackCSP)
		_, _ = w.Write([]byte(nativeFallbackHTML))
	})
	// assetlinks.json is served only when KY_ANDROID_ASSETLINKS_JSON is set, with no redirect.
	mux.HandleFunc("GET "+assetLinksPath, func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimSpace(cfg.Server.AndroidAssetLinksJSON)
		if raw == "" {
			WriteError(w, r, 404, "not_found", "not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte(raw))
	})
}

// recordDeviceKeyringBindingTx stores the native device's binding, replacing any earlier one.
func recordDeviceKeyringBindingTx(tx *sql.Tx, deviceID string, b keyringhandoff.Binding, delivered bool, now time.Time) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM sso_device_keyring_bindings WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	flag := 0
	if delivered {
		flag = 1
	}
	_, err = tx.Exec(`INSERT INTO sso_device_keyring_bindings(device_id,binding,delivered,expires_at) VALUES(?,?,?,?)`, deviceID, string(raw), flag, now.Add(keyringhandoff.BindingTTL).Unix())
	return err
}
