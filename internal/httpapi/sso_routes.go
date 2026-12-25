package httpapi

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Busnes-app/ky-primitives/iphash"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/ky-primitives/keyringhandoff"
	"github.com/Busnes-app/ky-primitives/ssoroute"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const ssoCookieName = "kynotes_sso_state"

// ssoKindRefusal: an identity carrying kynotes.admin is an administrator identity. It signs in only to an
// admin account, and an admin account only with it. Automatic provisioning never makes one in single
// mode; in multi mode the first browser sign-in does (provisionStaffAdmin). "" admits.
func ssoKindRefusal(kind string, appAdmin bool) string {
	switch {
	case kind == "" && appAdmin:
		return "admin_account_not_provisioned"
	case kind == auth.KindEveryday && appAdmin:
		return "admin_role_on_everyday_account"
	case kind == auth.KindAdmin && !appAdmin:
		return "admin_role_required"
	}
	return ""
}

var ssoKindMessages = map[string]string{
	"admin_account_not_provisioned":  "administrator identities sign in only to an administrator account set up by apply-setup, directory sync or an administrator",
	"admin_role_on_everyday_account": "this identity carries the KyNotes administrator role, but its account is an everyday account; use a separate KyIdentity account for administration",
	"admin_role_required":            "this administrator account needs the KyNotes administrator role at sign-in",
	"admin_username_taken":           "another account here already uses this user name; use a KyIdentity account with a different one for administration",
}

var tenancyMessages = map[string]string{
	"org_required":   "this sign-in carries no organisation",
	"org_not_active": "this organisation is not active here",
	"org_mismatch":   "this account belongs to another organisation",
	"account_erased": "this account was deleted",
}

// tenancyRefusal applies the multi-mode sign-in rules (tenancy spec, Identity binding,
// Sign-in): the token names an org that serves (storage.OrgServes) and a subject that was never
// erased. It returns the refusal code and audit reason, or "" to go on; single mode always goes
// on. An org not yet mirrored waits for one poll (orgsync.Poller.Await, at most 5 s, once per org
// every 10 s). An export_only token is admitted while its org exports (storage.OrgExports), and
// its session reaches only auth.ExportRoutes. An org whose state is unknown is errOrgUnknown, not
// a refusal: one that is pending (storage.OrgPending), or one still unmirrored after a failed poll
// or while the org feed is not current.
func tenancyRefusal(ctx context.Context, db *sql.DB, t storage.Tenancy, claims *sso.Claims, poller *orgsync.Poller) (code, reason string, err error) {
	if !t.Multi() {
		return "", "", nil
	}
	if claims.OrgID == "" {
		return "org_required", "no_org", nil
	}
	var erased, serving, exporting, pending, exportPending, mirrored, current int
	read := func() error {
		return db.QueryRow(`SELECT (SELECT count(*) FROM erased_subjects WHERE subject=?),CASE WHEN `+storage.OrgServes("?")+` THEN 1 ELSE 0 END,CASE WHEN `+storage.OrgExports("?")+` THEN 1 ELSE 0 END,CASE WHEN `+storage.OrgPending("?")+` THEN 1 ELSE 0 END,CASE WHEN `+storage.OrgExportPending("?")+` THEN 1 ELSE 0 END,(SELECT count(*) FROM orgs WHERE id=?),CASE WHEN `+storage.OrgFeedCurrent()+` THEN 1 ELSE 0 END`,
			claims.Subject, claims.OrgID, claims.OrgID, claims.OrgID, claims.OrgID, claims.OrgID).Scan(&erased, &serving, &exporting, &pending, &exportPending, &mirrored, &current)
	}
	if err = read(); err != nil {
		return "", "", err
	}
	var pollErr error
	if mirrored == 0 && poller != nil {
		retake := yieldAdmission(ctx) // KyIdentity is asked: no slot meanwhile
		wait, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, pollErr = poller.Await(wait, claims.OrgID)
		cancel()
		if !retake() {
			return "", "", errOrgUnknown
		}
		if err = read(); err != nil {
			return "", "", err
		}
	}
	switch {
	case erased > 0:
		return "account_erased", "erased", nil
	case serving == 1 || claims.ExportOnly && exporting == 1: // N11
		return "", "", nil
	case pending == 1 || claims.ExportOnly && exportPending == 1 || mirrored == 0 && (pollErr != nil || current == 0):
		return "", "", errOrgUnknown
	}
	return "org_not_active", "org_not_active", nil
}

// errOrgUnknown: the sign-in's org state is unknown until KyIdentity's org feed is read. Callers
// answer 503 unavailable with Retry-After (writeOrgUnknown), not org_not_active.
var errOrgUnknown = errors.New("org state unknown until the org feed is read")

func writeOrgUnknown(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "30")
	WriteError(w, r, http.StatusServiceUnavailable, "unavailable", "this organisation cannot be checked right now; try again shortly")
}

// forwardedFromProxy reports whether r's forwarded headers come from a trusted proxy,
// the same rule X-Forwarded-For follows.
func forwardedFromProxy(cfg config.Config) func(*http.Request) bool {
	proxies := parseTrustedProxies(cfg.Server.TrustedProxies)
	return func(r *http.Request) bool { return cfg.Server.BehindProxy && trusted(remoteIP(r), proxies) }
}

// lastForwarded returns the value the nearest proxy appended to a forwarded header.
func lastForwarded(r *http.Request, name string) string {
	parts := strings.Split(strings.Join(r.Header.Values(name), ","), ",")
	return strings.TrimSpace(parts[len(parts)-1])
}

func requestScheme(r *http.Request, viaProxy bool) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if viaProxy {
		switch last := lastForwarded(r, "X-Forwarded-Proto"); last {
		case "http", "https":
			scheme = last
		}
	}
	return scheme
}

func requestHost(r *http.Request, viaProxy bool) string {
	if host := lastForwarded(r, "X-Forwarded-Host"); viaProxy && host != "" {
		return host
	}
	return r.Host
}

// SSORoutes registers OIDC SSO and directory sync endpoints.
// orgPoll, in multi mode, lets a sign-in for an org not yet mirrored wait for one poll.
func SSORoutes(mux RouteMux, db *sql.DB, cfg config.Config, ssoStore *sso.Store, orgPoll ...*orgsync.Poller) {
	var poller *orgsync.Poller
	if len(orgPoll) > 0 {
		poller = orgPoll[0]
	}
	transactions := newSSOTransactions(db, cfg)
	viaProxy := forwardedFromProxy(cfg)
	isRequestSecure := func(r *http.Request) bool { return requestScheme(r, viaProxy(r)) == "https" }
	registerSSOLogout(mux, db, ssoStore, cfg, poller)
	registerKeyringBinding(mux, db, cfg)
	registerNativeKeyring(mux, db, cfg, ssoStore, poller)
	domains := &signInDomains{override: strings.TrimSpace(os.Getenv("KYNOTES_SSO_EMAIL_DOMAINS"))}
	loopKey := ssoLoopKey(cfg.Secrets.PairingSecret)
	mux.Handle("POST /api/v1/auth/sign-in-route", singleModeOnly(db, signInRoute(ssoStore, domains)))
	handleSSOConfig := func(w http.ResponseWriter, r *http.Request) {
		settings := ssoStore.Load()
		w.Header().Set("Cache-Control", "no-store")
		tenancy, err := storage.TenancyOfContext(r.Context(), db)
		if err != nil {
			WriteError(w, r, 503, "unavailable", "sign-in temporarily unavailable")
			return
		}
		out := map[string]any{"enabled": settings.Enabled, "issuerUrl": settings.IssuerURL, "clientId": settings.ClientID}
		if hostedClient(tenancy) {
			out["hosted"] = true
		} else if r.URL.Query().Get("browser") == "1" && len(domains.load(r.Context(), settings)) != 0 {
			out["domainRouting"] = true
		}
		writeJSON(w, out)
	}
	mux.HandleFunc("GET /api/v1/auth/sso-config", handleSSOConfig)
	mux.HandleFunc("GET /api/auth/sso-config", handleSSOConfig)

	// Initiates OpenID Connect authorization code flow with PKCE
	startOIDC := func(w http.ResponseWriter, r *http.Request, retry bool) {
		w.Header().Set("Cache-Control", "no-store")
		var reauthSession auth.Session
		var challengeID string
		var started time.Time
		var returnTo, loginHint, loopMarker string
		settings := ssoStore.Load()
		query := r.URL.Query()
		if query.Has(keyringhandoff.Param) { // POST only: a GET would put the key in an access log
			WriteError(w, r, 400, "invalid_request", "keyring_pk is accepted only by POST")
			return
		}
		var keyringPK string
		var auto bool
		if retry || (r.Method == http.MethodGet && query.Has("return_to")) {
			browser := strings.Contains(r.Header.Get("Accept"), "text/html")
			rawPath := query.Get("return_to")
			if retry {
				var in struct {
					ReturnTo  string
					KeyringPK string `json:"keyring_pk"`
					// Auto marks the page's own automatic launch, which keeps the loop guard a GET start has.
					Auto bool `json:"auto"`
				}
				if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in) != nil {
					WriteError(w, r, 400, "invalid_request", "invalid retry request")
					return
				}
				rawPath, keyringPK, auto = in.ReturnTo, in.KeyringPK, in.Auto
			}
			var safe bool
			returnTo, safe = ssoroute.SafeReturnPath(rawPath)
			if browser && !retry {
				w = &browserSSOResponse{ResponseWriter: w}
			} else if !retry && !safe {
				WriteError(w, r, 400, "invalid_request", "invalid sign-in return path")
				return
			}
			tenancy, err := storage.TenancyOfContext(r.Context(), db)
			if err != nil {
				WriteError(w, r, 503, "unavailable", "sign-in temporarily unavailable")
				return
			}
			if keyringPK != "" {
				// returnTo must stay on this origin and carry no fragment, or #kh= could leave it.
				var ok bool
				if returnTo, ok = keyringReturnTo(rawPath); !retry || !ok || !hostedClient(tenancy) || keyringhandoff.ValidatePublicKey(keyringPK) != nil {
					WriteError(w, r, 400, "invalid_request", "invalid keyring sign-in request")
					return
				}
			}
			if hostedClient(tenancy) {
				now := time.Now()
				marker := ""
				if cookie, err := r.Cookie(ssoLoopCookie); err == nil {
					marker = cookie.Value
					if marker == "" {
						marker = "invalid"
					}
				}
				if (!retry || auto) && !ssoroute.ShouldAutoRedirect(loopKey, marker, now, false) {
					WriteError(w, r, 409, "sso_retry_required", "automatic sign-in already attempted")
					return
				}
				loopMarker, _ = ssoroute.NewLoopMarker(loopKey, now)
			} else if retry {
				WriteError(w, r, 404, "not_found", "not found")
				return
			} else if hint := query.Get("login_hint"); hint != "" && ssoroute.Decide(hint, domains.load(r.Context(), settings)) == ssoroute.SSO {
				loginHint = hint
			}
		}
		if r.Method == http.MethodPost && !retry {
			if auth.CheckCSRF(r) != nil {
				WriteError(w, r, 403, "csrf_failed", "CSRF validation failed")
				return
			}
			reauthSession, _ = auth.SessionFromContext(r)
			var in struct {
				Challenge string `json:"challenge"`
			}
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in) != nil || len(in.Challenge) > 128 || reauthSession.SSOIssuer == "" {
				WriteError(w, r, 400, "invalid_request", "invalid SSO challenge")
				return
			}
			var err error
			challengeID = in.Challenge
			started, err = auth.BeginSSOStepUp(r.Context(), db, reauthSession, challengeID)
			if err != nil {
				WriteError(w, r, 403, "invalid_challenge", "restart the action")
				return
			}
		}
		if !settings.Enabled || settings.IssuerURL == "" {
			WriteError(w, r, http.StatusServiceUnavailable, "sso_disabled", "Single Sign-On is not configured or disabled")
			return
		}

		verifier, challenge, err := sso.GeneratePKCE()
		if err != nil {
			WriteError(w, r, http.StatusInternalServerError, "pkce_failed", "failed to generate PKCE challenge")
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
		scheme := requestScheme(r, viaProxy(r))
		redirectURI := settings.RedirectURI
		if redirectURI == "" {
			callbackPath := strings.Replace(r.URL.Path, "/login", "/callback", 1)
			if challengeID != "" {
				callbackPath = "/api/v1/auth/oidc/callback"
			}
			redirectURI = fmt.Sprintf("%s://%s%s", scheme, requestHost(r, viaProxy(r)), callbackPath)
		}

		state, nonce := sso.GenerateState(), sso.GenerateState()
		if returnTo != "" {
			state = browserSSOState + state
		}
		lifetime := auth.SSOLoginLifetime
		if keyringPK != "" {
			lifetime = auth.SSOKeyringLoginLifetime // the user may unlock at KyIdentity first
		}
		if err := transactions.add(state, auth.ClientIP(r), ssoTransaction{ReturnTo: returnTo, Verifier: verifier, Nonce: nonce, RedirectURI: redirectURI, Settings: settings, ReauthSession: reauthSession, Challenge: challengeID, Started: started, Opened: time.Now(), Expires: time.Now().Add(lifetime), KeyringPK: keyringPK}); errors.Is(err, errSSOAddressBusy) {
			w.Header().Set("Retry-After", "60")
			WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "too many pending sign-ins from this address")
			return
		} else if errors.Is(err, errSSOPendingFull) {
			w.Header().Set("Retry-After", "30")
			WriteError(w, r, http.StatusServiceUnavailable, "unavailable", "sign-in is busy; try again shortly")
			return
		} else if err != nil {
			writeSignInBusy(w, r, "sso.pending_store", err)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: ssoCookieName, Value: state, Path: "/", HttpOnly: true, Secure: !cfg.Server.DevInsecureCookies && isRequestSecure(r), SameSite: http.SameSiteLaxMode, MaxAge: int(lifetime / time.Second)})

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
		q.Set("code_challenge", challenge)
		q.Set("code_challenge_method", "S256")
		if challengeID != "" {
			q.Set("prompt", "login")
			q.Set("max_age", "0")
			q.Set("acr_values", "urn:kysignon:acr:password")
		}
		authURL.RawQuery = q.Encode()
		if challengeID != "" {
			writeJSON(w, map[string]string{"url": authURL.String()})
			return
		}

		target := authURL.String()
		if loginHint != "" {
			if hinted, err := ssoroute.WithLoginHint(target, loginHint); err == nil {
				target = hinted
			}
		}
		if loopMarker != "" {
			writeSSOLoopCookie(w, loopMarker, int(ssoroute.LoopWindow/time.Second))
		}
		if retry {
			if keyringPK != "" {
				keyed, err := keyringhandoff.WithKeyringPK(target, keyringPK)
				if err != nil {
					WriteError(w, r, http.StatusBadGateway, "invalid_endpoint", "invalid authorization endpoint")
					return
				}
				target = keyed
			}
			writeJSON(w, map[string]string{"authorizeUrl": target})
			return
		}
		http.Redirect(w, r, target, http.StatusFound)
	}
	handleOIDCFlow := func(w http.ResponseWriter, r *http.Request) { startOIDC(w, r, false) }
	mux.Handle("POST /api/v1/auth/oidc/login", http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startOIDC(w, r, true)
	})))
	mux.Handle("POST /api/v1/auth/oidc/step-up", auth.RequireAccount(db, http.HandlerFunc(handleOIDCFlow)))
	mux.Handle("GET /api/v1/auth/oidc/step-up/{id}", auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		session, _ := auth.SessionFromContext(r)
		var verified bool
		err := db.QueryRow(`SELECT verified FROM sso_stepup WHERE id=? AND session_id=? AND expires_at>?`, r.PathValue("id"), session.ID, time.Now().Unix()).Scan(&verified)
		if err != nil {
			WriteError(w, r, 403, "invalid_challenge", "restart the action")
			return
		}
		writeJSON(w, map[string]bool{"verified": verified})
	})))
	mux.Handle("DELETE /api/v1/auth/oidc/step-up/{id}", auth.RequireAccount(db, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.CheckCSRF(r) != nil {
			WriteError(w, r, 403, "csrf_failed", "CSRF validation failed")
			return
		}
		id := r.PathValue("id")
		if ids.Validate("rea", id) != nil {
			WriteError(w, r, 400, "invalid_challenge", "invalid challenge ID")
			return
		}
		session, _ := auth.SessionFromContext(r)
		if err := auth.CancelSSOStepUp(r.Context(), db, session, id, RequestID(r)); err != nil {
			WriteError(w, r, 500, "internal", "cancellation failed")
			return
		}
		w.WriteHeader(204)
	})))
	mux.HandleFunc("GET /api/v1/auth/oidc/login", handleOIDCFlow)
	mux.HandleFunc("GET /api/auth/oidc/login", handleOIDCFlow)
	mux.HandleFunc("GET /auth/oidc/login", handleOIDCFlow)

	// Handles OAuth redirect callback, verifies PKCE, exchanges code for token, mints session
	handleOIDCCallback := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		state := r.URL.Query().Get("state")
		cookie, cookieErr := r.Cookie(ssoCookieName)
		if strings.Contains(r.Header.Get("Accept"), "text/html") &&
			(strings.HasPrefix(state, browserSSOState) || (cookieErr == nil && strings.HasPrefix(cookie.Value, browserSSOState))) {
			w = &browserSSOResponse{ResponseWriter: w}
		}
		settings := ssoStore.Load()
		if !settings.Enabled || settings.IssuerURL == "" {
			WriteError(w, r, http.StatusServiceUnavailable, "sso_disabled", "Single Sign-On is not configured or disabled")
			return
		}

		code := r.URL.Query().Get("code")
		if state == "" {
			WriteError(w, r, http.StatusBadRequest, "invalid_request", "missing code or state")
			return
		}

		if cookieErr != nil || cookie.Value == "" {
			writeSpentCallback(w, r, db, "missing or expired SSO cookie")
			return
		}

		if cookie.Value != state {
			writeSpentCallback(w, r, db, "invalid SSO state")
			return
		}
		transaction, ok, err := transactions.take(state)
		if err != nil {
			// The one-use delete may have committed before the error: terminal, not retryable.
			writeSignInRestart(w, r, cfg, "sso.pending_take", err)
			return
		}
		clearCookie(w, ssoCookieName, true, !cfg.Server.DevInsecureCookies && isRequestSecure(r))
		sameSettings := transaction.Settings == settings
		if transaction.SettingsHash != "" {
			sameSettings = transaction.SettingsHash == ssoSettingsHash(settings)
		}
		if !ok || !sameSettings {
			writeSpentCallback(w, r, db, "expired or changed SSO login")
			return
		}
		if code == "" {
			WriteError(w, r, 400, "authorization_cancelled", "authorization was cancelled; return to "+appBrandName(isHostedRequest(r.Context(), db)))
			return
		}
		if transaction.Challenge != "" {
			current, err := auth.ResolveSession(db, r, time.Now())
			if err != nil && !auth.SignedOut(err) {
				// The state is already taken, so a replay cannot succeed: restart, never 403.
				writeSignInRestart(w, r, cfg, "sso.reauth_session", err)
				return
			}
			if err != nil || current.ID != transaction.ReauthSession.ID {
				WriteError(w, r, 403, "session_changed", "original session is no longer available")
				return
			}
		}
		codeVerifier := transaction.Verifier

		// Discovery, token exchange and JWKS are calls to the identity provider: no slot while they run.
		retake := yieldAdmission(r.Context())
		disc, err := sso.DiscoverEndpoints(r.Context(), settings.IssuerURL)
		if err != nil {
			writeLogged(w, r, http.StatusBadGateway, "discovery_failed", "identity provider unreachable", "sso.discovery", err)
			return
		}

		redirectURI := transaction.RedirectURI

		tok, err := sso.ExchangeCode(r.Context(), disc.TokenEndpoint, settings.ClientID, settings.ClientSecret, code, redirectURI, codeVerifier)
		if err != nil {
			writeLogged(w, r, http.StatusBadGateway, "exchange_failed", "identity provider refused the sign-in", "sso.exchange", err)
			return
		}

		claims, err := ssoStore.VerifyClaims(r.Context(), settings, disc, tok.IDToken, transaction.Nonce)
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
		// A confirmation for an export_only session keeps that session's server-recorded mark.
		exportOnly := transaction.Challenge != "" && transaction.ReauthSession.ExportOnly
		claims.ExportOnly = claims.ExportOnly || exportOnly
		if code, reason, err := tenancyRefusal(r.Context(), db, tenancy, claims, poller); errors.Is(err, errOrgUnknown) {
			writeOrgUnknown(w, r)
			return
		} else if err != nil {
			writeInternal(w, r, "auth.sso_tenancy", err)
			return
		} else if code != "" {
			recordAuditOutcome(db, "", "auth.sso_refused", "", claims.Subject, "denied", "reason="+reason, RequestID(r))
			WriteError(w, r, http.StatusForbidden, code, tenancyMessages[code])
			return
		}
		if tenancy.Multi() {
			claims.AppAdmin = claims.AppAdmin && claims.OrgID == tenancy.StaffOrg // N6
		}
		if claims.Keyring != nil && claims.Keyring.OrgID != claims.OrgID {
			WriteError(w, r, http.StatusBadGateway, "invalid_claims", "ID token verification failed")
			return
		}

		if transaction.Challenge != "" {
			now := time.Now().UTC()
			if !claims.FreshProof(transaction.Started, now) {
				WriteError(w, r, 403, "fresh_proof_required", "fresh ordinary authentication evidence required")
				return
			}
			deadline := transaction.Expires
			if claims.ValidUntil.Before(deadline) {
				deadline = claims.ValidUntil
			}
			identity := auth.SSOIdentity{FixedConfiguration: ssoStore.Fixed(), Issuer: settings.IssuerURL, ClientID: settings.ClientID, Subject: claims.Subject, SessionID: claims.SessionID, IssuedAt: claims.IssuedAt, AppAdmin: claims.AppAdmin, LoginExpires: deadline, ExportOnly: exportOnly, Started: transaction.Opened}
			err := auth.CompleteSSOStepUp(r.Context(), db, transaction.ReauthSession, transaction.Challenge, identity, claims.AuthTime, claims.Assurance, RequestID(r))
			if err != nil {
				if errors.Is(err, auth.ErrSSOLoginRejected) {
					WriteError(w, r, 403, "reauthentication_rejected", "session, account or authorization changed; restart the action")
				} else {
					WriteError(w, r, 500, "internal", "reauthentication unavailable")
				}
				return
			}
			name := appBrandName(tenancy.Multi())
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!doctype html><html lang=en><meta charset=utf-8><title>" + name + " confirmation</title><p>Identity confirmed. Return to " + name + " to finish the action.</p></html>"))
			return
		}

		if tenancy.Multi() && claims.AppAdmin && !provisionStaffAdmin(w, r, db, cfg, settings, tenancy, claims) {
			return
		}
		userID, kind, ok := provisionSSOUser(w, r, db, cfg, settings, tenancy, claims)
		if !ok {
			return
		}

		// Clear SSO state cookie
		clearCookie(w, ssoCookieName, true, !cfg.Server.DevInsecureCookies && isRequestSecure(r))

		// Mint KyNotes session
		deadline := transaction.Expires
		if claims.ValidUntil.Before(deadline) {
			deadline = claims.ValidUntil
		}
		minted, err := auth.MintSSOSession(r.Context(), db, w, userID, auth.SSOIdentity{FixedConfiguration: ssoStore.Fixed(), Issuer: settings.IssuerURL, ClientID: settings.ClientID, Subject: claims.Subject, SessionID: claims.SessionID, AppAdmin: claims.AppAdmin, IssuedAt: claims.IssuedAt, LoginExpires: deadline, ExportOnly: tenancy.Multi() && claims.ExportOnly, Started: transaction.Opened}, cfg.Server.DevInsecureCookies, RequestID(r))
		if err != nil {
			if errors.Is(err, auth.ErrSSOLoginRejected) {
				WriteError(w, r, 403, "sso_login_rejected", "restart Single Sign-On login")
				return
			}
			if storage.WriteBusy(err) {
				writeSignInRestart(w, r, cfg, "sso.mint", err)
				return
			}
			WriteError(w, r, http.StatusInternalServerError, "internal", "failed to create session")
			return
		}

		// A sign-in made as expired (auth.MintSSOSession) keeps the marker, so the next one doesn't start by itself.
		if hostedClient(tenancy) && strings.HasPrefix(state, browserSSOState) && minted.ExpiresAt.After(time.Now()) {
			writeSSOLoopCookie(w, "", -1)
		}
		if transaction.KeyringPK != "" {
			// handoff_expected is this server's reading of the signed token, never the browser's: only an
			// everyday member's authorization carries the claim. delivered is KyIdentity's own verdict, and
			// never counts for an export_only session, which opens the key it has and makes none.
			expected := claims.Keyring != nil && !claims.AppAdmin && kind != auth.KindAdmin
			binding := keyringhandoff.Binding{HandoffExpected: expected, Issuer: settings.IssuerURL, OrgID: claims.OrgID, UserID: claims.Subject, ClientID: settings.ClientID, RedirectURI: redirectURI, Code: code, Nonce: transaction.Nonce, KeyringPK: transaction.KeyringPK}
			if err := recordKeyringBinding(r.Context(), db, claims.OrgID, minted.ID, binding, expected && claims.Keyring.Delivered && !claims.ExportOnly, time.Now().UTC()); storage.WriteBusy(err) {
				writeSignInRestart(w, r, cfg, "sso.keyring_binding", err)
				return
			} else if err != nil {
				writeInternal(w, r, "sso.keyring_binding", err)
				return
			}
		}
		returnTo, safe := ssoroute.SafeReturnPath(transaction.ReturnTo)
		if !safe {
			http.Redirect(w, r, returnTo, http.StatusFound)
			return
		}
		w.Header().Set("Location", returnTo)
		w.WriteHeader(http.StatusFound)
	}
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", handleOIDCCallback)
	mux.HandleFunc("GET /api/auth/oidc/callback", handleOIDCCallback)
	mux.HandleFunc("GET /auth/oidc/callback", handleOIDCCallback)

	registerDirectorySync(mux, db, cfg, ssoStore)
}

// provisionStaffAdmin creates the administrator account of a verified identity that has none yet, at its
// first browser sign-in in multi mode: the token's organisation is the configured staff organisation and
// carries kynotes.admin (the caller reduced claims.AppAdmin to that), and the account is bound to issuer
// and subject. A user name in use is refused, never taken over, and a subject that was erased or that the
// directory last reported ended gets none. Everything else is provisionSSOUser's, which runs next: an
// account that exists is left to it.
func provisionStaffAdmin(w http.ResponseWriter, r *http.Request, db *sql.DB, cfg config.Config, settings sso.SSOSettings, tenancy storage.Tenancy, claims *sso.Claims) bool {
	fail := func(err error) bool {
		if storage.WriteBusy(err) {
			writeSignInRestart(w, r, cfg, "user.staff_provision", err)
		} else {
			writeInternal(w, r, "user.staff_provision", err)
		}
		return false
	}
	username := strings.ToLower(claims.Username)
	const known = `SELECT count(*) FROM users WHERE sso_issuer=? AND sso_subject=?`
	var n int
	if err := db.QueryRowContext(r.Context(), known, settings.IssuerURL, claims.Subject).Scan(&n); err != nil {
		return fail(err)
	} else if n != 0 {
		return true
	}
	id, err := ids.Mint("usr")
	if err != nil {
		return fail(err)
	}
	// No password opens this account: password sign-in is off here, and the columns need a value.
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	hash, err := auth.HashAuthSecret(hex.EncodeToString(secret))
	if err != nil {
		authBusy(w, r, "authentication temporarily unavailable")
		return false
	}
	refused := ""
	// The staff org's write lock orders this with erasure, disabling and a second first sign-in.
	err = dbTxContext(storage.OrgWrite(r.Context(), tenancy.StaffOrg), db, func(tx *sql.Tx) error {
		if err := tx.QueryRow(known, settings.IssuerURL, claims.Subject).Scan(&n); err != nil || n != 0 {
			return err
		}
		var erased, ended int
		if err := tx.QueryRow(`SELECT (SELECT count(*) FROM erased_subjects WHERE subject=?),(SELECT count(*) FROM sso_directory_state WHERE issuer=? AND subject=? AND active=0)`,
			claims.Subject, settings.IssuerURL, claims.Subject).Scan(&erased, &ended); err != nil {
			return err
		}
		switch {
		case storage.ReservedUsername(username):
			refused = "admin_username_taken"
			return nil
		case erased != 0:
			refused = "account_erased"
			return nil
		case ended != 0:
			refused = "account_disabled"
			return nil
		}
		now := time.Now().UTC().Format(time.RFC3339)
		res, err := tx.Exec(`INSERT INTO users(id,username,auth_secret_hash,login_salt,login_iterations,role,account_kind,status,sso_subject,sso_issuer,created_at,updated_at,org_id) VALUES(?,?,?,?,?,'admin','admin','active',?,?,?,?,?) ON CONFLICT(username) DO NOTHING`,
			id, username, hash, auth.SyntheticLoginSalt(cfg.Secrets.ServerSaltKey, username), auth.LoginIterations, claims.Subject, settings.IssuerURL, now, now, tenancy.StaffOrg)
		if err != nil {
			return err
		}
		if inserted, err := res.RowsAffected(); err != nil || inserted == 0 {
			refused = "admin_username_taken"
			return err
		}
		return storage.RecordAuditOutcomeTx(tx, "", "admin.user.create", "", id, "success", "kind=admin,source=sso", RequestID(r))
	})
	if err != nil {
		return fail(err)
	}
	if refused != "" {
		recordAuditOutcome(db, "", "auth.sso_admin_refused", "", claims.Subject, "denied", refused, RequestID(r))
		message := ssoKindMessages[refused]
		switch refused {
		case "account_erased":
			message = tenancyMessages[refused]
		case "account_disabled":
			message = "Account is disabled"
		}
		refuseSignIn(w, r, refused, message)
		return false
	}
	return true
}

// provisionSSOUser finds the account for a verified SSO identity, auto-provisioning it when the
// settings allow, and refuses (writing the response) a mismatched org, an administrator-kind mismatch,
// a taken username or a disabled account. Shared by the browser callback and the native exchange.
func provisionSSOUser(w http.ResponseWriter, r *http.Request, db *sql.DB, cfg config.Config, settings sso.SSOSettings, tenancy storage.Tenancy, claims *sso.Claims) (userID, kind string, ok bool) {
	// Every account an insert can collide with is found or refused by the checks before it, so the second
	// try settles it; the end is for a name or an account that comes and goes at the same moment.
	for range 3 {
		var raced bool
		if userID, kind, ok, raced = provisionSSOUserOnce(w, r, db, cfg, settings, tenancy, claims); !raced {
			return userID, kind, ok
		}
	}
	writeSignInRestart(w, r, cfg, "user.auto_provision", errors.New("another account was in the way at every try"))
	return "", "", false
}

// onNoAccountFound is a test-only hook between a first sign-in's look for the account and its other checks.
var onNoAccountFound atomic.Pointer[func()]

// provisionSSOUserOnce is one try. raced: the insert met an account the checks had not seen; nothing was
// written, neither to the database nor to w.
func provisionSSOUserOnce(w http.ResponseWriter, r *http.Request, db *sql.DB, cfg config.Config, settings sso.SSOSettings, tenancy storage.Tenancy, claims *sso.Claims) (userID, kind string, ok, raced bool) {
	var userStatus, userOrg string
	var err error
	// 1. Try finding user by sso_subject
	err = db.QueryRow(`SELECT id, status, account_kind, org_id FROM users WHERE sso_subject=? AND sso_issuer=?`, claims.Subject, settings.IssuerURL).Scan(&userID, &userStatus, &kind, &userOrg)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		WriteError(w, r, 500, "internal", "account lookup failed")
		return
	}
	// A known subject keeps its org; a token naming another is refused and changes nothing.
	if tenancy.Multi() && userID != "" && userOrg != claims.OrgID {
		recordAuditOutcome(db, userID, "auth.sso_refused", "", claims.Subject, "denied", "reason=org_mismatch", RequestID(r))
		WriteError(w, r, http.StatusForbidden, "org_mismatch", tenancyMessages["org_mismatch"])
		return
	}
	if refused := ssoKindRefusal(kind, claims.AppAdmin); refused != "" {
		recordAuditOutcome(db, userID, "auth.sso_admin_refused", "", claims.Subject, "denied", refused, RequestID(r))
		refuseSignIn(w, r, refused, ssoKindMessages[refused])
		return
	}

	// 3. Auto-provision if user does not exist
	if userID == "" {
		if hook := onNoAccountFound.Load(); hook != nil {
			(*hook)()
		}
		var occupied int
		// Not by this same person, whose other first sign-in may have made the account since step 1.
		if err := db.QueryRow(`SELECT count(*) FROM users WHERE username=? AND NOT (sso_issuer=? AND sso_subject=?)`, strings.ToLower(claims.Username), settings.IssuerURL, claims.Subject).Scan(&occupied); err != nil {
			WriteError(w, r, 500, "internal", "account lookup failed")
			return
		}
		if occupied != 0 || storage.ReservedUsername(claims.Username) {
			WriteError(w, r, 403, "account_link_required", "account must be linked by the trusted directory")
			return
		}
		if !settings.AutoProvision {
			WriteError(w, r, http.StatusForbidden, "user_not_found", "Account does not exist and auto-provisioning is disabled")
			return
		}

		userID, err = ids.Mint("usr")
		if err != nil {
			WriteError(w, r, http.StatusInternalServerError, "internal", "failed to mint user id")
			return
		}

		role := "user"
		userStatus = "active"

		dummyBytes := make([]byte, 32)
		_, _ = rand.Read(dummyBytes)
		dummySecret := hex.EncodeToString(dummyBytes)
		dummyHash, hashErr := auth.HashAuthSecret(dummySecret)
		if hashErr != nil {
			WriteError(w, r, 503, "auth_busy", "authentication temporarily unavailable")
			return
		}
		loginSalt := auth.SyntheticLoginSalt(cfg.Secrets.ServerSaltKey, claims.Username)
		now := time.Now().UTC().Format(time.RFC3339)

		org := storage.DefaultOrgID
		if tenancy.Multi() {
			org = claims.OrgID
		}
		refused, met := "", false
		// The org's write lock orders this with an erasure and a disabling.
		err = dbTxContext(storage.OrgWrite(context.Background(), org), db, func(tx *sql.Tx) error {
			var erased, ended int
			if err := tx.QueryRow(`SELECT (SELECT count(*) FROM erased_subjects WHERE subject=?),(SELECT count(*) FROM sso_directory_state WHERE issuer=? AND subject=? AND active=0)`,
				claims.Subject, settings.IssuerURL, claims.Subject).Scan(&erased, &ended); err != nil {
				return err
			}
			if tenancy.Multi() && erased != 0 {
				refused = "account_erased"
				return nil
			}
			if ended != 0 { // the database refuses the account too
				refused = "account_disabled"
				return nil
			}
			res, err := tx.Exec(`INSERT INTO users(id, username, auth_secret_hash, login_salt, login_iterations, role, account_kind, status, sso_subject, sso_issuer, created_at, updated_at, org_id) VALUES(?, ?, ?, ?, 600000, ?, 'user', 'active', ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
				userID, strings.ToLower(claims.Username), dummyHash, loginSalt, role, claims.Subject, settings.IssuerURL, now, now, org)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			met = n == 0
			return err
		})
		if storage.WriteBusy(err) {
			writeSignInRestart(w, r, cfg, "user.auto_provision", err)
			return
		} else if err != nil {
			writeInternal(w, r, "user.auto_provision", err)
			return
		}
		if refused != "" {
			message := "Account is disabled"
			if refused == "account_erased" {
				message = tenancyMessages[refused]
			}
			recordAuditOutcome(db, "", "auth.sso_refused", "", claims.Subject, "denied", "reason="+refused, RequestID(r))
			WriteError(w, r, http.StatusForbidden, refused, message)
			return
		}
		if met {
			// This person's other first sign-in has just made the account, or somebody else took the name:
			// the checks above take the one and refuse the other.
			return "", "", false, true
		}
		_ = storage.RecordAuditOutcomeContext(storage.OrgWrite(context.Background(), org), db, userID, "user.auto_provision", "", "", "success", "", RequestID(r))
	}

	if userStatus == storage.AccountPaused {
		WriteError(w, r, http.StatusForbidden, "org_not_active", tenancyMessages["org_not_active"])
		return
	}
	if userStatus != "active" {
		WriteError(w, r, http.StatusForbidden, "account_disabled", "Account is disabled")
		return
	}
	return userID, kind, true, false
}

// Keep the product's error envelope at the library middleware boundary.
type syncAuthWriter struct {
	http.ResponseWriter
	request  *http.Request
	rejected bool
}

func (w *syncAuthWriter) WriteHeader(status int) {
	if status == http.StatusUnauthorized {
		w.rejected = true
		WriteError(w.ResponseWriter, w.request, status, "invalid_signature", "invalid directory signature")
		return
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *syncAuthWriter) Write(b []byte) (int, error) {
	if w.rejected {
		return len(b), nil
	}
	return w.ResponseWriter.Write(b)
}

type ssoTransaction struct {
	ReauthSession                auth.Session
	Challenge                    string
	Started                      time.Time
	Opened                       time.Time // when this server began the sign-in (auth.SSOIdentity.Started)
	Verifier, Nonce, RedirectURI string
	ReturnTo                     string `json:",omitempty"`
	Settings                     sso.SSOSettings
	Expires                      time.Time
	SettingsHash                 string
	KeyringPK                    string `json:",omitempty"` // hosted keyring_pk flow: the browser's X-Wing public key
}

var (
	errSSOAddressBusy = errors.New("sso: this address holds its share of pending sign-ins")
	errSSOPendingFull = errors.New("sso: pending sign-ins are full")
)

// ssoPendingMax bounds the sign-ins one replica holds pending. A pending sign-in lives 5 minutes
// (10 with a keyring), so 20,000 is 2,000 to 4,000 starts a minute, far above a Monday sign-in
// wave; an entry is small. Full refuses new starts and never evicts one in flight. In shared mode
// replica_logins applies the same number install-wide (storage.LoginStateMax), so adding replicas
// does not multiply it.
const ssoPendingMax = storage.LoginStateMax

// ssoPendingPerClient bounds what one address (IPv6 /64) may hold pending on a replica: two
// minutes of its start bucket (600 by default), room for a 200-person office behind one NAT
// address to start twice each. Past it that address is refused until its sign-ins finish or expire.
func ssoPendingPerClient(cfg config.Config) int {
	return min(2*cfg.RateLimit.SSOStartPerMinute, ssoPendingMax)
}

// pendingSSO is one pending sign-in as this replica counts it. client is an iphash token (a
// keyed hash, rotated every 24 hours, held only in memory), never the address. tx is kept only
// in single mode; shared mode keeps the payload in replica_logins, with no address in it.
type pendingSSO struct {
	tx      ssoTransaction
	client  string
	expires time.Time
}

// ssoTransactions holds pending SSO sign-ins and counts them per address in memory. In shared
// mode the total is also capped install-wide by PutLogin, and each address's starts are limited
// install-wide by the shared sso_start_per_minute bucket (replica_rates), which bounds what one
// address can hold across replicas to about that rate times the 10-minute lifetime.
// ponytail: the per-address pending cap itself is per replica (an address spread over n replicas
// may hold n times perClient, within its shared start rate). Upgrade path: a shared, keyed
// per-address counter; replica_logins deliberately stores no address or hash of one.
type ssoTransactions struct {
	db        *sql.DB
	mu        sync.Mutex
	pending   map[string]pendingSSO
	counts    map[string]int
	swept     time.Time
	perClient int
	hasher    *iphash.Hasher
}

func newSSOTransactions(db *sql.DB, cfg config.Config) *ssoTransactions {
	return &ssoTransactions{db: db, pending: make(map[string]pendingSSO), counts: make(map[string]int), perClient: ssoPendingPerClient(cfg), hasher: iphash.New()}
}

// add admits one pending sign-in, or refuses it: errSSOAddressBusy when client's address holds
// perClient, errSSOPendingFull when the replica holds ssoPendingMax or, in shared mode, the install
// holds storage.LoginStateMax live ones. It never evicts another.
func (s *ssoTransactions) add(state, client string, tx ssoTransaction) error {
	shared, err := storage.SharedMode(s.db)
	if err != nil {
		return err
	}
	now := time.Now()
	key := s.hasher.HashBucket(client)
	entry := pendingSSO{client: key, expires: tx.Expires}
	if !shared {
		entry.tx = tx
	}
	s.mu.Lock()
	s.sweepLocked(now, time.Second)
	if s.counts[key] >= s.perClient || len(s.pending) >= ssoPendingMax {
		s.sweepLocked(now, 100*time.Millisecond) // at a cap: drop what expired before refusing
	}
	switch {
	case s.counts[key] >= s.perClient:
		s.mu.Unlock()
		return errSSOAddressBusy
	case len(s.pending) >= ssoPendingMax:
		s.mu.Unlock()
		return errSSOPendingFull
	}
	s.pending[state] = entry
	s.counts[key]++
	s.mu.Unlock()
	if !shared {
		return nil
	}
	tx.SettingsHash = ssoSettingsHash(tx.Settings)
	tx.Settings = sso.SSOSettings{}
	payload, err := json.Marshal(tx)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), ssoStateTimeout)
		defer cancel()
		err = storage.PutLogin(ctx, s.db, state, payload, time.Until(tx.Expires))
		if errors.Is(err, storage.ErrLoginStateFull) {
			err = errSSOPendingFull
		}
	}
	if err != nil {
		s.mu.Lock()
		s.dropLocked(state)
		s.mu.Unlock()
	}
	return err
}

// sweepLocked drops expired entries, at most once per every. Callers hold s.mu.
func (s *ssoTransactions) sweepLocked(now time.Time, every time.Duration) {
	if now.Sub(s.swept) < every {
		return
	}
	s.swept = now
	for state, p := range s.pending {
		if !now.Before(p.expires) {
			s.dropLocked(state)
		}
	}
}

// dropLocked forgets one pending sign-in and its address's count. Callers hold s.mu.
func (s *ssoTransactions) dropLocked(state string) (pendingSSO, bool) {
	p, ok := s.pending[state]
	if !ok {
		return p, false
	}
	delete(s.pending, state)
	if s.counts[p.client]--; s.counts[p.client] <= 0 {
		delete(s.counts, p.client)
	}
	return p, true
}

// writeSpentCallback answers a callback whose one-use state is gone or belongs to another
// sign-in: the Back button, a bookmark or a restored tab replaying a finished callback. A
// browser page load goes to the app when this browser already has a valid session, else to the
// sign-in screen's "start sign-in again" state, which never starts a sign-in by itself, so
// neither target can lead back here. Nothing from the query string is echoed. Other callers
// keep the 400 invalid_state error.
func writeSpentCallback(w http.ResponseWriter, r *http.Request, db *sql.DB, message string) {
	if !browserNavigation(r) {
		WriteError(w, r, http.StatusBadRequest, "invalid_state", message)
		return
	}
	target := "/?sso_failed=1"
	if db != nil {
		if _, err := auth.CheckSession(db, r, time.Now().UTC()); err == nil {
			target = "/"
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// browserNavigation reports a top-level page load. Browsers send Sec-Fetch-Mode on every
// navigation, including Back, bookmarks and restored tabs; fetch and native callers do not
// send "navigate". Older browsers without it are recognised by asking for HTML.
func browserNavigation(r *http.Request) bool {
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" {
		return mode == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// writeSignInBusy answers a sign-in start whose pending-state store could not finish. Nothing
// was consumed yet, so it is retryable: 503 with Retry-After.
func writeSignInBusy(w http.ResponseWriter, r *http.Request, event string, err error) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Cache-Control", "no-store")
	writeLogged(w, r, http.StatusServiceUnavailable, "unavailable", "sign-in temporarily unavailable", event, err)
}

// writeSignInRestart ends a sign-in that failed after its one-use state was consumed (the take
// itself, or an org write on the callback or native exchange that hit lock_timeout behind an
// install-wide writer). Replaying the same callback could only find no state, so it is terminal:
// clear the state cookie and ask for a fresh sign-in, no-store and no Retry-After, never a 500.
func writeSignInRestart(w http.ResponseWriter, r *http.Request, cfg config.Config, event string, err error) {
	secure := !cfg.Server.DevInsecureCookies && requestScheme(r, forwardedFromProxy(cfg)(r)) == "https"
	clearCookie(w, ssoCookieName, true, secure)
	w.Header().Set("Cache-Control", "no-store")
	writeLogged(w, r, http.StatusBadRequest, "invalid_state", "sign-in could not be completed; start sign-in again", event, err)
}

// ssoStateTimeout bounds one pending-login row write or take. Both are single-row atomic
// statements with no writer gate, so no lock wait sits inside this budget: only a pool
// connection and the statement itself on a slow or CPU-starved replica, which it rides out.
const ssoStateTimeout = 5 * time.Second

func (s *ssoTransactions) take(state string) (ssoTransaction, bool, error) {
	shared, err := storage.SharedMode(s.db)
	if err != nil {
		return ssoTransaction{}, false, err
	}
	s.mu.Lock()
	p, ok := s.dropLocked(state) // another replica's start stays counted there until it expires
	s.mu.Unlock()
	if shared {
		ctx, cancel := context.WithTimeout(context.Background(), ssoStateTimeout)
		defer cancel()
		raw, ok, err := storage.TakeLogin(ctx, s.db, state)
		if err != nil || !ok {
			return ssoTransaction{}, false, err
		}
		var tx ssoTransaction
		if err := json.Unmarshal(raw, &tx); err != nil {
			return tx, false, err
		}
		return tx, true, nil
	}
	return p.tx, ok && time.Now().Before(p.expires), nil
}

// A pending PKCE flow binds configuration without copying environment secrets into its row.
func ssoSettingsHash(settings sso.SSOSettings) string {
	raw, _ := json.Marshal(settings)
	return storage.StateHash(string(raw))
}
