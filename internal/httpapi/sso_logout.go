package httpapi

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/oidcverify"
	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/orgsync"
	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

func registerSSOLogout(mux RouteMux, db *sql.DB, store *sso.Store, cfg config.Config, poller *orgsync.Poller) {
	failures := newLimiter()
	failures.db, failures.namespace = db, "logout-failures"
	proxies := parseTrustedProxies(cfg.Server.TrustedProxies)
	reject := func(w http.ResponseWriter, r *http.Request, status int, message string) {
		limit := cfg.RateLimit.LoginPerMinute
		if ok, err := failures.allow(rateLimitClientIP(r, cfg.Server.BehindProxy, proxies), float64(limit)/60, limit, time.Now()); err != nil {
			writeUnavailable(w, r, "rate_limit", err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			WriteError(w, r, 429, "rate_limited", "invalid logout requests rate limited")
			return
		}
		WriteError(w, r, status, "invalid_logout", message)
	}
	mux.HandleFunc("POST /api/v1/auth/oidc/backchannel-logout", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/x-www-form-urlencoded" {
			reject(w, r, 400, "form-encoded logout token required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if err = r.ParseForm(); err != nil {
			status := 400
			var oversized *http.MaxBytesError
			if errors.As(err, &oversized) {
				status = 413
			}
			reject(w, r, status, "invalid logout request")
			return
		}
		values := r.PostForm["logout_token"]
		if len(values) != 1 || values[0] == "" {
			reject(w, r, 400, "one logout token required")
			return
		}
		settings := store.Load()
		retake := yieldAdmission(r.Context()) // it may read KyIdentity's keys: no slot meanwhile
		c, err := store.VerifyLogout(r.Context(), settings, values[0])
		if !retake() {
			writeAdmissionBusy(w, r)
			return
		}
		if err != nil {
			reject(w, r, 400, "invalid logout token")
			return
		}
		org, reason := logoutContext(values[0])
		stop := reason == reasonOrgNotActive
		if stop { // another org's stop, or one that names none, is not the account's: it revokes like any logout
			stop, err = logoutOrgOwn(r.Context(), db, c, org)
		}
		keep := false
		if stop && err == nil { // an export was open to them, and KyIdentity ends it: whatever is mirrored here
			if err = auth.EndExportSignIns(r.Context(), db, c, settings.ClientID, RequestID(r), store.Fixed()); errors.Is(err, auth.ErrSSOLogoutRejected) {
				WriteError(w, r, 400, "invalid_logout", "invalid logout token")
				return
			}
		}
		if stop && err == nil {
			if err = refreshStoppedOrg(r.Context(), db, poller, settings.IssuerURL, c.Subject); err == nil {
				keep, err = logoutAlreadyRefused(r.Context(), db, c)
			}
		}
		if err != nil {
			w.Header().Set("Retry-After", "30")
			WriteError(w, r, 503, "unavailable", "the organisation's status could not be read; send this again")
			return
		}
		if keep {
			recordAuditOutcome(db, "", "auth.sso_logout", "", c.JWTID, "success", "org_not_active,kept", RequestID(r))
			writeJSON(w, map[string]string{"status": "org_not_active"})
			return
		}
		if err = auth.ApplySSOLogout(r.Context(), db, c, settings.ClientID, RequestID(r), store.Fixed(), stop || reason == "sign_in_again", stop); err != nil {
			if errors.Is(err, auth.ErrSSOLogoutRejected) {
				WriteError(w, r, 400, "invalid_logout", "invalid logout token")
			} else {
				WriteError(w, r, 500, "logout_failed", "logout was not committed")
			}
			return
		}
		auditLogoutOrg(db, settings.IssuerURL, c.Subject, org, RequestID(r))
		writeJSON(w, map[string]string{"status": "logged_out"})
	})
}

// reasonOrgNotActive is KyIdentity's ky_reason for access that ends with the organisation's, not the
// person's: suspended, deletion scheduled, or this app turned off. Nothing is revoked for it. The
// export_only sign-ins it names end as expired in any case (auth.EndExportSignIns); the others
// are kept if this server refuses them already (logoutAlreadyRefused), else they expire.
const reasonOrgNotActive = "org_not_active"

// logoutContext reads the org_id and ky_reason claims of a logout token whose signature is verified.
func logoutContext(token string) (org, reason string) {
	var claims struct {
		OrgID  string `json:"org_id"`
		Reason string `json:"ky_reason"`
	}
	if parts := strings.Split(token, "."); len(parts) == 3 {
		if payload, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			_ = json.Unmarshal(payload, &claims)
		}
	}
	return claims.OrgID, claims.Reason
}

// usersOfSID is the accounts with a sign-in of an issuer's sid; it takes both three times. A push
// subscription outlives its session's row and still names the sign-in. They are one person's, in one
// org: KyIdentity draws a random sid for each client and session (EnsureClientSession), a session has one
// person, and a person's org never changes.
const usersOfSID = `(SELECT user_id FROM sessions WHERE sso_issuer=? AND sso_sid=? UNION SELECT user_id FROM devices WHERE sso_issuer=? AND sso_sid=? UNION SELECT user_id FROM web_push_subscriptions WHERE sso_issuer=? AND sso_sid=?)`

// logoutOrgOwn reports whether org is the org of every account the token names, by subject or, without
// one, by the sid of its sign-ins. Every account has an org, so a token that names none never matches
// one. Single mode has no orgs: it always is.
func logoutOrgOwn(ctx context.Context, db *sql.DB, c oidcverify.LogoutClaims, org string) (bool, error) {
	tenancy, err := storage.TenancyOf(db)
	if err != nil || !tenancy.Multi() {
		return err == nil, err
	}
	named, args := `sso_subject=?`, []any{c.Issuer, org, c.Subject}
	if c.Subject == "" {
		named, args = `id IN `+usersOfSID, []any{c.Issuer, org, c.Issuer, c.SessionID, c.Issuer, c.SessionID, c.Issuer, c.SessionID}
	}
	var others int
	err = db.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE sso_issuer=? AND org_id<>? AND `+named, args...).Scan(&others)
	return err == nil && others == 0, err
}

// logoutAlreadyRefused reports whether the org or the person an org_not_active logout names is refused
// here anyway, so their sign-ins can wait for the return. If both still look active, the person's own
// update is late or lost, and keeping the sign-in would keep it working.
func logoutAlreadyRefused(ctx context.Context, db *sql.DB, c oidcverify.LogoutClaims) (bool, error) {
	named, args := `u.sso_subject=?`, []any{c.Issuer, c.Subject}
	if c.Subject == "" {
		named, args = `u.id IN `+usersOfSID, []any{c.Issuer, c.Issuer, c.SessionID, c.Issuer, c.SessionID, c.Issuer, c.SessionID}
	}
	var accounts, unknown, served int
	err := db.QueryRowContext(ctx, `SELECT count(*),COALESCE(SUM(CASE WHEN a.org=2 THEN 1 ELSE 0 END),0),COALESCE(SUM(CASE WHEN a.org=1 AND a.status='active' THEN 1 ELSE 0 END),0)
 FROM (SELECT u.status AS status,`+storage.OrgState("u.org_id")+` AS org FROM users u WHERE u.sso_issuer=? AND `+named+`) a`, args...).Scan(&accounts, &unknown, &served)
	if err == nil && unknown > 0 {
		err = errOrgUnknown
	}
	return err == nil && accounts > 0 && served == 0, err
}

// orgAskWait bounds how long a logout waits for its org's status; a test may set it.
var orgAskWait = 5 * time.Second

// refreshStoppedOrg makes sure a stop KyIdentity just announced is mirrored before the logout is
// answered: from then on the org's sessions and devices answer 403 org_not_active, and are kept. A
// single-tenant server mirrors no org: there the person's own directory update pauses them.
func refreshStoppedOrg(ctx context.Context, db *sql.DB, poller *orgsync.Poller, issuer, subject string) error {
	tenancy, err := storage.TenancyOf(db)
	if err != nil || !tenancy.Multi() {
		return err
	}
	var state int
	err = db.QueryRowContext(ctx, `SELECT `+storage.OrgState("u.org_id")+` FROM users u WHERE u.sso_issuer=? AND u.sso_subject=?`, issuer, subject).Scan(&state)
	// An org already known as stopped needs no read. KyIdentity delivers one logout at a time per app,
	// so each of a big org's would cost its own. If the org was deleted meanwhile, the next poll says
	// so within about a minute, and the logouts of a deletion carry no reason: they revoke.
	if err == nil && (state == storage.OrgStateStopped || state == storage.OrgStateDeleted) {
		return nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if poller == nil {
		return errOrgUnknown
	}
	retake := yieldAdmission(ctx) // a large org's logouts wait here together: no slot while they do
	wait, cancel := context.WithTimeout(ctx, orgAskWait)
	defer cancel()
	if err = poller.Refresh(wait); err == nil && !retake() {
		err = errAdmissionBusy
	}
	return err
}

// auditLogoutOrg: in multi mode a logout token whose org_id is missing or not the account's
// still ends the sessions (logout only takes access away) and is audited auth.sso_org_mismatch
// (tenancy spec, Back-channel logout).
func auditLogoutOrg(db *sql.DB, issuer, subject, org, requestID string) {
	tenancy, err := storage.TenancyOf(db)
	if err != nil || !tenancy.Multi() || subject == "" {
		return
	}
	var account string
	if db.QueryRow(`SELECT org_id FROM users WHERE sso_issuer=? AND sso_subject=?`, issuer, subject).Scan(&account) != nil {
		return
	}
	if org != account {
		recordAuditOutcome(db, "", "auth.sso_org_mismatch", "", subject, "success", "logout_applied", requestID)
	}
}
