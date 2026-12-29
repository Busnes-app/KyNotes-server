package httpapi

import (
	"context"
	"database/sql"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
	"github.com/Busnes-app/kynotes-server/internal/config"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

type bucket struct {
	tokens float64
	last   time.Time
}

type limiter struct {
	db        *sql.DB
	namespace string
	mu        sync.Mutex
	buckets   map[string]bucket
}

func newLimiter() *limiter { return &limiter{buckets: make(map[string]bucket)} }

// allow spends one request of key's budget. An error means the database could not answer: the caller
// refuses with writeUnavailable, not as a limit reached.
func (l *limiter) allow(key string, rate float64, burst int, now time.Time) (bool, error) {
	shared, err := storage.SharedMode(l.db)
	if err != nil {
		return false, err
	}
	if shared {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return storage.AllowRate(ctx, l.db, l.namespace, key, burst, rate)
	}
	return l.allowLocal(key, rate, burst, now), nil
}

func (l *limiter) allowChallenge(ctx context.Context, tx *sql.Tx, key string, rate float64, burst int) bool {
	if l.db != nil && storage.IsPostgres(l.db) {
		tenancy, err := storage.TenancyOfContext(ctx, tx)
		if err != nil {
			return false
		}
		if tenancy.Multi() {
			ok, err := storage.AllowRate(ctx, tx, l.namespace, key, burst, rate)
			return err == nil && ok
		}
	}
	return l.allowLocal(key, rate, burst, time.Now().UTC())
}

func (l *limiter) allowLocal(key string, rate float64, burst int, now time.Time) bool {
	if rate <= 0 || burst <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b.last.IsZero() {
		b.tokens = float64(burst)
		b.last = now
	}
	b.tokens += now.Sub(b.last).Seconds() * float64(rate)
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	b.last = now
	if b.tokens < 1 {
		l.buckets[key] = b
		return false
	}
	b.tokens--
	l.buckets[key] = b
	return true
}

// canonicalAPIPath rewrites the unversioned /api/… alias of a route onto its
// /api/v1/… spelling so both are matched by the same rule.
func canonicalAPIPath(p string) string {
	if strings.HasPrefix(p, "/api/") && !strings.HasPrefix(p, "/api/v1/") {
		return "/api/v1/" + strings.TrimPrefix(p, "/api/")
	}
	return p
}

func rateLimitMiddleware(cfg config.Config, db *sql.DB, next http.Handler) http.Handler {
	return rateLimitMiddlewareWith(cfg, db, loadExemptNetworks(cfg, db, nil), next)
}

func rateLimitMiddlewareWith(cfg config.Config, db *sql.DB, exempt *exemptNetworks, next http.Handler) http.Handler {
	l := newLimiter()
	l.db, l.namespace = db, "http"
	proxies := parseTrustedProxies(cfg.Server.TrustedProxies)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, rate, label := 0, 0, ""
		// Every /api/v1/… route is also served at /api/…, so match the canonical
		// spelling. Keying on "v1" alone lets a caller opt out of the limit.
		path := canonicalAPIPath(r.URL.Path)
		switch {
		case path == "/api/v1/auth/oidc/backchannel-logout":
			// The receiver throttles failed verification; valid issuer bursts must pass.
			next.ServeHTTP(w, r)
			return
		case path == "/api/v1/auth/oidc/login" || path == "/auth/oidc/login":
			// Starting SSO only redirects to the identity provider, which checks credentials and
			// throttles them. A whole office shares one NAT address, so this bucket is sized for
			// users, not guesses; what each start stores is bounded per address in ssoTransactions.
			limit, rate, label = cfg.RateLimit.SSOStartPerMinute, cfg.RateLimit.SSOStartPerMinute, "oidc"
		case r.Method == http.MethodPost && path == "/api/v1/auth/sso/keyring-binding":
			// Claims a binding: login_per_minute per signed-in account. A native device sends no
			// session, so here it meets only the address ceiling below; its handler applies the
			// per-account limit once the device credential is verified.
			limit, rate, label = cfg.RateLimit.LoginPerMinute, cfg.RateLimit.LoginPerMinute, "keyring-binding"
		case path == "/api/v1/auth/sign-in-route":
			// Answers only from the configured SSO domains, never from accounts.
			limit, rate, label = cfg.RateLimit.SSOStartPerMinute, cfg.RateLimit.SSOStartPerMinute, "sso-route"
		case path == "/api/v1/auth/login" || path == "/api/v1/auth/login-params":
			limit, rate, label = cfg.RateLimit.LoginPerMinute, cfg.RateLimit.LoginPerMinute, "login"
		case path == "/api/v1/auth/oidc/step-up" || path == "/api/v1/auth/step-up" || path == "/api/v1/auth/password" || path == "/api/v1/auth/login-upgrade" || path == "/api/v1/auth/recover":
			limit, rate, label = cfg.RateLimit.LoginPerMinute, cfg.RateLimit.LoginPerMinute, "auth"
		case path == "/api/v1/devices/pairing-token":
			limit, rate, label = cfg.RateLimit.PairingPerHour, cfg.RateLimit.PairingPerHour, "pairing"
		case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/v1/containers/") && strings.HasSuffix(path, "/invitations"):
			// Bounds how fast one account can learn whether user IDs are live by inviting them.
			limit, rate, label = cfg.RateLimit.InvitationPerHour, cfg.RateLimit.InvitationPerHour, "invitation"
		case path == "/api/v1/suite/people":
			// Each search asks KyIdentity, whose own limit all accounts of this server share.
			limit, rate, label = 60, 60, "people"
		case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/v1/invitations/") && strings.HasSuffix(path, "/accept"):
			// Its own bucket at the same rate: bounds guessing and the refusal audit rows a caller can write.
			limit, rate, label = cfg.RateLimit.InvitationPerHour, cfg.RateLimit.InvitationPerHour, "accept"
		case r.Method != http.MethodGet && (path == "/api/v1/me/identity" || path == "/api/v1/me/identity/pq-upgrade" || path == "/api/v1/me/identity/keyring" || strings.HasPrefix(path, "/api/v1/me/identity/recovery")):
			// Creating or resetting the identity, replacing its keyring copy, setting or fetching its recovery-code copy: a handful an hour
			// bounds resets, fetches and audit rows. ponytail: reuses pairing_per_hour; upgrade path is a
			// dedicated recovery_per_hour key.
			limit, rate, label = cfg.RateLimit.PairingPerHour, cfg.RateLimit.PairingPerHour, "recovery"
		case r.Method == http.MethodPost && path == "/api/v1/me/link-requests":
			// Linking a browser is device pairing: the same per-account hourly budget.
			limit, rate, label = cfg.RateLimit.PairingPerHour, cfg.RateLimit.PairingPerHour, "link"
		case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/v1/me/link-requests/") && strings.HasSuffix(path, "/collect"):
			// The newcomer polls every four seconds: three live requests make 45 a minute.
			limit, rate, label = cfg.RateLimit.LinkPollPerMinute, cfg.RateLimit.LinkPollPerMinute, "link-poll"
		case r.Method != http.MethodGet && strings.HasPrefix(path, "/api/v1/me/link-requests/"):
			// Claim, reveal, approve and cancel: a ceremony needs a handful; bounds refusal audit rows.
			limit, rate, label = cfg.RateLimit.LoginPerMinute, cfg.RateLimit.LoginPerMinute, "link-step"
		case r.Method == http.MethodPost && path == "/api/v1/share-links":
			// Each sealed link stores up to 12 MB until it expires. ponytail: reuses invitation_per_hour;
			// upgrade path is a dedicated share_per_hour key.
			limit, rate, label = cfg.RateLimit.InvitationPerHour, cfg.RateLimit.InvitationPerHour, "share"
		case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/v1/objects/") && strings.HasSuffix(path, "/comments"):
			// ponytail: reuses upload_per_minute; upgrade path is a dedicated comment_per_minute key.
			limit, rate, label = cfg.RateLimit.UploadPerMinute, cfg.RateLimit.UploadPerMinute, "comment"
		case (strings.HasPrefix(path, "/api/v1/containers/") && strings.HasSuffix(path, "/uploads")) || strings.HasPrefix(path, "/api/v1/uploads/"):
			limit, rate, label = cfg.RateLimit.UploadPerMinute, cfg.RateLimit.UploadPerMinute, "upload"
		}
		refill := float64(rate) / 60
		if label == "pairing" || label == "invitation" || label == "accept" || label == "link" || label == "recovery" || label == "share" {
			refill = float64(rate) / 3600
		}
		ip := rateLimitClientIP(r, cfg.Server.BehindProxy, proxies)
		identity := ip
		reqCtx := r.Context()
		if db != nil && auth.HasDeviceHeaders(r) && (label == "upload" || label == "comment" || path == "/api/v1/me/identity") {
			// A route a native device reaches is the device's: its person's bucket, shared with their
			// browser, once the credential is verified. Any other route keeps its session's bucket.
			if d, ok := auth.CheckDevice(db, r.WithContext(auth.WithClientIP(r.Context(), ip)), time.Now().UTC()); ok {
				identity = d.UserID
			}
		} else if label != "" && label != "login" && label != "oidc" && label != "sso-route" && db != nil {
			if uid, ok := auth.CachedSessionUserID(r, db); ok {
				identity = uid
			} else if s, sctx, err := auth.ResolveSessionCached(db, r, time.Now().UTC()); err == nil {
				identity = s.UserID
				reqCtx = sctx
			}
		}
		if label == "keyring-binding" && identity == ip {
			limit = cfg.RateLimit.SSOStartPerMinute
			refill = float64(limit) / 60
		}
		// An office network skips only the per-IP sign-in buckets: login, OIDC start, the SSO
		// route lookup and the sessionless auth routes (recover). It draws on one shared office budget per bucket
		// instead, and meets its per-IP bucket again once that is spent. Lockouts and every
		// per-account bucket still apply.
		officeExempt := false
		if identity == ip && (label == "login" || label == "oidc" || label == "sso-route" || label == "auth") {
			if addr, ok := exempt.office(r, cfg.Server.BehindProxy, proxies); ok {
				allowed, err := l.allow(label+"\x00office", officeBudget/60.0, officeBudget, time.Now().UTC())
				if err != nil {
					writeUnavailable(w, r, "rate_limit", err)
					return
				}
				if allowed {
					exempt.list.Load().Exempt(addr) // counted only when the per-IP bucket was skipped
					officeExempt = true
				}
			}
		}
		if label != "" && !officeExempt {
			if allowed, err := l.allow(label+"\x00"+identity, refill, limit, time.Now().UTC()); err != nil {
				writeUnavailable(w, r, "rate_limit", err)
				return
			} else if !allowed {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(1/refill))))
				WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
				return
			}
		}
		// SSO step-up challenges are minted by whatever route asked for one: their own bucket at the login rate.
		challenge := float64(cfg.RateLimit.LoginPerMinute) / 60
		ctx := auth.WithChallengeLimit(auth.WithClientIP(reqCtx, ip), func(tx *sql.Tx, userID string) bool {
			if l.allowChallenge(r.Context(), tx, "challenge\x00"+userID, challenge, cfg.RateLimit.LoginPerMinute) {
				return true
			}
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(1/challenge))))
			return false
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func parseTrustedProxies(cidrs []string) []*net.IPNet {
	var networks []*net.IPNet
	for _, cidr := range cidrs {
		if network, err := config.ParseTrustedProxy(cidr); err == nil {
			networks = append(networks, network)
		}
	}
	return networks
}

// Walk from the trusted immediate peer toward the client. A sender cannot select
// its bucket by prepending forged addresses. Invalid suffixes fall back to the peer.
func rateLimitClientIP(r *http.Request, behindProxy bool, proxies []*net.IPNet) string {
	if ip := resolvedClientIP(r, behindProxy, proxies); ip != nil {
		return auth.NormalizeIP(ip)
	}
	return auth.ClientIP(r)
}

// Keep the exact resolved address separate from IPv6 /64 rate-limit grouping.
func resolvedClientIP(r *http.Request, behindProxy bool, proxies []*net.IPNet) net.IP {
	if !behindProxy || !trusted(remoteIP(r), proxies) {
		return remoteIP(r)
	}
	chain := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(chain) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(chain[i]))
		if ip == nil {
			return remoteIP(r)
		}
		if !trusted(ip, proxies) {
			return ip
		}
	}
	return remoteIP(r)
}
