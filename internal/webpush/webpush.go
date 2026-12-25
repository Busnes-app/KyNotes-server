// Package webpush sends content-free Web Push (RFC 8030) with VAPID (RFC 8292) for opt-in task
// reminders. A push carries no payload: it only wakes the browser, which shows a fixed text.
package webpush

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/keyfile"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

const (
	// Timeout bounds one push request, connection included.
	Timeout = 5 * time.Second
	// MaxEndpoint bounds a stored endpoint URL.
	MaxEndpoint = 2048
	tokenLife   = time.Hour
	// retryFor is how long a reminder whose push failed transiently is retried.
	retryFor = time.Hour
	// ponytail: RFC 8292 wants the operator's contact; Apple refuses localhost subjects with
	// BadJwtToken, so this names the project. Upgrade path: a push.vapid_subject config field.
	subject = "https://github.com/Busnes-app/kynotes-server"
)

// pushHosts are the browser push services. An endpoint host must be one of them or a subdomain.
var pushHosts = []string{"fcm.googleapis.com", "updates.push.services.mozilla.com", "push.services.mozilla.com", "web.push.apple.com", "notify.windows.com"}

var ErrEndpoint = errors.New("not a browser push service endpoint")

// ErrKeys is a subscription's keys no browser makes.
var ErrKeys = errors.New("invalid push subscription keys")

// KeysHash checks a subscription's keys as the browser gives them (p256dh a P-256 public key, auth 16
// bytes, base64url) and returns their hash. It is "" when the browser sends neither.
func KeysHash(p256dh, auth string) (string, error) {
	if p256dh == "" && auth == "" {
		return "", nil
	}
	pub, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p256dh, "="))
	if err != nil {
		return "", ErrKeys
	}
	if _, err := ecdh.P256().NewPublicKey(pub); err != nil {
		return "", ErrKeys
	}
	secret, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(auth, "="))
	if err != nil || len(secret) != 16 {
		return "", ErrKeys
	}
	sum := sha256.Sum256(append(pub, secret...))
	return hex.EncodeToString(sum[:]), nil
}

// ParseEndpoint accepts only https to a known push service on its default port, with no userinfo,
// so a subscription can never point the server's requests anywhere else.
func ParseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > MaxEndpoint || u.String() != raw || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.Host != u.Hostname() || !strings.HasPrefix(u.Path, "/") {
		return nil, ErrEndpoint
	}
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		return nil, ErrEndpoint
	}
	for _, h := range pushHosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return u, nil
		}
	}
	return nil, ErrEndpoint
}

// LoadKey loads, or creates on first start, the VAPID P-256 key at <dataDir>/secrets/vapid.key.
func LoadKey(dataDir string) (*ecdsa.PrivateKey, error) {
	dir := filepath.Join(dataDir, "secrets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	raw, err := keyfile.LoadOrCreateEncoded(filepath.Join(dir, "vapid.key"), 32, keyfile.Base64)
	if err != nil {
		return nil, err
	}
	// A random 32 bytes is a valid scalar except with probability about 2^-32; such a file is refused.
	return ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
}

type Sender struct {
	key    *ecdsa.PrivateKey
	public string
	Client *http.Client
	// Allow overrides ParseEndpoint at send time; only tests set it, to reach an httptest server.
	Allow func(endpoint string) bool
}

func New(key *ecdsa.PrivateKey) (*Sender, error) {
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	return &Sender{key: key, public: base64.RawURLEncoding.EncodeToString(pub), Client: NewClient(http.DefaultTransport)}, nil
}

// NewClient never follows a redirect and gives up after Timeout.
func NewClient(transport http.RoundTripper) *http.Client {
	return &http.Client{Transport: transport, Timeout: Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// PublicKey is the uncompressed P-256 point, base64url without padding (applicationServerKey).
func (s *Sender) PublicKey() string { return s.public }

func b64json(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Token is the ES256 VAPID JWT for one push service origin.
func (s *Sender) Token(audience string, now time.Time) (string, error) {
	signing := b64json(map[string]string{"typ": "JWT", "alg": "ES256"}) + "." + b64json(map[string]any{"aud": audience, "exp": now.Add(tokenLife).Unix(), "sub": subject})
	digest := sha256.Sum256([]byte(signing))
	r, sig, err := ecdsa.Sign(rand.Reader, s.key, digest[:])
	if err != nil {
		return "", err
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	sig.FillBytes(raw[32:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}

type outcome int

const (
	delivered outcome = iota
	gone              // 404/410: the subscription no longer exists
	transient         // network error, 429 or 5xx: worth another try
	refused           // any other answer
)

// send posts one empty push to endpoint.
func (s *Sender) send(ctx context.Context, endpoint string, now time.Time) outcome {
	allowed := s.Allow
	if allowed == nil {
		allowed = func(e string) bool { _, err := ParseEndpoint(e); return err == nil }
	}
	u, err := url.Parse(endpoint)
	if err != nil || !allowed(endpoint) {
		return refused
	}
	token, err := s.Token(u.Scheme+"://"+u.Host, now)
	if err != nil {
		return transient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return refused
	}
	req.Header.Set("TTL", "3600")
	req.Header.Set("Urgency", "high")
	req.Header.Set("Authorization", "vapid t="+token+", k="+s.public)
	res, err := s.Client.Do(req)
	if err != nil {
		return transient
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	res.Body.Close()
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return delivered
	case res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone:
		return gone
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		return transient
	}
	return refused
}

// remindable is SQL over u: the account's due reminders are handled now. While its org is stopped, or
// this app is off for it (storage.AccountPaused), they wait. Read again where they are deleted: a
// pause or a stop may have committed since they were picked.
var remindable = `(u.status<>'` + storage.AccountPaused + `' AND ` + storage.OrgServes("u.org_id") + `)`

// Fire sends one empty push to every subscription of each active account with a reminder due at
// now, however many are due, then deletes those reminders (one-shot). Only when every
// send it tried failed transiently are they kept, for retryFor after the oldest came due.
// ponytail: one account at a time, each request up to Timeout. Upgrade path: a bounded worker pool.
func (s *Sender) Fire(ctx context.Context, db *sql.DB, now time.Time) error {
	shared, err := storage.SharedMode(db)
	if err != nil {
		return err
	}
	if shared {
		return s.fireClaimed(ctx, db, now)
	}
	cutoff := now.UTC().Format(time.RFC3339)
	rows, err := db.QueryContext(ctx, `SELECT r.user_id,MIN(r.at),u.status='active' FROM reminders r JOIN users u ON u.id=r.user_id WHERE r.at<=? AND `+remindable+` GROUP BY r.user_id,u.status`, cutoff)
	if err != nil {
		return err
	}
	type due struct {
		user, oldest string
		active       bool
	}
	var users []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.user, &d.oldest, &d.active); err != nil {
			rows.Close()
			return err
		}
		users = append(users, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range users {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		keep := false
		if d.active {
			if keep, err = s.pushUser(ctx, db, d.user, now); err != nil {
				return err
			}
		}
		if oldest, err := time.Parse(time.RFC3339, d.oldest); keep && err == nil && now.Sub(oldest) < retryFor {
			continue
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM reminders WHERE user_id=? AND at<=? AND EXISTS(SELECT 1 FROM users u WHERE u.id=reminders.user_id AND `+remindable+`)`, d.user, cutoff); err != nil {
			return err
		}
	}
	return nil
}

// pushUser reports whether it tried a send and every one it tried failed transiently (worth a retry).
// Each send takes up to Timeout, so it asks again right before each whether the subscription is still
// there, its account active and its org served: whatever ends a sign-in deletes its subscription. No lock
// or transaction is held over the request, so a push that was allowed just before a sign-out still
// arrives. It is empty.
func (s *Sender) pushUser(ctx context.Context, db *sql.DB, user string, now time.Time) (bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT id,endpoint FROM web_push_subscriptions WHERE user_id=? AND ends_at>? ORDER BY id`, user, now.UTC().Format(time.RFC3339))
	if err != nil {
		return false, err
	}
	var subs [][2]string
	for rows.Next() {
		var id, endpoint string
		if err := rows.Scan(&id, &endpoint); err != nil {
			rows.Close()
			return false, err
		}
		subs = append(subs, [2]string{id, endpoint})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}
	failed, settled := false, false
	for _, sub := range subs {
		var live int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM web_push_subscriptions s JOIN users u ON u.id=s.user_id WHERE s.id=? AND s.user_id=? AND s.endpoint=? AND s.ends_at>? AND u.status='active' AND `+storage.OrgServes("u.org_id"), sub[0], user, sub[1], now.UTC().Format(time.RFC3339)).Scan(&live); err != nil {
			return false, err
		}
		if live == 0 {
			continue
		}
		switch s.send(ctx, sub[1], now) {
		case transient:
			failed = true
		case delivered:
			settled = true
			_, err = db.ExecContext(ctx, `UPDATE web_push_subscriptions SET last_ok_at=? WHERE id=?`, now.UTC().Format(time.RFC3339), sub[0])
		case gone:
			settled = true
			_, err = db.ExecContext(ctx, `DELETE FROM web_push_subscriptions WHERE id=?`, sub[0])
		case refused:
			settled = true
		}
		if err != nil {
			return false, err
		}
	}
	return failed && !settled, nil
}

// fireClaimed reserves due rows before any network send. Completion deletes only the claim it
// owns, so an expired old worker cannot delete a successor's claim or a rescheduled reminder.
func (s *Sender) fireClaimed(ctx context.Context, db *sql.DB, now time.Time) error {
	cutoff := now.UTC().Format(time.RFC3339)
	rows, err := db.QueryContext(ctx, `SELECT DISTINCT r.user_id FROM reminders r JOIN users u ON u.id=r.user_id WHERE r.at<=? AND r.claimed_until<=extract(epoch FROM clock_timestamp()) AND `+remindable, cutoff)
	if err != nil {
		return err
	}
	var users []string
	for rows.Next() {
		var user string
		if err := rows.Scan(&user); err != nil {
			rows.Close()
			return err
		}
		users = append(users, user)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, user := range users {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return err
		}
		token := base64.RawURLEncoding.EncodeToString(raw[:])
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		claimed, err := tx.QueryContext(ctx, `UPDATE reminders SET claimed_until=floor(extract(epoch FROM clock_timestamp()))::bigint+120,claim_token=? WHERE user_id=? AND at<=? AND claimed_until<=extract(epoch FROM clock_timestamp()) AND EXISTS(SELECT 1 FROM users u WHERE u.id=reminders.user_id AND `+remindable+`) RETURNING at`, token, user, cutoff)
		if err != nil {
			tx.Rollback()
			return err
		}
		oldest := ""
		for claimed.Next() {
			var at string
			if err := claimed.Scan(&at); err != nil {
				claimed.Close()
				tx.Rollback()
				return err
			}
			if oldest == "" || at < oldest {
				oldest = at
			}
		}
		claimed.Close()
		err = claimed.Err()
		if err != nil {
			tx.Rollback()
			return err
		}
		var active bool
		if err := tx.QueryRowContext(ctx, `SELECT status='active' AND `+storage.OrgServes("org_id")+` FROM users WHERE id=?`, user).Scan(&active); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if oldest == "" {
			continue
		}
		keep := false
		if active {
			keep, err = s.pushUser(ctx, db, user, now)
			if err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if at, err := time.Parse(time.RFC3339, oldest); keep && err == nil && now.Sub(at) < retryFor {
			continue
		}
		if _, err := db.ExecContext(ctx, `DELETE FROM reminders WHERE user_id=? AND claim_token=? AND EXISTS(SELECT 1 FROM users u WHERE u.id=reminders.user_id AND `+remindable+`)`, user, token); err != nil {
			return err
		}
	}
	return nil
}
