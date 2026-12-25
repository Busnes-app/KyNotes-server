package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// csrfKey signs CSRF tokens. Until SetCSRFKey runs it is a random per-process key, so a
// server that never sets one still refuses forged tokens; it just loses them on restart.
var csrfKey atomic.Pointer[[]byte]

func init() {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	csrfKey.Store(&k)
}

// SetCSRFKey derives the CSRF key from the server's pairing secret, so tokens survive a
// restart. The label keeps it apart from pairing MACs, which only ever sign JSON objects.
// A secret too short to be one is ignored and the random key stays.
func SetCSRFKey(secret string) {
	if len(secret) < 32 {
		return
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("kynotes-csrf-key-v1"))
	k := mac.Sum(nil)
	csrfKey.Store(&k)
}

// CSRFToken is bound to one session: an HMAC of its session token under the server key.
// Only a page that holds that session's cookies can know it, so a token tossed in from a
// sibling origin, or copied from another session, does not verify.
func CSRFToken(rawSession string) string {
	mac := hmac.New(sha256.New, *csrfKey.Load())
	mac.Write([]byte("kynotes-csrf:" + rawSession))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// CheckCSRF compares the X-CSRF-Token header, in constant time, with the token recomputed
// from the session cookie. The csrf_token cookie is only how the web app learns the value;
// it is never trusted. A request without a session cookie is not a session request and has
// nothing to forge: the route's session check refuses it. Nor has one admitted by its device
// credential: another site can't set those headers, and a cookie sent along authorized nothing.
func CheckCSRF(r *http.Request) error {
	if _, ok := DeviceFromContext(r); ok {
		return nil
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	header := r.Header.Get("X-CSRF-Token")
	if c.Value == "" || header == "" || !hmac.Equal([]byte(header), []byte(CSRFToken(c.Value))) {
		return errors.New("csrf")
	}
	return nil
}

// RefreshCSRFCookie rewrites the csrf_token cookie for the presented session: a session
// minted before tokens were bound still holds a random value the server no longer accepts.
func RefreshCSRFCookie(w http.ResponseWriter, r *http.Request, insecure bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: CSRFToken(c.Value), Path: "/", HttpOnly: false, Secure: !insecure, SameSite: http.SameSiteLaxMode, MaxAge: SessionCookieMaxAge(false, false)})
}

// RefreshSessionCookies rewrites csrf_token and, in multi-tenant mode, also rewrites
// kynotes_session with Max-Age capped to the session's remaining hard lifetime.
func RefreshSessionCookies(w http.ResponseWriter, r *http.Request, s Session, insecure, multi bool, now time.Time) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return
	}
	if !multi {
		http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: CSRFToken(c.Value), Path: "/", HttpOnly: false, Secure: !insecure, SameSite: http.SameSiteLaxMode, MaxAge: SessionCookieMaxAge(false, false)})
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) != 32 {
		return
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	maxAge := remainingCookieMaxAge(s.HardExpiresAt, s.ExportOnly, now)
	secure := !insecure
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
	http.SetCookie(w, &http.Cookie{Name: csrfCookie, Value: CSRFToken(token), Path: "/", HttpOnly: false, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
	http.SetCookie(w, lastSession(tokenHash(raw), secure))
}

// lastSession outlives the session's own cookie, which goes when the session runs out: it holds only the
// session token's hash, which signs nobody in, so that a browser opened days later can still be told that its
// session was ended on purpose (SayEnded). An empty hash removes it; a new sign-in replaces it.
func lastSession(hash string, secure bool) *http.Cookie {
	maxAge := int(storage.EndedSessionsKept / time.Second)
	if hash == "" {
		maxAge = -1
	}
	return &http.Cookie{Name: lastSessionCookie, Value: hash, Path: "/api/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, MaxAge: maxAge}
}

// ForgetLastSession clears lastSession's cookie where a browser has one: the person signed out here.
func ForgetLastSession(w http.ResponseWriter, r *http.Request, secure bool) {
	if _, err := r.Cookie(lastSessionCookie); err == nil {
		http.SetCookie(w, lastSession("", secure))
	}
}

const lastSessionCookie = "kynotes_last_session"

func tokenHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// startHeader marks a page's start-up check: the one that acts on the answer. A link from elsewhere can't send it.
const startHeader = "X-Kynotes-Start"

var tokenHashShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

// SayEnded is the session check of a multi-tenant server's browser. A starting page whose session was ended on purpose
// (storage.NoteEndedSessionsTx) is told so, with the session's mark, so that the page removes the key of that
// session's person. The session is the one its own cookies name, never one the request asks about. The cookies go
// with the answer, so it is said once; a lost answer is given again. Any other check, such as an open tab's, gets a
// plain 401 and leaves the cookies to the next start.
func SayEnded(db *sql.DB, insecure bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, ctx, err := ResolveSessionCached(db, r, time.Now().UTC())
		if err == nil {
			next.ServeHTTP(w, r.WithContext(ctx)) // which finds it cached
			return
		}
		var hash string
		if c, e := r.Cookie(sessionCookie); e == nil {
			if raw, e := base64.RawURLEncoding.DecodeString(c.Value); e == nil && len(raw) == 32 {
				hash = tokenHash(raw)
			}
		} else if c, e := r.Cookie(lastSessionCookie); e == nil {
			hash = c.Value
		}
		if !SignedOut(err) || r.Header.Get(startHeader) == "" || !tokenHashShape.MatchString(hash) {
			SessionFailure(w, err)
			return
		}
		var mark string
		if e := db.QueryRowContext(r.Context(), `SELECT mark FROM ended_sessions WHERE token_hash=?`, hash).Scan(&mark); errors.Is(e, sql.ErrNoRows) {
			SessionFailure(w, err)
			return
		} else if e != nil {
			SessionUnavailable(w)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", HttpOnly: true, Secure: !insecure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		http.SetCookie(w, &http.Cookie{Name: csrfCookie, Path: "/", Secure: !insecure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		http.SetCookie(w, lastSession("", !insecure))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": codeUnauthenticated, "message": "this session was ended",
			"reason": "ended", "sessionMark": mark, "requestId": w.Header().Get("X-Request-Id")}})
	})
}

func remainingCookieMaxAge(hardExpiresAt time.Time, exportOnly bool, now time.Time) int {
	rem := hardExpiresAt.Sub(now)
	if rem <= 0 {
		return -1
	}
	secs := int(rem / time.Second)
	if secs < 1 {
		secs = 1
	}
	if ceiling := SessionCookieMaxAge(true, exportOnly); secs > ceiling {
		secs = ceiling
	}
	return secs
}
