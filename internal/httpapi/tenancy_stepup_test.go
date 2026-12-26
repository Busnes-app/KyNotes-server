package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/sso"
	"github.com/Busnes-app/kynotes-server/internal/storage"
)

// KyNotes C1: in multi mode, on the replica's fixed SSO snapshot (no sso_* settings rows), a
// KySignOn confirmation is begun, verified and consumed on PUT /me/identity. H4: an export_only
// session confirms the recovery-code fetch while its org is deletion_scheduled, though the
// confirmation's token carries no export_only claim.
func TestMultiModeSSOStepUpCreatesAnIdentityAndServesExport(t *testing.T) {
	f := newLogoutFixture(t)
	toMultiMode(t, f.db, "org_staff")
	if _, err := f.db.Exec(`INSERT INTO orgs(id,status,home_region) VALUES(?,'active','local') ON CONFLICT(id) DO NOTHING`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	settings := f.settings.Load()
	settings.HMACSecret = strings.Repeat("h", 32)
	if _, err := f.db.Exec(`DELETE FROM server_settings WHERE key LIKE 'sso_%'`); err != nil {
		t.Fatal(err)
	}
	f.mount(sso.NewFixedStore(settings))
	f.router = rateLimitMiddleware(f.cfg, f.db, f.router)
	org := map[string]any{"org_id": storage.DefaultOrgID}
	login := f.signInWith("carol", org)
	if login.Code != 302 {
		t.Fatalf("sign-in: %d %s", login.Code, login.Body.String())
	}
	cookies := liveCookies(login)

	body := `{"publicKey":"` + base64.StdEncoding.EncodeToString(identityPub) + `","wrapAlg":"none","wrappedPrivateKey":""}`
	id, callback := reauthStartWith(f, cookies, "carol", "PUT", "/api/v1/me/identity", body, nil, org)
	if res := f.send(callback); res.Code != 200 {
		t.Fatalf("verify: %d %s", res.Code, res.Body.String())
	}
	if res := reauthRequest(f, cookies, id, "PUT", "/api/v1/me/identity", body); res.Code != 200 {
		t.Fatalf("consume on PUT /me/identity: %d %s", res.Code, res.Body.String())
	}
	var identities int
	if err := f.db.QueryRow(`SELECT count(*) FROM user_identities i JOIN users u ON u.id=i.user_id WHERE u.sso_subject='carol'`).Scan(&identities); err != nil || identities != 1 {
		t.Fatal("no identity created", identities, err)
	}

	if storage.IsPostgres(f.db) {
		var user string
		if err := f.db.QueryRow(`SELECT id FROM users WHERE sso_subject='carol'`).Scan(&user); err != nil {
			t.Fatal(err)
		}
		var key []byte
		if err := f.db.QueryRow(`SELECT key FROM replica_hash_keys ORDER BY day LIMIT 1`).Scan(&key); err != nil {
			t.Fatal(err)
		}
		name := hmac.New(sha256.New, key)
		name.Write([]byte("http\x00challenge\x00" + user))
		var spent int
		if err := f.db.QueryRow(`SELECT count(*) FROM replica_rates WHERE key_hash=?`, hex.EncodeToString(name.Sum(nil))).Scan(&spent); err != nil || spent != 1 {
			t.Fatalf("shared challenge budget not spent: %d (%v)", spent, err)
		}
	}

	if _, err := f.db.Exec(`UPDATE sessions SET export_only=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(`UPDATE orgs SET status='deletion_scheduled' WHERE id=?`, storage.DefaultOrgID); err != nil {
		t.Fatal(err)
	}
	const fetch = "/api/v1/me/identity/recovery/fetch"
	id, callback = reauthStartWith(f, cookies, "carol", "POST", fetch, `{}`, nil, org)
	if res := f.send(callback); res.Code != 200 {
		t.Fatalf("export verify: %d %s", res.Code, res.Body.String())
	}
	// The identity has no recovery copy, so the handler itself answers 404: the grant was consumed.
	if res := reauthRequest(f, cookies, id, "POST", fetch, `{}`); res.Code != 404 {
		t.Fatalf("export consume: %d %s", res.Code, res.Body.String())
	}
	var consumed int
	if err := f.db.QueryRow(`SELECT count(*) FROM audit_events WHERE event='auth.sso_step_up.consume'`).Scan(&consumed); err != nil || consumed != 2 {
		t.Fatal("consumes audited", consumed, err)
	}
}
