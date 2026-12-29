package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kynotes-server/internal/keyprotocol"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

const keyringCopyPath = "/api/v1/me/identity/keyring"

// copyFixture is a hosted person with a post-quantum keyring/1 identity and the private key a browser holds.
type copyFixture struct {
	*logoutFixture
	cookies          []*http.Cookie
	device           string
	private, current []byte
}

func newCopyFixture(t *testing.T) *copyFixture {
	t.Helper()
	f := &copyFixture{logoutFixture: keyringFixture(t), current: keyringEnvelope()}
	private, public, err := teamkeys.GeneratePQIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.private = private
	res, cookies := f.keyringLogin(t, "gina", delivered(true), nil)
	body := strings.Replace(keyringIdentityBody(f.current, ""), base64.StdEncoding.EncodeToString(identityPub), base64.StdEncoding.EncodeToString(public), 1)
	if res.Code != 302 || f.claim(cookies).Code != 200 {
		t.Fatal("gina's sign-in")
	}
	if put := f.putIdentity(cookies, body); put.Code != 200 {
		t.Fatalf("gina's key: %d %s", put.Code, put.Body)
	}
	f.cookies = cookies
	if err := f.db.QueryRow(`SELECT device_id FROM user_identities`).Scan(&f.device); err != nil {
		t.Fatal(err)
	}
	return f
}

func sealedCopy(fill byte) []byte {
	b := keyringEnvelope()
	b[keyringWrappedBytes-1] = fill
	return b
}

// body replaces current by next, signed by private for device.
func copyBody(t *testing.T, private []byte, device string, current, next []byte) string {
	t.Helper()
	message, err := keyprotocol.KeyringCopyMessage(device, current, next)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := hybridsig.FromSeeds(private[65:97], private[97:129])
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(keyprotocol.KeyringCopyLabel, message)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(current)
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf(`{"replaces":%q,"wrappedPrivateKey":%q,"signature":%q}`, b64(sum[:]), b64(next), b64(signature))
}

// confirmed runs KyIdentity's confirmation for body and returns the request that uses it.
func (f *copyFixture) confirmed(t *testing.T, body string) *http.Request {
	t.Helper()
	return f.confirmedBy(t, f.cookies, body)
}

func (f *copyFixture) confirmedBy(t *testing.T, cookies []*http.Cookie, body string) *http.Request {
	t.Helper()
	id, callback := reauthStartWith(f.logoutFixture, cookies, "gina", "PUT", keyringCopyPath, body, nil, map[string]any{"org_id": "org_a"})
	if res := f.send(callback); res.Code != 200 {
		t.Fatalf("confirmation: %d %s", res.Code, res.Body)
	}
	req := withCookies(httptest.NewRequest("PUT", keyringCopyPath, strings.NewReader(body)), cookies)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kynotes-Step-Up", id)
	return req
}

func (f *copyFixture) stored(t *testing.T) []byte {
	t.Helper()
	var b []byte
	if err := f.db.QueryRow(`SELECT wrapped_private_key FROM user_identities WHERE device_id=?`, f.device).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// everythingElse is what a replacement leaves alone: the identity's device and the account's sessions.
func (f *copyFixture) everythingElse(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	for _, q := range []string{
		`SELECT id||':'||user_id||':'||public_key||':'||fingerprint||':'||COALESCE(revoked_at,'') FROM devices ORDER BY id`,
		`SELECT id||':'||user_id FROM sessions ORDER BY id`,
		`SELECT user_id||':'||device_id||':'||wrap_alg||':'||created_at FROM user_identities ORDER BY user_id`,
	} {
		rows, err := f.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			out.WriteString(row + "\n")
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out.String()
}

// Of two browsers that read the same copy, the first stores the key and the second is told to look again. Nothing
// but the copy changes, and the next read returns the new one.
func TestKeyringCopyIsReplacedOnce(t *testing.T) {
	f := newCopyFixture(t)
	res, otherBrowser := f.keyringLogin(t, "gina", delivered(true), nil)
	if res.Code != 302 {
		t.Fatal("second sign-in")
	}
	before := f.everythingElse(t)
	first := copyBody(t, f.private, f.device, f.current, sealedCopy(1))
	second := f.confirmedBy(t, otherBrowser, copyBody(t, f.private, f.device, f.current, sealedCopy(2)))
	if res := f.send(f.confirmed(t, first)); res.Code != 204 {
		t.Fatalf("replace: %d %s", res.Code, res.Body)
	}
	if res := f.send(second); res.Code != 409 || errorCode(t, res.Body.String()) != "already_exists" {
		t.Fatalf("the second browser: %d %s", res.Code, res.Body)
	}
	if res := f.send(f.confirmed(t, first)); res.Code != 409 {
		t.Fatalf("the same request again: %d %s", res.Code, res.Body)
	}
	if !bytes.Equal(f.stored(t), sealedCopy(1)) {
		t.Fatal("not the first browser's copy")
	}
	got := f.send(withCookies(httptest.NewRequest("GET", "/api/v1/me/identity", nil), f.cookies))
	if got.Code != 200 || !strings.Contains(got.Body.String(), base64.StdEncoding.EncodeToString(sealedCopy(1))) {
		t.Fatalf("read back: %d %s", got.Code, got.Body)
	}
	if after := f.everythingElse(t); after != before {
		t.Fatalf("something else changed:\n%s\nbefore:\n%s", after, before)
	}
	if n := f.count(`SELECT count(*) FROM audit_events WHERE event='identity.keyring.replace'`); n != 1 {
		t.Fatalf("audit records: %d", n)
	}
}

// The copy moves while a confirmed request already waits for the writer lock.
func TestKeyringCopyMovedWhileWaiting(t *testing.T) {
	f := newCopyFixture(t)
	if !storage.IsPostgres(f.db) {
		t.Skip("SQLite has one writer")
	}
	req := f.confirmed(t, copyBody(t, f.private, f.device, f.current, sealedCopy(1)))
	if res := f.racing(t, req, `UPDATE user_identities SET wrap_alg='keyring/1',wrapped_private_key=wrapped_private_key||'\x07'::bytea`); res.Code != 409 {
		t.Fatalf("the copy moved: %d %s", res.Code, res.Body)
	}
}

func TestKeyringCopyNeedsTheKeyAndAConfirmation(t *testing.T) {
	f := newCopyFixture(t)
	other, _, err := teamkeys.GeneratePQIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	next := sealedCopy(1)
	good := copyBody(t, f.private, f.device, f.current, next)
	b64 := base64.StdEncoding.EncodeToString
	for name, body := range map[string]string{
		"another key":         copyBody(t, other, f.device, f.current, next),
		"another identity":    copyBody(t, f.private, "dev_"+strings.Repeat("0", 26), f.current, next),
		"another copy signed": strings.Replace(good, b64(next), b64(sealedCopy(2)), 1),
		"a short copy":        strings.Replace(good, b64(next), b64(next[:100]), 1),
		"no signature":        good[:strings.Index(good, `,"signature"`)] + "}",
	} {
		if res := f.send(f.confirmed(t, body)); res.Code != 400 {
			t.Errorf("%s: %d %s", name, res.Code, res.Body)
		}
	}
	if res := reauthRequest(f.logoutFixture, f.cookies, "", "PUT", keyringCopyPath, good); res.Code != 403 || errorCode(t, res.Body.String()) != "sso_step_up_required" {
		t.Errorf("no confirmation: %d %s", res.Code, res.Body)
	}
	bare := httptest.NewRequest("PUT", keyringCopyPath, strings.NewReader(good))
	for _, c := range f.cookies {
		bare.AddCookie(c)
	}
	if res := f.send(bare); res.Code != 403 || errorCode(t, res.Body.String()) != "forbidden" {
		t.Errorf("no CSRF token: %d %s", res.Code, res.Body)
	}
	if !bytes.Equal(f.stored(t), f.current) {
		t.Fatal("a refused request changed the copy")
	}
	// An account whose key isn't kept by a hosted sign-in has nothing to replace.
	req := f.confirmed(t, good)
	if _, err := f.db.Exec(`UPDATE user_identities SET wrap_alg='none'`); err != nil {
		t.Fatal(err)
	}
	if res := f.send(req); res.Code != 404 {
		t.Errorf("no keyring copy: %d %s", res.Code, res.Body)
	}
}

func TestKeyringCopyNotInAnExportOnlySession(t *testing.T) {
	f := newCopyFixture(t)
	if _, err := f.db.Exec(`UPDATE orgs SET status='deletion_scheduled' WHERE id='org_a'`); err != nil {
		t.Fatal(err)
	}
	res, cookies := f.keyringLogin(t, "gina", delivered(true), map[string]any{"export_only": true})
	if res.Code != 302 {
		t.Fatalf("export-only sign-in: %d %s", res.Code, res.Body)
	}
	body := copyBody(t, f.private, f.device, f.current, sealedCopy(1))
	if put := reauthRequest(f.logoutFixture, cookies, "", "PUT", keyringCopyPath, body); put.Code != 403 || errorCode(t, put.Body.String()) != "export_only" {
		t.Fatalf("export-only: %d %s", put.Code, put.Body)
	}
	if !bytes.Equal(f.stored(t), f.current) {
		t.Fatal("changed")
	}
}
