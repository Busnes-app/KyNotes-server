package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/auth"
)

// The fixtures' own device route (sso_logout_test.go).
func init() { auth.NativeDeviceRoutes["GET /device-protected"] = true }

// A request with device headers is the device's alone: a failing device, or half a credential, is
// refused although a good cookie came with it, so its answer is always about the device.
func TestDeviceHeadersNeverFallBackToTheCookie(t *testing.T) {
	f := newLogoutFixture(t)
	cookies := f.login("alice", "sid-a")
	const route = "/api/v1/devices/dev_aaaaaaaaaaaaaaaaaaaaaaaaaa/containers" // auth.RequireEither
	request := func(headers map[string]string) *httptest.ResponseRecorder {
		req := withCookies(httptest.NewRequest(http.MethodGet, route, nil), cookies)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return f.send(req)
	}
	if res := request(nil); res.Code != http.StatusNotFound {
		t.Fatalf("the cookie alone: %d %s", res.Code, res.Body)
	}
	for name, headers := range map[string]map[string]string{
		"an unknown device": {"X-Kynotes-Device-Id": "dev_x", "X-Kynotes-Device-Secret": "s"},
		"an ID alone":       {"X-Kynotes-Device-Id": "dev_x"},
		"a secret alone":    {"X-Kynotes-Device-Secret": "s"},
	} {
		if res := request(headers); res.Code != http.StatusUnauthorized || authErrorCode(t, res) != "unauthenticated" {
			t.Errorf("%s with a good cookie: %d %s", name, res.Code, res.Body)
		}
	}
}

// Only a real revocation answers device_revoked, which makes the app erase its key. A stopped org is
// org_not_active and a pending one unavailable, also when it stops between the check and the write;
// once it serves again, the same device works.
func TestAStoppedOrgNeverAnswersRevoked(t *testing.T) {
	f := nativeFixture(t)
	c := f.nativeLogin(t, "carol", delivered(true))
	if res := f.asDevice(c, "POST", deviceBindingPath, ""); res.Code != 200 {
		t.Fatal("claim")
	}
	set := func(q string) {
		t.Helper()
		if _, err := f.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, stop := range []string{`UPDATE orgs SET status='suspended' WHERE id='org_a'`, `UPDATE orgs SET status='deletion_scheduled' WHERE id='org_a'`, `UPDATE orgs SET status='active',enabled=0 WHERE id='org_a'`} {
		set(stop)
		for _, r := range [][3]string{{"GET", "/api/v1/me/identity", ""}, {"PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), "")}, {"POST", deviceBindingPath, ""}} {
			if res := f.asDevice(c, r[0], r[1], r[2]); res.Code != http.StatusForbidden || authErrorCode(t, res) != "org_not_active" {
				t.Errorf("%s: %s %s: %d %s", stop, r[0], r[1], res.Code, res.Body)
			}
		}
	}
	set(`UPDATE orgs SET enabled=1 WHERE id='org_a'`)
	if res := f.asDevice(c, "PUT", "/api/v1/me/identity", keyringIdentityBody(keyringEnvelope(), "")); res.Code != http.StatusOK {
		t.Fatalf("the org serves again: %d %s", res.Code, res.Body)
	}
}
