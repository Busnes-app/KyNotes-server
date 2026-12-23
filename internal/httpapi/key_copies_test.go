package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Busnes-app/kynotes-server/internal/auth"
)

// Disabling an account takes access away, not keys, and no change of access deletes the last copy
// of a notebook key. The member here has only ever used a paired app: their personal notebook's
// key is wrapped to that one device and nowhere else (no identity).

func envelopes(t *testing.T, p *pairClient, device, container string) int {
	t.Helper()
	var n int
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM key_envelopes WHERE device_id=? AND container_id=?`, device, container).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func wrapTo(t *testing.T, p *pairClient, container, device string) {
	wrapGeneration(t, p, container, device, 1)
}

// wrapGeneration gives device a copy of container's key; a paired device has selected the notebook too.
func wrapGeneration(t *testing.T, p *pairClient, container, device string, generation int) {
	t.Helper()
	if _, err := p.db.Exec(`INSERT INTO device_containers(device_id,container_id,selected_at) SELECT id,?,'2026-12-22T00:00:00Z' FROM devices WHERE id=? AND platform<>'identity' ON CONFLICT DO NOTHING`, container, device); err != nil {
		t.Fatal(err)
	}
	if _, err := p.db.Exec(`INSERT INTO key_envelopes(id,container_id,device_id,key_generation,alg,envelope,created_at) VALUES(?,?,?,?,'x25519-hkdf-sha256-chacha20poly1305',x'01','2026-12-22T00:00:00Z')`, mint(t, "env"), container, device, generation); err != nil {
		t.Fatal(err)
	}
}

func revoked(t *testing.T, p *pairClient, device string) bool {
	t.Helper()
	var at string
	if err := p.db.QueryRow(`SELECT revoked_at FROM devices WHERE id=?`, device).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at != ""
}

// pairedOnly is pairUser with one paired device holding the only copy of a personal notebook's key.
func pairedOnly(t *testing.T) (p *pairClient, notebook string) {
	t.Helper()
	p = newPairClient(t, strings.Repeat("p", 32))
	var code int
	if p.deviceID, p.deviceSecret, code = p.register(t, p.mintToken(t), bytes.Repeat([]byte{1}, 32)); code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	notebook = seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapTo(t, p, notebook, p.deviceID)
	var identities int
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE user_id=? AND platform='identity'`, pairUser).Scan(&identities); err != nil || identities != 0 {
		t.Fatalf("identities=%d %v, want none", identities, err)
	}
	return p, notebook
}

// Disabling revokes the device, so it can fetch nothing, but its envelope stays through disable and
// enable: the notebook key is not lost.
func TestDisablingAnAccountKeepsItsNotebookKeys(t *testing.T) {
	p, notebook := pairedOnly(t)
	admin := p.addAdmin(t, "ops")
	admin.stepUp(t)
	for _, state := range []string{"disabled", "active"} {
		if code, out := status(t, admin.do(t, http.MethodPatch, "/api/v1/admin/users/"+pairUser, []byte(`{"role":"user","status":"`+state+`","quotaBytes":0}`), true, false)); code != http.StatusNoContent {
			t.Fatalf("%s=%d %s", state, code, out)
		}
		if n := envelopes(t, p, p.deviceID, notebook); n != 1 {
			t.Fatalf("envelopes after %s=%d, want 1", state, n)
		}
		if !revoked(t, p, p.deviceID) {
			t.Fatalf("device live after %s", state)
		}
	}
}

// Removing a device deletes its envelopes except the last copy of a key, and says so: a notebook
// also wrapped to another live device loses this device's copy; one wrapped only here keeps it,
// and so does a rotated one whose older generation only this device holds (its older pages need
// it). A device that held no last copy is removed with 204 as before.
func TestRemovingTheOnlyDeviceKeepsTheLastKeyAndSaysSo(t *testing.T) {
	p, only := pairedOnly(t)
	phone := p.deviceID
	tablet, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{2}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	both := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapTo(t, p, both, phone)
	wrapTo(t, p, both, tablet)
	rotated := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapGeneration(t, p, rotated, phone, 1)
	wrapGeneration(t, p, rotated, tablet, 2)

	// 204 as before, which installed clients expect; the header counts the notebooks with some
	// content that only the kept key opens, and there is no body.
	res := p.do(t, http.MethodDelete, "/api/v1/devices/"+phone, nil, true, false)
	kept := res.Header.Get("X-Kynotes-Kept-Keys")
	if code, out := status(t, res); code != http.StatusNoContent || out != "" || kept != "2" {
		t.Fatalf("remove the phone=%d %q kept=%q", code, out, kept)
	}
	if !revoked(t, p, phone) || envelopes(t, p, phone, only) != 1 || envelopes(t, p, phone, both) != 0 || envelopes(t, p, tablet, both) != 1 || envelopes(t, p, phone, rotated) != 1 {
		t.Fatalf("after removing the phone: revoked=%v only=%d both(phone)=%d both(tablet)=%d rotated(phone)=%d", revoked(t, p, phone), envelopes(t, p, phone, only), envelopes(t, p, phone, both), envelopes(t, p, tablet, both), envelopes(t, p, phone, rotated))
	}
	var reason string
	if err := p.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='device.revoke' AND actor_device_id=?`, phone).Scan(&reason); err != nil || reason != "keys_kept=2" {
		t.Fatalf("audit reason=%q %v", reason, err)
	}

	spare, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{3}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	res = p.do(t, http.MethodDelete, "/api/v1/devices/"+spare, nil, true, false)
	if kept := res.Header.Get("X-Kynotes-Kept-Keys"); kept != "" {
		t.Fatalf("a device with no last copy says kept=%q", kept)
	}
	if code, out := status(t, res); code != http.StatusNoContent || out != "" {
		t.Fatalf("remove a device with no last copy=%d %q", code, out)
	}
}

// A device paired by QR code signs itself out as its person would remove it: the last copy of a key
// stays, the other device goes on, and the ended credential gets a paired device's plain 401.
func TestAPairedDeviceSignsItselfOut(t *testing.T) {
	p, only := pairedOnly(t)
	phone := p.deviceID
	tablet, tabletSecret, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{2}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	both := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapTo(t, p, both, phone)
	wrapTo(t, p, both, tablet)
	method, path, _ := strings.Cut(selfRevoke, " ")
	if code, out := status(t, p.doDeviceOnly(t, method, path, nil)); code != http.StatusNoContent || out != "" {
		t.Fatalf("signing out=%d %q", code, out)
	}
	if !revoked(t, p, phone) || revoked(t, p, tablet) || envelopes(t, p, phone, only) != 1 || envelopes(t, p, phone, both) != 0 || envelopes(t, p, tablet, both) != 1 {
		t.Fatalf("revoked=%v tablet=%v only=%d both(phone)=%d both(tablet)=%d", revoked(t, p, phone), revoked(t, p, tablet), envelopes(t, p, phone, only), envelopes(t, p, phone, both), envelopes(t, p, tablet, both))
	}
	var selected int
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM device_containers WHERE device_id=?`, phone).Scan(&selected); err != nil || selected != 0 {
		t.Fatalf("the phone still selects %d notebooks (%v)", selected, err)
	}
	var reason string
	if err := p.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='device.revoke' AND actor_device_id=?`, phone).Scan(&reason); err != nil || reason != "self,keys_kept=1" {
		t.Fatalf("audit reason=%q %v", reason, err)
	}
	if code, out := status(t, p.doDeviceOnly(t, method, path, nil)); code != 401 || errorCode(t, out) != "unauthenticated" {
		t.Fatalf("again=%d %q", code, out)
	}
	p.deviceID, p.deviceSecret = tablet, tabletSecret
	if code, out := status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/containers", nil)); code != 200 {
		t.Fatalf("the tablet=%d %q", code, out)
	}
}

// Deselecting a notebook on a device deletes that device's envelopes of it except the last copy of a
// key, and says so as a removal does. The kept copy is out of the device's reach until the notebook is
// selected again, and then opens it. A copy on a revoked device counts for nothing, and a device that
// was removed with a last copy keeps it when its selection is cleared.
func TestDeselectingANotebookKeepsTheLastKeyAndSaysSo(t *testing.T) {
	p, only := pairedOnly(t)
	phone := p.deviceID
	tablet, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{2}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	lost, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{3}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	if _, err := p.db.Exec(`UPDATE devices SET revoked_at='2026-12-21T00:00:00Z' WHERE id=?`, lost); err != nil {
		t.Fatal(err)
	}
	both := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapTo(t, p, both, phone)
	wrapTo(t, p, both, tablet)
	rotated := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapGeneration(t, p, rotated, phone, 1)
	wrapGeneration(t, p, rotated, phone, 2)
	wrapGeneration(t, p, rotated, tablet, 2)
	stale := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapTo(t, p, stale, phone)
	wrapTo(t, p, stale, lost)
	stays := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
	wrapTo(t, p, stays, phone)
	choose := func(device string, notebooks ...string) string {
		t.Helper()
		body, err := json.Marshal(append([]string{}, notebooks...))
		if err != nil {
			t.Fatal(err)
		}
		res := p.do(t, http.MethodPut, "/api/v1/devices/"+device+"/containers", body, true, false)
		kept := res.Header.Get("X-Kynotes-Kept-Keys")
		if code, out := status(t, res); code != http.StatusNoContent || out != "" {
			t.Fatalf("select %v=%d %q", notebooks, code, out)
		}
		return kept
	}
	fetch := func(notebook string) (int, string) {
		t.Helper()
		return status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/containers/"+notebook+"/envelopes", nil))
	}
	if kept := choose(phone, only, both, rotated, stale, stays); kept != "" {
		t.Fatalf("selecting says kept=%q", kept)
	}

	if kept := choose(phone, stays); kept != "3" {
		t.Fatalf("deselect kept=%q, want 3 (only, rotated, stale)", kept)
	}
	for notebook, want := range map[string]int{only: 1, both: 0, rotated: 1, stale: 1, stays: 1} {
		if n := envelopes(t, p, phone, notebook); n != want {
			t.Errorf("%s: %d copies on the phone, want %d", map[string]string{only: "only", both: "both", rotated: "rotated", stale: "stale", stays: "stays"}[notebook], n, want)
		}
	}
	if n := envelopes(t, p, tablet, both); n != 1 {
		t.Errorf("the tablet's copy: %d", n)
	}
	if code, out := fetch(only); code != http.StatusNotFound {
		t.Errorf("a deselected notebook's kept key=%d %s, want 404", code, out)
	}
	if kept := choose(phone, stays, only); kept != "2" {
		t.Errorf("select one again: kept=%q, want 2 (rotated, stale)", kept)
	}
	if code, out := fetch(only); code != http.StatusOK || !strings.Contains(out, phone) {
		t.Errorf("the kept key after selecting again=%d %s", code, out)
	}

	// Nothing of its own to keep: 204 as before, without the header.
	spare, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{4}, 32))
	if code != http.StatusOK {
		t.Fatalf("register=%d", code)
	}
	wrapTo(t, p, both, spare)
	if kept := choose(spare); kept != "" || envelopes(t, p, spare, both) != 0 {
		t.Errorf("a device with no last copy: kept=%q, %d copies", kept, envelopes(t, p, spare, both))
	}

	if kept := choose(tablet); kept != "2" {
		t.Errorf("deselect on the tablet: kept=%q, want 2 (both, and rotated's newer key)", kept)
	}
	if code, out := status(t, p.do(t, http.MethodDelete, "/api/v1/devices/"+phone, nil, true, false)); code != http.StatusNoContent {
		t.Fatalf("remove the phone=%d %s", code, out)
	}
	if choose(phone); envelopes(t, p, phone, only) != 1 {
		t.Error("clearing a removed device's selection deleted the key it had kept")
	}
}

// Another copy of a key counts only while someone can open it: on the device of an active account that
// is a current, approved member, still signed in and has selected the notebook. Otherwise the copy on the device that is
// deselected or removed is the last one, stays and is said. Once the colleague can open theirs again,
// this one may go.
func TestACopyNobodyCanOpenKeepsTheLastKey(t *testing.T) {
	past, future := "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
	exec := func(t *testing.T, p *pairClient, q string, args ...any) {
		t.Helper()
		if _, err := p.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	from := func(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }
	const days = 24 * time.Hour
	// used is empty for a device that has not been used since it signed in.
	native := func(signedIn time.Duration, used, expires, hard string) func(*testing.T, *pairClient, member, string) {
		return func(t *testing.T, p *pairClient, _ member, device string) {
			exec(t, p, `UPDATE devices SET sso_issuer='https://id.example',sso_issued_at=?,last_seen_at=?,expires_at=?,hard_expires_at=? WHERE id=?`, time.Now().Add(-signedIn).Unix(), used, expires, hard, device)
		}
	}
	signedIn := native(10*days, from(-days), from(13*days), from(20*days))
	session := func(revoked, expires, hard string) func(*testing.T, *pairClient, member, string) {
		return func(t *testing.T, p *pairClient, colleague member, device string) {
			id := mint(t, "ses")
			exec(t, p, `INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,revoked_at) VALUES(?,?,?,?,?,?,?,?)`, id, colleague.id, id, id, past, expires, hard, revoked)
			exec(t, p, `UPDATE devices SET sso_session_id=? WHERE id=?`, id, device)
		}
	}
	// multi runs change on a multi-tenant server: its session began ago and ends in the given times.
	multi := func(change func(*testing.T, *pairClient, member, string)) func(*testing.T, *pairClient, member, string) {
		return func(t *testing.T, p *pairClient, m member, device string) {
			toMultiMode(t, p.db, "org_staff")
			if change != nil {
				change(t, p, m, device)
			}
		}
	}
	hosted := func(exportOnly int, began, expires, hard time.Duration) func(*testing.T, *pairClient, member, string) {
		return func(t *testing.T, p *pairClient, m member, device string) {
			id := mint(t, "ses")
			exec(t, p, `INSERT INTO sessions(id,user_id,token_hash,csrf_hash,created_at,expires_at,hard_expires_at,export_only) VALUES(?,?,?,?,?,?,?,?)`, id, m.id, id, id, from(began), from(expires), from(hard), exportOnly)
			exec(t, p, `UPDATE devices SET sso_session_id=? WHERE id=?`, id, device)
		}
	}
	// wraps sets which copies of the colleague's private identity key the server holds.
	wraps := func(alg string, main, recovery bool) func(*testing.T, *pairClient, member, string) {
		return func(t *testing.T, p *pairClient, m member, _ string) {
			key := map[bool][]byte{false: {}, true: bytes.Repeat([]byte{9}, 76)}
			exec(t, p, `UPDATE user_identities SET wrap_alg=?,wrapped_private_key=?,recovery_id=?,recovery_wrapped_key=? WHERE user_id=?`, alg, key[main], map[bool]string{false: "", true: "rcv_colleague"}[recovery], key[recovery], m.id)
		}
	}
	live := hosted(0, -time.Hour, 7*time.Hour, 23*time.Hour)
	setStatus := func(t *testing.T, p *pairClient, user, to string) {
		t.Helper()
		admin := p.addAdmin(t, "ops-"+to)
		admin.stepUp(t)
		if code, out := status(t, admin.do(t, http.MethodPatch, "/api/v1/admin/users/"+user, []byte(`{"role":"user","status":"`+to+`","quotaBytes":0}`), true, false)); code != http.StatusNoContent {
			t.Fatalf("%s=%d %s", to, code, out)
		}
	}
	for _, c := range []struct {
		name     string
		identity bool // the colleague's copy is their identity's, not a paired device's
		change   func(*testing.T, *pairClient, member, string)
		back     func(*testing.T, *pairClient, member, string) // undoes change
		kept     bool
	}{
		{"identity", true, nil, nil, false},
		{"identity with only a recovery copy", true, wraps("none", false, true), nil, false},
		{"identity in the suite keyring", true, wraps(keyringWrapAlg, true, false), nil, false},
		{"identity nobody can recover", true, wraps("none", false, false), wraps("none", false, true), true},
		{"paired device", false, nil, nil, false},
		{"paired device that has not selected the notebook", false, func(t *testing.T, p *pairClient, _ member, device string) {
			exec(t, p, `DELETE FROM device_containers WHERE device_id=?`, device)
		}, func(t *testing.T, p *pairClient, _ member, device string) {
			exec(t, p, `INSERT INTO device_containers(device_id,container_id,selected_at) SELECT device_id,container_id,created_at FROM key_envelopes WHERE device_id=?`, device)
		}, true},
		{"account disabled", true, func(t *testing.T, p *pairClient, m member, _ string) { setStatus(t, p, m.id, "disabled") },
			func(t *testing.T, p *pairClient, m member, _ string) { setStatus(t, p, m.id, "active") }, true},
		{"membership ended", true, func(t *testing.T, p *pairClient, m member, _ string) {
			exec(t, p, `UPDATE memberships SET revoked_at=? WHERE user_id=?`, past, m.id)
		}, func(t *testing.T, p *pairClient, m member, _ string) {
			exec(t, p, `UPDATE memberships SET revoked_at='' WHERE user_id=?`, m.id)
		}, true},
		{"membership of its creator ended", true, func(t *testing.T, p *pairClient, m member, _ string) {
			exec(t, p, `UPDATE containers SET owner_user_id=? WHERE kind='team'`, m.id)
			exec(t, p, `UPDATE memberships SET revoked_at=? WHERE user_id=?`, past, m.id)
		}, nil, true},
		{"not approved", true, func(t *testing.T, p *pairClient, m member, _ string) {
			exec(t, p, `UPDATE memberships SET approved=0,role='viewer',pending_role='editor' WHERE user_id=?`, m.id)
		}, func(t *testing.T, p *pairClient, m member, _ string) {
			exec(t, p, `UPDATE memberships SET approved=1,role='editor',pending_role='' WHERE user_id=?`, m.id)
		}, true},
		{"native device signed in", false, signedIn, nil, false},
		{"native device idle too long", false, native(20*days, from(-days), from(-time.Hour), from(10*days)), signedIn, true},
		{"native device past its hard limit", false, native(20*days, from(-days), from(13*days), from(-time.Hour)), signedIn, true},
		{"native device idle too long, longer limits stored", false, native(20*days, from(-15*days), from(15*days), from(70*days)), signedIn, true},
		{"native device seen lately, longer limits stored that a sign-in check cuts", false, native(20*days, from(-2*days), from(15*days), from(70*days)), signedIn, true},
		{"native device signed in over 30 days ago, longer limits stored", false, native(65*days, from(-days), from(20*days), from(25*days)), signedIn, true},
		{"native device not used yet", false, native(time.Hour, "", from(14*days-time.Hour), from(30*days-time.Hour)), signedIn, true},
		{"session device", false, session("", future, future), nil, false},
		{"session idle too long", false, session("", past, future), session("", future, future), true},
		{"session past its hard limit", false, session("", future, past), session("", future, future), true},
		{"session ended", false, session(past, future, future), session("", future, future), true},
		{"multi-tenant, identity", true, multi(nil), nil, false},
		{"multi-tenant, native device signed in", false, multi(signedIn), nil, false},
		{"multi-tenant, session device", false, multi(live), nil, false},
		{"multi-tenant, paired without a session", false, multi(nil), live, true},
		{"multi-tenant, session begun over 24 h ago", false, multi(hosted(0, -25*time.Hour, time.Hour, time.Hour)), live, true},
		{"multi-tenant, session with older, longer limits", false, multi(hosted(0, -20*time.Hour, 10*time.Hour, 6*24*time.Hour)), live, true},
		{"multi-tenant, export-only session", false, multi(hosted(1, -30*time.Minute, 20*time.Minute, 20*time.Minute)), live, true},
	} {
		for _, by := range []string{"deselect", "remove"} {
			t.Run(c.name+"/"+by, func(t *testing.T) {
				p, _ := pairedOnly(t)
				colleague := p.addUser(t, "colleague")
				var theirs, secret string
				if c.identity {
					theirs = colleague.createIdentity(t)
				} else {
					var code int
					if theirs, secret, code = colleague.register(t, colleague.mintToken(t), bytes.Repeat([]byte{4}, 32)); code != http.StatusOK {
						t.Fatalf("register=%d", code)
					}
				}
				// The key is on these two devices only.
				notebook := seedContainer(t, p, "team", "", map[string]string{pairUser: "owner", colleague.id: "editor"})
				wrapTo(t, p, notebook, p.deviceID)
				wrapTo(t, p, notebook, theirs)
				if c.change != nil {
					c.change(t, p, colleague, theirs)
				}
				// A copy counts only on a device the server itself still answers (asking marks it used).
				cut := strings.Contains(c.name, "sign-in check cuts")
				if !c.identity && (cut || !c.kept) {
					phone := pairClient{url: p.url, deviceID: theirs, deviceSecret: secret}
					if code, out := status(t, phone.doDeviceOnly(t, http.MethodGet, "/api/v1/containers", nil)); cut != (code == http.StatusUnauthorized) {
						t.Fatalf("the colleague's device: %d %s", code, out)
					}
				}
				act := func() string {
					t.Helper()
					method, path, body := http.MethodPut, "/containers", "[]"
					if by == "remove" {
						method, path, body = http.MethodDelete, "", ""
					}
					res := p.do(t, method, "/api/v1/devices/"+p.deviceID+path, []byte(body), true, false)
					kept := res.Header.Get("X-Kynotes-Kept-Keys")
					if code, out := status(t, res); code != http.StatusNoContent {
						t.Fatalf("%s=%d %s", by, code, out)
					}
					return kept
				}
				want, header := 0, ""
				if by == "remove" { // pairedOnly's own notebook keeps its only copy
					header = "1"
				} else {
					exec(t, p, `DELETE FROM key_envelopes WHERE device_id=? AND container_id<>?`, p.deviceID, notebook)
				}
				if c.kept {
					want, header = 1, map[string]string{"deselect": "1", "remove": "2"}[by]
				}
				if kept := act(); kept != header || envelopes(t, p, p.deviceID, notebook) != want || envelopes(t, p, theirs, notebook) != 1 {
					t.Fatalf("kept=%q, %d copies here, %d theirs; want %q, %d, 1", kept, envelopes(t, p, p.deviceID, notebook), envelopes(t, p, theirs, notebook), header, want)
				}
				if by == "remove" {
					var reason string
					if err := p.db.QueryRow(`SELECT reason_code FROM audit_events WHERE event='device.revoke' AND actor_device_id=?`, p.deviceID).Scan(&reason); err != nil || reason != "keys_kept="+header {
						t.Errorf("audit reason=%q %v, want keys_kept=%s", reason, err, header)
					}
				}
				// A kept copy is out of reach of the device that holds it, and theirs of a colleague who is
				// disabled or no member any more.
				if c.name == "account disabled" || c.name == "membership ended" {
					if code, out := status(t, colleague.do(t, http.MethodGet, "/api/v1/containers/"+notebook+"/envelopes", nil, false, false)); code != http.StatusNotFound && code != http.StatusUnauthorized {
						t.Errorf("the colleague fetches keys: %d %s", code, out)
					}
				}
				if code, out := status(t, p.doDeviceOnly(t, http.MethodGet, "/api/v1/containers/"+notebook+"/envelopes", nil)); code != http.StatusNotFound && code != http.StatusUnauthorized {
					t.Errorf("the device fetches the key: %d %s", code, out)
				}
				if c.back == nil {
					return
				}
				c.back(t, p, colleague, theirs)
				if act(); envelopes(t, p, p.deviceID, notebook) != 0 || envelopes(t, p, theirs, notebook) != 1 {
					t.Errorf("once the colleague can open it again: %d copies here, %d theirs; want 0, 1", envelopes(t, p, p.deviceID, notebook), envelopes(t, p, theirs, notebook))
				}
			})
		}
	}
}

// A personal notebook, made through the API, counts its owner's own other device. Every
// notebook has its owner's membership row; without it the server hands out no key, so a copy counts
// for nothing and both stay.
func TestAPersonalNotebookCountsTheOwnersOtherDevice(t *testing.T) {
	for _, row := range []bool{true, false} {
		t.Run(map[bool]string{true: "with its owner's row", false: "without"}[row], func(t *testing.T) {
			p, _ := pairedOnly(t)
			tablet, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{2}, 32))
			if code != http.StatusOK {
				t.Fatalf("register=%d", code)
			}
			code, out := status(t, p.do(t, http.MethodPost, "/api/v1/containers", []byte(`{"kind":"workbook"}`), true, false))
			var notebook struct{ ID string }
			if code != http.StatusOK || json.Unmarshal([]byte(out), &notebook) != nil {
				t.Fatalf("create=%d %s", code, out)
			}
			if !row {
				if _, err := p.db.Exec(`DELETE FROM memberships WHERE container_id=?`, notebook.ID); err != nil {
					t.Fatal(err)
				}
			}
			wrapTo(t, p, notebook.ID, p.deviceID)
			wrapTo(t, p, notebook.ID, tablet)
			if code, out := status(t, p.do(t, http.MethodPut, "/api/v1/devices/"+p.deviceID+"/containers", []byte(`[]`), true, false)); code != http.StatusNoContent {
				t.Fatalf("deselect=%d %s", code, out)
			}
			want := map[bool]int{true: 0, false: 1}[row]
			if here, there := envelopes(t, p, p.deviceID, notebook.ID), envelopes(t, p, tablet, notebook.ID); here != want || there != 1 {
				t.Fatalf("after deselecting on the phone: phone %d, tablet %d; want %d, 1", here, there, want)
			}
			res := p.do(t, http.MethodDelete, "/api/v1/devices/"+tablet, nil, true, false)
			res.Body.Close()
			if kept := res.Header.Get("X-Kynotes-Kept-Keys"); res.StatusCode != http.StatusNoContent || kept != "1" || envelopes(t, p, tablet, notebook.ID) != 1 {
				t.Fatalf("removing the tablet=%d kept=%q copies=%d", res.StatusCode, kept, envelopes(t, p, tablet, notebook.ID))
			}
		})
	}
}

// resetPassword resets the account's password: by an administrator, or ("recover") with its recovery code.
func resetPassword(t *testing.T, p *pairClient, path string) {
	t.Helper()
	defer pushOf(t, p.db, pairUser, p.sessionID)("a reset by "+path, false)
	salt := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	if path == "recover" {
		recovery, hash, err := auth.NewRecoveryCode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.db.Exec(`UPDATE users SET recovery_hash=?,password_admin_known=0 WHERE id=?`, hash, pairUser); err != nil {
			t.Fatal(err)
		}
		body := `{"username":"pair","recoveryCode":` + quote(recovery) + `,"newAuthSecret":"` + strings.Repeat("d", 64) + `","newLoginSalt":"` + salt + `","iterations":600000}`
		if code, out := status(t, p.do(t, http.MethodPost, "/api/v1/auth/recover", []byte(body), false, false)); code != http.StatusOK {
			t.Fatalf("recover=%d %s", code, out)
		}
	} else {
		admin := p.addAdmin(t, "ops")
		admin.stepUp(t)
		body := `{"newAuthSecret":"` + strings.Repeat("d", 64) + `","newLoginSalt":"` + salt + `","iterations":600000}`
		if code, out := status(t, admin.do(t, http.MethodPost, "/api/v1/admin/users/"+pairUser+"/password", []byte(body), true, false)); code != http.StatusNoContent {
			t.Fatalf("admin reset=%d %s", code, out)
		}
	}
}

// A person's own identity counts as another copy only while its private key can still be recovered
// after the operation. A password reset takes the password's copy of it away, so without a recovery
// copy the phone's envelope is the last one that anyone could open; a deselection leaves it.
func TestAnIdentityCountsOnlyWhileItsKeyCanBeRecovered(t *testing.T) {
	for _, recoverable := range []bool{false, true} {
		for _, path := range []string{"admin", "recover", "deselect"} {
			t.Run(map[bool]string{false: "password copy only", true: "recovery copy too"}[recoverable]+"/"+path, func(t *testing.T) {
				p, _ := pairedOnly(t)
				identity := p.createIdentity(t)
				if recoverable {
					if _, err := p.db.Exec(`UPDATE user_identities SET recovery_id='rcv_keep',recovery_alg='aes-256-gcm',recovery_wrapped_key=? WHERE user_id=?`, bytes.Repeat([]byte{9}, 76), pairUser); err != nil {
						t.Fatal(err)
					}
				}
				notebook := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner"})
				wrapTo(t, p, notebook, p.deviceID)
				wrapTo(t, p, notebook, identity)
				want := 0
				if path == "deselect" {
					if code, out := status(t, p.do(t, http.MethodPut, "/api/v1/devices/"+p.deviceID+"/containers", []byte(`[]`), true, false)); code != http.StatusNoContent {
						t.Fatalf("deselect=%d %s", code, out)
					}
				} else {
					resetPassword(t, p, path)
					if !recoverable {
						want = 1
					}
				}
				if here, there := envelopes(t, p, p.deviceID, notebook), envelopes(t, p, identity, notebook); here != want || there != 1 {
					t.Fatalf("after %s: phone %d, identity %d; want %d, 1", path, here, there, want)
				}
			})
		}
	}
}

// An administrator password reset and an account recovery revoke every paired device; each keeps a
// device's envelope that is the last copy of a key, and deletes one another member's live device
// still holds. A copy on a revoked device (the editor's old tablet) counts for nothing: nobody can
// open it, so the person's copy of that notebook stays too.
func TestResetAndRecoveryKeepTheLastCopyOfAKey(t *testing.T) {
	for _, path := range []string{"admin", "recover"} {
		t.Run(path, func(t *testing.T) {
			p, only := pairedOnly(t)
			editor := p.addUser(t, "editor")
			editorDevice, _, code := editor.register(t, editor.mintToken(t), bytes.Repeat([]byte{4}, 32))
			if code != http.StatusOK {
				t.Fatalf("register editor=%d", code)
			}
			team := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner", editor.id: "editor"})
			wrapTo(t, p, team, p.deviceID)
			wrapTo(t, p, team, editorDevice)
			oldTablet, _, code := editor.register(t, editor.mintToken(t), bytes.Repeat([]byte{6}, 32))
			if code != http.StatusOK {
				t.Fatalf("register editor's tablet=%d", code)
			}
			if _, err := p.db.Exec(`UPDATE devices SET revoked_at='2026-12-21T00:00:00Z' WHERE id=?`, oldTablet); err != nil {
				t.Fatal(err)
			}
			stale := seedContainer(t, p, "workbook", "", map[string]string{pairUser: "owner", editor.id: "editor"})
			wrapTo(t, p, stale, p.deviceID)
			wrapTo(t, p, stale, oldTablet)
			resetPassword(t, p, path)
			if !revoked(t, p, p.deviceID) || envelopes(t, p, p.deviceID, only) != 1 || envelopes(t, p, p.deviceID, team) != 0 || envelopes(t, p, editorDevice, team) != 1 || envelopes(t, p, p.deviceID, stale) != 1 {
				t.Fatalf("after %s: revoked=%v only=%d team(device)=%d team(editor)=%d stale(device)=%d", path, revoked(t, p, p.deviceID), envelopes(t, p, p.deviceID, only), envelopes(t, p, p.deviceID, team), envelopes(t, p, editorDevice, team), envelopes(t, p, p.deviceID, stale))
			}
		})
	}
}

// Two devices that hold the only two copies of a notebook key, one person's or the last devices of
// two members of a shared notebook, removed at the same moment: each removal checks for a copy on
// another live device, so without a shared lock both could see the other's copy as live and both
// delete theirs. Every caller of deleteEnvelopesKeepingLastTx takes the account's org writer lock
// (requestOrgTx), one for all members of a notebook, or the exclusive install lock (dbTx) when its
// transaction begins, before that check reads, so the removals run one after the other: the first
// deletes its copy, the second keeps the last one and says so. On PostgreSQL that is the advisory
// lock; on SQLite, the immediate transaction.
func TestTwoRemovalsAtOnceKeepTheLastCopy(t *testing.T) {
	twoAtOnceKeepTheLastCopy(t, http.MethodDelete, "", "")
}

// The same for two devices that deselect the notebook at the same moment.
func TestTwoDeselectionsAtOnceKeepTheLastCopy(t *testing.T) {
	twoAtOnceKeepTheLastCopy(t, http.MethodPut, "/containers", "[]")
}

func twoAtOnceKeepTheLastCopy(t *testing.T, method, path, body string) {
	t.Helper()
	remove := func(p *pairClient, device string) (int, string, error) {
		req, err := http.NewRequest(method, p.url+"/api/v1/devices/"+device+path, strings.NewReader(body))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set(keySchemeHeader, keySchemeShared)
		for _, c := range p.hc.Jar.Cookies(req.URL) {
			if c.Name == "csrf_token" {
				req.Header.Set("X-CSRF-Token", c.Value)
			}
		}
		res, err := p.hc.Do(req)
		if err != nil {
			return 0, "", err
		}
		res.Body.Close()
		return res.StatusCode, res.Header.Get("X-Kynotes-Kept-Keys"), nil
	}
	p := newPairClient(t, strings.Repeat("p", 32))
	colleague := p.addUser(t, "colleague")
	key := byte(10) // a new device each time: the same key would register the same device again
	register := func(t *testing.T, p *pairClient) string {
		t.Helper()
		key++
		id, _, code := p.register(t, p.mintToken(t), bytes.Repeat([]byte{key}, 32))
		if code != http.StatusOK {
			t.Fatalf("register=%d", code)
		}
		return id
	}
	for _, c := range []struct {
		name  string
		kind  string
		other *pairClient
		roles map[string]string
	}{
		{"one person", "workbook", p, map[string]string{pairUser: "owner"}},
		{"two members", "team", colleague.pairClient, map[string]string{pairUser: "owner", colleague.id: "editor"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			for round := range 5 {
				a, b := register(t, p), register(t, c.other)
				notebook := seedContainer(t, p, c.kind, "", c.roles)
				wrapTo(t, p, notebook, a)
				wrapTo(t, p, notebook, b)
				type answer struct {
					code int
					kept string
					err  error
				}
				answers := make(chan answer, 2)
				start := make(chan struct{})
				for device, by := range map[string]*pairClient{a: p, b: c.other} {
					go func() {
						<-start
						code, kept, err := remove(by, device)
						answers <- answer{code, kept, err}
					}()
				}
				close(start)
				var said []string
				for range 2 {
					got := <-answers
					if got.err != nil || got.code != http.StatusNoContent {
						t.Fatalf("round %d: remove=%d %v", round, got.code, got.err)
					}
					said = append(said, got.kept)
				}
				left := envelopes(t, p, a, notebook) + envelopes(t, p, b, notebook)
				if left != 1 || !slices.Contains(said, "1") || !slices.Contains(said, "") {
					t.Fatalf("round %d: %d copies left, kept headers %q; want one copy, said once", round, left, said)
				}
			}
		})
	}
}

// Self-hosted too, a disabled account's paired phone is told to erase, by its own secret alone. One that
// was only unpaired isn't, nor is one whose account is in a state this version doesn't know.
func TestADisabledAccountsPairedPhoneErasesSelfHosted(t *testing.T) {
	p, _ := pairedOnly(t)
	admin := p.addAdmin(t, "ops")
	admin.stepUp(t)
	want := func(when string, wantCode string) {
		t.Helper()
		for _, path := range []string{"/api/v1/sync/pending", "/api/v1/me/identity"} {
			if code, out := status(t, p.doDeviceOnly(t, http.MethodGet, path, nil)); code != 401 || errorCode(t, out) != wantCode {
				t.Errorf("%s: %s: %d %s, want %s", when, path, code, out, wantCode)
			}
		}
	}
	set := func(state string) {
		t.Helper()
		if code, out := setAccount(t, admin, pairUser, "user", state, "0"); code != http.StatusNoContent {
			t.Fatalf("%s=%d %s", state, code, out)
		}
	}
	set("disabled")
	want("disabled", "device_revoked")
	secret := p.deviceSecret
	p.deviceSecret += "x"
	want("disabled, another secret", "unauthenticated")
	p.deviceSecret = secret
	set("active")
	want("enabled again", "unauthenticated") // its sign-in stays ended: an unpaired phone
	for state, code := range map[string]string{"erased": "device_revoked", "unheard-of": "unauthenticated"} {
		if _, err := p.db.Exec(`UPDATE users SET status=? WHERE id=?`, state, pairUser); err != nil {
			t.Fatal(err)
		}
		want(state, code)
	}
	// The same for a phone whose app signed in itself: a disabling or a role change by an administrator
	// ends that sign-in as expired.
	native := func() {
		t.Helper()
		if _, err := p.db.Exec(`UPDATE users SET status='active' WHERE id=?`, pairUser); err != nil {
			t.Fatal(err)
		}
		if _, err := p.db.Exec(`UPDATE devices SET sso_issuer='https://id.test',sso_issued_at=?,revoked_at='',expires_at=?,hard_expires_at=? WHERE user_id=? AND platform<>'identity'`,
			time.Now().Unix(), time.Now().Add(auth.NativeDeviceIdle).UTC().Format(time.RFC3339), time.Now().Add(auth.NativeDeviceHard).UTC().Format(time.RFC3339), pairUser); err != nil {
			t.Fatal(err)
		}
	}
	native()
	set("disabled")
	want("native, disabled", "device_revoked")
	set("active")
	want("native, enabled again", "session_expired")
}
