package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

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

func wrapGeneration(t *testing.T, p *pairClient, container, device string, generation int) {
	t.Helper()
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

	res := p.do(t, http.MethodDelete, "/api/v1/devices/"+phone, nil, true, false)
	code, out := status(t, res)
	var answer struct {
		KeptKeyNotebooks int    `json:"keptKeyNotebooks"`
		Notice           string `json:"notice"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(out), &answer) != nil || answer.KeptKeyNotebooks != 2 || !strings.Contains(answer.Notice, "only copy of the keys to 2 notebooks.") {
		t.Fatalf("remove the phone=%d %s", code, out)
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
	if code, out := status(t, p.do(t, http.MethodDelete, "/api/v1/devices/"+spare, nil, true, false)); code != http.StatusNoContent || out != "" {
		t.Fatalf("remove a device with no last copy=%d %q", code, out)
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
			if !revoked(t, p, p.deviceID) || envelopes(t, p, p.deviceID, only) != 1 || envelopes(t, p, p.deviceID, team) != 0 || envelopes(t, p, editorDevice, team) != 1 || envelopes(t, p, p.deviceID, stale) != 1 {
				t.Fatalf("after %s: revoked=%v only=%d team(device)=%d team(editor)=%d stale(device)=%d", path, revoked(t, p, p.deviceID), envelopes(t, p, p.deviceID, only), envelopes(t, p, p.deviceID, team), envelopes(t, p, editorDevice, team), envelopes(t, p, p.deviceID, stale))
			}
		})
	}
}

func TestKeptKeysNoticeCountsNotebooks(t *testing.T) {
	if one, two := keptKeysNotice(1), keptKeysNotice(2); !strings.Contains(one, "keys to 1 notebook.") || !strings.Contains(two, "keys to 2 notebooks.") {
		t.Fatalf("%q / %q", one, two)
	}
}
