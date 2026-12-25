package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

// An owner or admin shares a key again with a member whose envelope came from somebody who is neither any
// more. Every other envelope stays as it is.
func TestOnlyAnOrphanedEnvelopeIsReplaced(t *testing.T) {
	tm := newTeam(t)
	db := tm.owner.db
	envelope := func(sender string, fill byte) []byte {
		return append(append([]byte{4}, sender...), bytes.Repeat([]byte{fill}, teamkeys.PQEnvelopeBytes-31)...)
	}
	const nobody = "dev_00000000000000000000000000"
	tm.rotate(t, tm.id, 1)
	tm.rotate(t, tm.id, 2)
	tm.admin.stepUp(t)
	tm.editor.stepUp(t)
	set := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	share := func(p *pairClient, sender, to string, generation int64) int {
		t.Helper()
		row, _ := json.Marshal(envelopeIn{DeviceID: to, KeyGeneration: generation, Alg: envelopeAlg, Envelope: base64.StdEncoding.EncodeToString(envelope(sender, 9))})
		code, _ := status(t, p.do(t, http.MethodPut, "/api/v1/containers/"+tm.id+"/envelopes", envelopesBody(string(row)), true, false))
		return code
	}
	role := func(role string) func() {
		return func() {
			set(`UPDATE memberships SET role=? WHERE user_id=? AND container_id=?`, role, tm.admin.id, tm.id)
		}
	}
	still := func() {}
	for name, c := range map[string]struct {
		stored   []byte
		before   func()
		after    func()
		by       *pairClient
		sender   string
		want     int
		replaced bool
	}{
		"from nobody here":             {envelope(nobody, 1), still, still, tm.owner, tm.ownerID, 204, true},
		"from a demoted admin":         {envelope(tm.adminID, 1), role("editor"), role("admin"), tm.owner, tm.ownerID, 204, true},
		"from an admin who left":       {envelope(tm.adminID, 1), func() { set(`UPDATE memberships SET revoked_at='x' WHERE user_id=?`, tm.admin.id) }, func() { set(`UPDATE memberships SET revoked_at='' WHERE user_id=?`, tm.admin.id) }, tm.owner, tm.ownerID, 204, true},
		"from an admin's old identity": {envelope(tm.adminID, 1), func() { set(`UPDATE devices SET revoked_at='x' WHERE id=?`, tm.adminID) }, func() { set(`UPDATE devices SET revoked_at='' WHERE id=?`, tm.adminID) }, tm.owner, tm.ownerID, 204, true},
		"without a sender":             {[]byte("older"), still, still, tm.owner, tm.ownerID, 204, true},
		"from an admin":                {envelope(tm.adminID, 1), still, still, tm.owner, tm.ownerID, 409, false},
		"from the owner":               {envelope(tm.ownerID, 1), still, still, tm.admin.pairClient, tm.adminID, 409, false},
		"the member's own copy":        {envelope(tm.editorID, 1), still, still, tm.owner, tm.ownerID, 409, false},
		"in another admin's name":      {envelope(nobody, 1), still, still, tm.owner, tm.adminID, 409, false},
		"in nobody's name":             {envelope(nobody, 1), still, still, tm.owner, nobody, 409, false},
		"by somebody demoted":          {envelope(nobody, 1), role("editor"), role("admin"), tm.admin.pairClient, tm.adminID, 403, false},
	} {
		set(`UPDATE key_envelopes SET envelope=? WHERE container_id=? AND device_id=?`, c.stored, tm.id, tm.editorID)
		c.before()
		code := share(c.by, c.sender, tm.editorID, 2)
		c.after()
		var now, next []byte
		for generation, at := range map[int]*[]byte{2: &now, 3: &next} {
			if err := db.QueryRow(`SELECT envelope FROM key_envelopes WHERE container_id=? AND device_id=? AND key_generation=?`, tm.id, tm.editorID, generation).Scan(at); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(next, c.stored) {
			t.Errorf("%s: the envelope of another generation changed", name)
		}
		want := c.stored
		if c.replaced {
			want = envelope(c.sender, 9)
		}
		if code != c.want || !bytes.Equal(now, want) {
			t.Errorf("%s: %d, want %d, replaced %v", name, code, c.want, !bytes.Equal(now, c.stored))
		}
	}
	// Only that person's envelope for that generation: the others and the notebook are untouched.
	if n := countEnvelopes(t, tm.owner, tm.id, 2); n != 3 {
		t.Fatal("envelopes", n)
	}
	if generation, shared := generationOf(t, tm.owner, tm.id); generation != 3 || shared != 2 {
		t.Fatal("generation moved", generation, shared)
	}
}
