package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

// A member's own copies are replaced on the word of their identity key alone, and by nothing else.
func TestOwnCopiesNeedTheIdentityKeysSignature(t *testing.T) {
	tm := newTeam(t)
	db, ed := tm.owner.db, tm.editor
	var org string
	if err := db.QueryRow(`SELECT org_id FROM users WHERE id=?`, ed.id).Scan(&org); err != nil {
		t.Fatal(err)
	}
	private, public, err := teamkeys.GeneratePQIdentity(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	stranger, strangerPublic, err := teamkeys.GeneratePQIdentity(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	setKey := func(device string, key []byte) {
		t.Helper()
		if _, err := db.Exec(`UPDATE devices SET public_key=? WHERE id=?`, base64.StdEncoding.EncodeToString(key), device); err != nil {
			t.Fatal(err)
		}
	}
	setKey(tm.editorID, public)
	setKey(tm.adminID, strangerPublic)
	tm.rotate(t, tm.id, 1)
	tm.rotate(t, tm.id, 2)
	key := bytes.Repeat([]byte{3}, 32)
	seal := func(private []byte, sender, org, cid string, generation uint32, recipient string, recipientPublic []byte) []byte {
		t.Helper()
		env, err := teamkeys.SealPQEnvelope(key, recipientPublic, org, cid, generation, recipient, private, sender)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	row := func(device string, generation int64, alg string, env []byte) string {
		raw, _ := json.Marshal(envelopeIn{DeviceID: device, KeyGeneration: generation, Alg: alg, Envelope: base64.StdEncoding.EncodeToString(env)})
		return string(raw)
	}
	stored := func(device string, generation int64) []byte {
		t.Helper()
		var env []byte
		if err := db.QueryRow(`SELECT envelope FROM key_envelopes WHERE container_id=? AND device_id=? AND key_generation=?`, tm.id, device, generation).Scan(&env); err != nil {
			t.Fatal(err)
		}
		return env
	}
	path := "/api/v1/containers/" + tm.id + "/own-envelopes"
	put := func(p *pairClient, csrf bool, items ...string) int {
		t.Helper()
		code, _ := status(t, p.do(t, http.MethodPut, path, envelopesBody(items...), csrf, false))
		return code
	}
	own := func(generation uint32) []byte {
		return seal(private, tm.editorID, org, tm.id, generation, tm.editorID, public)
	}
	good := own(2)
	before := stored(tm.editorID, 2)
	bent := bytes.Clone(good)
	bent[len(bent)-1] ^= 1
	swapped := bytes.Clone(good)
	swapped[len(swapped)-1-len(good)/2] ^= 1
	many := make([]string, maxOwnCopies+1)
	for i := range many {
		many[i] = row(tm.editorID, 2, envelopeAlg, good)
	}
	for name, refused := range map[string]struct {
		items []string
		want  int
	}{
		"nothing":              {nil, 400},
		"too many":             {many, 400},
		"bad signature":        {[]string{row(tm.editorID, 2, envelopeAlg, bent)}, 400},
		"changed ciphertext":   {[]string{row(tm.editorID, 2, envelopeAlg, swapped)}, 400},
		"another generation":   {[]string{row(tm.editorID, 3, envelopeAlg, good)}, 400},
		"another notebook":     {[]string{row(tm.editorID, 2, envelopeAlg, seal(private, tm.editorID, org, tm.child, 2, tm.editorID, public))}, 400},
		"another org":          {[]string{row(tm.editorID, 2, envelopeAlg, seal(private, tm.editorID, org+"x", tm.id, 2, tm.editorID, public))}, 400},
		"sealed by somebody":   {[]string{row(tm.editorID, 2, envelopeAlg, seal(stranger, tm.adminID, org, tm.id, 2, tm.editorID, public))}, 400},
		"in the person's name": {[]string{row(tm.editorID, 2, envelopeAlg, seal(stranger, tm.editorID, org, tm.id, 2, tm.editorID, public))}, 400},
		"for somebody else":    {[]string{row(tm.adminID, 2, envelopeAlg, seal(private, tm.editorID, org, tm.id, 2, tm.adminID, strangerPublic))}, 400},
		"older format":         {[]string{row(tm.editorID, 2, legacyEnvelopeAlg, good)}, 400},
		"no copy yet":          {[]string{row(tm.editorID, 1, envelopeAlg, own(1))}, 403},
		"one of two":           {[]string{row(tm.editorID, 2, envelopeAlg, good), row(tm.editorID, 1, envelopeAlg, own(1))}, 403},
	} {
		if code := put(ed.pairClient, true, refused.items...); code != refused.want {
			t.Errorf("%s: %d, want %d", name, code, refused.want)
		}
	}
	if code := put(ed.pairClient, false, row(tm.editorID, 2, envelopeAlg, good)); code != http.StatusForbidden {
		t.Error("without CSRF", code)
	}
	if code := put(tm.admin.pairClient, true, row(tm.editorID, 2, envelopeAlg, good)); code != http.StatusBadRequest {
		t.Error("another member's copy", code)
	}
	if code := put(ed.pairClient, true, row(tm.editorID, 9, envelopeAlg, own(9))); code != http.StatusForbidden {
		t.Error("a generation the notebook never had", code)
	}
	if !bytes.Equal(stored(tm.editorID, 2), before) {
		t.Fatal("a refused request changed the stored copy")
	}
	others := stored(tm.adminID, 2)

	// No confirmation is asked for: the signature is the proof.
	if _, err := db.Exec(`UPDATE sessions SET stepup_at=''`); err != nil {
		t.Fatal(err)
	}
	next := own(3)
	if code := put(ed.pairClient, true, row(tm.editorID, 2, envelopeAlg, good), row(tm.editorID, 3, envelopeAlg, next)); code != http.StatusNoContent {
		t.Fatal("own copies", code)
	}
	for generation, want := range map[int64][]byte{2: good, 3: next} {
		got := stored(tm.editorID, generation)
		if !bytes.Equal(got, want) {
			t.Fatal("not stored", generation)
		}
		if opened, err := teamkeys.OpenIdentityEnvelope(envelopeAlg, got, private, org, tm.id, uint32(generation), tm.editorID, public); err != nil || !bytes.Equal(opened, key) {
			t.Fatal("does not open", generation, err)
		}
	}
	if !bytes.Equal(stored(tm.adminID, 2), others) {
		t.Fatal("another member's copy changed")
	}
	if generation, shared := generationOf(t, tm.owner, tm.id); generation != 3 || shared != 2 {
		t.Fatal("generation moved", generation, shared)
	}

	// The identity went, or the person did, while the session goes on.
	for name, c := range map[string]struct {
		sql, undo, arg string
		want           int
	}{
		"revoked identity": {`UPDATE devices SET revoked_at='2026-10-07T00:00:00Z' WHERE id=?`, `UPDATE devices SET revoked_at='' WHERE id=?`, tm.editorID, 400},
		"removed member":   {`UPDATE memberships SET revoked_at='2026-10-07T00:00:00Z' WHERE user_id=?`, `UPDATE memberships SET revoked_at='' WHERE user_id=?`, ed.id, 404},
		"deleted notebook": {`UPDATE containers SET deleted_at='2026-10-07T00:00:00Z' WHERE id=?`, `UPDATE containers SET deleted_at='' WHERE id=?`, tm.id, 404},
	} {
		if _, err := db.Exec(c.sql, c.arg); err != nil {
			t.Fatal(err)
		}
		if code := put(ed.pairClient, true, row(tm.editorID, 2, envelopeAlg, good)); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
		if _, err := db.Exec(c.undo, c.arg); err != nil {
			t.Fatal(err)
		}
	}
	setKey(tm.editorID, strangerPublic)
	if code := put(ed.pairClient, true, row(tm.editorID, 2, envelopeAlg, good)); code != http.StatusBadRequest {
		t.Error("signed by the key before a reset", code)
	}
	if _, err := db.Exec(`DELETE FROM user_identities WHERE user_id=?`, ed.id); err != nil {
		t.Fatal(err)
	}
	if code := put(ed.pairClient, true, row(tm.editorID, 2, envelopeAlg, good)); code != http.StatusBadRequest {
		t.Error("no identity", code)
	}
	if code, body := status(t, tm.owner.do(t, http.MethodPut, "/api/v1/containers/nope/own-envelopes", envelopesBody(row(tm.editorID, 2, envelopeAlg, good)), true, false)); code != http.StatusBadRequest || !strings.Contains(body, "invalid_request") {
		t.Error("bad notebook ID", code, body)
	}
}
