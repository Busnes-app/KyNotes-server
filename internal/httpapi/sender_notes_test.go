package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/kynotes-server/internal/keyprotocol"
	"github.com/Busnes-app/kynotes-server/internal/storage"
	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

// noteTeam is a team notebook in which the admin shared generations 2 and 3 with the editor in v4 envelopes.
type noteTeam struct {
	team
	org                                        string
	private, public, adminPrivate, adminPublic []byte
	envelopes                                  map[uint32][]byte
}

func newNoteTeam(t *testing.T) *noteTeam {
	t.Helper()
	n := &noteTeam{team: newTeam(t), envelopes: map[uint32][]byte{}}
	if err := n.owner.db.QueryRow(`SELECT org_id FROM users WHERE id=?`, n.editor.id).Scan(&n.org); err != nil {
		t.Fatal(err)
	}
	var err error
	if n.private, n.public, err = teamkeys.GeneratePQIdentity(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	if n.adminPrivate, n.adminPublic, err = teamkeys.GeneratePQIdentity(bytes.Repeat([]byte{8}, 32)); err != nil {
		t.Fatal(err)
	}
	n.setKey(t, n.editorID, n.public)
	n.setKey(t, n.adminID, n.adminPublic)
	n.rotate(t, n.id, 1)
	n.rotate(t, n.id, 2)
	for _, generation := range []uint32{2, 3} {
		env, err := teamkeys.SealPQEnvelope(bytes.Repeat([]byte{3}, 32), n.public, n.org, n.id, generation, n.editorID, n.adminPrivate, n.adminID)
		if err != nil {
			t.Fatal(err)
		}
		n.envelopes[generation] = env
		n.exec(t, `UPDATE key_envelopes SET envelope=? WHERE container_id=? AND device_id=? AND key_generation=?`, env, n.id, n.editorID, generation)
	}
	return n
}

func (n *noteTeam) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := n.owner.db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func (n *noteTeam) setKey(t *testing.T, device string, key []byte) {
	t.Helper()
	n.exec(t, `UPDATE devices SET public_key=? WHERE id=?`, base64.StdEncoding.EncodeToString(key), device)
}

// signed is a note by private about who sealed envelope.
func (n *noteTeam) signed(t *testing.T, private, envelope []byte, org, cid string, generation uint32, recipient string, sender []byte) []byte {
	t.Helper()
	message, err := keyprotocol.SenderNoteMessage(envelope, org, cid, generation, recipient, sender)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := hybridsig.FromSeeds(private[65:97], private[97:129])
	if err != nil {
		t.Fatal(err)
	}
	signature, err := signer.Sign(keyprotocol.SenderNoteLabel, message)
	if err != nil {
		t.Fatal(err)
	}
	return append(signature, sender...)
}

func (n *noteTeam) note(t *testing.T, generation uint32) []byte {
	t.Helper()
	return n.signed(t, n.private, n.envelopes[generation], n.org, n.id, generation, n.editorID, n.adminPublic)
}

func (n *noteTeam) stored(t *testing.T, device string, generation int64) (envelope, note []byte) {
	t.Helper()
	if err := n.owner.db.QueryRow(`SELECT envelope,sender_note FROM key_envelopes WHERE container_id=? AND device_id=? AND key_generation=?`, n.id, device, generation).Scan(&envelope, &note); err != nil {
		t.Fatal(err)
	}
	return
}

func noteIn(generation int64, note []byte) senderNoteIn {
	return senderNoteIn{generation, base64.StdEncoding.EncodeToString(note)}
}

func notesBody(items ...senderNoteIn) []byte {
	raw, _ := json.Marshal(map[string]any{"notes": items})
	return raw
}

func (n *noteTeam) put(t *testing.T, p *pairClient, csrf bool, items ...senderNoteIn) int {
	t.Helper()
	code, _ := status(t, p.do(t, http.MethodPut, "/api/v1/containers/"+n.id+"/sender-notes", notesBody(items...), csrf, false))
	return code
}

// A note about who sealed an envelope is taken from the person it was sealed for alone, for exactly that
// envelope, once, and only they get it back.
func TestSenderNotesNeedTheRecipientsSignatureForThatEnvelope(t *testing.T) {
	n := newNoteTeam(t)
	ed := n.editor.pairClient
	good := n.note(t, 2)
	bent := bytes.Clone(good)
	bent[0] ^= 1
	otherSender := bytes.Clone(good)
	copy(otherSender[hybridsig.SignatureBytes:], n.public)
	many := make([]senderNoteIn, maxSenderNotes+1)
	for i := range many {
		many[i] = noteIn(2, good)
	}
	envelope := n.envelopes[2]
	for name, items := range map[string][]senderNoteIn{
		"nothing":                     nil,
		"too many":                    many,
		"no note":                     {noteIn(2, nil)},
		"signature alone":             {noteIn(2, good[:hybridsig.SignatureBytes])},
		"bad signature":               {noteIn(2, bent)},
		"another sender key put in":   {noteIn(2, otherSender)},
		"another generation":          {noteIn(3, good)},
		"signed for another":          {noteIn(2, n.signed(t, n.private, envelope, n.org, n.id, 3, n.editorID, n.adminPublic))},
		"another notebook":            {noteIn(2, n.signed(t, n.private, envelope, n.org, n.child, 2, n.editorID, n.adminPublic))},
		"another org":                 {noteIn(2, n.signed(t, n.private, envelope, n.org+"x", n.id, 2, n.editorID, n.adminPublic))},
		"another recipient":           {noteIn(2, n.signed(t, n.private, envelope, n.org, n.id, 2, n.adminID, n.adminPublic))},
		"another envelope":            {noteIn(2, n.signed(t, n.private, n.envelopes[3], n.org, n.id, 2, n.editorID, n.adminPublic))},
		"somebody who didn't seal it": {noteIn(2, n.signed(t, n.private, envelope, n.org, n.id, 2, n.editorID, n.public))},
		"signed by the sender":        {noteIn(2, n.signed(t, n.adminPrivate, envelope, n.org, n.id, 2, n.editorID, n.adminPublic))},
		"no such envelope":            {noteIn(9, n.signed(t, n.private, envelope, n.org, n.id, 9, n.editorID, n.adminPublic))},
		"generation out of range":     {noteIn(1<<32+2, good)},
		"a good one beside a bad one": {noteIn(2, good), noteIn(3, good)},
		"one envelope twice":          {noteIn(2, good), noteIn(2, n.note(t, 2))},
	} {
		if code := n.put(t, ed, true, items...); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if code := n.put(t, ed, false, noteIn(2, good)); code != http.StatusForbidden {
		t.Error("without CSRF", code)
	}
	if code := n.put(t, n.admin.pairClient, true, noteIn(2, good)); code != http.StatusBadRequest {
		t.Error("another member", code)
	}
	if code, _ := status(t, ed.do(t, http.MethodPut, "/api/v1/containers/nope/sender-notes", notesBody(noteIn(2, good)), true, false)); code != http.StatusBadRequest {
		t.Error("bad notebook ID", code)
	}
	for _, generation := range []int64{2, 3} {
		if _, note := n.stored(t, n.editorID, generation); note != nil {
			t.Fatal("a refused request left a note", generation)
		}
	}

	// No confirmation is asked for: a note gives nobody a key.
	n.exec(t, `UPDATE sessions SET stepup_at=''`)
	if code := n.put(t, ed, true, noteIn(2, good), noteIn(3, n.note(t, 3))); code != http.StatusNoContent {
		t.Fatal("notes", code)
	}
	if env, note := n.stored(t, n.editorID, 2); !bytes.Equal(note, good) || !bytes.Equal(env, envelope) {
		t.Fatal("not stored, or the envelope changed")
	}
	// The first stays. HybridSig signatures differ each time, so a second one would be seen.
	if code := n.put(t, ed, true, noteIn(2, n.note(t, 2))); code != http.StatusNoContent {
		t.Fatal("again", code)
	}
	if _, note := n.stored(t, n.editorID, 2); !bytes.Equal(note, good) {
		t.Fatal("a stored note was replaced")
	}
	// Nothing is checked for an envelope that has its note, and the one beside it still gets checked.
	if code := n.put(t, ed, true, noteIn(2, bent)); code != http.StatusNoContent {
		t.Error("noted already", code)
	}
	if code := n.put(t, ed, true, noteIn(2, bent), noteIn(9, good)); code != http.StatusBadRequest {
		t.Error("a bad one beside one noted already", code)
	}
	if _, note := n.stored(t, n.editorID, 2); !bytes.Equal(note, good) {
		t.Fatal("a stored note was replaced")
	}
	if _, note := n.stored(t, n.adminID, 2); note != nil {
		t.Fatal("another member's envelope got a note")
	}

	shown := func(p *pairClient) map[string]string {
		t.Helper()
		code, body := status(t, p.do(t, http.MethodGet, "/api/v1/containers/"+n.id+"/envelopes", nil, false, false))
		var rows []struct {
			DeviceID, SenderNote string
			KeyGeneration        int64
		}
		if err := json.Unmarshal([]byte(body), &rows); code != http.StatusOK || err != nil || len(rows) == 0 {
			t.Fatal(code, err, body)
		}
		out := map[string]string{}
		for _, row := range rows {
			if row.SenderNote != "" {
				out[row.DeviceID] += row.SenderNote
			}
		}
		return out
	}
	if got := shown(ed); len(got) != 1 || len(got[n.editorID]) != 2*len(noteIn(2, good).Note) {
		t.Fatal("the person's own notes", len(got))
	}
	if got := shown(n.owner); len(got) != 0 {
		t.Fatal("the owner sees another member's notes")
	}

	// The identity went, or the person did, while the session goes on.
	for name, c := range map[string]struct {
		sql, undo, arg string
		want           int
	}{
		"revoked identity": {`UPDATE devices SET revoked_at='2026-10-07T00:00:00Z' WHERE id=?`, `UPDATE devices SET revoked_at='' WHERE id=?`, n.editorID, 400},
		"removed member":   {`UPDATE memberships SET revoked_at='2026-10-07T00:00:00Z' WHERE user_id=?`, `UPDATE memberships SET revoked_at='' WHERE user_id=?`, n.editor.id, 404},
		"deleted notebook": {`UPDATE containers SET deleted_at='2026-10-07T00:00:00Z' WHERE id=?`, `UPDATE containers SET deleted_at='' WHERE id=?`, n.id, 404},
	} {
		n.exec(t, c.sql, c.arg)
		if code := n.put(t, ed, true, noteIn(2, good)); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
		n.exec(t, c.undo, c.arg)
	}
	n.exec(t, `UPDATE key_envelopes SET sender_note=NULL WHERE container_id=? AND device_id=? AND key_generation=2`, n.id, n.editorID)
	n.setKey(t, n.editorID, n.adminPublic)
	if code := n.put(t, ed, true, noteIn(2, good)); code != http.StatusBadRequest {
		t.Error("signed by the key before a reset", code)
	}
	n.setKey(t, n.editorID, n.public)

	// A re-wrap of the person's own copy is another envelope: the note about the old one goes.
	ed.stepUp(t)
	if code, body := status(t, ed.do(t, http.MethodPut, "/api/v1/containers/"+n.id+"/envelopes", envelopesBody(envJSON(n.editorID, 3, 5)), true, false)); code != http.StatusNoContent {
		t.Fatal("re-wrap", code, body)
	}
	if _, note := n.stored(t, n.editorID, 3); note != nil {
		t.Fatal("the note outlived its envelope")
	}
	n.exec(t, `DELETE FROM user_identities WHERE user_id=?`, n.editor.id)
	if code := n.put(t, ed, true, noteIn(2, good)); code != http.StatusBadRequest {
		t.Error("no identity", code)
	}
}

// A session that ends after the request was let in stores no note.
func TestAnEndedSessionLeavesNoSenderNote(t *testing.T) {
	n := newNoteTeam(t)
	code, body := n.editor.sendRacing(t, http.MethodPut, "/api/v1/containers/"+n.id+"/sender-notes", map[string]string{"Content-Type": "application/json"}, notesBody(noteIn(2, n.note(t, 2))), func() {
		if _, err := n.owner.db.Exec(`DELETE FROM sessions WHERE user_id=?`, n.editor.id); err != nil {
			t.Error(err)
		}
	})
	if _, note := n.stored(t, n.editorID, 2); code != http.StatusUnauthorized || note != nil {
		t.Fatal(code, body, len(note))
	}
}

// Nor does an identity that is reset, or an envelope that is replaced, between the check of the signature
// and the write.
func TestSenderNoteIsRecheckedBeforeTheCommit(t *testing.T) {
	if !storage.OnPostgresTest() {
		t.Skip("needs the org's writer lock: set KYNOTES_TEST_DATABASE_URL")
	}
	n := newNoteTeam(t)
	row := ` WHERE container_id='` + n.id + `' AND device_id='` + n.editorID + `' AND key_generation=2`
	for _, c := range []struct {
		name, change, undo string
		want               int
	}{
		{"another key", `UPDATE devices SET public_key='` + base64.StdEncoding.EncodeToString(n.adminPublic) + `' WHERE id='` + n.editorID + `'`, `UPDATE devices SET public_key='` + base64.StdEncoding.EncodeToString(n.public) + `' WHERE id='` + n.editorID + `'`, 400},
		{"revoked", `UPDATE devices SET revoked_at='2026-10-07T00:00:00Z' WHERE id='` + n.editorID + `'`, `UPDATE devices SET revoked_at='' WHERE id='` + n.editorID + `'`, 400},
		{"another envelope", `UPDATE key_envelopes SET envelope=envelope||'\x00'::bytea` + row, `UPDATE key_envelopes SET envelope=substring(envelope from 1 for length(envelope)-1)` + row, 204},
	} {
		got := racingWriter(t, n.owner.db, n.org, func() int {
			code, err := n.editor.send(http.MethodPut, "/api/v1/containers/"+n.id+"/sender-notes", notesBody(noteIn(2, n.note(t, 2))))
			if err != nil {
				t.Error(err)
			}
			return code
		}, c.change)
		if _, note := n.stored(t, n.editorID, 2); got != c.want || note != nil {
			t.Errorf("%s: %d, want %d; note of %d bytes", c.name, got, c.want, len(note))
		}
		n.exec(t, c.undo)
	}
	if code := n.put(t, n.editor.pairClient, true, noteIn(2, n.note(t, 2))); code != http.StatusNoContent {
		t.Fatal("afterwards", code)
	}
	if _, note := n.stored(t, n.editorID, 2); note == nil {
		t.Fatal("none of the refusals was about the request, and yet no note")
	}
}
