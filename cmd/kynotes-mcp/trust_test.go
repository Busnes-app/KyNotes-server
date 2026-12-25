package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Busnes-app/kynotes-server/internal/ids"
	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

type person struct {
	userID, deviceID string
	key              *ecdh.PrivateKey
}

func newPerson(t *testing.T) person {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := ids.Mint("usr")
	d, _ := ids.Mint("dev")
	return person{u, d, key}
}

func (p person) pub() string { return base64.StdEncoding.EncodeToString(p.key.PublicKey().Bytes()) }

func (p person) as(role string) member {
	return member{UserID: p.userID, Username: "name-" + role, Role: role, identity: &publicIdentity{p.deviceID, p.pub()}}
}

// seal is a browser at sender wrapping contentKey for to at generation.
func seal(t *testing.T, cid string, generation int64, contentKey []byte, sender, to person) envelopeRow {
	t.Helper()
	env, err := teamkeys.SealEnvelope(contentKey, to.key.PublicKey().Bytes(), cid, uint32(generation), to.deviceID, sender.key, sender.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	return envelopeRow{DeviceID: to.deviceID, KeyGeneration: generation, Alg: teamkeys.EnvelopeAlg, Envelope: base64.StdEncoding.EncodeToString(env)}
}

func randomKey() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

func TestTrustRules(t *testing.T) {
	cid, _ := ids.Mint("cnt")
	agent, owner, editor, stranger := newPerson(t), newPerson(t), newPerson(t), newPerson(t)
	me := self{userID: agent.userID, deviceID: agent.deviceID, key: agent.key}
	k1, k2 := randomKey(), randomKey()
	members := []member{agent.as("editor"), owner.as("owner"), editor.as("editor")}

	t.Run("own identity", func(t *testing.T) {
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, agent, agent)}, me, members, nil, keyState{})
		if err != nil || !bytes.Equal(got.ring[2], k2) || got.known.Mark != 2 || len(got.fresh) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("unpinned owner is pinned on first contact", func(t *testing.T) {
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, owner, agent)}, me, members, map[string]string{}, keyState{})
		if err != nil || !bytes.Equal(got.ring[2], k2) || len(got.fresh) != 1 || got.fresh[0].UserID != owner.userID {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("pinned owner", func(t *testing.T) {
		rows, pins := []envelopeRow{seal(t, cid, 2, k2, owner, agent)}, map[string]string{owner.userID: owner.pub()}
		got, err := openKeyring(cid, rows, me, members, pins, keyState{})
		if err != nil || !bytes.Equal(got.ring[2], k2) || !slices.Equal(got.known.Holders, []string{owner.userID}) {
			t.Fatalf("%+v %v", got, err)
		}
		if again, err := openKeyring(cid, rows, me, members, pins, got.known); err != nil || !bytes.Equal(again.ring[2], k2) || len(again.fresh) != 0 {
			t.Fatalf("%+v %v", again, err)
		}
	})
	t.Run("an admin pinned in another notebook is reported, once", func(t *testing.T) {
		other, k3 := newPerson(t), randomKey()
		pins := map[string]string{owner.userID: owner.pub(), other.userID: other.pub()}
		first, _ := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, owner, agent)}, me, members, pins, keyState{})
		here := append(slices.Clone(members), other.as("admin"))
		// A key this bridge knows says nothing about who else hands it out.
		same, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, other, agent)}, me, here, pins, first.known)
		if err != nil || !bytes.Equal(same.ring[2], k2) || len(same.fresh) != 0 || len(same.known.Holders) != 1 {
			t.Fatalf("%+v %v", same, err)
		}
		rows := []envelopeRow{seal(t, cid, 3, k3, other, agent), seal(t, cid, 4, k3, other, agent)}
		got, err := openKeyring(cid, rows, me, here, pins, first.known)
		if err != nil || !bytes.Equal(got.ring[3], k3) || len(got.fresh) != 1 || got.fresh[0].UserID != other.userID || !slices.Equal(got.known.Holders, []string{owner.userID, other.userID}) {
			t.Fatalf("%+v %v", got, err)
		}
		if again, err := openKeyring(cid, rows, me, here, pins, got.known); err != nil || len(again.fresh) != 0 {
			t.Fatalf("%+v %v", again, err)
		}
	})
	t.Run("a key proves its generation only from a holder of this notebook", func(t *testing.T) {
		other := newPerson(t)
		pins := map[string]string{owner.userID: owner.pub(), other.userID: other.pub()}
		here := append(slices.Clone(members), other.as("admin"))
		known := keyState{Mark: 1, Digests: map[string]string{}, Holders: []string{owner.userID}}
		for _, c := range []struct {
			rows []envelopeRow
			want int64
		}{
			{[]envelopeRow{seal(t, cid, 2, k2, owner, agent)}, 2},
			{[]envelopeRow{seal(t, cid, 2, k2, agent, agent)}, 2},
			{[]envelopeRow{seal(t, cid, 2, k2, other, agent), seal(t, cid, 3, randomKey(), other, agent)}, 0},
		} {
			if got, err := openKeyring(cid, c.rows, me, here, pins, known); err != nil || got.proven != c.want {
				t.Fatalf("proven %d, want %d: %v", got.proven, c.want, err)
			}
		}
	})
	t.Run("history opens from a holder of this notebook only", func(t *testing.T) {
		pins := map[string]string{owner.userID: owner.pub(), editor.userID: editor.pub()}
		known := keyState{Mark: 2, Digests: map[string]string{}, Holders: []string{owner.userID}}
		rows := []envelopeRow{seal(t, cid, 1, k1, editor, agent)}
		if got, err := openKeyring(cid, rows, me, members, pins, known); err != nil || len(got.ring) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
		sum := sha256Sum(k1)
		known.Digests["1"] = hex.EncodeToString(sum[:])
		if got, err := openKeyring(cid, rows, me, members, pins, known); err != nil || !bytes.Equal(got.ring[1], k1) {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("a file from before the list starts it with whoever brought a key it knows", func(t *testing.T) {
		admin, k0 := newPerson(t), randomKey()
		pins := map[string]string{owner.userID: owner.pub(), editor.userID: editor.pub(), admin.userID: admin.pub()}
		here := append(slices.Clone(members), admin.as("admin"))
		sum := sha256Sum(k2)
		known := keyState{Mark: 2, Digests: map[string]string{"2": hex.EncodeToString(sum[:])}}
		// The editor was an owner when they shared generation 2; the server says the others are now.
		rows := []envelopeRow{seal(t, cid, 2, k2, editor, agent), seal(t, cid, 1, k1, editor, agent), seal(t, cid, 1, k0, admin, agent)}
		got, err := openKeyring(cid, rows, me, here, pins, known)
		if err != nil || !slices.Equal(got.known.Holders, []string{editor.userID, admin.userID}) || len(got.fresh) != 1 || got.fresh[0].UserID != admin.userID {
			t.Fatalf("%+v %v", got, err)
		}
		// Nobody proven is an empty list, not null, and it stays one after a restart.
		if got, err = openKeyring(cid, nil, me, here, pins, known); err != nil {
			t.Fatal(err)
		}
		saved, err := json.Marshal(got.known)
		if err != nil || !bytes.Contains(saved, []byte(`"holders":[]`)) {
			t.Fatalf("%s %v", saved, err)
		}
		var read keyState
		if err := json.Unmarshal(saved, &read); err != nil {
			t.Fatal(err)
		}
		if got, err = openKeyring(cid, rows[:1], me, here, pins, read); err != nil || len(got.known.Holders) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("the newest key opens after its sender left when it is known", func(t *testing.T) {
		pins := map[string]string{stranger.userID: stranger.pub()}
		rows := []envelopeRow{seal(t, cid, 2, k2, stranger, agent)}
		sum := sha256Sum(k2)
		known := keyState{Mark: 2, Digests: map[string]string{"2": hex.EncodeToString(sum[:])}, Holders: []string{stranger.userID}}
		if got, err := openKeyring(cid, rows, me, members, pins, known); err != nil || !bytes.Equal(got.ring[2], k2) {
			t.Fatalf("%+v %v", got, err)
		}
		known.Digests = map[string]string{}
		if got, err := openKeyring(cid, rows, me, members, pins, known); err != nil || len(got.ring) != 0 {
			t.Fatalf("a key never seen: %+v %v", got, err)
		}
	})
	t.Run("owner with a malformed user ID is never trusted", func(t *testing.T) {
		hostile := owner.as("owner")
		hostile.UserID = owner.userID + "\n\x1b[2Kkynotes-mcp: trusting usr_fake"
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, owner, agent)}, me, []member{agent.as("editor"), hostile}, map[string]string{}, keyState{})
		if err != nil || len(got.ring) != 0 || len(got.fresh) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
		msg := (&pinChangedError{hostile.UserID, "bad\x1b[31mname\n", owner.pub(), owner.pub()}).Error()
		if strings.ContainsAny(msg, "\n\x1b\r") {
			t.Fatalf("control characters reach the operator: %q", msg)
		}
	})
	t.Run("unpinned non-steward refused", func(t *testing.T) {
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, editor, agent)}, me, members, map[string]string{}, keyState{})
		if err != nil || len(got.ring) != 0 || len(got.fresh) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("sender that is no member refused", func(t *testing.T) {
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, stranger, agent)}, me, members, map[string]string{}, keyState{})
		if err != nil || len(got.ring) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("pin mismatch refused", func(t *testing.T) {
		_, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, owner, agent)}, me, members, map[string]string{owner.userID: stranger.pub()}, keyState{})
		var pin *pinChangedError
		if !errors.As(err, &pin) || pin.userID != owner.userID {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("server-substituted owner key refused", func(t *testing.T) {
		// The server shows the stranger's key as the owner's; the pin still names the real one.
		forged := owner.as("owner")
		forged.identity.PublicKey = stranger.pub()
		_, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, person{owner.userID, owner.deviceID, stranger.key}, agent)}, me, []member{agent.as("editor"), forged}, map[string]string{owner.userID: owner.pub()}, keyState{})
		var pin *pinChangedError
		if !errors.As(err, &pin) {
			t.Fatalf("err=%v", err)
		}
	})
	t.Run("a different key for a known generation is refused", func(t *testing.T) {
		first, _ := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, owner, agent)}, me, members, map[string]string{owner.userID: owner.pub()}, keyState{})
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, randomKey(), owner, agent)}, me, members, map[string]string{owner.userID: owner.pub()}, first.known)
		if err != nil || got.ring[2] != nil {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("demoted steward's history opens below the mark only", func(t *testing.T) {
		pins := map[string]string{editor.userID: editor.pub()} // pinned while it was a steward
		rows := []envelopeRow{seal(t, cid, 1, k1, editor, agent), seal(t, cid, 2, k2, agent, agent), seal(t, cid, 3, randomKey(), editor, agent)}
		got, err := openKeyring(cid, rows, me, members, pins, keyState{Mark: 1, Digests: map[string]string{}, Holders: []string{editor.userID}})
		if err != nil || !bytes.Equal(got.ring[1], k1) || got.ring[3] != nil || got.known.Mark != 2 {
			t.Fatalf("%+v %v", got, err)
		}
	})
	t.Run("envelope for another device ignored", func(t *testing.T) {
		got, err := openKeyring(cid, []envelopeRow{seal(t, cid, 2, k2, owner, editor)}, me, members, nil, keyState{})
		if err != nil || len(got.ring) != 0 {
			t.Fatalf("%+v %v", got, err)
		}
	})
}

func TestGenerationRollbackRefused(t *testing.T) {
	for _, k := range []keyState{{Mark: 3}, {Mark: 2, Retired: 3}} {
		for _, c := range []container{{KeyGeneration: 2, SharedGeneration: 2}, {KeyGeneration: 3}, {KeyGeneration: 3, SharedGeneration: -1}, {}} {
			if err := k.check(c); !errors.Is(err, errRollback) {
				t.Fatalf("%+v %+v: %v", k, c, err)
			}
		}
		if err := k.check(container{KeyGeneration: 3, SharedGeneration: 1}); err != nil {
			t.Fatalf("%+v %v", k, err)
		}
	}
}

func TestRetiredNeverFalls(t *testing.T) {
	k := keyState{Mark: 2, Retired: 5}
	if k.hear(3); k.Retired != 5 {
		t.Fatalf("%+v", k)
	}
}

// Only an accepted key is a floor. A higher number the server reported costs the key at hand, once.
func TestAReportedGenerationIsNoFloor(t *testing.T) {
	cid, _ := ids.Mint("cnt")
	agent, owner := newPerson(t), newPerson(t)
	me := self{userID: agent.userID, deviceID: agent.deviceID, key: agent.key}
	members, pins := []member{agent.as("editor"), owner.as("owner")}, map[string]string{owner.userID: owner.pub()}
	rows := []envelopeRow{seal(t, cid, 2, randomKey(), owner, agent)}
	report := func(k *keyState, generation int64) error {
		if err := k.check(container{KeyGeneration: generation, SharedGeneration: 1}); err != nil {
			return err
		}
		k.hear(generation)
		return nil
	}

	k := keyState{}
	for _, generation := range []int64{9, 2} {
		if err := report(&k, generation); err != nil || k.Mark != 0 || k.Retired != 0 || k.Claimed != 9 {
			t.Fatalf("a report of %d before any key: %+v %v", generation, k, err)
		}
	}
	got, err := openKeyring(cid, rows, me, members, pins, k)
	k = got.known
	k.settle()
	if err != nil || got.ring[2] == nil || k.Mark != 2 || k.Retired != 2 || k.Claimed != 0 {
		t.Fatalf("%+v %v", k, err)
	}
	n := notebook{id: cid, trust: &trustState{Containers: map[string]*keyState{cid: &k}}, ring: got.ring, shared: 1, keyGeneration: 2}
	if _, _, err := n.writeKey(); err == nil || readKey(n.ring, n.shared, 2) == nil {
		t.Fatal("wrote with a retired key, or could not read with it:", err)
	}
	// The next key ends that: the number is used up.
	if err := report(&k, 3); err != nil || k.Retired != 2 {
		t.Fatalf("%+v %v", k, err)
	}
	got, err = openKeyring(cid, append(rows, seal(t, cid, 3, randomKey(), owner, agent)), me, members, pins, k)
	k = got.known
	k.settle()
	n.ring, n.keyGeneration = got.ring, 3
	if _, g, werr := n.writeKey(); err != nil || werr != nil || g != 3 || k.Mark != 3 {
		t.Fatalf("%+v %v %v", k, err, werr)
	}
	if err := report(&k, 2); !errors.Is(err, errRollback) {
		t.Fatal("a real rollback:", err)
	}
	// Whatever generation the notebook was left at, nothing below the mark is written with.
	n.keyGeneration = 2
	if _, _, err := n.writeKey(); !errors.Is(err, errRollback) {
		t.Fatal("wrote below the mark:", err)
	}
}

func TestAnOlderTrustFileHasAReportedGeneration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, []byte(`{"pins":{},"containers":{
		"high":{"mark":2,"shared":9,"generation":9,"digests":{},"holders":[]},
		"same":{"mark":2,"shared":1,"generation":2,"digests":{},"holders":[]},
		"none":{"mark":0,"shared":9,"generation":9,"digests":{},"holders":null}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := loadTrust(path)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string][2]int64{"high": {2, 0}, "same": {0, 0}, "none": {0, 9}} {
		k := st.Containers[id]
		if k.Retired != want[0] || k.Claimed != want[1] {
			t.Fatalf("%s: %+v", id, k)
		}
		if err := k.check(container{KeyGeneration: 2, SharedGeneration: 1}); err != nil {
			t.Fatalf("%s: the real generation: %v", id, err)
		}
	}
}

func TestReadKeyOnlyAtOrAboveTheFirstKey(t *testing.T) {
	ring := map[int64][]byte{1: {1}, 2: {2}}
	if readKey(ring, 2, 1) != nil || readKey(ring, 0, 2) != nil || readKey(ring, -1, 2) != nil || readKey(ring, 2, 3) != nil || readKey(ring, 2, 2) == nil {
		t.Fatal("readKey opened a row it must not")
	}
}

func TestTrustFileIsPrivateAndRoundTrips(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.json")
	st, err := loadTrust(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Pins["usr_x"] = "key"
	st.Containers["cnt_x"] = &keyState{Mark: 2, Digests: map[string]string{"2": "d"}, Holders: []string{}}
	if err := st.save(path); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	again, err := loadTrust(path)
	if err != nil || again.Pins["usr_x"] != "key" || again.Containers["cnt_x"].Digests["2"] != "d" || again.Containers["cnt_x"].Holders == nil {
		t.Fatalf("%+v %v", again, err)
	}
	_ = os.Chmod(path, 0o644)
	if _, err := loadTrust(path); err == nil {
		t.Fatal("a world-readable trust file was accepted")
	}
}

// TestStoredV2RowsStillOpen: a v2 row written before HPKE envelopes opens through the bridge
// keyring beside a v3 row; either one labelled with the other's alg is skipped.
func TestStoredV2RowsStillOpen(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/protocol/envelope_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Envelopes []struct {
			ContainerID         string `json:"containerId"`
			KeyGeneration       int64  `json:"keyGeneration"`
			RecipientDeviceID   string `json:"recipientDeviceId"`
			RecipientPrivateKey string `json:"recipientPrivateKey"`
			SenderDeviceID      string `json:"senderDeviceId"`
			SenderPublicKey     string `json:"senderPublicKey"`
			ContentKey          string `json:"contentKey"`
			Envelope            string `json:"envelope"`
		} `json:"envelopes"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	e := v.Envelopes[0]
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := ecdh.X25519().NewPrivateKey(unhex(e.RecipientPrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := ids.Mint("usr")
	agent := person{u, e.RecipientDeviceID, key}
	ownerUser, _ := ids.Mint("usr")
	owner := member{UserID: ownerUser, Username: "owner", Role: "owner", identity: &publicIdentity{e.SenderDeviceID, base64.StdEncoding.EncodeToString(unhex(e.SenderPublicKey))}}
	me := self{userID: agent.userID, deviceID: agent.deviceID, key: agent.key}
	v2 := envelopeRow{DeviceID: agent.deviceID, KeyGeneration: e.KeyGeneration, Alg: teamkeys.LegacyEnvelopeAlg, Envelope: base64.StdEncoding.EncodeToString(unhex(e.Envelope))}
	k2 := randomKey()
	v3 := seal(t, e.ContainerID, e.KeyGeneration+1, k2, agent, agent)
	got, err := openKeyring(e.ContainerID, []envelopeRow{v2, v3}, me, []member{agent.as("editor"), owner}, map[string]string{}, keyState{})
	if err != nil || hex.EncodeToString(got.ring[e.KeyGeneration]) != e.ContentKey || !bytes.Equal(got.ring[e.KeyGeneration+1], k2) {
		t.Fatalf("%+v %v", got, err)
	}
	v2.Alg, v3.Alg = teamkeys.EnvelopeAlg, teamkeys.LegacyEnvelopeAlg
	got, err = openKeyring(e.ContainerID, []envelopeRow{v2, v3}, me, []member{agent.as("editor"), owner}, map[string]string{}, keyState{})
	if err != nil || len(got.ring) != 0 {
		t.Fatalf("opened a row under the other alg: %+v %v", got, err)
	}
}

func TestPQIdentityRefusesClassicalWriteGeneration(t *testing.T) {
	var file struct {
		Envelopes []struct {
			RecipientPrivateKey, SenderPrivateKey, RecipientDeviceID, SenderDeviceID, ContainerID, Envelope string
			KeyGeneration                                                                                   int64
		}
	}
	raw, err := os.ReadFile("../../testdata/protocol/envelope_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	v := file.Envelopes[0]
	dec := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	priv, own, err := teamkeys.GeneratePQIdentity(dec(v.RecipientPrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	_, pub, err := teamkeys.GeneratePQIdentity(dec(v.SenderPrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	me := self{userID: "usr_00000000000000000000000000", deviceID: v.RecipientDeviceID, raw: priv}
	members := []member{{UserID: "usr_11111111111111111111111111", Username: "owner", Role: "owner", identity: &publicIdentity{v.SenderDeviceID, base64.StdEncoding.EncodeToString(pub)}}}
	rows := []envelopeRow{{DeviceID: v.RecipientDeviceID, KeyGeneration: v.KeyGeneration, Alg: teamkeys.LegacyEnvelopeAlg, Envelope: base64.StdEncoding.EncodeToString(dec(v.Envelope))}}
	// What decides is this bridge's own mark, never a generation the server reports.
	for _, mark := range []int64{0, v.KeyGeneration, v.KeyGeneration + 1} {
		out, err := openKeyring(v.ContainerID, rows, me, members, map[string]string{}, keyState{Mark: mark})
		if err != nil {
			t.Fatal(err)
		}
		if (len(out.ring) > 0) != (mark > v.KeyGeneration) {
			t.Fatal("classical generation policy", mark)
		}
	}
	// A PQ key above it raises the mark first, wherever its row stands.
	newer, err := teamkeys.SealPQEnvelope(randomKey(), own, me.orgID, v.ContainerID, uint32(v.KeyGeneration+1), me.deviceID, priv, me.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	rows = append(rows, envelopeRow{DeviceID: me.deviceID, KeyGeneration: v.KeyGeneration + 1, Alg: teamkeys.PQEnvelopeAlg, Envelope: base64.StdEncoding.EncodeToString(newer)})
	out, err := openKeyring(v.ContainerID, rows, me, members, map[string]string{}, keyState{})
	if err != nil || len(out.ring) != 2 || out.known.Mark != v.KeyGeneration+1 {
		t.Fatalf("classical history under a PQ key: %+v %v", out, err)
	}
}
