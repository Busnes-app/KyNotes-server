package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"github.com/Busnes-app/kynotes-server/internal/teamkeys"
)

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

// member is a notebook member as the server lists it, with the identity it shows for them.
type member struct {
	UserID   string `json:"userId"`
	Username string `json:"username"`
	Role     string `json:"role"`
	identity *publicIdentity
}

type publicIdentity struct {
	DeviceID  string `json:"deviceId"`
	PublicKey string `json:"publicKey"`
}

type envelopeRow struct {
	DeviceID      string `json:"deviceId"`
	KeyGeneration int64  `json:"keyGeneration"`
	Alg           string `json:"alg"`
	Envelope      string `json:"envelope"`
}

func isSteward(role string) bool { return role == "owner" || role == "admin" }

// keyState is what the bridge remembers per notebook; every field only rises (keyring.ts KeyState). A generation the
// server merely reports is never a floor: one that is too high would close the notebook for good. It costs one key.
type keyState struct {
	Mark    int64             `json:"mark"`              // highest generation accepted from itself or a current steward
	Retired int64             `json:"retired,omitempty"` // the mark when the server last reported a higher generation; nothing new is sealed with it or an older one
	Claimed int64             `json:"claimed,omitempty"` // highest generation reported while there is no key; used up by the first one (settle)
	Digests map[string]string `json:"digests"`           // generation → SHA-256 of the key accepted for it
	Objects int64             `json:"objects,omitempty"` // 2 once the migration marker was seen
	Holders []string          `json:"holders"`           // user IDs whose keys were accepted for this notebook; null in a file from before it
}

// trustState is state-dir/trust.json: TOFU pins (user ID → identity public key, base64) and key
// state per notebook.
type trustState struct {
	Pins       map[string]string    `json:"pins"`
	Containers map[string]*keyState `json:"containers"`
}

func loadTrust(path string) (*trustState, error) {
	t := &trustState{Pins: map[string]string{}, Containers: map[string]*keyState{}}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("%s: mode %o, want 600", path, info.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, t); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// A file from before Retired has the highest generation reported, proven or not: here it is one more report.
	var before struct {
		Containers map[string]struct {
			Generation int64 `json:"generation"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(b, &before); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for id, k := range t.Containers {
		if k != nil {
			k.hear(before.Containers[id].Generation)
		}
	}
	if t.Pins == nil {
		t.Pins = map[string]string{}
	}
	if t.Containers == nil {
		t.Containers = map[string]*keyState{}
	}
	return t, nil
}

// save replaces the file atomically, 0600.
func (t *trustState) save(path string) error {
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".trust-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// errRollback: the server reports an older sharing state than this bridge has a key for.
var errRollback = errors.New("the server reports an older notebook key state than this bridge has a key for (possible rollback); refusing")

// pinChangedError: a current owner or admin's identity key differs from its pin.
type pinChangedError struct{ userID, username, pinned, now string }

func (e *pinChangedError) Error() string {
	old, _ := base64.StdEncoding.DecodeString(e.pinned)
	cur, _ := base64.StdEncoding.DecodeString(e.now)
	return fmt.Sprintf("the encryption key of %s · %q changed (was %s, now %s). A password reset or account recovery changes it; so would a server substituting its own key. Compare the new fingerprint with that person, then remove their pin from trust.json to accept it",
		clean(e.userID), clean(e.username), fingerprint(old), fingerprint(cur))
}

// check is keyring.ts guardContainer: a server reporting a lower generation than this bridge accepted a key
// for, or none at all after one, is refused outright, for reads too.
func (k *keyState) check(c container) error {
	if floor := max(k.Mark, k.Retired); floor > 0 && (c.SharedGeneration < 1 || c.KeyGeneration < floor) {
		return errRollback
	}
	return nil
}

// hear is floors.ts reportedTo: a higher generation retires the mark, since the notebook has moved on from it.
// Without a mark it is remembered for the first key.
func (k *keyState) hear(reported int64) {
	switch {
	case k.Mark == 0:
		k.Claimed = max(k.Claimed, reported)
	case reported > k.Mark:
		k.Retired = max(k.Retired, k.Mark)
	}
}

// settle is floors.ts useClaim: the first key may be older than what was reported before it, and is retired then.
func (k *keyState) settle() {
	if k.Mark > 0 {
		k.hear(k.Claimed)
		k.Claimed = 0
	}
}

// self is the bridge's own identity.
type self struct {
	userID, deviceID string
	key              *ecdh.PrivateKey
	raw              []byte
	orgID            string
}

type openedRing struct {
	ring  map[int64][]byte
	fresh []member // stewards whose key was taken in this notebook for the first time
	known keyState
	// proven is the highest generation accepted from this identity or a steward who was a holder before this call.
	proven int64
}

// openKeyring ports web/src/keyring.ts openKeyring: a key is accepted only from this identity, a
// current owner or admin whose identity key matches its pin (first contact pins it), or, below
// this bridge's own mark (at it when the key is known), a holder of this notebook pinned before this call. The first key per generation
// wins, across runs through the stored digest. A changed steward key is an error, never trusted.
// A pin may come from another notebook: a steward who isn't among this one's holders is surfaced as fresh.
// ponytail: sender notes aren't read here, so a bridge that starts anew doesn't open what somebody who has left
// shared; it says which keys are missing. Port readSenderNote when that matters.
func openKeyring(containerID string, rows []envelopeRow, me self, members []member, pins map[string]string, known keyState) (openedRing, error) {
	out := openedRing{ring: map[int64][]byte{}, known: known}
	out.known.Digests = map[string]string{}
	for g, d := range known.Digests {
		out.known.Digests[g] = d
	}
	pinnedKeys := map[string][]byte{}
	for id, k := range pins {
		if raw, err := base64.StdEncoding.DecodeString(k); err == nil && teamkeys.ValidatePublicIdentity(raw) == nil {
			pinnedKeys[id] = raw
		}
	}
	established := known.Mark > 0
	digested := func(generation int64) bool {
		_, ok := out.known.Digests[strconv.FormatInt(generation, 10)]
		return ok
	}
	accept := func(generation int64, key []byte) bool {
		sum := sha256.Sum256(key)
		digest := hex.EncodeToString(sum[:])
		g := strconv.FormatInt(generation, 10)
		if prior, ok := out.ring[generation]; ok {
			return bytes.Equal(prior, key)
		}
		if stored, ok := out.known.Digests[g]; ok && stored != digest {
			return false
		}
		out.ring[generation], out.known.Digests[g] = key, digest
		return true
	}
	open := func(alg string, envelope []byte, generation int64, sender []byte) []byte {
		if generation < 1 || generation > math.MaxUint32 {
			return nil
		}
		private := me.raw
		if private == nil {
			private = me.key.Bytes()
		}
		key, err := teamkeys.OpenIdentityEnvelope(alg, envelope, private, me.orgID, containerID, uint32(generation), me.deviceID, sender)
		if err != nil {
			return nil
		}
		return key
	}
	holders := append([]string{}, known.Holders...)
	if known.Holders == nil && established { // a file from before the list
		holders = provenHolders(rows, me.deviceID, pinnedKeys, known.Digests, open)
	}
	before := slices.Clone(holders)
	newPins := map[string]string{}
	type row struct {
		alg        string
		envelope   []byte
		generation int64
	}
	var deferred []row
	// A PQ identity opens classical rows only as history: one at the write generation would let a future break of the
	// retained classical key downgrade new writes. Below the mark it can never be the write key, whatever generation
	// the server reports, so the PQ rows, which raise the mark, go first.
	pq := len(me.raw) == teamkeys.PQPrivateBytes
	classical := func(r envelopeRow) int {
		if pq && r.Alg != teamkeys.PQEnvelopeAlg {
			return 1
		}
		return 0
	}
	rows = slices.Clone(rows)
	slices.SortStableFunc(rows, func(a, b envelopeRow) int { return classical(a) - classical(b) })
	for _, r := range rows {
		// v3 is sealed today; v2 rows written before it still open.
		if r.DeviceID != me.deviceID || (r.Alg != teamkeys.PQEnvelopeAlg && r.Alg != teamkeys.EnvelopeAlg && r.Alg != teamkeys.LegacyEnvelopeAlg) {
			continue
		}
		if classical(r) == 1 && r.KeyGeneration >= out.known.Mark {
			continue
		}
		envelope, err := base64.StdEncoding.DecodeString(r.Envelope)
		if err != nil {
			continue
		}
		sender, err := teamkeys.EnvelopeSender(r.Alg, envelope)
		if err != nil {
			continue
		}
		var key []byte
		var steward *member
		if sender == me.deviceID {
			pub := []byte(nil)
			if me.raw != nil {
				pub, _ = teamkeys.IdentityPublic(me.raw)
			} else {
				pub = me.key.PublicKey().Bytes()
			}
			key = open(r.Alg, envelope, r.KeyGeneration, pub)
		} else {
			for i := range members {
				if m := &members[i]; m.identity != nil && m.identity.DeviceID == sender && m.UserID != me.userID && isSteward(m.Role) && userID.MatchString(m.UserID) {
					steward = m
				}
			}
			if steward != nil {
				pub, err := base64.StdEncoding.DecodeString(steward.identity.PublicKey)
				if err != nil || teamkeys.ValidatePublicIdentity(pub) != nil {
					continue
				}
				pinned, ok := pins[steward.UserID]
				if !ok {
					pinned, ok = newPins[steward.UserID]
				}
				if ok && !sameKey(pinned, steward.identity.PublicKey) {
					return openedRing{}, &pinChangedError{steward.UserID, steward.Username, pinned, steward.identity.PublicKey}
				}
				key = open(r.Alg, envelope, r.KeyGeneration, pub)
			}
		}
		if key == nil {
			deferred = append(deferred, row{r.Alg, envelope, r.KeyGeneration})
			continue
		}
		newHolder := steward != nil && !slices.Contains(holders, steward.UserID) && (!established || !digested(r.KeyGeneration))
		if !accept(r.KeyGeneration, key) {
			continue
		}
		out.known.Mark = max(out.known.Mark, r.KeyGeneration)
		if steward == nil {
			out.proven = max(out.proven, r.KeyGeneration)
			continue
		}
		_, pinned := pins[steward.UserID]
		_, met := newPins[steward.UserID]
		if pinned && slices.Contains(before, steward.UserID) {
			out.proven = max(out.proven, r.KeyGeneration)
		}
		if !pinned && !met {
			newPins[steward.UserID] = steward.identity.PublicKey
		}
		if !pinned && !met || newHolder {
			out.fresh = append(out.fresh, *steward)
			if !slices.Contains(holders, steward.UserID) {
				holders = append(holders, steward.UserID)
			}
		}
	}
	// History from identities pinned before this call, below the mark. At the mark only a key this bridge knows:
	// whoever sent it may have left before the next one is here.
	for _, d := range deferred {
		if d.generation > out.known.Mark || d.generation == out.known.Mark && !digested(d.generation) {
			continue
		}
		for id, sender := range pinnedKeys {
			if !slices.Contains(holders, id) && !digested(d.generation) {
				continue
			}
			if key := open(d.alg, d.envelope, d.generation, sender); key != nil {
				accept(d.generation, key)
				break
			}
		}
	}
	out.known.Holders = holders
	return out, nil
}

// provenHolders is whose envelope opens to a key this bridge already accepted: they have given it one in this
// notebook. The server's roles prove nothing.
func provenHolders(rows []envelopeRow, me string, pinned map[string][]byte, digests map[string]string, open func(alg string, envelope []byte, generation int64, sender []byte) []byte) []string {
	holders := []string{}
	for _, r := range rows {
		digest, ok := digests[strconv.FormatInt(r.KeyGeneration, 10)]
		envelope, err := base64.StdEncoding.DecodeString(r.Envelope)
		if !ok || err != nil || r.DeviceID != me {
			continue
		}
		if sender, err := teamkeys.EnvelopeSender(r.Alg, envelope); err != nil || sender == me {
			continue
		}
		for id, public := range pinned {
			key := open(r.Alg, envelope, r.KeyGeneration, public)
			if sum := sha256.Sum256(key); key == nil || hex.EncodeToString(sum[:]) != digest {
				continue
			}
			if !slices.Contains(holders, id) {
				holders = append(holders, id)
			}
			break
		}
	}
	return holders
}

func sameKey(a, b string) bool {
	x, err1 := base64.StdEncoding.DecodeString(a)
	y, err2 := base64.StdEncoding.DecodeString(b)
	return err1 == nil && err2 == nil && teamkeys.ValidatePublicIdentity(x) == nil && bytes.Equal(x, y)
}

// readKey is keyring.ts readKeys: a row opens only with its own generation's key, at or above
// the first keyed generation.
func readKey(ring map[int64][]byte, shared, generation int64) []byte {
	if shared < 1 || generation < shared {
		return nil
	}
	return ring[generation]
}

// userID is the server's user ID format; a member reported with any other ID is never trusted or shown.
var userID = regexp.MustCompile(`^usr_[0-9a-hjkmnp-tv-z]{26}$`)

// clean is pins.ts displayName's sanitizer: one line, no control, bidi or zero-width characters, 64 runes.
func clean(s string) string {
	var out []rune
	space := false
	for _, r := range s {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x61c || r >= 0x200b && r <= 0x200f || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0xfeff || r == ' ' || r == '\t' {
			space = len(out) > 0
			continue
		}
		if space {
			out = append(out, ' ')
			space = false
		}
		out = append(out, r)
	}
	if len(out) > 64 {
		return string(out[:63]) + "…"
	}
	return string(out)
}
