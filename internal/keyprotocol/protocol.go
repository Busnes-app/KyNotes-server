// Package keyprotocol owns public identity encodings and envelope framing.
// It contains no private-key operations; the server stores private copies opaque.
package keyprotocol

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"regexp"
	"strings"

	"github.com/Busnes-app/ky-primitives/hybridsig"
	"github.com/Busnes-app/ky-primitives/xwing"
)

const (
	PQEnvelopeAlg          = "hpke-base-xwing-647a-hkdfsha256-aes256gcm-hybridsig"
	PQEnvelopeBytes        = 31 + xwing.Overhead + 32 + hybridsig.SignatureBytes
	PQPublicBytes          = 1 + 32 + xwing.PublicKeyBytes + hybridsig.PublicKeyBytes
	PQPrivateBytes         = 129 + PQPublicBytes
	PQWrappedIdentityBytes = 28 + PQPrivateBytes
	PQRecoveryBytes        = 44 + PQPrivateBytes

	pqLabel = "kynotes/envelope/v4"
	// PQSignLabel is the HybridSig label of an envelope's sender.
	PQSignLabel = pqLabel + "/sender"
)

var idPattern = regexp.MustCompile(`^(cnt|dev|usr)_[0-9a-hjkmnp-tv-z]{26}$`)

func ValidID(prefix, id string) bool { return idPattern.MatchString(id) && id[:3] == prefix }
func ValidatePublicIdentity(public []byte) error {
	if len(public) == 32 {
		_, err := ecdh.X25519().NewPublicKey(public)
		return err
	}
	if len(public) != PQPublicBytes || public[0] != 4 {
		return errors.New("keyprotocol: invalid public identity")
	}
	if _, err := xwing.ParsePublicKey(public[33 : 33+xwing.PublicKeyBytes]); err != nil {
		return err
	}
	_, err := hybridsig.ParsePublicKey(public[33+xwing.PublicKeyBytes:])
	return err
}

// EnvelopeSender validates v4 framing only. The claim is untrusted until the
// recipient verifies the HybridSig proof; the server cannot open the envelope.
func EnvelopeSender(alg string, envelope []byte) (string, error) {
	if alg != PQEnvelopeAlg || len(envelope) != PQEnvelopeBytes || envelope[0] != 4 || !ValidID("dev", string(envelope[1:31])) {
		return "", errors.New("keyprotocol: invalid envelope")
	}
	return string(envelope[1:31]), nil
}

// EnvelopeContext is label | containerID | generation (u32 BE) | recipientDeviceID | senderDeviceID:
// what every envelope version is bound to.
func EnvelopeContext(label, containerID string, generation uint32, recipientDeviceID, senderDeviceID string) ([]byte, error) {
	if !ValidID("cnt", containerID) || !ValidID("dev", recipientDeviceID) || !ValidID("dev", senderDeviceID) || generation == 0 {
		return nil, errors.New("keyprotocol: invalid envelope binding")
	}
	ctx := append([]byte(label), containerID...)
	ctx = binary.BigEndian.AppendUint32(ctx, generation)
	ctx = append(ctx, recipientDeviceID...)
	return append(ctx, senderDeviceID...), nil
}

// PQContext is length-delimited for the optional org and fixed-width elsewhere.
// It binds the version in info, AAD and the signed message; no JSON canonicalization.
func PQContext(orgID, containerID string, generation uint32, recipientID, senderID string) ([]byte, error) {
	if len(orgID) > 255 || strings.IndexByte(orgID, 0) >= 0 {
		return nil, errors.New("keyprotocol: invalid org")
	}
	ctx, err := EnvelopeContext(pqLabel+"\x00", containerID, generation, recipientID, senderID)
	if err != nil {
		return nil, err
	}
	ctx = binary.BigEndian.AppendUint16(ctx, uint16(len(orgID)))
	return append(ctx, orgID...), nil
}

// VerifyEnvelope checks that senderPublic's holder signed a v4 envelope for exactly this container,
// generation and recipient. It says nothing about the key inside, which only the recipient can open.
func VerifyEnvelope(envelope []byte, orgID, containerID string, generation uint32, recipientID string, senderPublic []byte) error {
	senderID, err := EnvelopeSender(PQEnvelopeAlg, envelope)
	if err != nil {
		return err
	}
	ctx, err := PQContext(orgID, containerID, generation, recipientID, senderID)
	if err != nil {
		return err
	}
	if len(senderPublic) != PQPublicBytes {
		return errors.New("keyprotocol: PQ identity required")
	}
	if err := ValidatePublicIdentity(senderPublic); err != nil {
		return err
	}
	s, err := hybridsig.ParsePublicKey(senderPublic[33+xwing.PublicKeyBytes:])
	if err != nil {
		return err
	}
	unsigned := envelope[:len(envelope)-hybridsig.SignatureBytes]
	return s.Verify(PQSignLabel, append(bytes.Clone(ctx), unsigned...), envelope[len(unsigned):])
}
