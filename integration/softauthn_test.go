package integration

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// softAuthenticator is a software ES256 passkey that produces "none" attestations and signed
// assertions go-webauthn accepts, so HTTP passkey ceremonies run end to end in tests.
type softAuthenticator struct {
	rpID, origin string
	credID       []byte
	aaguid       [16]byte
	priv         *ecdsa.PrivateKey
	signCount    uint32
	// noUserPresence answers creation with UP and UV clear, as a conditional create does.
	noUserPresence bool
	// rsaPriv makes this an RS256 authenticator.
	rsaPriv *rsa.PrivateKey
}

func newSoftAuthenticator(t *testing.T, rpID, origin string) *softAuthenticator {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sa := &softAuthenticator{rpID: rpID, origin: origin, credID: make([]byte, 32), priv: priv}
	if _, err := rand.Read(sa.credID); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(sa.aaguid[:]); err != nil {
		t.Fatal(err)
	}
	return sa
}

func softB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (sa *softAuthenticator) authData(t *testing.T, flags byte, attested bool) []byte {
	t.Helper()
	rp := sha256.Sum256([]byte(sa.rpID))
	var buf bytes.Buffer
	buf.Write(rp[:])
	buf.WriteByte(flags)
	_ = binary.Write(&buf, binary.BigEndian, sa.signCount)
	if attested {
		buf.Write(sa.aaguid[:])
		_ = binary.Write(&buf, binary.BigEndian, uint16(len(sa.credID)))
		buf.Write(sa.credID)
		cose := map[int]any{
			1: 2, 3: -7, -1: 1,
			-2: sa.priv.X.FillBytes(make([]byte, 32)),
			-3: sa.priv.Y.FillBytes(make([]byte, 32)),
		}
		if sa.rsaPriv != nil {
			cose = map[int]any{1: 3, 3: -257, -1: sa.rsaPriv.N.Bytes(), -2: []byte{1, 0, 1}}
		}
		key, err := cbor.Marshal(cose)
		if err != nil {
			t.Fatal(err)
		}
		buf.Write(key)
	}
	return buf.Bytes()
}

func (sa *softAuthenticator) clientData(t *testing.T, typ, challenge string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": sa.origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// register answers a creation challenge (base64url, as in clientDataJSON) with flags AT and, unless
// noUserPresence is set, UP and UV.
func (sa *softAuthenticator) register(t *testing.T, challenge string) []byte {
	t.Helper()
	flags := byte(0x01 | 0x04 | 0x40)
	if sa.noUserPresence {
		flags = 0x40
	}
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": sa.authData(t, flags, true)})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": softB64(sa.credID), "rawId": softB64(sa.credID), "type": "public-key",
		"response": map[string]any{"attestationObject": softB64(att), "clientDataJSON": softB64(sa.clientData(t, "webauthn.create", challenge))},
	})
	return body
}

// assert signs a request challenge as a discoverable credential owned by userHandle.
func (sa *softAuthenticator) assert(t *testing.T, challenge string, userHandle []byte) []byte {
	t.Helper()
	sa.signCount++
	ad := sa.authData(t, 0x01|0x04, false)
	cd := sa.clientData(t, "webauthn.get", challenge)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, sa.priv, digest[:])
	if sa.rsaPriv != nil {
		sig, err = rsa.SignPKCS1v15(rand.Reader, sa.rsaPriv, crypto.SHA256, digest[:])
	}
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{
		"id": softB64(sa.credID), "rawId": softB64(sa.credID), "type": "public-key",
		"response": map[string]any{
			"authenticatorData": softB64(ad), "clientDataJSON": softB64(cd),
			"signature": softB64(sig), "userHandle": softB64(userHandle),
		},
	})
	return body
}
