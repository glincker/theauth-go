package mcpresource

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDPoPRefusesOversizedProofInput(t *testing.T) {
	b64 := base64.RawURLEncoding.EncodeToString
	long := b64([]byte(strings.Repeat("\x01", 100)))
	short := b64([]byte{1})
	fill := func(n int) string { return b64([]byte(strings.Repeat("\xff", n))) }
	cases := map[string]struct {
		alg string
		jwk map[string]string
	}{
		"long ec x":       {"ES256", map[string]string{"kty": "EC", "crv": "P-256", "x": long, "y": short}},
		"long ec y":       {"ES256", map[string]string{"kty": "EC", "crv": "P-256", "x": short, "y": long}},
		"big rsa modulus": {"RS256", map[string]string{"kty": "RSA", "n": fill(2048), "e": "AQAB"}},
		"proof too long":  {"RS256", map[string]string{"kty": "RSA", "n": fill(256), "e": "AQAB", "kid": strings.Repeat("a", 9000)}},
	}
	v := newDPoPVerifier(nil, 0, 0, 0)
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			hdr, _ := json.Marshal(map[string]any{"typ": dpopProofTyp, "alg": tc.alg, "jwk": tc.jwk})
			proof := b64(hdr) + "." + b64([]byte(`{}`)) + "." + b64(make([]byte, 64))
			_, err := v.verifyAndBind(proof, dpopVerifyParams{method: "GET", url: "https://rs.example.com/x", now: time.Now()})
			if !errors.Is(err, errDPoPMalformed) {
				t.Fatalf("err = %v, want errDPoPMalformed", err)
			}
		})
	}
}
