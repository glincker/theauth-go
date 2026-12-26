package dpop_test

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/dpop"
)

func TestVerifyRefusesOversizedProofInput(t *testing.T) {
	now := time.Now().UTC()
	b64 := base64.RawURLEncoding.EncodeToString
	long := b64([]byte(strings.Repeat("\x01", 100)))
	bigN := b64([]byte(strings.Repeat("\xff", 16384/8)))
	cases := map[string]func(*dpop.ProofHeader){
		"long ec x": func(h *dpop.ProofHeader) { h.JWK.X = long },
		"long ec y": func(h *dpop.ProofHeader) { h.JWK.Y = long },
		"big rsa modulus": func(h *dpop.ProofHeader) {
			h.Alg, h.JWK = dpop.AlgRS256, &dpop.JWK{Kty: "RSA", N: bigN, E: "AQAB"}
		},
		"even rsa exponent": func(h *dpop.ProofHeader) {
			h.Alg, h.JWK = dpop.AlgRS256, &dpop.JWK{Kty: "RSA", N: b64([]byte(strings.Repeat("\xff", 256))), E: "BA"}
		},
		"proof too long": func(h *dpop.ProofHeader) { h.JWK.Kid = strings.Repeat("a", 9000) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			proof, _, _ := signedProofES256(t, baseClaims(now), mutate)
			_, err := newService(t).Verify(proof, dpop.VerifyParams{Method: "POST", URL: "https://as.example.com/oauth/token", Now: now})
			if !errors.Is(err, dpop.ErrMalformedProof) {
				t.Fatalf("err = %v, want ErrMalformedProof", err)
			}
		})
	}
}
