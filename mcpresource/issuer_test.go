package mcpresource

import (
	"net/http"
	"testing"
	"time"
)

const testIssuer = "https://as.example.com"

func TestWithIssuerJWT(t *testing.T) {
	f := newFakeAS(t)
	cases := []struct {
		name string
		opts []Option
		iss  string
		want int
	}{
		{"match", []Option{WithIssuer(testIssuer)}, testIssuer, http.StatusOK},
		{"other issuer", []Option{WithIssuer(testIssuer)}, "https://other.example.com", http.StatusUnauthorized},
		{"trailing slash differs", []Option{WithIssuer(testIssuer)}, testIssuer + "/", http.StatusUnauthorized},
		{"missing", []Option{WithIssuer(testIssuer)}, "", http.StatusUnauthorized},
		{"configured empty", []Option{WithIssuer("")}, testIssuer, http.StatusUnauthorized},
		{"unset keeps v2 behavior", nil, "https://other.example.com", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := map[string]any{"sub": "u", "aud": testResource, "exp": time.Now().Add(time.Minute).Unix()}
			if tc.iss != "" {
				cl["iss"] = tc.iss
			}
			rec := runMiddleware(newValidatorAgainst(f, tc.opts...), "Bearer "+signToken(t, f.kid, f.priv, cl))
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestWithIssuerOpaque(t *testing.T) {
	a := newOpaqueAS(t)
	// RFC 7662 makes iss optional, so only a different value is refused.
	for tok, tc := range map[string]struct {
		iss  any
		want int
	}{
		"opaque-match": {testIssuer, http.StatusOK},
		"opaque-none":  {nil, http.StatusOK},
		"opaque-other": {"https://other.example.com", http.StatusUnauthorized},
	} {
		over := map[string]any{}
		if tc.iss != nil {
			over["iss"] = tc.iss
		}
		a.set(tok, activeAnswer(over))
		rec := serve(newOpaqueValidator(a, WithIssuer(testIssuer)), "Bearer", tok, nil)
		if rec.Code != tc.want {
			t.Errorf("%s: status = %d, want %d: %s", tok, rec.Code, tc.want, rec.Body.String())
		}
	}
}

func TestDiagnosticsIssuerUnset(t *testing.T) {
	has := func(v *Validator) bool {
		for _, d := range v.Diagnostics() {
			if d.Code == "no-issuer" {
				return true
			}
		}
		return false
	}
	if !has(New(testResource, WithJWKS("https://as.example.com/jwks"))) {
		t.Fatal("want no-issuer warning")
	}
	if has(New(testResource, WithJWKS("https://as.example.com/jwks"), WithIssuer(testIssuer))) {
		t.Fatal("unexpected no-issuer warning")
	}
}
