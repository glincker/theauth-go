package as_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/glincker/theauth-go/v2"
)

func TestRegistrationRefusesOversizedRSAKey(t *testing.T) {
	_, a := newLimitedAS(t, nil, nil)
	n := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("\xff", 2048)))
	for name, jwks := range map[string]string{
		"large modulus": `{"keys":[{"kty":"RSA","n":"` + n + `","e":"AQAB"}]}`,
		"bad base64":    `{"keys":[{"kty":"RSA","n":"***","e":"AQAB"}]}`,
		"not a key set": `{"keys":"x"}`,
	} {
		_, err := a.RegisterClient(context.Background(), theauth.ClientRegistrationRequest{
			ClientName:   "c",
			RedirectURIs: []string{"https://app.example.com/cb"},
			Jwks:         json.RawMessage(jwks),
		}, false)
		if err == nil || !strings.Contains(err.Error(), "jwks") {
			t.Errorf("%s: err = %v, want a jwks refusal", name, err)
		}
	}
}

func TestAuthorizeGetIsRateLimitedPerIP(t *testing.T) {
	srv, _ := newLimitedAS(t, &theauth.ASRateLimits{PerIPPerMinute: 2, PerClientPerMinute: -1}, nil)
	var last int
	for range 4 {
		resp, err := http.Get(srv.URL + "/oauth/authorize?client_id=x")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		last = resp.StatusCode
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", last)
	}
}
