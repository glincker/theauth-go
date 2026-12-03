package as_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/glincker/theauth-go/v2/crypto"
)

// RFC 9126 section 2: the pushed authorization request endpoint authenticates the client the same
// way the token endpoint does.
func TestPushedRequestRequiresClientAuthentication(t *testing.T) {
	a, srv, _, _ := newPARASHarness(t)
	client := confidentialClient(t, a)
	verifier, err := crypto.NewCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"response_type": {"code"}, "redirect_uri": {"https://app.example.com/cb"}, "scope": {"read"},
		"resource": {"https://api.example.com"}, "state": {"p"},
		"code_challenge": {crypto.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	tests := []struct {
		name, secret string
		want         int
	}{
		{name: "correct secret", secret: client.ClientSecret, want: http.StatusCreated},
		{name: "wrong secret", secret: "not-the-secret", want: http.StatusUnauthorized},
		{name: "no secret", secret: "", want: http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body, status := postPAR(t, srv, client.ClientID, tc.secret, form)
			if status != tc.want {
				t.Fatalf("status %d, want %d: %v", status, tc.want, body)
			}
		})
	}
}
