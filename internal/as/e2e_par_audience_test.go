package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
)

// RFC 9126 section 2: a pushed request assertion may name the token endpoint, the issuer or the
// pushed request endpoint.
func TestPushedRequestAssertionAudiences(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a, store := newJWTBearerASInstance(t, nil, func(c *theauth.AuthorizationServerConfig) {
		c.PAR = &theauth.PARConfig{RequestURITTL: time.Minute}
	})
	clientID := registerPKJWTClient(t, store, jwksServerForECKey(t, &priv.PublicKey))
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	const issuer = "https://auth.example.com"
	tests := []struct {
		aud  string
		want int
	}{
		{aud: issuer + "/oauth/token", want: http.StatusCreated},
		{aud: issuer, want: http.StatusCreated},
		{aud: issuer + "/oauth/par", want: http.StatusCreated},
		{aud: "https://other.example.com", want: http.StatusUnauthorized},
		{aud: "", want: http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.aud, func(t *testing.T) {
			now := time.Now()
			form := url.Values{
				"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {"https://app.example.com/cb"},
				"scope": {"api.read"}, "resource": {"https://api.example.com/mcp"}, "state": {"s"},
				"code_challenge": {strings.Repeat("a", 43)}, "code_challenge_method": {"S256"},
				"client_assertion_type": {models.ClientAssertionTypeJWTBearer},
				"client_assertion":      {buildClientAssertion(t, priv, clientID, tc.aud, ulid.New().String(), now, now.Add(time.Minute))},
			}
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/oauth/par", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != tc.want {
				t.Fatalf("aud %q: status %d, want %d", tc.aud, resp.StatusCode, tc.want)
			}
		})
	}
}
