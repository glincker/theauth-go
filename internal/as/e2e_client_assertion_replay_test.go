package as_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
)

// An assertion that fails verification must not use up its jti.
func TestUnverifiedClientAssertionLeavesJTIUnused(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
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

	jti, now := ulid.New().String(), time.Now()
	push := func(key *ecdsa.PrivateKey) int {
		form := parForm(clientID, newVerifier(t))
		form.Set("resource", "https://api.example.com/mcp")
		form.Set("scope", "api.read")
		form.Set("client_assertion_type", models.ClientAssertionTypeJWTBearer)
		form.Set("client_assertion", buildClientAssertion(t, key, clientID, parIssuer, jti, now, now.Add(time.Minute)))
		_, status := parPost(t, srv, form)
		return status
	}
	steps := []struct {
		name string
		key  *ecdsa.PrivateKey
		want int
	}{
		{name: "wrong key", key: other, want: http.StatusUnauthorized},
		{name: "genuine", key: priv, want: http.StatusCreated},
		{name: "replay", key: priv, want: http.StatusUnauthorized},
	}
	for _, s := range steps {
		if got := push(s.key); got != s.want {
			t.Fatalf("%s: status %d, want %d", s.name, got, s.want)
		}
	}
}
