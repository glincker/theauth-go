package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/go-chi/chi/v5"
)

const (
	jtiIssuerA = "https://idp-a.example.com"
	jtiIssuerB = "https://idp-b.example.com"
)

func newGrantKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func jtiGrantIssuer(t *testing.T, name string, key *ecdsa.PrivateKey, required ...theauth.ClaimMatcher) theauth.TrustedJWTIssuer {
	t.Helper()
	return theauth.TrustedJWTIssuer{
		Issuer: name, JWKSURL: jwksServerForECKey(t, &key.PublicKey), AllowedAlgorithms: []string{"ES256"},
		SubjectMapper: theauth.SubMapper{}, RequiredClaims: required,
	}
}

func redeemGrant(a *theauth.TheAuth, assertion string) error {
	_, err := a.JWTBearerGrant(context.Background(), theauth.TokenRequest{
		GrantType: models.GrantTypeJWTBearer, Resource: "https://api.example.com/mcp", Scope: []string{"api.read"},
	}, assertion)
	return err
}

// Only an assertion that verified may use up its jti.
func TestRefusedGrantAssertionLeavesJTIUnused(t *testing.T) {
	key, other := newGrantKey(t), newGrantKey(t)
	a, _ := newJWTBearerASInstance(t, []theauth.TrustedJWTIssuer{
		jtiGrantIssuer(t, jtiIssuerA, key, theauth.ClaimMatcher{Claim: "env", Equals: "prod"}),
	})
	jti, sub, now := ulid.New().String(), ulid.New().String(), time.Now()
	mint := func(k *ecdsa.PrivateKey, env string) string {
		return signJWT(t, k, map[string]any{"alg": "ES256", "typ": "JWT"}, map[string]any{
			"iss": jtiIssuerA, "sub": sub, "aud": "https://auth.example.com", "env": env,
			"jti": jti, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		})
	}
	if err := redeemGrant(a, mint(other, "prod")); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := redeemGrant(a, mint(key, "dev")); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("missing claim: %v", err)
	}
	genuine := mint(key, "prod")
	if err := redeemGrant(a, genuine); err != nil {
		t.Fatalf("genuine: %v", err)
	}
	if err := redeemGrant(a, genuine); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("replay: %v", err)
	}
}

func TestGrantJTIIsScopedByIssuer(t *testing.T) {
	keyA, keyB := newGrantKey(t), newGrantKey(t)
	a, _ := newJWTBearerASInstance(t, []theauth.TrustedJWTIssuer{
		jtiGrantIssuer(t, jtiIssuerA, keyA), jtiGrantIssuer(t, jtiIssuerB, keyB),
	})
	jti, now := ulid.New().String(), time.Now()
	for _, tc := range []struct {
		issuer string
		key    *ecdsa.PrivateKey
	}{{jtiIssuerA, keyA}, {jtiIssuerB, keyB}} {
		assertion := buildBearerGrantAssertion(t, tc.key, tc.issuer, "https://auth.example.com",
			ulid.New().String(), jti, now, now.Add(time.Minute))
		if err := redeemGrant(a, assertion); err != nil {
			t.Fatalf("%s: %v", tc.issuer, err)
		}
		if err := redeemGrant(a, assertion); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
			t.Fatalf("%s replay: %v", tc.issuer, err)
		}
	}
}

func TestClientAssertionJTIIsScopedByClient(t *testing.T) {
	a, store := newJWTBearerASInstance(t, nil, func(c *theauth.AuthorizationServerConfig) {
		c.PAR = &theauth.PARConfig{RequestURITTL: time.Minute}
	})
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	jti, now := ulid.New().String(), time.Now()
	for _, name := range []string{"first client", "second client"} {
		key := newGrantKey(t)
		clientID := registerPKJWTClient(t, store, jwksServerForECKey(t, &key.PublicKey))
		assertion := buildClientAssertion(t, key, clientID, parIssuer, jti, now, now.Add(time.Minute))
		for _, want := range []int{http.StatusCreated, http.StatusUnauthorized} {
			form := parForm(clientID, newVerifier(t))
			form.Set("resource", "https://api.example.com/mcp")
			form.Set("scope", "api.read")
			form.Set("client_assertion_type", models.ClientAssertionTypeJWTBearer)
			form.Set("client_assertion", assertion)
			if _, got := parPost(t, srv, form); got != want {
				t.Fatalf("%s: status %d, want %d", name, got, want)
			}
		}
	}
}
