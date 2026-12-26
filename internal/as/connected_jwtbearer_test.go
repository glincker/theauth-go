package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// An assertion signed before the user revoked the client cannot mint; a later one can.
func TestConnectedAppsRefusesOlderJWTAssertion(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	userID := ulid.New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key,
		ConnectedApps: &theauth.ConnectedAppsConfig{ClockSkew: -1},
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com/mcp", Scopes: []string{"api.read"}}},
			DisableRotation: true,
			JWTBearer: &theauth.JWTBearerConfig{
				AllowPrivateJWKSNetworks: true,
				TrustedJWTIssuers: []theauth.TrustedJWTIssuer{{
					Issuer: claimsTestIssuer, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
					AllowedAlgorithms: []string{"ES256"}, SubjectMapper: fixedMapper{id: userID},
				}},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	env := &claimsEnv{a: a, store: store, priv: priv}
	if _, err := store.InsertOAuthClient(context.Background(), theauth.OAuthClient{ID: ulid.New(), ClientID: "agent-client", TokenEndpointAuthMethod: theauth.ClientAuthNone}); err != nil {
		t.Fatal(err)
	}
	grantRefresh(t, store, userID, "agent-client")
	old := env.assertion(t, map[string]any{"iat": time.Now().Add(-10 * time.Second).Unix()})
	if _, err := a.RevokeConnectedApp(context.Background(), userID, "agent-client"); err != nil {
		t.Fatalf("revoke = %v", err)
	}
	if err := env.exchange(old, "agent-client"); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("older assertion = %v", err)
	}
	later := env.assertion(t, map[string]any{"iat": time.Now().Add(2 * time.Second).Unix()})
	if err := env.exchange(later, "agent-client"); err != nil {
		t.Fatalf("later assertion = %v", err)
	}
}

// grantRefresh gives the user a live refresh token for the client, so there is an app to revoke.
func grantRefresh(t *testing.T, store *memory.Store, userID theauth.ULID, clientID string) {
	t.Helper()
	id := ulid.New()
	if err := store.InsertRefreshToken(context.Background(), theauth.RefreshToken{
		ID: id, Hash: crypto.HashToken(id.String()), FamilyID: ulid.New(), ClientID: clientID, UserID: &userID,
		IssuedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

// foldingStore looks clients up ignoring case, as a MySQL collation does.
type foldingStore struct {
	*memory.Store
	stored []string
}

func (s foldingStore) OAuthClientByClientID(ctx context.Context, id string) (*theauth.OAuthClient, error) {
	for _, known := range s.stored {
		if strings.EqualFold(known, id) {
			return s.Store.OAuthClientByClientID(ctx, known)
		}
	}
	return s.Store.OAuthClientByClientID(ctx, id)
}

const foldedClient = "Mixed-Case-App"

func foldingEnv(t *testing.T, mut ...func(*theauth.Config)) (*claimsEnv, theauth.ULID, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.New()
	userID := ulid.New()
	secret := "folded-secret-value"
	hash, err := crypto.HashPassword(secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []theauth.OAuthClient{
		{ID: ulid.New(), ClientID: foldedClient, ClientSecretHash: []byte(hash), TokenEndpointAuthMethod: theauth.ClientAuthSecretBasic},
		{ID: ulid.New(), ClientID: "resource-server", TokenEndpointAuthMethod: theauth.ClientAuthNone},
	} {
		if _, err := store.InsertOAuthClient(context.Background(), c); err != nil {
			t.Fatal(err)
		}
	}
	jwks := jwksServerForECKey(t, &priv.PublicKey)
	cfg := theauth.Config{
		Storage: foldingStore{Store: store, stored: []string{foldedClient}}, BaseURL: "https://auth.example.com",
		EncryptionKey: make([]byte, 32), ConnectedApps: &theauth.ConnectedAppsConfig{ClockSkew: -1},
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com/mcp", Scopes: []string{"api.read"}}},
			DisableRotation: true,
			IDJAG:           &theauth.IDJAGConfig{},
			JWTBearer: &theauth.JWTBearerConfig{AllowPrivateJWKSNetworks: true, TrustedJWTIssuers: []theauth.TrustedJWTIssuer{
				{Issuer: claimsTestIssuer, JWKSURL: jwks, AllowedAlgorithms: []string{"ES256"}, SubjectMapper: fixedMapper{id: userID}},
				{Issuer: jagIDP, JWKSURL: jwks, AllowedAlgorithms: []string{"ES256"}, SubjectMapper: fixedMapper{id: userID}},
			}},
		},
	}
	for _, m := range mut {
		m(&cfg)
	}
	a, err := theauth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	grantRefresh(t, store, userID, foldedClient)
	return &claimsEnv{a: a, store: store, priv: priv, secrets: map[string]string{foldedClient: secret}}, userID, secret
}

// A case variant of client_id must not mint a token the revocation watermark cannot find.
func TestConnectedAppsJWTBearerMintsTheStoredClientID(t *testing.T) {
	for _, typ := range []string{"JWT", "oauth-id-jag+jwt"} {
		t.Run(typ, func(t *testing.T) {
			env, userID, secret := foldingEnv(t)
			variant := strings.ToLower(foldedClient)
			req := theauth.TokenRequest{
				GrantType: models.GrantTypeJWTBearer, ClientID: variant, ClientSecret: secret, Resource: "https://api.example.com/mcp", Scope: []string{"api.read"},
			}
			assertion := env.assertion(t, nil)
			if typ != "JWT" {
				assertion = jagAssertion(t, env.priv, typ, func(c map[string]any) { c["client_id"] = foldedClient })
			}
			resp, err := env.a.JWTBearerGrant(context.Background(), req, assertion)
			if err != nil {
				t.Fatal(err)
			}
			if got := decodeJWTPart(t, resp.AccessToken, 1)["client_id"]; got != foldedClient {
				t.Fatalf("client_id claim = %v, want the stored spelling", got)
			}
			time.Sleep(2 * time.Millisecond)
			if _, err := env.a.RevokeConnectedApp(context.Background(), userID, foldedClient); err != nil {
				t.Fatal(err)
			}
			got, _, err := env.a.IntrospectToken(context.Background(), resp.AccessToken, "resource-server", "", "")
			if err != nil || got.Active {
				t.Fatalf("token survived the revocation: %+v, %v", got, err)
			}
		})
	}
}

// Without a client_id there is no app whose revocation could refuse the assertion.
func TestConnectedAppsJWTBearerNeedsClientID(t *testing.T) {
	env, _, _ := foldingEnv(t)
	assertion := env.assertion(t, nil)
	if err := env.exchange(assertion, ""); !errors.Is(err, theauth.ErrOAuthInvalidRequest) {
		t.Fatalf("empty client_id = %v", err)
	}
	// The refusal does not spend the assertion.
	if err := env.exchange(assertion, foldedClient); err != nil {
		t.Fatalf("same assertion with a client_id = %v", err)
	}
}

// jwt bearer tokens and assertions have no stored row, so only a user wide revocation reaches them.
func TestConnectedAppsRevokeAllCoversJWTBearer(t *testing.T) {
	env, userID, _ := foldingEnv(t)
	old := env.assertion(t, map[string]any{"iat": time.Now().Add(-10 * time.Second).Unix()})
	resp, err := env.a.JWTBearerGrant(context.Background(), theauth.TokenRequest{
		GrantType: models.GrantTypeJWTBearer, ClientID: "resource-server", Resource: "https://api.example.com/mcp", Scope: []string{"api.read"},
	}, env.assertion(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := env.a.RevokeAllConnectedApps(context.Background(), userID); err != nil {
		t.Fatal(err)
	}
	got, _, err := env.a.IntrospectToken(context.Background(), resp.AccessToken, "resource-server", "", "")
	if err != nil || got.Active {
		t.Fatalf("token survived: %+v, %v", got, err)
	}
	if err := env.exchange(old, foldedClient); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("older assertion = %v", err)
	}
}

// A jwt-bearer or ID-JAG token leaves no stored row, so a revoke answers not found and must still end it.
func TestConnectedAppsRevokeEndsTokensWithNoStoredRow(t *testing.T) {
	for _, typ := range []string{"JWT", "oauth-id-jag+jwt"} {
		t.Run(typ, func(t *testing.T) {
			env, userID, _ := foldingEnv(t)
			assertion := env.assertion(t, nil)
			if typ != "JWT" {
				assertion = jagAssertion(t, env.priv, typ, func(c map[string]any) { c["client_id"] = "resource-server" })
			}
			resp, err := env.a.JWTBearerGrant(context.Background(), theauth.TokenRequest{
				GrantType: models.GrantTypeJWTBearer, ClientID: "resource-server", Resource: "https://api.example.com/mcp", Scope: []string{"api.read"},
			}, assertion)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Millisecond)
			if _, err := env.a.RevokeConnectedApp(context.Background(), userID, "resource-server"); !errors.Is(err, theauth.ErrConnectedAppNotFound) {
				t.Fatalf("revoke = %v", err)
			}
			got, _, err := env.a.IntrospectToken(context.Background(), resp.AccessToken, "resource-server", "", "")
			if err != nil || got.Active {
				t.Fatalf("token survived the revocation: %+v, %v", got, err)
			}
		})
	}
}

// A plain jwt-bearer client_id must name a client that exists.
func TestConnectedAppsJWTBearerNeedsAKnownClient(t *testing.T) {
	env, _, _ := foldingEnv(t)
	assertion := env.assertion(t, nil)
	for _, id := range []string{"made-up-client", strings.Repeat("c", 1025), "https://nowhere.example.com/client"} {
		if err := env.exchange(assertion, id); !errors.Is(err, theauth.ErrOAuthInvalidClient) {
			t.Fatalf("%.40s = %v", id, err)
		}
	}
	// The refusals do not spend the assertion.
	if err := env.exchange(assertion, foldedClient); err != nil {
		t.Fatalf("same assertion with a known client = %v", err)
	}
}

// A refused ID-JAG redemption is refused before it spends the assertion or reaches token hooks.
func TestConnectedAppsRefusedIDJAGSpendsNothing(t *testing.T) {
	var hooks atomic.Int32
	env, userID, secret := foldingEnv(t, func(c *theauth.Config) {
		c.LifecycleHooks = &theauth.LifecycleHooks{OnTokenIssued: func(_ context.Context, m map[string]any) (map[string]any, error) {
			hooks.Add(1)
			return m, nil
		}}
	})
	redeem := func(assertion, clientID, secret string) error {
		_, err := env.a.JWTBearerGrant(context.Background(), theauth.TokenRequest{
			GrantType: models.GrantTypeJWTBearer, ClientID: clientID, ClientSecret: secret,
			Resource: "https://api.example.com/mcp", Scope: []string{"api.read"},
		}, assertion)
		return err
	}
	jag := func(iat time.Time) string {
		return jagAssertion(t, env.priv, "oauth-id-jag+jwt", func(c map[string]any) {
			c["client_id"], c["iat"] = foldedClient, iat.Unix()
		})
	}
	fresh := jag(time.Now().Add(2 * time.Second))
	if err := redeem(fresh, foldedClient, "wrong"); !errors.Is(err, theauth.ErrOAuthInvalidClient) {
		t.Fatalf("wrong secret = %v", err)
	}
	old := jag(time.Now().Add(-10 * time.Second))
	if _, err := env.a.RevokeConnectedApp(context.Background(), userID, foldedClient); err != nil {
		t.Fatal(err)
	}
	if err := redeem(old, strings.ToLower(foldedClient), secret); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("revoked assertion = %v", err)
	}
	if n := hooks.Load(); n != 0 {
		t.Fatalf("refused redemptions ran OnTokenIssued %d times", n)
	}
	if err := redeem(fresh, foldedClient, secret); err != nil {
		t.Fatalf("same assertion with the right secret = %v", err)
	}
	if err := redeem(fresh, foldedClient, secret); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("replay = %v", err)
	}
}
