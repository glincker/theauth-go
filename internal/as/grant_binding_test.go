package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// newHookedAS adds claims to user access tokens only, never to the exchanged token.
func newHookedAS(t *testing.T, extra map[string]any) (*theauth.TheAuth, *memory.Store) {
	t.Helper()
	store := memory.New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key,
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:             "https://auth.example.com",
			Resources:          []theauth.ProtectedResource{{Identifier: compatResource, Scopes: []string{"files.read", "files.write"}}},
			DisableRotation:    true,
			RegistrationTokens: []string{"initial-access-token"},
			RAR:                &theauth.RARConfig{Types: []string{"payment"}},
		},
		AgentIdentity: &theauth.AgentConfig{},
		LifecycleHooks: &theauth.LifecycleHooks{OnTokenIssued: func(_ context.Context, in map[string]any) (map[string]any, error) {
			if in["act"] != nil {
				return nil, nil
			}
			return extra, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a, store
}

func exchangeSubjectWith(t *testing.T, extra map[string]any) (theauth.TokenResponse, error) {
	t.Helper()
	a, store := newHookedAS(t, extra)
	ctx := context.Background()
	user := theauth.User{ID: ulid.New(), Email: "u@example.com"}
	_, _ = store.CreateUser(ctx, user)
	uid := user.ID
	agent, secret, err := a.CreateAgent(ctx, theauth.CreateAgentInput{
		Owner: theauth.AgentOwner{UserID: &uid}, Name: "agent-a", Scope: []string{"files.read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := userTokenForDelegation(t, a, user, confidentialClient(t, a))
	if _, err := a.GrantDelegation(ctx, theauth.GrantDelegationInput{
		UserID: user.ID, AgentID: agent.ID, Scope: []string{"files.read"},
		Resource: compatResource, MaxDurationSeconds: 3600,
	}); err != nil {
		t.Fatal(err)
	}
	return a.ExchangeToken(ctx, theauth.TokenExchangeRequest{
		ClientID: secret.ClientID, ClientSecret: secret.Secret,
		SubjectToken: subject, SubjectTokenType: theauth.TokenTypeAccessToken,
		Resource: compatResource, Scope: []string{"files.read"},
	})
}

func TestTokenExchangeKeepsRestrictions(t *testing.T) {
	for name, cnf := range map[string]map[string]any{
		"certificate bound": {"x5t#S256": "thumb"},
		"unknown method":    {"other": "x"},
	} {
		if _, err := exchangeSubjectWith(t, map[string]any{"cnf": cnf}); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
			t.Errorf("%s: err = %v, want refusal", name, err)
		}
	}
	details := []any{map[string]any{"type": "payment", "amount": "10"}}
	tok, err := exchangeSubjectWith(t, map[string]any{"authorization_details": details})
	if err != nil {
		t.Fatalf("ExchangeToken: %v", err)
	}
	got, ok := decodeJWTPayload(t, tok.AccessToken)["authorization_details"].([]any)
	if !ok || len(got) != 1 {
		t.Fatalf("authorization_details = %v", got)
	}
}

func TestIntrospectionReportsConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cnf    map[string]any
		active bool
		x5t    string
	}{
		{"certificate", map[string]any{"x5t#S256": "thumb"}, true, "thumb"},
		{"unknown method", map[string]any{"other": "x"}, false, ""},
		{"empty", map[string]any{}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, store := newHookedAS(t, map[string]any{"cnf": tc.cnf})
			ctx := context.Background()
			user := theauth.User{ID: ulid.New(), Email: "u@example.com"}
			_, _ = store.CreateUser(ctx, user)
			client := confidentialClient(t, a)
			tok := userTokenForDelegation(t, a, user, client)
			resp, _, err := a.IntrospectToken(ctx, tok, client.ClientID, client.ClientSecret, compatResource)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Active != tc.active {
				t.Fatalf("active = %v, want %v", resp.Active, tc.active)
			}
			got := ""
			if resp.Cnf != nil {
				got = resp.Cnf.X5tS256
			}
			if got != tc.x5t {
				t.Fatalf("cnf x5t = %q, want %q", got, tc.x5t)
			}
		})
	}
}

func TestJWTBearerChecksScopeAndClient(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := ulid.New()
	a, store := newJWTBearerASInstance(t, []theauth.TrustedJWTIssuer{{
		Issuer: claimsTestIssuer, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
		AllowedAlgorithms: []string{"ES256"}, SubjectMapper: fixedMapper{id: uid},
	}})
	ctx := context.Background()
	_, _ = store.CreateUser(ctx, theauth.User{ID: uid, Email: "u@example.com"})
	client := confidentialClient(t, a)
	for _, tc := range []struct {
		name           string
		id, secret, sc string
		want           error
	}{
		{"scope outside the catalog", "", "", "admin.all", theauth.ErrOAuthInvalidScope},
		{"client without secret", client.ClientID, "", "api.read", theauth.ErrOAuthInvalidClient},
		{"client with wrong secret", client.ClientID, "wrong", "api.read", theauth.ErrOAuthInvalidClient},
		{"unknown client", "made-up", "", "api.read", theauth.ErrOAuthInvalidClient},
		{"authenticated client", client.ClientID, client.ClientSecret, "api.read", nil},
		{"no client", "", "", "api.read", nil},
	} {
		now := time.Now()
		assertion := buildBearerGrantAssertion(t, priv, claimsTestIssuer, "https://auth.example.com", "sub", ulid.New().String(), now, now.Add(time.Minute))
		_, err := a.JWTBearerGrant(ctx, theauth.TokenRequest{
			GrantType: "urn:ietf:params:oauth:grant-type:jwt-bearer", ClientID: tc.id, ClientSecret: tc.secret,
			Resource: "https://api.example.com/mcp", Scope: []string{tc.sc},
		}, assertion)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}

// The ID-JAG redemption side cannot carry authorization_details, so such a subject is refused.
func TestIDJAGRefusesAuthorizationDetails(t *testing.T) {
	store := memory.New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key,
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer: "https://auth.example.com", DisableRotation: true,
			Resources:          []theauth.ProtectedResource{{Identifier: compatResource, Scopes: []string{"files.read", "files.write"}}},
			RegistrationTokens: []string{"initial-access-token"},
			IDJAG:              &theauth.IDJAGConfig{Audiences: []string{jagIDP}},
		},
		LifecycleHooks: &theauth.LifecycleHooks{OnTokenIssued: func(context.Context, map[string]any) (map[string]any, error) {
			return map[string]any{"authorization_details": []any{map[string]any{"type": "payment"}}}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	ctx := context.Background()
	user := theauth.User{ID: ulid.New(), Email: "u@example.com"}
	_, _ = store.CreateUser(ctx, user)
	client := confidentialClient(t, a)
	subject := userTokenForDelegation(t, a, user, client)
	_, err = a.ExchangeToken(ctx, theauth.TokenExchangeRequest{
		ClientID: client.ClientID, ClientSecret: client.ClientSecret, SubjectToken: subject,
		SubjectTokenType: theauth.TokenTypeAccessToken, RequestedTokenType: theauth.TokenTypeIDJAG, Audience: jagIDP,
	})
	if !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("err = %v, want refusal", err)
	}
}

// An issuer can require an authenticated client, and a client keeps to what it registered.
func TestJWTBearerClientRequirements(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uid := ulid.New()
	a, store := newJWTBearerASInstance(t, []theauth.TrustedJWTIssuer{{
		Issuer: claimsTestIssuer, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
		AllowedAlgorithms: []string{"ES256"}, SubjectMapper: fixedMapper{id: uid}, RequireClient: true,
	}})
	ctx := context.Background()
	_, _ = store.CreateUser(ctx, theauth.User{ID: uid, Email: "u@example.com"})
	register := func(scope string, grants ...string) theauth.RegisteredClient {
		reg, err := a.RegisterClient(ctx, theauth.ClientRegistrationRequest{
			RedirectURIs: []string{"https://app.example.com/cb"}, TokenEndpointAuthMethod: theauth.ClientAuthSecretBasic,
			GrantTypes: grants, Scope: scope,
		}, false)
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		return reg
	}
	allowed := register("api.read", "urn:ietf:params:oauth:grant-type:jwt-bearer", "authorization_code")
	noGrant := register("api.read", "authorization_code")
	narrow := register("other", "urn:ietf:params:oauth:grant-type:jwt-bearer", "authorization_code")
	for _, tc := range []struct {
		name   string
		client theauth.RegisteredClient
		want   error
	}{
		{"no client", theauth.RegisteredClient{}, theauth.ErrOAuthInvalidClient},
		{"grant type not registered", noGrant, theauth.ErrOAuthUnsupportedGrantType},
		{"scope not registered", narrow, theauth.ErrOAuthInvalidScope},
		{"registered client", allowed, nil},
	} {
		now := time.Now()
		assertion := buildBearerGrantAssertion(t, priv, claimsTestIssuer, "https://auth.example.com", "sub", ulid.New().String(), now, now.Add(time.Minute))
		_, err := a.JWTBearerGrant(ctx, theauth.TokenRequest{
			GrantType: "urn:ietf:params:oauth:grant-type:jwt-bearer", ClientID: tc.client.ClientID, ClientSecret: tc.client.ClientSecret,
			Resource: "https://api.example.com/mcp", Scope: []string{"api.read"},
		}, assertion)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}
}
