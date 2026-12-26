package as_test

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// Two servers over one key store: a token is only live at the server that issued it.
func TestAccessTokenBoundToIssuer(t *testing.T) {
	t.Parallel()
	const resource = "https://files.example.com/mcp"
	store := memory.New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand: %v", err)
	}
	newAS := func(issuer string) *theauth.TheAuth {
		a, err := theauth.New(theauth.Config{
			Storage: store, BaseURL: issuer, EncryptionKey: key,
			AuthorizationServer: &theauth.AuthorizationServerConfig{
				Issuer:          issuer,
				Resources:       []theauth.ProtectedResource{{Identifier: resource, Scopes: []string{"files.read"}}},
				DisableRotation: true,
			},
			AgentIdentity: &theauth.AgentConfig{},
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		t.Cleanup(a.Close)
		return a
	}
	issuing, other := newAS("https://a.example.com"), newAS("https://b.example.com")

	ctx := context.Background()
	uid := ulid.New()
	if _, err := store.CreateUser(ctx, theauth.User{ID: uid, Email: "owner@example.com"}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_, secret, err := issuing.CreateAgent(ctx, theauth.CreateAgentInput{
		Owner: theauth.AgentOwner{UserID: &uid}, Name: "agent", Scope: []string{"files.read"},
	})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	tok, err := issuing.ClientCredentialsToken(ctx, theauth.TokenRequest{
		GrantType: theauth.GrantTypeClientCredentials, ClientID: secret.ClientID,
		ClientSecret: secret.Secret, Resource: resource, Scope: []string{"files.read"},
	})
	if err != nil {
		t.Fatalf("ClientCredentialsToken: %v", err)
	}
	for _, tc := range []struct {
		as   *theauth.TheAuth
		want bool
	}{{issuing, true}, {other, false}} {
		resp, _, err := tc.as.IntrospectToken(ctx, tok.AccessToken, secret.ClientID, secret.Secret, resource)
		if err != nil {
			t.Fatalf("IntrospectToken: %v", err)
		}
		if resp.Active != tc.want {
			t.Fatalf("active = %v, want %v", resp.Active, tc.want)
		}
	}
}
