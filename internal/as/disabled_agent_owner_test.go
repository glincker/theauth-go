package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/agentpolicy"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/policy"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func TestDisabledAgentOwnerStopsEveryAgentPath(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const idp = "https://idp.example.com"
	issuers := []theauth.TrustedJWTIssuer{{Issuer: idp, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
		AllowedAlgorithms: []string{"ES256"}, SubjectMapper: theauth.SubMapper{}}}
	fx := newExchangeFixture(t, func(c *theauth.AuthorizationServerConfig) {
		c.IDJAG = &theauth.IDJAGConfig{Audiences: []string{jagAudience}}
		c.JWTBearer = &theauth.JWTBearerConfig{TrustedJWTIssuers: issuers, AllowPrivateJWKSNetworks: true,
			AssertionMaxAge: 5 * time.Minute, ReplayCacheTTL: 10 * time.Minute}
	})
	owner := theauth.User{ID: ulid.New(), Email: "owner@example.com"}
	if _, err := fx.store.CreateUser(ctx, owner); err != nil {
		t.Fatal(err)
	}
	newAgent := func(uid theauth.ULID, name string) theauth.AgentSecret {
		ag, sec, err := fx.a.CreateAgent(ctx, theauth.CreateAgentInput{Owner: theauth.AgentOwner{UserID: &uid}, Name: name, Scope: []string{"files.read"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fx.a.GrantDelegation(ctx, theauth.GrantDelegationInput{UserID: fx.user.ID, AgentID: ag.ID,
			Resource: exchangeResource, MaxDurationSeconds: 3600, Scope: []string{"files.read"}}); err != nil {
			t.Fatal(err)
		}
		return sec
	}
	theirs, mine := newAgent(owner.ID, "theirs"), newAgent(fx.user.ID, "mine")
	through, err := fx.exchange(theirs, fx.subject)
	if err != nil {
		t.Fatal(err)
	}
	client := confidentialClient(t, fx.a)
	own := userTokenForDelegation(t, fx.a, fx.user, client)
	if _, err := fx.store.InsertAgent(ctx, theauth.Agent{ID: ulid.New(), OwnerUserID: &owner.ID, ClientID: client.ClientID,
		Status: theauth.AgentStatusActive, Scope: []string{"files.read"}}); err != nil {
		t.Fatal(err)
	}
	disableInStore(t, fx.store, owner.ID)

	if _, err := fx.exchange(theirs, fx.subject); err == nil {
		t.Error("token exchange issued")
	}
	if _, err := fx.exchange(mine, through.AccessToken); err == nil {
		t.Error("exchange through the actor chain issued")
	}
	resp, _, err := fx.a.IntrospectToken(ctx, through.AccessToken, mine.ClientID, mine.Secret, exchangeResource)
	if err != nil || resp.Active {
		t.Errorf("introspection active=%v err=%v", resp.Active, err)
	}
	if _, err := fx.a.ExchangeToken(ctx, theauth.TokenExchangeRequest{ClientID: client.ClientID, ClientSecret: client.ClientSecret,
		SubjectToken: own, SubjectTokenType: theauth.TokenTypeAccessToken, RequestedTokenType: theauth.TokenTypeIDJAG,
		Audience: jagAudience, Scope: []string{"files.read"}}); err == nil {
		t.Error("id-jag issued")
	}
	now := time.Now()
	assertion := buildBearerGrantAssertion(t, priv, idp, "https://auth.example.com", fx.user.ID.String(), ulid.New().String(), now, now.Add(time.Minute))
	if _, err := fx.a.JWTBearerGrant(ctx, theauth.TokenRequest{GrantType: models.GrantTypeJWTBearer, ClientID: client.ClientID,
		ClientSecret: client.ClientSecret, Resource: exchangeResource, Scope: []string{"files.read"}}, assertion); err == nil {
		t.Error("jwt-bearer issued")
	}
}

func TestIDJAGKeepsAgentPolicyOutOfTheToken(t *testing.T) {
	ctx := context.Background()
	e := engine(t, agentpolicy.Config{Policies: []policy.Policy{pol("base", allow("files.*"))}})
	a, store, audit := newPolicyInstanceMut(t, theauth.AgentConfig{PolicyEngine: e}, func(c *theauth.Config) {
		c.AuthorizationServer.IDJAG = &theauth.IDJAGConfig{Audiences: []string{jagAudience}}
	})
	user := theauth.User{ID: ulid.New(), Email: "p@example.com"}
	if _, err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	client := confidentialClient(t, a)
	subject, _ := codeFlow(t, a, store, client, func(r *theauth.AuthorizeRequest) { r.Resource = agPolResource; r.Scope = []string{"files.read"} })
	if _, err := store.InsertAgent(ctx, theauth.Agent{ID: ulid.New(), OwnerUserID: &user.ID, ClientID: client.ClientID,
		Status: theauth.AgentStatusActive, Scope: []string{"files.read"}}); err != nil {
		t.Fatal(err)
	}
	resp, err := a.ExchangeToken(ctx, theauth.TokenExchangeRequest{ClientID: client.ClientID, ClientSecret: client.ClientSecret,
		SubjectToken: subject.AccessToken, SubjectTokenType: theauth.TokenTypeAccessToken, RequestedTokenType: theauth.TokenTypeIDJAG,
		Audience: jagAudience, Scope: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := claimsOf(t, resp.AccessToken)["agent_policy"]; ok {
		t.Error("id-jag carries agent_policy")
	}
	var ev *theauth.AuditEvent
	for i := 0; i < 200 && ev == nil; i++ {
		time.Sleep(5 * time.Millisecond)
		ev = audit.find("id_jag.issued")
	}
	if ev == nil || ev.Metadata["agent_policy"] == nil {
		t.Errorf("audit lacks agent_policy: %+v", ev)
	}
}

type agentLookupDown struct{ *memory.Store }

func (agentLookupDown) AgentByClientID(context.Context, string) (*theauth.Agent, error) {
	return nil, errors.New("down")
}

func TestJWTBearerFailsWhenTheAgentLookupFails(t *testing.T) {
	ctx := context.Background()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const idp = "https://idp.example.com"
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	a, err := theauth.New(theauth.Config{Storage: agentLookupDown{memory.New()}, BaseURL: "https://auth.example.com", EncryptionKey: key,
		AuthorizationServer: &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com", DisableRotation: true,
			RegistrationTokens: []string{"initial-access-token"},
			Resources:          []theauth.ProtectedResource{{Identifier: exchangeResource, Scopes: []string{"files.read"}}},
			JWTBearer: &theauth.JWTBearerConfig{AllowPrivateJWKSNetworks: true, AssertionMaxAge: 5 * time.Minute, ReplayCacheTTL: 10 * time.Minute,
				TrustedJWTIssuers: []theauth.TrustedJWTIssuer{{Issuer: idp, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
					AllowedAlgorithms: []string{"ES256"}, SubjectMapper: theauth.SubMapper{}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	client := confidentialClient(t, a)
	now := time.Now()
	assertion := buildBearerGrantAssertion(t, priv, idp, "https://auth.example.com", ulid.New().String(), ulid.New().String(), now, now.Add(time.Minute))
	_, err = a.JWTBearerGrant(ctx, theauth.TokenRequest{GrantType: models.GrantTypeJWTBearer, ClientID: client.ClientID,
		ClientSecret: client.ClientSecret, Resource: exchangeResource, Scope: []string{"files.read"}}, assertion)
	if err == nil || !strings.Contains(err.Error(), "load client agent") {
		t.Fatalf("err = %v, want a failed agent lookup", err)
	}
}
