package as_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

const exchangeResource = "https://files.example.com/mcp"

type exchangeFixture struct {
	a       *theauth.TheAuth
	store   *memory.Store
	user    theauth.User
	subject string
}

func newExchangeFixture(t *testing.T, mut ...func(*theauth.AuthorizationServerConfig)) exchangeFixture {
	t.Helper()
	a, store := newAgentASInstance(t, mut...)
	user := theauth.User{ID: ulid.New(), Email: "u@example.com"}
	if _, err := store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	return exchangeFixture{a: a, store: store, user: user, subject: userTokenForDelegation(t, a, user, confidentialClient(t, a))}
}

// agent creates an agent and the user's delegation grant to it.
func (fx exchangeFixture) agent(t *testing.T, owner theauth.AgentOwner, grantOrg *theauth.ULID) (theauth.Agent, theauth.AgentSecret, theauth.DelegationGrant) {
	t.Helper()
	ctx := context.Background()
	ag, secret, err := fx.a.CreateAgent(ctx, theauth.CreateAgentInput{Owner: owner, Name: "agent-" + ulid.New().String(), Scope: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := fx.a.GrantDelegation(ctx, theauth.GrantDelegationInput{
		UserID: fx.user.ID, AgentID: ag.ID, OrganizationID: grantOrg, Scope: []string{"files.read"},
		Resource: exchangeResource, MaxDurationSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ag, secret, g
}

func (fx exchangeFixture) own() theauth.AgentOwner {
	id := fx.user.ID
	return theauth.AgentOwner{UserID: &id}
}

func (fx exchangeFixture) exchange(secret theauth.AgentSecret, subject string) (theauth.TokenResponse, error) {
	return fx.a.ExchangeToken(context.Background(), theauth.TokenExchangeRequest{
		ClientID: secret.ClientID, ClientSecret: secret.Secret, SubjectToken: subject,
		SubjectTokenType: theauth.TokenTypeAccessToken, Resource: exchangeResource, Scope: []string{"files.read"},
	})
}

func TestTokenExchangeChainDepthTakesTheLowerCeiling(t *testing.T) {
	fx := newExchangeFixture(t, func(c *theauth.AuthorizationServerConfig) { c.JWTBearer = &theauth.JWTBearerConfig{} })
	subject := fx.subject
	for hop := 1; hop <= 2; hop++ {
		_, secret, _ := fx.agent(t, fx.own(), nil)
		tok, err := fx.exchange(secret, subject)
		if err != nil {
			t.Fatalf("hop %d: %v", hop, err)
		}
		subject = tok.AccessToken
	}
	_, secret, _ := fx.agent(t, fx.own(), nil)
	if _, err := fx.exchange(secret, subject); !errors.Is(err, theauth.ErrChainDepthExceeded) {
		t.Fatalf("third hop: %v, want ErrChainDepthExceeded", err)
	}
}

func TestTokenExchangeRechecksTheSubjectGrant(t *testing.T) {
	fx := newExchangeFixture(t)
	_, first, grant := fx.agent(t, fx.own(), nil)
	_, second, _ := fx.agent(t, fx.own(), nil)
	tok, err := fx.exchange(first, fx.subject)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.exchange(second, tok.AccessToken); err != nil {
		t.Fatalf("before revoke: %v", err)
	}
	if err := fx.a.RevokeDelegation(context.Background(), grant.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.exchange(second, tok.AccessToken); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("after revoke: %v, want ErrSubjectTokenInvalid", err)
	}
}

func TestTokenExchangeRefusesADisabledUser(t *testing.T) {
	fx := newExchangeFixture(t)
	_, secret, _ := fx.agent(t, fx.own(), nil)
	if _, err := fx.exchange(secret, fx.subject); err != nil {
		t.Fatalf("before disable: %v", err)
	}
	now := time.Now()
	if err := fx.store.SetUserDisabledAt(context.Background(), fx.user.ID, &now); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.exchange(secret, fx.subject); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("after disable: %v, want ErrSubjectTokenInvalid", err)
	}
}

func TestTokenExchangeHonorsTheGrantOrganization(t *testing.T) {
	ctx := context.Background()
	fx := newExchangeFixture(t)
	org := ulid.New()
	if _, err := fx.store.InsertOrganization(ctx, theauth.Organization{ID: org, Name: "Acme", Slug: "acme"}); err != nil {
		t.Fatal(err)
	}
	if err := fx.store.UpsertOrganizationMember(ctx, theauth.OrganizationMember{OrganizationID: org, UserID: fx.user.ID, Role: theauth.OrgRoleMember}); err != nil {
		t.Fatal(err)
	}
	_, own, _ := fx.agent(t, theauth.AgentOwner{OrganizationID: &org}, &org)
	_, foreign, _ := fx.agent(t, fx.own(), &org)
	_, next, _ := fx.agent(t, fx.own(), nil)
	tok, err := fx.exchange(own, fx.subject)
	if err != nil {
		t.Fatalf("organization agent, member user: %v", err)
	}
	if _, err := fx.exchange(foreign, fx.subject); !errors.Is(err, theauth.ErrDelegationRevoked) {
		t.Errorf("agent outside the grant organization: %v, want ErrDelegationRevoked", err)
	}
	if err := fx.store.DeleteOrganizationMember(ctx, org, fx.user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.exchange(own, fx.subject); !errors.Is(err, theauth.ErrDelegationRevoked) {
		t.Errorf("user left the organization: %v, want ErrDelegationRevoked", err)
	}
	if _, err := fx.exchange(next, tok.AccessToken); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Errorf("subject token under a grant of a left organization: %v, want ErrSubjectTokenInvalid", err)
	}
}
