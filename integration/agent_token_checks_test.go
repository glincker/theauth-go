package integration

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type agentTokenFixture struct {
	a     *theauth.TheAuth
	store *memory.Store
	user  theauth.User
	org   theauth.ULID
}

func newAgentTokenFixture(t *testing.T, wrap func(*memory.Store) theauth.Storage) agentTokenFixture {
	t.Helper()
	store := memory.New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage:       wrap(store),
		BaseURL:       "https://auth.example.com",
		EncryptionKey: key,
		Organizations: &theauth.OrganizationsConfig{},
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:          "https://auth.example.com",
			Resources:       []theauth.ProtectedResource{{Identifier: "https://mcp.example.com", Scopes: []string{"read"}}},
			DisableRotation: true,
		},
		AgentIdentity: &theauth.AgentConfig{},
		APITokens: &theauth.APITokensConfig{
			UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return []string{"files:read"}, nil },
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(a.Close)
	ctx := t.Context()
	user, err := store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: "u@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	org := internalulid.New()
	if _, err := store.InsertOrganization(ctx, theauth.Organization{ID: org, Name: "Acme", Slug: "acme"}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertOrganizationMember(ctx, theauth.OrganizationMember{OrganizationID: org, UserID: user.ID, Role: theauth.OrgRoleMember}); err != nil {
		t.Fatal(err)
	}
	return agentTokenFixture{a: a, store: store, user: user, org: org}
}

func fullStore(s *memory.Store) theauth.Storage { return s }

func (fx agentTokenFixture) agent(t *testing.T, owner theauth.AgentOwner) theauth.Agent {
	t.Helper()
	ag, _, err := fx.a.CreateAgent(t.Context(), theauth.CreateAgentInput{Owner: owner, Name: "agent-" + internalulid.New().String(), Scope: []string{"read"}})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

func (fx agentTokenFixture) own(t *testing.T) theauth.Agent {
	t.Helper()
	id := fx.user.ID
	return fx.agent(t, theauth.AgentOwner{UserID: &id})
}

func (fx agentTokenFixture) mint(t *testing.T, agentID theauth.ULID) (string, theauth.APIToken, error) {
	t.Helper()
	return fx.a.MintAgentToken(t.Context(), theauth.MintAgentTokenInput{
		UserID: fx.user.ID, AgentName: "bot", AgentID: &agentID, Abilities: []string{"files:read"},
	})
}

func TestAgentTokenMintChecksTheAgent(t *testing.T) {
	fx := newAgentTokenFixture(t, fullStore)
	ctx := t.Context()
	other := internalulid.New()
	otherOrg := internalulid.New()
	suspended, revoked, expired := fx.own(t), fx.own(t), fx.own(t)
	if err := fx.a.SuspendAgent(ctx, suspended.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if err := fx.a.RevokeAgent(ctx, revoked.ID, "test"); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	if err := fx.store.UpdateAgentExpiry(ctx, expired.ID, &past); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		agent theauth.ULID
		want  error
	}{
		{"unknown agent", internalulid.New(), theauth.ErrAgentNotFound},
		{"another user's agent", fx.agent(t, theauth.AgentOwner{UserID: &other}).ID, theauth.ErrAgentNotFound},
		{"another organization's agent", fx.agent(t, theauth.AgentOwner{OrganizationID: &otherOrg}).ID, theauth.ErrAgentNotFound},
		{"suspended", suspended.ID, theauth.ErrAgentInactive},
		{"revoked", revoked.ID, theauth.ErrAgentInactive},
		{"expired", expired.ID, theauth.ErrAgentExpired},
		{"own agent", fx.own(t).ID, nil},
		{"agent of the user's organization", fx.agent(t, theauth.AgentOwner{OrganizationID: &fx.org}).ID, nil},
	}
	for _, tc := range cases {
		if _, _, err := fx.mint(t, tc.agent); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}

	short := fx.own(t)
	end := time.Now().Add(10 * time.Minute)
	if err := fx.a.SetAgentExpiry(ctx, short.ID, &end); err != nil {
		t.Fatal(err)
	}
	_, tok, err := fx.mint(t, short.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tok.ExpiresAt == nil || tok.ExpiresAt.After(end) {
		t.Errorf("token expires %v, after the agent at %v", tok.ExpiresAt, end)
	}
}

func TestAgentTokenUseChecksTheAgent(t *testing.T) {
	// Each change goes straight to storage, so the revocation cascade never runs.
	changes := map[string]func(fx agentTokenFixture, ag theauth.Agent) error{
		"suspended": func(fx agentTokenFixture, ag theauth.Agent) error {
			return fx.store.UpdateAgentStatus(context.Background(), ag.ID, theauth.AgentStatusSuspended, time.Now())
		},
		"expired": func(fx agentTokenFixture, ag theauth.Agent) error {
			past := time.Now().Add(-time.Second)
			return fx.store.UpdateAgentExpiry(context.Background(), ag.ID, &past)
		},
		"user left the organization": func(fx agentTokenFixture, _ theauth.Agent) error {
			return fx.store.DeleteOrganizationMember(context.Background(), fx.org, fx.user.ID)
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			fx := newAgentTokenFixture(t, fullStore)
			ag := fx.agent(t, theauth.AgentOwner{OrganizationID: &fx.org})
			raw, _, err := fx.mint(t, ag.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fx.a.AuthenticateAPIToken(t.Context(), raw); err != nil {
				t.Fatalf("before: %v", err)
			}
			if err := change(fx, ag); err != nil {
				t.Fatal(err)
			}
			if _, err := fx.a.AuthenticateAPIToken(t.Context(), raw); !errors.Is(err, theauth.ErrAPITokenInvalid) {
				t.Errorf("after: %v, want ErrAPITokenInvalid", err)
			}
		})
	}
}

// staleAgentStore answers reads with the state before a concurrent revoke.
type staleAgentStore struct {
	*memory.Store
	stale bool
}

func (s *staleAgentStore) AgentByID(ctx context.Context, id theauth.ULID) (*theauth.Agent, error) {
	ag, err := s.Store.AgentByID(ctx, id)
	if err == nil && s.stale {
		ag.Status = theauth.AgentStatusSuspended
	}
	return ag, err
}

func TestRevokedAgentStaysRevoked(t *testing.T) {
	for _, stale := range []bool{false, true} {
		var wrapped *staleAgentStore
		fx := newAgentTokenFixture(t, func(s *memory.Store) theauth.Storage {
			wrapped = &staleAgentStore{Store: s}
			return wrapped
		})
		ctx := t.Context()
		ag := fx.own(t)
		if err := fx.a.RevokeAgent(ctx, ag.ID, "test"); err != nil {
			t.Fatal(err)
		}
		wrapped.stale = stale
		if err := fx.a.SuspendAgent(ctx, ag.ID, "test"); !errors.Is(err, theauth.ErrAgentInactive) {
			t.Errorf("stale=%v suspend: %v, want ErrAgentInactive", stale, err)
		}
		if err := fx.a.ResumeAgent(ctx, ag.ID); !errors.Is(err, theauth.ErrAgentInactive) {
			t.Errorf("stale=%v resume: %v, want ErrAgentInactive", stale, err)
		}
		got, err := fx.store.AgentByID(ctx, ag.ID)
		if err != nil || got.Status != theauth.AgentStatusRevoked {
			t.Errorf("stale=%v status: %v, %v", stale, got, err)
		}
		if err := fx.a.RevokeAgent(ctx, ag.ID, "again"); err != nil {
			t.Errorf("stale=%v repeated revoke: %v", stale, err)
		}
	}
}
