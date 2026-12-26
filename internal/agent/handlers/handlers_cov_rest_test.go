package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

type covRestAgents struct {
	AgentService
	org models.ULID
}

func (a covRestAgents) AgentByID(context.Context, models.ULID) (*models.Agent, error) {
	org := a.org
	return &models.Agent{OrganizationID: &org}, nil
}

type covRestGrants struct {
	DelegationService
	got *models.GrantDelegationInput
}

func (g covRestGrants) GrantDelegation(_ context.Context, in models.GrantDelegationInput) (models.DelegationGrant, error) {
	*g.got = in
	return models.DelegationGrant{}, nil
}

type covRestMembers struct{}

func (covRestMembers) OrganizationMemberRole(context.Context, models.ULID, models.ULID) (string, error) {
	return models.OrgRoleMember, nil
}

func TestCovRestCreateDelegationPassesExpiry(t *testing.T) {
	org := ulid.New()
	var got models.GrantDelegationInput
	h := New(covRestAgents{org: org}, covRestGrants{got: &got}, covRestMembers{})
	r := chi.NewRouter()
	r.Post("/orgs/{orgID}/delegations", h.createDelegation)
	body := `{"userId":"` + ulid.New().String() + `","agentId":"` + ulid.New().String() +
		`","maxDurationSeconds":60,"expiresAt":"2030-01-02T03:04:05Z"}`
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/orgs/"+org.String()+"/delegations", strings.NewReader(body)))
	want := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if w.Code != http.StatusCreated || got.ExpiresAt == nil || !got.ExpiresAt.Equal(want) {
		t.Fatalf("status %d body %s input %+v", w.Code, w.Body, got)
	}
}
