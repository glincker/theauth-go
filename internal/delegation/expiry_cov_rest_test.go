package delegation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// Embedded Storage is nil, so an insert after the refusal would panic.
type covRestAgents struct{ Storage }

func (covRestAgents) AgentByID(context.Context, models.ULID) (*models.Agent, error) {
	return &models.Agent{Status: models.AgentStatusActive}, nil
}

type covRestResources struct{}

func (covRestResources) ResourceByIdentifier(id string) (models.ProtectedResource, bool) {
	return models.ProtectedResource{Identifier: id, Scopes: []string{"a"}}, true
}

func TestCovRestGrantRefusesPastExpiry(t *testing.T) {
	s := New(covRestAgents{}, &Config{MaxDelegationDuration: time.Hour}, covRestResources{}, nil)
	past := time.Now().Add(-time.Minute)
	grant, err := s.GrantDelegation(context.Background(), models.GrantDelegationInput{
		UserID: models.ULID{1}, AgentID: models.ULID{2}, Resource: "r", Scope: []string{"a"}, MaxDurationSeconds: 60, ExpiresAt: &past,
	})
	if err == nil || !strings.Contains(err.Error(), "ExpiresAt must be in the future") || grant.ID != (models.ULID{}) {
		t.Fatalf("grant=%+v err=%v", grant, err)
	}
}
