package password

import (
	"context"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/models"
)

type movedStore struct {
	Storage
	owner *models.User
}

func (s movedStore) UserByEmail(context.Context, string) (*models.User, error) {
	if s.owner == nil {
		return nil, models.ErrStorageNotFound
	}
	return s.owner, nil
}

func (movedStore) CreatePasswordResetToken(context.Context, models.PasswordResetToken) error {
	return nil
}

type countingSender struct{ n *int }

func (c countingSender) Send(context.Context, string, string, string) error { *c.n++; return nil }

// A reset minted while the account leaves the address must not be mailed there.
func TestResetNotMailedAfterAddressMoved(t *testing.T) {
	user := &models.User{ID: models.ULID{1}}
	other := &models.User{ID: models.ULID{2}}
	for name, tc := range map[string]struct {
		owner *models.User
		want  int
	}{"unchanged": {user, 1}, "freed": {nil, 0}, "taken by another": {other, 0}} {
		sent := 0
		s, err := NewService(movedStore{owner: tc.owner}, countingSender{&sent}, nil, nil, nil, nil,
			Config{BaseURL: "http://localhost", RecheckResetAddress: true, ShareDummyHash: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.mintAndSendReset(context.Background(), user, "a@example.test"); err != nil {
			t.Fatal(err)
		}
		if sent != tc.want {
			t.Errorf("%s: sent = %d, want %d", name, sent, tc.want)
		}
	}
}
