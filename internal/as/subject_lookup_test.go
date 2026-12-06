package as

import (
	"context"
	"errors"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
)

// subjectUsers is a user store whose answers are fixed per test case.
type subjectUsers struct{ userErr, stateErr error }

func (u subjectUsers) UserByID(_ context.Context, id models.ULID) (*models.User, error) {
	if u.userErr != nil {
		return nil, u.userErr
	}
	return &models.User{ID: id}, nil
}

// Like the built-in stores, a missing state row is a zero state, not an error.
func (u subjectUsers) AccountStateByUserID(context.Context, models.ULID) (models.AccountState, error) {
	return models.AccountState{}, u.stateErr
}

func TestSubjectActiveLookupUserSubjects(t *testing.T) {
	user := ulid.New().String()
	boom := errors.New("boom")
	tests := []struct {
		name, sub string
		users     UserLookup
		want      bool
	}{
		{"existing user", user, subjectUsers{}, true},
		{"missing user", user, subjectUsers{userErr: models.ErrStorageNotFound}, false},
		{"missing account state", user, subjectUsers{stateErr: models.ErrStorageNotFound}, false},
		{"user lookup failure", user, subjectUsers{userErr: boom}, false},
		{"state lookup failure", user, subjectUsers{stateErr: boom}, false},
		{"device subject", models.DeviceSubjectPrefix + user, subjectUsers{userErr: models.ErrStorageNotFound}, true},
		{"workload subject", "spiffe://example.org/device/1", subjectUsers{userErr: models.ErrStorageNotFound}, true},
		{"no subject", "", subjectUsers{userErr: models.ErrStorageNotFound}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Service{Users: tc.users}
			if got := s.subjectActiveLookup(context.Background(), tc.sub); got != tc.want {
				t.Fatalf("subjectActiveLookup = %v, want %v", got, tc.want)
			}
		})
	}
}
