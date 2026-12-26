package as

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/models"
)

type covRestUsers struct {
	UserLookup
	err error
}

func (u covRestUsers) AccountStateByUserID(context.Context, models.ULID) (models.AccountState, error) {
	return models.AccountState{}, u.err
}

type covRestPlainUsers struct{ UserLookup }

func TestCovRestCheckUserEnabledStateLookup(t *testing.T) {
	down := errors.New("state store down")
	id := models.ULID{1}
	for name, tc := range map[string]struct {
		users UserLookup
		want  error
	}{
		"lookup failure fails closed": {covRestUsers{err: down}, down},
		"missing row is enabled":      {covRestUsers{err: models.ErrStorageNotFound}, nil},
		"no state capability":         {covRestPlainUsers{}, nil},
	} {
		if err := (&Service{Users: tc.users}).checkUserEnabled(context.Background(), &id); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCovRestReauthWhenSessionNeedsSignIn(t *testing.T) {
	s := &Service{}
	if !s.reauthNeeded(AuthorizeRequest{}, AuthContext{NeedsSignIn: true}, true, time.Now()) {
		t.Fatal("a session that needs sign-in was accepted")
	}
}

func TestCovRestMaxJWKSKeysFromEnv(t *testing.T) {
	t.Setenv(maxJWKSKeysEnv, "3")
	if got := maxJWKSKeys(); got != 3 {
		t.Fatalf("got %d", got)
	}
}
