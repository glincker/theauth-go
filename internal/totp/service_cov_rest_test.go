package totp

import (
	"context"
	"errors"
	"testing"

	"github.com/glincker/theauth-go/v2/internal/models"
)

// The embedded interface is nil, so any storage call after a refusal panics.
type covRestStorage struct{ Storage }

type covRestSessions struct{ sess models.Session }

func (c covRestSessions) Validate(context.Context, string) (*models.Session, *models.User, error) {
	s := c.sess
	return &s, &models.User{ID: s.UserID}, nil
}

func TestCovRestAccountGateRefusesPromotion(t *testing.T) {
	refused := errors.New("account disabled")
	svc := NewService(covRestStorage{}, covRestSessions{models.Session{AuthLevel: models.AuthLevelPending2FA}}, nil, &Config{}, make([]byte, 32))
	calls := 0
	svc.SetAccountGate(func(context.Context, models.ULID) error { calls++; return refused })
	ctx := context.Background()

	for name, promote := range map[string]func(context.Context, string, string) (string, models.Session, error){
		"code":     svc.Verify,
		"recovery": svc.ConsumeRecoveryCode,
	} {
		token, sess, err := promote(ctx, "pending", "000000")
		if !errors.Is(err, refused) || token != "" || sess.AuthLevel != "" {
			t.Fatalf("%s: token=%q level=%q err=%v", name, token, sess.AuthLevel, err)
		}
	}
	if calls != 2 {
		t.Fatalf("gate calls = %d", calls)
	}
}
