package magiclink

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/internal/audit"
	"github.com/glincker/theauth-go/v2/internal/models"
)

// Embedded Storage is nil, so MarkEmailVerified or CreateUser would panic.
type covRestStorage struct{ Storage }

func (covRestStorage) ConsumeMagicLink(context.Context, []byte) (*models.MagicLink, error) {
	return &models.MagicLink{Email: "a@example.com", ExpiresAt: time.Now().Add(time.Minute)}, nil
}

func (covRestStorage) UserByEmail(context.Context, string) (*models.User, error) {
	return &models.User{ID: models.ULID{1}, Email: "a@example.com"}, nil
}

type covRestIssuer struct{ issued int }

func (i *covRestIssuer) Issue(_ context.Context, u models.User, _, _ string) (string, models.Session, error) {
	i.issued++
	return "tok", models.Session{UserID: u.ID}, nil
}

func TestCovRestMailboxProofGatesSignIn(t *testing.T) {
	refused := errors.New("proof refused")
	for _, proofErr := range []error{refused, nil} {
		issuer := &covRestIssuer{}
		s := &Service{storage: covRestStorage{}, sessions: issuer, auditEm: audit.NoopEmitter{}}
		var proved models.ULID
		s.SetMailboxProof(func(_ context.Context, id models.ULID) error { proved = id; return proofErr })
		token, user, created, err := s.Consume(context.Background(), "link")
		if proved != (models.ULID{1}) || created || !errors.Is(err, proofErr) {
			t.Fatalf("proof=%v: proved=%v created=%v err=%v", proofErr, proved, created, err)
		}
		if proofErr != nil && (token != "" || user != nil || issuer.issued != 0) {
			t.Fatalf("session issued after refused proof: %q", token)
		}
		if proofErr == nil && (token != "tok" || user.EmailVerifiedAt == nil || issuer.issued != 1) {
			t.Fatalf("token=%q user=%+v issued=%d", token, user, issuer.issued)
		}
	}
}
