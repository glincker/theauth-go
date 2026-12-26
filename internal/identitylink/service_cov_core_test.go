package identitylink_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/identitylink"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type brokenHashStore struct{ *memory.Store }

func (brokenHashStore) UserPasswordHashByID(context.Context, models.ULID) (string, error) {
	return "", errors.New("boom")
}

// session stores a full session and returns its token.
func session(t *testing.T, store *memory.Store, user models.ULID, mutate func(*models.Session)) string {
	t.Helper()
	tok := ulid.New().String()
	now := time.Now()
	s := models.Session{ID: ulid.New(), UserID: user, TokenHash: crypto.HashToken(tok), AuthTime: now,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	if mutate != nil {
		mutate(&s)
	}
	if _, err := store.CreateSession(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestLinkPasswordSessionRules(t *testing.T) {
	stale := func(s *models.Session) {
		s.CreatedAt = time.Now().Add(-time.Hour)
		s.AuthTime = s.CreatedAt
	}
	fromLink := func(s *models.Session) {
		until := models.NoInteractiveAuth
		s.AuthTime, s.ElevatedUntil = time.Time{}, &until
	}
	bound := func(s *models.Session) { s.AuthTime, s.CredentialID = time.Time{}, "c1" }
	cases := []struct {
		name   string
		may    func(*models.Session) bool
		mutate func(*models.Session)
		window time.Duration
		want   error
	}{
		{"fresh", nil, nil, 0, nil},
		{"expired", nil, func(s *models.Session) { s.ExpiresAt = time.Now().Add(-time.Second) }, 0, models.ErrStepUpRequired},
		{"host refuses", func(*models.Session) bool { return false }, nil, 0, models.ErrStepUpRequired},
		{"stale", nil, stale, 0, models.ErrStepUpRequired},
		{"zero window keeps default", nil, stale, -1, models.ErrStepUpRequired},
		{"wider window", nil, stale, 2 * time.Hour, nil},
		{"link session without a gate", nil, fromLink, 0, models.ErrStepUpRequired},
		{"bound session without a gate", nil, bound, 0, models.ErrStepUpRequired},
		{"link session the host allows", func(*models.Session) bool { return true }, fromLink, 0, nil},
	}
	for _, c := range cases {
		store := memory.New()
		svc := identitylink.New(store, make([]byte, 32), nil)
		svc.SetMayChange(c.may)
		svc.SetRecentAuthWindow(c.window)
		u, err := store.CreateUser(context.Background(), models.User{ID: ulid.New(), Email: "a@x.test"})
		if err != nil {
			t.Fatal(err)
		}
		err = svc.LinkPasswordToCurrentUser(context.Background(), session(t, store, u.ID, c.mutate), "a-long-enough-password")
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
		hash, _ := store.UserPasswordHashByID(context.Background(), u.ID)
		if (hash != "") != (c.want == nil) {
			t.Errorf("%s: password stored = %v", c.name, hash != "")
		}
	}
}

func TestLinkPasswordNeverReplacesOrGuesses(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	u, err := store.CreateUser(ctx, models.User{ID: ulid.New(), Email: "a@x.test"})
	if err != nil {
		t.Fatal(err)
	}
	tok := session(t, store, u.ID, nil)
	// An unreadable hash must not be treated as absent.
	if err := identitylink.New(brokenHashStore{store}, make([]byte, 32), nil).LinkPasswordToCurrentUser(ctx, tok, "a-long-enough-password"); err == nil {
		t.Error("linked over an unreadable hash")
	}
	if hash, _ := store.UserPasswordHashByID(ctx, u.ID); hash != "" {
		t.Error("password stored")
	}
	if err := store.SetUserPassword(ctx, u.ID, "existing"); err != nil {
		t.Fatal(err)
	}
	err = identitylink.New(store, make([]byte, 32), nil).LinkPasswordToCurrentUser(ctx, tok, "a-long-enough-password")
	if !errors.Is(err, models.ErrPasswordAlreadySet) {
		t.Errorf("err = %v", err)
	}
	if hash, _ := store.UserPasswordHashByID(ctx, u.ID); hash != "existing" {
		t.Errorf("password replaced: %q", hash)
	}
}

func TestMergeNeedsProofOfTheSecondary(t *testing.T) {
	f := newMergeFixture(t)
	ctx := context.Background()
	svc := identitylink.New(f.store, make([]byte, 32), nil)
	// No proof, and a proof that belongs to another user.
	for _, proof := range []string{"", f.sessionToken} {
		err := svc.MergeAccounts(ctx, f.sessionToken, f.secondaryID, identitylink.MergeInput{SecondarySessionToken: proof})
		if !errors.Is(err, models.ErrStepUpRequired) {
			t.Errorf("proof %q: err = %v", proof, err)
		}
		if _, err := f.store.UserByID(ctx, f.secondaryID); err != nil {
			t.Fatal("secondary touched", err)
		}
		if hash, _ := f.store.UserPasswordHashByID(ctx, f.primaryID); hash != "" {
			t.Error("credential moved")
		}
	}
}
