package storagetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage"
)

func testUsers(t *testing.T, store theauth.UserStorage) {
	t.Helper()
	ctx := context.Background()

	t.Run("CreateAndFetchByID", func(t *testing.T) {
		u := theauth.User{
			ID:        newID(),
			Email:     "user-byid@storagetest.example",
			Name:      "Test User",
			CreatedAt: time.Now(),
		}
		created, err := store.CreateUser(ctx, u)
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		if created.ID != u.ID {
			t.Fatalf("ID mismatch: want %s got %s", u.ID, created.ID)
		}

		got, err := store.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatalf("UserByID: %v", err)
		}
		if got.Email != u.Email {
			t.Fatalf("email mismatch: want %q got %q", u.Email, got.Email)
		}
	})

	t.Run("DirectoryFieldsRoundTrip", func(t *testing.T) { testUserDirectoryFields(t, store) })

	t.Run("FetchByEmail", func(t *testing.T) {
		u := theauth.User{
			ID:        newID(),
			Email:     "user-byemail@storagetest.example",
			CreatedAt: time.Now(),
		}
		if _, err := store.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser: %v", err)
		}

		got, err := store.UserByEmail(ctx, u.Email)
		if err != nil {
			t.Fatalf("UserByEmail: %v", err)
		}
		if got.ID != u.ID {
			t.Fatalf("ID mismatch: want %s got %s", u.ID, got.ID)
		}
	})

	t.Run("NotFoundByID", func(t *testing.T) {
		_, err := store.UserByID(ctx, newID())
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})

	t.Run("NotFoundByEmail", func(t *testing.T) {
		_, err := store.UserByEmail(ctx, "missing@storagetest.example")
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	})

	t.Run("MarkEmailVerified", func(t *testing.T) {
		u := theauth.User{
			ID:        newID(),
			Email:     "verify@storagetest.example",
			CreatedAt: time.Now(),
		}
		if _, err := store.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser: %v", err)
		}

		if err := store.MarkEmailVerified(ctx, u.ID); err != nil {
			t.Fatalf("MarkEmailVerified: %v", err)
		}

		got, err := store.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatalf("UserByID after verify: %v", err)
		}
		if got.EmailVerifiedAt == nil {
			t.Fatal("EmailVerifiedAt should be set after MarkEmailVerified")
		}
	})

	t.Run("MarkEmailVerifiedUnknownUser", func(t *testing.T) {
		err := store.MarkEmailVerified(ctx, newID())
		if !errors.Is(err, storage.ErrNotFound) {
			t.Fatalf("want ErrNotFound for unknown user, got %v", err)
		}
	})
}

// testUserDirectoryFields checks that the fields SCIM and SAML set on create come back from every
// way of reading the user.
func testUserDirectoryFields(t *testing.T, store theauth.UserStorage) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	want := theauth.User{
		ID: newID(), Email: "user-directory@storagetest.example", Name: "Dir User",
		ExternalID: "ext-directory", GivenName: "Given", FamilyName: "Family", DisplayName: "Given Family",
		CreatedAt: now, UpdatedAt: now,
	}
	check := func(label string, got *theauth.User, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if got.ExternalID != want.ExternalID || got.GivenName != want.GivenName ||
			got.FamilyName != want.FamilyName || got.DisplayName != want.DisplayName {
			t.Fatalf("%s directory fields = %q %q %q %q", label, got.ExternalID, got.GivenName, got.FamilyName, got.DisplayName)
		}
	}
	created, err := store.CreateUser(ctx, want)
	check("CreateUser", &created, err)
	byID, err := store.UserByID(ctx, want.ID)
	check("UserByID", byID, err)
	byEmail, err := store.UserByEmail(ctx, want.Email)
	check("UserByEmail", byEmail, err)
	if ps, ok := store.(theauth.PasswordStorage); ok {
		u, _, err := ps.UserByEmailWithPassword(ctx, want.Email)
		check("UserByEmailWithPassword", u, err)
	}
	joined, ok := store.(interface {
		theauth.SessionStorage
		SessionAndUserByTokenHash(ctx context.Context, hash []byte) (*theauth.Session, *theauth.User, error)
	})
	if !ok {
		return
	}
	hash := sha256Hash([]byte("user-directory-session"))
	if _, err := joined.CreateSession(ctx, theauth.Session{
		ID: newID(), UserID: want.ID, TokenHash: hash, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, u, err := joined.SessionAndUserByTokenHash(ctx, hash)
	check("SessionAndUserByTokenHash", u, err)
}
