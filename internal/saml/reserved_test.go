package saml_test

import (
	"context"
	"errors"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/internal/theauthtest"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// Just in time provisioning must not create an account on an address an email change undo holds.
func TestSAMLProvisioningRespectsEmailChangeReservation(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: store, BaseURL: "https://sp.example.test",
		Organizations: &theauth.OrganizationsConfig{},
		SAML:          &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM},
		EmailChange:   &theauth.EmailChangeConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	_, conn := seedSAMLConnection(t, a, store)

	const held = "held@samltest.local"
	mover := theauthtest.NewUser(t, store, held)
	now := time.Now()
	rec := func(kind, tag string) theauth.EmailChangeRecord {
		return theauth.EmailChangeRecord{ID: ulid.New(), UserID: mover.ID, Kind: kind, TokenHash: []byte(tag),
			OldEmail: held, NewEmail: "moved@samltest.local", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	}
	if err := store.CreateEmailChange(ctx, rec(theauth.EmailChangeKindConfirm, "confirm")); err != nil {
		t.Fatal(err)
	}
	undo := rec(theauth.EmailChangeKindUndo, "undo")
	if _, err := store.ApplyEmailChange(ctx, []byte("confirm"), now, &undo); err != nil {
		t.Fatal(err)
	}

	assertion := samltest.Default(conn.SPEntityID, conn.SPACSURL)
	assertion.Email, assertion.NameID = "HELD@samltest.local", "saml-held"
	resp, err := assertion.SignAndEncode()
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := a.FinishSAMLLogin(ctx, conn.ID, resp, "ua", "1.2.3.4")
	if !errors.Is(err, theauth.ErrSAMLInvalidAssertion) || token != "" {
		t.Fatalf("FinishSAMLLogin = %q, %v", token, err)
	}
	if u, err := store.UserByEmail(ctx, held); err == nil {
		t.Fatalf("an account was provisioned on a held address: %v", u.ID)
	}
}
