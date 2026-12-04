package integration

import (
	"context"
	"errors"
	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"testing"
)

// requireVerifiedOver is a second instance on the same store with the gate on.
func requireVerifiedOver(t *testing.T, f ssoFixture) *theauth.TheAuth {
	t.Helper()
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	a, err := theauth.New(theauth.Config{
		Storage: f.store, BaseURL: "http://localhost", Organizations: &theauth.OrganizationsConfig{},
		SAML:       &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM},
		SSODomains: &theauth.SSODomainsConfig{Resolver: f.dns, RequireVerified: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a
}

func TestSSODomainRequireVerifiedChecksTheLinkedAccount(t *testing.T) {
	ctx := context.Background()
	f := newSSOFixture(t, nil)
	signIn := func(a *theauth.TheAuth, email, nameID string) error {
		t.Helper()
		as := samltest.Default(f.conn.SPEntityID, f.conn.SPACSURL)
		as.Email, as.NameID = email, nameID
		enc, err := as.SignAndEncode()
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = a.FinishSAMLLogin(ctx, f.conn.ID, enc, "ua", "127.0.0.1")
		return err
	}
	// Linked while the gate was off, to accounts inside and outside the connection's domain.
	if err := signIn(f.auth, "victim@elsewhere.local", "victim-id"); err != nil {
		t.Fatal(err)
	}
	if err := signIn(f.auth, "staff@samltest.local", "staff-id"); err != nil {
		t.Fatal(err)
	}
	f.verified(t, f.conn.ID, "samltest.local")
	strict := requireVerifiedOver(t, f)
	if err := signIn(strict, "mallory@samltest.local", "victim-id"); !errors.Is(err, theauth.ErrSSODomainUnverified) {
		t.Fatalf("old NameID with a verified address = %v, want ErrSSODomainUnverified", err)
	}
	if err := signIn(strict, "staff@samltest.local", "staff-id"); err != nil {
		t.Fatalf("linked account inside the domain: %v", err)
	}
}
