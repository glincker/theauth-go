package saml_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/saml"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/internal/theauthtest"
)

// An account whose owner proved the address stays out of reach of an organization's IdP, even as
// that organization's only member, unless the domain is proven.
func TestCovRestSAMLRefusesProvenAccountWithoutDomainProof(t *testing.T) {
	ctx := context.Background()
	for _, linked := range []bool{false, true} {
		a, store, _, _ := newSAMLTestAuth(t)
		org, conn := seedSAMLConnection(t, a, store)
		login := func() (string, error) {
			assertion := samltest.Default(conn.SPEntityID, conn.SPACSURL)
			assertion.Email, assertion.NameID = "proven@samltest.local", "proven"
			resp, err := assertion.SignAndEncode()
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := a.FinishSAMLLogin(ctx, conn.ID, resp, "ua", "1.2.3.4")
			return token, err
		}
		var user theauth.User
		if linked {
			if _, err := login(); err != nil {
				t.Fatal(err)
			}
			u, err := store.UserByEmail(ctx, "proven@samltest.local")
			if err != nil {
				t.Fatal(err)
			}
			user = *u
		} else {
			user = theauthtest.NewUser(t, store, "proven@samltest.local")
			if err := a.AddOrganizationMember(ctx, org.ID, user.ID, theauth.OrgRoleMember); err != nil {
				t.Fatal(err)
			}
		}
		if err := store.MarkEmailVerified(ctx, user.ID); err != nil {
			t.Fatal(err)
		}
		token, err := login()
		if !errors.Is(err, theauth.ErrSAMLInvalidAssertion) || token != "" {
			t.Fatalf("linked=%v: token issued=%v err=%v", linked, token != "", err)
		}
		if !linked {
			if _, err := store.SAMLIdentityByConnectionAndNameID(ctx, conn.ID, "proven"); err == nil {
				t.Fatal("identity was linked")
			}
		}
	}
}

// A response is accepted only in the browser that holds the request, and a refusal leaves the
// request usable by that browser.
func TestCovRestSAMLRequestBoundToBrowser(t *testing.T) {
	a, store, _, _ := newSAMLTestAuth(t)
	_, conn := seedSAMLConnection(t, a, store)
	var issued string
	var issuedTTL time.Duration
	begin := saml.WithBinding(context.Background(), saml.Binding{Issued: func(id string, ttl time.Duration) {
		issued, issuedTTL = id, ttl
	}})
	redirect, err := a.BeginSAMLLogin(begin, conn.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if issued == "" || issuedTTL <= 0 {
		t.Fatalf("request id/ttl not reported: %q %v", issued, issuedTTL)
	}
	if _, err := url.Parse(redirect); err != nil {
		t.Fatal(err)
	}
	assertion := samltest.Default(conn.SPEntityID, conn.SPACSURL)
	assertion.InResponseTo = issued
	resp, err := assertion.SignAndEncode()
	if err != nil {
		t.Fatal(err)
	}
	finish := func(holds bool) (string, error) {
		ctx := saml.WithBinding(context.Background(), saml.Binding{Holds: func(string) bool { return holds }})
		token, _, err := a.FinishSAMLLogin(ctx, conn.ID, resp, "ua", "1.2.3.4")
		return token, err
	}
	if token, err := finish(false); !errors.Is(err, theauth.ErrSAMLInvalidAssertion) || token != "" {
		t.Fatalf("other browser signed in: %v", err)
	}
	if token, err := finish(true); err != nil || token == "" {
		t.Fatalf("owning browser refused: %v", err)
	}
}
