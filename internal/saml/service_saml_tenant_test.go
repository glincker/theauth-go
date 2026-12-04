package saml_test

import (
	"context"
	"errors"
	"testing"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/internal/theauthtest"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// A connection's IdP is controlled by that organization, so its email assertion must not reach
// accounts the organization does not exclusively hold.
func TestSAMLEmailLinkRefusesForeignAccounts(t *testing.T) {
	tests := []struct {
		name string
		join func(t *testing.T, a *theauth.TheAuth, store *memory.Store, acme theauth.Organization, victim theauth.User)
	}{
		{name: "user outside the organization", join: func(*testing.T, *theauth.TheAuth, *memory.Store, theauth.Organization, theauth.User) {}},
		{name: "member who also belongs elsewhere", join: func(t *testing.T, a *theauth.TheAuth, store *memory.Store, acme theauth.Organization, victim theauth.User) {
			other, err := a.CreateOrganization(context.Background(), "Other", "other", victim.ID)
			if err != nil {
				t.Fatal(err)
			}
			_ = other
			if err := a.AddOrganizationMember(context.Background(), acme.ID, victim.ID, theauth.OrgRoleMember); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, store, _, _ := newSAMLTestAuth(t)
			org, conn := seedSAMLConnection(t, a, store)
			victim := theauthtest.NewUser(t, store, "victim@samltest.local")
			tc.join(t, a, store, org, victim)

			assertion := samltest.Default(conn.SPEntityID, conn.SPACSURL)
			assertion.Email = victim.Email
			assertion.NameID = "attacker-chosen"
			resp, err := assertion.SignAndEncode()
			if err != nil {
				t.Fatal(err)
			}
			token, _, err := a.FinishSAMLLogin(context.Background(), conn.ID, resp, "ua", "1.2.3.4")
			if !errors.Is(err, theauth.ErrSAMLInvalidAssertion) || token != "" {
				t.Fatalf("signed in as an account outside the connection: token issued=%v err=%v", token != "", err)
			}
			if _, err := store.SAMLIdentityByConnectionAndNameID(context.Background(), conn.ID, "attacker-chosen"); err == nil {
				t.Fatal("identity was linked")
			}
		})
	}
}

// Removing a member must also close the path through the identity linked earlier.
func TestSAMLLinkedIdentityNeedsCurrentMembership(t *testing.T) {
	a, store, _, _ := newSAMLTestAuth(t)
	org, conn := seedSAMLConnection(t, a, store)
	login := func() error {
		assertion := samltest.Default(conn.SPEntityID, conn.SPACSURL)
		assertion.Email, assertion.NameID = "leaver@samltest.local", "leaver"
		resp, err := assertion.SignAndEncode()
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = a.FinishSAMLLogin(context.Background(), conn.ID, resp, "ua", "1.2.3.4")
		return err
	}
	if err := login(); err != nil {
		t.Fatal(err)
	}
	user, err := store.UserByEmail(context.Background(), "leaver@samltest.local")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.RemoveOrganizationMember(context.Background(), org.ID, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := login(); !errors.Is(err, theauth.ErrSAMLInvalidAssertion) {
		t.Fatalf("removed member signed in again: %v", err)
	}
}
