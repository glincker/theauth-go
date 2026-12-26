package scim_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/theauthtest"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

type failingRevokeStore struct{ *memory.Store }

func (failingRevokeStore) RevokeAPITokensByOwner(context.Context, theauth.ULID, time.Time) (int, error) {
	return 0, errors.New("storage down")
}

// Without a proven domain, leaving the only organization revokes API tokens. When that fails the
// membership stays, so the identity provider can retry.
func TestSCIMDeprovisionKeepsMembershipWhenTokenRevocationFails(t *testing.T) {
	store := memory.New()
	a, err := theauth.New(theauth.Config{
		Storage: failingRevokeStore{store}, BaseURL: "https://scim.example.test",
		Organizations: &theauth.OrganizationsConfig{}, SCIM: &theauth.SCIMConfig{RequireHTTPS: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	ctx := context.Background()
	owner := theauthtest.NewUser(t, store, "scim-owner@x.test")
	org, err := a.CreateOrganization(ctx, "Acme", "acme", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := a.CreateSCIMToken(ctx, org.ID, "idp")
	if err != nil {
		t.Fatal(err)
	}
	member := theauthtest.NewUser(t, store, "member@x.test")
	if err := a.AddOrganizationMember(ctx, org.ID, member.ID, theauth.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	resp := scimReq(t, srv, http.MethodDelete, "/scim/v2/Users/"+member.ID.String(), token, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	if _, err := store.OrganizationMemberRole(ctx, org.ID, member.ID); err != nil {
		t.Fatalf("membership was removed: %v", err)
	}
}
