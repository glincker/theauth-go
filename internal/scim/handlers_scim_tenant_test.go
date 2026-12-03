package scim_test

import (
	"context"
	"net/http"
	"testing"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/theauthtest"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// foreignUser is a user owning another organization, carrying an externalId an attacker could guess.
func foreignUser(t *testing.T, a *theauth.TheAuth, store *memory.Store, email, externalID string) (theauth.User, theauth.Organization) {
	t.Helper()
	u := theauthtest.NewUser(t, store, email)
	u.ExternalID = externalID
	if err := store.UpdateUserSCIM(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	org, err := a.CreateOrganization(context.Background(), "Victim", "victim", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return u, org
}

func TestSCIMCreateCannotClaimAnotherOrganizationsUser(t *testing.T) {
	a, store, org, token, srv := newSCIMTestStack(t)
	victim, _ := foreignUser(t, a, store, "victim@other.test", "E-100")

	resp := scimReq(t, srv, http.MethodPost, "/scim/v2/Users", token, map[string]any{
		"userName": victim.Email, "externalId": "E-100", "displayName": "Renamed",
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("status = %d, want 409", resp.StatusCode)
	}
	if _, err := store.OrganizationMemberRole(context.Background(), org.ID, victim.ID); err == nil {
		t.Error("foreign user was added to the organization")
	}
	got, err := store.UserByID(context.Background(), victim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DisplayName == "Renamed" {
		t.Error("foreign user was modified")
	}
}

func TestSCIMPatchCannotMoveASharedUsersEmail(t *testing.T) {
	a, store, org, token, srv := newSCIMTestStack(t)
	victim, _ := foreignUser(t, a, store, "shared@other.test", "E-200")
	if err := a.AddOrganizationMember(context.Background(), org.ID, victim.ID, theauth.OrgRoleMember); err != nil {
		t.Fatal(err)
	}

	resp := scimReq(t, srv, http.MethodPatch, "/scim/v2/Users/"+victim.ID.String(), token, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "userName", "value": "attacker@evil.test"}},
	})
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status = %d, want 403", resp.StatusCode)
	}
	got, err := store.UserByID(context.Background(), victim.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != victim.Email {
		t.Errorf("email moved to %q", got.Email)
	}
}

// Re-provisioning a deprovisioned user must keep working.
func TestSCIMCreateReclaimsADeprovisionedUser(t *testing.T) {
	_, store, org, token, srv := newSCIMTestStack(t)
	body := map[string]any{"userName": "back@acme.test", "externalId": "E-300"}
	created := scimReq(t, srv, http.MethodPost, "/scim/v2/Users", token, body)
	var out struct {
		ID string `json:"id"`
	}
	decodeBody(t, created, &out)
	del := scimReq(t, srv, http.MethodDelete, "/scim/v2/Users/"+out.ID, token, nil)
	_ = del.Body.Close()

	again := scimReq(t, srv, http.MethodPost, "/scim/v2/Users", token, body)
	defer func() { _ = again.Body.Close() }()
	if again.StatusCode != http.StatusOK {
		t.Fatalf("re-provision status = %d", again.StatusCode)
	}
	u, err := store.UserByEmail(context.Background(), "back@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.OrganizationMemberRole(context.Background(), org.ID, u.ID); err != nil {
		t.Fatalf("not a member after re-provision: %v", err)
	}
}
