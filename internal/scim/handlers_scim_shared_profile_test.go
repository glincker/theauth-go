package scim_test

import (
	"context"
	"net/http"
	"testing"

	theauth "github.com/glincker/theauth-go/v2"
)

func TestSCIMCannotRewriteASharedUsersProfile(t *testing.T) {
	a, store, org, token, srv := newSCIMTestStack(t)
	shared, _ := foreignUser(t, a, store, "profile@other.test", "E-300")
	if err := a.AddOrganizationMember(context.Background(), org.ID, shared.ID, theauth.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	patch := func(ops ...map[string]any) int {
		resp := scimReq(t, srv, http.MethodPatch, "/scim/v2/Users/"+shared.ID.String(), token, map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": ops,
		})
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for path, value := range map[string]any{
		"externalId": "E-999", "displayName": "Renamed", "name.givenName": "G",
		"name.familyName": "F", "name.formatted": "Renamed",
	} {
		if got := patch(map[string]any{"op": "replace", "path": path, "value": value}); got != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", path, got)
		}
	}
	resp := scimReq(t, srv, http.MethodPost, "/scim/v2/Users", token, map[string]any{
		"userName": shared.Email, "externalId": "E-300", "displayName": "Renamed",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("idempotent create: status = %d, want 403", resp.StatusCode)
	}
	// Writing the stored values back is not a change.
	if got := patch(map[string]any{"op": "replace", "path": "externalId", "value": "E-300"}); got != http.StatusOK {
		t.Errorf("unchanged externalId: status = %d, want 200", got)
	}
	// A deactivation still runs, without the refused profile change.
	got := patch(
		map[string]any{"op": "replace", "path": "externalId", "value": "E-999"},
		map[string]any{"op": "replace", "path": "active", "value": false},
	)
	if got != http.StatusOK {
		t.Fatalf("deactivate: status = %d, want 200", got)
	}
	after, err := store.UserByID(context.Background(), shared.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ExternalID != "E-300" || after.DisplayName != shared.DisplayName || after.Name != shared.Name {
		t.Errorf("shared profile changed: %q %q %q", after.ExternalID, after.DisplayName, after.Name)
	}
	if _, err := store.OrganizationMemberRole(context.Background(), org.ID, shared.ID); err == nil {
		t.Error("membership survived the deactivation")
	}
}
