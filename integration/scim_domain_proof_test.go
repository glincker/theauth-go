package integration

import (
	"context"
	"net/http"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
)

const scimUnproven = "person@unproven.example"

// scimUnprovenUser is a SCIM-created account at a domain the organization has not proven.
func scimUnprovenUser(t *testing.T) (ssoFixture, string, string, theauth.ULID) {
	t.Helper()
	fx, token := newAssertedFixture(t, fullStore)
	if got := scimDo(t, fx.adminFixture, token, http.MethodPost, "/scim/v2/Users", `{"userName":"`+scimUnproven+`"}`); got != http.StatusCreated {
		t.Fatalf("create: status %d", got)
	}
	u, err := fx.store.UserByEmail(context.Background(), scimUnproven)
	if err != nil {
		t.Fatal(err)
	}
	return fx, token, "/scim/v2/Users/" + u.ID.String(), u.ID
}

func TestSCIMNeedsAProvenDomainToMoveAnAccount(t *testing.T) {
	fx, token, path, _ := scimUnprovenUser(t)
	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"other@unproven.example"}]}`
	if got := scimDo(t, fx.adminFixture, token, http.MethodPatch, path, patch); got != http.StatusForbidden {
		t.Errorf("email change: status %d, want 403", got)
	}
	if _, err := fx.store.UserByEmail(context.Background(), scimUnproven); err != nil {
		t.Errorf("address moved: %v", err)
	}
}

func TestSCIMNeedsAProvenDomainToDisableAnAccount(t *testing.T) {
	ctx := context.Background()
	fx, token, path, id := scimUnprovenUser(t)
	if got := scimDo(t, fx.adminFixture, token, http.MethodDelete, path, ""); got >= http.StatusBadRequest {
		t.Fatalf("delete: status %d", got)
	}
	// The membership ends, but the person can still sign in.
	link, err := testutil.RequestMagicLinkForTest(fx.auth, ctx, scimUnproven)
	if err != nil {
		t.Fatal(err)
	}
	if _, u, err := testutil.ConsumeMagicLinkForTest(fx.auth, ctx, link); err != nil || u.ID != id {
		t.Errorf("the account was disabled: %v", err)
	}
	if orgs, err := fx.store.OrganizationsByUser(ctx, id); err != nil || len(orgs) != 0 {
		t.Errorf("memberships = %d, %v", len(orgs), err)
	}
}
