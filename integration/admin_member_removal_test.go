package integration

import (
	"net/http"
	"testing"

	"github.com/glincker/theauth-go/v2"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
)

func TestAdminMemberRemovalProtectsOwners(t *testing.T) {
	fx := newAdminFixture(t)
	ctx := t.Context()
	delegate(t, fx)
	second, err := fx.store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: "second@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	join := func(id theauth.ULID, role string) {
		t.Helper()
		if err := fx.auth.AddOrganizationMember(ctx, fx.orgID, id, role); err != nil {
			t.Fatal(err)
		}
	}
	join(fx.ownerUser.ID, theauth.OrgRoleOwner)
	path := func(id theauth.ULID) string {
		return "/admin/v1/organizations/" + fx.orgID.String() + "/users/" + id.String()
	}
	remove := func(name, token string, target theauth.ULID, want int) {
		t.Helper()
		resp, body := fx.do(t, http.MethodDelete, path(target), token, nil)
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d: %s", name, resp.StatusCode, want, body)
		}
	}

	remove("non-owner removes the only owner", fx.memberTok, fx.ownerUser.ID, http.StatusForbidden)
	join(fx.ownerUser.ID, theauth.OrgRoleOwner)
	remove("the last owner removes themselves", fx.ownerTok, fx.ownerUser.ID, http.StatusConflict)
	join(second.ID, theauth.OrgRoleOwner)
	remove("non-owner removes one of two owners", fx.memberTok, second.ID, http.StatusForbidden)
	if role, err := fx.store.OrganizationMemberRole(ctx, fx.orgID, second.ID); err != nil || role != theauth.OrgRoleOwner {
		t.Errorf("second owner after refusals: %q, %v", role, err)
	}
	remove("owner removes another owner", fx.ownerTok, second.ID, http.StatusNoContent)
	join(second.ID, theauth.OrgRoleMember)
	remove("non-owner removes a plain member", fx.memberTok, second.ID, http.StatusNoContent)

	super, err := fx.store.InsertRole(ctx, theauth.Role{ID: internalulid.New(), Name: theauth.SystemRoleSuperAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.store.GrantUserRole(ctx, theauth.UserRole{UserID: fx.memberUser.ID, RoleID: super.ID}); err != nil {
		t.Fatal(err)
	}
	join(second.ID, theauth.OrgRoleOwner)
	remove("super_admin removes one of two owners", fx.memberTok, second.ID, http.StatusNoContent)
	remove("super_admin removes the last owner", fx.memberTok, fx.ownerUser.ID, http.StatusConflict)
}
