package integration

import (
	"testing"

	"github.com/glincker/theauth-go/v2"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
)

func TestHasPermissionInAnOrganizationRequiresMembership(t *testing.T) {
	fx := newAdminFixture(t)
	ctx := t.Context()
	has := func(want bool) {
		t.Helper()
		got, err := fx.auth.HasPermission(ctx, fx.memberUser.ID, &fx.orgID, theauth.PermissionUsersRead)
		if err != nil || got != want {
			t.Errorf("HasPermission = %v, %v, want %v", got, err, want)
		}
	}
	has(true)
	if err := fx.store.DeleteOrganizationMember(ctx, fx.orgID, fx.memberUser.ID); err != nil {
		t.Fatal(err)
	}
	has(false)

	super, err := fx.store.InsertRole(ctx, theauth.Role{ID: internalulid.New(), Name: theauth.SystemRoleSuperAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.store.GrantUserRole(ctx, theauth.UserRole{UserID: fx.memberUser.ID, RoleID: super.ID}); err != nil {
		t.Fatal(err)
	}
	has(true)
}
