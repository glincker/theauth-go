package integration

import (
	"net/http"
	"slices"
	"testing"

	"github.com/glincker/theauth-go/v2"
)

// delegate gives the fixture's member a role with the admin API permissions but not billing.
func delegate(t *testing.T, fx adminFixture) theauth.Role {
	t.Helper()
	role, err := fx.auth.CreateRole(t.Context(), fx.orgID, "delegate", "", []string{
		theauth.PermissionUsersRead, theauth.PermissionUsersInvite, theauth.PermissionUsersAdmin,
		theauth.PermissionRolesRead, theauth.PermissionRolesAdmin, theauth.PermissionAuditRead,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.auth.GrantRole(t.Context(), fx.ownerUser.ID, fx.memberUser.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	return role
}

func TestAdminAPICannotExceedTheCallersPermissions(t *testing.T) {
	fx := newAdminFixture(t)
	ctx := t.Context()
	own := delegate(t, fx)
	owner, member := fx.roles[theauth.OrgRoleOwner], fx.roles[theauth.OrgRoleMember]
	base := "/admin/v1/organizations/" + fx.orgID.String()
	self := base + "/users/" + fx.memberUser.ID.String()
	wider := []string{theauth.PermissionRolesAdmin, theauth.PermissionBillingAdmin}
	before, err := fx.store.PermissionsForUser(ctx, fx.memberUser.ID, &fx.orgID)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, method, path string
		body               any
		want               int
	}{
		{"invite self with a wider role", "POST", base + "/users", map[string]any{"email": fx.memberUser.Email, "roleId": owner.ID.String()}, http.StatusForbidden},
		{"invite a new user with a wider role", "POST", base + "/users", map[string]any{"email": "wide@example.test", "roleId": owner.ID.String()}, http.StatusForbidden},
		{"patch self to a wider role", "PATCH", self, map[string]any{"roleIds": []string{own.ID.String(), owner.ID.String()}}, http.StatusForbidden},
		{"add a permission to the own role", "PATCH", base + "/roles/" + own.ID.String(), map[string]any{"permissions": append(slices.Clone(own.Permissions), theauth.PermissionBillingAdmin)}, http.StatusForbidden},
		{"create a wider role", "POST", base + "/roles", map[string]any{"name": "wide", "permissions": wider}, http.StatusForbidden},
		{"unknown permission stays a validation error", "POST", base + "/roles", map[string]any{"name": "typo", "permissions": []string{"nope:read"}}, http.StatusBadRequest},
		{"invite with a narrower role", "POST", base + "/users", map[string]any{"email": "narrow@example.test", "roleId": member.ID.String()}, http.StatusCreated},
		{"rename a wider role", "PATCH", base + "/roles/" + owner.ID.String(), map[string]any{"name": "owner", "description": "renamed"}, http.StatusOK},
		{"create a narrower role", "POST", base + "/roles", map[string]any{"name": "narrow", "permissions": []string{theauth.PermissionUsersRead}}, http.StatusCreated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := fx.do(t, tc.method, tc.path, fx.memberTok, tc.body)
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
		})
	}
	after, err := fx.store.PermissionsForUser(ctx, fx.memberUser.ID, &fx.orgID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, after) {
		t.Errorf("caller permissions changed from %v to %v", before, after)
	}
	if _, err := fx.store.UserByEmail(ctx, "wide@example.test"); err == nil {
		t.Error("user was created by a refused invite")
	}

	resp, body := fx.do(t, "PATCH", self, fx.ownerTok, map[string]any{"roleIds": []string{owner.ID.String()}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner grants owner: status %d: %s", resp.StatusCode, body)
	}
}
