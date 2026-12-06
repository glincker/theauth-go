package integration

import (
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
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

func TestAdminAPICannotTakeAwayMoreThanTheCallerHolds(t *testing.T) {
	fx := newAdminFixture(t)
	ctx := t.Context()
	own := delegate(t, fx)
	owner, member := fx.roles[theauth.OrgRoleOwner], fx.roles[theauth.OrgRoleMember]
	billing, err := fx.auth.CreateRole(ctx, fx.orgID, "billing", "", []string{theauth.PermissionUsersRead, theauth.PermissionBillingAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.auth.GrantRole(ctx, fx.ownerUser.ID, fx.ownerUser.ID, billing.ID); err != nil {
		t.Fatal(err)
	}
	base := "/admin/v1/organizations/" + fx.orgID.String()
	target := base + "/users/" + fx.ownerUser.ID.String()
	before, err := fx.store.PermissionsForUser(ctx, fx.ownerUser.ID, &fx.orgID)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, method, path string
		body               any
		want               int
	}{
		{"revoke every role of a wider user", "PATCH", target, map[string]any{"roleIds": []string{}}, http.StatusForbidden},
		{"swap a wider role for a narrower one", "PATCH", target, map[string]any{"roleIds": []string{member.ID.String()}}, http.StatusForbidden},
		{"empty a wider role", "PATCH", base + "/roles/" + owner.ID.String(), map[string]any{"permissions": []string{}}, http.StatusForbidden},
		{"remove one wider permission", "PATCH", base + "/roles/" + billing.ID.String(), map[string]any{"permissions": []string{theauth.PermissionUsersRead}}, http.StatusForbidden},
		{"delete a wider role", "DELETE", base + "/roles/" + billing.ID.String(), nil, http.StatusForbidden},
		{"keep the wider roles and add a held one", "PATCH", target, map[string]any{"roleIds": []string{owner.ID.String(), billing.ID.String(), own.ID.String()}}, http.StatusOK},
		{"revoke a role within the own rights", "PATCH", target, map[string]any{"roleIds": []string{owner.ID.String(), billing.ID.String()}}, http.StatusOK},
		{"remove a held permission from a wider role", "PATCH", base + "/roles/" + billing.ID.String(), map[string]any{"permissions": []string{theauth.PermissionBillingAdmin}}, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := fx.do(t, tc.method, tc.path, fx.memberTok, tc.body)
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
		})
	}
	after, err := fx.store.PermissionsForUser(ctx, fx.ownerUser.ID, &fx.orgID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, after) {
		t.Errorf("target permissions changed from %v to %v", before, after)
	}

	resp, body := fx.do(t, "DELETE", base+"/roles/"+billing.ID.String(), fx.ownerTok, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("a holder deletes the role: status %d: %s", resp.StatusCode, body)
	}
}

func TestAdminAPICannotRemoveAMemberWhoHoldsMore(t *testing.T) {
	fx := newAdminFixture(t)
	delegate(t, fx)
	base := "/admin/v1/organizations/" + fx.orgID.String() + "/users/"

	resp, body := fx.do(t, "DELETE", base+fx.ownerUser.ID.String(), fx.memberTok, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remove a wider member: status %d, want 403: %s", resp.StatusCode, body)
	}
	if _, err := fx.store.OrganizationMemberRole(t.Context(), fx.orgID, fx.ownerUser.ID); err != nil {
		t.Fatalf("membership after a refused removal: %v", err)
	}

	resp, body = fx.do(t, "DELETE", base+fx.memberUser.ID.String(), fx.ownerTok, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("remove a narrower member: status %d: %s", resp.StatusCode, body)
	}
}

func TestAdminAPIOwnerRemovesMemberHoldingAppPermission(t *testing.T) {
	fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, func(c *theauth.Config) {
		c.RBAC.Permissions = []theauth.Permission{{Name: "docs:write"}}
	})
	if err := fx.store.UpsertOrganizationMember(t.Context(), theauth.OrganizationMember{OrganizationID: fx.orgID, UserID: fx.ownerUser.ID, Role: theauth.OrgRoleOwner}); err != nil {
		t.Fatalf("make owner an org owner: %v", err)
	}
	role, err := fx.auth.CreateRole(t.Context(), fx.orgID, "editor", "", []string{"docs:write"})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := fx.auth.GrantRole(t.Context(), fx.ownerUser.ID, fx.memberUser.ID, role.ID); err != nil {
		t.Fatalf("grant role: %v", err)
	}
	path := "/admin/v1/organizations/" + fx.orgID.String() + "/users/" + fx.memberUser.ID.String()
	resp, body := fx.do(t, "DELETE", path, fx.ownerTok, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("owner removes member: status %d, want 204: %s", resp.StatusCode, body)
	}
}

func TestAdminAPIForcedResetFollowsTheCeiling(t *testing.T) {
	fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, func(c *theauth.Config) { c.AccountState = true })
	delegate(t, fx)
	base := "/admin/v1/organizations/" + fx.orgID.String() + "/users/"
	body := map[string]any{"mustChangePassword": true}

	resp, out := fx.do(t, "PATCH", base+fx.ownerUser.ID.String(), fx.memberTok, body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("delegate forces a reset on a wider user: status %d, want 403: %s", resp.StatusCode, out)
	}
	resp, out = fx.do(t, "PATCH", base+fx.memberUser.ID.String(), fx.ownerTok, body)
	if resp.StatusCode >= 300 {
		t.Fatalf("owner forces a reset on a narrower user: status %d: %s", resp.StatusCode, out)
	}
}

func TestAdminAPISuperAdminSessionNeedsSuperAdmin(t *testing.T) {
	fx := newAdminFixture(t)
	delegate(t, fx)
	ctx := t.Context()
	killer, err := fx.auth.CreateRole(ctx, fx.orgID, "session-killer", "", []string{theauth.PermissionSessionsRevoke, theauth.PermissionUsersRead})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := fx.auth.GrantRole(ctx, fx.ownerUser.ID, fx.memberUser.ID, killer.ID); err != nil {
		t.Fatalf("grant role: %v", err)
	}
	sup, err := fx.store.RoleByOrgAndName(ctx, nil, theauth.SystemRoleSuperAdmin)
	if err != nil {
		sup2, ierr := fx.store.InsertRole(ctx, theauth.Role{ID: internalulid.New(), Name: theauth.SystemRoleSuperAdmin})
		if ierr != nil {
			t.Fatalf("insert super_admin role: %v", ierr)
		}
		sup = &sup2
	}
	if err := fx.store.GrantUserRole(ctx, theauth.UserRole{UserID: fx.ownerUser.ID, RoleID: sup.ID}); err != nil {
		t.Fatalf("grant super_admin: %v", err)
	}
	sessions, err := fx.store.ListUserSessions(ctx, fx.ownerUser.ID)
	if err != nil || len(sessions) == 0 {
		t.Fatalf("owner sessions: %v %d", err, len(sessions))
	}
	resp, out := fx.do(t, "DELETE", "/admin/v1/organizations/"+fx.orgID.String()+"/sessions/"+sessions[0].ID.String(), fx.memberTok, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("revoke a super_admin session as a delegate: status %d, want 403: %s", resp.StatusCode, out)
	}
}

func TestAdminAPICannotRemoveOrRoleChangeASuperAdmin(t *testing.T) {
	fx := newAdminFixture(t)
	delegate(t, fx)
	ctx := t.Context()
	sup, err := fx.store.RoleByOrgAndName(ctx, nil, theauth.SystemRoleSuperAdmin)
	if err != nil {
		s2, ierr := fx.store.InsertRole(ctx, theauth.Role{ID: internalulid.New(), Name: theauth.SystemRoleSuperAdmin})
		if ierr != nil {
			t.Fatalf("insert super_admin role: %v", ierr)
		}
		sup = &s2
	}
	target, err := fx.store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: "root@example.test"})
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := fx.store.UpsertOrganizationMember(ctx, theauth.OrganizationMember{OrganizationID: fx.orgID, UserID: target.ID, Role: theauth.OrgRoleMember}); err != nil {
		t.Fatalf("add member: %v", err)
	}
	if err := fx.store.GrantUserRole(ctx, theauth.UserRole{UserID: target.ID, RoleID: sup.ID}); err != nil {
		t.Fatalf("grant super_admin: %v", err)
	}
	base := "/admin/v1/organizations/" + fx.orgID.String() + "/users/" + target.ID.String()
	if resp, out := fx.do(t, "DELETE", base, fx.memberTok, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remove a super_admin as a delegate: status %d, want 403: %s", resp.StatusCode, out)
	}
	if resp, out := fx.do(t, "PATCH", base, fx.memberTok, map[string]any{"roleIds": []string{}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("change a super_admin's roles as a delegate: status %d, want 403: %s", resp.StatusCode, out)
	}
	if _, err := fx.store.OrganizationMemberRole(ctx, fx.orgID, target.ID); err != nil {
		t.Fatalf("membership after refusals: %v", err)
	}
}
