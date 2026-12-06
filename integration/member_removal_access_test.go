package integration

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// guardedStatus calls a route protected by RequirePermission alone.
func guardedStatus(t *testing.T, fx adminFixture, token string, perms ...string) int {
	t.Helper()
	h := fx.auth.RequirePermission(perms...)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodGet, "/guarded", nil)
	req.AddCookie(&http.Cookie{Name: fx.cookieName, Value: token})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestRemovingAMemberEndsTheirAccess(t *testing.T) {
	paths := map[string]func(t *testing.T, fx adminFixture, scimToken string){
		"root API": func(t *testing.T, fx adminFixture, _ string) {
			if err := fx.auth.RemoveOrganizationMember(t.Context(), fx.orgID, fx.memberUser.ID); err != nil {
				t.Fatal(err)
			}
		},
		"organization route": func(t *testing.T, fx adminFixture, _ string) {
			resp, body := fx.do(t, http.MethodDelete, "/auth/orgs/"+fx.orgID.String()+"/members/"+fx.memberUser.ID.String(), fx.ownerTok, nil)
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("remove: status %d: %s", resp.StatusCode, body)
			}
		},
		"admin route": func(t *testing.T, fx adminFixture, _ string) {
			resp, body := fx.do(t, http.MethodDelete, "/admin/v1/organizations/"+fx.orgID.String()+"/users/"+fx.memberUser.ID.String(), fx.ownerTok, nil)
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("remove: status %d: %s", resp.StatusCode, body)
			}
		},
		"SCIM delete": func(t *testing.T, fx adminFixture, scimToken string) {
			// A second organization keeps the account enabled, so only this one is affected.
			if _, err := fx.auth.CreateOrganization(t.Context(), "Elsewhere", "elsewhere", fx.memberUser.ID); err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodDelete, fx.server.URL+"/scim/v2/Users/"+fx.memberUser.ID.String(), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+scimToken)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("deprovision: status %d", resp.StatusCode)
			}
		},
	}
	for name, remove := range paths {
		t.Run(name, func(t *testing.T) {
			fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, func(c *theauth.Config) {
				c.SCIM = &theauth.SCIMConfig{}
			})
			ctx := t.Context()
			if err := fx.auth.AddOrganizationMember(ctx, fx.orgID, fx.ownerUser.ID, theauth.OrgRoleOwner); err != nil {
				t.Fatal(err)
			}
			scimToken, _, err := fx.auth.CreateSCIMToken(ctx, fx.orgID, "idp")
			if err != nil {
				t.Fatal(err)
			}
			// A second session that stays alive whatever the removal path revokes.
			_, spare, err := testutil.IssueSessionForTest(fx.auth, ctx, fx.memberUser, "ua", "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			if err := fx.store.SetSessionActiveOrganization(ctx, spare.ID, &fx.orgID); err != nil {
				t.Fatal(err)
			}
			if got := guardedStatus(t, fx, fx.memberTok, theauth.PermissionUsersRead); got != http.StatusNoContent {
				t.Fatalf("before removal: status %d", got)
			}

			remove(t, fx, scimToken)

			if perms, err := fx.store.PermissionsForUser(ctx, fx.memberUser.ID, &fx.orgID); err != nil || len(perms) != 0 {
				t.Errorf("permissions left behind: %v, %v", perms, err)
			}
			sessions, err := fx.store.ListUserSessions(ctx, fx.memberUser.ID)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range sessions {
				if s.ActiveOrganizationID != nil && *s.ActiveOrganizationID == fx.orgID {
					t.Error("a session still has the organization active")
				}
			}
		})
	}
}

// A membership deleted behind the service leaves grants and the active organization in place.
func TestPermissionChecksRequireMembership(t *testing.T) {
	stores := map[string]func(*memory.Store) theauth.Storage{
		"full store":  func(s *memory.Store) theauth.Storage { return s },
		"plain store": func(s *memory.Store) theauth.Storage { return plainStorage{s} },
	}
	for name, wrap := range stores {
		t.Run(name, func(t *testing.T) {
			fx := newAdminFixtureWithStorage(t, wrap)
			ctx := t.Context()
			if err := fx.store.DeleteOrganizationMember(ctx, fx.orgID, fx.memberUser.ID); err != nil {
				t.Fatal(err)
			}
			for _, perms := range [][]string{{theauth.PermissionUsersRead}, nil} {
				if got := guardedStatus(t, fx, fx.memberTok, perms...); got != http.StatusForbidden {
					t.Errorf("RequirePermission(%v): status %d, want 403", perms, got)
				}
			}
			resp, body := fx.do(t, http.MethodGet, "/admin/v1/organizations/"+fx.orgID.String()+"/users", fx.memberTok, nil)
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("admin API: status %d, want 403: %s", resp.StatusCode, body)
			}
			// super_admin needs no membership.
			super, err := fx.store.InsertRole(ctx, theauth.Role{ID: internalulid.New(), Name: theauth.SystemRoleSuperAdmin})
			if err != nil {
				t.Fatal(err)
			}
			if err := fx.store.GrantUserRole(ctx, theauth.UserRole{UserID: fx.memberUser.ID, RoleID: super.ID}); err != nil {
				t.Fatal(err)
			}
			if got := guardedStatus(t, fx, fx.memberTok, theauth.PermissionUsersRead); got != http.StatusNoContent {
				t.Errorf("super_admin: status %d", got)
			}
		})
	}
}
