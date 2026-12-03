package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// foreignTenant is a second organization with one role and one signed in member.
func foreignTenant(t *testing.T, fx adminFixture) (theauth.Organization, theauth.Role, theauth.User, theauth.Session) {
	t.Helper()
	ctx := t.Context()
	user, err := fx.store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: "victim@other.test"})
	if err != nil {
		t.Fatal(err)
	}
	org, err := fx.auth.CreateOrganization(ctx, "Other", "other", user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.auth.SeedOrganizationRoles(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	roles, err := fx.store.RolesByOrganization(ctx, &org.ID)
	if err != nil || len(roles) == 0 {
		t.Fatalf("roles: %v", err)
	}
	_, sess, err := testutil.IssueSessionForTest(fx.auth, ctx, user, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return org, roles[0], user, sess
}

func TestAdminRoutesStayInsideTheOrganization(t *testing.T) {
	fx := newAdminFixture(t)
	_, role, victim, sess := foreignTenant(t, fx)
	base := "/admin/v1/organizations/" + fx.orgID.String()
	tests := []struct {
		name, method, path string
		body               any
		want               int
	}{
		{"invite with a foreign role", "POST", base + "/users", map[string]any{"email": "new@example.test", "roleId": role.ID.String()}, http.StatusNotFound},
		{"attach a foreign account", "POST", base + "/users", map[string]any{"email": victim.Email}, http.StatusForbidden},
		{"update a foreign role", "PATCH", base + "/roles/" + role.ID.String(), map[string]any{"name": "renamed"}, http.StatusNotFound},
		{"delete a foreign role", "DELETE", base + "/roles/" + role.ID.String(), nil, http.StatusNotFound},
		{"list a foreign user's sessions", "GET", base + "/sessions?user_id=" + victim.ID.String(), nil, http.StatusNotFound},
		{"revoke a foreign session", "DELETE", base + "/sessions/" + sess.ID.String(), nil, http.StatusNotFound},
		{"re-invite a member", "POST", base + "/users", map[string]any{"email": fx.memberUser.Email}, http.StatusCreated},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := fx.do(t, tc.method, tc.path, fx.ownerTok, tc.body)
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
		})
	}
	ctx := t.Context()
	if _, err := fx.store.OrganizationMemberRole(ctx, fx.orgID, victim.ID); err == nil {
		t.Error("foreign account was attached")
	}
	if _, err := fx.store.UserByEmail(ctx, "new@example.test"); err == nil {
		t.Error("user was created by a refused invite")
	}
	if got, err := fx.store.RoleByID(ctx, role.ID); err != nil || got.Name != role.Name {
		t.Errorf("foreign role changed: %v", err)
	}
}

func TestMemberRouteNeedsApprovalToAttachAnAccount(t *testing.T) {
	var asked []theauth.MemberAttachRequest
	approve := func(_ context.Context, req theauth.MemberAttachRequest) (bool, error) {
		asked = append(asked, req)
		return true, nil
	}
	tests := []struct {
		name string
		hook func(context.Context, theauth.MemberAttachRequest) (bool, error)
		want int
	}{
		{name: "no hook", want: http.StatusForbidden},
		{name: "approved", hook: approve, want: http.StatusNoContent},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := memory.New()
			a, err := theauth.New(theauth.Config{
				Storage: store, BaseURL: "http://localhost", SessionTTL: time.Hour, MagicLinkTTL: time.Minute,
				Organizations: &theauth.OrganizationsConfig{AuthorizeMemberAttach: tc.hook},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.Close)
			mux := chi.NewRouter()
			a.Mount(mux)
			srv := httptest.NewServer(mux)
			t.Cleanup(srv.Close)
			testutil.SetBaseURLForTest(a, srv.URL)
			mk := func(email string) theauth.User {
				u, err := store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: email})
				if err != nil {
					t.Fatal(err)
				}
				return u
			}
			owner, victim := mk("owner@example.test"), mk("victim@example.test")
			org, err := a.CreateOrganization(ctx, "Acme", "acme", owner.ID)
			if err != nil {
				t.Fatal(err)
			}
			tok, _, err := testutil.IssueSessionForTest(a, ctx, owner, "ua", "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			fx := adminFixture{server: srv, cookieName: "theauth_session"}
			path := "/auth/orgs/" + org.ID.String() + "/members"
			resp, body := fx.do(t, "POST", path, tok, map[string]any{"userId": victim.ID.String(), "role": "member"})
			if resp.StatusCode != tc.want {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.want, body)
			}
			_, err = store.OrganizationMemberRole(ctx, org.ID, victim.ID)
			if (err == nil) != (tc.want == http.StatusNoContent) {
				t.Fatalf("membership after %d: %v", resp.StatusCode, err)
			}
			if err == nil {
				// Changing an existing member's role needs no approval.
				before := len(asked)
				resp, body = fx.do(t, "POST", path, tok, map[string]any{"userId": victim.ID.String(), "role": "admin"})
				if resp.StatusCode != http.StatusNoContent || len(asked) != before {
					t.Fatalf("role change: status %d, asked %d: %s", resp.StatusCode, len(asked)-before, body)
				}
				// An admin can neither become owner nor demote one.
				adminTok, _, err := testutil.IssueSessionForTest(a, ctx, victim, "ua", "127.0.0.1")
				if err != nil {
					t.Fatal(err)
				}
				for _, change := range []map[string]any{
					{"userId": victim.ID.String(), "role": "owner"},
					{"userId": owner.ID.String(), "role": "member"},
				} {
					resp, body = fx.do(t, "POST", path, adminTok, change)
					if resp.StatusCode != http.StatusForbidden {
						t.Fatalf("admin owner change %v: status %d: %s", change, resp.StatusCode, body)
					}
				}
				resp, body = fx.do(t, "POST", path, tok, map[string]any{"userId": victim.ID.String(), "role": "owner"})
				if resp.StatusCode != http.StatusNoContent {
					t.Fatalf("owner grants owner: status %d: %s", resp.StatusCode, body)
				}
			}
		})
	}
	if len(asked) != 1 {
		t.Fatalf("hook calls = %d, want 1", len(asked))
	}
}
