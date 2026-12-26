package integration

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func newSCIMFixture(t *testing.T, mutate ...func(*theauth.Config)) (adminFixture, string) {
	t.Helper()
	mutate = append([]func(*theauth.Config){func(c *theauth.Config) { c.SCIM = &theauth.SCIMConfig{} }}, mutate...)
	fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, mutate...)
	token, _, err := fx.auth.CreateSCIMToken(t.Context(), fx.orgID, "idp")
	if err != nil {
		t.Fatal(err)
	}
	return fx, token
}

func scimDo(t *testing.T, fx adminFixture, token, method, path, body string) int {
	t.Helper()
	req, err := http.NewRequest(method, fx.server.URL+path, bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

const scimDeactivate = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`

func TestSCIMDeprovisionKeepsTheLastOwner(t *testing.T) {
	requests := map[string]struct{ method, body string }{
		"delete":          {http.MethodDelete, ""},
		"patch to active": {http.MethodPatch, scimDeactivate},
	}
	for name, req := range requests {
		t.Run(name, func(t *testing.T) {
			fx, token := newSCIMFixture(t)
			ctx := t.Context()
			if err := fx.auth.AddOrganizationMember(ctx, fx.orgID, fx.ownerUser.ID, theauth.OrgRoleOwner); err != nil {
				t.Fatal(err)
			}
			path := "/scim/v2/Users/" + fx.ownerUser.ID.String()
			if got := scimDo(t, fx, token, req.method, path, req.body); got != http.StatusConflict {
				t.Errorf("sole owner: status %d, want 409", got)
			}
			if role, err := fx.store.OrganizationMemberRole(ctx, fx.orgID, fx.ownerUser.ID); err != nil || role != theauth.OrgRoleOwner {
				t.Errorf("sole owner membership: %q, %v", role, err)
			}
			if perms, err := fx.store.PermissionsForUser(ctx, fx.ownerUser.ID, &fx.orgID); err != nil || len(perms) == 0 {
				t.Errorf("sole owner permissions: %v, %v", perms, err)
			}
			if sessions, err := fx.store.ListUserSessions(ctx, fx.ownerUser.ID); err != nil || len(sessions) == 0 {
				t.Errorf("sole owner sessions: %d, %v", len(sessions), err)
			}

			if err := fx.auth.AddOrganizationMember(ctx, fx.orgID, fx.memberUser.ID, theauth.OrgRoleOwner); err != nil {
				t.Fatal(err)
			}
			if got := scimDo(t, fx, token, req.method, path, req.body); got >= http.StatusBadRequest {
				t.Errorf("one of two owners: status %d", got)
			}
		})
	}
}

func TestSCIMDeprovisionLeavesNoGroupMembership(t *testing.T) {
	for _, elsewhere := range []bool{false, true} {
		fx, token := newSCIMFixture(t)
		ctx := t.Context()
		if elsewhere {
			if _, err := fx.auth.CreateOrganization(ctx, "Elsewhere", "elsewhere", fx.memberUser.ID); err != nil {
				t.Fatal(err)
			}
		}
		var groups []theauth.ULID
		// More groups than one storage page, and one without any member.
		for i := range 205 {
			g, err := fx.store.InsertGroup(ctx, theauth.Group{ID: internalulid.New(), OrganizationID: fx.orgID, DisplayName: "g" + internalulid.New().String()})
			if err != nil {
				t.Fatal(err)
			}
			groups = append(groups, g.ID)
			if i == 0 {
				continue
			}
			if err := fx.store.SetGroupMembers(ctx, g.ID, []theauth.ULID{fx.memberUser.ID, fx.ownerUser.ID}); err != nil {
				t.Fatal(err)
			}
		}
		if got := scimDo(t, fx, token, http.MethodDelete, "/scim/v2/Users/"+fx.memberUser.ID.String(), ""); got != http.StatusNoContent {
			t.Fatalf("deprovision: status %d", got)
		}
		left, kept := 0, 0
		for _, id := range groups[1:] {
			members, err := fx.store.GroupMembers(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(members, fx.memberUser.ID) {
				left++
			}
			if slices.Contains(members, fx.ownerUser.ID) {
				kept++
			}
		}
		if left != 0 || kept != len(groups)-1 {
			t.Errorf("elsewhere=%v: %d groups still list the user, %d keep the other member", elsewhere, left, kept)
		}
	}
}

func TestSCIMDeprovisionBlocksSignInWithoutAccountState(t *testing.T) {
	const password = "correct horse battery staple 42"
	fx, token := newSCIMFixture(t, func(c *theauth.Config) {
		c.TrustAssertedEmails = true
		c.EncryptionKey = bytes.Repeat([]byte{3}, 32)
		c.TOTP = &theauth.TOTPConfig{Issuer: "T"}
		c.TrustedDevices = &theauth.TrustedDevicesConfig{}
	})
	ctx := t.Context()
	user, _, err := testutil.SignupWithPasswordForTest(fx.auth, ctx, "leaver@example.test", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.auth.AddOrganizationMember(ctx, fx.orgID, user.ID, theauth.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	if err := fx.store.InsertTrustedDevice(ctx, theauth.TrustedDevice{
		ID: internalulid.New(), UserID: user.ID, TokenHash: []byte("device"), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	signin := func() error {
		_, _, err := testutil.SigninWithPasswordForTest(fx.auth, ctx, user.Email, password, "ua", "127.0.0.1")
		return err
	}
	if err := signin(); err != nil {
		t.Fatalf("before: %v", err)
	}
	if got := scimDo(t, fx, token, http.MethodDelete, "/scim/v2/Users/"+user.ID.String(), ""); got != http.StatusNoContent {
		t.Fatalf("deprovision: status %d", got)
	}
	var te *theauth.TheAuthError
	if err := signin(); !errors.As(err, &te) || te.Code != theauth.CodeAccountDisabled {
		t.Errorf("sign in after deprovision: %v, want %s", err, theauth.CodeAccountDisabled)
	}
	if _, _, err := testutil.IssueSessionForTest(fx.auth, ctx, *user, "ua", "127.0.0.1"); err == nil {
		t.Error("a session was issued after deprovision")
	}
	if devices, err := fx.auth.ListTrustedDevices(ctx, user.ID); err != nil || len(devices) != 0 {
		t.Errorf("trusted devices left: %d, %v", len(devices), err)
	}
	if err := fx.auth.EnableUser(ctx, user.ID); err != nil {
		t.Fatalf("EnableUser: %v", err)
	}
	if err := signin(); err != nil {
		t.Errorf("sign in after EnableUser: %v", err)
	}
}
