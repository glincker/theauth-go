package integration

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

// plainStorage hides every optional capability, so the fallback paths run.
type plainStorage struct{ theauth.Storage }

func TestEnterpriseChildRoutesStayInsideTheOrganization(t *testing.T) {
	stores := map[string]func(*memory.Store) theauth.Storage{
		"scoped store": func(s *memory.Store) theauth.Storage { return s },
		"plain store":  func(s *memory.Store) theauth.Storage { return plainStorage{s} },
	}
	for name, wrap := range stores {
		t.Run(name, func(t *testing.T) { testEnterpriseChildRoutes(t, wrap) })
	}
}

func testEnterpriseChildRoutes(t *testing.T, wrap func(*memory.Store) theauth.Storage) {
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	fx := newAdminFixtureWithStorage(t, wrap, func(c *theauth.Config) {
		c.SAML = &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
		c.SCIM = &theauth.SCIMConfig{}
	})
	ctx := t.Context()
	newOwner := func(email, slug string) (theauth.Organization, string) {
		u, err := fx.store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: email})
		if err != nil {
			t.Fatal(err)
		}
		org, err := fx.auth.CreateOrganization(ctx, slug, slug, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		tok, _, err := testutil.IssueSessionForTest(fx.auth, ctx, u, "ua", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		return org, tok
	}
	own, ownTok := newOwner("a@one.test", "one")
	other, _ := newOwner("b@two.test", "two")
	ownConn, otherConn := ssoConnection(t, fx.auth, own.ID), ssoConnection(t, fx.auth, other.ID)
	_, ownSCIM, err := fx.auth.CreateSCIMToken(ctx, own.ID, "own")
	if err != nil {
		t.Fatal(err)
	}
	_, otherSCIM, err := fx.auth.CreateSCIMToken(ctx, other.ID, "other")
	if err != nil {
		t.Fatal(err)
	}
	update := map[string]any{
		"idpEntityId": "https://changed.example.test", "idpSsoUrl": "https://changed.example.test/sso",
		"idpX509Cert": samltest.IdPCertPEM(), "spEntityId": otherConn.SPEntityID, "spAcsUrl": otherConn.SPACSURL,
	}
	base := "/auth/orgs/" + own.ID.String()
	check := func(method, path string, body any, want int) {
		t.Helper()
		resp, out := fx.do(t, method, path, ownTok, body)
		if resp.StatusCode != want {
			t.Errorf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, want, out)
		}
	}

	check(http.MethodGet, base+"/saml/connections/"+otherConn.ID.String(), nil, http.StatusNotFound)
	check(http.MethodPut, base+"/saml/connections/"+otherConn.ID.String(), update, http.StatusNotFound)
	if got, err := fx.auth.SAMLConnectionByID(ctx, otherConn.ID); err != nil {
		t.Errorf("foreign connection lost: %v", err)
	} else if got.OrganizationID != other.ID || got.IdPEntityID != otherConn.IdPEntityID {
		t.Error("foreign connection was changed")
	}
	check(http.MethodDelete, base+"/saml/connections/"+otherConn.ID.String(), nil, http.StatusNotFound)
	if _, err := fx.auth.SAMLConnectionByID(ctx, otherConn.ID); err != nil {
		t.Errorf("foreign connection was deleted: %v", err)
	}
	check(http.MethodDelete, base+"/scim/tokens/"+otherSCIM.ID.String(), nil, http.StatusNotFound)
	if list, err := fx.auth.ListSCIMTokens(ctx, other.ID); err != nil || len(list) != 1 || list[0].RevokedAt != nil {
		t.Errorf("foreign SCIM token was revoked: %v", err)
	}

	check(http.MethodPut, base+"/saml/connections/"+ownConn.ID.String(), update, http.StatusOK)
	check(http.MethodDelete, base+"/saml/connections/"+ownConn.ID.String(), nil, http.StatusNoContent)
	check(http.MethodDelete, base+"/scim/tokens/"+ownSCIM.ID.String(), nil, http.StatusNoContent)
	if list, err := fx.auth.ListSCIMTokens(ctx, own.ID); err != nil || len(list) != 1 || list[0].RevokedAt == nil {
		t.Errorf("own SCIM token not revoked: %v", err)
	}
}

func TestAdminDelegationNeedsAnAgentOfTheOrganization(t *testing.T) {
	fx := newAgentAdminFixture(t)
	other, err := fx.auth.CreateOrganization(t.Context(), "Other", "other", fx.ownerUser.ID)
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := fx.auth.CreateAgent(t.Context(), theauth.CreateAgentInput{
		Owner: theauth.AgentOwner{OrganizationID: &other.ID}, Name: "outside-bot", Scope: []string{"read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, body := fx.do(t, http.MethodPost, "/admin/v1/organizations/"+fx.orgID.String()+"/delegations", fx.ownerTok, map[string]any{
		"userId": fx.memberUser.ID.String(), "agentId": agent.ID.String(), "scope": []string{"read"},
		"resource": "https://mcp.example.com", "maxDurationSeconds": 3600,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d, want 404: %s", resp.StatusCode, body)
	}
}

func TestSCIMGroupMembersMustBelongToTheOrganization(t *testing.T) {
	fx := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { return s }, func(c *theauth.Config) {
		c.SCIM = &theauth.SCIMConfig{}
	})
	ctx := t.Context()
	token, _, err := fx.auth.CreateSCIMToken(ctx, fx.orgID, "idp")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := fx.store.CreateUser(ctx, theauth.User{ID: internalulid.New(), Email: "outsider@other.test"})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path string, body any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequest(method, fx.server.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	refs := func(ids ...theauth.ULID) []map[string]any {
		out := []map[string]any{}
		for _, id := range ids {
			out = append(out, map[string]any{"value": id.String()})
		}
		return out
	}
	group := func(name, external string, members []map[string]any) map[string]any {
		return map[string]any{"displayName": name, "externalId": external, "members": members}
	}

	code, out := send(http.MethodPost, "/scim/v2/Groups", group("Eng", "eng", refs(fx.memberUser.ID)))
	if code != http.StatusCreated {
		t.Fatalf("create with a member: %d: %s", code, out)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &created); err != nil {
		t.Fatal(err)
	}
	patch := func(op string) map[string]any {
		return map[string]any{"Operations": []map[string]any{{"op": op, "path": "members", "value": refs(outsider.ID)}}}
	}
	for name, req := range map[string]struct {
		method, path string
		body         any
	}{
		"create":        {http.MethodPost, "/scim/v2/Groups", group("Ops", "ops", refs(outsider.ID))},
		"create again":  {http.MethodPost, "/scim/v2/Groups", group("Eng", "eng", refs(outsider.ID))},
		"patch add":     {http.MethodPatch, "/scim/v2/Groups/" + created.ID, patch("add")},
		"patch replace": {http.MethodPatch, "/scim/v2/Groups/" + created.ID, patch("replace")},
	} {
		if code, out := send(req.method, req.path, req.body); code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400: %s", name, code, out)
		}
	}
	groups, _, err := fx.store.ListGroupsByOrganization(ctx, fx.orgID, 0, 10, theauth.SCIMGroupFilter{})
	if err != nil || len(groups) != 1 {
		t.Fatalf("groups = %d, %v", len(groups), err)
	}
	if members, err := fx.store.GroupMembers(ctx, groups[0].ID); err != nil || len(members) != 1 || members[0] != fx.memberUser.ID {
		t.Errorf("group members = %v, %v", members, err)
	}
}
