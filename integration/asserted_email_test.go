package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	internalulid "github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

// newAssertedFixture is an organization with SCIM, a SAML connection and SSO domains.
func newAssertedFixture(t *testing.T, wrap func(*memory.Store) theauth.Storage, mutate ...func(*theauth.Config)) (ssoFixture, string) {
	t.Helper()
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dns := &fakeTXT{}
	mutate = append([]func(*theauth.Config){func(c *theauth.Config) {
		c.SCIM = &theauth.SCIMConfig{}
		c.SAML = &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
		c.SSODomains = &theauth.SSODomainsConfig{Resolver: dns, DiscoveryRateLimitPerIP: 100000}
	}}, mutate...)
	fx := newAdminFixtureWithStorage(t, wrap, mutate...)
	token, _, err := fx.auth.CreateSCIMToken(t.Context(), fx.orgID, "idp")
	if err != nil {
		t.Fatal(err)
	}
	return ssoFixture{adminFixture: fx, dns: dns, conn: ssoConnection(t, fx.auth, fx.orgID)}, token
}

func wantVerified(t *testing.T, store *memory.Store, email string, want bool) {
	t.Helper()
	u, err := store.UserByEmail(context.Background(), email)
	if err != nil {
		t.Fatalf("%s: %v", email, err)
	}
	if got := u.EmailVerifiedAt != nil; got != want {
		t.Errorf("%s verified = %v, want %v", email, got, want)
	}
}

func TestAssertedEmailsNeedAProvenDomain(t *testing.T) {
	for _, trust := range []bool{false, true} {
		fx, token := newAssertedFixture(t, fullStore, func(c *theauth.Config) { c.TrustAssertedEmails = trust })
		other := fx.otherConnection(t)
		fx.verified(t, fx.conn.ID, "samltest.local")
		fx.verified(t, other.ID, "theirs.example")
		create := func(email string) {
			t.Helper()
			if got := scimDo(t, fx.adminFixture, token, http.MethodPost, "/scim/v2/Users", `{"userName":"`+email+`"}`); got != http.StatusCreated {
				t.Fatalf("create %s: status %d", email, got)
			}
		}
		create("a@samltest.local")
		create("b@unproven.example")
		create("c@theirs.example")
		wantVerified(t, fx.store, "a@samltest.local", true)
		wantVerified(t, fx.store, "b@unproven.example", trust)
		wantVerified(t, fx.store, "c@theirs.example", trust)

		for _, email := range []string{"d@samltest.local", "e@unproven.example"} {
			if status, body := fx.acs(t, fx.conn, email); status >= http.StatusBadRequest {
				t.Fatalf("saml %s: status %d: %s", email, status, body)
			}
		}
		wantVerified(t, fx.store, "d@samltest.local", true)
		wantVerified(t, fx.store, "e@unproven.example", trust)
	}
}

func TestSCIMEmailChangeDoesNotCarryVerification(t *testing.T) {
	rename := func(email string) string {
		return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"` + email + `"}]}`
	}
	fx, token := newAssertedFixture(t, fullStore)
	fx.verified(t, fx.conn.ID, "samltest.local")
	now := time.Now()
	user, err := fx.store.CreateUser(t.Context(), theauth.User{ID: internalulid.New(), Email: "staff@samltest.local", EmailVerifiedAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.auth.AddOrganizationMember(t.Context(), fx.orgID, user.ID, theauth.OrgRoleMember); err != nil {
		t.Fatal(err)
	}
	path := "/scim/v2/Users/" + user.ID.String()
	for _, step := range []struct {
		email    string
		verified bool
	}{{"staff2@samltest.local", true}, {"someone@unproven.example", false}} {
		if got := scimDo(t, fx.adminFixture, token, http.MethodPatch, path, rename(step.email)); got != http.StatusOK {
			t.Fatalf("rename to %s: status %d", step.email, got)
		}
		wantVerified(t, fx.store, step.email, step.verified)
	}
	// From an address the organization has not proven, it cannot move the account again.
	if got := scimDo(t, fx.adminFixture, token, http.MethodPatch, path, rename("back@samltest.local")); got != http.StatusForbidden {
		t.Errorf("rename from an unproven address: status %d, want 403", got)
	}

	// A store that cannot hold domain proofs refuses the move.
	var store *memory.Store
	plain := newAdminFixtureWithStorage(t, func(s *memory.Store) theauth.Storage { store = s; return plainStorage{s} }, func(c *theauth.Config) { c.SCIM = &theauth.SCIMConfig{} })
	plainToken, _, err := plain.auth.CreateSCIMToken(t.Context(), plain.orgID, "idp")
	if err != nil {
		t.Fatal(err)
	}
	held, err := store.CreateUser(t.Context(), theauth.User{ID: internalulid.New(), Email: "held@samltest.local", EmailVerifiedAt: &now})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertOrganizationMember(t.Context(), theauth.OrganizationMember{OrganizationID: plain.orgID, UserID: held.ID, Role: theauth.OrgRoleMember}); err != nil {
		t.Fatal(err)
	}
	if got := scimDo(t, plain, plainToken, http.MethodPatch, "/scim/v2/Users/"+held.ID.String(), rename("moved@unproven.example")); got != http.StatusForbidden {
		t.Errorf("plain store: status %d, want 403", got)
	}
	if u, err := store.UserByID(t.Context(), held.ID); err != nil || u.Email != "held@samltest.local" {
		t.Errorf("plain store user: %+v, %v", u, err)
	}
}

func TestSocialSignInDoesNotLinkIntoAnUnverifiedOrganizationAccount(t *testing.T) {
	cases := []struct {
		name                  string
		scim, trust, verified bool
		linked                bool
	}{
		{"unverified account with SCIM", true, false, false, false},
		{"verified account with SCIM", true, false, true, true},
		{"opted out", true, true, false, true},
		{"neither SAML nor SCIM", false, false, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const email = "p@corp.example"
			prov := &hardenProvider{user: theauth.ProviderUser{ID: "sub-1", Email: email, EmailVerified: true}}
			store := memory.New()
			cfg := theauth.Config{
				Storage: store, BaseURL: "http://localhost", EncryptionKey: make([]byte, 32),
				Providers: []theauth.Provider{prov}, TrustAssertedEmails: tc.trust,
				RateLimitPerIP: 1000, RateLimitPerEmail: 1000, Organizations: &theauth.OrganizationsConfig{},
			}
			if tc.scim {
				cfg.SCIM = &theauth.SCIMConfig{}
			}
			a, err := theauth.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.Close)
			r := chi.NewRouter()
			a.Mount(r)
			srv := httptest.NewServer(r)
			t.Cleanup(srv.Close)
			u := theauth.User{ID: internalulid.New(), Email: email}
			if tc.verified {
				now := time.Now()
				u.EmailVerifiedAt = &now
			}
			if _, err := store.CreateUser(t.Context(), u); err != nil {
				t.Fatal(err)
			}
			state, _, cookie := startFlow(t, srv, "")
			resp := callback(t, srv, state, cookie)
			_, err = store.OAuthAccountByProviderUserID(t.Context(), "hard", "sub-1")
			if linked := err == nil; linked != tc.linked {
				t.Errorf("linked = %v (status %d), want %v", linked, resp.StatusCode, tc.linked)
			}
		})
	}
}
