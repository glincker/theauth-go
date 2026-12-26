package integration

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/integration/internal/testutil"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

func TestIPv6ClientsShareOneBucket(t *testing.T) {
	a, _ := newTestAuth(t)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	refused := func(h http.Handler) (n int) {
		for i := 0; i < 100; i++ {
			r := httptest.NewRequest("POST", "/auth/x", nil)
			r.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%x]:1000", i+1)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code == http.StatusTooManyRequests {
				n++
			}
		}
		return n
	}
	if n := refused(a.RateLimitByIP(10)(ok)); n < 80 {
		t.Fatalf("RateLimitByIP refused %d", n)
	}
	adm := a.Admission(theauth.AdmissionOptions{Limits: theauth.AdmissionLimits{Mutation: theauth.AdmissionLimit{Max: 10}}})(ok)
	if n := refused(adm); n < 80 {
		t.Fatalf("Admission refused %d", n)
	}
}

func TestDeviceApproveActions(t *testing.T) {
	e := newTokenEnv(t, nil)
	e.addUser("admin", "read")
	for _, action := range []string{"lookup", "Deny", "reject"} {
		s := e.deviceStart("read")
		if st := e.deviceApprove("admin", s["user_code"].(string), action); st != http.StatusBadRequest {
			t.Fatalf("action %q: status %d", action, st)
		}
		if _, out := e.devicePoll(s["device_code"].(string)); out["access_token"] != nil {
			t.Fatalf("action %q issued a token", action)
		}
	}
	s := e.deviceStart("read")
	resp, _ := e.do("POST", "/auth/device/approve", map[string]any{"user_code": s["user_code"], "action": true}, e.cookies["admin"], "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("non string action: %d", resp.StatusCode)
	}
	if st := e.deviceApprove("admin", s["user_code"].(string), ""); st != http.StatusNoContent {
		t.Fatalf("empty action: %d", st)
	}
}

func linkSessionFixture(t *testing.T, allow bool) (sessFixture, string) {
	t.Helper()
	f := newSessFixture(t, func(c *theauth.Config) {
		c.SessionLinks = &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: &credSet{revoked: map[string]bool{}}}
		c.EncryptionKey = make([]byte, 32)
		c.TOTP = &theauth.TOTPConfig{Issuer: "T"}
		c.WebAuthn = &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "T", RPOrigins: []string{"http://localhost"}}
		c.APITokens = &theauth.APITokensConfig{Prefix: "tk", UserAbilities: func(context.Context, *theauth.User) ([]string, error) { return []string{"read"}, nil },
			Device: &theauth.DeviceConfig{DefaultAbilities: []string{"read"}}}
		c.AllowLinkSessionCredentialChanges = allow
	})
	tok, _, err := f.a.MintSessionLink(context.Background(), theauth.MintSessionLinkInput{UserID: f.user.ID, CredentialID: "c1", SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := f.do(t, "POST", "/auth/session-link/consume", "", map[string]string{"token": tok})
	return f, cookieValue(resp)
}

func TestLinkSessionAddsNoCredentials(t *testing.T) {
	routes := []struct {
		path string
		body any
	}{
		{"/auth/tokens", map[string]any{"name": "x", "abilities": []string{"read"}}},
		{"/auth/device/approve", map[string]any{"user_code": "BCDF-GHJK"}},
		{"/auth/device/requests/" + ulid.New().String() + "/approve", nil},
		{"/auth/totp/enroll/begin", nil},
		{"/auth/totp/recovery-codes", nil},
		{"/auth/webauthn/register/begin", nil},
	}
	f, sess := linkSessionFixture(t, false)
	for _, r := range routes {
		resp, body := f.do(t, "POST", r.path, sess, r.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d %s", r.path, resp.StatusCode, body)
		}
	}
	f, sess = linkSessionFixture(t, true)
	resp, body := f.do(t, "POST", "/auth/tokens", sess, routes[0].body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("opt out: %d %s", resp.StatusCode, body)
	}
}

func TestInviteAndImportNormalizeEmail(t *testing.T) {
	fx := newAdminFixture(t)
	path := "/admin/v1/organizations/" + fx.orgID.String() + "/users"
	if resp, b := fx.do(t, "POST", path, fx.ownerTok, map[string]string{"email": " Boss@Corp.test "}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite: %d %s", resp.StatusCode, b)
	}
	tok, err := testutil.RequestMagicLinkForTest(fx.auth, context.Background(), "boss@corp.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = testutil.ConsumeMagicLinkForTest(fx.auth, context.Background(), tok); err != nil {
		t.Fatalf("owner's magic link: %v", err)
	}
	if resp, b := fx.do(t, "POST", path, fx.ownerTok, map[string]string{"email": "not an address"}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("junk invite: %d %s", resp.StatusCode, b)
	}
	a, st := newTestAuth(t)
	if _, err := a.ImportUser(context.Background(), theauth.ImportedUser{Email: "Person@Corp.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UserByEmail(context.Background(), "person@corp.test"); err != nil {
		t.Fatal("import kept the raw address:", err)
	}
	if _, err := a.ImportUser(context.Background(), theauth.ImportedUser{Email: "a b@c"}); err == nil {
		t.Fatal("invalid address imported")
	}
}

func TestProviderWithoutEmail(t *testing.T) {
	prov := &hardenProvider{user: theauth.ProviderUser{ID: "u1"}}
	srv, store := newHardenServer(t, prov, nil)
	st, _, ck := startFlow(t, srv, "")
	if resp := callback(t, srv, st, ck); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if _, err := store.UserByEmail(context.Background(), ""); err == nil {
		t.Fatal("a user with an empty email was stored")
	}
}

type tenantProv struct{ *hardenProvider }

func (tenantProv) Name() string { return "tenant-b" }

type countingResolver struct {
	p            theauth.Provider
	calls, limit int
}

// Resolve answers limit times, then reports the name unknown. Zero means always.
func (r *countingResolver) Resolve(context.Context, string) (theauth.Provider, bool, error) {
	r.calls++
	if r.limit > 0 && r.calls > r.limit {
		return nil, false, nil
	}
	return r.p, true, nil
}

func trustAll(context.Context, string, string) (bool, error) { return true, nil }

type emailTrust = func(context.Context, string, string) (bool, error)

func resolverLogin(t *testing.T, store *memory.Store, email string, trust emailTrust, mut ...func(*theauth.Config, *countingResolver)) (*theauth.Session, int) {
	t.Helper()
	prov := &hardenProvider{user: theauth.ProviderUser{ID: "sub-" + email, Email: email, EmailVerified: true}}
	res := &countingResolver{p: tenantProv{prov}}
	cfg := theauth.Config{Storage: store, BaseURL: "http://localhost", EncryptionKey: make([]byte, 32),
		ProviderResolver: res, ProviderResolverEmailTrust: trust}
	for _, m := range mut {
		m(&cfg, res)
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
	testutil.SetBaseURLForTest(a, srv.URL)
	resp, err := noFollow.Get(srv.URL + "/auth/providers/tenant-b/start")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(resp.Header.Get("Location"))
	req, _ := http.NewRequest("GET", srv.URL+"/auth/providers/tenant-b/callback?code=c&state="+url.QueryEscape(u.Query().Get("state")), nil)
	for _, c := range resp.Cookies() {
		req.AddCookie(c)
	}
	resp, err = noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := testutil.ValidateSessionForTest(a, context.Background(), cookieValue(resp))
	return s, resp.StatusCode
}

func TestResolverProviderDoesNotLinkByEmail(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	now := time.Now()
	ceo, err := store.CreateUser(ctx, theauth.User{ID: ulid.New(), Email: "ceo@tenant-a.test", EmailVerifiedAt: &now, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if s, code := resolverLogin(t, store, "ceo@tenant-a.test", nil); s != nil || code != http.StatusBadRequest {
		t.Fatalf("default: status %d session %v", code, s != nil)
	}
	if s, _ := resolverLogin(t, store, "new@tenant-a.test", nil); s == nil {
		t.Fatal("new account sign-in refused")
	}
	if u, err := store.UserByEmail(ctx, "new@tenant-a.test"); err != nil || u.EmailVerifiedAt != nil {
		t.Fatal("new account from a resolver provider must stay unverified", err)
	}
	if s, code := resolverLogin(t, store, "ceo@tenant-a.test", trustAll); s == nil || s.UserID != ceo.ID {
		t.Fatalf("opt in: status %d", code)
	}
}

func verifiedUser(t *testing.T, email string) (*memory.Store, theauth.User) {
	t.Helper()
	store := memory.New()
	now := time.Now()
	u, err := store.CreateUser(context.Background(), theauth.User{ID: ulid.New(), Email: email, EmailVerifiedAt: &now, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	return store, u
}

func TestResolverProviderStaysUntrustedForTheWholeCallback(t *testing.T) {
	for limit := 1; limit <= 4; limit++ {
		store, u := verifiedUser(t, "ceo@tenant-a.test")
		s, _ := resolverLogin(t, store, "ceo@tenant-a.test", nil, func(_ *theauth.Config, r *countingResolver) { r.limit = limit })
		if s != nil && s.UserID == u.ID {
			t.Fatalf("limit %d: linked by email", limit)
		}
	}
}

func TestResolverEmailTrustIsPerProviderAndAddress(t *testing.T) {
	store, u := verifiedUser(t, "ceo@tenant-a.test")
	var seen []string
	s, _ := resolverLogin(t, store, "ceo@tenant-a.test", func(_ context.Context, provider, email string) (bool, error) {
		seen = append(seen, provider+" "+email)
		return true, nil
	})
	if s == nil || s.UserID != u.ID || len(seen) == 0 || seen[0] != "tenant-b ceo@tenant-a.test" {
		t.Fatal("trusted link", s != nil, seen)
	}
	store, _ = verifiedUser(t, "ceo@tenant-a.test")
	if s, _ := resolverLogin(t, store, "ceo@tenant-a.test", func(context.Context, string, string) (bool, error) {
		return true, errors.New("lookup failed")
	}); s != nil {
		t.Fatal("a failed decision must refuse the sign-in")
	}
}

func TestResolverEmailAndSignupPolicy(t *testing.T) {
	policy := func(c *theauth.Config, _ *countingResolver) {
		c.OAuth = &theauth.OAuthConfig{Signup: theauth.OAuthSignupAllowedDomains, AllowedEmailDomains: []string{"corp.test"}}
	}
	invite := func(c *theauth.Config, _ *countingResolver) {
		c.OAuth = &theauth.OAuthConfig{Signup: theauth.OAuthSignupInvite, InviteCheck: func(context.Context, string) (bool, error) { return true, nil }}
	}
	for name, mut := range map[string]func(*theauth.Config, *countingResolver){"domains": policy, "invite": invite} {
		if s, _ := resolverLogin(t, memory.New(), "a@corp.test", nil, mut); s != nil {
			t.Errorf("%s: untrusted email passed the policy", name)
		}
		store := memory.New()
		if s, _ := resolverLogin(t, store, "a@corp.test", trustAll, mut); s == nil {
			t.Errorf("%s: trusted email refused", name)
		} else if u, err := store.UserByEmail(context.Background(), "a@corp.test"); err != nil || u.EmailVerifiedAt == nil {
			t.Errorf("%s: trusted address not verified: %v", name, err)
		}
	}
}

func linkOAuthFixture(t *testing.T, allow bool) (*caFixture, theauth.User, *http.Cookie) {
	t.Helper()
	f := newCAFixture(t, func(c *theauth.Config) {
		c.SessionLinks = &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: &credSet{revoked: map[string]bool{}}}
		c.AuthorizationServer.DeviceAuthorization = &theauth.DeviceAuthorizationConfig{}
		c.AgentIdentity = &theauth.AgentConfig{}
		c.AccountUX = true
		c.AllowLinkSessionCredentialChanges = allow
	})
	u, _ := f.user("link@example.test")
	link, _, err := f.a.MintSessionLink(context.Background(), theauth.MintSessionLinkInput{UserID: u.ID, CredentialID: "c1", SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.a.ConsumeSessionLink(context.Background(), link, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return f, u, &http.Cookie{Name: "theauth_session", Value: tok}
}

func TestLinkSessionCannotGrantOAuthAccess(t *testing.T) {
	for _, allow := range []bool{false, true} {
		f, _, ck := linkOAuthFixture(t, allow)
		c := f.client("app")
		sum := sha256.Sum256([]byte(strings.Repeat("v", 50)))
		q := url.Values{"response_type": {"code"}, "client_id": {c.ClientID}, "redirect_uri": {caRedirect}, "scope": {"files.read"},
			"resource": {caResource}, "state": {"s"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
		req, _ := http.NewRequest("GET", f.srv.URL+"/oauth/authorize?"+q.Encode(), nil)
		req.AddCookie(ck)
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		if got := loc.Query().Get("code") != ""; got != allow {
			t.Errorf("allow=%v: code issued=%v location=%s", allow, got, loc)
		}

		cli := f.client("cli", func(r *theauth.ClientRegistrationRequest) {
			r.GrantTypes = []string{theauth.GrantTypeDeviceCode, "refresh_token"}
		})
		_, body := f.form("/oauth/device_authorization", cli, url.Values{"scope": {"files.read"}, "resource": {caResource}}, nil)
		uc, _ := body["user_code"].(string)
		st, body := f.form("/oauth/device", cli, url.Values{"user_code": {uc}, "action": {"approve"}}, ck)
		if (st == http.StatusOK) != allow {
			t.Errorf("allow=%v: device approve %d %v", allow, st, body)
		}

		for path, payload := range map[string]string{"/account/agents": `{"name":"x","scope":["files.read"]}`, "/account/delegations": `{}`} {
			req, _ := http.NewRequest("POST", f.srv.URL+path, strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(ck)
			resp, err := noFollow.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if (resp.StatusCode != http.StatusForbidden) != allow {
				t.Errorf("allow=%v: %s %d", allow, path, resp.StatusCode)
			}
		}
	}
}

func TestDeviceTokenEndpointRefusesSelfRegisteredClients(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.DeviceAuthorization = &theauth.DeviceAuthorizationConfig{}
		c.AuthorizationServer.AllowAnonymousRegistration = true
	})
	c, err := f.a.RegisterClient(context.Background(), theauth.ClientRegistrationRequest{TokenEndpointAuthMethod: "none",
		GrantTypes: []string{theauth.GrantTypeDeviceCode}}, true)
	if err != nil {
		t.Fatal(err)
	}
	st, body := f.form("/oauth/token", c, url.Values{"grant_type": {theauth.GrantTypeDeviceCode}, "client_id": {c.ClientID}, "device_code": {"x"}}, nil)
	if st != http.StatusBadRequest || body["error"] != "unauthorized_client" {
		t.Fatalf("%d %v", st, body)
	}
}

func TestDelegationExpiryMustBeFuture(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.AgentIdentity = &theauth.AgentConfig{} })
	ctx := context.Background()
	u, _ := f.user("expiry@example.test")
	agent, _, err := f.a.CreateAgent(ctx, theauth.CreateAgentInput{Owner: theauth.AgentOwner{UserID: &u.ID}, Name: "agent", Scope: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	in := theauth.GrantDelegationInput{UserID: u.ID, AgentID: agent.ID, Scope: []string{"files.read"}, Resource: caResource, MaxDurationSeconds: 60}
	for _, at := range []time.Time{{}, time.Now().Add(-time.Minute)} {
		in.ExpiresAt = &at
		if _, err := f.a.GrantDelegation(ctx, in); err == nil {
			t.Errorf("accepted expiry %v", at)
		}
	}
}

func linkSessionAccountFixture(t *testing.T, mutate func(*theauth.Config)) (*caFixture, theauth.User, *http.Cookie) {
	t.Helper()
	f := newCAFixture(t, func(c *theauth.Config) {
		c.SessionLinks = &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: &credSet{revoked: map[string]bool{}}}
		c.Organizations = &theauth.OrganizationsConfig{}
		c.RBAC = &theauth.RBACConfig{}
		c.Admin = &theauth.AdminConfig{}
		if mutate != nil {
			mutate(c)
		}
	})
	u, _ := f.user("owner@example.test")
	link, _, err := f.a.MintSessionLink(context.Background(), theauth.MintSessionLinkInput{UserID: u.ID, SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.a.ConsumeSessionLink(context.Background(), link, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return f, u, &http.Cookie{Name: "theauth_session", Value: tok}
}

func send(t *testing.T, f *caFixture, ck *http.Cookie, method, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(ck)
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const interactiveRequired = "auth.interactive_session_required"

func TestLinkSessionCannotChangeIdentities(t *testing.T) {
	f, _, ck := linkSessionAccountFixture(t, func(c *theauth.Config) {
		c.AgentIdentity = &theauth.AgentConfig{}
		c.AccountUX = true
	})
	for _, r := range [][2]string{
		{"POST", "/account/identities/password"}, {"POST", "/account/identities/merge"}, {"POST", "/account/identities/oauth"},
		{"GET", "/account/identities/oauth/callback?provider=x&code=c&state=s"}, {"DELETE", "/account/identities/x"},
	} {
		if st, body := send(t, f, ck, r[0], r[1], `{"password":"a-long-enough-password"}`); st != http.StatusForbidden || !strings.Contains(body, interactiveRequired) {
			t.Errorf("%s %s: %d %s", r[0], r[1], st, body)
		}
	}
}

func TestLinkPasswordOnlyAddsAFirstPasswordAfterRecentSignIn(t *testing.T) {
	ctx := context.Background()
	f := newSessFixture(t, nil)
	f.seed(t, f.user, "old", seedOpts{age: 30 * time.Minute})
	if err := testutil.LinkPasswordForTest(f.a, ctx, "old", "another-long-password"); !errors.Is(err, theauth.ErrStepUpRequired) {
		t.Fatalf("old session: %v", err)
	}
	f.seed(t, f.user, "new", seedOpts{})
	if err := testutil.LinkPasswordForTest(f.a, ctx, "new", "another-long-password"); err == nil {
		t.Fatal("replaced an existing password")
	}
	u := mkSessUser(t, f.store, "nopassword@example.test")
	f.seed(t, u, "first", seedOpts{})
	if err := testutil.LinkPasswordForTest(f.a, ctx, "first", "another-long-password"); err != nil {
		t.Fatal(err)
	}
}

func TestLinkSessionCannotWriteOrganizationCredentials(t *testing.T) {
	ctx := context.Background()
	certPEM, keyPEM, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{false, true} {
		f, u, ck := linkSessionAccountFixture(t, func(c *theauth.Config) {
			c.AgentIdentity = &theauth.AgentConfig{}
			c.SCIM = &theauth.SCIMConfig{}
			c.SAML = &theauth.SAMLConfig{SPCertificatePEM: certPEM, SPPrivateKeyPEM: keyPEM}
			c.SSODomains = &theauth.SSODomainsConfig{}
			c.AccountDeletion = &theauth.AccountDeletionConfig{}
			c.AllowLinkSessionCredentialChanges = allow
		})
		org, err := f.a.CreateOrganization(ctx, "Acme", "acme", u.ID)
		if err != nil {
			t.Fatal(err)
		}
		o := org.ID.String()
		id := ulid.New().String()
		if st, body := send(t, f, ck, "POST", "/auth/orgs/"+o+"/activate", `{}`); st >= 300 {
			t.Fatalf("activate: %d %s", st, body)
		}
		for _, r := range [][2]string{
			{"POST", "/auth/orgs/" + o + "/scim/tokens"}, {"DELETE", "/auth/orgs/" + o + "/scim/tokens/" + id},
			{"POST", "/auth/orgs/" + o + "/saml/connections"}, {"PUT", "/auth/orgs/" + o + "/saml/connections/" + id},
			{"DELETE", "/auth/orgs/" + o + "/saml/connections/" + id},
			{"POST", "/admin/v1/organizations/" + o + "/agents"}, {"POST", "/admin/v1/organizations/" + o + "/delegations"},
			{"POST", "/admin/v1/organizations/" + o + "/registration-tokens"},
			{"POST", "/admin/v1/organizations/" + o + "/users"}, {"PATCH", "/admin/v1/organizations/" + o + "/users/" + id},
			{"DELETE", "/admin/v1/organizations/" + o + "/users/" + id}, {"DELETE", "/admin/v1/organizations/" + o + "/users/" + id + "/account"},
			{"POST", "/admin/v1/organizations/" + o + "/roles"}, {"PATCH", "/admin/v1/organizations/" + o + "/roles/" + id},
			{"DELETE", "/admin/v1/organizations/" + o + "/roles/" + id},
			{"POST", "/admin/v1/organizations/" + o + "/saml/connections/" + id + "/domains"},
			{"POST", "/admin/v1/organizations/" + o + "/saml/connections/" + id + "/domains/" + id + "/verify"},
			{"DELETE", "/admin/v1/organizations/" + o + "/saml/connections/" + id + "/domains/" + id},
			{"POST", "/auth/orgs"}, {"POST", "/auth/orgs/" + o + "/members"}, {"DELETE", "/auth/orgs/" + o + "/members/" + id},
		} {
			st, body := send(t, f, ck, r[0], r[1], `{"name":"x"}`)
			if got := strings.Contains(body, interactiveRequired); got == allow {
				t.Errorf("allow=%v %s %s: %d %s", allow, r[0], r[1], st, body)
			}
		}
		if st, body := send(t, f, ck, "GET", "/auth/orgs/"+o+"/scim/tokens", ""); st != http.StatusOK {
			t.Errorf("allow=%v list: %d %s", allow, st, body)
		}
	}
}

func TestResolverEmailTrustRefusalCreatesNoAccount(t *testing.T) {
	deny := func(context.Context, string, string) (bool, error) { return false, nil }
	store := memory.New()
	if s, _ := resolverLogin(t, store, "new@tenant-a.test", deny); s != nil {
		t.Fatal("signed in")
	}
	if _, err := store.UserByEmail(context.Background(), "new@tenant-a.test"); err == nil {
		t.Fatal("account created for a refused address")
	}
}

func TestLinkSessionDeviceFormShowsAPage(t *testing.T) {
	f, _, ck := linkOAuthFixture(t, false)
	cli := f.client("cli", func(r *theauth.ClientRegistrationRequest) { r.GrantTypes = []string{theauth.GrantTypeDeviceCode} })
	_, body := f.form("/oauth/device_authorization", cli, url.Values{"scope": {"files.read"}, "resource": {caResource}}, nil)
	uc, _ := body["user_code"].(string)
	req, _ := http.NewRequest("POST", f.srv.URL+"/oauth/device", strings.NewReader(url.Values{"user_code": {uc}, "action": {"approve"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(ck)
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("%d %s %s", resp.StatusCode, resp.Header.Get("Content-Type"), b)
	}
}

func TestSteppedUpCredentialSessionCannotChangeEmailOrDeleteAccount(t *testing.T) {
	for _, ux := range []bool{false, true} {
		for _, allow := range []bool{false, true} {
			f := newSessFixture(t, func(c *theauth.Config) {
				c.SessionLinks = &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: &credSet{revoked: map[string]bool{}}}
				c.EmailChange = &theauth.EmailChangeConfig{AllowUndoCancel: true}
				c.AccountDeletion = &theauth.AccountDeletionConfig{}
				c.AllowLinkSessionCredentialChanges = allow
				if ux {
					c.EncryptionKey = make([]byte, 32)
					c.AgentIdentity = &theauth.AgentConfig{}
					c.AuthorizationServer = &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com",
						Resources: []theauth.ProtectedResource{{Identifier: caResource, Scopes: []string{"files.read"}}}}
					c.AccountUX = true
				}
			})
			tok, _, err := f.a.MintSessionLink(context.Background(), theauth.MintSessionLinkInput{UserID: f.user.ID, CredentialID: "c1", SessionTTL: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			resp, _ := f.do(t, "POST", "/auth/session-link/consume", "", map[string]string{"token": tok})
			sess := cookieValue(resp)
			if resp, body := f.do(t, "POST", "/auth/step-up", sess, map[string]string{"method": "password", "password": sessTestPassword}); resp.StatusCode >= 300 {
				t.Fatalf("step up: %d %s", resp.StatusCode, body)
			}
			for _, r := range [][2]string{{"POST", "/auth/email/change"}, {"POST", "/auth/email/change/undo/cancel"}, {"DELETE", "/account"}} {
				resp, body := f.do(t, r[0], r[1], sess, map[string]string{"newEmail": "next@example.test"})
				if got := strings.Contains(string(body), interactiveRequired); got == allow {
					t.Errorf("ux=%v allow=%v %s %s: %d %s", ux, allow, r[0], r[1], resp.StatusCode, body)
				}
			}
		}
	}
}

// delegatedSession returns a session link's session and its token.
func delegatedSession(t *testing.T, f sessFixture, credential string) (theauth.Session, string) {
	t.Helper()
	link, _, err := f.a.MintSessionLink(context.Background(), theauth.MintSessionLinkInput{UserID: f.user.ID, CredentialID: credential, SessionTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tok, sess, err := f.a.ConsumeSessionLink(context.Background(), link, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return sess, tok
}

func delegatedGoFixture(t *testing.T, allow bool) sessFixture {
	t.Helper()
	return newSessFixture(t, func(c *theauth.Config) {
		c.SessionLinks = &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: &credSet{revoked: map[string]bool{}}}
		c.EmailChange = &theauth.EmailChangeConfig{AllowUndoCancel: true}
		c.AllowLinkSessionCredentialChanges = allow
	})
}

func TestDelegatedSessionIdentityMethods(t *testing.T) {
	ctx := context.Background()
	for _, allow := range []bool{false, true} {
		for _, credential := range []string{"", "c1"} {
			f := delegatedGoFixture(t, allow)
			_, tok := delegatedSession(t, f, credential)
			link := f.a.LinkOAuthProviderBySession(ctx, tok, "github", "gh-1", nil, nil, nil, "")
			unlink := f.a.UnlinkOAuthProvider(ctx, tok, "github")
			for name, err := range map[string]error{"link": link, "unlink": unlink} {
				if got := errors.Is(err, theauth.ErrStepUpRequired); got == allow {
					t.Errorf("allow=%v credential=%q %s: %v", allow, credential, name, err)
				}
			}
		}
	}
}

func TestDelegatedSessionLinkPasswordHonorsOptOut(t *testing.T) {
	ctx := context.Background()
	for _, allow := range []bool{false, true} {
		f := delegatedGoFixture(t, allow)
		f.user = mkSessUser(t, f.store, "nopassword@example.test")
		_, tok := delegatedSession(t, f, "")
		err := testutil.LinkPasswordForTest(f.a, ctx, tok, "another-long-password")
		if (err == nil) != allow {
			t.Errorf("allow=%v: %v", allow, err)
		}
		if allow {
			if err := testutil.LinkPasswordForTest(f.a, ctx, tok, "another-long-password"); !errors.Is(err, theauth.ErrPasswordAlreadySet) {
				t.Errorf("second password: %v", err)
			}
		}
	}
}

func TestDelegatedSessionEmailChangeMethods(t *testing.T) {
	ctx := context.Background()
	for _, allow := range []bool{false, true} {
		f := delegatedGoFixture(t, allow)
		sess, tok := delegatedSession(t, f, "c1")
		if resp, body := f.do(t, "POST", "/auth/step-up", tok, map[string]string{"method": "password", "password": sessTestPassword}); resp.StatusCode >= 300 {
			t.Fatalf("step up: %d %s", resp.StatusCode, body)
		}
		request := f.a.RequestEmailChange(ctx, sess, "next@example.test")
		_, cancel := f.a.CancelEmailChangeUndo(ctx, sess)
		for name, err := range map[string]error{"request": request, "cancel": cancel} {
			if (err == nil) != allow {
				t.Errorf("allow=%v %s: %v", allow, name, err)
			}
		}
	}
}

func TestRotateSessionKeepsCredentialAndExpiry(t *testing.T) {
	ctx := context.Background()
	for _, credential := range []string{"", "c1"} {
		f := delegatedGoFixture(t, false)
		old, _ := delegatedSession(t, f, credential)
		_, next, err := f.a.RotateSession(ctx, old)
		if err != nil {
			t.Fatal(err)
		}
		if next.CredentialID != credential || next.ExpiresAt.After(old.ExpiresAt.Add(time.Second)) {
			t.Errorf("credential=%q: got credential %q, expiry %v past %v", credential, next.CredentialID, next.ExpiresAt, old.ExpiresAt)
		}
		next.ExpiresAt = time.Now().Add(-time.Minute)
		if _, _, err := f.a.RotateSession(ctx, next); !errors.Is(err, theauth.ErrSessionExpired) {
			t.Errorf("credential=%q expired: %v", credential, err)
		}
	}
}

func TestIdentityMethodsRefuseAnExpiredSession(t *testing.T) {
	ctx := context.Background()
	f := newSessFixture(t, nil)
	past := time.Now().Add(-time.Hour)
	if _, err := f.store.CreateSession(ctx, theauth.Session{ID: ulid.New(), UserID: f.user.ID, TokenHash: crypto.HashToken("stale"),
		CreatedAt: past, LastSeenAt: past, ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	link := f.a.LinkOAuthProviderBySession(ctx, "stale", "github", "gh-1", nil, nil, nil, "")
	unlink := f.a.UnlinkOAuthProvider(ctx, "stale", "github")
	for name, err := range map[string]error{"link": link, "unlink": unlink} {
		if !errors.Is(err, theauth.ErrStepUpRequired) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
