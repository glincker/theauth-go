package integration

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	theauth "github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/mailboxclaim"
	"github.com/glincker/theauth-go/v2/internal/samltest"
	"github.com/glincker/theauth-go/v2/internal/testhooks"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

const (
	covEmail    = "owner@example.com"
	covPassword = "first-password-123"
)

var errCov = errors.New("boom")

// covStore fails the named storage call.
type covStore struct {
	*memory.Store
	fail map[string]bool
}

func (s *covStore) err(name string) error {
	if s.fail[name] {
		return errCov
	}
	return nil
}

func (s *covStore) MagicLinkByTokenHash(ctx context.Context, h []byte) (*theauth.MagicLink, error) {
	if err := s.err("link"); err != nil {
		return nil, err
	}
	return s.Store.MagicLinkByTokenHash(ctx, h)
}

func (s *covStore) UserByEmail(ctx context.Context, email string) (*theauth.User, error) {
	if err := s.err("userByEmail"); err != nil {
		return nil, err
	}
	return s.Store.UserByEmail(ctx, email)
}

func (s *covStore) UserByID(ctx context.Context, id theauth.ULID) (*theauth.User, error) {
	if err := s.err("userByID"); err != nil {
		return nil, err
	}
	return s.Store.UserByID(ctx, id)
}

func (s *covStore) APITokensByOwner(ctx context.Context, id theauth.ULID) ([]theauth.APIToken, error) {
	if err := s.err("tokens"); err != nil {
		return nil, err
	}
	return s.Store.APITokensByOwner(ctx, id)
}

func (s *covStore) UserOAuthGrantEvidence(ctx context.Context, id theauth.ULID, a, b time.Time) ([]theauth.OAuthGrantEvidence, error) {
	if err := s.err("evidence"); err != nil {
		return nil, err
	}
	return s.Store.UserOAuthGrantEvidence(ctx, id, a, b)
}

func (s *covStore) SetSessionElevatedUntil(ctx context.Context, id theauth.ULID, until *time.Time) error {
	if err := s.err("elevate"); err != nil {
		return err
	}
	return s.Store.SetSessionElevatedUntil(ctx, id, until)
}

func (s *covStore) TOTPSecretByUserID(ctx context.Context, id theauth.ULID) (*theauth.TOTPSecret, error) {
	if err := s.err("totp"); err != nil {
		return nil, err
	}
	return s.Store.TOTPSecretByUserID(ctx, id)
}

type covFix struct {
	t     *testing.T
	a     *theauth.TheAuth
	store *covStore
	srv   *httptest.Server
}

func newCovFix(t *testing.T, mutate ...func(*theauth.Config)) *covFix {
	t.Helper()
	store := &covStore{Store: memory.New(), fail: map[string]bool{}}
	cfg := theauth.Config{
		Storage: store, BaseURL: "http://localhost", EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
		RateLimitPerIP: 1000, RateLimitPerEmail: 1000,
		TOTP:     &theauth.TOTPConfig{Issuer: "T"},
		WebAuthn: &theauth.WebAuthnConfig{RPID: "localhost", RPDisplayName: "T", RPOrigins: []string{"http://localhost"}},
		APITokens: &theauth.APITokensConfig{UserAbilities: func(context.Context, *theauth.User) ([]string, error) {
			return []string{"read"}, nil
		}},
		SessionLinks: &theauth.SessionLinksConfig{TTL: time.Minute, CredentialChecker: theauth.CredentialCheckerFunc(func(context.Context, string) error { return nil })},
	}
	for _, m := range mutate {
		m(&cfg)
	}
	a, err := theauth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	a.Mount(r)
	f := &covFix{t: t, a: a, store: store, srv: httptest.NewServer(r)}
	t.Cleanup(func() { f.srv.Close(); a.Close() })
	return f
}

func (f *covFix) user(email string) theauth.User {
	f.t.Helper()
	u, err := f.store.CreateUser(context.Background(), theauth.User{ID: ulid.New(), Email: email, CreatedAt: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *covFix) session(u theauth.User) (string, theauth.Session) {
	f.t.Helper()
	tok, sess, err := testhooks.IssueSession(f.a, context.Background(), u, "ua", "127.0.0.1")
	if err != nil {
		f.t.Fatal(err)
	}
	return tok, sess
}

func (f *covFix) linkSession(u theauth.User) (string, theauth.Session) {
	f.t.Helper()
	link, _, err := f.a.MintSessionLink(context.Background(), theauth.MintSessionLinkInput{UserID: u.ID, SessionTTL: time.Minute})
	if err != nil {
		f.t.Fatal(err)
	}
	tok, sess, err := f.a.ConsumeSessionLink(context.Background(), link, "ua", "127.0.0.1")
	if err != nil {
		f.t.Fatal(err)
	}
	return tok, sess
}

// do sends a request with an optional session and returns status and body.
func (f *covFix) do(method, path, session, contentType, body string) (int, string) {
	f.t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", "http://localhost")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: session})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// plant gives u one credential of the named kind.
func (f *covFix) plant(u theauth.User, kind string) {
	f.t.Helper()
	ctx, now := context.Background(), time.Now()
	var err error
	switch kind {
	case "password":
		err = f.store.SetUserPassword(ctx, u.ID, "hash")
	case "passkey":
		_, err = f.store.InsertWebAuthnCredential(ctx, theauth.WebAuthnCredential{ID: ulid.New(), UserID: u.ID, CredentialID: []byte("c"), PublicKey: []byte("k")})
	case "totp":
		if err = f.store.UpsertPendingTOTPSecret(ctx, theauth.TOTPSecret{UserID: u.ID, SecretEnc: []byte("s")}); err == nil {
			err = f.store.ConfirmTOTPSecret(ctx, u.ID, now)
		}
	case "identity":
		_, err = f.store.UpsertOAuthAccount(ctx, theauth.OAuthAccount{ID: ulid.New(), UserID: u.ID, Provider: "other", ProviderUserID: "x"})
	case "apitoken":
		_, err = f.store.InsertAPIToken(ctx, theauth.APIToken{ID: ulid.New(), OwnerID: u.ID, OwnerKind: theauth.OwnerKindUser, TokenHash: []byte("t"), CreatedAt: now})
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *covFix) has(u theauth.User, kind string) bool {
	f.t.Helper()
	ctx := context.Background()
	switch kind {
	case "password":
		h, _ := f.store.UserPasswordHashByID(ctx, u.ID)
		return h != ""
	case "passkey":
		c, _ := f.store.WebAuthnCredentialsByUserID(ctx, u.ID)
		return len(c) > 0
	case "totp":
		_, err := f.store.Store.TOTPSecretByUserID(ctx, u.ID)
		return err == nil
	case "identity":
		a, _ := f.store.OAuthAccountsByUserID(ctx, u.ID)
		return len(a) > 0
	default:
		toks, _ := f.store.Store.APITokensByOwner(ctx, u.ID)
		return len(toks) > 0 && toks[0].RevokedAt == nil
	}
}

func (f *covFix) link(email string) string {
	f.t.Helper()
	tok, err := testhooks.RequestMagicLink(f.a, context.Background(), email)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

// A link for a never verified account asks first, and only the confirm removes what was there.
func TestMagicLinkAsksBeforeRemovingEachCredential(t *testing.T) {
	connected := func(c *theauth.Config) {
		c.AuthorizationServer = covAS()
		c.ConnectedApps = &theauth.ConnectedAppsConfig{}
		c.APITokens = nil
		c.TrustedDevices = &theauth.TrustedDevicesConfig{}
	}
	for _, mutate := range []func(*theauth.Config){func(*theauth.Config) {}, connected} {
		for _, kind := range []string{"password", "passkey", "totp", "identity", "apitoken"} {
			f := newCovFix(t, mutate)
			u := f.user(covEmail)
			f.plant(u, kind)
			tok := f.link(covEmail)
			code, body := f.do(http.MethodGet, "/auth/magic-link/verify?token="+url.QueryEscape(tok), "", "", "")
			if code != 200 || !strings.Contains(body, "<form") || !f.has(u, kind) {
				t.Fatalf("%s: GET did not ask first: %d %s", kind, code, body)
			}
			if code, _ := f.do(http.MethodPost, "/auth/magic-link/verify", "", "application/x-www-form-urlencoded", ""); code != 400 || !f.has(u, kind) {
				t.Errorf("%s: confirm without token: %d", kind, code)
			}
			code, body = f.do(http.MethodPost, "/auth/magic-link/verify", "", "application/x-www-form-urlencoded", url.Values{"token": {tok}}.Encode())
			if code != 200 || f.has(u, kind) {
				t.Errorf("%s: after confirm: %d %s, still has = %v", kind, code, body, f.has(u, kind))
			}
		}
	}
}

func covAS() *theauth.AuthorizationServerConfig {
	return &theauth.AuthorizationServerConfig{
		Issuer:          "https://auth.example.com",
		Resources:       []theauth.ProtectedResource{{Identifier: "https://api.example.com", Scopes: []string{"read"}}},
		DisableRotation: true,
	}
}

// Everything that mounts account, organization, admin and SAML routes at once.
func covFullConfig(t *testing.T, perMinute int) func(*theauth.Config) {
	t.Helper()
	cert, key, err := samltest.GenerateSPKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return func(c *theauth.Config) {
		c.AuthorizationServer = covAS()
		c.AgentIdentity = &theauth.AgentConfig{}
		c.AccountUX = true
		c.Organizations = &theauth.OrganizationsConfig{}
		c.RBAC = &theauth.RBACConfig{}
		c.Admin = &theauth.AdminConfig{}
		c.SAML = &theauth.SAMLConfig{SPCertificatePEM: cert, SPPrivateKeyPEM: key, DisableBrowserBinding: true, LoginRateLimitPerMinute: perMinute}
		c.SCIM = &theauth.SCIMConfig{}
	}
}

func TestLinkSessionIsRefusedOnEveryCredentialWrite(t *testing.T) {
	f := newCovFix(t, covFullConfig(t, 2))
	u := f.user(covEmail)
	tok, _ := f.linkSession(u)
	org := ulid.New().String()
	for _, path := range []string{
		"/account/agents",
		"/account/identities/password",
		"/auth/orgs",
		"/auth/orgs/" + org + "/saml/connections",
		"/auth/orgs/" + org + "/scim/tokens",
		"/admin/v1/organizations/" + org + "/users",
		"/auth/totp/enroll/begin",
		"/auth/webauthn/register/begin",
	} {
		code, body := f.do(http.MethodPost, path, tok, "application/json", `{"name":"n","slug":"s","password":"a-long-enough-password","email":"a@b.test"}`)
		if code != http.StatusForbidden || !strings.Contains(body, "auth.interactive_session_required") {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if orgs, err := f.store.OrganizationsByUser(context.Background(), u.ID); err != nil || len(orgs) != 0 {
		t.Errorf("organization created: %d %v", len(orgs), err)
	}
	if f.has(u, "password") || f.has(u, "totp") {
		t.Error("credential added")
	}
	// Reads stay open.
	if code, body := f.do(http.MethodGet, "/auth/orgs", tok, "", ""); code != http.StatusOK {
		t.Errorf("read: %d %s", code, body)
	}
}

func TestSAMLLoginAndACSAreRateLimitedSeparately(t *testing.T) {
	f := newCovFix(t, covFullConfig(t, 2))
	path := "/auth/saml/" + ulid.New().String()
	spend := func(method, p string) (last int) {
		for range 3 {
			last, _ = f.do(method, p, "", "application/x-www-form-urlencoded", "")
		}
		return last
	}
	if got := spend(http.MethodGet, path+"/login"); got != http.StatusTooManyRequests {
		t.Errorf("login: %d", got)
	}
	// The exhausted login budget leaves ACS with its own.
	if got, _ := f.do(http.MethodPost, "/auth/saml/acs", "", "application/x-www-form-urlencoded", ""); got == http.StatusTooManyRequests {
		t.Error("acs shares the login budget")
	}
}

func TestFactorChangesNeedRecentSignInWhenConfigured(t *testing.T) {
	f := newCovFix(t, func(c *theauth.Config) { c.RequireRecentAuthForFactorChanges = time.Minute })
	u := f.user(covEmail)
	_, sess, err := testhooks.IssueSession(f.a, context.Background(), u, "ua", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sess.AuthTime, sess.CreatedAt = time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)
	if err := f.store.RevokeSession(context.Background(), sess.ID); err != nil {
		t.Fatal(err)
	}
	tok := "stale-session-token"
	sess.ID = ulid.New()
	sess.TokenHash = crypto.HashToken(tok)
	if _, err := f.store.CreateSession(context.Background(), sess); err != nil {
		t.Fatal(err)
	}
	code, body := f.do(http.MethodPost, "/auth/totp/enroll/begin", tok, "application/json", "")
	if code != http.StatusForbidden && code != http.StatusUnauthorized {
		t.Errorf("stale session: %d %s", code, body)
	}
	if _, err := f.store.Store.TOTPSecretByUserID(context.Background(), u.ID); err == nil {
		t.Error("enrollment started")
	}
}

func TestNegativeRecentAuthWindowIsRejected(t *testing.T) {
	if _, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", RequireRecentAuthForFactorChanges: -1}); err == nil {
		t.Error("accepted")
	}
}

func TestRotateLinkSession(t *testing.T) {
	ctx := context.Background()
	f := newCovFix(t)
	u := f.user(covEmail)
	_, old := f.linkSession(u)
	_, next, err := f.a.RotateSession(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	if next.ElevatedUntil == nil || next.ExpiresAt.After(old.ExpiresAt.Add(time.Second)) {
		t.Errorf("rotation upgraded the session: link=%v expiry=%v", next.ElevatedUntil != nil, next.ExpiresAt)
	}
	expired := next
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	if _, _, err := f.a.RotateSession(ctx, expired); !errors.Is(err, theauth.ErrSessionExpired) {
		t.Errorf("expired: %v", err)
	}
}

// A link session that cannot be marked is revoked, never handed out as a normal one.
func TestUnmarkableLinkSessionIsRevoked(t *testing.T) {
	ctx := context.Background()
	for _, rotate := range []bool{false, true} {
		f := newCovFix(t)
		u := f.user(covEmail)
		var old theauth.Session
		if rotate {
			_, old = f.linkSession(u)
		}
		f.store.fail["elevate"] = true
		var tok string
		var err error
		if rotate {
			tok, _, err = f.a.RotateSession(ctx, old)
		} else {
			link, _, merr := f.a.MintSessionLink(ctx, theauth.MintSessionLinkInput{UserID: u.ID, SessionTTL: time.Minute})
			if merr != nil {
				t.Fatal(merr)
			}
			tok, _, err = f.a.ConsumeSessionLink(ctx, link, "ua", "127.0.0.1")
		}
		if !errors.Is(err, errCov) || tok != "" {
			t.Errorf("rotate=%v: tok=%q err=%v", rotate, tok, err)
		}
		live, err := f.store.ListUserSessions(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if rotate {
			want = 1 // the old link session survives a failed rotation
		}
		n := 0
		for _, s := range live {
			if s.RevokedAt == nil {
				n++
			}
		}
		if n != want {
			t.Errorf("rotate=%v: %d live sessions, want %d", rotate, n, want)
		}
	}
}

// With SCIM a reset link verifies the account only when it was mailed to the current address.
func TestResetProofWithSCIMFollowsTheMailedAddress(t *testing.T) {
	ctx := context.Background()
	for _, moved := range []bool{false, true} {
		f := newCovFix(t, func(c *theauth.Config) {
			c.Organizations = &theauth.OrganizationsConfig{}
			c.SCIM = &theauth.SCIMConfig{}
		})
		u, _, err := testhooks.SignupWithPassword(f.a, ctx, covEmail, covPassword)
		if err != nil {
			t.Fatal(err)
		}
		token, err := testhooks.RequestPasswordReset(f.a, ctx, covEmail)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(token, mailboxclaim.AddressTag(covEmail)) {
			t.Fatalf("token carries no address tag")
		}
		if moved {
			scimmed := *u
			scimmed.Email = "moved@example.com"
			if err := f.store.UpdateUserSCIM(ctx, scimmed); err != nil {
				t.Fatal(err)
			}
		}
		if err := testhooks.ResetPassword(f.a, ctx, token, "second-password-456"); err != nil {
			t.Fatal(err)
		}
		got, err := f.store.Store.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if (got.EmailVerifiedAt != nil) == moved {
			t.Errorf("moved=%v: verified = %v", moved, got.EmailVerifiedAt)
		}
	}
}

// The guards above must not refuse the account holder's own session.
func TestOwnSessionMayWriteAndAuthorize(t *testing.T) {
	f := newCovFix(t, covFullConfig(t, 0))
	u := f.user(covEmail)
	tok, _ := f.session(u)
	for _, path := range []string{"/auth/orgs", "/auth/totp/enroll/begin"} {
		if code, body := f.do(http.MethodPost, path, tok, "application/json", `{"name":"n","slug":"own"}`); code >= 300 {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
}

func TestLinkSessionGetsNoAuthorizationCode(t *testing.T) {
	f := newCovFix(t, func(c *theauth.Config) { c.AuthorizationServer = covAS() })
	client, err := f.a.RegisterClient(context.Background(), theauth.ClientRegistrationRequest{
		ClientName: "app", RedirectURIs: []string{"https://app.example.com/cb"}, Scope: "read",
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {"https://app.example.com/cb"},
		"scope": {"read"}, "resource": {"https://api.example.com"}, "state": {"s"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	u := f.user(covEmail)
	link, _ := f.linkSession(u)
	own, _ := f.session(u)
	for tok, allowed := range map[string]bool{link: false, own: true} {
		req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/oauth/authorize?"+q.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: "theauth_session", Value: tok})
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if got := loc.Query().Get("code") != ""; got != allowed {
			t.Errorf("allowed=%v: status %d location %s", allowed, resp.StatusCode, loc)
		}
	}
}

// With ConnectedApps off the mailbox proof still ends codes and refresh tokens.
func TestMailboxProofRevokesStoredGrants(t *testing.T) {
	ctx := context.Background()
	f := newCovFix(t, func(c *theauth.Config) { c.AuthorizationServer = covAS() })
	u := f.user(covEmail)
	f.plant(u, "password")
	for i := range 2 {
		if err := f.store.InsertRefreshToken(ctx, theauth.RefreshToken{ID: ulid.New(), Hash: []byte{byte(i)}, FamilyID: ulid.New(),
			ClientID: "app", UserID: &u.ID, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	// A browser carrying a stale device cookie goes through the same proof.
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/auth/magic-link/verify", strings.NewReader(url.Values{"token": {f.link(covEmail)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	now := time.Now()
	left, err := f.store.Store.UserOAuthGrantEvidence(ctx, u.ID, now, now)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode, err)
	}
	for _, e := range left {
		if e.Pending {
			t.Errorf("grant still usable: %+v", e)
		}
	}
}

func TestResetProofFailsWhenTheAccountCannotBeRead(t *testing.T) {
	ctx := context.Background()
	f := newCovFix(t, func(c *theauth.Config) {
		c.Organizations = &theauth.OrganizationsConfig{}
		c.SCIM = &theauth.SCIMConfig{}
	})
	u, _, err := testhooks.SignupWithPassword(f.a, ctx, covEmail, covPassword)
	if err != nil {
		t.Fatal(err)
	}
	token, err := testhooks.RequestPasswordReset(f.a, ctx, covEmail)
	if err != nil {
		t.Fatal(err)
	}
	f.store.fail["userByID"] = true
	if err := testhooks.ResetPassword(f.a, ctx, token, "second-password-456"); err == nil {
		t.Error("reset succeeded without the proof")
	}
	got, err := f.store.Store.UserByID(ctx, u.ID)
	if err != nil || got.EmailVerifiedAt != nil {
		t.Errorf("verified: %v %v", got.EmailVerifiedAt, err)
	}
}

type covProvider struct{}

func (covProvider) Name() string                              { return "cov" }
func (covProvider) AuthURL(_, _, _ string, _ []string) string { return "https://idp.test" }
func (covProvider) ExchangeCode(context.Context, string, string, string) (*theauth.ProviderToken, error) {
	return nil, errCov
}
func (covProvider) UserInfo(context.Context, *theauth.ProviderToken) (*theauth.ProviderUser, error) {
	return nil, errCov
}

type covResolver struct{}

func (covResolver) Resolve(context.Context, string) (theauth.Provider, bool, error) {
	return nil, false, nil
}

// Risky settings must be announced at startup.
func TestStartupWarnsAboutOpenTrustSettings(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	newCovFix(t, func(c *theauth.Config) {
		as := covAS()
		as.AllowAnonymousRegistration = true
		c.AuthorizationServer = as
		c.Providers = []theauth.Provider{covProvider{}}
		c.ProviderResolver = covResolver{}
		c.SkipTOTPForFederatedSignin = true
	})
	for _, want := range []string{"ConsentHandler", "ProviderResolverEmailTrust"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("no %s warning", want)
		}
	}
}
