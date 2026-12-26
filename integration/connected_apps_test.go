package integration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/storage/memory"
	"github.com/go-chi/chi/v5"
)

const (
	caResource = "https://files.example.com/mcp"
	caRedirect = "https://app.example.com/cb"
)

// caStore wraps the memory store to inject failures into connected app steps and to pause a mint
// between its checks and its writes.
type caStore struct {
	*memory.Store
	mu       sync.Mutex
	fail     map[string]error
	pause    chan struct{}
	reached  chan struct{}
	skipCode bool
}

func (s *caStore) failure(op string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fail[op]
}

func (s *caStore) setFailure(op string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail == nil {
		s.fail = map[string]error{}
	}
	s.fail[op] = err
}

func (s *caStore) pauseNextRefreshInsert() (reached, release chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reached, s.pause = make(chan struct{}), make(chan struct{})
	return s.reached, s.pause
}

func (s *caStore) InsertRefreshToken(ctx context.Context, t theauth.RefreshToken) error {
	s.mu.Lock()
	pause, reached := s.pause, s.reached
	s.pause, s.reached = nil, nil
	s.mu.Unlock()
	if pause != nil {
		close(reached)
		<-pause
	}
	return s.Store.InsertRefreshToken(ctx, t)
}

func (s *caStore) PutOAuthGrantRevocation(ctx context.Context, r theauth.OAuthGrantRevocation) error {
	if err := s.failure("watermark"); err != nil {
		return err
	}
	if err := s.failure("complete"); err != nil && !r.CompletedAt.IsZero() {
		return err
	}
	return s.Store.PutOAuthGrantRevocation(ctx, r)
}

func (s *caStore) OAuthGrantRevocationByUserClient(ctx context.Context, u theauth.ULID, c string) (*theauth.OAuthGrantRevocation, error) {
	if err := s.failure("read"); err != nil {
		return nil, err
	}
	return s.Store.OAuthGrantRevocationByUserClient(ctx, u, c)
}

func (s *caStore) DeleteUserClientAuthorizationCodes(ctx context.Context, u theauth.ULID, c string) (int, error) {
	if err := s.failure("codes"); err != nil {
		return 0, err
	}
	s.mu.Lock()
	skip := s.skipCode
	s.mu.Unlock()
	if skip {
		return 0, nil
	}
	return s.Store.DeleteUserClientAuthorizationCodes(ctx, u, c)
}

func (s *caStore) RevokeUserClientRefreshTokens(ctx context.Context, u theauth.ULID, c, reason string, at time.Time) (int, error) {
	if err := s.failure("refresh"); err != nil {
		return 0, err
	}
	return s.Store.RevokeUserClientRefreshTokens(ctx, u, c, reason, at)
}

func (s *caStore) UserOAuthGrantEvidence(ctx context.Context, u theauth.ULID, now, after time.Time) ([]theauth.OAuthGrantEvidence, error) {
	if err := s.failure("evidence"); err != nil {
		return nil, err
	}
	return s.Store.UserOAuthGrantEvidence(ctx, u, now, after)
}

func (s *caStore) DenyAccessToken(ctx context.Context, jti string, exp time.Time) error {
	if err := s.failure("deny"); err != nil {
		return err
	}
	return s.Store.DenyAccessToken(ctx, jti, exp)
}

type caFixture struct {
	t     *testing.T
	a     *theauth.TheAuth
	store *caStore
	srv   *httptest.Server
	mu    sync.Mutex
	revs  []theauth.ConnectedAppRevoked
}

func newCAFixture(t *testing.T, mutate func(*theauth.Config)) *caFixture {
	t.Helper()
	f := &caFixture{t: t, store: &caStore{Store: memory.New()}}
	cfg := theauth.Config{
		Storage: f.store, BaseURL: "http://localhost", EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
		RateLimitPerIP: 1000, RateLimitPerEmail: 1000,
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:             "https://auth.example.com",
			Resources:          []theauth.ProtectedResource{{Identifier: caResource, Scopes: []string{"files.read", "files.write"}}},
			DisableRotation:    true,
			RegistrationTokens: []string{"initial-access-token"},
			RateLimits:         &theauth.ASRateLimits{PerIPPerMinute: -1, PerClientPerMinute: -1},
		},
		ConnectedApps: &theauth.ConnectedAppsConfig{
			// Tests reauthorize immediately, so no skew window.
			ClockSkew:            -1,
			RevokeRateLimitPerIP: 1000,
			OnRevoked: func(_ context.Context, ev theauth.ConnectedAppRevoked) {
				f.mu.Lock()
				defer f.mu.Unlock()
				f.revs = append(f.revs, ev)
			},
		},
	}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := theauth.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	f.a = a
	r := chi.NewRouter()
	a.Mount(r)
	f.srv = httptest.NewServer(r)
	t.Cleanup(func() { f.srv.Close(); a.Close() })
	return f
}

func (f *caFixture) user(email string) (theauth.User, *http.Cookie) {
	f.t.Helper()
	ctx := context.Background()
	u, err := f.store.CreateUser(ctx, theauth.User{ID: newULIDForTest(), Email: email, CreatedAt: time.Now()})
	if err != nil {
		f.t.Fatal(err)
	}
	tok, err := f.a.IssueSessionByUserID(ctx, u.ID, "ua", "127.0.0.1")
	if err != nil {
		f.t.Fatal(err)
	}
	return u, &http.Cookie{Name: "theauth_session", Value: tok}
}

func (f *caFixture) client(name string, mut ...func(*theauth.ClientRegistrationRequest)) theauth.RegisteredClient {
	f.t.Helper()
	req := theauth.ClientRegistrationRequest{
		ClientName: name, RedirectURIs: []string{caRedirect}, Scope: "files.read files.write",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: "client_secret_basic",
	}
	for _, m := range mut {
		m(&req)
	}
	c, err := f.a.RegisterClient(context.Background(), req, false)
	if err != nil {
		f.t.Fatalf("RegisterClient: %v", err)
	}
	return c
}

type caPending struct {
	code, verifier string
	client         theauth.RegisteredClient
}

func (f *caFixture) authorize(u theauth.User, c theauth.RegisteredClient, scope ...string) caPending {
	f.t.Helper()
	if len(scope) == 0 {
		scope = []string{"files.read"}
	}
	verifier, _ := crypto.NewCodeVerifier()
	res, err := f.a.StartAuthorize(context.Background(), theauth.AuthorizeRequest{
		ClientID: c.ClientID, RedirectURI: caRedirect, ResponseType: "code", Scope: scope,
		CodeChallenge: crypto.CodeChallenge(verifier), CodeChallengeMethod: "S256", Resource: caResource,
	}, &u)
	if err != nil {
		f.t.Fatalf("StartAuthorize: %v", err)
	}
	loc, err := url.Parse(res.RedirectURL)
	if err != nil || loc.Query().Get("code") == "" {
		f.t.Fatalf("no code in %q", res.RedirectURL)
	}
	return caPending{code: loc.Query().Get("code"), verifier: verifier, client: c}
}

func (f *caFixture) exchange(p caPending) (theauth.TokenResponse, error) {
	return f.a.ExchangeAuthorizationCode(context.Background(), theauth.TokenRequest{
		GrantType: theauth.GrantTypeAuthorizationCode, ClientID: p.client.ClientID, ClientSecret: p.client.ClientSecret,
		Code: p.code, CodeVerifier: p.verifier, RedirectURI: caRedirect,
	})
}

func (f *caFixture) connect(u theauth.User, c theauth.RegisteredClient, scope ...string) theauth.TokenResponse {
	f.t.Helper()
	tok, err := f.exchange(f.authorize(u, c, scope...))
	if err != nil {
		f.t.Fatalf("exchange: %v", err)
	}
	return tok
}

func (f *caFixture) refresh(c theauth.RegisteredClient, token string) (theauth.TokenResponse, error) {
	return f.a.RefreshAccessToken(context.Background(), theauth.TokenRequest{
		GrantType: theauth.GrantTypeRefreshToken, ClientID: c.ClientID, ClientSecret: c.ClientSecret, RefreshToken: token,
	})
}

func (f *caFixture) active(c theauth.RegisteredClient, token string) bool {
	f.t.Helper()
	resp, _, err := f.a.IntrospectToken(context.Background(), token, c.ClientID, c.ClientSecret, "")
	if err != nil {
		f.t.Fatalf("introspect: %v", err)
	}
	return resp.Active
}

func (f *caFixture) apps(u theauth.User) []theauth.ConnectedApp {
	f.t.Helper()
	list, err := f.a.ListConnectedApps(context.Background(), u.ID)
	if err != nil {
		f.t.Fatalf("ListConnectedApps: %v", err)
	}
	return list.Apps
}

func (f *caFixture) revoke(u theauth.User, clientID string) theauth.ConnectedAppRevokeResult {
	f.t.Helper()
	res, err := f.a.RevokeConnectedApp(context.Background(), u.ID, clientID)
	if err != nil {
		f.t.Fatalf("RevokeConnectedApp: %v", err)
	}
	// ULID token times have millisecond precision; step past the revocation's millisecond.
	time.Sleep(2 * time.Millisecond)
	return res
}

func (f *caFixture) http(method, path string, hdr map[string]string, cookie *http.Cookie) (int, string) {
	f.t.Helper()
	r, err := http.NewRequest(method, f.srv.URL+path, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func caRevokePath(clientID string) string {
	return "/auth/account/connected-apps?client_id=" + url.QueryEscape(clientID)
}

func TestConnectedAppsListAndRevoke(t *testing.T) {
	f := newCAFixture(t, nil)
	u, _ := f.user("ca@example.test")
	one, two := f.client("One"), f.client("Two")
	first := f.connect(u, one)
	rotated, err := f.refresh(one, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	f.connect(u, one, "files.write")
	other := f.connect(u, two)

	apps := f.apps(u)
	if len(apps) != 2 {
		t.Fatalf("apps = %+v", apps)
	}
	var app theauth.ConnectedApp
	for _, a := range apps {
		if a.ClientID == one.ClientID {
			app = a
		}
	}
	if app.ClientName != "One" || app.Source != theauth.ConnectedAppSourceDCR || app.Verified {
		t.Fatalf("app = %+v", app)
	}
	if strings.Join(app.Scopes, " ") != "files.read files.write" || len(app.Resources) != 1 || app.Resources[0] != caResource {
		t.Fatalf("scopes or resources = %+v", app)
	}
	if app.FirstAuthorizedAt.After(app.LastIssuedAt) || !app.ExpiresAt.After(time.Now()) {
		t.Fatalf("times = %+v", app)
	}

	// Cached active answers must flip once revoked.
	if !f.active(one, rotated.AccessToken) || !f.active(one, rotated.RefreshToken) {
		t.Fatal("tokens inactive before revoke")
	}
	res := f.revoke(u, one.ClientID)
	if res.AccessTokens != theauth.ConnectedAppAccessExpireNaturally || res.RefreshTokensRevoked != 2 {
		t.Fatalf("result = %+v", res)
	}
	if got := f.apps(u); len(got) != 1 || got[0].ClientID != two.ClientID {
		t.Fatalf("apps after revoke = %+v", got)
	}
	if _, err := f.refresh(one, rotated.RefreshToken); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("refresh after revoke = %v", err)
	}
	for _, tok := range []string{first.AccessToken, rotated.AccessToken, rotated.RefreshToken} {
		if f.active(one, tok) {
			t.Fatal("token still active after revoke")
		}
	}
	if !f.active(two, other.AccessToken) {
		t.Fatal("other app lost its token")
	}
	f.mu.Lock()
	n := len(f.revs)
	ev := f.revs[0]
	f.mu.Unlock()
	if n != 1 || ev.UserID != u.ID || ev.ClientID != one.ClientID || ev.AccessTokens != res.AccessTokens {
		t.Fatalf("hook = %d %+v", n, ev)
	}
	// Revoking again is harmless: there is nothing left.
	if _, err := f.a.RevokeConnectedApp(context.Background(), u.ID, one.ClientID); !errors.Is(err, theauth.ErrConnectedAppNotFound) {
		t.Fatalf("second revoke = %v", err)
	}
	// The client itself survives and can be authorized again. That revoke moved the watermark, and a
	// jti only dates a token to the millisecond.
	time.Sleep(2 * time.Millisecond)
	fresh := f.connect(u, one)
	if !f.active(one, fresh.AccessToken) || !f.active(one, fresh.RefreshToken) {
		t.Fatal("reauthorized tokens inactive")
	}
	next, err := f.refresh(one, fresh.RefreshToken)
	if err != nil || !f.active(one, next.AccessToken) {
		t.Fatalf("refresh after reauthorize: %v", err)
	}
	if got := f.apps(u); len(got) != 2 {
		t.Fatalf("apps after reauthorize = %+v", got)
	}
}

func TestConnectedAppsCrossUserIsolation(t *testing.T) {
	f := newCAFixture(t, nil)
	alice, aliceCookie := f.user("alice@example.test")
	bob, bobCookie := f.user("bob@example.test")
	shared, mine := f.client("Shared"), f.client("Mine")
	aliceTok := f.connect(alice, shared)
	f.connect(alice, mine)
	bobTok := f.connect(bob, shared)
	pending := f.authorize(alice, shared)

	foreignCode, foreignBody := f.http(http.MethodDelete, caRevokePath(mine.ClientID), sameOrigin, bobCookie)
	unknownCode, unknownBody := f.http(http.MethodDelete, caRevokePath("client-unknown"), sameOrigin, bobCookie)
	if foreignCode != http.StatusNotFound || unknownCode != http.StatusNotFound || foreignBody != unknownBody {
		t.Fatalf("foreign %d %s, unknown %d %s", foreignCode, foreignBody, unknownCode, unknownBody)
	}
	if !strings.Contains(foreignBody, theauth.CodeConnectedAppNotFound) {
		t.Fatalf("body = %s", foreignBody)
	}
	if code, body := f.http(http.MethodDelete, caRevokePath(shared.ClientID), sameOrigin, bobCookie); code != http.StatusOK {
		t.Fatalf("bob revoke: %d %s", code, body)
	}
	if got := f.apps(alice); len(got) != 2 {
		t.Fatalf("alice apps = %+v", got)
	}
	if got := f.apps(bob); len(got) != 0 {
		t.Fatalf("bob apps = %+v", got)
	}
	if f.active(shared, bobTok.AccessToken) || !f.active(shared, aliceTok.AccessToken) {
		t.Fatal("revocation crossed users")
	}
	if _, err := f.exchange(pending); err != nil {
		t.Fatalf("alice's pending code: %v", err)
	}
	code, body := f.http(http.MethodGet, "/auth/account/connected-apps", nil, aliceCookie)
	var list struct {
		Apps      []map[string]any `json:"apps"`
		Truncated *bool            `json:"truncated"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil || code != http.StatusOK || len(list.Apps) != 2 || list.Truncated == nil {
		t.Fatalf("list: %d %s %v", code, body, err)
	}
	for _, k := range []string{"clientId", "clientName", "source", "verified", "scopes", "resources", "firstAuthorizedAt", "lastIssuedAt", "expiresAt"} {
		if _, ok := list.Apps[0][k]; !ok {
			t.Fatalf("missing %s in %s", k, body)
		}
	}
	for _, secret := range []string{aliceTok.RefreshToken, aliceTok.AccessToken, "jti", "hash", "secret"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(secret)) {
			t.Fatalf("listing leaks %q: %s", secret, body)
		}
	}
}

func TestConnectedAppsHTTPCallers(t *testing.T) {
	f := newCAFixture(t, nil)
	u, cookie := f.user("http@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	cases := []struct {
		name, method, path string
		hdr                map[string]string
		cookie             *http.Cookie
		want               int
	}{
		{"anonymous list", http.MethodGet, "/auth/account/connected-apps", nil, nil, 401},
		{"anonymous revoke", http.MethodDelete, caRevokePath(c.ClientID), sameOrigin, nil, 401},
		{"bearer list", http.MethodGet, "/auth/account/connected-apps", map[string]string{"Authorization": "Bearer " + tok.AccessToken}, nil, 403},
		{"bearer with cookie", http.MethodDelete, caRevokePath(c.ClientID), map[string]string{"Authorization": "Bearer x", "Origin": "https://evil.example"}, cookie, 403},
		{"dpop scheme", http.MethodGet, "/auth/account/connected-apps", map[string]string{"Authorization": "DPoP x"}, cookie, 403},
		{"cross origin", http.MethodDelete, caRevokePath(c.ClientID), map[string]string{"Origin": "https://evil.example"}, cookie, 403},
		{"cross site fetch", http.MethodDelete, caRevokePath(c.ClientID), map[string]string{"Sec-Fetch-Site": "cross-site"}, cookie, 403},
		{"missing client id", http.MethodDelete, "/auth/account/connected-apps", sameOrigin, cookie, 400},
	}
	for _, tc := range cases {
		if code, body := f.http(tc.method, tc.path, tc.hdr, tc.cookie); code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, code, body, tc.want)
		}
	}
	if len(f.apps(u)) != 1 {
		t.Fatal("a refused request revoked the app")
	}
	code, body := f.http(http.MethodDelete, caRevokePath(c.ClientID), sameOrigin, cookie)
	var res theauth.ConnectedAppRevokeResult
	if err := json.Unmarshal([]byte(body), &res); err != nil || code != 200 || res.ClientID != c.ClientID || res.AccessTokens != "expire_naturally" {
		t.Fatalf("revoke: %d %s %v", code, body, err)
	}
	// The session that revoked stays signed in.
	if code, _ := f.http(http.MethodGet, "/auth/me", nil, cookie); code != 200 {
		t.Fatalf("session ended by revoke: %d", code)
	}
}

func TestConnectedAppsPendingCode(t *testing.T) {
	for name, skip := range map[string]bool{"deleted": false, "refused by watermark": true} {
		t.Run(name, func(t *testing.T) {
			f := newCAFixture(t, nil)
			f.store.skipCode = skip
			u, _ := f.user("code@example.test")
			c := f.client("App")
			f.connect(u, c)
			pending := f.authorize(u, c)
			f.revoke(u, c.ClientID)
			if _, err := f.exchange(pending); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
				t.Fatalf("exchange of a pre revocation code = %v", err)
			}
			if got := f.apps(u); len(got) != 0 {
				t.Fatalf("apps = %+v", got)
			}
		})
	}
}

func TestConnectedAppsRevokeDuringMint(t *testing.T) {
	for _, grant := range []string{"refresh", "code", "first code"} {
		t.Run(grant, func(t *testing.T) {
			f := newCAFixture(t, nil)
			u, _ := f.user("race@example.test")
			c := f.client("App")
			// "first code" has no earlier grant, so between consume and insert nothing is stored.
			var tok theauth.TokenResponse
			if grant != "first code" {
				tok = f.connect(u, c)
			}
			pending := f.authorize(u, c)
			reached, release := f.store.pauseNextRefreshInsert()
			type out struct {
				tok theauth.TokenResponse
				err error
			}
			done := make(chan out, 1)
			go func() {
				var o out
				if grant == "refresh" {
					o.tok, o.err = f.refresh(c, tok.RefreshToken)
				} else {
					o.tok, o.err = f.exchange(pending)
				}
				done <- o
			}()
			<-reached
			time.Sleep(2 * time.Millisecond)
			if _, err := f.a.RevokeConnectedApp(context.Background(), u.ID, c.ClientID); err != nil &&
				(grant != "first code" || !errors.Is(err, theauth.ErrConnectedAppNotFound)) {
				t.Errorf("revoke = %v", err)
			}
			close(release)
			o := <-done
			if !errors.Is(o.err, theauth.ErrOAuthInvalidGrant) || o.tok.AccessToken != "" || o.tok.RefreshToken != "" {
				t.Fatalf("racing %s = %+v, %v", grant, o.tok, o.err)
			}
			if got := f.apps(u); len(got) != 0 {
				t.Fatalf("a live grant survived the race: %+v", got)
			}
		})
	}
}

func TestConnectedAppsDefaultSkewRefusesImmediateEvidence(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps.ClockSkew = time.Hour })
	u, _ := f.user("skew@example.test")
	c := f.client("App")
	f.connect(u, c)
	f.revoke(u, c.ClientID)
	if _, err := f.exchange(f.authorize(u, c)); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("evidence inside the skew window = %v", err)
	}
}

func TestConnectedAppsDenylist(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.AuthorizationServer.AccessTokenRevocation = true })
	u, _ := f.user("deny@example.test")
	c := f.client("App")
	first := f.connect(u, c)
	second, err := f.refresh(c, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	f.store.setFailure("deny", errors.New("denylist down"))
	if _, err := f.a.RevokeConnectedApp(context.Background(), u.ID, c.ClientID); err == nil || errors.Is(err, theauth.ErrConnectedAppNotFound) {
		t.Fatalf("revoke with denylist down = %v", err)
	}
	f.store.setFailure("deny", nil)
	res := f.revoke(u, c.ClientID)
	if res.AccessTokens != theauth.ConnectedAppAccessRevoked {
		t.Fatalf("result = %+v", res)
	}
	for _, tok := range []string{first.AccessToken, second.AccessToken} {
		denied, err := f.store.IsAccessTokenDenied(context.Background(), caJTI(t, tok))
		if err != nil || !denied {
			t.Fatalf("rotated access token not denylisted: %v %v", denied, err)
		}
	}
}

func caJTI(t *testing.T, jwt string) string {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a jwt: %s", jwt)
	}
	var c struct {
		Jti string `json:"jti"`
	}
	if err := json.Unmarshal(caB64(t, parts[1]), &c); err != nil {
		t.Fatal(err)
	}
	return c.Jti
}

func TestConnectedAppsStoreFailureThenRetry(t *testing.T) {
	for _, op := range []string{"watermark", "evidence", "codes", "refresh", "complete"} {
		t.Run(op, func(t *testing.T) {
			f := newCAFixture(t, nil)
			u, cookie := f.user("fail@example.test")
			c := f.client("App")
			tok := f.connect(u, c)
			f.store.setFailure(op, errors.New("store down"))
			code, body := f.http(http.MethodDelete, caRevokePath(c.ClientID), sameOrigin, cookie)
			if code != http.StatusServiceUnavailable || !strings.Contains(body, theauth.CodeConnectedAppsUnavailable) || strings.Contains(body, "store down") {
				t.Fatalf("failing revoke: %d %s", code, body)
			}
			f.mu.Lock()
			hooks := len(f.revs)
			f.mu.Unlock()
			if hooks != 0 {
				t.Fatal("hook ran for a failed revoke")
			}
			// Once the watermark is written a partial failure already refuses the old grant.
			if op != "watermark" {
				if _, err := f.refresh(c, tok.RefreshToken); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
					t.Fatalf("refresh after partial revoke = %v", err)
				}
				if f.active(c, tok.AccessToken) {
					t.Fatal("access token active after partial revoke")
				}
			}
			f.store.setFailure(op, nil)
			if code, body = f.http(http.MethodDelete, caRevokePath(c.ClientID), sameOrigin, cookie); code != http.StatusOK {
				t.Fatalf("retry: %d %s", code, body)
			}
			if got := f.apps(u); len(got) != 0 {
				t.Fatalf("apps = %+v", got)
			}
		})
	}
}

func TestConnectedAppsWatermarkReadFailsClosed(t *testing.T) {
	f := newCAFixture(t, nil)
	u, _ := f.user("read@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	f.store.setFailure("read", errors.New("store down"))
	if _, err := f.refresh(c, tok.RefreshToken); err == nil {
		t.Fatal("refresh succeeded without a watermark read")
	}
	if f.active(c, tok.AccessToken) {
		t.Fatal("introspection active without a watermark read")
	}
	f.store.setFailure("read", nil)
	// The failed attempt must not have burned the refresh token.
	if _, err := f.refresh(c, tok.RefreshToken); err != nil {
		t.Fatalf("refresh after recovery: %v", err)
	}
}

func TestConnectedAppsRevocationFromAnotherInstance(t *testing.T) {
	f := newCAFixture(t, nil)
	u, _ := f.user("multi@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	if !f.active(c, tok.AccessToken) || !f.active(c, tok.RefreshToken) {
		t.Fatal("inactive before revoke")
	}
	// Only the shared store changes, as when a peer instance revokes.
	if err := f.store.PutOAuthGrantRevocation(context.Background(), theauth.OAuthGrantRevocation{
		UserID: u.ID, ClientID: c.ClientID, RevokedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if f.active(c, tok.AccessToken) || f.active(c, tok.RefreshToken) {
		t.Fatal("cached introspection ignored the watermark")
	}
}

func TestConnectedAppsOpaqueTokens(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.AuthorizationServer.TokenPolicy = &theauth.TokenPolicyConfig{} })
	u, _ := f.user("opaque@example.test")
	c := f.client("App", func(r *theauth.ClientRegistrationRequest) { r.AccessTokenFormat = theauth.AccessTokenFormatOpaque })
	tok := f.connect(u, c)
	if !f.active(c, tok.AccessToken) {
		t.Fatal("inactive before revoke")
	}
	f.revoke(u, c.ClientID)
	rec, err := f.store.OpaqueAccessTokenByHash(context.Background(), crypto.HashToken(tok.AccessToken))
	if err != nil || rec.RevokedAt == nil {
		t.Fatalf("opaque record not revoked: %+v %v", rec, err)
	}
	if f.active(c, tok.AccessToken) {
		t.Fatal("opaque token active")
	}
}

func TestConnectedAppsTokenExchange(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AgentIdentity = &theauth.AgentConfig{}
		c.AuthorizationServer.IDJAG = &theauth.IDJAGConfig{Audiences: []string{"https://idp.example.com"}}
	})
	ctx := context.Background()
	u, _ := f.user("exchange@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	agent, secret, err := f.a.CreateAgent(ctx, theauth.CreateAgentInput{Owner: theauth.AgentOwner{UserID: &u.ID}, Name: "agent", Scope: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.GrantDelegation(ctx, theauth.GrantDelegationInput{
		UserID: u.ID, AgentID: agent.ID, Scope: []string{"files.read"}, Resource: caResource, MaxDurationSeconds: 600,
	}); err != nil {
		t.Fatal(err)
	}
	exchange := func(subject string) error {
		_, err := f.a.ExchangeToken(ctx, theauth.TokenExchangeRequest{
			ClientID: secret.ClientID, ClientSecret: secret.Secret, SubjectToken: subject, Resource: caResource,
		})
		return err
	}
	idjag := func(subject string) error {
		_, err := f.a.ExchangeToken(ctx, theauth.TokenExchangeRequest{
			ClientID: c.ClientID, ClientSecret: c.ClientSecret, SubjectToken: subject,
			RequestedTokenType: theauth.TokenTypeIDJAG, Audience: "https://idp.example.com",
		})
		return err
	}
	if err := exchange(tok.AccessToken); err != nil {
		t.Fatalf("exchange before revoke: %v", err)
	}
	if err := idjag(tok.AccessToken); err != nil {
		t.Fatalf("id-jag before revoke: %v", err)
	}
	f.revoke(u, c.ClientID)
	if err := exchange(tok.AccessToken); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("exchange after revoke = %v", err)
	}
	if err := idjag(tok.AccessToken); !errors.Is(err, theauth.ErrSubjectTokenInvalid) {
		t.Fatalf("id-jag after revoke = %v", err)
	}
	fresh := f.connect(u, c)
	if err := exchange(fresh.AccessToken); err != nil {
		t.Fatalf("exchange after reauthorize: %v", err)
	}
	// Delegations are left in place.
	grants, err := f.a.ListDelegationsForUser(ctx, u.ID)
	if err != nil || len(grants) != 1 || grants[0].RevokedAt != nil {
		t.Fatalf("delegations = %+v %v", grants, err)
	}
}

func (f *caFixture) form(path string, c theauth.RegisteredClient, form url.Values, cookie *http.Cookie) (int, map[string]any) {
	f.t.Helper()
	form.Set("client_id", c.ClientID)
	if c.ClientSecret != "" {
		form.Set("client_secret", c.ClientSecret)
	}
	r, _ := http.NewRequest(http.MethodPost, f.srv.URL+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestConnectedAppsDeviceGrant(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.DeviceAuthorization = &theauth.DeviceAuthorizationConfig{}
	})
	u, cookie := f.user("device@example.test")
	c := f.client("CLI", func(r *theauth.ClientRegistrationRequest) {
		r.GrantTypes = []string{theauth.GrantTypeDeviceCode, "refresh_token"}
		r.RedirectURIs, r.TokenEndpointAuthMethod = nil, "none"
	})
	approved := func() string {
		code, body := f.form("/oauth/device_authorization", c, url.Values{"scope": {"files.read"}, "resource": {caResource}}, nil)
		if code != 200 {
			t.Fatalf("device_authorization: %d %v", code, body)
		}
		r, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/oauth/device",
			strings.NewReader(`{"user_code":"`+body["user_code"].(string)+`","action":"approve"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://localhost")
		r.AddCookie(cookie)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("approve: %d", resp.StatusCode)
		}
		return body["device_code"].(string)
	}
	poll := func(dc string) (int, map[string]any) {
		return f.form("/oauth/token", c, url.Values{"grant_type": {theauth.GrantTypeDeviceCode}, "device_code": {dc}}, nil)
	}
	stale := approved()
	// An approval waiting to be polled is something to revoke, although the app is not listed yet.
	f.revoke(u, c.ClientID)
	if code, body := poll(stale); code != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("poll of a swept approval: %d %v", code, body)
	}
	code, body := poll(approved())
	if code != 200 || body["refresh_token"] == nil {
		t.Fatalf("approval after revoke: %d %v", code, body)
	}
	if got := f.apps(u); len(got) != 1 {
		t.Fatalf("apps = %+v", got)
	}
}

type caDevice struct{}

func (caDevice) Notify(context.Context, theauth.CIBANotification) error { return nil }

func TestConnectedAppsCIBA(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.CIBA = &theauth.CIBAConfig{AuthenticationDevice: caDevice{}, MinPollInterval: time.Nanosecond}
	})
	u, _ := f.user("ciba@example.test")
	c := f.client("Phone", func(r *theauth.ClientRegistrationRequest) {
		r.GrantTypes = []string{theauth.GrantTypeCIBA, "refresh_token"}
		r.RedirectURIs = nil
	})
	approved := func() string {
		code, body := f.form("/oauth/bc-authorize", c, url.Values{"scope": {"files.read"}, "login_hint": {"ciba@example.test"}}, nil)
		if code != 200 {
			t.Fatalf("bc-authorize: %d %v", code, body)
		}
		id := body["auth_req_id"].(string)
		if err := f.a.ApproveBackchannelAuth(context.Background(), id, u.ID); err != nil {
			t.Fatalf("approve: %v", err)
		}
		return id
	}
	poll := func(id string) (int, map[string]any) {
		return f.form("/oauth/token", c, url.Values{"grant_type": {theauth.GrantTypeCIBA}, "auth_req_id": {id}}, nil)
	}
	stale := approved()
	if got := f.apps(u); len(got) != 1 {
		t.Fatalf("apps = %+v", got)
	}
	f.revoke(u, c.ClientID)
	if code, body := poll(stale); code != 400 || body["error"] != "invalid_grant" || body["access_token"] != nil {
		t.Fatalf("poll of a revoked approval: %d %v", code, body)
	}
	if code, body := poll(approved()); code != 200 || body["access_token"] == nil {
		t.Fatalf("approval after revoke: %d %v", code, body)
	}
}

func TestConnectedAppsTruncatedAndDeletedClient(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps.MaxApps = 2 })
	u, _ := f.user("many@example.test")
	var last theauth.RegisteredClient
	for _, n := range []string{"a", "b", "c"} {
		last = f.client(n)
		f.connect(u, last)
		time.Sleep(2 * time.Millisecond)
	}
	list, err := f.a.ListConnectedApps(context.Background(), u.ID)
	if err != nil || !list.Truncated || len(list.Apps) != 2 || list.Apps[0].ClientID != last.ClientID {
		t.Fatalf("list = %+v %v", list, err)
	}
	if err := f.store.DeleteOAuthClient(context.Background(), last.ClientID); err != nil {
		t.Fatal(err)
	}
	got := f.apps(u)[0]
	if got.ClientID != last.ClientID || got.ClientName != last.ClientID || got.Source != theauth.ConnectedAppSourceUnknown {
		t.Fatalf("deleted client = %+v", got)
	}
	f.revoke(u, last.ClientID)
}

func TestConnectedAppsCIMD(t *testing.T) {
	var (
		mu   sync.Mutex
		down bool
		doc  []byte
	)
	meta := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if down {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	t.Cleanup(meta.Close)
	id := meta.URL + "/Client"
	doc, _ = json.Marshal(map[string]any{
		"client_id": id, "client_name": "Metadata App", "redirect_uris": []string{caRedirect},
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
		"token_endpoint_auth_method": "none", "scope": "files.read",
		"client_uri": "javascript:alert(1)", "logo_uri": "https://cdn.example.com/logo.png",
	})
	build := func(ttl time.Duration) func(*theauth.Config) {
		return func(c *theauth.Config) {
			c.AuthorizationServer.AllowUnconsentedClients = true
			c.AuthorizationServer.CIMD = &theauth.CIMDConfig{TrustPolicy: theauth.AllowAnyHTTPS(), HTTPClient: meta.Client(), CacheTTL: ttl}
		}
	}
	f := newCAFixture(t, build(time.Nanosecond))
	u, cookie := f.user("cimd@example.test")
	c := theauth.RegisteredClient{ClientID: id}
	f.connect(u, c)
	got := f.apps(u)
	if len(got) != 1 || got[0].Source != theauth.ConnectedAppSourceCIMD || !got[0].Verified || got[0].ClientName != "Metadata App" {
		t.Fatalf("cimd app = %+v", got)
	}
	if got[0].ClientURI != "" || got[0].LogoURI != "https://cdn.example.com/logo.png" {
		t.Fatalf("uris = %+v", got[0])
	}
	mu.Lock()
	down = true
	mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	got = f.apps(u)
	if len(got) != 1 || got[0].ClientName != id || got[0].Verified || got[0].Source != theauth.ConnectedAppSourceCIMD {
		t.Fatalf("unreachable metadata = %+v", got)
	}
	variant := strings.Replace(id, "/Client", "/client", 1)
	if code, body := f.http(http.MethodDelete, caRevokePath(variant), sameOrigin, cookie); code != 404 {
		t.Fatalf("case variant: %d %s", code, body)
	}
	if len(f.apps(u)) != 1 {
		t.Fatal("a case variant revoked the app")
	}
	if code, body := f.http(http.MethodDelete, caRevokePath(id), sameOrigin, cookie); code != 200 {
		t.Fatalf("revoke by url: %d %s", code, body)
	}
	if len(f.apps(u)) != 0 {
		t.Fatal("still listed")
	}
}

func TestConnectedAppsDisabled(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps = nil })
	u, cookie := f.user("off@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if code, _ := f.http(m, caRevokePath(c.ClientID), sameOrigin, cookie); code != 404 && code != 405 {
			t.Fatalf("disabled %s = %d", m, code)
		}
	}
	if _, err := f.a.ListConnectedApps(context.Background(), u.ID); !errors.Is(err, theauth.ErrConnectedAppsDisabled) {
		t.Fatalf("list = %v", err)
	}
	if _, err := f.a.RevokeConnectedApp(context.Background(), u.ID, c.ClientID); !errors.Is(err, theauth.ErrConnectedAppsDisabled) {
		t.Fatalf("revoke = %v", err)
	}
	// A stored watermark is ignored, so turning the feature off changes nothing else.
	f.store.setFailure("read", errors.New("must not be read"))
	if _, err := f.refresh(c, tok.RefreshToken); err != nil || !f.active(c, tok.AccessToken) {
		t.Fatalf("disabled flows changed: %v", err)
	}
	for _, finding := range f.a.Doctor(context.Background()).Findings {
		if strings.HasPrefix(finding.ID, "connected_apps.") {
			t.Fatalf("disabled doctor finding %s", finding.ID)
		}
	}
}

func TestConnectedAppsDoctorAndConfig(t *testing.T) {
	find := func(f *caFixture) map[string]bool {
		out := map[string]bool{}
		for _, x := range f.a.Doctor(context.Background()).Findings {
			out[x.ID] = true
		}
		return out
	}
	bare := find(newCAFixture(t, nil))
	if !bare[theauth.DoctorConnectedNoConsent] || !bare[theauth.DoctorConnectedNoDenylist] || !bare[theauth.DoctorConnectedNoSkew] {
		t.Fatalf("findings = %v", bare)
	}
	full := find(newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.AccessTokenRevocation = true
		c.ConnectedApps.ClockSkew = 0
		c.AuthorizationServer.ConsentHandler = func(_ context.Context, r theauth.ConsentRequest) (theauth.ConsentDecision, error) {
			return theauth.ConsentDecision{Action: theauth.ConsentApprove, GrantedScopes: r.RequestedScopes}, nil
		}
	}))
	if full[theauth.DoctorConnectedNoConsent] || full[theauth.DoctorConnectedNoDenylist] || full[theauth.DoctorConnectedNoSkew] {
		t.Fatalf("findings = %v", full)
	}
	if _, err := theauth.New(theauth.Config{Storage: memory.New(), BaseURL: "http://localhost", ConnectedApps: &theauth.ConnectedAppsConfig{}}); err == nil {
		t.Fatal("New accepted ConnectedApps without an authorization server")
	}
}

func caB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
