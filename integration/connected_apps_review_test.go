package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func (f *caFixture) mark(u theauth.User, clientID string) (*theauth.OAuthGrantRevocation, error) {
	return f.store.OAuthGrantRevocationByUserClient(context.Background(), u.ID, clientID)
}

func (f *caFixture) revokeToken(c theauth.RegisteredClient, token string) {
	f.t.Helper()
	if code, body := f.form("/oauth/revoke", c, url.Values{"token": {token}}, nil); code != http.StatusOK {
		f.t.Fatalf("revoke token: %d %v", code, body)
	}
}

// A revoke of a client with no stored grant still writes a finished watermark, since some grants
// store nothing.
func TestConnectedAppsRevokeOfNothingStillWritesAWatermark(t *testing.T) {
	f := newCAFixture(t, nil)
	u, cookie := f.user("nothing@example.test")
	other := f.client("Held")
	f.connect(u, other)
	for _, id := range []string{"client-unknown", f.client("Unused").ClientID, "https://made.up.example.com/" + strings.Repeat("x", 600)} {
		if code, body := f.http(http.MethodDelete, caRevokePath(id), sameOrigin, cookie); code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", id, code, body)
		}
		w, err := f.mark(u, id)
		if err != nil || w.RevokedAt.IsZero() || !w.CompletedAt.Equal(w.RevokedAt) || !w.ExpiresAt.After(time.Now()) {
			t.Fatalf("watermark = %+v, %v", w, err)
		}
	}
	if len(f.apps(u)) != 1 || len(f.revs) != 0 {
		t.Fatalf("apps = %+v, events = %+v", f.apps(u), f.revs)
	}
	f.store.setFailure("watermark", errors.New("store down"))
	if code, body := f.http(http.MethodDelete, caRevokePath("client-other"), sameOrigin, cookie); code != http.StatusServiceUnavailable {
		t.Fatalf("unwritable watermark: %d %s", code, body)
	}
	f.store.setFailure("watermark", nil)
	long := "https://made.up.example.com/" + strings.Repeat("x", 1100)
	f.store.setFailure("evidence", errors.New("store down"))
	// An id no client can have is refused before storage is asked.
	if code, body := f.http(http.MethodDelete, caRevokePath(long), sameOrigin, cookie); code != http.StatusNotFound {
		t.Fatalf("over long id: %d %s", code, body)
	}
	if _, err := f.mark(u, long); !errors.Is(err, theauth.ErrStorageNotFound) {
		t.Fatalf("watermark for an over long id: %v", err)
	}
	// When existence cannot be checked the watermark is written unfinished.
	if code, body := f.http(http.MethodDelete, caRevokePath("client-blind"), sameOrigin, cookie); code != http.StatusServiceUnavailable {
		t.Fatalf("unknown existence: %d %s", code, body)
	}
	if w, err := f.mark(u, "client-blind"); err != nil || !w.CompletedAt.Before(w.RevokedAt) {
		t.Fatalf("watermark although existence was unknown: %+v, %v", w, err)
	}
}

// A code exchanged without offline_access, then revoked, leaves nothing active.
func TestConnectedAppsRevokeAfterCodeWithoutOfflineAccess(t *testing.T) {
	f := newCAFixture(t, nil)
	u, _ := f.user("nooffline@example.test")
	c := f.client("App")
	tok := f.connect(u, c, "files.read")
	time.Sleep(2 * time.Millisecond)
	f.revoke(u, c.ClientID)
	if f.active(c, tok.AccessToken) {
		t.Fatal("access token still active")
	}
}

func TestConnectedAppsRepeatRevokeIsNotFoundAndMovesTheWatermark(t *testing.T) {
	f := newCAFixture(t, nil)
	u, cookie := f.user("repeat@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	if _, err := f.refresh(c, tok.RefreshToken); err != nil {
		t.Fatal(err)
	}
	f.revoke(u, c.ClientID)
	first, err := f.mark(u, c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if code, body := f.http(http.MethodDelete, caRevokePath(c.ClientID), sameOrigin, cookie); code != http.StatusNotFound {
			t.Fatalf("repeat: %d %s", code, body)
		}
	}
	again, err := f.mark(u, c.ClientID)
	if err != nil || !again.RevokedAt.After(first.RevokedAt) || !again.CompletedAt.Equal(again.RevokedAt) {
		t.Fatalf("watermark: %v then %+v, %v", first.RevokedAt, again, err)
	}
	f.mu.Lock()
	hooks := len(f.revs)
	f.mu.Unlock()
	if hooks != 1 {
		t.Fatalf("hooks = %d", hooks)
	}
	// A new grant is revocable again.
	time.Sleep(2 * time.Millisecond)
	f.connect(u, c)
	f.revoke(u, c.ClientID)
}

// A client that revoked its own refresh token still holds a live access token, which is revocable.
func TestConnectedAppsRevokesALoneAccessToken(t *testing.T) {
	f := newCAFixture(t, nil)
	u, _ := f.user("lone@example.test")
	c := f.client("App")
	tok := f.connect(u, c)
	f.revokeToken(c, tok.RefreshToken)
	time.Sleep(2 * time.Millisecond)
	f.revoke(u, c.ClientID)
	if f.active(c, tok.AccessToken) {
		t.Fatal("access token still active")
	}
}

func TestConnectedAppsRevokeRateLimitPerUser(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps.RevokeRateLimitPerUser = 2 })
	_, alice := f.user("limit-a@example.test")
	_, bob := f.user("limit-b@example.test")
	for i, want := range []int{404, 404, 429} {
		if code, body := f.http(http.MethodDelete, caRevokePath("client-unknown"), sameOrigin, alice); code != want {
			t.Fatalf("request %d: %d %s", i, code, body)
		}
	}
	if code, _ := f.http(http.MethodDelete, caRevokePath("client-unknown"), sameOrigin, bob); code != 404 {
		t.Fatalf("another user shares the budget: %d", code)
	}
}

func TestConnectedAppsListRateLimitPerIP(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps.ListRateLimitPerIP = 2 })
	_, cookie := f.user("list@example.test")
	for i, want := range []int{200, 200, 429} {
		if code, body := f.http(http.MethodGet, "/auth/account/connected-apps", nil, cookie); code != want {
			t.Fatalf("request %d: %d %s", i, code, body)
		}
	}
}

// One metadata host that never answers must not cost the other apps their names.
func TestConnectedAppsSlowMetadataHost(t *testing.T) {
	release := make(chan struct{})
	var slow bool
	serve := func(name string, hang *bool) *httptest.Server {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hang != nil && *hang {
				select {
				case <-release:
				case <-r.Context().Done():
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"client_id": srv.URL + "/c", "client_name": name, "redirect_uris": []string{caRedirect},
				"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
				"token_endpoint_auth_method": "none", "scope": "files.read",
			})
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	fast, stuck := serve("Fast", nil), serve("Stuck", &slow)
	t.Cleanup(func() { close(release) })
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.AllowUnconsentedClients = true
		c.AuthorizationServer.CIMD = &theauth.CIMDConfig{TrustPolicy: theauth.AllowAnyHTTPS(), HTTPClient: fast.Client(), CacheTTL: time.Nanosecond}
		c.ConnectedApps.MetadataTimeout = 2 * time.Second
		c.ConnectedApps.MetadataLookupTimeout = 300 * time.Millisecond
		c.ConnectedApps.MetadataConcurrency = 1
	})
	u, _ := f.user("slow@example.test")
	f.connect(u, theauth.RegisteredClient{ClientID: fast.URL + "/c"})
	time.Sleep(2 * time.Millisecond)
	f.connect(u, theauth.RegisteredClient{ClientID: stuck.URL + "/c"})
	registered := f.client("Local")
	time.Sleep(2 * time.Millisecond)
	f.connect(u, registered)
	slow = true
	time.Sleep(2 * time.Millisecond)
	start := time.Now()
	got := f.apps(u)
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("listing took %s", took)
	}
	var names []string
	for _, a := range got {
		names = append(names, a.ClientName)
	}
	want := []string{"Local", stuck.URL + "/c", "Fast"}
	if !slices.Equal(names, want) {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

// Once the listing deadline passes, apps still waiting for a slot must start no fetch.
func TestConnectedAppsListingDeadlineStartsNoMoreFetches(t *testing.T) {
	release := make(chan struct{})
	var hang atomic.Bool
	var hits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			hits.Add(1)
			<-release
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"client_id": srv.URL + r.URL.Path, "client_name": "Meta", "redirect_uris": []string{caRedirect},
			"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"},
			"token_endpoint_auth_method": "none", "scope": "files.read",
		})
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.AllowUnconsentedClients = true
		c.AuthorizationServer.CIMD = &theauth.CIMDConfig{TrustPolicy: theauth.AllowAnyHTTPS(), HTTPClient: srv.Client(), CacheTTL: time.Nanosecond}
		c.ConnectedApps.MetadataTimeout = 300 * time.Millisecond
		c.ConnectedApps.MetadataLookupTimeout = 2 * time.Second
		c.ConnectedApps.MetadataConcurrency = 1
	})
	u, _ := f.user("deadline@example.test")
	for _, path := range []string{"/a", "/b", "/c", "/d", "/e"} {
		f.connect(u, theauth.RegisteredClient{ClientID: srv.URL + path})
	}
	hang.Store(true)
	got := f.apps(u)
	time.Sleep(300 * time.Millisecond)
	if n := hits.Load(); n != 1 {
		t.Fatalf("fetches started = %d, want 1", n)
	}
	for _, a := range got {
		if a.ClientName != a.ClientID || a.Verified || a.Source != theauth.ConnectedAppSourceCIMD {
			t.Fatalf("fallback = %+v", a)
		}
	}
}

func TestConnectedAppsRevokeAll(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) {
		c.AuthorizationServer.DeviceAuthorization = &theauth.DeviceAuthorizationConfig{}
	})
	u, cookie := f.user("all@example.test")
	other, _ := f.user("keep@example.test")
	held, pendingOnly, tokenOnly := f.client("Held"), f.client("Code only"), f.client("Access only")
	cli := f.client("CLI", func(r *theauth.ClientRegistrationRequest) {
		r.GrantTypes = []string{theauth.GrantTypeDeviceCode, "refresh_token"}
		r.RedirectURIs, r.TokenEndpointAuthMethod = nil, "none"
	})
	live := f.connect(u, held)
	kept := f.connect(other, held)
	pending := f.authorize(u, pendingOnly)
	lone := f.connect(u, tokenOnly)
	f.revokeToken(tokenOnly, lone.RefreshToken)
	code, body := f.form("/oauth/device_authorization", cli, url.Values{"scope": {"files.read"}, "resource": {caResource}}, nil)
	if code != 200 {
		t.Fatalf("device_authorization: %d %v", code, body)
	}
	device := body["device_code"].(string)
	r, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/oauth/device",
		strings.NewReader(`{"user_code":"`+body["user_code"].(string)+`","action":"approve"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "http://localhost")
	r.AddCookie(cookie)
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("approve: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	time.Sleep(2 * time.Millisecond)

	ids, err := f.a.RevokeAllConnectedApps(context.Background(), u.ID)
	if err != nil {
		t.Fatalf("RevokeAllConnectedApps: %v", err)
	}
	want := []string{held.ClientID, pendingOnly.ClientID, tokenOnly.ClientID, cli.ClientID}
	slices.Sort(want)
	slices.Sort(ids)
	if !slices.Equal(ids, want) {
		t.Fatalf("revoked = %v, want %v", ids, want)
	}
	if f.active(held, live.AccessToken) || f.active(tokenOnly, lone.AccessToken) {
		t.Fatal("access token still active")
	}
	if _, err := f.exchange(pending); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("pending code = %v", err)
	}
	if code, body := f.form("/oauth/token", cli, url.Values{"grant_type": {theauth.GrantTypeDeviceCode}, "device_code": {device}}, nil); code != 400 {
		t.Fatalf("device poll: %d %v", code, body)
	}
	if !f.active(held, kept.AccessToken) {
		t.Fatal("another user lost a token")
	}
	// The user wide watermark covers evidence no stored row names.
	if _, err := f.mark(u, ""); err != nil {
		t.Fatalf("no user wide watermark: %v", err)
	}
	if ids, err = f.a.RevokeAllConnectedApps(context.Background(), u.ID); err != nil || len(ids) != 0 {
		t.Fatalf("second call = %v, %v", ids, err)
	}
	time.Sleep(2 * time.Millisecond)
	f.connect(u, held)
}

func TestConnectedAppsClientIDCapIsConfigurable(t *testing.T) {
	f := newCAFixture(t, func(c *theauth.Config) { c.ConnectedApps.MaxClientIDLength = 64 })
	u, cookie := f.user("cap@example.test")
	// Short enough ids reach storage; longer ones are refused before it is asked.
	f.store.setFailure("evidence", errors.New("store down"))
	for id, want := range map[string]int{strings.Repeat("a", 64): 503, strings.Repeat("b", 65): 404} {
		if code, body := f.http(http.MethodDelete, caRevokePath(id), sameOrigin, cookie); code != want {
			t.Fatalf("%d bytes: %d %s", len(id), code, body)
		}
	}
	f.store.setFailure("evidence", nil)
	f.connect(u, f.client("Fits"))
}

func TestConnectedAppsClientIDCapLimit(t *testing.T) {
	_, err := theauth.New(theauth.Config{
		Storage: &caStore{Store: memory.New()}, BaseURL: "http://localhost", EncryptionKey: []byte("0123456789abcdef0123456789abcdef"),
		AuthorizationServer: &theauth.AuthorizationServerConfig{
			Issuer:    "https://auth.example.com",
			Resources: []theauth.ProtectedResource{{Identifier: caResource, Scopes: []string{"files.read"}}},
		},
		ConnectedApps: &theauth.ConnectedAppsConfig{MaxClientIDLength: 2049},
	})
	if err == nil || !strings.Contains(err.Error(), "MaxClientIDLength") {
		t.Fatalf("New = %v", err)
	}
}
