package as_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/glincker/theauth-go/v2"
	"github.com/glincker/theauth-go/v2/crypto"
	"github.com/glincker/theauth-go/v2/internal/ulid"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

func disableInStore(t *testing.T, store *memory.Store, id theauth.ULID) {
	t.Helper()
	now := time.Now()
	if err := store.SetUserDisabledAt(context.Background(), id, &now); err != nil {
		t.Fatal(err)
	}
}

// partialStore is a Config.CoreStorage that is not a full theauth.Storage.
type partialStore struct {
	theauth.CoreStorage
	theauth.OAuthServerStorage
	theauth.AccountStateStorage
}

func TestPartialCoreStorageDisabledUserGetsNoTokens(t *testing.T) {
	store := memory.New()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	a, err := theauth.New(theauth.Config{CoreStorage: partialStore{store, store, store}, BaseURL: "https://auth.example.com",
		EncryptionKey: key, AccountState: true, AuthorizationServer: &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com",
			DisableRotation: true, Resources: []theauth.ProtectedResource{{Identifier: exchangeResource, Scopes: []string{"files.read"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	client := confidentialClient(t, a)
	tok, user := codeFlow(t, a, store, client, func(r *theauth.AuthorizeRequest) { r.Resource = exchangeResource })
	disableInStore(t, store, user.ID)
	_, err = a.RefreshAccessToken(context.Background(), theauth.TokenRequest{GrantType: theauth.GrantTypeRefreshToken,
		ClientID: client.ClientID, ClientSecret: client.ClientSecret, RefreshToken: tok.RefreshToken})
	if !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("refresh after disable: %v", err)
	}
}

func TestClientCredentialsRefusesDisabledOwner(t *testing.T) {
	ctx := context.Background()
	a, store := newAgentASInstance(t)
	user := theauth.User{ID: ulid.New(), Email: "o@example.com"}
	if _, err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	org := ulid.New()
	mint := func(owner theauth.AgentOwner) func() error {
		_, sec, err := a.CreateAgent(ctx, theauth.CreateAgentInput{Owner: owner, Name: "a-" + ulid.New().String(), Scope: []string{"files.read"}})
		if err != nil {
			t.Fatal(err)
		}
		return func() error {
			_, err := a.ClientCredentialsToken(ctx, theauth.TokenRequest{ClientID: sec.ClientID, ClientSecret: sec.Secret, Resource: exchangeResource})
			return err
		}
	}
	userOwned, orgOwned := mint(theauth.AgentOwner{UserID: &user.ID}), mint(theauth.AgentOwner{OrganizationID: &org})
	disableInStore(t, store, user.ID)
	if err := userOwned(); !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("user-owned agent: %v", err)
	}
	if err := orgOwned(); err != nil {
		t.Fatalf("org-owned agent: %v", err)
	}
}

func TestIDJAGIssuanceGatesAgentClients(t *testing.T) {
	ctx := context.Background()
	store := memory.New()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	a, err := theauth.New(theauth.Config{Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key,
		AgentIdentity: &theauth.AgentConfig{RateLimit: theauth.AgentRateLimit{Requests: 1, Per: time.Hour}},
		AuthorizationServer: &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com", DisableRotation: true,
			RegistrationTokens: []string{"initial-access-token"},
			Resources:          []theauth.ProtectedResource{{Identifier: exchangeResource, Scopes: []string{"files.read", "files.write"}}},
			IDJAG:              &theauth.IDJAGConfig{Audiences: []string{jagAudience}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	user := theauth.User{ID: ulid.New(), Email: "j@example.com"}
	if _, err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	client := confidentialClient(t, a)
	subject := userTokenForDelegation(t, a, user, client)
	ag, err := store.InsertAgent(ctx, theauth.Agent{ID: ulid.New(), OwnerUserID: &user.ID, ClientID: client.ClientID, Scope: []string{"files.read"}})
	if err != nil {
		t.Fatal(err)
	}
	jag := func() error {
		_, err := a.ExchangeToken(ctx, theauth.TokenExchangeRequest{ClientID: client.ClientID, ClientSecret: client.ClientSecret, SubjectToken: subject,
			SubjectTokenType: theauth.TokenTypeAccessToken, RequestedTokenType: theauth.TokenTypeIDJAG, Audience: jagAudience, Scope: []string{"files.read"}})
		return err
	}
	if err := jag(); err != nil {
		t.Fatalf("first mint: %v", err)
	}
	if err := jag(); err == nil {
		t.Fatal("second mint passed the agent rate limit")
	}
	if err := a.SuspendAgent(ctx, ag.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if err := jag(); !errors.Is(err, theauth.ErrAgentInactive) {
		t.Fatalf("suspended agent: %v", err)
	}
}

// caseFoldStore matches client ids without case, as a case-insensitive database collation does.
type caseFoldStore struct{ *memory.Store }

func (s caseFoldStore) OAuthClientByClientID(ctx context.Context, id string) (*theauth.OAuthClient, error) {
	return s.Store.OAuthClientByClientID(ctx, strings.ToLower(id))
}

func TestDeviceDPoPRequirementUsesStoredClientID(t *testing.T) {
	ctx := context.Background()
	store := caseFoldStore{memory.New()}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	const id = "device-cli"
	a, err := theauth.New(theauth.Config{Storage: store, BaseURL: "https://auth.example.com", EncryptionKey: key,
		AuthorizationServer: &theauth.AuthorizationServerConfig{Issuer: "https://auth.example.com", DisableRotation: true,
			Resources:           []theauth.ProtectedResource{{Identifier: exchangeResource, Scopes: []string{"files.read"}}},
			DeviceAuthorization: &theauth.DeviceAuthorizationConfig{},
			DPoP:                &theauth.DPoPConfig{RequireDPoPForClients: []string{id}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	user := theauth.User{ID: ulid.New(), Email: "d@example.com"}
	if _, err := store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InsertOAuthClient(ctx, theauth.OAuthClient{ID: ulid.New(), ClientID: id, TokenEndpointAuthMethod: "none",
		GrantTypes: []string{"urn:ietf:params:oauth:grant-type:device_code"}, Scope: "files.read"}); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	a.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	post := func(path string, form url.Values) map[string]any {
		resp, err := http.PostForm(srv.URL+path, form)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}
	start := post("/oauth/device_authorization", url.Values{"client_id": {id}, "scope": {"files.read"}, "resource": {exchangeResource}})
	code, _ := start["device_code"].(string)
	uc, _ := start["user_code"].(string)
	if code == "" {
		t.Fatalf("device_authorization: %v", start)
	}
	raw := "device-session"
	seedSession(t, store.Store, user.ID, raw)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth/device", strings.NewReader(`{"user_code":"`+uc+`","action":"approve"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "theauth_session", Value: raw})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve: %d", resp.StatusCode)
	}
	got := post("/oauth/token", url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"},
		"client_id": {strings.ToUpper(id)}, "device_code": {code}})
	if got["access_token"] != nil {
		t.Fatalf("token issued without the required DPoP proof: %v", got["token_type"])
	}
}

func seedSession(t *testing.T, store *memory.Store, userID theauth.ULID, raw string) {
	t.Helper()
	if _, err := store.CreateSession(context.Background(), theauth.Session{ID: ulid.New(), UserID: userID, TokenHash: crypto.HashToken(raw),
		AuthLevel: theauth.AuthLevelFull, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
}

func TestDisabledUserRefusedOnDeviceCIBAAndJWTBearer(t *testing.T) {
	ctx := context.Background()

	h := newDeviceHarness(t)
	start := h.start()
	if code, body := h.decide(start["user_code"].(string), "approve"); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, body)
	}
	disableInStore(t, h.store, h.user.ID)
	if code, body := h.poll(start["device_code"].(string)); code != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("device: %d %v", code, body)
	}

	var cibaStore *memory.Store
	var ca *theauth.TheAuth
	ca, cibaStore = newCIBAASInstance(t, &testAuthDevice{})
	r := chi.NewRouter()
	ca.Mount(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	client := registerCIBAClient(t, srv)
	bcResp := postBCAuthorize(t, srv, client, map[string]string{"scope": "files.read", "login_hint": "off@example.com"})
	var bc struct {
		AuthReqID string `json:"auth_req_id"`
	}
	err := json.NewDecoder(bcResp.Body).Decode(&bc)
	_ = bcResp.Body.Close()
	if err != nil || bc.AuthReqID == "" {
		t.Fatalf("bc-authorize: %v", err)
	}
	cu := theauth.User{ID: ulid.New(), Email: "off@example.com"}
	if _, err := cibaStore.CreateUser(ctx, cu); err != nil {
		t.Fatal(err)
	}
	if err := ca.ApproveBackchannelAuth(ctx, bc.AuthReqID, cu.ID); err != nil {
		t.Fatal(err)
	}
	disableInStore(t, cibaStore, cu.ID)
	if code := oauthErrCode(t, pollCIBAToken(t, srv, client, bc.AuthReqID)); code != "invalid_grant" {
		t.Fatalf("ciba: %q", code)
	}
}

func TestJWTBearerRefusesDisabledUser(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userID := ulid.New()
	a, store := newJWTBearerASInstance(t, []theauth.TrustedJWTIssuer{{Issuer: jagIDP, JWKSURL: jwksServerForECKey(t, &priv.PublicKey),
		AllowedAlgorithms: []string{"ES256"}, SubjectMapper: fixedMapper{userID}}})
	if _, err := store.CreateUser(context.Background(), theauth.User{ID: userID, Email: "b@example.com"}); err != nil {
		t.Fatal(err)
	}
	disableInStore(t, store, userID)
	assertion := buildBearerGrantAssertion(t, priv, jagIDP, "https://auth.example.com", "x", ulid.New().String(), time.Now(), time.Now().Add(time.Minute))
	_, err = a.JWTBearerGrant(context.Background(), theauth.TokenRequest{Resource: "https://api.example.com/mcp", Scope: []string{"api.read"}}, assertion)
	if !errors.Is(err, theauth.ErrOAuthInvalidGrant) {
		t.Fatalf("jwt-bearer: %v", err)
	}
}
