package handlers_test

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	internalas "github.com/glincker/theauth-go/v2/internal/as"
	"github.com/glincker/theauth-go/v2/internal/as/handlers"
	"github.com/glincker/theauth-go/v2/internal/models"
	"github.com/glincker/theauth-go/v2/storage/memory"
)

const covRestResource = "https://files.example.com/mcp"

func covRestService(t *testing.T) *internalas.Service {
	t.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := internalas.Config{
		Issuer:                     "https://auth.example.com",
		Resources:                  []models.ProtectedResource{{Identifier: covRestResource, Scopes: []string{"files.read", "files.write"}}},
		DisableRotation:            true,
		AllowAnonymousRegistration: true,
		DeviceAuthorization:        &internalas.DeviceConfig{},
	}
	if err := internalas.Validate(&cfg, key); err != nil {
		t.Fatal(err)
	}
	return internalas.New(internalas.Deps{Cfg: cfg, Storage: memory.New(), EncryptionKey: key})
}

func covRestRouter(t *testing.T, h *handlers.Handler) http.Handler {
	t.Helper()
	r := chi.NewRouter()
	pass := func(next http.Handler) http.Handler { return next }
	h.Mount(r, pass, nil)
	return r
}

func covRestForm(r http.Handler, path string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestCovRestSelfRegisteredClientRefusedDeviceGrant(t *testing.T) {
	svc := covRestService(t)
	h := handlers.New(svc, func(*http.Request) (*models.User, bool) { return nil, false }, nil)
	client, err := svc.RegisterClient(t.Context(), internalas.ClientRegistrationRequest{
		RedirectURIs: []string{"https://app.example.com/cb"}, TokenEndpointAuthMethod: "none",
		GrantTypes: []string{"authorization_code", models.GrantTypeDeviceCode}, Scope: "files.read",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	w := covRestForm(covRestRouter(t, h), "/oauth/device_authorization", url.Values{
		"client_id": {client.ClientID}, "scope": {"files.read"}, "resource": {covRestResource},
	})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "self-registered clients may not use the device grant") || strings.Contains(w.Body.String(), "device_code\"") {
		t.Fatalf("status %d body %s", w.Code, w.Body)
	}
}

// A session that needs a fresh sign-in cannot approve a device. The user code is unknown, so a
// decision that reached the service would answer with a different error.
func TestCovRestDelegatedSessionCannotApproveDevice(t *testing.T) {
	svc := covRestService(t)
	h := handlers.New(svc, func(*http.Request) (*models.User, bool) { return &models.User{ID: models.ULID{1}}, true }, nil)
	h.SetAuthContext(func(*http.Request) (internalas.AuthContext, bool) {
		return internalas.AuthContext{NeedsSignIn: true}, true
	})
	r := covRestRouter(t, h)
	for _, accept := range []string{"application/json", "text/html"} {
		req := httptest.NewRequest(http.MethodPost, "/oauth/device", strings.NewReader("user_code=AAAA-BBBB&action=approve"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", accept)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Sign in directly to approve a device.") {
			t.Fatalf("%s: status %d body %s", accept, w.Code, w.Body)
		}
	}
}

// A client registered with a scoped token and no scope of its own gets only the token's scopes.
func TestCovRestRegistrationTokenScopeInherited(t *testing.T) {
	svc := covRestService(t)
	_, token, err := svc.CreateRegistrationToken(t.Context(), internalas.CreateRegistrationTokenInput{
		Scopes: []string{"files.read"}, GrantTypes: []string{"client_credentials"},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := covRestRouter(t, handlers.New(svc, func(*http.Request) (*models.User, bool) { return nil, false }, nil))
	req := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"grant_types":["client_credentials"],"redirect_uris":[]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var client struct {
		ID     string `json:"client_id"`
		Secret string `json:"client_secret"`
		Scope  string `json:"scope"`
	}
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &client) != nil || client.Scope != "files.read" {
		t.Fatalf("register: status %d body %s", w.Code, w.Body)
	}
	// Agent identity is off here, so the grant is refused and nothing is minted.
	rec := covRestForm(r, "/oauth/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {client.ID}, "client_secret": {client.Secret}, "resource": {covRestResource},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unsupported_grant_type") || strings.Contains(rec.Body.String(), "access_token") {
		t.Fatalf("token: status %d body %s", rec.Code, rec.Body)
	}
}
